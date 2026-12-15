using System.Diagnostics;
using System.Text.Json;

namespace DivineGuard.Core.AppControl;

/// <summary>Kurulum betiğinin yazdığı temel politika bilgisi (appcontrol\base.json).</summary>
public sealed record AppControlBaseInfo(string BasePolicyId, string Mode);

/// <summary>Ek politikayı Windows'a yükler. Testlerde sahtesi kullanılır.</summary>
public interface IPolicyDeployer
{
    /// <summary>XML politikayı ikili biçime çevirir ve yükler. Hata varsa açıklamasını döner, yoksa null.</summary>
    Task<string?> DeployAsync(string xmlPath, string binaryPath, CancellationToken ct);
}

/// <summary>
/// Windows App Control ile "bilinmeyen program çalışamaz" korumasını yönetir.
/// Temel politika kurulumda yüklenir (Microsoft imzalı her şey serbest). DivineGuard'ın taradığı ve temiz bulduğu
/// her program dosyası buraya onaylanır; birkaç saniyede bir ek politika yeniden üretilip yüklenir.
/// İki ek politika kullanılır: "arşiv" (onayların büyük kısmı, nadiren güncellenir) ve "yeni" (son onaylar, küçük).
/// Windows'un dönüştürme aracı 10.000 dosyada ~8 sn sürdüğü için yeni onaylar küçük politikayla ~1 sn'de yüklenir;
/// yeni onaylar <see cref="RollThreshold"/>'u aşınca arşive taşınır.
/// Engelleme kararını Windows çekirdeği verir: servis çökse bile onaylanmamış program çalışamaz.
/// Temel politika kurulu değilse (base.json yoksa) hiçbir şey yapmaz.
/// </summary>
public sealed class AppControlManager : IAsyncDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    private readonly string _dir;
    private readonly IPolicyDeployer _deployer;
    private readonly Action<string>? _warn;
    private readonly TimeSpan _deployDelay;
    private readonly Dictionary<string, ApprovedFile> _approved = new(StringComparer.OrdinalIgnoreCase); // anahtar: Authenticode SHA-256
    private readonly HashSet<string> _knownFiles = new(StringComparer.OrdinalIgnoreCase); // onaylanmış dosyaların düz SHA-256'ları
    private readonly Lock _lock = new();
    private readonly SemaphoreSlim _deployLock = new(1, 1);
    private readonly CancellationTokenSource _cts = new();
    private Task? _loop;
    private readonly List<ApprovedFile> _order = []; // onay sırası (approved.jsonl ile aynı)
    private bool _dirty;
    private bool _archiveDirty;
    private int _failures;          // art arda başarısız yükleme sayısı (bekleme süresi buna göre uzar)
    private DateTime _retryAtUtc;
    private PolicyState _state = new("", "", 0);
    private readonly Dictionary<string, Version> _lastVersion = []; // yalnızca _deployLock altında

    private sealed record PolicyState(string SupplementalPolicyId, string RecentPolicyId, int ArchivedCount);

    /// <summary>"Yeni" politikada bu kadar dosya birikince arşive taşınır.</summary>
    public int RollThreshold { get; init; } = 500;

    public AppControlManager(string dir, IPolicyDeployer? deployer = null, Action<string>? warn = null, TimeSpan? deployDelay = null)
    {
        _dir = dir;
        _deployer = deployer ?? new WindowsPolicyDeployer();
        _warn = warn;
        _deployDelay = deployDelay ?? TimeSpan.FromSeconds(2);
        Base = LoadBase();
    }

    public string ApprovedListPath => Path.Combine(_dir, "approved.jsonl");
    public string BaseInfoPath => Path.Combine(_dir, "base.json");
    private string StatePath => Path.Combine(_dir, "state.json");

    /// <summary>Kurulu temel politika; null ise App Control kapalı.</summary>
    public AppControlBaseInfo? Base { get; }
    public bool Enabled => Base is not null;
    public int ApprovedCount { get { lock (_lock) return _approved.Count; } }
    public DateTimeOffset? LastDeploy { get; private set; }
    public string? LastError { get; private set; }
    /// <summary>Arşiv politikasındaki dosya sayısı (geri kalanı "yeni" politikada).</summary>
    public int ArchivedCount => _state.ArchivedCount;

    private AppControlBaseInfo? LoadBase()
    {
        try
        {
            if (!File.Exists(BaseInfoPath)) return null;
            var b = JsonSerializer.Deserialize<AppControlBaseInfo>(File.ReadAllText(BaseInfoPath), Json);
            return b is { BasePolicyId.Length: > 0 } ? b : null;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            _warn?.Invoke($"App Control bilgisi okunamadı, kapalı sayılıyor: {ex.Message}");
            return null;
        }
    }

    /// <summary>Onaylı listeyi ve ek politika kimliğini yükler, politikayı bir kez yükler ve arka plan döngüsünü başlatır.</summary>
    public void Start()
    {
        if (!Enabled) return;
        Directory.CreateDirectory(_dir);
        LoadState();
        LoadApproved();
        lock (_lock) { _dirty = true; _archiveDirty = true; } // servis açılışında iki ek politikanın da yüklü olduğundan emin ol
        _loop = Task.Run(() => LoopAsync(_cts.Token));
    }

    private void LoadState()
    {
        try
        {
            if (File.Exists(StatePath)) _state = JsonSerializer.Deserialize<PolicyState>(File.ReadAllText(StatePath), Json) ?? _state;
        }
        catch (Exception ex) when (ex is JsonException or IOException)
        {
            _warn?.Invoke($"App Control durum dosyası okunamadı: {ex.Message}");
        }
        static string NewId() => Guid.NewGuid().ToString("B").ToUpperInvariant();
        if (string.IsNullOrEmpty(_state.SupplementalPolicyId) || string.IsNullOrEmpty(_state.RecentPolicyId))
        {
            _state = _state with
            {
                SupplementalPolicyId = string.IsNullOrEmpty(_state.SupplementalPolicyId) ? NewId() : _state.SupplementalPolicyId,
                RecentPolicyId = string.IsNullOrEmpty(_state.RecentPolicyId) ? NewId() : _state.RecentPolicyId,
            };
            SaveState();
        }
    }

    private void SaveState()
    {
        var tmp = StatePath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_state, Json));
        File.Move(tmp, StatePath, overwrite: true);
    }

    private void LoadApproved()
    {
        if (!File.Exists(ApprovedListPath)) return;
        int bad = 0;
        foreach (var line in File.ReadLines(ApprovedListPath))
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            try
            {
                var f = JsonSerializer.Deserialize<ApprovedFile>(line, Json);
                if (f is { Sha1.Length: 40, Sha256.Length: 64 })
                    lock (_lock)
                    {
                        if (f.FileSha256 is { Length: 64 }) _knownFiles.Add(f.FileSha256);
                        if (_approved.TryAdd(f.Sha256, f)) _order.Add(f);
                    }
                else bad++;
            }
            catch (JsonException) { bad++; } // yarım yazılmış son satır vb.
        }
        if (bad > 0) _warn?.Invoke($"App Control onay listesinde okunamayan {bad} satır atlandı.");
    }

    /// <summary>
    /// Temiz bulunan bir dosyayı onaylar (program veya MSI değilse yok sayılır). Yeni onaylandıysa true.
    /// <paramref name="scannedSha256"/>: tarayıcının temiz bulduğu içeriğin düz SHA-256'sı. Dosya yazmaya kapalı açılır,
    /// içerik yeniden özetlenir ve aynı değilse onaylanmaz: tarama ile onay arasında dosyayı zararlısıyla değiştirmek işe yaramaz.
    /// Politika birkaç saniye içinde toplu olarak yüklenir.
    /// </summary>
    public bool Approve(string path, string scannedSha256)
    {
        if (!Enabled) return false;
        lock (_lock) if (_knownFiles.Contains(scannedSha256)) return false;
        if (!AuthenticodeHash.IsControlledFile(path)) return false;

        ApprovedFile f;
        try
        {
            // FileShare.Read: biz okurken kimse yazamaz (silme/yeniden adlandırma içeriği değiştirmez).
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);
            var flat = Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(fs));
            if (!flat.Equals(scannedSha256, StringComparison.OrdinalIgnoreCase)) return false; // taramadan sonra değişmiş
            var h = AuthenticodeHash.Compute(fs.SafeFileHandle);
            f = new ApprovedFile(h.Sha1, h.Sha256, flat, path, DateTimeOffset.Now);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            return false; // dosya kaybolmuş veya hâlâ yazılıyor: bir sonraki taramada yeniden denenir
        }

        lock (_lock)
        {
            _knownFiles.Add(f.FileSha256);
            if (_approved.ContainsKey(f.Sha256)) return false;
            _approved[f.Sha256] = f;
            _order.Add(f);
            _dirty = true;
            try { File.AppendAllText(ApprovedListPath, JsonSerializer.Serialize(f, Json) + "\n"); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _warn?.Invoke($"Onay listesine yazılamadı: {ex.Message}");
            }
        }
        return true;
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(_deployDelay);
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
        {
            bool dirty;
            lock (_lock) dirty = _dirty;
            if (dirty && DateTime.UtcNow >= _retryAtUtc) await DeployNowAsync(ct).ConfigureAwait(false);
        }
    }

    /// <summary>Ek politikaları hemen üretip yükler. Başarılıysa true.</summary>
    public async Task<bool> DeployNowAsync(CancellationToken ct = default)
    {
        if (!Enabled) return false;
        await _deployLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            List<ApprovedFile> files;
            bool archive;
            lock (_lock)
            {
                files = [.. _order];
                archive = _archiveDirty || files.Count - _state.ArchivedCount > RollThreshold;
                _dirty = false;
            }
            if (archive)
            {
                // Büyük politika: tüm onaylar. Başarılı olunca "yeni" politika boşalır.
                if (!await DeployOneAsync("archive", _state.SupplementalPolicyId, files, ct).ConfigureAwait(false)) return false;
                lock (_lock) _archiveDirty = false;
                _state = _state with { ArchivedCount = files.Count };
                SaveState();
            }
            var recent = files.Count > _state.ArchivedCount ? files.GetRange(_state.ArchivedCount, files.Count - _state.ArchivedCount) : [];
            if (!await DeployOneAsync("recent", _state.RecentPolicyId, recent, ct).ConfigureAwait(false)) return false;
            LastDeploy = DateTimeOffset.Now;
            LastError = null;
            _failures = 0;
            _retryAtUtc = default;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LastError = ex.Message;
            lock (_lock) _dirty = true;
            _warn?.Invoke($"App Control politikası yazılamadı: {ex.Message}");
            return false;
        }
        finally { _deployLock.Release(); }
    }

    private async Task<bool> DeployOneAsync(string name, string policyId, List<ApprovedFile> files, CancellationToken ct)
    {
        var xmlPath = Path.Combine(_dir, $"{name}.xml");
        // Aynı politikanın her yüklemesinde sürüm büyümeli; 2 sn içinde iki yükleme olursa son parça artırılır.
        var v = Version.Parse(AppControlPolicy.VersionFor(DateTimeOffset.Now));
        if (_lastVersion.TryGetValue(name, out var prev) && v <= prev)
            v = prev.Revision < ushort.MaxValue ? new Version(prev.Major, prev.Minor, prev.Build, prev.Revision + 1) : new Version(prev.Major, prev.Minor, prev.Build + 1, 0);
        _lastVersion[name] = v;
        var xml = AppControlPolicy.BuildSupplemental(Base!.BasePolicyId, policyId, v.ToString(), files);
        await File.WriteAllTextAsync(xmlPath, xml, ct).ConfigureAwait(false);
        var sw = Stopwatch.StartNew();
        var error = await _deployer.DeployAsync(xmlPath, Path.Combine(_dir, $"{name}.cip"), ct).ConfigureAwait(false);
        if (error is null) return true;
        // Yeniden dene, ama giderek seyrek (2, 4, 8 ... en çok 60 sn); aynı hatayı günlüğe bir kez yaz.
        _failures++;
        _retryAtUtc = DateTime.UtcNow + TimeSpan.FromSeconds(Math.Min(60, Math.Pow(2, Math.Min(_failures, 6))));
        if (error != LastError)
            _warn?.Invoke($"App Control politikası yüklenemedi ({name}, {files.Count} dosya, {sw.ElapsedMilliseconds} ms): {error}");
        LastError = error;
        lock (_lock) { _dirty = true; if (name == "archive") _archiveDirty = true; }
        return false;
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try { if (_loop is not null) await _loop.ConfigureAwait(false); } catch (OperationCanceledException) { }
        _cts.Dispose();
    }
}

/// <summary>
/// Gerçek yükleme: ConvertFrom-CIPolicy (Windows PowerShell'in ConfigCI modülü) ile ikili biçime çevirir,
/// CiTool --update-policy ile yeniden başlatmadan yükler (Windows 11 22H2+). CiTool yoksa (Windows 10 1903+)
/// dosyayı etkin politikalar klasörüne yazıp WMI ile yeniletir. Yönetici/SYSTEM yetkisi gerekir.
/// </summary>
public sealed class WindowsPolicyDeployer : IPolicyDeployer
{
    private static string Sys32 => Environment.GetFolderPath(Environment.SpecialFolder.System);

    public async Task<string?> DeployAsync(string xmlPath, string binaryPath, CancellationToken ct)
    {
        static string Q(string s) => "'" + s.Replace("'", "''") + "'";
        var convert = await RunAsync(Path.Combine(Sys32, @"WindowsPowerShell\v1.0\powershell.exe"),
            ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
             $"$ErrorActionPreference='Stop'; ConvertFrom-CIPolicy -XmlFilePath {Q(xmlPath)} -BinaryFilePath {Q(binaryPath)} | Out-Null"], ct)
            .ConfigureAwait(false);
        if (convert.Code != 0) return "Politika dönüştürülemedi: " + convert.Output.Trim();

        var ciTool = Path.Combine(Sys32, "CiTool.exe");
        if (!File.Exists(ciTool)) return DeployWithoutCiTool(xmlPath, binaryPath);
        var update = await RunAsync(ciTool, ["--update-policy", binaryPath, "-json"], ct).ConfigureAwait(false);
        var error = ParseCiToolResult(update.Code, update.Output);
        if (error is null || !RecoverableErrors.Any(error.Contains) || ReadPolicyId(xmlPath) is not { } id) return error;

        // Windows bazı durumlarda güncellemeyi içerikten bağımsız reddeder; politikayı kaldırıp yeniden kurmak düzeltir:
        //  - 0x80070032 "desteklenmiyor": bellekteki politika diskteki kopyasıyla uyuşmuyor (ör. güncelleme yarıda kesilmiş).
        //  - 0x800711C7: etkin politikanın sürümü bizimkinden yüksek (başka bir araçla kurulmuş ya da saat geri alınmış).
        // Arada geçen birkaç yüz milisaniyede yalnızca bu ek politikanın onayları geçerli değildir.
        var remove = await RunAsync(ciTool, ["--remove-policy", id, "-json"], ct).ConfigureAwait(false);
        if (ParseCiToolResult(remove.Code, remove.Output) is { } removeError && !removeError.Contains("0x80070002"))
            return $"{error}; kaldırıp yeniden kurma da başarısız: {removeError}";
        update = await RunAsync(ciTool, ["--update-policy", binaryPath, "-json"], ct).ConfigureAwait(false);
        return ParseCiToolResult(update.Code, update.Output) is { } again ? $"{error}; kaldırılıp yeniden kuruldu ama yine başarısız: {again}" : null;
    }

    private static readonly string[] RecoverableErrors = ["0x80070032", "0x800711C7"];

    /// <summary>
    /// Windows 10 (1903+) ve 22H2 öncesi Windows 11: CiTool yok. Microsoft'un belgelediği yol: ikili politika
    /// CodeIntegrity\CiPolicies\Active\{PolicyID}.cip olarak yazılır, Windows'a politikaları yeniden okuması
    /// WMI ile söylenir (PS_UpdateAndCompareCIPolicy.Update). Yenileme başarısız olsa bile dosya yerindedir ve
    /// bir sonraki açılışta etkinleşir.
    /// </summary>
    private static string? DeployWithoutCiTool(string xmlPath, string binaryPath)
    {
        if (ReadPolicyId(xmlPath) is not { } id) return "Politika kimliği okunamadı.";
        string target;
        try
        {
            target = ActivePolicyPath(id);
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            // Önce yanına yaz, sonra tek adımda değiştir: Windows yarım yazılmış bir politika dosyası görmesin.
            var temp = target + ".yeni";
            File.Copy(binaryPath, temp, overwrite: true);
            File.Move(temp, target, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return "Politika dosyası yazılamadı: " + ex.Message; }
        return RefreshPolicies(target);
    }

    /// <summary>Çoklu politika biçiminde etkin politika dosyasının yeri (kimlik süslü parantezli: "{...}").</summary>
    internal static string ActivePolicyPath(string policyId) =>
        Path.Combine(Sys32, "CodeIntegrity", "CiPolicies", "Active", policyId.Trim() + ".cip");

    /// <summary>Windows'a etkin politikaları yeniden okutur (CiTool olmayan sürümler). Başarıda null.</summary>
    private static string? RefreshPolicies(string policyFile)
    {
        try
        {
            using var cls = new System.Management.ManagementClass(@"root\Microsoft\Windows\CI", "PS_UpdateAndCompareCIPolicy", null);
            using var input = cls.GetMethodParameters("Update");
            input["FilePath"] = policyFile;
            using var output = cls.InvokeMethod("Update", input, null);
            var code = Convert.ToUInt32(output?["ReturnValue"] ?? 0u);
            return code == 0 ? null : $"Windows politikayı yenileyemedi (0x{code:X8}); bir sonraki yeniden başlatmada etkin olur.";
        }
        catch (Exception ex) when (ex is System.Management.ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException)
        {
            return $"Windows politikayı yenileyemedi ({ex.Message.Trim()}); bir sonraki yeniden başlatmada etkin olur.";
        }
    }

    /// <summary>Politika XML'indeki PolicyID ("{...}").</summary>
    internal static string? ReadPolicyId(string xmlPath)
    {
        try
        {
            var doc = System.Xml.Linq.XDocument.Load(xmlPath);
            return doc.Root?.Element(System.Xml.Linq.XName.Get("PolicyID", "urn:schemas-microsoft-com:sipolicy"))?.Value;
        }
        catch (Exception ex) when (ex is IOException or System.Xml.XmlException or UnauthorizedAccessException) { return null; }
    }

    /// <summary>CiTool -json çıktısındaki OperationResult 0 ise başarı (null), değilse açıklama.</summary>
    internal static string? ParseCiToolResult(int exitCode, string output)
    {
        try
        {
            var start = output.IndexOf('{');
            if (start >= 0)
            {
                using var doc = JsonDocument.Parse(output[start..]);
                if (doc.RootElement.TryGetProperty("OperationResult", out var r) && r.TryGetInt64(out var code))
                    return code == 0 ? null : $"CiTool hata kodu 0x{unchecked((uint)code):X8}";
            }
        }
        catch (JsonException) { }
        return exitCode == 0 ? null : $"CiTool çıkış kodu {exitCode}: {output.Trim()}";
    }

    private static async Task<(int Code, string Output)> RunAsync(string exe, string[] args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(exe) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false, CreateNoWindow = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new IOException($"{exe} başlatılamadı.");
        var outTask = p.StandardOutput.ReadToEndAsync(ct);
        var errTask = p.StandardError.ReadToEndAsync(ct);
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));
        try { await p.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
        catch (OperationCanceledException)
        {
            // Servis dururken de alt süreç öldürülür: yoksa politika dosyasını açık tutar ve servisin yeni
            // örneği aynı dosyaya yazamaz ("başka bir işlem tarafından kullanılıyor").
            try { p.Kill(true); } catch (InvalidOperationException) { }
            if (ct.IsCancellationRequested) throw;
            return (-1, $"{Path.GetFileName(exe)} 2 dakikada bitmedi.");
        }
        return (p.ExitCode, await outTask.ConfigureAwait(false) + await errTask.ConfigureAwait(false));
    }
}
