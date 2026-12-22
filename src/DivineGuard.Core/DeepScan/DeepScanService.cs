using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace DivineGuard.Core.DeepScan;

public enum DeepScanState { Disabled, NotInstalled, Downloading, Loading, Ready, Failed }

/// <summary>
/// Derin tarama motorunu servis içinde yönetir: ilk açılışta imzaları indirir, belleğe yükler, 4 saatte bir
/// günceller ve imzalar değiştiyse yeniden yükler. Ayrı bir arka plan programı veya ağ portu yoktur; yalnızca
/// güncelleme sırasında birkaç saniyeliğine gizli bir güncelleyici çalışır.
/// </summary>
public sealed class DeepScanService : IAsyncDisposable
{
    /// <summary>Kurulum betiği güncelleyiciyi bu adla kopyalar. Geliştirmede paketin özgün adı da kabul edilir.</summary>
    public static readonly string[] UpdaterNames = ["dgupdate.exe", "freshclam.exe"];
    private static readonly TimeSpan UpdateInterval = TimeSpan.FromHours(4);

    private readonly string _installDir;
    private readonly string _dataDir;
    private readonly IReadOnlyList<string> _ruleDirs;
    private readonly Action<string> _log;
    private readonly SemaphoreSlim _loadLock = new(1, 1);
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private DeepScanEngine? _engine;
    private volatile bool _ready;
    private string _loadedStamp = "";
    private DeepScanMode _mode;
    private readonly string? _mirror;

    /// <summary>Aynadan inen günlük veritabanı bundan eskiyse ayna güncel sayılmaz (ClamAV günde birkaç kez yayınlar).</summary>
    internal static readonly TimeSpan MirrorMaxAge = TimeSpan.FromHours(36);

    /// <param name="ruleDirs">YARA kural klasörleri (hazır kurallar ve kullanıcının kendi kuralları). Yalnızca
    /// yöneticilerin yazabildiği klasörler olmalı: kural eklemek, istenen dosyayı karantinaya aldırmak demektir.</param>
    /// <param name="mirror">İmza aynası adresi (<see cref="Updates.SignatureMirror"/>); null: doğrudan ClamAV.</param>
    public DeepScanService(string installDir, string dataDir, DeepScanMode mode, Action<string> log, IReadOnlyList<string>? ruleDirs = null,
        string? mirror = null)
    {
        _mirror = mirror;
        _installDir = installDir;
        _dataDir = dataDir;
        _ruleDirs = ruleDirs ?? [];
        _mode = mode;
        _log = log;
    }

    public DeepScanState State { get; private set; } = DeepScanState.Disabled;
    public string? Detail { get; private set; }
    public DeepScanMode Mode => _mode;
    public uint Signatures => _engine?.SignatureCount ?? 0;
    /// <summary>Yüklü YARA kural dosyası sayısı.</summary>
    public int RuleFiles => _engine?.RuleFileCount ?? 0;
    public uint DatabaseVersion => _engine?.DatabaseVersion ?? 0;
    public DateTimeOffset? DatabaseTime => _engine?.DatabaseTime;
    public DateTimeOffset? LastUpdateCheck { get; private set; }

    /// <summary>Hazırsa motor, değilse null. Tarayıcı bunu her dosyada sorar.</summary>
    public DeepScanEngine? Engine => _ready ? _engine : null;

    public event Action? StateChanged;

    public string DatabaseDir => Path.Combine(_dataDir, "db");
    public string TempDir => Path.Combine(_dataDir, "tmp");
    public string UpdateConf => Path.Combine(_dataDir, "update.conf");
    /// <summary>Ayna kullanılamazsa: doğrudan ClamAV sunucuları.</summary>
    public string DirectUpdateConf => Path.Combine(_dataDir, "update-direct.conf");
    private string? UpdaterExe => UpdaterNames.Select(n => Path.Combine(_installDir, n)).FirstOrDefault(File.Exists);

    public void Start()
    {
        if (_loop is not null) return;
        _cts = new CancellationTokenSource();
        _loop = Task.Run(() => RunAsync(_cts.Token));
    }

    /// <summary>Hafif/Tam modunu değiştirir; motor hazırsa imzalar yeni moda göre yeniden yüklenir.</summary>
    public async Task SetModeAsync(DeepScanMode mode)
    {
        if (mode == _mode) return;
        _mode = mode;
        if (_engine is not null) await LoadAsync("mod değişti");
    }

    private void Set(DeepScanState state, string? detail = null)
    {
        bool changed = State != state;
        State = state;
        Detail = detail;
        _ready = state == DeepScanState.Ready;
        if (changed) StateChanged?.Invoke();
    }

    private async Task RunAsync(CancellationToken ct)
    {
        if (!File.Exists(Path.Combine(_installDir, "libclamav.dll")) || UpdaterExe is null)
        {
            Set(DeepScanState.NotInstalled, "Derin tarama motoru kurulu değil: " + _installDir);
            return;
        }
        try
        {
            Directory.CreateDirectory(DatabaseDir);
            CreatePrivateDirectory(TempDir);
            var log = Path.Combine(_dataDir, "update.log");
            File.WriteAllText(UpdateConf, BuildUpdateConf(DatabaseDir, log, _mirror is null ? null : Updates.SignatureMirror.ClamAvUrl(_mirror)), new UTF8Encoding(false));
            File.WriteAllText(DirectUpdateConf, BuildUpdateConf(DatabaseDir, log), new UTF8Encoding(false));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Set(DeepScanState.Failed, "Motor klasörü hazırlanamadı: " + ex.Message);
            return;
        }

        var nextUpdate = DateTimeOffset.MinValue;
        int failures = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (DeepScanEngine.DatabaseFiles(DatabaseDir, DeepScanMode.Light).Count == 0)
                {
                    Set(DeepScanState.Downloading, "Derin tarama imzaları indiriliyor...");
                    var err = await UpdateDatabaseAsync(ct);
                    nextUpdate = DateTimeOffset.Now + UpdateInterval;
                    if (DeepScanEngine.DatabaseFiles(DatabaseDir, DeepScanMode.Light).Count == 0)
                        throw new InvalidOperationException("İmzalar indirilemedi: " + err);
                }

                if (_engine is null) { await LoadAsync("ilk yükleme"); failures = 0; }

                if (DateTimeOffset.Now >= nextUpdate)
                {
                    nextUpdate = DateTimeOffset.Now + UpdateInterval;
                    var err = await UpdateDatabaseAsync(ct);
                    if (err is not null)
                    {
                        // Geçici hatalarda (sunucu yoğun; eski veritabanı dosyası kısa süre kilitli, ör. kurulum sırasında
                        // Defender açılıp kapanırken onu tarıyor) 4 saat beklemek yerine 20 dakika sonra tekrar dene.
                        nextUpdate = DateTimeOffset.Now + TimeSpan.FromMinutes(20);
                        _log("Derin tarama imza güncellemesi başarısız (20 dk sonra tekrar denenecek): " + err);
                    }
                }
                // Yeni imzalar indiyse ya da kural klasörüne dosya eklenip çıkarıldıysa yeniden yükle.
                if (Stamp() != _loadedStamp) await LoadAsync("imzalar veya kurallar değişti");

                await Task.Delay(TimeSpan.FromMinutes(5), ct);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                failures++;
                var wait = TimeSpan.FromSeconds(Math.Min(3600, 30 * Math.Pow(2, Math.Min(failures, 7))));
                if (_engine is null) Set(DeepScanState.Failed, ex.Message);
                _log($"Derin tarama motoru hatası: {ex.Message} — {wait.TotalMinutes:0} dk sonra tekrar denenecek.");
                try { await Task.Delay(wait, ct); } catch (OperationCanceledException) { break; }
            }
        }
    }

    private async Task LoadAsync(string reason)
    {
        await _loadLock.WaitAsync();
        try
        {
            bool first = _engine is null;
            if (first) Set(DeepScanState.Loading, "İmzalar belleğe yükleniyor...");
            var engine = _engine ?? new DeepScanEngine(_installDir);
            var stamp = Stamp();
            var rules = DeepScanEngine.RuleFiles(_ruleDirs);
            await Task.Run(() => engine.Load(DatabaseDir, _mode, TempDir, rules));
            _engine = engine;
            _loadedStamp = stamp;
            Set(DeepScanState.Ready);
            _log($"Derin tarama hazır ({reason}): {engine.SignatureCount:N0} imza, veritabanı {engine.DatabaseVersion}, " +
                 $"{(_mode == DeepScanMode.Light ? "hafif" : "tam")} mod, {engine.RuleFileCount} YARA kural dosyası, {engine.LoadTime.TotalSeconds:0.0} sn");
            if (engine.SkippedRuleFiles.Count > 0)
                _log($"{engine.SkippedRuleFiles.Count} YARA kural dosyası yüklenemedi (desteklenmeyen modül veya hata): " +
                     string.Join("; ", engine.SkippedRuleFiles.Take(10)) + (engine.SkippedRuleFiles.Count > 10 ? " ..." : ""));
        }
        catch
        {
            // Yükleme yarıda kaldıysa motor boştur: hazır değil say.
            if (_engine is { IsLoaded: false }) { _engine.Dispose(); _engine = null; }
            throw;
        }
        finally { _loadLock.Release(); }
    }

    /// <summary>İmza ve kural dosyalarının adı ve değişme zamanı: biri eklenir, silinir ya da değişirse farklı olur.</summary>
    private string Stamp() => string.Join("|",
        DeepScanEngine.DatabaseFiles(DatabaseDir, DeepScanMode.Full).Concat(DeepScanEngine.RuleFiles(_ruleDirs))
            .Select(f => $"{f}:{File.GetLastWriteTimeUtc(f).Ticks}"));

    /// <param name="mirrorUrl">Verilirse imzalar bu adresten (PrivateMirror) iner; dosyalar yine Cisco imzalıdır.</param>
    internal static string BuildUpdateConf(string dbDir, string logFile, string? mirrorUrl = null) => $"""
        # DivineGuard tarafından oluşturuldu; her açılışta yeniden yazılır.
        DatabaseDirectory {dbDir}
        UpdateLogFile {logFile}
        LogFileMaxSize 5M
        LogTime yes
        {(mirrorUrl is null ? "DatabaseMirror database.clamav.net" : "PrivateMirror " + mirrorUrl)}
        ConnectTimeout 30
        ReceiveTimeout 0

        """;

    /// <summary>
    /// İmzaları günceller: önce aynadan, ayna hata verirse ya da oradaki günlük veritabanı eskiyse doğrudan ClamAV'dan.
    /// Başarılıysa null, değilse hata metni.
    /// </summary>
    private async Task<string?> UpdateDatabaseAsync(CancellationToken ct)
    {
        if (_mirror is null) return await RunUpdaterAsync(UpdateConf, ct);
        var err = await RunUpdaterAsync(UpdateConf, ct);
        var built = DailyBuildTime(DatabaseDir);
        if (err is null && built is { } b && DateTimeOffset.UtcNow - b < MirrorMaxAge) return null;
        _log(err is not null
            ? $"Derin tarama imzaları aynadan alınamadı ({err}); doğrudan ClamAV'dan indiriliyor."
            : $"Aynadaki derin tarama imzaları eski ({built?.ToLocalTime():dd.MM HH:mm}); doğrudan ClamAV'dan indiriliyor.");
        return await RunUpdaterAsync(DirectUpdateConf, ct);
    }

    /// <summary>
    /// Günlük veritabanının (daily.cvd/.cld) yayınlanma zamanı. Dosyanın 512 baytlık başlığı
    /// "ClamAV-VDB:tarih:sürüm:imza:...:yapılış zamanı (Unix)" biçimindedir. Okunamazsa null.
    /// </summary>
    internal static DateTimeOffset? DailyBuildTime(string dbDir)
    {
        DateTimeOffset? best = null;
        foreach (var name in new[] { "daily.cld", "daily.cvd" })
        {
            var f = Path.Combine(dbDir, name);
            try
            {
                if (!File.Exists(f)) continue;
                var head = new byte[512];
                using (var fs = new FileStream(f, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                    if (fs.ReadAtLeast(head, head.Length, throwOnEndOfStream: false) < head.Length) continue;
                var parts = Encoding.ASCII.GetString(head).TrimEnd('\0', ' ').Split(':');
                if (parts.Length > 8 && parts[0] == "ClamAV-VDB" && long.TryParse(parts[8].Trim(), out var unix))
                {
                    var t = DateTimeOffset.FromUnixTimeSeconds(unix);
                    if (best is null || t > best) best = t;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentOutOfRangeException) { }
        }
        return best;
    }

    /// <summary>Güncelleyiciyi gizli çalıştırır. Başarılıysa null, değilse hata metni.</summary>
    private async Task<string?> RunUpdaterAsync(string conf, CancellationToken ct)
    {
        LastUpdateCheck = DateTimeOffset.Now;
        var psi = new ProcessStartInfo(UpdaterExe!, $"--config-file=\"{conf}\"")
        {
            WorkingDirectory = _installDir,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(psi) ?? throw new InvalidOperationException("Güncelleyici başlatılamadı.");
        var lines = new List<string>();
        p.OutputDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) lock (lines) lines.Add(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) lock (lines) lines.Add(e.Data); };
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(60));
        try { await p.WaitForExitAsync(timeout.Token); }
        catch (OperationCanceledException)
        {
            try { p.Kill(true); } catch (InvalidOperationException) { }
            if (ct.IsCancellationRequested) throw;
            return "güncelleme 60 dakikada bitmedi";
        }
        if (p.ExitCode is 0 or 1) return null; // 0 = güncellendi, 1 = zaten güncel
        lock (lines)
        {
            var last = lines.LastOrDefault(l => l.Contains("ERROR", StringComparison.OrdinalIgnoreCase) || l.Contains("WARNING", StringComparison.OrdinalIgnoreCase))
                       ?? lines.LastOrDefault();
            return $"çıkış kodu {p.ExitCode}: {last}";
        }
    }

    /// <summary>
    /// Arşivlerin açıldığı geçici klasör: başka kullanıcıların dosyalarının içeriği buraya çıkabilir, bu yüzden
    /// servis sistem yetkisiyle çalışıyorsa yalnızca SYSTEM ve Yöneticiler erişebilir.
    /// </summary>
    private static void CreatePrivateDirectory(string path)
    {
        var dir = Directory.CreateDirectory(path);
        using var me = WindowsIdentity.GetCurrent();
        if (!me.IsSystem) return;
        var sec = new DirectorySecurity();
        sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        dir.SetAccessControl(sec);
    }

    public async ValueTask DisposeAsync()
    {
        _cts?.Cancel();
        if (_loop is not null)
        {
            try { await _loop; } catch (OperationCanceledException) { }
        }
        await _loadLock.WaitAsync();
        try
        {
            _ready = false;
            _engine?.Dispose();
            _engine = null;
        }
        finally { _loadLock.Release(); }
        Set(DeepScanState.Disabled);
        _cts?.Dispose();
    }
}
