using System.Diagnostics;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;

namespace DivineGuard.Core.Updates;

/// <summary>
/// DivineGuard'ın kendisini günceller: GitHub'daki son sürüme bakar, kurulum dosyasını indirir, sürüm imzasını
/// (DivineGuard'ın içine gömülü açık anahtarla) doğrular ve sessiz güncelleme modunda çalıştırır. İmzası tutmayan,
/// daha eski ya da aynı sürüm olan dosya çalıştırılmaz.
/// </summary>
public sealed class AppUpdater : IAsyncDisposable
{
    public const string Repository = "ozgunokan/DivineGuard-Antivirus";

    /// <summary>
    /// Sürüm imzası açık anahtarı (ECDSA P-256). Gizli anahtar GitHub'da UPDATE_SIGNING_KEY sırrı olarak durur; sürüm
    /// iş akışı kurulum dosyasını onunla imzalar (DivineGuard-Kurulum-x.exe.sig).
    /// </summary>
    internal const string PublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqDAwCuKA8IRoxIaI41R0Rv+Hj5Un
        8tZHTuavrwTvYXSMvhOofgJSHpdtKZc0JFjagVLgtTnqj9UsKVqoLij/9w==
        -----END PUBLIC KEY-----
        """;

    private static readonly TimeSpan CheckInterval = TimeSpan.FromHours(6);
    private static readonly TimeSpan FirstCheckDelay = TimeSpan.FromMinutes(10);
    private const long MaxSetupBytes = 100L * 1024 * 1024;

    private readonly string _dir;
    private readonly Version _current;
    private readonly Func<bool> _enabled;
    private readonly Action<string> _log;
    private readonly HttpClient _http;
    private readonly string _publicKeyPem;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _lock = new(1, 1);
    private Task? _loop;

    public AppUpdater(DivineGuardPaths paths, string currentVersion, Func<bool> enabled, Action<string> log,
        HttpMessageHandler? handler = null, string publicKeyPem = PublicKeyPem)
    {
        _publicKeyPem = publicKeyPem;
        _dir = Path.Combine(paths.Root, "updates");
        _current = ParseVersion(currentVersion) ?? new Version(0, 0, 0);
        _enabled = enabled;
        _log = log;
        _http = handler is null ? new HttpClient() : new HttpClient(handler);
        _http.Timeout = TimeSpan.FromMinutes(10);
        _http.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("DivineGuard-Updater", _current.ToString()));
    }

    public DateTimeOffset? LastCheck { get; private set; }
    public string? LastError { get; private set; }
    public string? Latest { get; private set; }

    /// <summary>Şu an indirilen/kurulan sürüm (arayüz simgesi ve bildirim için); yoksa null.</summary>
    public string? BusyVersion { get; private set; }
    /// <summary>true: kurulum başlamak üzere (servis ve arayüz birazdan kapanıp yeniden açılacak); false: indiriliyor.</summary>
    public bool Installing { get; private set; }

    /// <summary>Kurulumu başlatmadan önce arayüzün "güncelleniyor" bildirimini gösterebilmesi için beklenen süre.</summary>
    public TimeSpan AnnounceDelay { get; init; } = TimeSpan.FromSeconds(8);

    /// <summary>Kurulum dosyasını çalıştırır (testlerde yerine sahte bir başlatıcı konur).</summary>
    public Action<string> Launch { get; init; } = exe =>
        Process.Start(new ProcessStartInfo(exe, "--guncelle") { UseShellExecute = false, CreateNoWindow = true })?.Dispose();

    public string StatusText =>
        LastError is { } e ? "hata: " + e
        : Latest is { } l && ParseVersion(l) > _current ? $"{l} kuruluyor"
        : LastCheck is { } t ? $"güncel · son kontrol {t.LocalDateTime:dd.MM HH:mm}"
        : _enabled() ? "henüz kontrol edilmedi" : "kapalı";

    public void Start() => _loop ??= Task.Run(LoopAsync);

    private async Task LoopAsync()
    {
        try
        {
            await Task.Delay(FirstCheckDelay, _cts.Token).ConfigureAwait(false);
            while (!_cts.IsCancellationRequested)
            {
                if (_enabled()) await CheckAsync(_cts.Token).ConfigureAwait(false);
                await Task.Delay(CheckInterval, _cts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { }
    }

    /// <summary>Yeni sürüm varsa indirip kurar. Dönüş: kullanıcıya gösterilecek sonuç.</summary>
    public async Task<string> CheckAsync(CancellationToken ct)
    {
        if (!await _lock.WaitAsync(0, ct).ConfigureAwait(false)) return "Güncelleme denetimi zaten sürüyor.";
        try
        {
            var r = await CheckCoreAsync(ct).ConfigureAwait(false);
            LastError = null;
            return r;
        }
        catch (Exception ex) when (ex is HttpRequestException or IOException or JsonException or InvalidDataException
                                       or CryptographicException or UnauthorizedAccessException or TaskCanceledException
                                       or System.ComponentModel.Win32Exception)
        {
            if (ex is TaskCanceledException && ct.IsCancellationRequested) throw;
            Reset();
            LastError = ex.Message;
            _log("DivineGuard güncellemesi başarısız: " + ex.Message);
            return "Güncelleme başarısız: " + ex.Message;
        }
        finally
        {
            LastCheck = DateTimeOffset.Now;
            if (!Installing) BusyVersion = null;
            _lock.Release();
        }
    }

    private void Reset()
    {
        BusyVersion = null;
        Installing = false;
    }

    private async Task<string> CheckCoreAsync(CancellationToken ct)
    {
        using var doc = JsonDocument.Parse(await _http.GetStringAsync($"https://api.github.com/repos/{Repository}/releases/latest", ct).ConfigureAwait(false));
        var tag = doc.RootElement.GetProperty("tag_name").GetString() ?? "";
        var latest = ParseVersion(tag) ?? throw new InvalidDataException($"Sürüm etiketi anlaşılamadı: {tag}");
        Latest = latest.ToString(3);
        if (latest <= _current) return $"DivineGuard güncel ({_current.ToString(3)}).";

        var name = $"DivineGuard-Kurulum-{Latest}.exe";
        string? exeUrl = null, sigUrl = null;
        foreach (var a in doc.RootElement.GetProperty("assets").EnumerateArray())
        {
            var n = a.GetProperty("name").GetString();
            var url = a.GetProperty("browser_download_url").GetString();
            if (n == name) exeUrl = url;
            else if (n == name + ".sig") sigUrl = url;
        }
        if (exeUrl is null) throw new InvalidDataException($"{Latest} sürümünde {name} yok.");
        if (sigUrl is null) throw new InvalidDataException($"{Latest} sürümü imzasız (.sig yok); güvenlik için kurulmadı.");
        foreach (var u in new[] { exeUrl, sigUrl })
            if (!u.StartsWith($"https://github.com/{Repository}/releases/download/", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Beklenmeyen indirme adresi: " + u);

        Directory.CreateDirectory(_dir);
        foreach (var old in Directory.EnumerateFiles(_dir, "DivineGuard-Kurulum-*"))
            try { File.Delete(old); } catch (IOException) { } // çalışıyor olabilir
        var exe = Path.Combine(_dir, name);
        var tmp = exe + ".indiriliyor";
        _log($"DivineGuard {Latest} indiriliyor (kurulu: {_current.ToString(3)}).");
        BusyVersion = Latest;
        await DownloadAsync(exeUrl, tmp, ct).ConfigureAwait(false);
        var sig = await _http.GetByteArrayAsync(sigUrl, ct).ConfigureAwait(false);

        // Doğrulama dosya kilitliyken yapılır: imzalanmış bayt ile çalıştırılan bayt aynı olsun.
        await using (var fs = new FileStream(tmp, FileMode.Open, FileAccess.Read, FileShare.Read))
            if (!VerifySignature(fs, sig, _publicKeyPem))
                throw new CryptographicException($"{name} imzası doğrulanamadı; dosya çalıştırılmadı.");
        var fileVersion = ParseVersion(FileVersionInfo.GetVersionInfo(tmp).ProductVersion ?? "");
        if (fileVersion != latest)
            throw new InvalidDataException($"Kurulum dosyasının sürümü ({fileVersion}) etiketle ({Latest}) uyuşmuyor.");
        File.Move(tmp, exe, overwrite: true);

        _log($"DivineGuard {Latest} imzası doğrulandı; kuruluyor. Servis kısa süre yeniden başlayacak.");
        Installing = true;
        await Task.Delay(AnnounceDelay, ct).ConfigureAwait(false); // arayüz 2 sn'de bir sorar: bildirimi göstersin
        Launch(exe);
        return $"DivineGuard {Latest} kuruluyor; servis birkaç dakika içinde yeniden başlar.";
    }

    private async Task DownloadAsync(string url, string path, CancellationToken ct)
    {
        using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        resp.EnsureSuccessStatusCode();
        if (resp.Content.Headers.ContentLength > MaxSetupBytes) throw new InvalidDataException("Kurulum dosyası beklenenden büyük.");
        await using var src = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        await using var dst = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None);
        var buf = new byte[81920];
        long total = 0;
        int n;
        while ((n = await src.ReadAsync(buf, ct).ConfigureAwait(false)) > 0)
        {
            total += n;
            if (total > MaxSetupBytes) throw new InvalidDataException("Kurulum dosyası beklenenden büyük.");
            await dst.WriteAsync(buf.AsMemory(0, n), ct).ConfigureAwait(false);
        }
    }

    /// <summary>ECDSA P-256 / SHA-256 imzası (IEEE P1363, 64 bayt) gömülü açık anahtarla doğru mu.</summary>
    public static bool VerifySignature(Stream data, byte[] signature, string publicKeyPem = PublicKeyPem)
    {
        using var key = ECDsa.Create();
        key.ImportFromPem(publicKeyPem);
        return key.VerifyData(data, signature, HashAlgorithmName.SHA256);
    }

    internal static Version? ParseVersion(string s)
    {
        s = s.Trim().TrimStart('v', 'V').Split('+', '-')[0];
        return Version.TryParse(s, out var v) ? new Version(v.Major, v.Minor, Math.Max(0, v.Build)) : null;
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        if (_loop is not null) try { await _loop.ConfigureAwait(false); } catch (OperationCanceledException) { }
        _http.Dispose();
        _cts.Dispose();
    }
}
