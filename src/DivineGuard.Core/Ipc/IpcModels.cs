using System.Text.Json;
using System.Text.Json.Serialization;

namespace DivineGuard.Core.Ipc;

/// <summary>Servis ile arayüz arasındaki komutlar.</summary>
public static class IpcCommands
{
    public const string Status = "status";
    /// <summary>DivineGuard'ın yeni sürümünü şimdi denetle ve varsa kur (yönetici).</summary>
    public const string AppUpdate = "app.update";
    public const string History = "history";
    public const string QuarantineList = "quarantine.list";
    public const string QuarantineRestore = "quarantine.restore"; // yönetici
    public const string QuarantineDelete = "quarantine.delete";
    public const string HandleThreat = "threat.handle";
    public const string ProtectionPause = "protection.pause";     // yönetici: dakika (0 = bilgisayar yeniden başlatılana kadar)
    public const string ProtectionResume = "protection.resume";   // herkes (korumayı açmak güvenlidir)
    public const string AllowAdd = "allow.add";                   // yönetici: dosyayı izin listesine ekler (yanlış alarm)
    public const string UpdateNow = "update.now";
    public const string SettingsGet = "settings.get";
    public const string SettingsSet = "settings.set";             // yönetici
    public const string ScanStart = "scan.start";                 // tarama servis içinde, isteyen kullanıcının yetkisiyle
    public const string ScanStatus = "scan.status";
    public const string ScanCancel = "scan.cancel";
    public const string SelfTest = "selftest";                    // derin tarama motorunu bellekteki EICAR ile sınar
}

/// <summary>Servis içinde süren bir taramanın durumu.</summary>
public sealed record ScanJobStatus(
    string Id,
    bool Done,
    bool Cancelled,
    long Scanned,
    long Skipped,
    long Errors,
    string? Current,
    double ElapsedSeconds,
    bool DeepScanActive,
    List<ScanResult> Threats);

public sealed record IpcRequest(string Command, Dictionary<string, string>? Args = null)
{
    public string? Arg(string name) => Args is not null && Args.TryGetValue(name, out var v) ? v : null;
}

public sealed record IpcResponse(bool Ok, string? Error = null, JsonElement? Data = null, bool AdminRequired = false)
{
    public static IpcResponse Success(object? data = null) =>
        new(true, Data: data is null ? null : JsonSerializer.SerializeToElement(data, IpcJson.Options));

    public static IpcResponse Fail(string error) => new(false, error);

    public static IpcResponse NeedsAdmin() =>
        new(false, "Bu işlem yönetici izni gerektirir. DivineGuard'ı yönetici olarak açın.", AdminRequired: true);

    public T? As<T>() => Data is { } d ? d.Deserialize<T>(IpcJson.Options) : default;
}

public static class IpcJson
{
    /// <summary>Kanal adı. DIVINEGUARD_PIPE ile değiştirilebilir (geliştirmede kurulu servisle çakışmasın diye).</summary>
    public static string PipeName => Environment.GetEnvironmentVariable("DIVINEGUARD_PIPE") is { Length: > 0 } p ? p : "DivineGuard.Service";

    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };
}

/// <summary>Servisin anlık durumu.</summary>
public sealed record ServiceStatus(
    DateTimeOffset Updated,
    DateTimeOffset StartedAt,
    string Version,
    bool RunningElevated,
    bool RealTimeActive,
    IReadOnlyList<string> WatchedFolders,
    long FilesScanned,
    string ProcessGuardMode,
    int Signatures,
    int Families,
    DateTimeOffset? LastSignatureUpdate,
    string? LastUpdateError,
    bool UpdateInProgress,
    string? UpdateProgress,
    bool HasAuthKey,
    int ThreatsSinceStart,
    int QuarantineCount,
    ThreatAction ThreatAction,
    string DeepState = "Disabled",        // DeepScanState adı: Disabled, NotInstalled, Downloading, Loading, Ready, Failed
    string? DeepDetail = null,
    long DeepSignatures = 0,
    uint DeepDbVersion = 0,
    DateTimeOffset? DeepDbTime = null,
    string DeepMode = "Light",
    int DeepRuleFiles = 0,
    string AppControlMode = "Kapalı",     // Kapalı, Audit (denetim), Enforce (engelleme)
    int AppControlApproved = 0,
    DateTimeOffset? AppControlLastDeploy = null,
    string? AppControlError = null,
    string DefenderText = "",
    string? DefenderError = null,
    DateTimeOffset? PausedUntil = null,     // koruma süreli duraklatıldıysa bitiş zamanı
    bool PausedUntilRestart = false,        // koruma bilgisayar yeniden başlatılana kadar duraklatıldı
    IReadOnlyList<Protection.UsbScanStatus>? UsbScans = null, // süren ve son 10 dakikada biten USB taramaları
    bool UsbScanActive = false,
    string AppUpdateText = "",              // otomatik güncelleme durumu
    int ActiveScans = 0,                    // sürmekte olan taramalar (elle başlatılan + USB); tepsi simgesi döner
    bool ManualUpdate = false,              // kullanıcının istediği veritabanı güncellemesi sürüyor (zamanlanmış olanlar sayılmaz)
    string? AppUpdateVersion = null,        // DivineGuard'ın bu sürümü indiriliyor/kuruluyor
    bool AppUpdateInstalling = false)       // kurulum başlamak üzere: arayüz birazdan kapanıp yeniden açılır
{
    public bool Paused => PausedUntilRestart || PausedUntil is not null;

    /// <summary>"15:42'ye kadar" / "yeniden başlatılana kadar".</summary>
    public string PauseText => PausedUntilRestart ? "bilgisayar yeniden başlatılana kadar" : PausedUntil is { } t ? $"{t.LocalDateTime:HH:mm}'e kadar" : "";

    public bool DeepReady => DeepState == "Ready";

    public bool Scanning => ActiveScans > 0;

    /// <summary>Kullanıcıya gösterilecek kısa derin tarama durumu.</summary>
    public string DeepText => DeepState switch
    {
        "Ready" => $"hazır · {DeepSignatures / 1000.0:N0} bin imza" + (DeepRuleFiles > 0 ? $" · {DeepRuleFiles} YARA kural seti" : ""),
        "Downloading" => "imzalar indiriliyor",
        "Loading" => "yükleniyor",
        "NotInstalled" => "kurulu değil",
        "Failed" => "hata",
        _ => "kapalı",
    };
}

/// <summary>Karantina öğesinin arayüze gönderilen hali (karartma anahtarı gönderilmez).</summary>
public sealed record QuarantineInfo(string Id, string OriginalPath, string ThreatName, long Length, DateTimeOffset QuarantinedAt);

/// <summary>Ayarların arayüze gösterilen hali. Auth-Key geri gönderilmez, sadece var olup olmadığı.</summary>
public sealed record SettingsView(
    bool RealTimeEnabled,
    bool ProcessGuardEnabled,
    ThreatAction ThreatAction,
    int UpdateIntervalMinutes,
    List<string> WatchedFolders,
    IReadOnlyList<string> DefaultWatchedFolders,
    bool HasAuthKey,
    string? NewAuthKey = null, // yeni anahtar: sadece settings.set'te, değiştirilecekse doldurulur
    bool DeepScanEnabled = true,
    DeepScan.DeepScanMode DeepScanMode = DeepScan.DeepScanMode.Light,
    List<string>? Exclusions = null,
    bool UsbScanEnabled = true,
    bool AutoUpdateEnabled = true);
