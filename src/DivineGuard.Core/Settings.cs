using System.Text.Json;
using System.Text.Json.Serialization;

namespace DivineGuard.Core;

/// <summary>Kalıcı kullanıcı ayarları (settings.json).</summary>
public sealed class Settings
{
    /// <summary>abuse.ch Auth-Key (ücretsiz: https://auth.abuse.ch/). MalwareBazaar indirmeleri için gerekli.</summary>
    public string? AbuseChAuthKey { get; set; }

    /// <summary>
    /// İmza aynası adresi (https). Boş bırakılırsa (null) DivineGuard'ın kendi aynası, "" yazılırsa ayna kapalı:
    /// imzalar doğrudan abuse.ch ve ClamAV'dan iner. Ayna ulaşılamazsa ya da güncel değilse de doğrudan indirilir.
    /// </summary>
    public string? SignatureServer { get; set; }

    /// <summary>Kaç günde bir tam liste yeniden indirilsin (arada sadece son 48 saat çekilir).</summary>
    public int FullRefreshDays { get; set; } = 7;

    /// <summary>Servis imzaları kaç dakikada bir kontrol etsin.</summary>
    public int UpdateIntervalMinutes { get; set; } = 60;

    /// <summary>Yeni ve değişen dosyaları anında tara.</summary>
    public bool RealTimeEnabled { get; set; } = true;

    /// <summary>Başlayan her programın dosyasını tara; zararlıysa durdur.</summary>
    public bool ProcessGuardEnabled { get; set; } = true;

    /// <summary>Derin tarama motorunu çalıştır (hafif modda yaklaşık 650 MB, tam modda 1 GB bellek).</summary>
    public bool DeepScanEnabled { get; set; } = true;

    /// <summary>Hafif: güncel tehdit imzaları. Tam: eski zararlı arşivi de dahil.</summary>
    public DeepScan.DeepScanMode DeepScanMode { get; set; } = DeepScan.DeepScanMode.Light;

    /// <summary>
    /// DivineGuard çalışırken Microsoft Defender'ın gerçek zamanlı korumasını kapat (iki antivirüs aynı dosyayı taramasın).
    /// Servis durunca Defender geri açılır. Windows'ta Kurcalama Koruması kapalı olmalıdır.
    /// </summary>
    public bool DisableDefender { get; set; }

    /// <summary>İzlenecek klasörler. Boşsa varsayılanlar kullanılır (<see cref="DefaultWatchedFolders"/>).</summary>
    public List<string> WatchedFolders { get; set; } = [];

    /// <summary>
    /// Tarama dışında bırakılan klasörler ve dosyalar (tam yol). Bir klasör, altındaki her şeyi kapsar. Bu yollardaki
    /// dosyalar taranmaz, temiz sayılır ve App Control'e onaylanır. Yalnızca yönetici değiştirebilir.
    /// </summary>
    public List<string> Exclusions { get; set; } = [];

    /// <summary>USB bellek ya da USB disk takılınca bütün sürücüyü tara.</summary>
    public bool UsbScanEnabled { get; set; } = true;

    /// <summary>Yeni DivineGuard sürümlerini (imzası doğrulanarak) kendiliğinden indirip kur.</summary>
    public bool AutoUpdateEnabled { get; set; } = true;

    /// <summary>Tehdit bulununca ne yapılsın.</summary>
    public ThreatAction ThreatAction { get; set; } = ThreatAction.Quarantine;

    /// <summary>Bilgisayardaki tüm kullanıcı klasörleri, ProgramData ve Windows'un geçici klasörü.</summary>
    public static IReadOnlyList<string> DefaultWatchedFolders()
    {
        var list = new List<string>();
        if (UsersRoot() is { } users) list.Add(users);
        list.Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        var winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        list.Add(winTemp);
        return [.. list.Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>
    /// Kullanıcı profillerinin bulunduğu klasör (genellikle C:\Users). Servis SYSTEM olarak çalışır; onun profili
    /// C:\Windows\system32\config\systemprofile olduğundan "kendi profilinin üstü" yanlış sonuç verir.
    /// Bu yüzden Windows'un kaydettiği profil klasörü okunur.
    /// </summary>
    internal static string? UsersRoot()
    {
        try
        {
            if (Microsoft.Win32.Registry.GetValue(@"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
                    "ProfilesDirectory", null) is string dir && Directory.Exists(Environment.ExpandEnvironmentVariables(dir)))
                return Path.GetFullPath(Environment.ExpandEnvironmentVariables(dir));
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or IOException) { }
        // Yedek: Ortak kullanıcı klasörünün (C:\Users\Public) üstü.
        var pub = Environment.GetEnvironmentVariable("PUBLIC");
        return pub is null ? null : Path.GetDirectoryName(pub);
    }

    public IReadOnlyList<string> EffectiveWatchedFolders =>
        WatchedFolders.Count > 0 ? [.. WatchedFolders.Where(Directory.Exists)] : DefaultWatchedFolders();

    internal static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>Tek satırlık kayıtlar için (detections.jsonl).</summary>
    internal static readonly JsonSerializerOptions JsonLine = new(Json) { WriteIndented = false };

    /// <summary>Ortam değişkeni DIVINEGUARD_ABUSECH_KEY varsa dosyadaki anahtarın önüne geçer.</summary>
    public string? EffectiveAuthKey =>
        Environment.GetEnvironmentVariable("DIVINEGUARD_ABUSECH_KEY") is { Length: > 0 } env ? env : AbuseChAuthKey;

    /// <summary>
    /// Ayarları okur. Dosya yoksa, bozuksa veya okunamıyorsa varsayılanlar döner; varsayılanlar
    /// en güvenli seçeneklerdir (tüm korumalar açık, tehditler karantinaya). <paramref name="warn"/> sorunu bildirir.
    /// </summary>
    public static Settings Load(DivineGuardPaths paths, Action<string>? warn = null)
    {
        if (!File.Exists(paths.Settings)) return new Settings();
        try
        {
            return JsonSerializer.Deserialize<Settings>(File.ReadAllText(paths.Settings), Json) ?? new Settings();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            warn?.Invoke($"Ayarlar okunamadı, güvenli varsayılanlar kullanılıyor: {ex.Message}");
            return new Settings();
        }
    }

    public void Save(DivineGuardPaths paths)
    {
        Directory.CreateDirectory(paths.Root);
        var tmp = paths.Settings + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Json));
        File.Move(tmp, paths.Settings, overwrite: true);
    }
}
