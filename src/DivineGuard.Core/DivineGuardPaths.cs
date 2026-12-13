namespace DivineGuard.Core;

/// <summary>
/// DivineGuard'ın veri klasörleri. Varsayılan: %ProgramData%\DivineGuard.
/// DIVINEGUARD_DATA ortam değişkeniyle değiştirilebilir (testler için).
/// </summary>
public sealed class DivineGuardPaths
{
    public DivineGuardPaths(string? root = null)
    {
        Root = root
            ?? Environment.GetEnvironmentVariable("DIVINEGUARD_DATA")
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DivineGuard");
    }

    public string Root { get; }
    public string SignaturesDir => Path.Combine(Root, "signatures");
    public string QuarantineDir => Path.Combine(Root, "quarantine");
    public string LogsDir => Path.Combine(Root, "logs");

    /// <summary>MalwareBazaar'dan gelen toplu SHA-256 listesi (ikili).</summary>
    public string BulkHashDb => Path.Combine(SignaturesDir, "malwarebazaar.dgh");
    /// <summary>Kullanıcının kendi eklediği "sha256 isim" satırları.</summary>
    public string CustomHashList => Path.Combine(SignaturesDir, "custom.txt");
    public string Manifest => Path.Combine(SignaturesDir, "manifest.json");
    /// <summary>Kullanıcının güvenli dediği dosyaların hash'leri.</summary>
    public string AllowList => Path.Combine(SignaturesDir, "allowed.txt");
    public string Settings => Path.Combine(Root, "settings.json");
    /// <summary>Derin tarama motorunun imzaları (db), geçici klasörü (tmp) ve güncelleme günlüğü.</summary>
    public string EngineDataDir => Path.Combine(Root, "engine");
    /// <summary>Kullanıcının kendi YARA kuralları (.yar/.yara). Yalnızca yöneticiler yazabilir.</summary>
    public string RulesDir => Path.Combine(Root, "rules");
    /// <summary>Windows App Control: temel politika bilgisi, onaylı programlar listesi ve üretilen ek politika.</summary>
    public string AppControlDir => Path.Combine(Root, "appcontrol");

    /// <summary>
    /// Derin tarama motorunun kütüphaneleri. Varsayılan: %ProgramFiles%\DivineGuard\engine.
    /// DIVINEGUARD_ENGINE ortam değişkeniyle değiştirilebilir (testler için).
    /// </summary>
    public static string EngineInstallDir =>
        Environment.GetEnvironmentVariable("DIVINEGUARD_ENGINE")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "DivineGuard", "engine");

    /// <summary>Kurulumla gelen hazır YARA kuralları (motor klasörünün içinde).</summary>
    public static string BundledRulesDir(string engineInstallDir) => Path.Combine(engineInstallDir, "rules");

    public void EnsureCreated()
    {
        Directory.CreateDirectory(SignaturesDir);
        Directory.CreateDirectory(QuarantineDir);
        Directory.CreateDirectory(LogsDir);
    }
}
