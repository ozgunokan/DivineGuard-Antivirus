using DivineGuard.Core.DeepScan;

namespace DivineGuard.Core.Engines;

/// <summary>
/// Tarayıcıya bağlanan derin tarama motoru: bayt imzaları, arşiv ve paketlenmiş program açma, sezgisel kurallar.
/// Motor hazır değilse (imzalar iniyor/yükleniyor) dosyayı engellemez; diğer motorların sonucu geçerli olur.
/// </summary>
public sealed class DeepEngine(Func<DeepScanEngine?> engine) : IScanEngine
{
    private long _errors;

    public const string EngineName = "Derin Tarama";
    public string Name => EngineName;
    public long Errors => Interlocked.Read(ref _errors);
    public string? LastError { get; private set; }

    /// <summary>Motor, resmî olmayan imzaların (YARA kuralları) adına ".UNOFFICIAL" ekler; kullanıcıya gösterilmez.</summary>
    internal static string CleanName(string name) =>
        name.EndsWith(".UNOFFICIAL", StringComparison.Ordinal) ? name[..^".UNOFFICIAL".Length] : name;

    public Detection? Inspect(ScanTarget target)
    {
        if (target.Content is not { CanSeek: true } content || engine() is not { } e) return null;
        var r = e.Scan(content);
        switch (r.Verdict)
        {
            case DeepVerdict.Infected:
                return new Detection(CleanName(r.ThreatName!), Name);
            case DeepVerdict.Error:
                Interlocked.Increment(ref _errors);
                LastError = r.Error;
                return null;
            default:
                return null;
        }
    }
}
