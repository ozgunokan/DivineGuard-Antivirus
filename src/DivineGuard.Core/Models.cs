namespace DivineGuard.Core;

public enum Verdict
{
    Clean,
    Infected,
    /// <summary>
    /// Yalnızca kaba sezgisel bir imza eşleşti ve dosya imzasız: zararlı olabilir ama meşru programlarda da sık görülür.
    /// Karantinaya alınmaz, süreç durdurulmaz; kaydedilir, App Control'e onaylanmaz (engelleme modunda çalışamaz).
    /// </summary>
    Suspicious,
    Skipped,
    Error,
}

/// <summary>Bir dosyanın tarama sonucu.</summary>
public sealed record ScanResult(
    string Path,
    Verdict Verdict,
    string? ThreatName = null,
    string? Engine = null,
    string? Sha256 = null,
    string? Message = null)
{
    public bool IsThreat => Verdict == Verdict.Infected;
    public bool IsSuspicious => Verdict == Verdict.Suspicious;
    /// <summary>Ekranda gösterilecek ad: şüpheliler "Şüpheli: ..." diye ayrılır.</summary>
    public string? DisplayName => IsSuspicious ? $"Şüpheli: {ThreatName}" : ThreatName;
}

/// <summary>Bir taramanın toplam özeti.</summary>
public sealed class ScanSummary
{
    private int _scanned, _infected, _suspicious, _skipped, _errors;

    public int Scanned => _scanned;
    public int Infected => _infected;
    public int Suspicious => _suspicious;
    public int Skipped => _skipped;
    public int Errors => _errors;
    public List<ScanResult> Threats { get; } = new();
    public TimeSpan Elapsed { get; internal set; }

    internal void Add(ScanResult r)
    {
        switch (r.Verdict)
        {
            case Verdict.Clean: Interlocked.Increment(ref _scanned); break;
            case Verdict.Infected:
                Interlocked.Increment(ref _scanned);
                Interlocked.Increment(ref _infected);
                lock (Threats) Threats.Add(r);
                break;
            case Verdict.Suspicious:
                Interlocked.Increment(ref _scanned);
                Interlocked.Increment(ref _suspicious);
                lock (Threats) Threats.Add(r);
                break;
            case Verdict.Skipped: Interlocked.Increment(ref _skipped); break;
            case Verdict.Error: Interlocked.Increment(ref _errors); break;
        }
    }
}
