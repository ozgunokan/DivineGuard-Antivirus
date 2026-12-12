namespace DivineGuard.Core;

public enum Verdict
{
    Clean,
    Infected,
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
}

/// <summary>Bir taramanın toplam özeti.</summary>
public sealed class ScanSummary
{
    private int _scanned, _infected, _skipped, _errors;

    public int Scanned => _scanned;
    public int Infected => _infected;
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
            case Verdict.Skipped: Interlocked.Increment(ref _skipped); break;
            case Verdict.Error: Interlocked.Increment(ref _errors); break;
        }
    }
}
