namespace DivineGuard.Core;

/// <summary>
/// Güncel <see cref="Scanner"/> örneğini tutar. İmzalar güncellenince <see cref="Reload"/> yeni bir tarayıcı
/// kurar; o an süren taramalar eski tarayıcıyla bitip yenisine geçer (kilitlenme olmaz).
/// </summary>
public sealed class ScannerHolder
{
    private readonly Func<Scanner> _factory;
    private volatile Scanner _current;

    public ScannerHolder(Func<Scanner> factory)
    {
        _factory = factory;
        _current = Wire(factory());
    }

    /// <summary>Güncel tarayıcının bitirdiği her dosya taraması (yeniden yüklemelerde de korunur).</summary>
    public event Action<ScanResult>? Scanned;

    private Scanner Wire(Scanner s)
    {
        s.Scanned = r => Scanned?.Invoke(r);
        return s;
    }

    public ScannerHolder(DivineGuardPaths paths) : this(() => ScannerFactory.Create(paths)) { }

    public Scanner Current => _current;

    public void Reload() => _current = Wire(_factory());
}
