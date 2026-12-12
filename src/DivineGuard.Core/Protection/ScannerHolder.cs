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
        _current = factory();
    }

    public ScannerHolder(DivineGuardPaths paths) : this(() => ScannerFactory.Create(paths)) { }

    public Scanner Current => _current;

    public void Reload() => _current = _factory();
}
