using DivineGuard.Core.Signatures;

namespace DivineGuard.Core.Engines;

/// <summary>Bir motorun dosya hakkında bildiği her şey: yol, boyut, SHA-256 ve ilk baytlar.</summary>
public sealed class ScanTarget
{
    public required string Path { get; init; }
    public required long Length { get; init; }
    public required Hash256 Sha256 { get; init; }
    /// <summary>Dosyanın ilk <see cref="Scanner.HeadSize"/> baytı.</summary>
    public required ReadOnlyMemory<byte> Head { get; init; }
    /// <summary>
    /// Dosyanın tam içeriği (konumu değiştirilebilir akış), içeriğin tamamına bakan motorlar için.
    /// Motor kullanmadan önce <c>Position = 0</c> yapmalı ve akışı kapatmamalıdır. Konumlanamayan akışlarda null.
    /// </summary>
    public Stream? Content { get; init; }
}

public sealed record Detection(string ThreatName, string Engine);

public interface IScanEngine
{
    string Name { get; }
    /// <summary>Tehdit bulursa bir <see cref="Detection"/>, yoksa null döner.</summary>
    Detection? Inspect(ScanTarget target);
}
