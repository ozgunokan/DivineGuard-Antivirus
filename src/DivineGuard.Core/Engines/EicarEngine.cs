namespace DivineGuard.Core.Engines;

/// <summary>
/// EICAR standart test dosyasını tanır. Bu dosya zararsızdır; tüm antivirüsler onu
/// "virüs" olarak algılar, böylece gerçek zararlı kullanmadan test yapılabilir.
/// Kural (EICAR spesifikasyonu): dosya 68 baytlık test dizesiyle başlar, ardından yalnızca
/// boşluk karakterleri gelebilir, toplam boyut en fazla 128 bayttır.
/// </summary>
public sealed class EicarEngine : IScanEngine
{
    public const string ThreatName = "EICAR-Test-File";

    // Test dizesi, DivineGuard'ın kendi dosyalarının başka antivirüslerce yanlışlıkla
    // işaretlenmemesi için 0xA5 ile XOR'lanmış olarak saklanır.
    private static readonly byte[] Obfuscated =
    [
        0xFD, 0x90, 0xEA, 0x84, 0xF5, 0x80, 0xE5, 0xE4, 0xF5, 0xFE, 0x91, 0xF9, 0xF5, 0xFF, 0xFD, 0x90,
        0x91, 0x8D, 0xF5, 0xFB, 0x8C, 0x92, 0xE6, 0xE6, 0x8C, 0x92, 0xD8, 0x81, 0xE0, 0xEC, 0xE6, 0xE4,
        0xF7, 0x88, 0xF6, 0xF1, 0xE4, 0xEB, 0xE1, 0xE4, 0xF7, 0xE1, 0x88, 0xE4, 0xEB, 0xF1, 0xEC, 0xF3,
        0xEC, 0xF7, 0xF0, 0xF6, 0x88, 0xF1, 0xE0, 0xF6, 0xF1, 0x88, 0xE3, 0xEC, 0xE9, 0xE0, 0x84, 0x81,
        0xED, 0x8E, 0xED, 0x8F,
    ];

    private const int MaxLength = 128;

    /// <summary>EICAR test dizesini çalışma anında üretir (testler ve öz-sınama için).</summary>
    public static byte[] CreateTestBytes()
    {
        var b = new byte[Obfuscated.Length];
        for (int i = 0; i < b.Length; i++) b[i] = (byte)(Obfuscated[i] ^ 0xA5);
        return b;
    }

    /// <summary>EICAR'ı bellekte bir zip arşivine koyar: arşiv açabilen motorları sınamak için (diske yazılmaz).</summary>
    public static byte[] CreateZippedTestBytes()
    {
        using var ms = new MemoryStream();
        using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Create, leaveOpen: true))
        using (var entry = zip.CreateEntry("eicar.com").Open())
            entry.Write(CreateTestBytes());
        return ms.ToArray();
    }

    private static readonly byte[] Signature = CreateTestBytes();

    public string Name => "EICAR";

    public Detection? Inspect(ScanTarget target)
    {
        if (target.Length < Signature.Length || target.Length > MaxLength) return null;
        var head = target.Head.Span;
        if (head.Length < target.Length) return null;
        if (!head[..Signature.Length].SequenceEqual(Signature)) return null;
        foreach (var c in head[Signature.Length..(int)target.Length])
            if (c is not ((byte)' ' or (byte)'\t' or (byte)'\r' or (byte)'\n' or 0x1A))
                return null;
        return new Detection(ThreatName, Name);
    }
}
