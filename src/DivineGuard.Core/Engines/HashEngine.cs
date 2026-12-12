using DivineGuard.Core.Signatures;

namespace DivineGuard.Core.Engines;

/// <summary>
/// Dosyanın SHA-256 özetini bilinen zararlı listeleriyle karşılaştırır.
/// Büyük toplu listeler (MalwareBazaar) isimsizdir; özel imzalar isim taşıyabilir.
/// </summary>
public sealed class HashEngine : IScanEngine
{
    private readonly HashDatabase _bulk;
    private readonly string _prefix;
    private readonly IReadOnlyDictionary<Hash256, string> _named;

    /// <param name="bulk">Toplu imza veritabanı (ör. MalwareBazaar).</param>
    /// <param name="prefix">Tehdit adının önüne eklenen kaynak adı: "MalwareBazaar.AgentTesla" gibi.</param>
    /// <param name="named">Kullanıcının kendi imzaları; toplu listeden önce bakılır.</param>
    public HashEngine(HashDatabase bulk, string prefix = "MalwareBazaar",
        IReadOnlyDictionary<Hash256, string>? named = null)
    {
        _bulk = bulk;
        _prefix = prefix;
        _named = named ?? new Dictionary<Hash256, string>();
    }

    public string Name => "Hash";

    public int SignatureCount => _bulk.Count + _named.Count;

    public Detection? Inspect(ScanTarget target)
    {
        if (_named.TryGetValue(target.Sha256, out var name)) return new Detection(name, Name);
        if (_bulk.TryFind(target.Sha256, out var family))
        {
            var label = family is "Unknown" or "" ? "KnownMalware" : family;
            return new Detection($"{_prefix}.{label}", Name);
        }
        return null;
    }

    /// <summary>
    /// "sha256 [tehdit adı]" satırlarından oluşan özel imza dosyasını okur. # ile başlayan satırlar yorumdur.
    /// </summary>
    public static Dictionary<Hash256, string> LoadNamedList(string path)
    {
        var map = new Dictionary<Hash256, string>();
        if (!File.Exists(path)) return map;
        foreach (var raw in File.ReadLines(path))
        {
            var line = raw.AsSpan().Trim();
            if (line.IsEmpty || line[0] == '#') continue;
            int sp = line.IndexOfAny(' ', '\t');
            var hex = sp < 0 ? line : line[..sp];
            if (!Hash256.TryParse(hex, out var h)) continue;
            var name = sp < 0 ? "Custom.Blocked" : line[(sp + 1)..].Trim().ToString();
            map[h] = name.Length == 0 ? "Custom.Blocked" : name;
        }
        return map;
    }
}
