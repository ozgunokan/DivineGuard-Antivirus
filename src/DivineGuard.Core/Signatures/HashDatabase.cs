using System.Text;

namespace DivineGuard.Core.Signatures;

/// <summary>Bir imza: SHA-256 özeti ve zararlı ailesinin numarası (<see cref="HashDatabase.Families"/> içinde).</summary>
public readonly record struct HashEntry(Hash256 Hash, ushort Family);

/// <summary>
/// Sıralı SHA-256 imza veritabanı. İkili arama ile O(log n) sorgu yapar.
/// Dosya biçimi "DGH2":
///   int32 aile sayısı, her aile için uzunluk önekli UTF-8 ad,
///   int64 imza sayısı, her imza için 32 bayt hash + uint16 aile numarası (hash'e göre sıralı, tekrarsız).
/// </summary>
public sealed class HashDatabase
{
    public const ushort UnknownFamily = 0;
    public const int MaxFamilies = ushort.MaxValue;

    private static readonly byte[] Magic = "DGH2"u8.ToArray();
    private static readonly Comparer<HashEntry> ByHash = Comparer<HashEntry>.Create((x, y) => x.Hash.CompareTo(y.Hash));

    private readonly HashEntry[] _entries;
    private readonly string[] _families;

    private HashDatabase(HashEntry[] sortedUnique, string[] families)
    {
        _entries = sortedUnique;
        _families = families;
    }

    public static HashDatabase Empty { get; } = new([], ["Unknown"]);

    public int Count => _entries.Length;
    public IReadOnlyList<string> Families => _families;
    /// <summary>Gerçek aile sayısı ("Unknown" hariç).</summary>
    public int KnownFamilyCount => _families.Length - 1;
    public IReadOnlyList<HashEntry> Entries => _entries;

    public bool TryFind(Hash256 hash, out string family)
    {
        int i = Array.BinarySearch(_entries, new HashEntry(hash, 0), ByHash);
        if (i < 0) { family = ""; return false; }
        family = _families[_entries[i].Family];
        return true;
    }

    public bool Contains(Hash256 hash) => TryFind(hash, out _);

    /// <summary>
    /// Mevcut imzalarla yenilerini birleştirir. Aynı hash ikisinde de varsa yeni gelen aile adı geçerli olur
    /// (bilinmeyen aile adı, bilinen bir adın üzerine yazılmaz).
    /// </summary>
    public HashDatabase Merge(IEnumerable<(Hash256 Hash, string? Family)> more)
    {
        var builder = new Builder(this);
        foreach (var (h, f) in more) builder.Add(h, f);
        return builder.Build();
    }

    public static HashDatabase Create(IEnumerable<(Hash256 Hash, string? Family)> items) => Empty.Merge(items);

    public static HashDatabase Load(string path)
    {
        if (!File.Exists(path)) return Empty;
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1 << 16);
        using var br = new BinaryReader(fs, Encoding.UTF8);
        var magic = br.ReadBytes(4);
        if (!magic.AsSpan().SequenceEqual(Magic))
            throw new InvalidDataException($"Geçersiz imza dosyası: {path}");

        int familyCount = br.ReadInt32();
        if (familyCount < 1 || familyCount > MaxFamilies) throw new InvalidDataException("İmza dosyası bozuk (aile sayısı).");
        var families = new string[familyCount];
        for (int i = 0; i < familyCount; i++) families[i] = br.ReadString();

        long count = br.ReadInt64();
        const int entrySize = Hash256.Size + sizeof(ushort);
        if (count < 0 || count * entrySize > fs.Length - fs.Position) throw new InvalidDataException("İmza dosyası bozuk (imza sayısı).");

        var entries = new HashEntry[count];
        Span<byte> buf = stackalloc byte[Hash256.Size];
        for (long i = 0; i < count; i++)
        {
            fs.ReadExactly(buf);
            ushort fam = br.ReadUInt16();
            if (fam >= familyCount) throw new InvalidDataException("İmza dosyası bozuk (aile numarası).");
            entries[i] = new HashEntry(Hash256.FromBytes(buf), fam);
        }
        return new HashDatabase(entries, families);
    }

    /// <summary>Önce geçici bir dosyaya yazar, sonra yerine taşır (yarım yazılmış dosya kalmaz).</summary>
    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        var tmp = path + ".tmp";
        using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 1 << 16))
        using (var bw = new BinaryWriter(fs, Encoding.UTF8))
        {
            bw.Write(Magic);
            bw.Write(_families.Length);
            foreach (var f in _families) bw.Write(f);
            bw.Write((long)_entries.Length);
            Span<byte> buf = stackalloc byte[Hash256.Size];
            foreach (var e in _entries)
            {
                e.Hash.WriteTo(buf);
                bw.Write(buf);
                bw.Write(e.Family);
            }
        }
        File.Move(tmp, path, overwrite: true);
    }

    private sealed class Builder
    {
        private readonly List<HashEntry> _list;
        private readonly List<string> _families;
        private readonly Dictionary<string, ushort> _familyIds;

        public Builder(HashDatabase basis)
        {
            _list = new List<HashEntry>(basis._entries.Length + 1024);
            _list.AddRange(basis._entries);
            _families = [.. basis._families];
            _familyIds = new Dictionary<string, ushort>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < _families.Count; i++) _familyIds.TryAdd(_families[i], (ushort)i);
        }

        public void Add(Hash256 hash, string? family) => _list.Add(new HashEntry(hash, FamilyId(family)));

        private ushort FamilyId(string? name)
        {
            name = name?.Trim();
            if (string.IsNullOrEmpty(name) || name.Equals("n/a", StringComparison.OrdinalIgnoreCase)) return UnknownFamily;
            if (_familyIds.TryGetValue(name, out var id)) return id;
            if (_families.Count >= MaxFamilies) return UnknownFamily;
            id = (ushort)_families.Count;
            _families.Add(name);
            _familyIds[name] = id;
            return id;
        }

        public HashDatabase Build()
        {
            var arr = _list.ToArray();
            // Kararlı sıralama: eşit hash'lerde sonradan eklenen (yeni) kayıt sonda kalır.
            var order = new int[arr.Length];
            for (int i = 0; i < order.Length; i++) order[i] = i;
            Array.Sort(order, (x, y) =>
            {
                int c = arr[x].Hash.CompareTo(arr[y].Hash);
                return c != 0 ? c : x.CompareTo(y);
            });

            var result = new List<HashEntry>(arr.Length);
            foreach (var idx in order)
            {
                var e = arr[idx];
                if (result.Count > 0 && result[^1].Hash.Equals(e.Hash))
                {
                    // Yeni kaydın adı biliniyorsa onu kullan, yoksa eski adı koru.
                    if (e.Family != UnknownFamily) result[^1] = e;
                    continue;
                }
                result.Add(e);
            }
            return new HashDatabase([.. result], [.. _families]);
        }
    }
}
