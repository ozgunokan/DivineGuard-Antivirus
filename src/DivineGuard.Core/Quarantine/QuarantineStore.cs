using System.Security.Cryptography;
using System.Text.Json;

namespace DivineGuard.Core.Quarantine;

/// <summary>Karantinadaki bir dosyanın kaydı.</summary>
public sealed class QuarantineItem
{
    public required string Id { get; init; }
    public required string OriginalPath { get; init; }
    public required string ThreatName { get; init; }
    public required string Sha256 { get; init; }
    public required long Length { get; init; }
    public required DateTimeOffset QuarantinedAt { get; init; }
    /// <summary>Dosyayı karartmak için kullanılan anahtar (base64).</summary>
    public required string Key { get; init; }
}

/// <summary>
/// Tehdit içeren dosyaları karantinaya alır. Dosya içeriği rastgele bir anahtarla karartılarak
/// (XOR) saklanır; böylece yanlışlıkla çalıştırılamaz ve başka antivirüsler onu tekrar bulmaz.
/// Not: Bu bir gizlilik şifrelemesi değil, sadece etkisizleştirmedir.
/// Her öğe iki dosyadır: &lt;id&gt;.dgq (karartılmış içerik) ve &lt;id&gt;.json (kayıt).
/// </summary>
public sealed class QuarantineStore
{
    private readonly string _dir;

    public QuarantineStore(DivineGuardPaths paths) : this(paths.QuarantineDir) { }

    public QuarantineStore(string directory)
    {
        _dir = directory;
        Directory.CreateDirectory(_dir);
    }

    /// <summary>
    /// Dosyayı karantinaya alır ve orijinalini siler. Dosya kilitliyse <see cref="IOException"/> fırlatır;
    /// bu durumda orijinal yerinde kalır.
    /// </summary>
    public QuarantineItem Add(string path, string threatName)
    {
        var full = Path.GetFullPath(path);
        var id = $"{DateTime.UtcNow:yyyyMMddHHmmss}-{Guid.NewGuid():N}"[..31];
        var key = RandomNumberGenerator.GetBytes(32);
        var dataPath = Path.Combine(_dir, id + ".dgq");
        var metaPath = Path.Combine(_dir, id + ".json");

        // Salt okunur dosyalar da silinebilsin.
        var attrs = File.GetAttributes(full);
        if (attrs.HasFlag(FileAttributes.ReadOnly)) File.SetAttributes(full, attrs & ~FileAttributes.ReadOnly);

        // Yalnızca silme paylaşımıyla aç: başka süreç dosyayı yazıyorsa veya kilitlediyse burada başarısız olur.
        using var src = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Delete, 1 << 16);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long length;
        using (var dst = new FileStream(dataPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1 << 16))
            length = Transform(src, dst, key, sha, hashInput: true);

        var item = new QuarantineItem
        {
            Id = id,
            OriginalPath = full,
            ThreatName = threatName,
            Sha256 = Convert.ToHexStringLower(sha.GetHashAndReset()),
            Length = length,
            QuarantinedAt = DateTimeOffset.UtcNow,
            Key = Convert.ToBase64String(key),
        };
        File.WriteAllText(metaPath, JsonSerializer.Serialize(item, Settings.Json));

        try
        {
            File.Delete(full); // tanıtıcı FileShare.Delete ile açık; kapanınca dosya kaybolur
        }
        catch
        {
            // Orijinal silinemediyse karantina kopyasını geri al ki iki kopya kalmasın.
            TryDelete(dataPath);
            TryDelete(metaPath);
            throw;
        }
        return item;
    }

    public IReadOnlyList<QuarantineItem> List()
    {
        var list = new List<QuarantineItem>();
        foreach (var f in Directory.EnumerateFiles(_dir, "*.json"))
        {
            try
            {
                if (JsonSerializer.Deserialize<QuarantineItem>(File.ReadAllText(f), Settings.Json) is { } item)
                    list.Add(item);
            }
            catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException) { }
        }
        return [.. list.OrderByDescending(i => i.QuarantinedAt)];
    }

    /// <summary>Tam kimlik veya benzersiz bir önekle öğeyi bulur.</summary>
    public QuarantineItem? Find(string idOrPrefix)
    {
        var matches = List().Where(i => i.Id.StartsWith(idOrPrefix, StringComparison.OrdinalIgnoreCase)).ToList();
        return matches.Count == 1 ? matches[0] : null;
    }

    /// <summary>Dosyayı geri yükler. Hedefte dosya varsa üzerine yazmaz; <paramref name="destination"/> ile başka yer seçilebilir.</summary>
    public string Restore(string id, string? destination = null)
    {
        var item = Find(id) ?? throw new FileNotFoundException($"Karantinada bulunamadı: {id}");
        var dest = Path.GetFullPath(destination ?? item.OriginalPath);
        if (File.Exists(dest)) throw new IOException($"Hedefte zaten bir dosya var: {dest}");
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);

        var key = Convert.FromBase64String(item.Key);
        var dataPath = Path.Combine(_dir, item.Id + ".dgq");
        var tmp = dest + ".dgrestore";
        string got;
        using (var src = File.OpenRead(dataPath))
        using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write))
        using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        {
            Transform(src, dst, key, sha, hashInput: false);
            got = Convert.ToHexStringLower(sha.GetHashAndReset());
        }
        if (got != item.Sha256)
        {
            TryDelete(tmp);
            throw new InvalidDataException("Karantina dosyası bozulmuş (hash uyuşmuyor).");
        }
        File.Move(tmp, dest);
        Remove(item.Id);
        return dest;
    }

    /// <summary>Karantinadaki öğeyi kalıcı olarak siler.</summary>
    public void Remove(string id)
    {
        var item = Find(id) ?? throw new FileNotFoundException($"Karantinada bulunamadı: {id}");
        TryDelete(Path.Combine(_dir, item.Id + ".dgq"));
        TryDelete(Path.Combine(_dir, item.Id + ".json"));
    }

    /// <summary>
    /// XOR ile karartır veya açar (işlem kendi tersidir). Hash her zaman orijinal içerik üzerinden hesaplanır:
    /// karartırken girdinin (<paramref name="hashInput"/> = true), açarken çıktının.
    /// </summary>
    private static long Transform(Stream src, Stream dst, byte[] key, IncrementalHash sha, bool hashInput)
    {
        var buf = new byte[1 << 16];
        long pos = 0;
        int n;
        while ((n = src.Read(buf, 0, buf.Length)) > 0)
        {
            if (hashInput) sha.AppendData(buf, 0, n);
            for (int i = 0; i < n; i++) buf[i] ^= key[(pos + i) % key.Length];
            if (!hashInput) sha.AppendData(buf, 0, n);
            dst.Write(buf, 0, n);
            pos += n;
        }
        return pos;
    }

    private static void TryDelete(string p)
    {
        try { File.Delete(p); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
