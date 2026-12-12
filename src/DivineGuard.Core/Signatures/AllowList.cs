namespace DivineGuard.Core.Signatures;

/// <summary>
/// Kullanıcının "bu dosya güvenli" dediği SHA-256 listesi (signatures\allowed.txt, satır başına bir hash,
/// isteğe bağlı açıklama). İzin listesindeki dosyalar hiçbir motor tarafından tehdit sayılmaz.
/// Dosya değiştiğinde en geç 1 saniye içinde yeniden okunur, servisi yeniden başlatmak gerekmez.
/// </summary>
public sealed class AllowList
{
    private readonly string _path;
    private readonly object _lock = new();
    private HashSet<Hash256> _set = [];
    private DateTime _loadedMtime = DateTime.MinValue;
    private long _lastCheckTicks;

    public AllowList(string path)
    {
        _path = path;
        Refresh(force: true);
    }

    public int Count { get { Refresh(); return _set.Count; } }

    public bool Contains(Hash256 hash)
    {
        Refresh();
        return _set.Contains(hash);
    }

    /// <summary>Hash'i listeye ekler (zaten varsa bir şey yapmaz).</summary>
    public void Add(Hash256 hash, string? note = null)
    {
        lock (_lock)
        {
            Refresh(force: true);
            if (_set.Contains(hash)) return;
            Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
            var line = note is null ? hash.ToString() : $"{hash} {note.ReplaceLineEndings(" ")}";
            File.AppendAllText(_path, line + Environment.NewLine);
            _set = [.. _set, hash];
            _loadedMtime = File.GetLastWriteTimeUtc(_path);
        }
    }

    private void Refresh(bool force = false)
    {
        long now = Environment.TickCount64;
        if (!force && now - Interlocked.Read(ref _lastCheckTicks) < 1000) return;
        Interlocked.Exchange(ref _lastCheckTicks, now);

        lock (_lock)
        {
            var mtime = File.Exists(_path) ? File.GetLastWriteTimeUtc(_path) : DateTime.MinValue;
            if (!force && mtime == _loadedMtime) return;
            var set = new HashSet<Hash256>();
            if (mtime != DateTime.MinValue)
            {
                try
                {
                    foreach (var raw in File.ReadLines(_path))
                    {
                        var line = raw.AsSpan().Trim();
                        if (line.IsEmpty || line[0] == '#') continue;
                        int sp = line.IndexOfAny(' ', '\t');
                        if (Hash256.TryParse(sp < 0 ? line : line[..sp], out var h)) set.Add(h);
                    }
                }
                // Yazılıyor olabilir veya izin yok: eldeki listeyle devam et, sonraki denemede tekrar okunur.
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return; }
            }
            _set = set;
            _loadedMtime = mtime;
        }
    }
}
