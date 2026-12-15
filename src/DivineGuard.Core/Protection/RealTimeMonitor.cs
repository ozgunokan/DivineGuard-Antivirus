using System.Collections.Concurrent;

namespace DivineGuard.Core;

public sealed class RealTimeOptions
{
    /// <summary>Son değişiklikten sonra taramadan önce beklenecek süre (dosya yazımı bitsin diye).</summary>
    public TimeSpan Debounce { get; init; } = TimeSpan.FromMilliseconds(700);
    /// <summary>Hâlâ yazılan bir dosya için en fazla kaç kez yeniden denensin.</summary>
    public int MaxBusyRetries { get; init; } = 40;
    public int Workers { get; init; } = Math.Clamp(Environment.ProcessorCount / 2, 1, 4);
    /// <summary>İzlenmeyecek klasörler (DivineGuard'ın kendi veri klasörü her zaman hariçtir).</summary>
    public IReadOnlyList<string> Excluded { get; init; } = [];
}

/// <summary>
/// Klasörleri FileSystemWatcher ile izler; yeni, değişen veya yeniden adlandırılan dosyaları kısa bir
/// beklemeden sonra tarar. Aynı dosyaya art arda gelen olaylar birleştirilir, değişmemiş dosya tekrar taranmaz.
/// Kullanıcı modunda çalıştığı için dosya diske yazıldıktan hemen sonra tarar (açılmadan önce araya giremez).
/// </summary>
public sealed class RealTimeMonitor : IDisposable
{
    private readonly ScannerHolder _scanner;
    private readonly ThreatHandler _handler;
    private readonly RealTimeOptions _options;
    private readonly string[] _excluded;
    private readonly List<FileSystemWatcher> _watchers = [];
    private readonly ConcurrentDictionary<string, Pending> _pending = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, (long Length, DateTime Mtime)> _scannedCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _workers;
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private long _scannedCount;

    private sealed record Pending(DateTime DueUtc, int Attempts);

    public RealTimeMonitor(ScannerHolder scanner, ThreatHandler handler, DivineGuardPaths paths, RealTimeOptions? options = null)
    {
        _scanner = scanner;
        _handler = handler;
        _options = options ?? new RealTimeOptions();
        _workers = new SemaphoreSlim(_options.Workers);
        _excluded = _options.Excluded.Append(paths.Root)
            .Select(d => Path.TrimEndingDirectorySeparator(Path.GetFullPath(d)) + Path.DirectorySeparatorChar)
            .ToArray();
    }

    /// <summary>İzleyici bir hata verdiğinde (örneğin olay arabelleği taştığında) tetiklenir.</summary>
    public event Action<string>? Warning;

    public IReadOnlyList<string> WatchedFolders => [.. _watchers.Select(w => w.Path)];
    public long ScannedCount => Interlocked.Read(ref _scannedCount);
    public int PendingCount => _pending.Count;

    public void Start(IEnumerable<string> folders)
    {
        if (_cts is not null) throw new InvalidOperationException("Zaten çalışıyor.");
        _cts = new CancellationTokenSource();
        foreach (var f in folders.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (!Directory.Exists(f)) continue;
            _watchers.Add(CreateWatcher(f));
        }
        _loop = Task.Run(() => LoopAsync(_cts.Token));
    }

    private FileSystemWatcher CreateWatcher(string folder)
    {
        var w = new FileSystemWatcher(folder)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
            InternalBufferSize = 64 * 1024, // izin verilen en büyük değer; olay kaybını azaltır
        };
        w.Created += (_, e) => Enqueue(e.FullPath);
        w.Changed += (_, e) => Enqueue(e.FullPath);
        w.Renamed += (_, e) => Enqueue(e.FullPath);
        w.Error += (_, e) =>
        {
            // Arabellek taşarsa olaylar kaybolur; izleyiciyi yeniden başlat.
            Warning?.Invoke($"İzleyici hatası ({folder}): {e.GetException().Message}. Yeniden başlatılıyor.");
            try { w.EnableRaisingEvents = false; w.EnableRaisingEvents = true; }
            catch (Exception ex) { Warning?.Invoke($"İzleyici yeniden başlatılamadı ({folder}): {ex.Message}"); }
        };
        w.EnableRaisingEvents = true;
        return w;
    }

    /// <summary>Bir dosyayı tarama kuyruğuna ekler (dışarıdan da çağrılabilir, örneğin USB taraması için).</summary>
    public void Enqueue(string path)
    {
        if (IsExcluded(path)) return;
        var due = DateTime.UtcNow + _options.Debounce;
        _pending.AddOrUpdate(path, _ => new Pending(due, 0), (_, old) => old with { DueUtc = due });
    }

    private async Task LoopAsync(CancellationToken ct)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(200));
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
        {
            var now = DateTime.UtcNow;
            foreach (var (path, p) in _pending)
            {
                if (p.DueUtc > now) continue;
                if (!_pending.TryRemove(new KeyValuePair<string, Pending>(path, p))) continue; // arada yeni olay geldi
                await _workers.WaitAsync(ct).ConfigureAwait(false);
                _ = Task.Run(async () =>
                {
                    try { await ProcessAsync(path, p.Attempts, ct).ConfigureAwait(false); }
                    catch (OperationCanceledException) { }
                    catch (Exception ex) { Warning?.Invoke($"Tarama hatası ({path}): {ex.Message}"); }
                    finally { _workers.Release(); }
                }, ct);
            }
            if (_scannedCache.Count > 100_000) _scannedCache.Clear();
        }
    }

    private async Task ProcessAsync(string path, int attempts, CancellationToken ct)
    {
        FileInfo fi;
        try
        {
            fi = new FileInfo(path);
            if (!fi.Exists) return; // klasör olayları veya silinmiş dosya
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return; }

        var stamp = (fi.Length, fi.LastWriteTimeUtc);
        if (_scannedCache.TryGetValue(path, out var prev) && prev == stamp) return;

        if (IsBeingWritten(path))
        {
            if (attempts < _options.MaxBusyRetries)
                _pending.TryAdd(path, new Pending(DateTime.UtcNow + TimeSpan.FromMilliseconds(500 * Math.Min(attempts + 1, 6)), attempts + 1));
            return;
        }

        var result = _scanner.Current.ScanFile(path);
        Interlocked.Increment(ref _scannedCount);
        if (result.Verdict is Verdict.Clean or Verdict.Skipped)
        {
            _scannedCache[path] = stamp;
            return;
        }
        if (result.IsSuspicious)
        {
            _scannedCache[path] = stamp; // aynı sürüm bir kez bildirilir
            _handler.ReportSuspicious(result, "Gerçek zamanlı koruma");
            return;
        }
        if (result.IsThreat)
        {
            _scannedCache.TryRemove(path, out _);
            await _handler.HandleAsync(result, "Gerçek zamanlı koruma", ct).ConfigureAwait(false);
        }
    }

    /// <summary>Başka bir süreç dosyaya hâlâ yazıyorsa true. Yazma paylaşımı vermeden açmayı deneriz.</summary>
    private static bool IsBeingWritten(string path)
    {
        try
        {
            using var _ = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 1);
            return false;
        }
        catch (IOException) { return true; }               // paylaşım ihlali: yazan var
        catch (UnauthorizedAccessException) { return false; } // erişim yok: tarayıcı zaten hata olarak raporlar
    }

    private bool IsExcluded(string path)
    {
        foreach (var ex in _excluded)
            if (path.StartsWith(ex, StringComparison.OrdinalIgnoreCase)) return true;
        return _scanner.Current.IsUserExcluded(path); // kullanıcının tarama dışı bıraktıkları: hiç okunmaz
    }

    public async Task StopAsync()
    {
        foreach (var w in _watchers) { w.EnableRaisingEvents = false; w.Dispose(); }
        _watchers.Clear();
        if (_cts is null) return;
        _cts.Cancel();
        try { if (_loop is not null) await _loop.ConfigureAwait(false); } catch (OperationCanceledException) { }
        _cts.Dispose();
        _cts = null;
    }

    public void Dispose() => StopAsync().GetAwaiter().GetResult();
}
