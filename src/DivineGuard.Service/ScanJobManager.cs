using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Principal;
using DivineGuard.Core;
using DivineGuard.Core.Ipc;

namespace DivineGuard.Service;

/// <summary>Bir isteğin sahibi: yükseltilmiş yönetici mi, ve kimliği (taramalar onun yetkisiyle yapılır).</summary>
public sealed record ClientInfo(bool IsAdmin, WindowsIdentity? Identity)
{
    public string? Sid => Identity?.User?.Value;
}

/// <summary>
/// Arayüzün ve komut satırının istediği taramaları servis içinde yürütür (derin tarama motoru yalnızca serviste
/// yüklüdür). Dosyalar ve klasörler isteyen kullanıcının kimliğiyle açılır: kullanıcı servise kendi göremediği
/// bir dosyayı okutamaz. Her kullanıcı yalnızca kendi taramalarını görür.
/// </summary>
public sealed class ScanJobManager(Func<Scanner> scanner, Func<bool> deepReady)
{
    private const int MaxRunning = 3;
    private readonly ConcurrentDictionary<string, ScanJob> _jobs = new();

    public string Start(IReadOnlyList<string> paths, ClientInfo client)
    {
        Cleanup();
        if (_jobs.Values.Count(j => !j.Done) >= MaxRunning)
            throw new InvalidOperationException("Aynı anda en fazla 3 tarama yapılabilir.");
        // Kimlik, istek bitince kapatılır; tarama sürdükçe kullanmak için kopyası alınır.
        var who = client.Identity is { } id ? new WindowsIdentity(id.Token) : null;
        var job = new ScanJob(Guid.NewGuid().ToString("N"), client.Sid, who);
        _jobs[job.Id] = job;
        job.Run(paths, scanner(), deepReady, Math.Max(1, Environment.ProcessorCount / 2));
        return job.Id;
    }

    public ScanJobStatus? Get(string id, ClientInfo client) =>
        _jobs.TryGetValue(id, out var j) && j.OwnerSid == client.Sid ? j.Status() : null;

    public bool Cancel(string id, ClientInfo client)
    {
        if (!_jobs.TryGetValue(id, out var j) || j.OwnerSid != client.Sid) return false;
        j.Cancel();
        return true;
    }

    /// <summary>Sürmekte olan elle başlatılmış taramalar (tüm kullanıcılar).</summary>
    public int ActiveCount => _jobs.Values.Count(j => !j.Done);

    public void CancelAll()
    {
        foreach (var j in _jobs.Values) j.Cancel();
    }

    /// <summary>15 dakikadan önce biten taramaları unut.</summary>
    private void Cleanup()
    {
        foreach (var (id, j) in _jobs)
            if (j.Done && j.FinishedAt < DateTimeOffset.Now.AddMinutes(-15)) _jobs.TryRemove(id, out _);
    }
}

internal sealed class ScanJob(string id, string? ownerSid, WindowsIdentity? who)
{
    private readonly CancellationTokenSource _cts = new();
    private readonly Stopwatch _sw = new();
    private readonly ConcurrentQueue<ScanResult> _threats = new();
    private long _scanned, _skipped, _errors;
    private volatile string? _current;
    private volatile bool _done;
    private bool _deep;

    public string Id => id;
    public string? OwnerSid => ownerSid;
    public bool Done => _done;
    public DateTimeOffset FinishedAt { get; private set; }

    public void Cancel() => _cts.Cancel();

    public ScanJobStatus Status() => new(id, _done, _cts.IsCancellationRequested, Interlocked.Read(ref _scanned),
        Interlocked.Read(ref _skipped), Interlocked.Read(ref _errors), _current, _sw.Elapsed.TotalSeconds, _deep, [.. _threats]);

    private T AsClient<T>(Func<T> f) => who is null ? f() : WindowsIdentity.RunImpersonated(who.AccessToken, f);

    public void Run(IReadOnlyList<string> paths, Scanner scanner, Func<bool> deepReady, int workers)
    {
        // Derin tarama ancak motor taramanın başında da sonunda da hazırsa "yapıldı" sayılır.
        _deep = deepReady();
        _sw.Start();
        var ct = _cts.Token;
        var queue = new BlockingCollection<string>(boundedCapacity: 10_000);

        // Üretici: klasörleri kullanıcının kimliğiyle gezer.
        var producer = Task.Run(() =>
        {
            try
            {
                AsClient(() =>
                {
                    foreach (var p in paths)
                    {
                        if (ct.IsCancellationRequested) break;
                        if (File.Exists(p)) queue.Add(p, ct);
                        else if (Directory.Exists(p))
                            foreach (var f in scanner.EnumerateFiles(p))
                            {
                                if (ct.IsCancellationRequested) break;
                                queue.Add(f, ct);
                            }
                        else Interlocked.Increment(ref _errors);
                    }
                    return 0;
                });
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Interlocked.Increment(ref _errors); }
            finally { queue.CompleteAdding(); }
        });

        // Tüketiciler: her dosyayı kullanıcının kimliğiyle açar, servis yetkisiyle tarar.
        var consumers = Enumerable.Range(0, workers).Select(_ => Task.Run(() =>
        {
            try
            {
                foreach (var f in queue.GetConsumingEnumerable(ct))
                {
                    _current = f;
                    var r = scanner.ScanFile(f, path => AsClient(() => Scanner.OpenForScan(path)));
                    switch (r.Verdict)
                    {
                        case Verdict.Infected or Verdict.Suspicious: Interlocked.Increment(ref _scanned); _threats.Enqueue(r); break;
                        case Verdict.Clean: Interlocked.Increment(ref _scanned); break;
                        case Verdict.Skipped: Interlocked.Increment(ref _skipped); break;
                        default: Interlocked.Increment(ref _errors); break;
                    }
                }
            }
            catch (OperationCanceledException) { }
        })).ToArray();

        _ = Task.WhenAll([producer, .. consumers]).ContinueWith(_ =>
        {
            _sw.Stop();
            _deep &= deepReady();
            _current = null;
            FinishedAt = DateTimeOffset.Now;
            _done = true;
            who?.Dispose();
        }, TaskScheduler.Default);
    }
}
