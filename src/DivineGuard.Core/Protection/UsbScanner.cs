using System.Collections.Concurrent;
using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;

namespace DivineGuard.Core.Protection;

/// <summary>Bir USB sürücü taramasının durumu (arayüz bildirimleri için).</summary>
public sealed record UsbScanStatus(string Drive, string Label, bool Done, bool Cancelled, long Scanned, int Threats, int Suspicious,
    DateTimeOffset Started, double Seconds, string? Current = null);

/// <summary>
/// USB bellek ya da USB diski takılınca bütün sürücüyü arka planda tarar. Tehditler gerçek zamanlı korumadaki gibi
/// ayarlanan eyleme göre işlenir (karantina ya da yalnızca bildirim); şüpheliler bildirilir, dokunulmaz.
/// Sürücü çıkarılırsa tarama sessizce biter.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class UsbScanner : IDisposable
{
    public const string Source = "USB taraması";

    private readonly ScannerHolder _scanner;
    private readonly ThreatHandler _handler;
    private readonly Func<bool> _paused;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<string, UsbJob> _jobs = new(StringComparer.OrdinalIgnoreCase);
    private ManagementEventWatcher? _watcher;

    public UsbScanner(ScannerHolder scanner, ThreatHandler handler, Func<bool> paused)
    {
        _scanner = scanner;
        _handler = handler;
        _paused = paused;
    }

    public event Action<string>? Info;
    public event Action<string>? Warning;

    /// <summary>Süren ve son 10 dakikada biten taramalar.</summary>
    public IReadOnlyList<UsbScanStatus> Scans =>
        [.. _jobs.Values.Where(j => !j.Done || j.FinishedAt > DateTimeOffset.Now.AddMinutes(-10)).Select(j => j.Status()).OrderBy(s => s.Started)];

    public void Start()
    {
        // EventType 2 = yeni birim bağlandı. WMI 2 saniyede bir yoklar.
        _watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_VolumeChangeEvent WITHIN 2 WHERE EventType = 2"));
        _watcher.EventArrived += (_, e) =>
        {
            var drive = e.NewEvent.Properties["DriveName"]?.Value as string;
            if (!string.IsNullOrEmpty(drive)) _ = Task.Run(() => OnArrivedAsync(drive));
        };
        _watcher.Start();
    }

    /// <summary>Bir sürücüyü elle (ya da test için) taramaya başlatır.</summary>
    public bool ScanDrive(string drive, bool requireUsb = true)
    {
        drive = drive.TrimEnd('\\').ToUpperInvariant();
        if (requireUsb && !IsUsbDrive(drive)) return false;
        if (_jobs.TryGetValue(drive, out var old) && !old.Done) return true;
        string label = "";
        try { label = new DriveInfo(drive).VolumeLabel; } catch (IOException) { } catch (UnauthorizedAccessException) { }
        var job = new UsbJob(drive, label);
        _jobs[drive] = job;
        Info?.Invoke($"USB sürücü taranıyor: {drive} {label}".TrimEnd());
        _ = Task.Run(() => RunAsync(job, _cts.Token));
        return true;
    }

    private async Task OnArrivedAsync(string drive)
    {
        try
        {
            if (_paused()) { Info?.Invoke($"USB sürücü takıldı ({drive}); koruma duraklatıldığı için taranmadı."); return; }
            // Birim takıldıktan hemen sonra dosya sistemi hazır olmayabilir.
            for (int i = 0; i < 10 && !new DriveInfo(drive).IsReady; i++) await Task.Delay(500, _cts.Token);
            ScanDrive(drive);
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or ManagementException)
        {
            Warning?.Invoke($"USB sürücü taranamadı ({drive}): {ex.Message}");
        }
    }

    /// <summary>Çıkarılabilir sürücü ya da USB ile bağlı disk mi (USB'den takılan harici diskler "sabit disk" görünür).</summary>
    public static bool IsUsbDrive(string drive)
    {
        try
        {
            var info = new DriveInfo(drive);
            if (info.DriveType == DriveType.Removable) return true;
            if (info.DriveType != DriveType.Fixed) return false;
            using var parts = new ManagementObjectSearcher(
                $"ASSOCIATORS OF {{Win32_LogicalDisk.DeviceID='{drive}'}} WHERE AssocClass = Win32_LogicalDiskToPartition");
            foreach (ManagementObject part in parts.Get())
                using (part)
                using (var disks = new ManagementObjectSearcher(
                           $"ASSOCIATORS OF {{Win32_DiskPartition.DeviceID='{part["DeviceID"]}'}} WHERE AssocClass = Win32_DiskDriveToDiskPartition"))
                    foreach (ManagementObject disk in disks.Get())
                        using (disk)
                            if (string.Equals(disk["InterfaceType"] as string, "USB", StringComparison.OrdinalIgnoreCase)) return true;
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or ManagementException) { return false; }
    }

    private async Task RunAsync(UsbJob job, CancellationToken ct)
    {
        var root = job.Drive + "\\";
        try
        {
            var scanner = _scanner.Current;
            foreach (var f in scanner.EnumerateFiles(root))
            {
                if (ct.IsCancellationRequested || _paused()) { job.Cancelled = true; break; }
                if (!Directory.Exists(root)) { job.Cancelled = true; break; } // sürücü çıkarıldı
                job.Current = f;
                var r = scanner.ScanFile(f);
                Interlocked.Increment(ref job.Scanned);
                if (r.IsSuspicious) { Interlocked.Increment(ref job.Suspicious); _handler.ReportSuspicious(r, Source); }
                else if (r.IsThreat) { Interlocked.Increment(ref job.Threats); await _handler.HandleAsync(r, Source, ct).ConfigureAwait(false); }
            }
        }
        catch (OperationCanceledException) { job.Cancelled = true; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DirectoryNotFoundException)
        {
            // Sürücü tarama sırasında çıkarıldıysa hata değil.
            job.Cancelled = true;
            if (Directory.Exists(root)) Warning?.Invoke($"USB taraması yarıda kaldı ({job.Drive}): {ex.Message}");
        }
        finally
        {
            job.Finish();
            var s = job.Status();
            Info?.Invoke($"USB taraması {(s.Cancelled ? "yarıda kaldı" : "bitti")}: {s.Drive} — {s.Scanned:N0} dosya, {s.Threats} tehdit, {s.Suspicious} şüpheli, {s.Seconds:0} sn.");
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _watcher?.Stop(); } catch (ManagementException) { }
        _watcher?.Dispose();
    }

    private sealed class UsbJob(string drive, string label)
    {
        private readonly Stopwatch _sw = Stopwatch.StartNew();
        private readonly DateTimeOffset _started = DateTimeOffset.Now;
        public long Scanned;
        public int Threats, Suspicious;
        public volatile bool Cancelled, Done;
        public volatile string? Current;
        public DateTimeOffset FinishedAt { get; private set; }
        public string Drive => drive;

        public void Finish()
        {
            _sw.Stop();
            Current = null;
            FinishedAt = DateTimeOffset.Now;
            Done = true;
        }

        public UsbScanStatus Status() => new(drive, label, Done, Cancelled, Interlocked.Read(ref Scanned), Threats, Suspicious,
            _started, _sw.Elapsed.TotalSeconds, Current);
    }
}
