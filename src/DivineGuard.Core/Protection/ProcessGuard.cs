using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;

namespace DivineGuard.Core;

/// <summary>
/// Yeni başlayan programları yakalar, çalıştırılabilir dosyalarını tarar; zararlıysa süreci (alt süreçleriyle)
/// durdurur ve dosyayı karantinaya alır.
/// Yönetici olarak çalışıyorsa WMI süreç başlangıç olaylarını kullanır (anlık); değilse saniyede bir
/// süreç listesini karşılaştırır. Her iki durumda da program başladıktan hemen sonra yakalanır.
/// </summary>
public sealed partial class ProcessGuard : IDisposable
{
    private readonly ScannerHolder _scanner;
    private readonly ThreatHandler _handler;
    private readonly ConcurrentDictionary<string, (long Length, DateTime Mtime)> _cleanCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly int _selfPid = Environment.ProcessId;
    private ManagementEventWatcher? _wmi;
    private CancellationTokenSource? _cts;
    private Task? _poller;

    public ProcessGuard(ScannerHolder scanner, ThreatHandler handler)
    {
        _scanner = scanner;
        _handler = handler;
    }

    /// <summary>"WMI" veya "Yoklama" — hangi yöntemle çalıştığı.</summary>
    public string Mode { get; private set; } = "Kapalı";

    public event Action<string>? Warning;

    public void Start()
    {
        _cts = new CancellationTokenSource();
        if (TryStartWmi(out var error))
        {
            Mode = "WMI";
        }
        else
        {
            // Yönetici değilsek WMI başlangıç olayları "Erişim engellendi" verir; yoklamaya geç.
            // Yöneticiyken de başarısız olabilir (WMI servisi henüz hazır değil vb.): nedeni bildir, sonra yeniden dene.
            if (IsElevated) Warning?.Invoke($"WMI süreç olayları açılamadı, yoklama kullanılıyor: {error}");
            Mode = "Yoklama";
            _poller = Task.Run(() => PollAsync(_cts.Token));
        }

        // Koruma başlamadan önce zaten çalışan programları da bir kez tara.
        _ = Task.Run(async () =>
        {
            foreach (var p in Process.GetProcesses())
            {
                using (p) await CheckAsync(p.Id, _cts.Token);
            }
        });
    }

    private static bool IsElevated
    {
        get
        {
            using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
            return id.IsSystem || new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
        }
    }

    /// <summary>
    /// Süreç başlangıç olayları. WqlEventQuery yalnızca "SELECT *" biçimini ayrıştırır: alan adı yazılırsa
    /// ("SELECT ProcessID FROM ...") sorgu daha gönderilmeden "Invalid parameter" hatası verir.
    /// </summary>
    internal static WqlEventQuery StartQuery() => new("SELECT * FROM Win32_ProcessStartTrace");

    private bool TryStartWmi(out string? error)
    {
        var ct = _cts!.Token;
        ManagementEventWatcher? w = null;
        try
        {
            w = new ManagementEventWatcher(StartQuery());
            w.EventArrived += (_, e) =>
            {
                var pid = Convert.ToInt32(e.NewEvent.Properties["ProcessID"].Value);
                _ = Task.Run(() => CheckAsync(pid, ct));
            };
            w.Start();
            _wmi = w;
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or COMException or InvalidOperationException)
        {
            w?.Dispose();
            error = $"{ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    private async Task PollAsync(CancellationToken ct)
    {
        var known = new HashSet<int>(Process.GetProcesses().Select(p => { using (p) return p.Id; }));
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(750));
        bool elevated = IsElevated;
        int ticks = 0;
        while (await timer.WaitForNextTickAsync(ct).ConfigureAwait(false))
        {
            // Yöneticiyken dakikada bir WMI'yı yeniden dene; açılırsa yoklamayı bırak.
            if (elevated && ++ticks % 80 == 0 && TryStartWmi(out _))
            {
                Mode = "WMI";
                Warning?.Invoke("WMI süreç olayları açıldı; yoklama bırakıldı.");
                return;
            }
            var now = new HashSet<int>();
            foreach (var p in Process.GetProcesses())
            {
                using (p) now.Add(p.Id);
            }
            foreach (var pid in now)
                if (!known.Contains(pid)) _ = Task.Run(() => CheckAsync(pid, ct), ct);
            known = now;
        }
    }

    /// <summary>Bir süreci denetler. Testler ve elle tetikleme için public.</summary>
    public async Task<DetectionEvent?> CheckAsync(int pid, CancellationToken ct = default)
    {
        if (pid is 0 or 4 || pid == _selfPid) return null; // Idle, System, kendimiz
        var exe = GetImagePath(pid);
        if (exe is null) return null;

        FileInfo fi;
        try { fi = new FileInfo(exe); if (!fi.Exists) return null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }

        var stamp = (fi.Length, fi.LastWriteTimeUtc);
        if (_cleanCache.TryGetValue(exe, out var prev) && prev == stamp) return null;
        if (_scanner.Current.IsUserExcluded(exe)) return null; // tarama dışında bırakılmış

        var result = _scanner.Current.ScanFile(exe);
        if (result.IsSuspicious)
        {
            // Şüpheli: süreç durdurulmaz, bir kez bildirilir.
            _cleanCache[exe] = stamp;
            return _handler.ReportSuspicious(result, $"Süreç koruması (PID {pid}, durdurulmadı)");
        }
        if (!result.IsThreat)
        {
            if (result.Verdict is Verdict.Clean) _cleanCache[exe] = stamp;
            return null;
        }

        // Önce durdur: dosya ancak süreç kapanınca karantinaya alınabilir.
        string? killError = null;
        try
        {
            using var p = Process.GetProcessById(pid);
            p.Kill(entireProcessTree: true);
            await p.WaitForExitAsync(ct).WaitAsync(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        }
        catch (ArgumentException) { } // süreç zaten kapanmış
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or TimeoutException)
        {
            killError = ex.Message;
            Warning?.Invoke($"Süreç durdurulamadı (PID {pid}, {exe}): {ex.Message}");
        }

        var ev = await _handler.HandleAsync(result, killError is null ? $"Süreç koruması (PID {pid} durduruldu)" : "Süreç koruması", ct)
            .ConfigureAwait(false);
        return ev;
    }

    private static string? GetImagePath(int pid)
    {
        var h = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            int size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
        }
        finally { CloseHandle(h); }
    }

    private const uint ProcessQueryLimitedInformation = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW")]
    private static extern bool QueryFullProcessImageName(IntPtr process, uint flags, StringBuilder name, ref int size);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr h);

    public void Dispose()
    {
        // İki kez çağrılabilir (servis kapanırken ve koruma yeniden kurulurken aynı anda): ikincisi bir şey yapmaz.
        var cts = Interlocked.Exchange(ref _cts, null);
        if (cts is null) return;
        cts.Cancel();
        try { _wmi?.Stop(); } catch (ManagementException) { }
        _wmi?.Dispose();
        try { _poller?.Wait(TimeSpan.FromSeconds(2)); } catch (AggregateException) { }
        cts.Dispose();
        Mode = "Kapalı";
    }
}
