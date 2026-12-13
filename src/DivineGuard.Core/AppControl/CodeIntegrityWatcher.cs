using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Text;

namespace DivineGuard.Core.AppControl;

/// <summary>
/// Windows'un Code Integrity olay kaydını dinler: 3076 = denetim modunda "engellenirdi", 3077 = engellendi.
/// Olaydaki yol çekirdek biçimindedir (\Device\HarddiskVolume3\...); sürücü harfli yola çevrilir.
/// </summary>
public sealed class CodeIntegrityWatcher : IDisposable
{
    public const string LogName = "Microsoft-Windows-CodeIntegrity/Operational";
    private readonly EventLogWatcher _watcher;
    private readonly Action<string, bool> _onEvent;
    private readonly Action<string>? _warn;

    /// <param name="onEvent">Dosyanın tam yolu ve gerçekten engellendi mi (3077).</param>
    public CodeIntegrityWatcher(Action<string, bool> onEvent, Action<string>? warn = null)
    {
        _onEvent = onEvent;
        _warn = warn;
        var query = new EventLogQuery(LogName, PathType.LogName, "*[System[(EventID=3076 or EventID=3077)]]");
        _watcher = new EventLogWatcher(query);
        _watcher.EventRecordWritten += OnRecord;
        _watcher.Enabled = true;
    }

    private void OnRecord(object? sender, EventRecordWrittenEventArgs e)
    {
        if (e.EventException is { } ex) { _warn?.Invoke($"Code Integrity olayları okunamadı: {ex.Message}"); return; }
        using var rec = e.EventRecord;
        if (rec is null || rec.Properties.Count < 2) return;
        // Olay şablonu: [0] dosya adı uzunluğu, [1] dosya adı, [2] süreç adı uzunluğu, [3] süreç adı ...
        if (rec.Properties[1].Value is not string devicePath) return;
        var path = ToDosPath(devicePath);
        if (path is null) return;
        try { _onEvent(path, rec.Id == 3077); }
        catch (Exception cbEx) { _warn?.Invoke($"Code Integrity olayı işlenemedi ({path}): {cbEx.Message}"); }
    }

    /// <summary>\Device\HarddiskVolume3\x\y.exe → C:\x\y.exe. Eşleşen sürücü yoksa null.</summary>
    public static string? ToDosPath(string devicePath)
    {
        if (devicePath.Length >= 3 && devicePath[1] == ':') return devicePath; // zaten sürücü harfli
        foreach (var drive in Environment.GetLogicalDrives())
        {
            var letter = drive.TrimEnd('\\');
            var target = QueryDosDevice(letter);
            if (target is null) continue;
            if (devicePath.StartsWith(target + "\\", StringComparison.OrdinalIgnoreCase))
                return letter + devicePath[target.Length..];
        }
        return null;
    }

    private static string? QueryDosDevice(string letter)
    {
        var buf = new StringBuilder(1024);
        return QueryDosDeviceW(letter, buf, buf.Capacity) > 0 ? buf.ToString() : null;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "QueryDosDeviceW")]
    private static extern int QueryDosDeviceW(string device, StringBuilder target, int max);

    public void Dispose()
    {
        _watcher.Enabled = false;
        _watcher.EventRecordWritten -= OnRecord;
        _watcher.Dispose();
    }
}
