using System.IO;
using System.Diagnostics;

namespace DivineGuard.App.Services;

public static class ScanTargets
{
    /// <summary>
    /// Hızlı tarama: zararlıların en sık bulunduğu yerler. İndirilenler, Masaüstü, Belgeler, geçici klasörler,
    /// açılışta çalışan programlar ve şu an çalışan programların dosyaları.
    /// </summary>
    public static IReadOnlyList<string> QuickFolders()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var list = new List<string>
        {
            Path.Combine(home, "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Path.GetTempPath(),
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
        };
        return [.. list.Where(d => !string.IsNullOrEmpty(d) && Directory.Exists(d)).Distinct(StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>Şu an çalışan programların .exe dosyaları (erişilebildiği kadarıyla).</summary>
    public static IReadOnlyList<string> RunningExecutables()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                try
                {
                    var path = p.MainModule?.FileName;
                    if (path is { Length: > 0 } && File.Exists(path)) set.Add(path);
                }
                catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException) { }
            }
        }
        return [.. set];
    }

    /// <summary>Tam tarama: tüm sabit diskler.</summary>
    public static IReadOnlyList<string> AllFixedDrives() =>
        [.. DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName)];
}
