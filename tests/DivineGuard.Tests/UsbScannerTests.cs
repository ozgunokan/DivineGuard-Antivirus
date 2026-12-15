using System.Diagnostics;
using DivineGuard.Core;
using DivineGuard.Core.Protection;
using DivineGuard.Core.Quarantine;

namespace DivineGuard.Tests;

public sealed class UsbScannerTests
{
    /// <summary>Bir klasörü boş bir sürücü harfine bağlar ("subst"; yönetici gerekmez). Olmazsa null.</summary>
    private static string? Subst(string folder)
    {
        var used = DriveInfo.GetDrives().Select(d => d.Name[0]).ToHashSet();
        var letter = "PQRSTUVWXYZ".FirstOrDefault(c => !used.Contains(c));
        if (letter == default) return null;
        var drive = letter + ":";
        using var p = Process.Start(new ProcessStartInfo("subst", $"{drive} \"{folder}\"") { UseShellExecute = false, CreateNoWindow = true })!;
        p.WaitForExit(10_000);
        return p.ExitCode == 0 && Directory.Exists(drive + "\\") ? drive : null;
    }

    private static void Unsubst(string drive)
    {
        using var p = Process.Start(new ProcessStartInfo("subst", $"{drive} /d") { UseShellExecute = false, CreateNoWindow = true })!;
        p.WaitForExit(10_000);
    }

    [Fact]
    public async Task WholeDriveIsScanned_ThreatsQuarantined_CleanFilesKept()
    {
        using var env = new TempEnv();
        var root = Directory.CreateDirectory(Path.Combine(env.Root, "usb")).FullName;
        byte[] bad = "DivineGuard USB test: zararli sayilan icerik"u8.ToArray();
        Directory.CreateDirectory(Path.Combine(root, "Klasor", "Alt"));
        File.WriteAllBytes(Path.Combine(root, "Klasor", "Alt", "kurulum.exe"), bad);
        File.WriteAllText(Path.Combine(root, "belge.txt"), "temiz");
        File.WriteAllText(Path.Combine(root, "Klasor", "foto.jpg"), "temiz 2");

        var drive = Subst(root);
        if (drive is null) return; // subst kullanılamıyor (ör. kısıtlı ortam)
        try
        {
            var handler = new ThreatHandler(env.Paths);
            var events = new List<DetectionEvent>();
            handler.Detected += events.Add;
            using var usb = new UsbScanner(env.Holder(bad), handler, () => false);
            var info = new List<string>();
            usb.Info += info.Add;

            Assert.False(UsbScanner.IsUsbDrive(drive!));       // subst sürücüsü USB değil: otomatik taranmazdı
            Assert.False(usb.ScanDrive(drive!));                // USB şartıyla reddedilir
            Assert.True(usb.ScanDrive(drive!, requireUsb: false));

            var sw = Stopwatch.StartNew();
            while (!usb.Scans.Single().Done && sw.Elapsed < TimeSpan.FromSeconds(30)) await Task.Delay(50);
            var s = usb.Scans.Single();

            Assert.True(s.Done);
            Assert.False(s.Cancelled);
            Assert.Equal(3, s.Scanned);
            Assert.Equal(1, s.Threats);
            Assert.False(File.Exists(Path.Combine(root, "Klasor", "Alt", "kurulum.exe"))); // karantinada
            Assert.True(File.Exists(Path.Combine(root, "belge.txt")));
            Assert.Single(new QuarantineStore(env.Paths).List());
            Assert.Equal(UsbScanner.Source, Assert.Single(events).Source);
            Assert.Contains(info, m => m.Contains("USB taraması bitti") && m.Contains("1 tehdit"));
        }
        finally { Unsubst(drive!); }
    }

    [Fact]
    public async Task PausedProtection_StopsTheScan()
    {
        using var env = new TempEnv();
        var root = Directory.CreateDirectory(Path.Combine(env.Root, "usb")).FullName;
        for (int i = 0; i < 50; i++) File.WriteAllText(Path.Combine(root, $"d{i}.txt"), i.ToString());
        var drive = Subst(root);
        if (drive is null) return; // subst kullanılamıyor (ör. kısıtlı ortam)
        try
        {
            using var usb = new UsbScanner(env.Holder(), new ThreatHandler(env.Paths), () => true); // duraklatılmış
            usb.ScanDrive(drive!, requireUsb: false);
            var sw = Stopwatch.StartNew();
            while (!usb.Scans.Single().Done && sw.Elapsed < TimeSpan.FromSeconds(30)) await Task.Delay(50);
            Assert.True(usb.Scans.Single().Cancelled);
            Assert.Equal(0, usb.Scans.Single().Scanned);
        }
        finally { Unsubst(drive!); }
    }

    [Fact]
    public void SystemDrive_IsNotUsb() => Assert.False(UsbScanner.IsUsbDrive(Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\')));
}
