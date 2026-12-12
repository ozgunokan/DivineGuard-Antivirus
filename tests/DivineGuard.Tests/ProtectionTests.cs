using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using DivineGuard.Core;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Quarantine;
using DivineGuard.Core.Signatures;

namespace DivineGuard.Tests;

/// <summary>Her test için geçici bir veri klasörü ve izlenen klasör kurar.</summary>
public sealed class TempEnv : IDisposable
{
    public string Root { get; } = Directory.CreateTempSubdirectory("dg-prot-").FullName;
    public DivineGuardPaths Paths { get; }
    public string Watch { get; }

    public TempEnv()
    {
        Paths = new DivineGuardPaths(Path.Combine(Root, "data"));
        Paths.EnsureCreated();
        Watch = Directory.CreateDirectory(Path.Combine(Root, "watch")).FullName;
    }

    public static Hash256 Sha(byte[] data) => Hash256.FromBytes(SHA256.HashData(data));

    /// <summary>Verilen içerikleri "özel imza" olarak tanıyan bir tarayıcı.</summary>
    public ScannerHolder Holder(params byte[][] bad)
    {
        var named = bad.ToDictionary(Sha, _ => "Test.Bad");
        return new ScannerHolder(() => new Scanner([new HashEngine(HashDatabase.Empty, named: named)],
            new ScannerOptions { AllowList = new AllowList(Paths.AllowList), ExcludedDirectories = [Paths.QuarantineDir] }));
    }

    public void Dispose()
    {
        for (int i = 0; i < 5; i++)
        {
            try { Directory.Delete(Root, recursive: true); return; }
            catch (IOException) { Thread.Sleep(200); }
            catch (UnauthorizedAccessException) { Thread.Sleep(200); }
        }
    }
}

public class QuarantineTests
{
    [Fact]
    public void Add_removes_original_hides_content_and_restore_brings_it_back()
    {
        using var env = new TempEnv();
        var file = Path.Combine(env.Watch, "zararli.exe");
        var content = Encoding.UTF8.GetBytes("bu bir test içeriği " + new string('x', 200_000));
        File.WriteAllBytes(file, content);

        var store = new QuarantineStore(env.Paths);
        var item = store.Add(file, "Test.Bad");

        Assert.False(File.Exists(file));
        var stored = File.ReadAllBytes(Path.Combine(env.Paths.QuarantineDir, item.Id + ".dgq"));
        Assert.Equal(content.Length, stored.Length);
        Assert.NotEqual(content, stored); // içerik karartılmış olmalı
        Assert.Single(store.List());

        var dest = store.Restore(item.Id[..10]);
        Assert.Equal(file, dest);
        Assert.Equal(content, File.ReadAllBytes(file));
        Assert.Empty(store.List());
    }

    [Fact]
    public void Restore_does_not_overwrite_existing_file()
    {
        using var env = new TempEnv();
        var file = Path.Combine(env.Watch, "a.bin");
        File.WriteAllText(file, "eski");
        var store = new QuarantineStore(env.Paths);
        var item = store.Add(file, "T");
        File.WriteAllText(file, "yeni dosya");
        Assert.Throws<IOException>(() => store.Restore(item.Id));
        Assert.Equal("yeni dosya", File.ReadAllText(file));
        Assert.Single(store.List()); // karantina öğesi kaybolmamalı
    }

    [Fact]
    public void Read_only_file_can_be_quarantined()
    {
        using var env = new TempEnv();
        var file = Path.Combine(env.Watch, "ro.bin");
        File.WriteAllText(file, "salt okunur");
        File.SetAttributes(file, FileAttributes.ReadOnly);
        new QuarantineStore(env.Paths).Add(file, "T");
        Assert.False(File.Exists(file));
    }

    [Fact]
    public void Locked_file_stays_in_place_and_leaves_no_quarantine_copy()
    {
        using var env = new TempEnv();
        var file = Path.Combine(env.Watch, "kilitli.bin");
        File.WriteAllText(file, "kilitli");
        var store = new QuarantineStore(env.Paths);
        using (new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            Assert.Throws<IOException>(() => store.Add(file, "T"));
        Assert.True(File.Exists(file));
        Assert.Empty(Directory.GetFiles(env.Paths.QuarantineDir));
    }
}

public class AllowListTests
{
    [Fact]
    public void Allowed_hash_is_clean_even_if_engine_matches()
    {
        using var env = new TempEnv();
        var bad = "izin verilecek"u8.ToArray();
        var holder = env.Holder(bad);
        Assert.True(holder.Current.ScanStream(new MemoryStream(bad), "x").IsThreat);

        new AllowList(env.Paths.AllowList).Add(TempEnv.Sha(bad), "test");
        Thread.Sleep(1100); // izin listesi en geç 1 sn'de yeniden okunur
        var r = holder.Current.ScanStream(new MemoryStream(bad), "x");
        Assert.Equal(Verdict.Clean, r.Verdict);
    }
}

public class RealTimeMonitorTests
{
    private static async Task<T> WaitFor<T>(TaskCompletionSource<T> tcs, int seconds = 15)
    {
        var done = await Task.WhenAny(tcs.Task, Task.Delay(TimeSpan.FromSeconds(seconds)));
        Assert.True(done == tcs.Task, "Beklenen olay zamanında gelmedi.");
        return await tcs.Task;
    }

    [Fact]
    public async Task New_malicious_file_is_quarantined_and_clean_file_is_left_alone()
    {
        using var env = new TempEnv();
        var bad = "gerçek zamanlı test zararlısı"u8.ToArray();
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.Quarantine);
        var tcs = new TaskCompletionSource<DetectionEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        handler.Detected += e => tcs.TrySetResult(e);

        using var monitor = new RealTimeMonitor(env.Holder(bad), handler, env.Paths,
            new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(200) });
        monitor.Start([env.Watch]);

        var clean = Path.Combine(env.Watch, "temiz.txt");
        File.WriteAllText(clean, "temiz");
        Directory.CreateDirectory(Path.Combine(env.Watch, "alt"));
        var file = Path.Combine(env.Watch, "alt", "indirilen.exe");
        File.WriteAllBytes(file, bad);

        var ev = await WaitFor(tcs);
        Assert.Equal("Test.Bad", ev.ThreatName);
        Assert.NotNull(ev.QuarantineId);
        Assert.False(File.Exists(file));
        Assert.True(File.Exists(clean));
        Assert.Single(handler.ReadHistory());
    }

    [Fact]
    public async Task File_still_being_written_is_scanned_after_writer_closes()
    {
        using var env = new TempEnv();
        var bad = "yavaş yazılan zararlı"u8.ToArray();
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.Quarantine);
        var tcs = new TaskCompletionSource<DetectionEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        handler.Detected += e => tcs.TrySetResult(e);

        using var monitor = new RealTimeMonitor(env.Holder(bad), handler, env.Paths,
            new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(100) });
        monitor.Start([env.Watch]);

        var file = Path.Combine(env.Watch, "indiriliyor.bin");
        using (var fs = new FileStream(file, FileMode.Create, FileAccess.Write, FileShare.Read))
        {
            fs.Write(bad);
            fs.Flush();
            await Task.Delay(1500);
            Assert.False(tcs.Task.IsCompleted, "Yazım bitmeden taranmamalıydı.");
        }

        var ev = await WaitFor(tcs);
        Assert.Equal("Karantinaya alındı", ev.Action);
        Assert.False(File.Exists(file));
    }

    [Fact]
    public async Task Report_only_mode_does_not_touch_file()
    {
        using var env = new TempEnv();
        var bad = "sadece bildir"u8.ToArray();
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.ReportOnly);
        var tcs = new TaskCompletionSource<DetectionEvent>(TaskCreationOptions.RunContinuationsAsynchronously);
        handler.Detected += e => tcs.TrySetResult(e);

        using var monitor = new RealTimeMonitor(env.Holder(bad), handler, env.Paths,
            new RealTimeOptions { Debounce = TimeSpan.FromMilliseconds(100) });
        monitor.Start([env.Watch]);
        var file = Path.Combine(env.Watch, "x.bin");
        File.WriteAllBytes(file, bad);

        var ev = await WaitFor(tcs);
        Assert.Equal("Bildirildi", ev.Action);
        Assert.True(File.Exists(file));
    }
}

public class ProcessGuardTests
{
    [Fact]
    public async Task Malicious_running_program_is_killed_and_quarantined()
    {
        using var env = new TempEnv();
        // Zararsız bir Windows programının kopyasını "zararlı" olarak işaretliyoruz.
        var exe = Path.Combine(env.Watch, "sahte-zararli.exe");
        File.Copy(Path.Combine(Environment.SystemDirectory, "ping.exe"), exe);
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.Quarantine);
        using var guard = new ProcessGuard(env.Holder(File.ReadAllBytes(exe)), handler);

        using var p = Process.Start(new ProcessStartInfo(exe, "-n 60 127.0.0.1")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
        })!;
        try
        {
            var ev = await guard.CheckAsync(p.Id);
            Assert.NotNull(ev);
            Assert.Equal("Test.Bad", ev!.ThreatName);
            Assert.True(p.WaitForExit(5000), "Süreç durdurulmalıydı.");
            Assert.Equal("Karantinaya alındı", ev.Action);
            Assert.False(File.Exists(exe));
        }
        finally
        {
            if (!p.HasExited) p.Kill();
        }
    }

    [Fact]
    public async Task Clean_program_is_left_running()
    {
        using var env = new TempEnv();
        var handler = new ThreatHandler(env.Paths, () => ThreatAction.Quarantine);
        using var guard = new ProcessGuard(env.Holder("hiçbir şeyle eşleşmez"u8.ToArray()), handler);
        using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "ping.exe"), "-n 10 127.0.0.1")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
        })!;
        try
        {
            Assert.Null(await guard.CheckAsync(p.Id));
            Assert.False(p.HasExited);
        }
        finally { p.Kill(); }
    }
}

public class ProcessGuardWmiTests
{
    [Fact]
    public void Start_query_is_accepted_by_wmi_client()
    {
        // Eskiden "SELECT ProcessID FROM ..." yazılıydı; WqlEventQuery bunu ayrıştıramıyor ve servis her zaman
        // yoklamaya düşüyordu. İzleyiciyi kurmak (başlatmadan) sorgunun geçerli olduğunu gösterir.
        using var w = new System.Management.ManagementEventWatcher(ProcessGuard.StartQuery());
        Assert.Equal("Win32_ProcessStartTrace", ProcessGuard.StartQuery().EventClassName);
    }
}
