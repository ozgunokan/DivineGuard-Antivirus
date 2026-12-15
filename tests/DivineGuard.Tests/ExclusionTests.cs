using DivineGuard.Core;
using DivineGuard.Core.Engines;

namespace DivineGuard.Tests;

public sealed class ExclusionTests
{
    /// <summary>Her dosyayı tehdit sayan ve kaç kez çağrıldığını sayan motor.</summary>
    private sealed class AlwaysBad : IScanEngine
    {
        public int Calls;
        public string Name => "Test";
        public Detection? Inspect(ScanTarget target) { Interlocked.Increment(ref Calls); return new("Test.Bad", Name); }
    }

    private static (Scanner, AlwaysBad) Make(params string[] exclusions)
    {
        var e = new AlwaysBad();
        return (new Scanner([e], new ScannerOptions { UserExclusions = exclusions }), e);
    }

    [Fact]
    public void ExcludedFolder_FilesAreCleanAndNotInspected_ButHashed()
    {
        using var env = new TempEnv();
        var dir = Directory.CreateDirectory(Path.Combine(env.Root, "Oyunlar")).FullName;
        var inside = Path.Combine(dir, "alt", "oyun.exe");
        Directory.CreateDirectory(Path.GetDirectoryName(inside)!);
        File.WriteAllText(inside, "x");
        var (s, e) = Make(dir + "\\"); // sondaki ayraç fark etmez
        var r = s.ScanFile(inside);
        Assert.Equal(Verdict.Clean, r.Verdict);
        Assert.Equal("Tarama dışında bırakıldı.", r.Message);
        Assert.NotNull(r.Sha256); // App Control onayı için özet gerekir
        Assert.Equal(0, e.Calls);
    }

    [Fact]
    public void SiblingWithSamePrefix_IsNotExcluded()
    {
        using var env = new TempEnv();
        var dir = Directory.CreateDirectory(Path.Combine(env.Root, "Oyun")).FullName;
        var sibling = Directory.CreateDirectory(Path.Combine(env.Root, "OyunZararli")).FullName;
        var f = Path.Combine(sibling, "a.exe");
        File.WriteAllText(f, "x");
        var (s, _) = Make(dir);
        Assert.True(s.ScanFile(f).IsThreat);
    }

    [Fact]
    public void ExcludedFile_OnlyThatFile()
    {
        using var env = new TempEnv();
        var a = Path.Combine(env.Root, "a.dll");
        var b = Path.Combine(env.Root, "b.dll");
        File.WriteAllText(a, "a");
        File.WriteAllText(b, "b");
        var (s, _) = Make(a.ToUpperInvariant()); // büyük/küçük harf fark etmez
        Assert.Equal(Verdict.Clean, s.ScanFile(a).Verdict);
        Assert.True(s.ScanFile(b).IsThreat);
    }

    [Fact]
    public void FolderScan_SkipsExcluded_AndRelativeEntriesAreIgnored()
    {
        using var env = new TempEnv();
        var skip = Directory.CreateDirectory(Path.Combine(env.Root, "atla")).FullName;
        File.WriteAllText(Path.Combine(skip, "1.bin"), "1");
        File.WriteAllText(Path.Combine(env.Root, "2.bin"), "2");
        var (s, e) = Make(skip, "goreli\\yol", "");
        var summary = s.ScanPath(env.Root);
        Assert.Equal(1, e.Calls);
        Assert.Equal(1, summary.Infected);
    }

    [Fact]
    public void Exclusions_AreReadFromSettings()
    {
        using var env = new TempEnv();
        var dir = Directory.CreateDirectory(Path.Combine(env.Root, "haric")).FullName;
        var settings = Settings.Load(env.Paths);
        settings.Exclusions = [dir];
        settings.Save(env.Paths);
        Assert.True(ScannerFactory.Create(env.Paths).IsUserExcluded(Path.Combine(dir, "x.exe")));
        Assert.False(ScannerFactory.Create(env.Paths).IsUserExcluded(Path.Combine(env.Root, "x.exe")));
    }
}
