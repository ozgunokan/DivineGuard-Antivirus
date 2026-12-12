using System.Security.Cryptography;
using System.Text;
using DivineGuard.Core;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Signatures;
using DivineGuard.Core.Updates;

namespace DivineGuard.Tests;

public class ScannerTests
{
    private static Hash256 Sha(byte[] data) => Hash256.FromBytes(SHA256.HashData(data));

    private static Scanner MakeScanner(HashDatabase? db = null, Dictionary<Hash256, string>? named = null) =>
        new([new EicarEngine(), new HashEngine(db ?? HashDatabase.Empty, named: named)]);

    [Fact]
    public void Eicar_is_detected()
    {
        var r = MakeScanner().ScanStream(new MemoryStream(EicarEngine.CreateTestBytes()), "eicar");
        Assert.Equal(Verdict.Infected, r.Verdict);
        Assert.Equal(EicarEngine.ThreatName, r.ThreatName);
    }

    [Fact]
    public void Eicar_with_trailing_whitespace_is_detected()
    {
        var data = EicarEngine.CreateTestBytes().Concat("\r\n  "u8.ToArray()).ToArray();
        Assert.True(MakeScanner().ScanStream(new MemoryStream(data), "eicar").IsThreat);
    }

    [Fact]
    public void Eicar_inside_larger_file_is_not_the_test_file()
    {
        // EICAR spesifikasyonu: test dizesinden sonra yalnızca boşluk gelebilir.
        var data = EicarEngine.CreateTestBytes().Concat("ek içerik"u8.ToArray()).ToArray();
        Assert.False(MakeScanner().ScanStream(new MemoryStream(data), "x").IsThreat);
    }

    [Fact]
    public void Clean_data_is_clean()
    {
        var r = MakeScanner().ScanStream(new MemoryStream("merhaba dünya"u8.ToArray()), "temiz");
        Assert.Equal(Verdict.Clean, r.Verdict);
    }

    [Fact]
    public void Known_hash_is_detected_with_family_name()
    {
        var bad = Encoding.UTF8.GetBytes("sahte zararlı örneği");
        var db = HashDatabase.Create([(Sha(bad), "AgentTesla")]);
        var r = MakeScanner(db).ScanStream(new MemoryStream(bad), "x");
        Assert.True(r.IsThreat);
        Assert.Equal("MalwareBazaar.AgentTesla", r.ThreatName);
    }

    [Fact]
    public void Custom_named_signature_wins()
    {
        var bad = Encoding.UTF8.GetBytes("kullanıcı tarafından engellenen");
        var r = MakeScanner(named: new() { [Sha(bad)] = "Custom.MyBlock" }).ScanStream(new MemoryStream(bad), "x");
        Assert.Equal("Custom.MyBlock", r.ThreatName);
    }

    [Fact]
    public void Large_file_hash_covers_whole_file()
    {
        // HeadSize'dan büyük dosyada hash'in tamamı hesaplanmalı, sadece başı değil.
        var big = new byte[Scanner.HeadSize * 3 + 17];
        Random.Shared.NextBytes(big);
        var db = HashDatabase.Create([(Sha(big), "Big")]);
        Assert.True(MakeScanner(db).ScanStream(new MemoryStream(big), "big").IsThreat);
    }

    [Fact]
    public void Directory_scan_finds_threat_and_skips_excluded_folder()
    {
        var root = Directory.CreateTempSubdirectory("dg-test-").FullName;
        try
        {
            var bad = Encoding.UTF8.GetBytes("klasördeki zararlı");
            File.WriteAllBytes(Path.Combine(root, "a.txt"), "temiz"u8.ToArray());
            Directory.CreateDirectory(Path.Combine(root, "sub"));
            File.WriteAllBytes(Path.Combine(root, "sub", "b.bin"), bad);
            Directory.CreateDirectory(Path.Combine(root, "quarantine"));
            File.WriteAllBytes(Path.Combine(root, "quarantine", "c.bin"), bad);

            var db = HashDatabase.Create([(Sha(bad), "Test")]);
            var scanner = new Scanner([new HashEngine(db)],
                new ScannerOptions { ExcludedDirectories = [Path.Combine(root, "quarantine")] });
            var s = scanner.ScanPath(root);

            Assert.Equal(2, s.Scanned);
            Assert.Equal(1, s.Infected);
            Assert.EndsWith("b.bin", s.Threats.Single().Path);
        }
        finally
        {
            Directory.Delete(root, recursive: true);
        }
    }
}

public class HashDatabaseTests
{
    private static Hash256 H(int i) => Hash256.FromBytes(SHA256.HashData(BitConverter.GetBytes(i)));

    [Fact]
    public void Save_and_load_roundtrip_keeps_hashes_and_families()
    {
        var db = HashDatabase.Create([(H(1), "Emotet"), (H(2), null), (H(3), "Emotet"), (H(4), "Lokibot")]);
        var path = Path.Combine(Path.GetTempPath(), $"dg-{Guid.NewGuid():N}.dgh");
        try
        {
            db.Save(path);
            var back = HashDatabase.Load(path);
            Assert.Equal(4, back.Count);
            Assert.True(back.TryFind(H(1), out var f1)); Assert.Equal("Emotet", f1);
            Assert.True(back.TryFind(H(2), out var f2)); Assert.Equal("Unknown", f2);
            Assert.True(back.TryFind(H(4), out var f4)); Assert.Equal("Lokibot", f4);
            Assert.False(back.Contains(H(99)));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Merge_dedupes_and_prefers_known_family()
    {
        var db = HashDatabase.Create([(H(1), "Old"), (H(2), "Keep")]);
        var merged = db.Merge([(H(1), "New"), (H(2), null), (H(3), "Added"), (H(3), null)]);
        Assert.Equal(3, merged.Count);
        merged.TryFind(H(1), out var f1); Assert.Equal("New", f1);
        merged.TryFind(H(2), out var f2); Assert.Equal("Keep", f2);
        merged.TryFind(H(3), out var f3); Assert.Equal("Added", f3);
    }

    [Fact]
    public void Corrupt_file_is_rejected()
    {
        var path = Path.Combine(Path.GetTempPath(), $"dg-{Guid.NewGuid():N}.dgh");
        File.WriteAllBytes(path, "çöp veri"u8.ToArray());
        try { Assert.Throws<InvalidDataException>(() => HashDatabase.Load(path)); }
        finally { File.Delete(path); }
    }
}

public class MalwareBazaarCsvTests
{
    private const string Sha1 = "094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d";
    private const string Sha2 = "a5b1c2d3e4f5061728394a5b6c7d8e9f00112233445566778899aabbccddeeff";

    [Fact]
    public void Parses_csv_with_header_and_quoted_fields()
    {
        var csv = $"""
            ################################################################
            # MalwareBazaar recent malware samples (CSV)                   #
            ################################################################
            #
            # "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"
            "2026-12-10 08:00:00", "{Sha1}", "x", "y", "r", "a ""quoted"", name.exe", "exe", "application/x-dosexec", "AgentTesla", "n/a", "50", "n/a", "n/a", "n/a"
            "2026-12-10 08:01:00", "{Sha2}", "x", "y", "r", "b.dll", "dll", "application/x-dosexec", "n/a", "n/a", "n/a", "n/a", "n/a", "n/a"
            """;
        var items = MalwareBazaarCsv.Parse(new StringReader(csv)).ToList();
        Assert.Equal(2, items.Count);
        Assert.Equal(Sha1, items[0].Hash.ToString());
        Assert.Equal("AgentTesla", items[0].Family);

        var db = HashDatabase.Create(items);
        db.TryFind(items[1].Hash, out var fam);
        Assert.Equal("Unknown", fam); // "n/a" bilinmeyen sayılır
    }

    [Fact]
    public void Parses_plain_hash_list_and_skips_garbage()
    {
        var txt = $"# comment\n{Sha1}\nnot-a-hash\n\n{Sha2}\n";
        Assert.Equal(2, MalwareBazaarCsv.Parse(new StringReader(txt)).Count());
    }
}
