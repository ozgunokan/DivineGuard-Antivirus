using System.Text.Json;

namespace DivineGuard.Core.Updates;

/// <summary>İmzaların ne zaman ve nereden güncellendiğinin kaydı (manifest.json).</summary>
public sealed class SignatureManifest
{
    public DateTimeOffset? LastFullUpdate { get; set; }
    public DateTimeOffset? LastRecentUpdate { get; set; }
    public DateTimeOffset? LastAttempt { get; set; }
    /// <summary>Tam liste en son ne zaman denendi (başarılı ya da değil). Sunucuyu yormamak için kullanılır.</summary>
    public DateTimeOffset? LastFullAttempt { get; set; }
    /// <summary>Son 48 saat listesi 429 (istek sınırı) aldıysa bu zamana kadar hiç istek gönderilmez.</summary>
    public DateTimeOffset? RateLimitedUntil { get; set; }
    /// <summary>
    /// Tam liste 429 aldıysa bu zamana kadar yalnızca tam liste denenmez; son 48 saat listesi ayrı bir adres,
    /// abuse.ch onu ayrı sınırlıyor (tam liste sınırına takılmış bir anahtarla saatlik indirilebiliyor).
    /// </summary>
    public DateTimeOffset? FullRateLimitedUntil { get; set; }
    /// <summary>Kayıt biçimi. 2: tam liste ve son 48 saat sınırları ayrı tutuluyor (0.2.7+).</summary>
    public int Format { get; set; }
    public const int CurrentFormat = 2;
    public string? LastError { get; set; }
    public int HashCount { get; set; }
    public int FamilyCount { get; set; }

    public DateTimeOffset? LastSuccess =>
        LastFullUpdate > LastRecentUpdate || LastRecentUpdate is null ? LastFullUpdate : LastRecentUpdate;

    public static SignatureManifest Load(DivineGuardPaths paths)
    {
        if (!File.Exists(paths.Manifest)) return new SignatureManifest();
        try
        {
            return JsonSerializer.Deserialize<SignatureManifest>(File.ReadAllText(paths.Manifest), Settings.Json)
                   ?? new SignatureManifest();
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
        {
            return new SignatureManifest();
        }
    }

    public void Save(DivineGuardPaths paths)
    {
        Format = CurrentFormat;
        Directory.CreateDirectory(paths.SignaturesDir);
        var tmp = paths.Manifest + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(this, Settings.Json));
        File.Move(tmp, paths.Manifest, overwrite: true);
    }
}
