using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DivineGuard.Core.Updates;

/// <summary>
/// İmza sunucusu (ayna): GitHub Actions saatte bir MalwareBazaar listelerini, birkaç saatte bir ClamAV veritabanını
/// çekip buraya koyar (.github/workflows/signatures.yml). DivineGuard virüs veritabanını yalnızca buradan indirir;
/// anahtar gerekmez. Ayna, Altare'deki bir sandbox'ta çalışan Caddy dosya sunucusudur.
/// <para>
/// Güven: ClamAV dosyaları Cisco imzalıdır, güncelleyici bunu kendisi doğrular. MalwareBazaar dosyalarının listesi
/// (index.json) aynanın kendi anahtarıyla imzalanır; liste her dosyanın SHA-256'sını ve oluşturulma zamanını taşır.
/// Depolamaya yazabilen biri sahte imza ekleyemez (yanlış alarm, istenen dosyayı karantinaya aldırma), eski bir
/// listeyi de yeni gibi sunamaz.
/// </para>
/// </summary>
public static class SignatureMirror
{
    /// <summary>Ayar boşsa kullanılan imza sunucusu.</summary>
    public const string DefaultUrl = "https://divineguard-sign.go.altare.global";

    /// <summary>
    /// Aynanın imza açık anahtarı (ECDSA P-256). Gizli anahtar GitHub'da SIGNATURES_SIGNING_KEY sırrıdır; sürüm imzalama
    /// anahtarından ayrıdır: ayna, abuse.ch'den gelen veriyi imzalar, o veri hiçbir zaman kurulum dosyası olarak geçemez.
    /// </summary>
    internal const string PublicKeyPem = """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEPWHYFYg8YqYI/4oe6+0Z6ZDVjr7B
        qGulwuGa+X7VLJm6XPkXujySm45Lwuhp7ymvLhmPn0mnyPJM6F9E4M9g5w==
        -----END PUBLIC KEY-----
        """;

    /// <summary>
    /// Son 48 saat listesi bundan eskiyse kullanılmaz. İş akışı saatte bir çalışır ama GitHub'ın zamanlaması saatlerce
    /// gecikebilir; liste yalnızca ekleme yaptığı için biraz eski bir listeyi yüklemek hiç güncellememekten iyidir.
    /// </summary>
    public static readonly TimeSpan RecentMaxAge = TimeSpan.FromDays(3);
    /// <summary>Tam liste bundan eskiyse ayna güncel sayılmaz (iş akışı günde bir çeker).</summary>
    public static readonly TimeSpan FullMaxAge = TimeSpan.FromDays(3);

    /// <summary>Kullanılacak sunucu adresi (sonunda / olmadan); adres https değilse ya da anahtar yoksa null.</summary>
    public static string? Resolve(Settings settings, string publicKeyPem = PublicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem)) return null;
        var url = (string.IsNullOrWhiteSpace(settings.SignatureServer) ? DefaultUrl : settings.SignatureServer).Trim().TrimEnd('/');
        return Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme == Uri.UriSchemeHttps ? url : null;
    }

    public static string MalwareBazaarUrl(string mirror, string file) => $"{mirror}/malwarebazaar/{file}";
    public static string ClamAvUrl(string mirror) => $"{mirror}/clamav";

    /// <summary>ECDSA P-256 / SHA-256 imzası (IEEE P1363, 64 bayt) doğru mu.</summary>
    public static bool Verify(byte[] data, byte[] signature, string publicKeyPem)
    {
        try
        {
            using var key = ECDsa.Create();
            key.ImportFromPem(publicKeyPem);
            return key.VerifyData(data, signature, HashAlgorithmName.SHA256);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException) { return false; }
    }

    /// <summary>İmzası doğrulanmış index.json'u okur. İmza tutmazsa ya da biçim bozuksa hata.</summary>
    public static MirrorIndex ReadIndex(byte[] json, byte[] signature, string publicKeyPem)
    {
        if (!Verify(json, signature, publicKeyPem))
            throw new InvalidDataException("İmza aynasının listesi imza doğrulamasından geçmedi; kullanılmadı.");
        MirrorIndex? index;
        try { index = JsonSerializer.Deserialize<MirrorIndex>(json, Json); }
        catch (JsonException ex) { throw new InvalidDataException("İmza aynasının listesi okunamadı: " + ex.Message, ex); }
        if (index is not { Format: 1, Files: not null })
            throw new InvalidDataException("İmza aynasının listesi tanınmayan biçimde.");
        return index;
    }

    /// <summary>Dosyanın içeriği listedeki SHA-256 ile aynı mı.</summary>
    public static bool Matches(Stream content, MirrorFile entry)
    {
        content.Position = 0;
        var hash = Convert.ToHexStringLower(SHA256.HashData(content));
        content.Position = 0;
        return hash.Equals(entry.Sha256, StringComparison.OrdinalIgnoreCase) && content.Length == entry.Size;
    }

    internal static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };
}

/// <summary>Aynadaki MalwareBazaar dosyalarının imzalı listesi (malwarebazaar/index.json).</summary>
public sealed record MirrorIndex(int Format, Dictionary<string, MirrorFile>? Files);

/// <summary><paramref name="Updated"/>: iş akışının dosyayı abuse.ch'den çektiği zaman.</summary>
public sealed record MirrorFile(string Sha256, long Size, DateTimeOffset Updated);
