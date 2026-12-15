using System.Text;
using System.Xml;

namespace DivineGuard.Core.AppControl;

/// <summary>
/// Taranıp temiz çıkmış ve çalışmasına izin verilen bir dosya. <see cref="Sha1"/>/<see cref="Sha256"/>: App Control'ün
/// kullandığı Authenticode özetleri; <see cref="FileSha256"/>: dosyanın düz SHA-256'sı (tarayıcının gördüğü içerik).
/// </summary>
public sealed record ApprovedFile(string Sha1, string Sha256, string FileSha256, string Path, DateTimeOffset ApprovedAt);

/// <summary>
/// DivineGuard'ın onayladığı dosyalardan App Control "ek politikası" (supplemental policy) üretir.
/// Ek politika, kurulumda yüklenen temel politikaya (Microsoft imzalı her şey serbest) eklenir:
/// her onaylı dosya için Authenticode SHA-1 ve SHA-256 "Hash" kuralı yazılır.
/// </summary>
public static class AppControlPolicy
{
    public const string PlatformId = "{2E07F7E4-194C-4D20-B7C9-6F44A6C5A234}";
    public const string SupplementalName = "DivineGuard Onaylı Programlar";

    /// <summary>
    /// Aynı kimlikli politika her güncellendiğinde sürüm büyümeli. Zamandan türetilir:
    /// 10.yıl.yılın günü.günün saniyesi/2 (her parça 16 bit sınırının altında kalır).
    /// </summary>
    public static string VersionFor(DateTimeOffset now)
    {
        var u = now.ToUniversalTime();
        return $"10.{u.Year % 100}.{u.DayOfYear}.{(int)u.TimeOfDay.TotalSeconds / 2}";
    }

    /// <summary>Hiçbir programın Authenticode özeti olamayacak sabit bir değer (bir metnin SHA-256'sı).</summary>
    internal static readonly string PlaceholderHash =
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes("DivineGuard: bos ek politika yer tutucusu")));

    public static string BuildSupplemental(string basePolicyId, string policyId, string version, IReadOnlyCollection<ApprovedFile> files)
    {
        // StringWriter UTF-16 bildirimi yazar; dosya UTF-8 kaydedildiği için doğrudan UTF-8 akışa yazılır.
        var ms = new MemoryStream();
        var settings = new XmlWriterSettings { Indent = true, Encoding = new UTF8Encoding(false) };
        using (var w = XmlWriter.Create(ms, settings))
        {
            const string ns = "urn:schemas-microsoft-com:sipolicy";
            w.WriteStartDocument();
            w.WriteStartElement("SiPolicy", ns);
            w.WriteAttributeString("PolicyType", "Supplemental Policy");
            w.WriteElementString("VersionEx", ns, version);
            w.WriteElementString("PlatformID", ns, PlatformId);

            w.WriteStartElement("Rules", ns);
            w.WriteStartElement("Rule", ns);
            w.WriteElementString("Option", ns, "Enabled:Unsigned System Integrity Policy");
            w.WriteEndElement();
            w.WriteEndElement();
            w.WriteElementString("EKUs", ns, null);

            // Kural kimlikleri şemaya uymalı: ID_ALLOW_ sonrası harfle başlar (ID_ALLOW_1 geçersizdir).
            var ids = new List<string>(files.Count * 2);
            w.WriteStartElement("FileRules", ns);
            int n = 0;
            foreach (var f in files)
            {
                n++;
                var name = System.IO.Path.GetFileName(f.Path);
                WriteAllow(w, ns, $"ID_ALLOW_H_{n}_1", $"{name} Hash Sha1", f.Sha1, ids);
                WriteAllow(w, ns, $"ID_ALLOW_H_{n}_2", $"{name} Hash Sha256", f.Sha256, ids);
            }
            // "Son eklenenler" arşive aktarılınca boş kalır. Kuralsız ek politika riskli bir uç durum olduğundan, hiçbir
            // gerçek dosyayla eşleşmeyen bir yer tutucu kural yazılır.
            if (files.Count == 0)
                WriteAllow(w, ns, "ID_ALLOW_BOS_YER_TUTUCU", "Bos politika yer tutucusu", PlaceholderHash, ids);
            w.WriteEndElement();
            w.WriteElementString("Signers", ns, null);

            w.WriteStartElement("SigningScenarios", ns);
            w.WriteStartElement("SigningScenario", ns);
            w.WriteAttributeString("Value", "131");
            w.WriteAttributeString("ID", "ID_SIGNINGSCENARIO_DRIVERS_1");
            w.WriteAttributeString("FriendlyName", "Sürücüler");
            w.WriteElementString("ProductSigners", ns, null); // sürücülere hiçbir şey eklenmez
            w.WriteEndElement();
            w.WriteStartElement("SigningScenario", ns);
            w.WriteAttributeString("Value", "12");
            w.WriteAttributeString("ID", "ID_SIGNINGSCENARIO_WINDOWS");
            w.WriteAttributeString("FriendlyName", "Kullanıcı modu");
            w.WriteStartElement("ProductSigners", ns);
            if (ids.Count > 0)
            {
                w.WriteStartElement("FileRulesRef", ns);
                foreach (var id in ids)
                {
                    w.WriteStartElement("FileRuleRef", ns);
                    w.WriteAttributeString("RuleID", id);
                    w.WriteEndElement();
                }
                w.WriteEndElement();
            }
            w.WriteEndElement();
            w.WriteEndElement();
            w.WriteEndElement();

            w.WriteElementString("UpdatePolicySigners", ns, null);
            w.WriteElementString("CiSigners", ns, null);
            w.WriteElementString("HvciOptions", ns, "0");
            w.WriteElementString("BasePolicyID", ns, basePolicyId);
            w.WriteElementString("PolicyID", ns, policyId);

            w.WriteStartElement("Settings", ns);
            w.WriteStartElement("Setting", ns);
            w.WriteAttributeString("Provider", "PolicyInfo");
            w.WriteAttributeString("Key", "Information");
            w.WriteAttributeString("ValueName", "Name");
            w.WriteStartElement("Value", ns);
            w.WriteElementString("String", ns, SupplementalName);
            w.WriteEndElement();
            w.WriteEndElement();
            w.WriteEndElement();

            w.WriteEndElement();
            w.WriteEndDocument();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static void WriteAllow(XmlWriter w, string ns, string id, string friendly, string hash, List<string> ids)
    {
        w.WriteStartElement("Allow", ns);
        w.WriteAttributeString("ID", id);
        w.WriteAttributeString("FriendlyName", friendly);
        w.WriteAttributeString("Hash", hash);
        w.WriteEndElement();
        ids.Add(id);
    }
}
