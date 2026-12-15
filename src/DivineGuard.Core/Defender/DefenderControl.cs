using System.Management;
using System.Runtime.InteropServices;

namespace DivineGuard.Core.Defender;

/// <summary>Microsoft Defender'ın o anki durumu.</summary>
public sealed record DefenderStatus(bool Available, bool RealTimeEnabled, bool TamperProtected, string RunningMode, string? Error = null)
{
    public static DefenderStatus Unavailable(string error) => new(false, false, false, "", error);

    public string Text => !Available ? "Defender durumu okunamadı" + (Error is null ? "" : $": {Error}")
        : RealTimeEnabled ? (TamperProtected ? "Defender açık (Kurcalama Koruması açık, kapatılamıyor)" : "Defender açık")
        : "Defender gerçek zamanlı koruması kapalı";
}

/// <summary>
/// Microsoft Defender'ın gerçek zamanlı korumasını açıp kapatır (Set-MpPreference -DisableRealtimeMonitoring ile aynı WMI çağrısı).
/// Windows, Kurcalama Koruması (Tamper Protection) açıkken bunu reddeder; bu bilerek böyledir ve atlatılmaz:
/// kullanıcı Kurcalama Korumasını Windows Güvenliği'nden kendisi kapatmalıdır.
/// </summary>
public static class DefenderControl
{
    private const string Ns = @"root\Microsoft\Windows\Defender";

    public static DefenderStatus GetStatus()
    {
        try
        {
            using var searcher = new ManagementObjectSearcher(Ns,
                "SELECT RealTimeProtectionEnabled, IsTamperProtected, AMRunningMode FROM MSFT_MpComputerStatus");
            foreach (ManagementObject mo in searcher.Get())
            {
                using (mo)
                    return new DefenderStatus(true,
                        mo["RealTimeProtectionEnabled"] is true,
                        mo["IsTamperProtected"] is true,
                        mo["AMRunningMode"] as string ?? "");
            }
            return DefenderStatus.Unavailable("Defender kayıtlı değil");
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            return DefenderStatus.Unavailable(ex.Message);
        }
    }

    /// <summary>
    /// Gerçek zamanlı korumayı açar (<paramref name="enabled"/> true) veya kapatır. Sonucu durumdan doğrular:
    /// istenen duruma geçtiyse null, geçmediyse nedenini döner.
    /// </summary>
    public static string? SetRealTime(bool enabled)
    {
        var before = GetStatus();
        if (!before.Available) return before.Error ?? "Defender bulunamadı.";
        if (before.RealTimeEnabled == enabled) return null;
        if (!enabled && before.TamperProtected)
            return "Kurcalama Koruması açık: Windows Güvenliği → Virüs ve tehdit koruması → Ayarları yönet → Kurcalama Koruması'nı kapatın.";
        try
        {
            using var cls = new ManagementClass(Ns, "MSFT_MpPreference", null);
            using var args = cls.GetMethodParameters("Set");
            args["DisableRealtimeMonitoring"] = !enabled;
            using var result = cls.InvokeMethod("Set", args, null);
            var code = Convert.ToUInt32(result?["ReturnValue"] ?? 0u);
            if (code != 0) return $"Defender ayarı değiştirilemedi (kod {code}).";
        }
        catch (Exception ex) when (ex is ManagementException or COMException or UnauthorizedAccessException)
        {
            return $"Defender ayarı değiştirilemedi: {ex.Message}";
        }
        // Windows çağrıyı "başarılı" döndürüp yok sayabilir (ör. Kurcalama Koruması); gerçekten değişti mi bak.
        // Bilgisayar açılırken Defender ayarı birkaç saniye geç uygular; 10 saniyeye kadar bekle.
        for (int i = 0; i < 20; i++)
        {
            var now = GetStatus();
            if (now.Available && now.RealTimeEnabled == enabled) return null;
            Thread.Sleep(500);
        }
        return "Defender ayarı değişmedi (Windows isteği yok saydı; Kurcalama Koruması veya grup ilkesi engelliyor olabilir).";
    }
}
