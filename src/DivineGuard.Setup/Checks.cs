using System;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace DivineGuard.Setup
{
    internal enum TamperState { Off, On, NoDefender, Unknown }

    /// <summary>Kurulumdan önce ve kurulum sırasında yapılan denetimler.</summary>
    internal static class Checks
    {
        public const string InstallDir = @"C:\Program Files\DivineGuard";

        public static int WindowsBuild => Environment.OSVersion.Version.Build;

        /// <summary>
        /// App Control: Windows 10 1903 (derleme 18362) ve sonrası; politika araçları (ConfigCI modülü) ve
        /// Microsoft'un örnek politikası gerekir. Windows 11 22H2+ politikaları CiTool ile yükler; öncesinde
        /// (Windows 10) dosya etkin politikalar klasörüne yazılır ve kaldırma yeniden başlatınca tamamlanır.
        /// </summary>
        public static bool AppControlSupported =>
            WindowsBuild >= 18362
            && Directory.Exists(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\Modules\ConfigCI"))
            && File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"schemas\CodeIntegrity\ExamplePolicies\AllowMicrosoft.xml"));

        /// <summary>Politikalar CiTool ile yeniden başlatmadan yüklenip kaldırılabiliyor mu (Windows 11 22H2+).</summary>
        public static bool HasCiTool => File.Exists(Path.Combine(Environment.SystemDirectory, "CiTool.exe"));

        public static string AppControlUnsupportedReason =>
            WindowsBuild < 18362 ? $"Windows derleme {WindowsBuild}: App Control için Windows 10 1903 veya üstü gerekir."
            : "Bu Windows sürümünde App Control politika araçları (ConfigCI) yok.";

        public static bool IsInstalled => File.Exists(Path.Combine(InstallDir, @"service\DivineGuardService.exe"));

        /// <summary>DivineGuard'ın App Control politikası zaten kurulu mu (kurulumu denetim moduna geri çekmemek için).</summary>
        public static string AppControlMode()
        {
            var f = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"DivineGuard\appcontrol\base.json");
            if (!File.Exists(f)) return null;
            var text = File.ReadAllText(f);
            return text.IndexOf("Enforce", StringComparison.OrdinalIgnoreCase) >= 0 ? "Enforce" : "Audit";
        }

        /// <summary>Windows'un Kurcalama Koruması (Tamper Protection) açık mı. Açıkken Defender programla kapatılamaz.</summary>
        public static TamperState GetTamperState(out string detail)
        {
            detail = null;
            try
            {
                using (var s = new ManagementObjectSearcher(@"root\Microsoft\Windows\Defender",
                           "SELECT IsTamperProtected, AMServiceEnabled FROM MSFT_MpComputerStatus"))
                {
                    var o = s.Get().Cast<ManagementObject>().FirstOrDefault();
                    if (o == null) return TamperState.NoDefender;
                    if (o["AMServiceEnabled"] is bool am && !am) return TamperState.NoDefender;
                    return o["IsTamperProtected"] is bool t && t ? TamperState.On : TamperState.Off;
                }
            }
            catch (ManagementException ex) when (ex.ErrorCode == ManagementStatus.InvalidNamespace || ex.ErrorCode == ManagementStatus.InvalidClass)
            {
                return TamperState.NoDefender; // Defender kaldırılmış veya başka bir antivirüs yönetiyor
            }
            catch (Exception ex)
            {
                detail = ex.Message;
                return TamperState.Unknown;
            }
        }

        public static bool DesktopRuntimeInstalled()
        {
            var dir = @"C:\Program Files\dotnet\shared\Microsoft.WindowsDesktop.App";
            return Directory.Exists(dir) && Directory.GetDirectories(dir, "10.*").Length > 0;
        }

        /// <summary>
        /// İndirilen dosya Microsoft'un geçerli imzasını taşıyor mu: Windows imzayı doğrular (WinVerifyTrust, iptal
        /// denetimiyle) ve imzalayan sertifika "Microsoft Corporation" adına olmalı.
        /// </summary>
        public static bool IsMicrosoftSigned(string path, out string detail)
        {
            uint hr = WinVerify(path);
            if (hr != 0 && hr != 0x80092013 /* iptal listesine ulaşılamadı */)
            {
                detail = $"imza geçersiz (0x{hr:X8})";
                return false;
            }
            try
            {
                var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
                detail = cert.Subject;
                return cert.Subject.Contains("O=Microsoft Corporation");
            }
            catch (Exception ex)
            {
                detail = ex.Message;
                return false;
            }
        }

        private static uint WinVerify(string path)
        {
            var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)), pcwszFilePath = path };
            var pFile = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(WINTRUST_FILE_INFO)));
            Marshal.StructureToPtr(fileInfo, pFile, false);
            var data = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf(typeof(WINTRUST_DATA)),
                dwUIChoice = 2, fdwRevocationChecks = 1, dwUnionChoice = 1, pFile = pFile, dwStateAction = 1, dwProvFlags = 0x80,
            };
            var action = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
            try { return unchecked((uint)WinVerifyTrust(IntPtr.Zero, ref action, ref data)); }
            finally
            {
                data.dwStateAction = 2;
                WinVerifyTrust(IntPtr.Zero, ref action, ref data);
                Marshal.DestroyStructure(pFile, typeof(WINTRUST_FILE_INFO));
                Marshal.FreeHGlobal(pFile);
            }
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINTRUST_FILE_INFO
        {
            public uint cbStruct;
            [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
            public IntPtr hFile;
            public IntPtr pgKnownSubject;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINTRUST_DATA
        {
            public uint cbStruct;
            public IntPtr pPolicyCallbackData, pSIPClientData;
            public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice;
            public IntPtr pFile;
            public uint dwStateAction;
            public IntPtr hWVTStateData, pwszURLReference;
            public uint dwProvFlags, dwUIContext;
            public IntPtr pSignatureSettings;
        }

        [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
        private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);
    }
}
