using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;

namespace DivineGuard.Setup
{
    /// <summary>
    /// Kurulum adımları. Asıl işi paketle gelen ve elle de çalıştırılabilen PowerShell betikleri yapar
    /// (install-service.ps1, appcontrol.ps1, defender.ps1); bu sınıf eksikleri indirir, betikleri sırayla
    /// çalıştırır ve çıktılarını ekrana aktarır.
    /// </summary>
    internal sealed class Installer
    {
        // Microsoft'un resmi kalıcı bağlantısı: her zaman en güncel .NET 10 Masaüstü Çalışma Zamanı (x64).
        private const string RuntimeUrl = "https://aka.ms/dotnet/10.0/windowsdesktop-runtime-win-x64.exe";

        private readonly Action<string> _log;
        private readonly Action<string, int> _step; // adım metni, ilerleme yüzdesi (-1: belirsiz)
        private readonly string _work = Path.Combine(Path.GetTempPath(), "DivineGuard-Kurulum-" + Guid.NewGuid().ToString("N").Substring(0, 8));

        public Installer(Action<string> log, Action<string, int> step)
        {
            _log = log;
            _step = step;
        }

        public static bool HasPayload => Assembly.GetExecutingAssembly().GetManifestResourceInfo("payload.zip") != null;

        /// <param name="update">Servisin başlattığı sessiz güncelleme: arayüz, oturum açmış kullanıcılarda yeniden başlatılır.</param>
        public async Task RunAsync(bool update = false)
        {
            Directory.CreateDirectory(_work);
            try
            {
                await EnsureRuntimeAsync();

                _step("Program dosyaları açılıyor", -1);
                var pkg = Path.Combine(_work, "paket");
                using (var s = Assembly.GetExecutingAssembly().GetManifestResourceStream("payload.zip"))
                using (var zip = new ZipArchive(s, ZipArchiveMode.Read))
                    zip.ExtractToDirectory(pkg);
                var scripts = Path.Combine(pkg, "scripts");

                _step("DivineGuard kuruluyor (tarama motoru indiriliyor, ~215 MB)", -1);
                await RunScriptAsync(Path.Combine(scripts, "install-service.ps1"), update ? "-Yes -NoLaunch -RelaunchTray" : "-Yes -NoLaunch");

                if (!Checks.AppControlSupported)
                    _log($"App Control atlandı: Windows 11 22H2 veya üstü gerekir (bu bilgisayar: derleme {Checks.WindowsBuild}).");
                else if (Checks.AppControlMode() is string mode)
                    _log($"App Control zaten açık ({(mode == "Enforce" ? "engelleme" : "denetim")} modu); değiştirilmedi.");
                else
                {
                    _step("App Control denetim modunda açılıyor", -1);
                    await RunScriptAsync(Path.Combine(scripts, "appcontrol.ps1"), "-Mode Audit -Yes");
                }

                if (Checks.GetTamperState(out _) == TamperState.NoDefender)
                    _log("Microsoft Defender bu bilgisayarda çalışmıyor; Defender adımı atlandı.");
                else
                {
                    _step("Microsoft Defender kapatılıyor (DivineGuard koruyacak)", -1);
                    await RunScriptAsync(Path.Combine(scripts, "defender.ps1"), "-Disable -Yes", checkExitCode: true);
                }
            }
            finally
            {
                try { Directory.Delete(_work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }

        private async Task EnsureRuntimeAsync()
        {
            if (Checks.DesktopRuntimeInstalled())
            {
                _log(".NET 10 Masaüstü Çalışma Zamanı zaten kurulu.");
                return;
            }
            _step(".NET 10 Masaüstü Çalışma Zamanı indiriliyor (Microsoft, ~60 MB)", 0);
            var exe = Path.Combine(_work, "windowsdesktop-runtime-win-x64.exe");
            using (var http = new HttpClient { Timeout = TimeSpan.FromMinutes(30) })
            using (var resp = await http.GetAsync(RuntimeUrl, HttpCompletionOption.ResponseHeadersRead))
            {
                resp.EnsureSuccessStatusCode();
                long total = resp.Content.Headers.ContentLength ?? -1, done = 0;
                int lastPct = -1;
                using (var src = await resp.Content.ReadAsStreamAsync())
                using (var dst = File.Create(exe))
                {
                    var buf = new byte[1 << 16];
                    int n;
                    while ((n = await src.ReadAsync(buf, 0, buf.Length)) > 0)
                    {
                        await dst.WriteAsync(buf, 0, n);
                        done += n;
                        int pct = total > 0 ? (int)(done * 100 / total) : -1;
                        if (pct != lastPct) { lastPct = pct; _step($".NET 10 Masaüstü Çalışma Zamanı indiriliyor ({done / 1048576} MB)", pct); }
                    }
                }
            }
            // Doğrulanmamış dosyayı çalıştırma.
            if (!Checks.IsMicrosoftSigned(exe, out var who))
                throw new InvalidOperationException($"İndirilen .NET kurulumunun Microsoft imzası doğrulanamadı ({who}); güvenlik için çalıştırılmadı.");
            _log($".NET kurulum dosyası doğrulandı: {who}");

            _step(".NET 10 Masaüstü Çalışma Zamanı kuruluyor", -1);
            var p = Process.Start(new ProcessStartInfo(exe, "/install /quiet /norestart") { UseShellExecute = false });
            await Task.Run(() => p.WaitForExit());
            // 3010/1641: kuruldu, yeniden başlatma önerilir (DivineGuard için gerekmez).
            if (p.ExitCode != 0 && p.ExitCode != 3010 && p.ExitCode != 1641)
                throw new InvalidOperationException($".NET kurulumu başarısız oldu (çıkış kodu {p.ExitCode}).");
            if (!Checks.DesktopRuntimeInstalled())
                throw new InvalidOperationException(".NET kuruldu görünüyor ama bulunamadı.");
            _log(".NET 10 Masaüstü Çalışma Zamanı kuruldu.");
        }

        /// <summary>
        /// Bir PowerShell betiğini çalıştırır, çıktısını satır satır aktarır. Betik bir hata fırlatırsa kurulum durur.
        /// <paramref name="checkExitCode"/>: betik kendi çıkış koduyla (exit 1) da hata bildirir. Diğerlerinde son
        /// çalışan yardımcı programın çıkış koduna bakılmaz.
        /// </summary>
        private async Task RunScriptAsync(string script, string args, bool checkExitCode = false)
        {
            // Türkçe karakterler bozulmasın diye çıktı UTF-8 istenir. Hata, "KURULUM-HATASI:" satırıyla ve 1 koduyla döner.
            string command =
                "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false; $ProgressPreference = 'SilentlyContinue'; " +
                $"try {{ $global:LASTEXITCODE = 0; & '{script.Replace("'", "''")}' {args}; exit {(checkExitCode ? "$LASTEXITCODE" : "0")} }} " +
                "catch { Write-Output ('KURULUM-HATASI: ' + $_.Exception.Message); exit 1 }";
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"),
                "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + command.Replace("\"", "\\\"") + "\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = new UTF8Encoding(false),
                StandardErrorEncoding = new UTF8Encoding(false),
                WorkingDirectory = Path.GetDirectoryName(script),
            };
            string error = null;
            using (var p = new Process { StartInfo = psi })
            {
                DataReceivedEventHandler onLine = (_, e) =>
                {
                    if (e.Data == null) return;
                    // İlerleme çubukları (curl) satır başına dönerek yazar: yalnızca son hâli göster.
                    var line = e.Data;
                    int cr = line.LastIndexOf('\r');
                    if (cr >= 0) line = line.Substring(cr + 1);
                    line = line.TrimEnd();
                    if (line.Length == 0 || line.Trim('#', ' ', '.', '%', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9').Length == 0) return;
                    if (line.StartsWith("KURULUM-HATASI: ")) error = line.Substring(16);
                    _log(line);
                };
                p.OutputDataReceived += onLine;
                p.ErrorDataReceived += onLine;
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();
                await Task.Run(() => p.WaitForExit());
                p.WaitForExit(); // çıktı okuyucularının bitmesini bekler
                if (error != null) throw new InvalidOperationException(error);
                if (p.ExitCode != 0)
                    throw new InvalidOperationException($"{Path.GetFileName(script)} başarısız oldu (çıkış kodu {p.ExitCode}).");
            }
        }
    }
}
