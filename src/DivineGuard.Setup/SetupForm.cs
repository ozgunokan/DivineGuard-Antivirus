using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Text;
using System.Windows.Forms;

namespace DivineGuard.Setup
{
    /// <summary>Üç ekranlı kurulum sihirbazı: hazırlık (denetimler) → kurulum (günlük) → sonuç.</summary>
    internal sealed class SetupForm : Form
    {
        private static readonly Color Good = Color.FromArgb(16, 124, 16), Bad = Color.FromArgb(196, 43, 28), Warn = Color.FromArgb(157, 93, 0);

        private readonly string _logFile = Path.Combine(Path.GetTempPath(), "DivineGuard-Kurulum.log");
        private readonly StringBuilder _logText = new StringBuilder();

        private readonly Panel _prepare = new Panel { Dock = DockStyle.Fill, Padding = new Padding(24, 16, 24, 8) };
        private readonly Panel _install = new Panel { Dock = DockStyle.Fill, Padding = new Padding(24, 16, 24, 8), Visible = false };
        private readonly Label _checkWindows = new Label(), _checkTamper = new Label(), _checkRuntime = new Label();
        private readonly Panel _tamperHelp = new Panel { Visible = false };
        private readonly Button _openSecurity = new Button { Text = "Windows Güvenliği'ni aç", AutoSize = true };
        private readonly Button _recheck = new Button { Text = "Kontrol et", AutoSize = true };
        private readonly Button _next = new Button { Text = "Kur", Width = 110, Height = 32 };
        private readonly Button _cancel = new Button { Text = "İptal", Width = 110, Height = 32 };
        private readonly Label _stepText = new Label { AutoSize = false, Dock = DockStyle.Top, Height = 28, Font = new Font("Segoe UI", 10.5f, FontStyle.Bold) };
        private readonly ProgressBar _bar = new ProgressBar { Dock = DockStyle.Top, Height = 14, Style = ProgressBarStyle.Marquee };
        private readonly TextBox _log = new TextBox { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Font = new Font("Consolas", 9f), BackColor = Color.White, WordWrap = true };
        private bool _running, _finished, _needsRestart, _restartScheduled;

        public SetupForm()
        {
            var version = Assembly.GetExecutingAssembly().GetName().Version;
            Text = $"DivineGuard {version.Major}.{version.Minor}.{version.Build} Kurulumu";
            Font = new Font("Segoe UI", 9.5f);
            ClientSize = new Size(720, 700);
            MinimumSize = new Size(640, 600);
            StartPosition = FormStartPosition.CenterScreen;
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch (ArgumentException) { }

            var header = new Label
            {
                Dock = DockStyle.Top, Height = 64, Padding = new Padding(24, 0, 0, 0), TextAlign = ContentAlignment.MiddleLeft,
                Text = "DivineGuard Antivirüs", Font = new Font("Segoe UI", 16f, FontStyle.Bold), ForeColor = Color.White,
                BackColor = Color.FromArgb(32, 45, 70),
            };
            var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 56, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(16, 10, 16, 10) };
            buttons.Controls.Add(_cancel);
            buttons.Controls.Add(_next);

            BuildPreparePage();
            BuildInstallPage();
            Controls.Add(_install);
            Controls.Add(_prepare);
            Controls.Add(buttons);
            Controls.Add(header);

            _next.Click += OnNext;
            _cancel.Click += (_, __) => Close();
            _recheck.Click += (_, __) => RunChecks();
            _openSecurity.Click += (_, __) => OpenUrl("windowsdefender://threatsettings/");
            Shown += (_, __) => RunChecks();
            FormClosing += (_, e) =>
            {
                if (_running && MessageBox.Show(this, "Kurulum devam ediyor. Şimdi kapatırsanız DivineGuard yarım kalabilir.\n\nYine de kapatılsın mı?",
                        Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes)
                    e.Cancel = true;
                // Yeniden başlatma zorunlu: pencere başka yoldan kapatılırsa 10 dakika sonrasına kurulur.
                else if (_needsRestart && !_restartScheduled) ScheduleRestart(600);
            };
        }

        private void BuildPreparePage()
        {
            var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
            flow.Controls.Add(Para(
                (Checks.IsInstalled ? "DivineGuard bu bilgisayarda kurulu; yeni sürümle güncellenecek. Ayarlarınız, karantina ve onaylı programlar korunur.\n\n" : "") +
                "Kurulum şunları yapacak:\n" +
                "  •  Gerekirse .NET 10 Masaüstü Çalışma Zamanı'nı Microsoft'tan indirip kurar.\n" +
                "  •  DivineGuard'ı C:\\Program Files\\DivineGuard klasörüne kurar ve koruma servisini başlatır.\n" +
                "  •  Derin tarama motorunu (ClamAV, ~215 MB) indirir, imzasını doğrular; virüs imzalarını indirir.\n" +
                "  •  Windows App Control'ü denetim modunda açar: programlar engellenmez, DivineGuard bunları tarayıp onaylar.\n" +
                "  •  Microsoft Defender'ın gerçek zamanlı korumasını ve \"virüs koruması kapalı\" bildirimlerini kapatır;\n" +
                "      DivineGuard durursa Defender geri açılır.\n\n" +
                "Gereksinimler:", 660));
            foreach (var l in new[] { _checkWindows, _checkRuntime, _checkTamper }) { l.AutoSize = true; l.MaximumSize = new Size(660, 0); l.Margin = new Padding(12, 2, 0, 2); flow.Controls.Add(l); }

            var help = Para(
                "Kurcalama Koruması açıkken Windows, hiçbir programın Microsoft Defender'ı kapatmasına izin vermez. " +
                "DivineGuard ile Defender aynı anda çalışırsa her dosyayı ikisi de tarar; bilgisayar yavaşlar ve birbirlerini engelleyebilirler. " +
                "Bu yüzden kurulum, Kurcalama Koruması kapatılmadan devam etmez. Bu ayarı yalnızca siz elle kapatabilirsiniz:\n\n" +
                "  1.  \"Windows Güvenliği'ni aç\" düğmesine basın.\n" +
                "  2.  Açılan \"Virüs ve tehdit koruması ayarları\" sayfasında \"Kurcalama Koruması\" anahtarını Kapalı yapın.\n" +
                "       Windows onay sorarsa Evet deyin.\n" +
                "  3.  Buraya dönüp \"Kontrol et\" düğmesine basın.\n\n" +
                "Anahtar gri ve değiştirilemiyorsa ayar kurumunuzun yönetim aracından (Intune vb.) açılmıştır; oradan kapatılmalıdır.", 640);
            help.ForeColor = Warn;
            var helpButtons = new FlowLayoutPanel { AutoSize = true, Margin = new Padding(0, 8, 0, 0) };
            helpButtons.Controls.Add(_openSecurity);
            helpButtons.Controls.Add(_recheck);
            var helpFlow = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
            helpFlow.Controls.Add(help);
            helpFlow.Controls.Add(helpButtons);
            _tamperHelp.AutoSize = true;
            _tamperHelp.Margin = new Padding(12, 12, 0, 0);
            _tamperHelp.Controls.Add(helpFlow);
            flow.Controls.Add(_tamperHelp);
            _prepare.Controls.Add(flow);
        }

        private void BuildInstallPage()
        {
            _install.Controls.Add(_log);
            _install.Controls.Add(new Panel { Dock = DockStyle.Top, Height = 10 });
            _install.Controls.Add(_bar);
            _install.Controls.Add(_stepText);
        }

        private static Label Para(string text, int width) =>
            new Label { Text = text, AutoSize = true, MaximumSize = new Size(width, 0), Margin = new Padding(0, 0, 0, 6) };

        private void RunChecks()
        {
            Cursor = Cursors.WaitCursor;
            try
            {
                bool ok = true;
                Set(_checkWindows, Checks.AppControlSupported,
                    !Checks.AppControlSupported ? Checks.AppControlUnsupportedReason + " DivineGuard kurulur, programları çalışmadan önce engelleme kapalı kalır."
                        : Checks.HasCiTool ? $"Windows sürümü uygun (derleme {Checks.WindowsBuild})."
                        : $"Windows sürümü uygun (derleme {Checks.WindowsBuild}). App Control kaldırılırken yeniden başlatma gerekir.",
                    warnOnly: true);
                bool rt = Checks.DesktopRuntimeInstalled();
                Set(_checkRuntime, true, rt ? ".NET 10 Masaüstü Çalışma Zamanı kurulu." : ".NET 10 Masaüstü Çalışma Zamanı yok: kurulumda Microsoft'tan indirilecek (~60 MB).");

                switch (Checks.GetTamperState(out var detail))
                {
                    case TamperState.Off: Set(_checkTamper, true, "Kurcalama Koruması kapalı."); break;
                    case TamperState.NoDefender: Set(_checkTamper, true, "Microsoft Defender çalışmıyor; Kurcalama Koruması denetimi gerekmiyor."); break;
                    case TamperState.On: Set(_checkTamper, false, "Kurcalama Koruması AÇIK: kurulum devam edemez. Aşağıdaki adımlarla kapatın."); ok = false; break;
                    default: Set(_checkTamper, false, $"Kurcalama Koruması okunamadı: {detail}. \"Kontrol et\" ile tekrar deneyin."); ok = false; break;
                }
                if (!Installer.HasPayload) { Set(_checkRuntime, false, "Bu kurulum dosyası eksik (program paketi gömülü değil). Sürüm sayfasından yeniden indirin."); ok = false; }
                _tamperHelp.Visible = !ok && Installer.HasPayload;
                _next.Enabled = ok;
                if (!ok && _tamperHelp.Visible) _recheck.Focus(); else _next.Focus();
            }
            finally { Cursor = Cursors.Default; }
        }

        private static void Set(Label l, bool ok, string text, bool warnOnly = false)
        {
            l.Text = (ok ? "✔  " : warnOnly ? "⚠  " : "✖  ") + text;
            l.ForeColor = ok ? Good : warnOnly ? Warn : Bad;
        }

        private async void OnNext(object sender, EventArgs e)
        {
            if (_finished)
            {
                if (_needsRestart)
                {
                    if (MessageBox.Show(this, "Bilgisayar şimdi yeniden başlatılacak. Açık çalışmalarınızı kaydettiniz mi?", Text,
                            MessageBoxButtons.OKCancel, MessageBoxIcon.Information) != DialogResult.OK) return;
                    ScheduleRestart(5);
                }
                Close();
                return;
            }
            // Son anda tekrar denetle: kullanıcı ayarı geri açmış olabilir.
            if (Checks.GetTamperState(out _) == TamperState.On) { RunChecks(); return; }

            _prepare.Visible = false;
            _install.Visible = true;
            _next.Enabled = false;
            _cancel.Enabled = false;
            _running = true;
            var installer = new Installer(
                line => BeginInvoke((Action)(() => AppendLog(line))),
                (text, pct) => BeginInvoke((Action)(() => SetStep(text, pct))));
            try
            {
                await installer.RunAsync();
                SetStep("Kurulum tamamlandı.", 100);
                _stepText.ForeColor = Good;
                AppendLog("");
                AppendLog("DivineGuard kuruldu ve koruma başladı. Saatin yanındaki DivineGuard simgesinden durumu görebilirsiniz.");
                AppendLog("İlk açılışta virüs imzaları indirilir ve yüklenir; derin tarama birkaç dakika içinde hazır olur.");
                AppendLog("App Control birkaç gün denetim modunda kalmalı; sonra engelleme moduna geçilir (README: App Control).");
                AppendLog("");
                AppendLog("Kurulumu tamamlamak için bilgisayar yeniden başlatılmalı: Windows Güvenliği'nin \"virüs koruması kapalı\" " +
                          "bildirimleri ancak yeniden başlatınca tamamen susar. Pencereyi kapatırsanız bilgisayar 10 dakika sonra yeniden başlar.");
                _needsRestart = true;
            }
            catch (Exception ex)
            {
                SetStep("Kurulum tamamlanamadı.", 0);
                _stepText.ForeColor = Bad;
                AppendLog("");
                AppendLog("HATA: " + ex.Message);
                AppendLog($"Ayrıntılar bu günlükte: {_logFile}. Sorunu giderip kurulumu tekrar çalıştırabilirsiniz.");
            }
            finally
            {
                _running = false;
                _finished = true;
                _next.Text = _needsRestart ? "Yeniden başlat" : "Kapat";
                if (_needsRestart) _next.Width = 150;
                // Kurulum sırasında başka bir pencere öne geçmiş olabilir: sonucu ve yeniden başlatma uyarısını görünür kıl.
                if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
                TopMost = true; Activate(); TopMost = false;
                _next.Focus();
                _next.Enabled = true;
                try { File.WriteAllText(_logFile, _logText.ToString(), new UTF8Encoding(true)); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
        }

        /// <summary>Windows'un kendi yeniden başlatmasını kurar; kullanıcı uyarıyı görür, açık programlar kapanmadan önce bildirilir.</summary>
        private void ScheduleRestart(int seconds)
        {
            try
            {
                var msg = seconds >= 60
                    ? $"DivineGuard kurulumunu tamamlamak için bilgisayar {seconds / 60} dakika sonra yeniden başlatılacak. Açık çalışmalarınızı kaydedin."
                    : "DivineGuard kurulumunu tamamlamak için bilgisayar yeniden başlatılıyor.";
                var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "shutdown.exe"),
                    $"/r /t {seconds} /d p:2:4 /c \"{msg}\"") { UseShellExecute = false, CreateNoWindow = true });
                p?.WaitForExit(5000);
                _restartScheduled = true;
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Yeniden başlatma kurulamadı: " + ex.Message + "\n\nLütfen bilgisayarı elle yeniden başlatın.", Text,
                    MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void SetStep(string text, int pct)
        {
            _stepText.Text = text;
            if (pct < 0) _bar.Style = ProgressBarStyle.Marquee;
            else { _bar.Style = ProgressBarStyle.Continuous; _bar.Value = Math.Max(0, Math.Min(100, pct)); }
        }

        private void AppendLog(string line)
        {
            _logText.AppendLine(line);
            _log.AppendText(line + Environment.NewLine);
        }

        private static void OpenUrl(string url)
        {
            try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
            catch (Exception ex) { MessageBox.Show("Windows Güvenliği açılamadı: " + ex.Message + "\n\nBaşlat menüsünden \"Windows Güvenliği\"ni açın."); }
        }
    }

    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            if (Array.Exists(args, a => string.Equals(a, "--guncelle", StringComparison.OrdinalIgnoreCase)))
                return SilentUpdate();
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm());
            return 0;
        }

        /// <summary>
        /// DivineGuard servisinin indirip imzasını doğruladığı yeni sürümü pencere açmadan kurar. Kurcalama Koruması ya da
        /// eksik bileşen kontrolleri ilk kurulumdakiyle aynıdır; yeniden başlatma gerekmez. Günlük: ProgramData\DivineGuard\logs\guncelleme.log.
        /// </summary>
        private static int SilentUpdate()
        {
            var logFile = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "DivineGuard", "logs", "guncelleme.log");
            void Log(string line)
            {
                try { File.AppendAllText(logFile, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {line}{Environment.NewLine}", new UTF8Encoding(false)); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
            }
            try { Directory.CreateDirectory(Path.GetDirectoryName(logFile)); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            Log("=== Sessiz güncelleme: " + Application.ProductVersion);
            if (Checks.GetTamperState(out var detail) == TamperState.On)
            {
                Log("Kurcalama Koruması açık; güncelleme yapılmadı. " + detail);
                return 2;
            }
            try
            {
                new Installer(Log, (text, _) => Log("» " + text)).RunAsync(update: true).GetAwaiter().GetResult();
                Log("Güncelleme tamamlandı.");
                return 0;
            }
            catch (Exception ex)
            {
                Log("HATA: " + ex);
                return 1;
            }
        }
    }
}
