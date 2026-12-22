using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using DivineGuard.App.Services;

namespace DivineGuard.App;

/// <summary>
/// Uygulama başlangıcı. Komut satırı:
///   --tray          pencereyi açmadan sistem tepsisinde başla (Windows açılışında kullanılır)
///   --page &lt;ad&gt;     belirli bir sayfayla aç (home, scan, quarantine, history, settings)
///   --render &lt;klasör&gt;  (geliştirme) her sayfanın ekran görüntüsünü PNG olarak kaydet ve çık
/// </summary>
public partial class App : Application
{
    // Geliştirmede DIVINEGUARD_PIPE ile başka bir servise bağlanan arayüz, kurulu arayüzle "tek kopya" kilidini paylaşmaz.
    private static readonly string Instance = DivineGuard.Core.Ipc.IpcJson.PipeName == "DivineGuard.Service" ? "" : "." + DivineGuard.Core.Ipc.IpcJson.PipeName;
    private static readonly string MutexName = "Local\\DivineGuard.App" + Instance;
    private static readonly string ShowEventName = "Local\\DivineGuard.App" + Instance + ".Show";
    private static Mutex? _single;
    private EventWaitHandle? _showEvent;
    private TrayIcon? _tray;
    private MainWindow? _window;
    private bool _exiting;

    public static AppState State { get; } = new();

    public static bool AcquireSingleInstance()
    {
        _single = new Mutex(true, MutexName, out bool created);
        if (!created) { _single.Dispose(); _single = null; }
        return created;
    }

    public static void ReleaseSingleInstance()
    {
        try { _single?.ReleaseMutex(); } catch (ApplicationException) { }
        _single?.Dispose();
        _single = null;
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var args = e.Args;
        string? Arg(string name) { int i = Array.IndexOf(args, name); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }

        // UAC onayıyla açılan kısa ömürlü yardımcı: tek bir yönetici isteğini servise iletir, pencere açmaz.
        if (Arg(Elevation.HelperArg) is { } helperPipe)
        {
            int code = await Elevation.RunHelperAsync(helperPipe);
            Shutdown(code);
            return;
        }

        if (Arg("--render") is { } renderDir)
        {
            await RenderPagesAsync(renderDir);
            Shutdown();
            return;
        }

        if (!AcquireSingleInstance())
        {
            // Zaten açık: o pencereyi öne getir ve çık.
            if (EventWaitHandle.TryOpenExisting(ShowEventName, out var ev)) { ev.Set(); ev.Dispose(); }
            Shutdown();
            return;
        }

        _showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowEventName);
        var listener = new Thread(() =>
        {
            while (_showEvent.WaitOne())
            {
                if (_exiting) return;
                Dispatcher.BeginInvoke(() => ShowWindow(null));
            }
        }) { IsBackground = true, Name = "show-listener" };
        listener.Start();

        _window = new MainWindow(State);
        _window.Closing += (_, ce) =>
        {
            if (_exiting) return;
            // Pencereyi kapatmak uygulamayı kapatmaz; koruma ve tepsi simgesi çalışmaya devam eder.
            ce.Cancel = true;
            _window.Hide();
            if (!_hintShown)
            {
                _hintShown = true;
                _tray?.Notify("DivineGuard arka planda", "Koruma devam ediyor. Açmak için tepsideki kalkan simgesine tıklayın.");
            }
        };

        _tray = new TrayIcon(State,
            open: () => ShowWindow(null),
            quickScan: () => { ShowWindow("scan"); _window.ScanPage.StartQuick(); },
            update: async () => await State.Client.SendAsync(Core.Ipc.IpcCommands.UpdateNow),
            exit: ExitApp);

        State.Start();
        if (!args.Contains("--tray")) ShowWindow(Arg("--page"));
    }

    private bool _hintShown;

    private void ShowWindow(string? page)
    {
        if (_window is null) return;
        if (page is not null) _window.Navigate(page);
        _window.Show();
        if (_window.WindowState == WindowState.Minimized) _window.WindowState = WindowState.Normal;
        _window.Activate();
    }

    private void ExitApp()
    {
        _exiting = true;
        _tray?.Dispose();
        _window?.Close();
        _showEvent?.Set();
        ReleaseSingleInstance();
        Shutdown();
    }

    /// <summary>Geliştirme: tüm sayfaları ekran dışında çizip PNG olarak kaydeder.</summary>
    private async Task RenderPagesAsync(string dir)
    {
        Directory.CreateDirectory(dir);
        var w = new MainWindow(State) { Left = -20000, Top = -20000, ShowActivated = false, ShowInTaskbar = false };
        w.Show();
        await State.RefreshAsync();
        foreach (var name in new[] { "home", "scan", "quarantine", "history", "settings", "settings-deep", "settings-folders", "settings-updates", "about" })
        {
            var page = name.Split('-')[0];
            w.Navigate(page);
            if (page == "settings") w.SettingsPage.ShowTab(name.Contains('-') ? name.Split('-')[1] : "protection");
            await Task.Delay(1500); // sayfanın servisten veri yüklemesini bekle
            var root = (FrameworkElement)w.Content;
            root.UpdateLayout();
            var bmp = new RenderTargetBitmap((int)root.ActualWidth, (int)root.ActualHeight, 96, 96, PixelFormats.Pbgra32);
            bmp.Render(root);
            var enc = new PngBitmapEncoder();
            enc.Frames.Add(BitmapFrame.Create(bmp));
            await using var fs = File.Create(Path.Combine(dir, name + ".png"));
            enc.Save(fs);
        }
        w.Close();
    }
}
