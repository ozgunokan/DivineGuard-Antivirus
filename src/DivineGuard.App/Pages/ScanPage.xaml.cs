using System.IO;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using DivineGuard.App.Services;
using DivineGuard.Core;
using DivineGuard.Core.Ipc;
using Microsoft.Win32;

namespace DivineGuard.App.Pages;

/// <summary>Tarama sonucundaki bir tehdit satırı.</summary>
public sealed class ThreatRow
{
    public required string ThreatName { get; init; }
    public required string Path { get; init; }
    public required ScanResult Result { get; init; }
    public string Status { get; set; } = "Bekliyor";
    public Brush StatusBrush { get; set; } = Brushes.Gray;
}

public partial class ScanPage : UserControl, IPage
{
    private readonly AppState _state;
    private readonly DispatcherTimer _ticker;
    private CancellationTokenSource? _cts;
    private readonly Stopwatch _sw = new();
    private long _scanned, _errors;
    private volatile string _current = "";
    private ConcurrentQueue<ScanResult> _threats = new();
    private List<ThreatRow> _rows = [];

    public ScanPage(AppState state)
    {
        _state = state;
        InitializeComponent();
        _ticker = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };
        _ticker.Tick += (_, _) => Tick();
    }

    public bool IsScanning => _cts is not null;

    public void OnShown() { }

    public void StartQuick()
    {
        if (IsScanning) return;
        _ = RunAsync("Hızlı tarama", () => [.. ScanTargets.QuickFolders(), .. ScanTargets.RunningExecutables()]);
    }

    private void Quick_Click(object sender, RoutedEventArgs e) => StartQuick();

    private void Full_Click(object sender, RoutedEventArgs e) =>
        _ = RunAsync("Tam tarama", ScanTargets.AllFixedDrives);

    private void Custom_Click(object sender, RoutedEventArgs e)
    {
        var dlg = new OpenFolderDialog { Title = "Taranacak klasörü seçin" };
        if (dlg.ShowDialog(Window.GetWindow(this)) == true)
            _ = RunAsync("Özel tarama", () => [dlg.FolderName]);
    }

    private async Task RunAsync(string title, Func<IReadOnlyList<string>> targets)
    {
        if (IsScanning) return;
        _cts = new CancellationTokenSource();
        var ct = _cts.Token;
        _scanned = _errors = 0;
        _threats = new ConcurrentQueue<ScanResult>();
        _current = "Hazırlanıyor...";

        ChoosePanel.Visibility = ResultPanel.Visibility = Visibility.Collapsed;
        RunPanel.Visibility = Visibility.Visible;
        RunTitle.Text = title + " sürüyor";
        _sw.Restart();
        _ticker.Start();

        bool cancelled = false;
        _note = null;
        try
        {
            var list = await Task.Run(targets, ct);
            // Servis çalışıyorsa taramayı o yapar: derin tarama motoru yalnızca serviste yüklüdür.
            // Servis dosyaları bu kullanıcının yetkisiyle açar.
            if (!_state.Connected || !await RunInServiceAsync(list, ct))
                await RunLocallyAsync(list, ct);
        }
        catch (OperationCanceledException) { }
        catch (InvalidDataException ex)
        {
            MessageBox.Show("Virüs veritabanı okunamadı: " + ex.Message, "DivineGuard", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            cancelled = ct.IsCancellationRequested;
            _ticker.Stop();
            _sw.Stop();
            _cts.Dispose();
            _cts = null;
        }
        ShowResult(title, cancelled);
    }

    private string? _note;

    /// <summary>Taramayı serviste yürütür ve durumunu izler. Servis taramayı başlatamazsa false.</summary>
    private async Task<bool> RunInServiceAsync(IReadOnlyList<string> targets, CancellationToken ct)
    {
        var start = await _state.Client.SendAsync(IpcCommands.ScanStart,
            new() { ["paths"] = System.Text.Json.JsonSerializer.Serialize(targets, IpcJson.Options) }, ct: ct);
        if (!start.Ok || start.As<string>() is not { } id) return false;

        bool cancelSent = false;
        while (true)
        {
            try { await Task.Delay(300, ct); }
            catch (OperationCanceledException)
            {
                if (!cancelSent) { cancelSent = true; await _state.Client.SendAsync(IpcCommands.ScanCancel, new() { ["id"] = id }); }
            }
            var r = await _state.Client.SendAsync(IpcCommands.ScanStatus, new() { ["id"] = id });
            if (r.As<ScanJobStatus>() is not { } st)
            {
                _note = "Koruma servisiyle bağlantı koptu; tarama yarıda kaldı.";
                return true;
            }
            Interlocked.Exchange(ref _scanned, st.Scanned);
            Interlocked.Exchange(ref _errors, st.Errors);
            _threats = new ConcurrentQueue<ScanResult>(st.Threats);
            _current = st.Current ?? "";
            if (!st.DeepScanActive) _note = "Derin tarama motoru bu sırada hazır değildi; tarama hızlı motorlarla yapıldı.";
            if (st.Done) return true;
        }
    }

    /// <summary>Servis yokken bu süreçte, yalnızca hızlı motorlarla tarar.</summary>
    private Task RunLocallyAsync(IReadOnlyList<string> targets, CancellationToken ct)
    {
        _note = "Koruma servisi çalışmadığı için derin tarama yapılamadı; yalnızca hızlı motorlar kullanıldı.";
        return Task.Run(() =>
            {
                var scanner = ScannerFactory.Create(_state.Paths);
                foreach (var t in targets)
                {
                    if (ct.IsCancellationRequested) break;
                    scanner.ScanPath(t, r =>
                    {
                        _current = r.Path;
                        if (r.Verdict == Verdict.Error) Interlocked.Increment(ref _errors);
                        else if (r.Verdict != Verdict.Skipped) Interlocked.Increment(ref _scanned);
                        if (r.IsThreat || r.IsSuspicious) _threats.Enqueue(r);
                    }, ct);
                }
            }, ct);
    }

    private void Tick()
    {
        RunScanned.Text = Interlocked.Read(ref _scanned).ToString("N0");
        RunErrors.Text = Interlocked.Read(ref _errors).ToString("N0");
        RunThreats.Text = _threats.Count.ToString("N0");
        RunThreats.Foreground = (Brush)FindResource(_threats.IsEmpty ? "Text" : "Bad");
        RunCurrent.Text = _current;
        RunElapsed.Text = $"Geçen süre {_sw.Elapsed:m\\:ss}";
    }

    private void ShowResult(string title, bool cancelled)
    {
        RunPanel.Visibility = Visibility.Collapsed;
        ResultPanel.Visibility = Visibility.Visible;

        _rows = [.. _threats.Select(r => new ThreatRow { ThreatName = r.DisplayName!, Path = r.Path, Result = r })];
        ThreatList.ItemsSource = null;
        ThreatList.ItemsSource = _rows;

        var stats = $"{_scanned:N0} dosya tarandı · {_sw.Elapsed:m\\:ss}" + (_errors > 0 ? $" · {_errors:N0} dosya okunamadı" : "");
        if (_rows.Count == 0)
        {
            ResultIcon.Text = "";
            ResultIcon.Foreground = (Brush)FindResource("Good");
            ResultTitle.Text = cancelled ? $"{title} iptal edildi" : "Tehdit bulunamadı";
            ResultSub.Text = stats;
            QuarantineAllButton.Visibility = Visibility.Collapsed;
        }
        else
        {
            ResultIcon.Text = "";
            ResultIcon.Foreground = (Brush)FindResource("Bad");
            ResultTitle.Text = $"{_rows.Count} tehdit bulundu" + (cancelled ? " (tarama iptal edildi)" : "");
            ResultSub.Text = stats;
            QuarantineAllButton.Visibility = Visibility.Visible;
            QuarantineAllButton.IsEnabled = true;
        }

        var notes = new List<string>();
        if (_note is not null) notes.Add(_note);
        if (_errors > 0) notes.Add("Okunamayan dosyalar genellikle Windows'un kilitli sistem dosyalarıdır. Gerçek zamanlı koruma bu dosyaları kullanılırken denetler.");
        ResultNote.Visibility = notes.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        ResultNote.Text = string.Join("\n", notes);
        LastScanText.Text = $"Son tarama: {title.ToLowerInvariant()}, {DateTime.Now:HH:mm} — {(_rows.Count == 0 ? "temiz" : $"{_rows.Count} tehdit")}";
    }

    private async void QuarantineAll_Click(object sender, RoutedEventArgs e)
    {
        QuarantineAllButton.IsEnabled = false;
        foreach (var row in _rows.Where(r => r.Status != "Karantinaya alındı"))
        {
            // Servis dosyayı kendisi yeniden tarar ve karantinaya alır (karantina klasörüne yalnızca servis yazabilir).
            var r = await _state.Client.SendAsync(IpcCommands.HandleThreat,
                new() { ["path"] = row.Path, ["source"] = "Elle tarama" });
            if (r.Ok && r.As<DetectionEvent>() is { } ev)
            {
                row.Status = ev.Action;
                row.StatusBrush = (Brush)FindResource(ev.QuarantineId is not null ? "Good" : "Warn");
            }
            else if (!_state.Connected)
            {
                // Servis yoksa bu kullanıcının izinleriyle dene.
                var ev2 = await new ThreatHandler(_state.Paths, () => ThreatAction.Quarantine).HandleAsync(row.Result, "Elle tarama");
                row.Status = ev2.QuarantineId is not null ? ev2.Action : $"{ev2.Action}: {ev2.Error}";
                row.StatusBrush = (Brush)FindResource(ev2.QuarantineId is not null ? "Good" : "Bad");
            }
            else
            {
                row.Status = r.Error ?? "Başarısız";
                row.StatusBrush = (Brush)FindResource("Bad");
            }
            ThreatList.ItemsSource = null;
            ThreatList.ItemsSource = _rows;
        }
        QuarantineAllButton.IsEnabled = _rows.Any(r => r.Status != "Karantinaya alındı");
        await _state.RefreshAsync();
    }

    private void Cancel_Click(object sender, RoutedEventArgs e) => _cts?.Cancel();

    private void NewScan_Click(object sender, RoutedEventArgs e)
    {
        ResultPanel.Visibility = Visibility.Collapsed;
        ChoosePanel.Visibility = Visibility.Visible;
    }
}
