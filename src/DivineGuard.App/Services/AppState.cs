using System.IO;
using System.Windows.Threading;
using DivineGuard.Core;
using DivineGuard.Core.Ipc;

namespace DivineGuard.App.Services;

/// <summary>
/// Arayüzün ortak durumu: servisi 2 saniyede bir yoklar, değişiklikleri olaylarla bildirir ve yeni
/// tespitleri yakalar (bildirim balonları için). Tüm olaylar arayüz iş parçacığında tetiklenir.
/// </summary>
public sealed class AppState
{
    private readonly DispatcherTimer _timer;
    private int _lastThreatCount = -1;
    private DateTimeOffset _lastSeenDetection = DateTimeOffset.MinValue;
    private bool _polling;
    private bool? _wasConnected;
    private DateTimeOffset? _failingSince;
    private readonly DateTimeOffset _startedAt = DateTimeOffset.Now;
    /// <summary>Servis bu kadar süre üst üste yanıt vermezse "durdu" sayılır. Açılışta ya da imzalar yeniden yüklenirken
    /// tek tük geciken yanıtlar yanlış alarm vermesin diye.</summary>
    private static readonly TimeSpan DownAfter = TimeSpan.FromSeconds(20);

    public AppState()
    {
        Paths = new DivineGuardPaths();
        Client = new IpcClient();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
        _timer.Tick += async (_, _) => await RefreshAsync();
    }

    public DivineGuardPaths Paths { get; }
    public IpcClient Client { get; }
    public ServiceStatus? Status { get; private set; }
    public bool Connected => Status is not null;
    public bool IsElevated { get; } = Elevation.IsElevated;

    public event Action? StatusChanged;
    /// <summary>Servis yeni bir tehdit engelledi.</summary>
    public event Action<DetectionEvent>? NewDetection;
    /// <summary>Servisle bağlantı koptu veya geri geldi.</summary>
    public event Action<bool>? ConnectionChanged;

    public void Start()
    {
        _timer.Start();
        _ = RefreshAsync();
    }

    public async Task RefreshAsync()
    {
        if (_polling) return;
        _polling = true;
        try
        {
            var status = await Client.GetStatusAsync();
            if (status is null && Status is not null && ServiceIsRunning())
            {
                // Servis çalışıyor ama yanıtı gecikti: kısa süreliğine son bilinen durumu göstermeye devam et.
                _failingSince ??= DateTimeOffset.Now;
                if (DateTimeOffset.Now - _failingSince < DownAfter) return;
            }
            _failingSince = status is null ? _failingSince ?? DateTimeOffset.Now : null;
            Status = status;
            // Oturum açılışında arayüz servisten önce başlayabilir: ilk dakika içinde bağlanamamak "durdu" sayılmaz,
            // ardından gelen bağlantı da "yeniden etkin" bildirimi vermez.
            if (!Connected && _wasConnected is null && DateTimeOffset.Now - _startedAt < TimeSpan.FromMinutes(1)) { StatusChanged?.Invoke(); return; }
            if (_wasConnected != Connected)
            {
                if (_wasConnected is not null) ConnectionChanged?.Invoke(Connected);
                _wasConnected = Connected;
            }
            StatusChanged?.Invoke();

            if (Status is not null && Status.ThreatsSinceStart != _lastThreatCount)
            {
                bool first = _lastThreatCount < 0;
                _lastThreatCount = Status.ThreatsSinceStart;
                await CheckDetectionsAsync(announce: !first);
            }
        }
        finally { _polling = false; }
    }

    /// <summary>Servis süreci hâlâ ayakta mı (yanıt gecikmesiyle gerçekten durmuş servisi ayırmak için).</summary>
    private static bool ServiceIsRunning()
    {
        var procs = System.Diagnostics.Process.GetProcessesByName("DivineGuardService");
        foreach (var p in procs) p.Dispose();
        return procs.Length > 0;
    }

    private async Task CheckDetectionsAsync(bool announce)
    {
        var history = await GetHistoryAsync(20);
        var fresh = history.Where(e => e.Time > _lastSeenDetection).OrderBy(e => e.Time).ToList();
        if (history.Count > 0) _lastSeenDetection = history.Max(e => e.Time);
        if (!announce) return; // açılışta eski tespitleri tekrar bildirme
        foreach (var e in fresh) NewDetection?.Invoke(e);
    }

    public async Task<IReadOnlyList<DetectionEvent>> GetHistoryAsync(int max = 200)
    {
        var r = await Client.SendAsync(IpcCommands.History, new() { ["max"] = max.ToString() });
        if (r.Ok) return r.As<List<DetectionEvent>>() ?? [];
        // Servis yoksa geçmişi doğrudan dosyadan oku (okuma izni herkeste var).
        try { return new ThreatHandler(Paths).ReadHistory(max); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return []; }
    }
}
