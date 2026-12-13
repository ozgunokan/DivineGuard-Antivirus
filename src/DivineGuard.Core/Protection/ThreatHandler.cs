using System.Text.Json;
using DivineGuard.Core.Quarantine;

namespace DivineGuard.Core;

public enum ThreatAction
{
    /// <summary>Dosyayı karantinaya al (varsayılan).</summary>
    Quarantine,
    /// <summary>Sadece bildir, dosyaya dokunma.</summary>
    ReportOnly,
}

/// <summary>Bir tespitin kaydı. Arayüz geçmiş ekranı bu kayıtları okuyacak.</summary>
public sealed record DetectionEvent(
    DateTimeOffset Time,
    string Path,
    string ThreatName,
    string Engine,
    string Source,
    string Action,
    string? QuarantineId = null,
    string? Error = null)
{
    public const string SuspiciousAction = "Şüpheli, dokunulmadı";
    public bool IsSuspicious => Action == SuspiciousAction;
}

/// <summary>
/// Tespit edilen tehdidi ayarlara göre işler (karantina veya sadece bildirim),
/// sonucu logs\detections.jsonl dosyasına ekler ve <see cref="Detected"/> olayını tetikler.
/// </summary>
public sealed class ThreatHandler
{
    private readonly DivineGuardPaths _paths;
    private readonly QuarantineStore _quarantine;
    private readonly Func<ThreatAction> _action;
    private readonly object _logLock = new();

    public ThreatHandler(DivineGuardPaths paths, Func<ThreatAction>? action = null)
    {
        _paths = paths;
        _quarantine = new QuarantineStore(paths);
        _action = action ?? (() => Settings.Load(paths).ThreatAction);
    }

    public event Action<DetectionEvent>? Detected;

    public string HistoryFile => Path.Combine(_paths.LogsDir, "detections.jsonl");

    /// <summary>
    /// Tehdidi işler. Dosya kilitliyse (örneğin hâlâ çalışan bir program) kısa aralıklarla yeniden dener.
    /// </summary>
    public async Task<DetectionEvent> HandleAsync(ScanResult result, string source, CancellationToken ct = default)
    {
        DetectionEvent ev;
        if (_action() == ThreatAction.ReportOnly)
        {
            ev = new DetectionEvent(DateTimeOffset.Now, result.Path, result.ThreatName!, result.Engine!, source, "Bildirildi");
        }
        else
        {
            string? error = null;
            QuarantineItem? item = null;
            for (int attempt = 0; attempt < 10 && item is null; attempt++)
            {
                try
                {
                    if (!File.Exists(result.Path)) { error = "Dosya artık yok."; break; }
                    item = _quarantine.Add(result.Path, result.ThreatName!);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    error = ex.Message;
                    await Task.Delay(300 * (attempt + 1), ct);
                }
            }
            ev = item is not null
                ? new DetectionEvent(DateTimeOffset.Now, result.Path, result.ThreatName!, result.Engine!, source, "Karantinaya alındı", item.Id)
                : new DetectionEvent(DateTimeOffset.Now, result.Path, result.ThreatName!, result.Engine!, source, "Karantinaya alınamadı", Error: error);
        }

        Append(ev);
        Detected?.Invoke(ev);
        return ev;
    }

    /// <summary>
    /// Şüpheli bir dosyayı yalnızca kaydeder ve bildirir: karantinaya alınmaz, ayar ne olursa olsun dosyaya dokunulmaz.
    /// </summary>
    public DetectionEvent ReportSuspicious(ScanResult result, string source)
    {
        var ev = new DetectionEvent(DateTimeOffset.Now, result.Path, result.ThreatName!, result.Engine!, source, DetectionEvent.SuspiciousAction);
        Append(ev);
        Detected?.Invoke(ev);
        return ev;
    }

    public IReadOnlyList<DetectionEvent> ReadHistory(int max = 200)
    {
        if (!File.Exists(HistoryFile)) return [];
        var list = new List<DetectionEvent>();
        lock (_logLock)
        {
            foreach (var line in File.ReadLines(HistoryFile))
            {
                try
                {
                    if (JsonSerializer.Deserialize<DetectionEvent>(line, Settings.JsonLine) is { } e) list.Add(e);
                }
                catch (JsonException) { }
            }
        }
        return [.. list.TakeLast(max).Reverse()];
    }

    private void Append(DetectionEvent ev)
    {
        lock (_logLock)
        {
            Directory.CreateDirectory(_paths.LogsDir);
            File.AppendAllText(HistoryFile, JsonSerializer.Serialize(ev, Settings.JsonLine) + Environment.NewLine);
        }
    }
}
