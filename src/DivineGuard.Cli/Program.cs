using System.Text;
using DivineGuard.Core;
using DivineGuard.Core.Engines;
using DivineGuard.Core.Ipc;
using DivineGuard.Core.Quarantine;
using DivineGuard.Core.Signatures;
using DivineGuard.Core.Updates;

Console.OutputEncoding = Encoding.UTF8;

var paths = new DivineGuardPaths();
var cmd = args.Length > 0 ? args[0].ToLowerInvariant() : "help";

try
{
    return cmd switch
    {
        "scan" => Scan(args.Skip(1).ToArray()),
        "update" => await Update(args.Skip(1).ToArray()),
        "info" => Info(),
        "selftest" => SelfTest(),
        "quarantine" => await Quarantine(args.Skip(1).ToArray()),
        "history" => History(),
        "appcontrol" => await AppControl(args.Skip(1).ToArray()),
        "allow" => await Allow(args.Skip(1).ToArray()),
        "pause" => await Pause(args.Skip(1).ToArray()),
        "exclude" => await Exclude(args.Skip(1).ToArray()),
        "resume" => await Resume(),
        "upgrade" => await Upgrade(),
        _ => Help(),
    };
}
catch (UnauthorizedAccessException ex)
{
    Error(ex.Message + "\nBu işlem için yönetici olarak açılmış bir komut isteminden çalıştırın.");
    return 2;
}
catch (Exception ex) when (ex is InvalidDataException or IOException)
{
    Error(ex.Message);
    return 2;
}

// Kurulumdan sonra veri klasörüne yalnızca servis yazabilir. Servis çalışıyorsa değiştiren işlemleri ona yaptır.
async Task<IpcClient?> ServiceAsync()
{
    var c = new IpcClient();
    return await c.GetStatusAsync() is not null ? c : null;
}

bool Report(IpcResponse r)
{
    if (r.Ok) return true;
    Error(r.AdminRequired ? "Bu işlem yönetici izni ister. Yönetici olarak açılmış bir komut isteminden çalıştırın." : r.Error ?? "Servis işlemi yapamadı.");
    return false;
}

int Help()
{
    Console.WriteLine("""
        DivineGuard 0.1 — komut satırı

        Kullanım:
          divineguard scan <dosya|klasör> [--all] [--quarantine]
                                                    Tarar. --all: temiz dosyaları da listeler.
                                                    --quarantine: bulunan tehditleri karantinaya alır.
          divineguard update [--full|--recent]      Virüs veritabanını günceller.
          divineguard update --auth-key <ANAHTAR>   abuse.ch anahtarını kaydeder ve günceller.
          divineguard info                          Virüs veritabanı ve koruma servisinin durumu.
          divineguard selftest                      EICAR test dizesiyle motoru sınar (diske yazmaz).
          divineguard quarantine list               Karantinadaki dosyaları listeler.
          divineguard quarantine restore <id> [--to <yol>]
                                                    Dosyayı geri yükler (kimliğin başı yeterli).
          divineguard quarantine delete <id>        Karantinadaki dosyayı kalıcı olarak siler.
          divineguard history                       Son tespitleri gösterir.
          divineguard allow <dosya...>              Yanlış alarm veren dosyaları izin listesine ekler (yönetici).
          divineguard exclude list | add <yol...> | remove <yol...>
                                                    Tarama dışında bırakılan klasör ve dosyalar (ekle/çıkar: yönetici).
          divineguard upgrade                       DivineGuard'ın yeni sürümünü şimdi denetler, varsa imzasını doğrulayıp kurar (yönetici).
          divineguard pause <dakika|0>              Korumayı duraklatır; 0 = bilgisayar yeniden başlatılana kadar (yönetici).
          divineguard resume                        Duraklatılan korumayı hemen açar.
          divineguard appcontrol status             App Control (bilinmeyen programları engelleme) ve Defender durumu.
          divineguard appcontrol inventory [klasör...]
                                                    Kurulu programları servis aracılığıyla tarar; temiz olanlar
                                                    onaylanır. Varsayılan: Program Files, ProgramData, kullanıcılar.

        Çıkış kodları: 0 = temiz, 1 = tehdit bulundu, 2 = hata.
        Veri klasörü: %ProgramData%\DivineGuard (DIVINEGUARD_DATA ile değiştirilebilir)
        """);
    return 0;
}

int Scan(string[] a)
{
    var target = a.FirstOrDefault(x => !x.StartsWith("--"));
    if (target is null) { Error("Taranacak dosya veya klasör belirtin."); return 2; }
    bool showAll = a.Contains("--all");

    using var cts = new CancellationTokenSource();
    Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); Console.WriteLine("\nİptal ediliyor..."); };

    // Servis çalışıyorsa taramayı o yapar (derin tarama motoru yalnızca serviste yüklüdür).
    // Servis dosyaları bu kullanıcının yetkisiyle açar. Tek tek temiz dosya listesi (--all) yalnızca yerel taramada var.
    if (!showAll && ServiceAsync().GetAwaiter().GetResult() is { } svcScan)
        return ScanViaService(svcScan, Path.GetFullPath(target), a.Contains("--quarantine"), cts.Token).GetAwaiter().GetResult();

    var scanner = ScannerFactory.Create(paths);
    PrintSignatureStatus(scanner);
    Write(ConsoleColor.DarkYellow, "Not: Derin tarama yalnızca koruma servisi üzerinden yapılır; bu tarama hızlı motorlarla.\n");
    Console.WriteLine($"Taranıyor: {Path.GetFullPath(target)}\n");

    var gate = new object();
    var summary = scanner.ScanPath(target, r =>
    {
        lock (gate)
        {
            switch (r.Verdict)
            {
                case Verdict.Infected:
                    Write(ConsoleColor.Red, $"[TEHDİT] {r.Path}\n         {r.ThreatName} ({r.Engine} motoru)\n");
                    break;
                case Verdict.Suspicious:
                    Write(ConsoleColor.Yellow, $"[ŞÜPHELİ] {r.Path}\n         {r.ThreatName} (yalnızca sezgisel, imzasız; dokunulmadı)\n");
                    break;
                case Verdict.Error:
                    if (showAll) Write(ConsoleColor.DarkYellow, $"[HATA]   {r.Path}: {r.Message}\n");
                    break;
                case Verdict.Skipped:
                    if (showAll) Write(ConsoleColor.DarkGray, $"[ATLANDI] {r.Path}: {r.Message}\n");
                    break;
                default:
                    if (showAll) Write(ConsoleColor.DarkGreen, $"[TEMİZ]  {r.Path}\n");
                    break;
            }
        }
    }, cts.Token);

    Console.WriteLine();
    Console.WriteLine($"Taranan: {summary.Scanned:N0}  Tehdit: {summary.Infected:N0}  Şüpheli: {summary.Suspicious:N0}  Atlanan: {summary.Skipped:N0}  " +
                      $"Okunamayan: {summary.Errors:N0}  Süre: {summary.Elapsed.TotalSeconds:0.0} sn");
    if (summary.Infected > 0)
    {
        Write(ConsoleColor.Red, $"{summary.Infected} tehdit bulundu.\n");
        if (a.Contains("--quarantine") && ServiceAsync().GetAwaiter().GetResult() is { } svc)
        {
            foreach (var t in summary.Threats.Where(t => t.IsThreat))
            {
                var r = svc.SendAsync(IpcCommands.HandleThreat, new() { ["path"] = t.Path }).GetAwaiter().GetResult();
                var ev = r.Ok ? r.As<DetectionEvent>() : null;
                Console.WriteLine(ev is null ? $"  Karantinaya alınamadı: {t.Path} — {r.Error}"
                    : $"  {ev.Action}: {ev.Path}{(ev.QuarantineId is null ? "" : $" (kimlik {ev.QuarantineId})")}{(ev.Error is null ? "" : $" — {ev.Error}")}");
            }
        }
        else if (a.Contains("--quarantine"))
        {
            var handler = new ThreatHandler(paths, () => ThreatAction.Quarantine);
            foreach (var t in summary.Threats.Where(t => t.IsThreat))
            {
                var ev = handler.HandleAsync(t, "Elle tarama").GetAwaiter().GetResult();
                Console.WriteLine($"  {ev.Action}: {ev.Path}{(ev.QuarantineId is null ? "" : $" (kimlik {ev.QuarantineId})")}{(ev.Error is null ? "" : $" — {ev.Error}")}");
            }
        }
        else Console.WriteLine("Karantinaya almak için komutu --quarantine ile tekrar çalıştırın.");
        return 1;
    }
    Write(ConsoleColor.Green, "Tehdit bulunamadı.\n");
    return summary.Scanned == 0 && summary.Errors > 0 ? 2 : 0;
}

async Task<int> ScanViaService(IpcClient svc, string target, bool quarantine, CancellationToken ct)
{
    var status = await svc.GetStatusAsync();
    Console.WriteLine($"Motorlar: hızlı imzalar ({status?.Signatures:N0} hash), derin tarama: {status?.DeepText ?? "bilinmiyor"}");
    Console.WriteLine($"Taranıyor (koruma servisi): {target}\n");
    var start = await svc.SendAsync(IpcCommands.ScanStart,
        new() { ["paths"] = System.Text.Json.JsonSerializer.Serialize(new[] { target }, IpcJson.Options) });
    if (!Report(start) || start.As<string>() is not { } id) return 2;

    ScanJobStatus? st = null;
    int shown = 0;
    bool cancelSent = false;
    while (true)
    {
        try { await Task.Delay(250, ct); }
        catch (OperationCanceledException)
        {
            if (!cancelSent) { cancelSent = true; await svc.SendAsync(IpcCommands.ScanCancel, new() { ["id"] = id }); }
        }
        var r = await svc.SendAsync(IpcCommands.ScanStatus, new() { ["id"] = id });
        if (r.As<ScanJobStatus>() is not { } now) { Error("Servisle bağlantı koptu; tarama yarıda kaldı."); return 2; }
        st = now;
        foreach (var t in st.Threats.Skip(shown))
            if (t.IsSuspicious) Write(ConsoleColor.Yellow, $"[ŞÜPHELİ] {t.Path}\n         {t.ThreatName} (yalnızca sezgisel, imzasız; dokunulmadı)\n");
            else Write(ConsoleColor.Red, $"[TEHDİT] {t.Path}\n         {t.ThreatName} ({t.Engine} motoru)\n");
        shown = st.Threats.Count;
        if (st.Done) break;
    }

    Console.WriteLine();
    var real = st.Threats.Where(t => t.IsThreat).ToList();
    int suspicious = st.Threats.Count - real.Count;
    Console.WriteLine($"Taranan: {st.Scanned:N0}  Tehdit: {real.Count:N0}  Şüpheli: {suspicious:N0}  Atlanan: {st.Skipped:N0}  " +
                      $"Okunamayan: {st.Errors:N0}  Süre: {st.ElapsedSeconds:0.0} sn{(st.Cancelled ? "  (iptal edildi)" : "")}");
    if (!st.DeepScanActive) Write(ConsoleColor.DarkYellow, "Not: Derin tarama motoru hazır değildi; tarama hızlı motorlarla yapıldı.\n");
    if (suspicious > 0)
        Write(ConsoleColor.Yellow, $"{suspicious} şüpheli dosya: karantinaya alınmadı. Güveniyorsanız 'divineguard allow <dosya>', değilse arayüzden karantinaya alın.\n");
    if (real.Count > 0)
    {
        Write(ConsoleColor.Red, $"{real.Count} tehdit bulundu.\n");
        if (quarantine)
            foreach (var t in real)
            {
                var r = await svc.SendAsync(IpcCommands.HandleThreat, new() { ["path"] = t.Path });
                var ev = r.Ok ? r.As<DetectionEvent>() : null;
                Console.WriteLine(ev is null ? $"  Karantinaya alınamadı: {t.Path} — {r.Error}"
                    : $"  {ev.Action}: {ev.Path}{(ev.QuarantineId is null ? "" : $" (kimlik {ev.QuarantineId})")}{(ev.Error is null ? "" : $" — {ev.Error}")}");
            }
        else Console.WriteLine("Karantinaya almak için komutu --quarantine ile tekrar çalıştırın.");
        return 1;
    }
    Write(ConsoleColor.Green, "Tehdit bulunamadı.\n");
    return st.Scanned == 0 && st.Errors > 0 ? 2 : 0;
}

async Task<int> Update(string[] a)
{
    int k = Array.IndexOf(a, "--auth-key");
    var client = await ServiceAsync();
    if (k >= 0)
    {
        if (k + 1 >= a.Length || string.IsNullOrWhiteSpace(a[k + 1])) { Error("--auth-key sonrasında anahtar yazın."); return 2; }
        if (client is not null)
        {
            var cur = (await client.SendAsync(IpcCommands.SettingsGet)).As<SettingsView>();
            if (cur is null) { Error("Servisten ayarlar alınamadı."); return 2; }
            var set = await client.SendAsync(IpcCommands.SettingsSet,
                new() { ["settings"] = System.Text.Json.JsonSerializer.Serialize(cur with { NewAuthKey = a[k + 1].Trim() }, IpcJson.Options) });
            if (!Report(set)) return 2;
        }
        else
        {
            paths.EnsureCreated();
            var s = Settings.Load(paths);
            s.AbuseChAuthKey = a[k + 1].Trim();
            s.Save(paths);
        }
        Console.WriteLine("Auth-Key kaydedildi.");
    }

    var kind = a.Contains("--full") ? UpdateKind.Full : a.Contains("--recent") ? UpdateKind.Recent : UpdateKind.Auto;

    // Servis çalışıyorsa güncellemeyi o yapsın: kurulumdan sonra veri klasörüne yalnızca servis yazabilir.
    if (client is not null)
    {
        var req = await client.SendAsync(IpcCommands.UpdateNow, kind == UpdateKind.Full ? new() { ["kind"] = "full" } : null);
        if (!req.Ok) { Error(req.Error ?? "Servis güncellemeyi başlatamadı."); return 2; }
        Console.WriteLine("Koruma servisi güncellemeyi yapıyor...");
        string? lastMsg = null;
        ServiceStatus? st;
        do
        {
            await Task.Delay(1000);
            st = await client.GetStatusAsync();
            if (st?.UpdateProgress is { } p && p != lastMsg) Console.WriteLine(lastMsg = p);
        } while (st?.UpdateInProgress == true);
        var m = SignatureManifest.Load(paths);
        Console.WriteLine($"İmzalar: {st?.Signatures:N0}");
        if (m.LastError is not null) { Write(ConsoleColor.DarkYellow, $"Not: {m.LastError}\n"); }
        return 0;
    }

    var updater = new SignatureUpdater(paths);
    var result = await updater.UpdateAsync(kind, new Progress<string>(m => Console.WriteLine(m)));

    switch (result.Status)
    {
        case UpdateStatus.Updated:
            Write(ConsoleColor.Green, result.Message + $" (+{result.Added:N0} yeni)\n");
            return 0;
        case UpdateStatus.UpToDate:
            Console.WriteLine(result.Message);
            return 0;
        default:
            Error(result.Message);
            return 2;
    }
}

int Info()
{
    var m = SignatureManifest.Load(paths);
    var db = HashDatabase.Load(paths.BulkHashDb);
    var custom = HashEngine.LoadNamedList(paths.CustomHashList);
    Console.WriteLine($"Veri klasörü     : {paths.Root}");
    Console.WriteLine($"MalwareBazaar    : {db.Count:N0} imza, {db.KnownFamilyCount:N0} aile");
    Console.WriteLine($"Özel imzalar     : {custom.Count:N0} ({paths.CustomHashList})");
    Console.WriteLine($"Son tam güncelleme: {Fmt(m.LastFullUpdate)}");
    Console.WriteLine($"Son kısa güncelleme: {Fmt(m.LastRecentUpdate)}");
    Console.WriteLine($"Auth-Key         : {(string.IsNullOrEmpty(Settings.Load(paths).EffectiveAuthKey) ? "yok" : "kayıtlı")}");
    if (m.LastError is not null) Write(ConsoleColor.DarkYellow, $"Son hata         : {m.LastError}\n");
    var live = new IpcClient().GetStatusAsync().GetAwaiter().GetResult();
    string quarantined;
    try { quarantined = $"{(live?.QuarantineCount ?? new QuarantineStore(paths).List().Count):N0} dosya"; }
    catch (UnauthorizedAccessException) { quarantined = "görülemiyor (servis kapalı, yönetici izni gerekir)"; }
    Console.WriteLine($"Karantina        : {quarantined}");

    Console.WriteLine();
    if (live is not null)
    {
        Write(ConsoleColor.Green, $"Koruma servisi  : ÇALIŞIYOR ✓ (sürüm {live.Version}{(live.RunningElevated ? "" : ", yönetici değil")})\n");
        Console.WriteLine($"Gerçek zamanlı   : {(live.RealTimeActive ? "açık" : "KAPALI")} — {live.FilesScanned:N0} dosya tarandı");
        if (live.RealTimeActive) Console.WriteLine($"İzlenen klasörler: {string.Join(", ", live.WatchedFolders)}");
        Console.WriteLine($"Süreç koruması   : {live.ProcessGuardMode}");
        Console.WriteLine($"Derin tarama     : {live.DeepText}{(live.DeepReady ? $" — {(live.DeepMode == "Full" ? "tam" : "hafif")} mod, veritabanı {live.DeepDbVersion}" : "")}");
        if (live.DeepState is "Failed" or "NotInstalled" && live.DeepDetail is { } dd) Write(ConsoleColor.DarkYellow, $"Derin tarama notu: {dd}\n");
        Console.WriteLine($"Tehdit eylemi    : {(live.ThreatAction == ThreatAction.Quarantine ? "karantinaya al" : "sadece bildir")}");
        if (live.UpdateInProgress) Console.WriteLine($"Güncelleme       : sürüyor — {live.UpdateProgress}");
        Console.WriteLine($"USB taraması     : {(live.UsbScanActive ? "açık" : "kapalı")}");
        foreach (var u in live.UsbScans ?? [])
            Console.WriteLine($"  {u.Drive} {u.Label}: {(u.Done ? u.Cancelled ? "yarıda kaldı" : "bitti" : "taranıyor")} — {u.Scanned:N0} dosya, {u.Threats} tehdit, {u.Suspicious} şüpheli");
        if (!string.IsNullOrEmpty(live.AppUpdateText)) Console.WriteLine($"Otomatik güncelleme: {live.AppUpdateText}");
    }
    else
    {
        var statusFile = Path.Combine(paths.LogsDir, "status.json");
        var last = File.Exists(statusFile) ? File.GetLastWriteTime(statusFile).ToString("dd.MM.yyyy HH:mm") : null;
        Write(ConsoleColor.DarkYellow, last is null ? "Koruma servisi  : hiç çalışmadı\n" : $"Koruma servisi  : ÇALIŞMIYOR (son görülme {last})\n");
    }
    return 0;

    static string Fmt(DateTimeOffset? t) => t?.ToLocalTime().ToString("dd.MM.yyyy HH:mm") ?? "hiç";
}

int SelfTest()
{
    var scanner = ScannerFactory.Create(paths);
    var eicar = EicarEngine.CreateTestBytes();
    var clean = Encoding.ASCII.GetBytes("Bu dosya temizdir.");

    var r1 = scanner.ScanStream(new MemoryStream(eicar), "<bellek:eicar>");
    var r2 = scanner.ScanStream(new MemoryStream(clean), "<bellek:temiz>");

    bool ok = r1.IsThreat && r1.ThreatName == EicarEngine.ThreatName && r2.Verdict == Verdict.Clean;
    Console.WriteLine($"EICAR örneği : {(r1.IsThreat ? "yakalandı ✓ " + r1.ThreatName : "YAKALANMADI ✗")}");
    Console.WriteLine($"Temiz örnek  : {(r2.Verdict == Verdict.Clean ? "temiz ✓" : "YANLIŞ ALARM ✗ " + r2.ThreatName)}");
    // Derin tarama motoru serviste: servis EICAR'ı bellekte, sıkıştırılmış hâlde ona sınatır.
    var deep = ServiceAsync().GetAwaiter().GetResult()?.SendAsync(IpcCommands.SelfTest).GetAwaiter().GetResult();
    if (deep is { Ok: true } && deep.As<string>() is { } name)
        Console.WriteLine($"Derin tarama : yakalandı ✓ {name} (zip içinde)");
    else if (deep is { Ok: false, Error: { } why } && !why.Contains("hazır değil"))
    {
        Console.WriteLine($"Derin tarama : YAKALANMADI ✗ {why}");
        ok = false;
    }
    else Console.WriteLine($"Derin tarama : {(deep is null ? "servis çalışmıyor" : "hazır değil")} (atlandı)");
    PrintSignatureStatus(scanner);
    Write(ok ? ConsoleColor.Green : ConsoleColor.Red, ok ? "Öz-sınama başarılı.\n" : "Öz-sınama BAŞARISIZ.\n");
    return ok ? 0 : 2;
}

async Task<int> Quarantine(string[] a)
{
    var sub = a.Length > 0 ? a[0].ToLowerInvariant() : "list";
    if (await ServiceAsync() is { } svc) return await QuarantineViaService(svc, sub, a);

    var store = new QuarantineStore(paths);
    switch (sub)
    {
        case "list":
            var items = store.List();
            if (items.Count == 0) { Console.WriteLine("Karantina boş."); return 0; }
            foreach (var i in items)
                Console.WriteLine($"{i.Id[..20]}  {i.QuarantinedAt.ToLocalTime():dd.MM.yyyy HH:mm}  {i.ThreatName}\n" +
                                  $"{"",20}  {i.OriginalPath} ({i.Length:N0} bayt)");
            Console.WriteLine($"\nToplam {items.Count} dosya. Kimliğin ilk karakterleri yeterlidir.");
            return 0;

        case "restore":
            if (a.Length < 2) { Error("Kimlik belirtin: quarantine restore <id>"); return 2; }
            var item = store.Find(a[1]);
            if (item is null) { Error($"Karantinada bulunamadı veya kimlik birden fazla öğeyle eşleşiyor: {a[1]}"); return 2; }
            // Önce izin listesine ekle; yoksa gerçek zamanlı koruma dosyayı hemen yine karantinaya alır.
            if (Hash256.TryParse(item.Sha256, out var h))
                new AllowList(paths.AllowList).Add(h, $"geri yüklendi: {item.ThreatName}");
            int to = Array.IndexOf(a, "--to");
            var dest = store.Restore(item.Id, to >= 0 && to + 1 < a.Length ? a[to + 1] : null);
            Write(ConsoleColor.Yellow, $"Geri yüklendi: {dest}\n");
            Console.WriteLine($"Dosya izin listesine eklendi ({paths.AllowList}); artık tehdit sayılmayacak.");
            return 0;

        case "delete":
            if (a.Length < 2) { Error("Kimlik belirtin: quarantine delete <id>"); return 2; }
            store.Remove(a[1]);
            Console.WriteLine("Kalıcı olarak silindi.");
            return 0;

        default:
            Error($"Bilinmeyen karantina komutu: {sub}");
            return 2;
    }
}

async Task<int> QuarantineViaService(IpcClient svc, string sub, string[] a)
{
    var list = await svc.SendAsync(IpcCommands.QuarantineList);
    if (!Report(list)) return 2;
    var items = list.As<List<QuarantineInfo>>() ?? [];
    if (sub == "list")
    {
        if (items.Count == 0) { Console.WriteLine("Karantina boş."); return 0; }
        foreach (var i in items)
            Console.WriteLine($"{i.Id[..20]}  {i.QuarantinedAt.ToLocalTime():dd.MM.yyyy HH:mm}  {i.ThreatName}\n" +
                              $"{"",20}  {i.OriginalPath} ({i.Length:N0} bayt)");
        Console.WriteLine($"\nToplam {items.Count} dosya. Kimliğin ilk karakterleri yeterlidir.");
        return 0;
    }
    if (sub is not ("restore" or "delete")) { Error($"Bilinmeyen karantina komutu: {sub}"); return 2; }
    if (a.Length < 2) { Error($"Kimlik belirtin: quarantine {sub} <id>"); return 2; }
    var match = items.Where(i => i.Id.StartsWith(a[1], StringComparison.OrdinalIgnoreCase)).ToList();
    if (match.Count != 1) { Error($"Karantinada bulunamadı veya kimlik birden fazla öğeyle eşleşiyor: {a[1]}"); return 2; }

    var args = new Dictionary<string, string> { ["id"] = match[0].Id };
    int to = Array.IndexOf(a, "--to");
    if (sub == "restore" && to >= 0 && to + 1 < a.Length) args["to"] = Path.GetFullPath(a[to + 1]);
    var r = await svc.SendAsync(sub == "restore" ? IpcCommands.QuarantineRestore : IpcCommands.QuarantineDelete, args);
    if (!Report(r)) return 2;
    if (sub == "restore")
    {
        Write(ConsoleColor.Yellow, $"Geri yüklendi: {r.As<string>() ?? match[0].OriginalPath}\n");
        Console.WriteLine("Dosya izin listesine eklendi; artık tehdit sayılmayacak.");
    }
    else Console.WriteLine("Kalıcı olarak silindi.");
    return 0;
}

int History()
{
    var events = new ThreatHandler(paths).ReadHistory(50);
    if (events.Count == 0) { Console.WriteLine("Henüz tespit yok."); return 0; }
    foreach (var e in events)
        Console.WriteLine($"{e.Time.ToLocalTime():dd.MM.yyyy HH:mm:ss}  {e.ThreatName}  [{e.Action}]  {e.Source}\n    {e.Path}");
    return 0;
}

void PrintSignatureStatus(Scanner scanner)
{
    var hash = scanner.Engines.OfType<HashEngine>().FirstOrDefault();
    var count = hash?.SignatureCount ?? 0;
    Console.WriteLine($"Motorlar: {string.Join(", ", scanner.Engines.Select(e => e.Name))} — {count:N0} hash imzası");
    if (count == 0)
        Write(ConsoleColor.DarkYellow, "Uyarı: Hash imzası yok. 'divineguard update --auth-key <ANAHTAR>' ile indirin.\n");
}

static void Write(ConsoleColor color, string text)
{
    var old = Console.ForegroundColor;
    Console.ForegroundColor = color;
    Console.Write(text);
    Console.ForegroundColor = old;
}

static void Error(string msg) => Write(ConsoleColor.Red, "Hata: " + msg + "\n");

async Task<int> AppControl(string[] a)
{
    var sub = a.Length > 0 ? a[0].ToLowerInvariant() : "status";
    if (await ServiceAsync() is not { } svc) { Error("Koruma servisi çalışmıyor."); return 2; }
    var st = await svc.GetStatusAsync();
    if (st is null) { Error("Servis durumu okunamadı."); return 2; }

    if (sub == "status")
    {
        var mode = st.AppControlMode switch { "Audit" => "denetim modu (engellemez, kaydeder)", "Enforce" => "engelleme modu", _ => "kurulu değil" };
        Console.WriteLine($"App Control      : {mode}");
        if (st.AppControlMode != "Kapalı")
        {
            Console.WriteLine($"Onaylı dosya     : {st.AppControlApproved:N0}");
            Console.WriteLine($"Son yükleme      : {(st.AppControlLastDeploy is { } t ? t.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss") : "henüz yok")}");
            if (st.AppControlError is { } e) Console.WriteLine($"Son hata         : {e}");
            if (!st.DeepReady) Console.WriteLine("Not              : Derin tarama hazır değil; hazır olana kadar yeni dosya onaylanmaz.");
        }
        Console.WriteLine($"Microsoft Defender: {(st.DefenderText.Length > 0 ? st.DefenderText : "DivineGuard dokunmuyor")}");
        if (st.DefenderError is { } de) Console.WriteLine($"Defender uyarısı : {de}");
        return 0;
    }

    if (sub == "inventory")
    {
        if (st.AppControlMode == "Kapalı") { Error("App Control kurulu değil. Önce: scripts\\appcontrol.ps1 -Mode Audit"); return 2; }
        if (!st.DeepReady) { Error("Derin tarama henüz hazır değil; birkaç dakika sonra tekrar deneyin."); return 2; }
        List<string> folders = a.Length > 1 ? [.. a.Skip(1).Select(Path.GetFullPath)]
            : [.. new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
                          Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                          Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile))! }
                .Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase)];
        Console.WriteLine("Taranıyor (temiz programlar onaylanır): " + string.Join(", ", folders));
        var start = await svc.SendAsync(IpcCommands.ScanStart, new() { ["paths"] = System.Text.Json.JsonSerializer.Serialize(folders, IpcJson.Options) });
        if (!Report(start)) return 2;
        var id = start.As<string>()!;
        int before = st.AppControlApproved;
        while (true)
        {
            await Task.Delay(2000);
            var r = await svc.SendAsync(IpcCommands.ScanStatus, new() { ["id"] = id });
            if (!Report(r)) return 2;
            var js = r.As<ScanJobStatus>()!;
            Console.Write($"\r{js.Scanned:N0} dosya tarandı, {js.Threats.Count} tehdit, {js.ElapsedSeconds:N0} sn   ");
            if (!js.Done) continue;
            Console.WriteLine();
            foreach (var t in js.Threats) Console.WriteLine($"  {(t.IsSuspicious ? "ŞÜPHELİ (onaylanmadı)" : "TEHDİT")}: {t.ThreatName} — {t.Path}");
            await Task.Delay(3000); // son onaylar politikaya yüklensin
            var after = await svc.GetStatusAsync();
            Console.WriteLine($"Bitti. Yeni onaylanan: {(after?.AppControlApproved ?? before) - before:N0}, toplam onaylı: {after?.AppControlApproved:N0}.");
            return js.Threats.Any(t => t.IsThreat) ? 1 : js.Threats.Count > 0 ? 3 : 0;
        }
    }

    Error("Kullanım: divineguard appcontrol status | inventory [klasör...]");
    return 2;
}

async Task<int> Allow(string[] a)
{
    if (a.Length == 0) { Error("Kullanım: divineguard allow <dosya...>"); return 2; }
    if (await ServiceAsync() is not { } svc) { Error("Koruma servisi çalışmıyor."); return 2; }
    int failed = 0;
    foreach (var f in a)
    {
        var r = await svc.SendAsync(IpcCommands.AllowAdd, new() { ["path"] = Path.GetFullPath(f) });
        if (Report(r)) Console.WriteLine($"İzin verildi: {f}\n  SHA-256 {r.As<string>()} (dosya değişirse izin geçersiz olur)");
        else failed++;
    }
    return failed > 0 ? 2 : 0;
}

async Task<int> Pause(string[] a)
{
    if (a.Length != 1 || !int.TryParse(a[0], out var minutes) || minutes < 0 || minutes > 1440)
    { Error("Kullanım: divineguard pause <dakika (1-1440) | 0 = yeniden başlatılana kadar>"); return 2; }
    if (await ServiceAsync() is not { } svc) { Error("Koruma servisi çalışmıyor."); return 2; }
    var r = await svc.SendAsync(IpcCommands.ProtectionPause, new() { ["minutes"] = minutes.ToString() });
    if (!Report(r)) return 2;
    Write(ConsoleColor.Yellow, $"Koruma duraklatıldı: {r.As<ServiceStatus>()?.PauseText}. Açmak için: divineguard resume\n");
    return 0;
}

async Task<int> Resume()
{
    if (await ServiceAsync() is not { } svc) { Error("Koruma servisi çalışmıyor."); return 2; }
    if (!Report(await svc.SendAsync(IpcCommands.ProtectionResume))) return 2;
    Write(ConsoleColor.Green, "Koruma yeniden açık.\n");
    return 0;
}

async Task<int> Upgrade()
{
    if (await ServiceAsync() is not { } svc) { Error("Koruma servisi çalışmıyor."); return 2; }
    Console.WriteLine("Yeni sürüm denetleniyor...");
    var r = await svc.SendAsync(IpcCommands.AppUpdate, timeout: TimeSpan.FromMinutes(10));
    if (!Report(r)) return 2;
    var msg = r.As<string>() ?? "";
    Write(msg.StartsWith("Güncelleme başarısız") ? ConsoleColor.Red : ConsoleColor.Green, msg + "\n");
    return msg.StartsWith("Güncelleme başarısız") ? 1 : 0;
}

async Task<int> Exclude(string[] a)
{
    var sub = a.FirstOrDefault()?.ToLowerInvariant();
    if (sub is not ("list" or "add" or "remove") || (sub != "list" && a.Length < 2))
    { Error("Kullanım: divineguard exclude list | add <yol...> | remove <yol...>"); return 2; }
    if (await ServiceAsync() is not { } svc) { Error("Koruma servisi çalışmıyor."); return 2; }
    var got = await svc.SendAsync(IpcCommands.SettingsGet);
    if (!Report(got) || got.As<SettingsView>() is not { } view) return 2;
    var list = view.Exclusions ?? [];
    if (sub == "list")
    {
        if (list.Count == 0) Console.WriteLine("Tarama dışında bırakılan yol yok.");
        foreach (var p in list) Console.WriteLine($"  {p}{(Directory.Exists(p) ? "\\ (klasör)" : File.Exists(p) ? " (dosya)" : " (bulunamadı)")}");
        return 0;
    }
    var paths = a.Skip(1).Select(p => Path.GetFullPath(p).TrimEnd('\\')).ToList();
    var updated = sub == "add"
        ? list.Concat(paths.Where(p => !list.Contains(p, StringComparer.OrdinalIgnoreCase))).ToList()
        : list.Where(p => !paths.Contains(p.TrimEnd('\\'), StringComparer.OrdinalIgnoreCase)).ToList();
    if (sub == "add" && paths.FirstOrDefault(p => !Directory.Exists(p) && !File.Exists(p)) is { } missing)
        Write(ConsoleColor.DarkYellow, $"Uyarı: {missing} şu an yok; oluşturulunca klasör olarak dışarıda kalır.\n");
    if (updated.Count == list.Count && sub == "remove") { Error("Listede böyle bir yol yok."); return 2; }
    var r = await svc.SendAsync(IpcCommands.SettingsSet,
        new() { ["settings"] = System.Text.Json.JsonSerializer.Serialize(view with { Exclusions = updated }, IpcJson.Options) });
    if (!Report(r)) return 2;
    Write(ConsoleColor.Green, sub == "add" ? "Tarama dışında bırakıldı:\n" : "Yeniden taranacak:\n");
    foreach (var p in paths) Console.WriteLine($"  {p}");
    return 0;
}
