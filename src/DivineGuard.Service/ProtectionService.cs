using DivineGuard.Core;
using DivineGuard.Core.Updates;

namespace DivineGuard.Service;

/// <summary>
/// DivineGuard'ın arka plan servisi: korumayı başlatır, arayüz kanalını açar, imzaları zamanında günceller
/// ve durumunu her 15 saniyede logs\status.json'a yazar (komut satırı aracı bunu okur).
/// </summary>
public sealed class ProtectionService(DivineGuardPaths paths, ILogger<ProtectionService> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        log.LogInformation("DivineGuard başlıyor. Veri klasörü: {Root}", paths.Root);
        await using var engine = new ProtectionEngine(paths, log);
        await engine.ApplySettingsAsync();

        var pipe = new PipeServer(engine, log);
        var pipeTask = pipe.RunAsync(stoppingToken);

        // İlk açılışta imza yoksa veya eskiyse hemen güncelle (arka planda; koruma beklemez).
        // Aralık 0 ise otomatik güncelleme kapalıdır: yalnızca kullanıcı isteyince güncellenir.
        if (Settings.Load(paths).UpdateIntervalMinutes > 0)
            _ = Task.Run(() => engine.UpdateAsync(UpdateKind.Auto, stoppingToken), stoppingToken);

        var nextUpdate = NextUpdate(Settings.Load(paths).UpdateIntervalMinutes);
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(15));
        try
        {
            do
            {
                // Bu döngüdeki beklenmedik bir hata koruma servisini kapatmamalı: kaydet ve devam et.
                try
                {
                    var interval = Settings.Load(paths).UpdateIntervalMinutes;
                    if (interval > 0 && DateTimeOffset.Now >= nextUpdate)
                    {
                        _ = Task.Run(() => engine.UpdateAsync(UpdateKind.Auto, stoppingToken), stoppingToken);
                        nextUpdate = NextUpdate(interval);
                    }
                    else if (interval <= 0) nextUpdate = DateTimeOffset.MaxValue;
                    else if (nextUpdate == DateTimeOffset.MaxValue) nextUpdate = NextUpdate(interval); // yeniden açıldı
                    engine.WriteStatusFile();
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    log.LogError(ex, "Servis döngüsünde hata (koruma sürüyor).");
                }
            }
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (OperationCanceledException) { }

        try { await pipeTask; } catch (OperationCanceledException) { }
        log.LogInformation("DivineGuard durdu.");
    }

    private static DateTimeOffset NextUpdate(int minutes) =>
        minutes <= 0 ? DateTimeOffset.MaxValue : DateTimeOffset.Now.AddMinutes(Math.Max(5, minutes));
}
