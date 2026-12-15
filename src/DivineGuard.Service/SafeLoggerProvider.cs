using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.EventLog;

namespace DivineGuard.Service;

/// <summary>
/// Bir günlük yazıcısının hatası servisi düşürmesin. Windows kapanırken olay günlüğü servisi DivineGuard'dan
/// önce durur; DivineGuard'ın kapanış satırları ("durdu", "Defender geri açıldı") olay günlüğüne yazılamaz ve
/// EventLog yazıcısının istisnası (AggregateException) servisi çökertiyordu.
/// </summary>
public sealed class SafeLoggerProvider(ILoggerProvider inner) : ILoggerProvider
{
    public ILogger CreateLogger(string categoryName) => new SafeLogger(inner.CreateLogger(categoryName));

    public void Dispose() => inner.Dispose();

    /// <summary>Hizmetlerdeki Windows olay günlüğü yazıcılarını bu sarmalayıcıyla değiştirir.</summary>
    public static void WrapEventLog(IServiceCollection services)
    {
        var found = services.Where(d => d.ServiceType == typeof(ILoggerProvider) && d.ImplementationType == typeof(EventLogLoggerProvider)).ToList();
        if (found.Count == 0) return;
        foreach (var d in found) services.Remove(d);
        services.TryAddEnumerable(ServiceDescriptor.Singleton<ILoggerProvider, SafeEventLogLoggerProvider>());
    }

    private sealed class SafeLogger(ILogger inner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => inner.BeginScope(state);

        public bool IsEnabled(LogLevel logLevel)
        {
            try { return inner.IsEnabled(logLevel); }
            catch (Exception) { return false; }
        }

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            // Günlük yazılamadıysa yapılacak bir şey yok; korumanın çalışmaya devam etmesi önemli.
            try { inner.Log(logLevel, eventId, state, exception, formatter); }
            catch (Exception) { }
        }
    }
}

/// <summary>Olay günlüğü yazıcısı (ayarlarıyla birlikte), <see cref="SafeLoggerProvider"/> ile sarılmış.</summary>
[ProviderAlias("EventLog")]
public sealed class SafeEventLogLoggerProvider(Microsoft.Extensions.Options.IOptions<EventLogSettings> options) : ILoggerProvider
{
    private readonly SafeLoggerProvider _safe = new(new EventLogLoggerProvider(options));

    public ILogger CreateLogger(string categoryName) => _safe.CreateLogger(categoryName);

    public void Dispose() => _safe.Dispose();
}
