using DivineGuard.Service;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.EventLog;

namespace DivineGuard.Tests;

public class SafeLoggerTests
{
    private sealed class ThrowingProvider : ILoggerProvider
    {
        public ILogger CreateLogger(string categoryName) => new Throwing();
        public void Dispose() { }
        private sealed class Throwing : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                throw new InvalidOperationException("Olay günlüğü hizmeti çalışmıyor.");
        }
    }

    [Fact]
    public void FailingLogger_DoesNotThrow()
    {
        // Gerçek durum: Windows kapanırken olay günlüğü servisi DivineGuard'dan önce duruyor.
        using var factory = LoggerFactory.Create(b => b.AddProvider(new SafeLoggerProvider(new ThrowingProvider())));
        factory.CreateLogger("test").LogWarning("DivineGuard durdu.");
    }

    [Fact]
    public void WindowsServiceHost_EventLogProviderIsWrapped()
    {
        var services = new ServiceCollection();
        services.AddLogging(b => b.AddEventLog());
        Assert.Contains(services, d => d.ImplementationType == typeof(EventLogLoggerProvider));

        SafeLoggerProvider.WrapEventLog(services);

        Assert.DoesNotContain(services, d => d.ImplementationType == typeof(EventLogLoggerProvider));
        using var sp = services.BuildServiceProvider();
        Assert.Contains(sp.GetServices<ILoggerProvider>(), p => p is SafeEventLogLoggerProvider);
    }
}

public class YaraLineEndingTests
{
    [Fact]
    public void CrlfRuleFile_IsCopiedWithLfEndings_LfFileIsUsedAsIs()
    {
        using var env = new TempEnv();
        var crlf = Path.Combine(env.Root, "a.yara");
        var lf = Path.Combine(env.Root, "b.yara");
        File.WriteAllText(crlf, "rule a\r\n{\r\n  condition: true\r\n}\r\n");
        File.WriteAllText(lf, "rule b\n{\n  condition: true\n}\n");
        var dir = Path.Combine(env.Root, "kopya");

        var copy = DivineGuard.Core.DeepScan.DeepScanEngine.WithUnixLineEndings(crlf, dir, 7);
        Assert.NotEqual(crlf, copy);
        Assert.Equal("0007-a.yara", Path.GetFileName(copy));
        Assert.Equal("rule a\n{\n  condition: true\n}\n", File.ReadAllText(copy));
        Assert.Equal(lf, DivineGuard.Core.DeepScan.DeepScanEngine.WithUnixLineEndings(lf, dir, 8));
    }
}
