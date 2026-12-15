using DivineGuard.Core;
using DivineGuard.Service;

// Windows Servisi olarak çalışır; konsoldan başlatılırsa normal bir uygulama gibi çalışır (test için).
var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(o => o.ServiceName = "DivineGuard");
SafeLoggerProvider.WrapEventLog(builder.Services); // olay günlüğü yazılamazsa (Windows kapanırken) servis çökmesin
builder.Services.AddSingleton(new DivineGuardPaths());
builder.Services.AddHostedService<ProtectionService>();

builder.Build().Run();
