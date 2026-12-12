using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using DivineGuard.Core.Ipc;

namespace DivineGuard.Service;

/// <summary>
/// Arayüzün bağlandığı adlandırılmış kanal sunucusu.
/// Güvenlik: kanala yalnızca bu bilgisayarda oturum açmış kullanıcılar bağlanabilir (ağdan erişim reddedilir).
/// Yönetici gerektiren komutlarda istemcinin kimliğine bürünülerek yükseltilmiş yönetici olup olmadığına bakılır.
/// </summary>
public sealed class PipeServer(ProtectionEngine engine, ILogger log, string? pipeNameOverride = null)
{
    private readonly string pipeName = pipeNameOverride ?? IpcJson.PipeName;

    private const int MaxInstances = 8;

    public async Task RunAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                server = NamedPipeServerStreamAcl.Create(pipeName, PipeDirection.InOut, MaxInstances,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, CreateSecurity());
            }
            catch (IOException ex)
            {
                // Tüm örnekler meşgul; biraz bekle.
                log.LogDebug(ex, "Kanal örneği oluşturulamadı.");
                await Task.Delay(200, ct);
                continue;
            }

            try
            {
                await server.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException)
            {
                await server.DisposeAsync();
                break;
            }
            _ = Task.Run(() => ServeAsync(server, ct), ct);
        }
    }

    private async Task ServeAsync(NamedPipeServerStream server, CancellationToken ct)
    {
        await using (server)
        {
            try
            {
                using var reader = new StreamReader(server, Encoding.UTF8, false, leaveOpen: true);
                await using var writer = new StreamWriter(server, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };

                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(10));
                var line = await reader.ReadLineAsync(timeout.Token);
                if (line is null) return;

                IpcResponse response;
                IpcRequest? req = null;
                try { req = JsonSerializer.Deserialize<IpcRequest>(line, IpcJson.Options); }
                catch (JsonException) { }

                if (req is null) response = IpcResponse.Fail("Geçersiz istek.");
                else
                {
                    var client = GetClient(server);
                    try { response = await engine.HandleAsync(req, client, ct); }
                    finally { client.Identity?.Dispose(); }
                }

                await writer.WriteLineAsync(JsonSerializer.Serialize(response, IpcJson.Options).AsMemory(), ct);
            }
            catch (Exception ex) when (ex is IOException or OperationCanceledException)
            {
                log.LogDebug(ex, "İstemci bağlantısı kapandı.");
            }
        }
    }

    /// <summary>
    /// İstemcinin kimliği ve yükseltilmiş (UAC onaylı) yönetici olup olmadığı. UAC açıkken normal pencereden gelen
    /// bir yöneticinin belirteci filtrelenmiştir ve yönetici sayılmaz; bu bilerek böyle. Kimlik, taramalarda
    /// dosyaları istemcinin yetkisiyle açmak için kullanılır.
    /// </summary>
    private static ClientInfo GetClient(NamedPipeServerStream server)
    {
        bool admin = false;
        WindowsIdentity? identity = null;
        try
        {
            server.RunAsClient(() =>
            {
                identity = WindowsIdentity.GetCurrent(TokenAccessLevels.MaximumAllowed);
                admin = identity.IsSystem || new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            identity?.Dispose();
            return new ClientInfo(false, null);
        }
        return new ClientInfo(admin, identity);
    }

    private static PipeSecurity CreateSecurity()
    {
        var sec = new PipeSecurity();
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // Servis konsoldan normal kullanıcı olarak çalıştırılırsa (geliştirme) kendisi de yeni örnek açabilmeli.
        using var me = WindowsIdentity.GetCurrent();
        if (me.User is { } user)
            sec.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
        return sec;
    }
}
