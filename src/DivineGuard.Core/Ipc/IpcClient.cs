using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace DivineGuard.Core.Ipc;

/// <summary>
/// Arayüzün servisle konuştuğu istemci. Her istek ayrı bir bağlantıdır: bir JSON satırı gönderilir,
/// bir JSON satırı okunur. Servis yönetici gerektiren işlemlerde istemcinin kimliğine bakar; bu yüzden
/// kanal kimliğe bürünme (Impersonation) izniyle açılır.
/// </summary>
public sealed class IpcClient(string? pipeName = null)
{
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(2);

    public async Task<IpcResponse> SendAsync(string command, Dictionary<string, string>? args = null,
        TimeSpan? timeout = null, CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout ?? TimeSpan.FromSeconds(30));
        try
        {
            await using var pipe = new NamedPipeClientStream(".", pipeName ?? IpcJson.PipeName, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
            await pipe.ConnectAsync((int)ConnectTimeout.TotalMilliseconds, cts.Token);

            var line = JsonSerializer.Serialize(new IpcRequest(command, args), IpcJson.Options);
            await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
            using var reader = new StreamReader(pipe, Encoding.UTF8, false, leaveOpen: true);
            await writer.WriteLineAsync(line.AsMemory(), cts.Token);

            var reply = await reader.ReadLineAsync(cts.Token);
            return reply is null
                ? IpcResponse.Fail("Servis yanıt vermedi.")
                : JsonSerializer.Deserialize<IpcResponse>(reply, IpcJson.Options) ?? IpcResponse.Fail("Geçersiz yanıt.");
        }
        catch (TimeoutException)
        {
            return IpcResponse.Fail("Koruma servisi çalışmıyor.");
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return IpcResponse.Fail("Servis zamanında yanıt vermedi.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return IpcResponse.Fail("Servisle iletişim kurulamadı: " + ex.Message);
        }
    }

    public async Task<ServiceStatus?> GetStatusAsync(CancellationToken ct = default)
    {
        var r = await SendAsync(IpcCommands.Status, timeout: TimeSpan.FromSeconds(5), ct: ct);
        return r.Ok ? r.As<ServiceStatus>() : null;
    }
}
