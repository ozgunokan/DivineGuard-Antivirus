using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using DivineGuard.Core.Ipc;

namespace DivineGuard.App.Services;

/// <summary>
/// Yönetici isteyen işlemler (ayar değiştirme, karantinadan geri yükleme). Arayüz normal kullanıcı olarak çalışır;
/// böyle bir işlemde Windows UAC onayı istenir, onaylanırsa DivineGuard kısa süreliğine yönetici olarak açılıp
/// yalnızca o tek isteği servise iletir ve kapanır (Windows Defender'ın yaptığı gibi).
/// </summary>
public static partial class Elevation
{
    public const string HelperArg = "--elevated-request";
    private static readonly string[] AllowedCommands = [IpcCommands.SettingsSet, IpcCommands.QuarantineRestore, IpcCommands.ProtectionPause];

    public static bool IsElevated
    {
        get
        {
            using var id = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    /// <summary>
    /// İsteği servise gönderir; servis yönetici izni isterse UAC onayıyla yükseltilmiş yardımcı üzerinden yeniden dener.
    /// Kullanıcı onay penceresinde "Hayır" derse "Yönetici izni verilmedi." hatası döner.
    /// </summary>
    public static async Task<IpcResponse> SendAsAdminAsync(IpcClient client, string command, Dictionary<string, string> args)
    {
        var r = await client.SendAsync(command, args);
        if (!r.AdminRequired || IsElevated) return r;
        return await SendViaHelperAsync(new IpcRequest(command, args));
    }

    private static async Task<IpcResponse> SendViaHelperAsync(IpcRequest request)
    {
        var name = "DivineGuard.Elevate." + Guid.NewGuid().ToString("N");
        await using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 0, 0, HelperPipeSecurity());

        Process helper;
        try
        {
            helper = Process.Start(new ProcessStartInfo(Environment.ProcessPath!, $"{HelperArg} {name}")
            {
                UseShellExecute = true,
                Verb = "runas",
            }) ?? throw new InvalidOperationException();
        }
        catch (Win32Exception)
        {
            return IpcResponse.Fail("Yönetici izni verilmedi; değişiklik uygulanmadı.");
        }

        using (helper)
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            try
            {
                await server.WaitForConnectionAsync(timeout.Token);
                // Kanala yalnızca az önce başlattığımız yardımcı bağlanabilir: isteği (anahtar içerebilir) başkasına verme.
                if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out uint pid) || pid != helper.Id)
                    return IpcResponse.Fail("Beklenmeyen bir program bağlandı; işlem iptal edildi.");

                using var reader = new StreamReader(server, Encoding.UTF8, false, leaveOpen: true);
                await using var writer = new StreamWriter(server, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
                await writer.WriteLineAsync(JsonSerializer.Serialize(request, IpcJson.Options).AsMemory(), timeout.Token);
                var line = await reader.ReadLineAsync(timeout.Token);
                return line is null ? IpcResponse.Fail("Yönetici işlemi yanıt vermedi.")
                    : JsonSerializer.Deserialize<IpcResponse>(line, IpcJson.Options) ?? IpcResponse.Fail("Geçersiz yanıt.");
            }
            catch (Exception ex) when (ex is OperationCanceledException or IOException or JsonException)
            {
                return IpcResponse.Fail("Yönetici işlemi tamamlanamadı: " + ex.Message);
            }
        }
    }

    /// <summary>
    /// Yükseltilmiş yardımcı: isteği arayüzden alır, servise iletir, yanıtı geri yazar. Pencere açmaz.
    /// Yalnızca DivineGuard arayüzünden gelen ve yönetici isteyen iki komutu iletir.
    /// </summary>
    public static async Task<int> RunHelperAsync(string pipeName)
    {
        try
        {
            await using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(10_000);

            // Kanalı açan program bizim exe'miz olmalı (başka bir program bizi yönetici olarak açıp istek dikte edemesin).
            if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint pid)) return 2;
            using (var owner = Process.GetProcessById((int)pid))
                if (!string.Equals(owner.MainModule?.FileName, Environment.ProcessPath, StringComparison.OrdinalIgnoreCase)) return 2;

            using var reader = new StreamReader(pipe, Encoding.UTF8, false, leaveOpen: true);
            await using var writer = new StreamWriter(pipe, new UTF8Encoding(false), leaveOpen: true) { AutoFlush = true };
            var line = await reader.ReadLineAsync();
            var req = line is null ? null : JsonSerializer.Deserialize<IpcRequest>(line, IpcJson.Options);

            IpcResponse resp = req is null || !AllowedCommands.Contains(req.Command)
                ? IpcResponse.Fail("Bu işlem yönetici yardımcısıyla yapılamaz.")
                : await new IpcClient().SendAsync(req.Command, req.Args);
            await writer.WriteLineAsync(JsonSerializer.Serialize(resp, IpcJson.Options));
            return resp.Ok ? 0 : 1;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or JsonException or InvalidOperationException or Win32Exception or ArgumentException)
        {
            return 2;
        }
    }

    /// <summary>Bu kullanıcı ve Yöneticiler (başka bir yöneticinin parolasıyla onaylanan UAC için) bağlanabilir.</summary>
    private static PipeSecurity HelperPipeSecurity()
    {
        var sec = new PipeSecurity();
        using var me = WindowsIdentity.GetCurrent();
        sec.AddAccessRule(new PipeAccessRule(me.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return sec;
    }

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeClientProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint processId);
}
