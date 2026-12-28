using System.ComponentModel;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;

namespace Eop458;

public static class WinTransport
{
    public static Response Send(string pipeName, Request req)
    {
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.None);
        pipe.Connect(20000);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        writer.WriteLine(JsonSerializer.Serialize(req, JsonOpts.Options));
        string? line = reader.ReadLine();
        if (line == null) throw new IOException("no response from broker");
        return JsonSerializer.Deserialize<Response>(line, JsonOpts.Options) ?? new Response { Detail = "empty response" };
    }
}

public sealed class BrokerService : ServiceBase
{
    private readonly string _configPath;
    private CancellationTokenSource? _cts;
    private Task? _task;

    public BrokerService(string name, string configPath)
    {
        ServiceName = name;
        _configPath = configPath;
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        _cts = new CancellationTokenSource();
        _task = Task.Run(() => BrokerEngine.RunAsync(_configPath, _cts.Token));
    }

    protected override void OnStop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _task?.Wait(5000); } catch { }
    }
}

public static class BrokerEngine
{
    private static readonly object LogLock = new();

    public static void Log(BrokerConfig cfg, string msg)
    {
        try
        {
            string dir = Path.Combine(cfg.Root, "out");
            Directory.CreateDirectory(dir);
            lock (LogLock)
                File.AppendAllText(Path.Combine(dir, "broker.log"), DateTime.UtcNow.ToString("O") + " " + msg + "\n");
        }
        catch { }
    }

    public static async Task RunAsync(string configPath, CancellationToken ct)
    {
        BrokerConfig cfg = BrokerConfig.Load(configPath);
        string self = WindowsIdentity.GetCurrent().Name;
        Log(cfg, $"START guard={cfg.Guard} pipe={cfg.Pipe} identity={self} runtime={Environment.Version}");

        try { Environment.SetEnvironmentVariable("DOTNET_STARTUP_HOOKS", null); } catch { }
        try { Environment.SetEnvironmentVariable("EOP458_HOOK_LOG", cfg.HookLog); } catch { }

        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream pipe;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(cfg.Pipe, PipeDirection.InOut, 10,
                    PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, BuildPipeSecurity());
            }
            catch (Exception ex)
            {
                Log(cfg, "PIPE_ERROR " + ex.GetType().Name + ": " + ex.Message);
                try { await Task.Delay(500, ct); } catch { break; }
                continue;
            }

            try { await pipe.WaitForConnectionAsync(ct); }
            catch (OperationCanceledException) { pipe.Dispose(); break; }

            try { Handle(pipe, cfg); }
            catch (Exception ex) { Log(cfg, "HANDLE_ERROR " + ex.GetType().Name + ": " + ex.Message); }
            finally { try { pipe.Dispose(); } catch { } }
        }

        Log(cfg, "STOP");
    }

    private static void Handle(NamedPipeServerStream pipe, BrokerConfig cfg)
    {
        using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
        string? line = reader.ReadLine();
        if (line == null) return;
        Request? req;
        try { req = JsonSerializer.Deserialize<Request>(line, JsonOpts.Options); }
        catch { return; }
        if (req == null) return;

        var caller = ClientIdentity(pipe);
        using var me = WindowsIdentity.GetCurrent();
        Log(cfg, $"REQ op={req.Op} name={(req.Name ?? "").Replace("\0", "\\0")} guard={cfg.Guard} caller={caller.name} broker={me.Name}");

        Response resp;
        try
        {
            resp = Engine.Handle(req, cfg, caller.name, me.Name, Environment.Version.ToString(), me.IsSystem);
        }
        catch (Exception ex)
        {
            resp = new Response { Ok = false, Reason = "exception", Detail = ex.GetType().Name + ": " + ex.Message };
        }
        try { writer.WriteLine(JsonSerializer.Serialize(resp, JsonOpts.Options)); } catch { }
    }

    private static (string? name, string? sid) ClientIdentity(NamedPipeServerStream pipe)
    {
        string? name = null;
        string? sid = null;
        var t = new Thread(() =>
        {
            try
            {
                pipe.RunAsClient(() =>
                {
                    using var wi = WindowsIdentity.GetCurrent();
                    name = wi.Name;
                    sid = wi.User?.Value;
                });
            }
            catch { }
        });
        t.IsBackground = true;
        t.Start();
        t.Join(5000);
        return (name, sid);
    }

    private static PipeSecurity BuildPipeSecurity()
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return ps;
    }
}
