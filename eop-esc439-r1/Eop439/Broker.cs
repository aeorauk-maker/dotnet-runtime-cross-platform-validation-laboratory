using System.DirectoryServices;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;

namespace Eop439;

public sealed class BrokerService : ServiceBase
{
    private readonly BrokerConfig _cfg;
    private readonly string _configPath;
    private CancellationTokenSource? _cts;
    private Task? _task;

    public BrokerService(string name, BrokerConfig cfg, string configPath)
    {
        ServiceName = name;
        _cfg = cfg;
        _configPath = configPath;
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        _cts = new CancellationTokenSource();
        _task = Task.Run(() => new Broker(_cfg, _configPath).Run(_cts.Token));
    }

    protected override void OnStop()
    {
        try { _cts?.Cancel(); } catch { }
        try { _task?.Wait(5000); } catch { }
    }
}

public sealed class Broker
{
    private readonly BrokerConfig _cfg;
    private readonly string _configPath;
    private readonly object _logSync = new();

    public Broker(BrokerConfig cfg, string configPath) { _cfg = cfg; _configPath = configPath; }

    public void Run(CancellationToken ct = default)
    {
        string identity = "";
        bool isSystem = false;
        try
        {
            using var wi = WindowsIdentity.GetCurrent();
            identity = wi.Name;
            isSystem = wi.IsSystem;
        }
        catch (Exception ex) { identity = "unknown:" + ex.GetType().Name; }
        Log($"BROKER_START identity={identity} isSystem={isSystem} guard={_cfg.GuardMode} suffix={_cfg.AllowedSuffix} port={_cfg.ListenPort}");
        if (!string.IsNullOrEmpty(_cfg.ReadyPath))
            File.WriteAllText(_cfg.ReadyPath, $"identity={identity}\nisSystem={isSystem}\nguard={_cfg.GuardMode}\nport={_cfg.ListenPort}\n");
        var listener = new TcpListener(IPAddress.Loopback, _cfg.ListenPort);
        listener.Start();
        using var reg = ct.Register(() => { try { listener.Stop(); } catch { } });
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = listener.AcceptTcpClient(); }
            catch { break; }
            try { Handle(client); }
            catch (Exception ex) { Log($"BROKER_HANDLER_ERROR {ex.GetType().Name}: {ex.Message}"); }
            finally { try { client.Close(); } catch { } }
        }
    }

    private void Handle(TcpClient client)
    {
        using var stream = client.GetStream();
        stream.ReadTimeout = 120000;
        stream.WriteTimeout = 10000;
        using var reader = new StreamReader(stream, Encoding.UTF8, false, 4096, true);
        using var writer = new StreamWriter(stream, new UTF8Encoding(false), 4096, true) { AutoFlush = true };
        string? line = reader.ReadLine();
        if (line == null) return;
        BrokerRequest? req;
        try { req = JsonSerializer.Deserialize<BrokerRequest>(line); }
        catch { req = null; }
        if (req == null)
        {
            writer.WriteLine(JsonSerializer.Serialize(new BrokerResponse { Ok = false, Stage = "bad-request", Detail = "invalid json" }));
            return;
        }
        var resp = Process(req);
        writer.WriteLine(JsonSerializer.Serialize(resp));
    }

    private BrokerResponse Process(BrokerRequest req)
    {
        string host = req.Host ?? "";
        bool guardPassed = host.EndsWith(_cfg.AllowedSuffix, StringComparison.Ordinal);
        if (guardPassed && _cfg.GuardMode == "fixed" && host.Contains('\0')) guardPassed = false;
        if (!guardPassed)
        {
            Log($"REQ host={Escape(host)} guard=DENY guardPassed=False");
            return new BrokerResponse { Ok = false, GuardPassed = false, Stage = "guard", Detail = "host rejected by allowlist" };
        }
        string path = $"LDAP://{host}:{_cfg.LdapPort}/CN=Users,DC=corp,DC=example";
        Log($"REQ host={Escape(host)} guard=PASS guardPassed=True path={Escape(path)}");
        try
        {
            using var de = new DirectoryEntry(path, _cfg.SvcUser, _cfg.SvcPassword, AuthenticationTypes.None);
            object native = de.NativeObject;
            Log($"BIND_RESULT host={Escape(host)} stage=bound exception=none");
            return new BrokerResponse { Ok = true, GuardPassed = true, Stage = "bound" };
        }
        catch (Exception ex)
        {
            Log($"BIND_RESULT host={Escape(host)} stage=bind-exception exception={ex.GetType().FullName} message={Escape(ex.Message)}");
            return new BrokerResponse { Ok = false, GuardPassed = true, Stage = "bind-exception", Detail = ex.GetType().Name + ": " + ex.Message };
        }
    }

    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\0", "\\u0000").Replace("\r", "\\r").Replace("\n", "\\n").Replace(" ", "_");

    private void Log(string line)
    {
        lock (_logSync)
        {
            try
            {
                if (!string.IsNullOrEmpty(_cfg.LogPath))
                    File.AppendAllText(_cfg.LogPath, line + "\n", Encoding.UTF8);
            }
            catch { }
        }
    }
}
