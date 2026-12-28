using System.DirectoryServices;
using System.Net;
using System.Net.Sockets;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Eop439R3;

public sealed class BrokerService : ServiceBase
{
    private readonly BrokerConfig _cfg;
    private CancellationTokenSource? _cts;
    private Task? _task;

    public BrokerService(string name, BrokerConfig cfg)
    {
        ServiceName = name;
        _cfg = cfg;
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        _cts = new CancellationTokenSource();
        _task = Task.Run(() => new Broker(_cfg).Run(_cts.Token));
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
    private readonly object _logSync = new();

    public Broker(BrokerConfig cfg) { _cfg = cfg; }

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
        Log($"BROKER_START identity={identity} isSystem={isSystem} guard={_cfg.Guard} guardMode={_cfg.GuardMode} auth={_cfg.Auth} suffix={_cfg.AllowedSuffix} port={_cfg.ListenPort} ldapPort={_cfg.LdapPort}");
        if (!string.IsNullOrEmpty(_cfg.ReadyPath))
            File.WriteAllText(_cfg.ReadyPath, $"identity={identity}\nisSystem={isSystem}\nguard={_cfg.Guard}\nguardMode={_cfg.GuardMode}\nauth={_cfg.Auth}\nport={_cfg.ListenPort}\nldapPort={_cfg.LdapPort}\n");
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
        stream.ReadTimeout = 180000;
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

    private bool CheckGuard(string host)
    {
        switch (_cfg.Guard)
        {
            case "suffix": return host.EndsWith(_cfg.AllowedSuffix, StringComparison.Ordinal);
            case "suffixic": return host.EndsWith(_cfg.AllowedSuffix, StringComparison.OrdinalIgnoreCase);
            case "contains": return host.Contains(_cfg.AllowedSuffix, StringComparison.OrdinalIgnoreCase);
            case "regex": return Regex.IsMatch(host, Regex.Escape(_cfg.AllowedSuffix) + "$");
            case "labels":
            {
                var parts = host.Split('.');
                return parts.Length >= 3 && parts[^2].Equals("corp", StringComparison.Ordinal) && parts[^1].Equals("example", StringComparison.Ordinal);
            }
            case "uri":
            {
                try { var u = new Uri($"LDAP://{host}/{_cfg.BaseDn}"); return u.Host.EndsWith(_cfg.AllowedSuffix, StringComparison.Ordinal); }
                catch { return false; }
            }
            case "charset": return Regex.IsMatch(host, "^[A-Za-z0-9.-]+$");
            default: return false;
        }
    }

    private BrokerResponse Process(BrokerRequest req)
    {
        string host = req.Host ?? "";
        bool guardPassed = CheckGuard(host);
        if (guardPassed && _cfg.GuardMode == "fixed" && host.Contains('\0')) guardPassed = false;
        if (!guardPassed)
        {
            Log($"REQ host={Escape(host)} guard={_cfg.Guard} guardPassed=False auth={_cfg.Auth}");
            return new BrokerResponse { Ok = false, GuardPassed = false, Stage = "guard", Detail = "host rejected by allowlist", Auth = _cfg.Auth, Guard = _cfg.Guard };
        }
        string path = _cfg.UsePortInPath ? $"LDAP://{host}:{_cfg.LdapPort}/{_cfg.BaseDn}" : $"LDAP://{host}/{_cfg.BaseDn}";
        Log($"REQ host={Escape(host)} guard={_cfg.Guard} guardPassed=True auth={_cfg.Auth} path={Escape(path)}");
        try
        {
            switch (_cfg.Auth)
            {
                case "simple":
                {
                    using var de = new DirectoryEntry(path, _cfg.SvcDn, _cfg.SvcPassword, AuthenticationTypes.None);
                    object native = de.NativeObject;
                    break;
                }
                case "secure":
                case "machine":
                {
                    // Stock default-authentication DirectoryEntry overload (AuthenticationTypes.Secure,
                    // Negotiate/NTLM). "machine" passes no directory credential at all and binds with the
                    // service's own process identity. The privileged bind is dispatched asynchronously so
                    // the modeled caller request is not held open while ADSI retries a synthetic server.
                    bool useServiceCred = _cfg.Auth == "secure";
                    string bp = path, user = _cfg.SvcPlainUser, pw = _cfg.SvcPassword, auth = _cfg.Auth, hostEsc = Escape(host);
                    _ = Task.Run(() =>
                    {
                        try
                        {
                            using DirectoryEntry de = useServiceCred ? new DirectoryEntry(bp, user, pw) : new DirectoryEntry(bp);
                            object native = de.NativeObject;
                            Log($"BIND_RESULT host={hostEsc} auth={auth} stage=bound exception=none");
                        }
                        catch (Exception ex)
                        {
                            Log($"BIND_RESULT host={hostEsc} auth={auth} stage=bind-exception exception={ex.GetType().FullName} message={Escape(ex.Message)}");
                        }
                    });
                    Log($"BIND_DISPATCH host={Escape(host)} auth={_cfg.Auth} guardPassed=True");
                    return new BrokerResponse { Ok = true, GuardPassed = true, Stage = "dispatch", Auth = _cfg.Auth, Guard = _cfg.Guard };
                }
                default:
                    return new BrokerResponse { Ok = false, GuardPassed = true, Stage = "bad-auth", Detail = "unknown auth", Auth = _cfg.Auth, Guard = _cfg.Guard };
            }
            Log($"BIND_RESULT host={Escape(host)} auth={_cfg.Auth} stage=bound exception=none");
            return new BrokerResponse { Ok = true, GuardPassed = true, Stage = "bound", Auth = _cfg.Auth, Guard = _cfg.Guard };
        }
        catch (Exception ex)
        {
            Log($"BIND_RESULT host={Escape(host)} auth={_cfg.Auth} stage=bind-exception exception={ex.GetType().FullName} message={Escape(ex.Message)}");
            return new BrokerResponse { Ok = false, GuardPassed = true, Stage = "bind-exception", Detail = ex.GetType().Name + ": " + ex.Message, Auth = _cfg.Auth, Guard = _cfg.Guard };
        }
    }

    private static string Escape(string s) => s.Replace("\\", "\\\\").Replace("\0", "\\u0000").Replace("\r", "\\r").Replace("\n", "\\n").Replace(" ", "_");

    private void Log(string line)
    {
        lock (_logSync)
        {
            try
            {
                if (!string.IsNullOrEmpty(_cfg.LogPath)) File.AppendAllText(_cfg.LogPath, line + "\n", Encoding.UTF8);
            }
            catch { }
        }
    }
}
