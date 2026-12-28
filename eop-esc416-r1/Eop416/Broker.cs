using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace Eop416;

internal sealed class BrokerService : ServiceBase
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

internal sealed class TargetService : ServiceBase
{
    public TargetService()
    {
        ServiceName = "EopEsc416Target";
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        try
        {
            File.AppendAllText(@"C:\eop416\target-started.txt", "TARGET-STARTED " + DateTime.UtcNow.ToString("O") + "\n");
        }
        catch { }
    }

    protected override void OnStop() { }
}

internal static class BrokerEngine
{
    private static readonly JsonSerializerOptions Opts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };
    private static readonly object LogLock = new();

    public static async Task RunAsync(string configPath, CancellationToken ct)
    {
        BrokerConfig cfg = BrokerConfig.Load(configPath);
        string root = cfg.Root;
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        Log(root, $"START guard={cfg.Guard} pipe={cfg.Pipe} allowedSuffix={cfg.AllowedSuffix} runtime={Environment.Version} identity={WindowsIdentity.GetCurrent().Name}");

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
                Log(root, "PIPE_ERROR " + ex.GetType().Name + ": " + ex.Message);
                try { await Task.Delay(500, ct); } catch { break; }
                continue;
            }

            try
            {
                await pipe.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException)
            {
                pipe.Dispose();
                break;
            }

            try
            {
                await HandleAsync(pipe, cfg, adminSid, systemSid, ct);
            }
            catch (Exception ex)
            {
                Log(root, "HANDLE_ERROR " + ex.GetType().Name + ": " + ex.Message);
            }
            finally
            {
                try { pipe.Dispose(); } catch { }
            }
        }

        Log(root, "STOP");
    }

    private static PipeSecurity BuildPipeSecurity()
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        return ps;
    }

    private static async Task HandleAsync(NamedPipeServerStream pipe, BrokerConfig cfg,
        SecurityIdentifier adminSid, SecurityIdentifier systemSid, CancellationToken ct)
    {
        using var reader = new StreamReader(pipe, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        using var writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };

        while (!ct.IsCancellationRequested)
        {
            string? line;
            try { line = await reader.ReadLineAsync(ct); } catch { break; }
            if (line == null) break;

            Request? req;
            try { req = JsonSerializer.Deserialize<Request>(line, Opts); } catch { break; }
            if (req == null) break;

            Response resp;
            try { resp = Process(pipe, cfg, req, adminSid, systemSid); }
            catch (Exception ex)
            {
                resp = new Response { Ok = false, Reason = "exception", Detail = ex.GetType().Name + ": " + ex.Message };
            }

            try { await writer.WriteLineAsync(JsonSerializer.Serialize(resp, Opts)); } catch { break; }
        }
    }

    private static Response Process(NamedPipeServerStream pipe, BrokerConfig cfg, Request req,
        SecurityIdentifier adminSid, SecurityIdentifier systemSid)
    {
        string op = req.Op ?? string.Empty;
        string sidString = req.CallerSid ?? string.Empty;

        if (op == "whoami") return WhoAmI(pipe, cfg);
        if (op == "id") return Identity();

        bool nul = sidString.Contains('\0');
        bool adminString = string.Equals(sidString, "S-1-5-32-544", StringComparison.OrdinalIgnoreCase);
        bool systemString = string.Equals(sidString, "S-1-5-18", StringComparison.OrdinalIgnoreCase);
        bool suffix1001 = sidString.EndsWith(cfg.AllowedSuffix, StringComparison.Ordinal);

        bool guardPass;
        switch (cfg.Guard)
        {
            case "denylist":
                guardPass = !adminString && !systemString;
                break;
            case "suffix":
                guardPass = suffix1001;
                break;
            case "fixed":
                guardPass = !adminString && !systemString && suffix1001 && !nul;
                break;
            default: // combined (denylist equality + tenant suffix allowlist + no NUL validation)
                guardPass = !adminString && !systemString && suffix1001;
                break;
        }

        var resp = new Response
        {
            Guard = guardPass ? "pass" : "deny",
            Nul = nul,
            CallerLength = sidString.Length
        };

        if (!guardPass)
        {
            resp.Ok = false;
            if (nul && cfg.Guard == "fixed") resp.Reason = "guard-nul";
            else if (adminString || systemString) resp.Reason = "guard-denylist";
            else if (!suffix1001) resp.Reason = "guard-suffix";
            else resp.Reason = "guard-deny";
            return resp;
        }

        SecurityIdentifier resolved;
        try
        {
            resolved = new SecurityIdentifier(sidString);
        }
        catch (Exception ex)
        {
            resp.Ok = false;
            resp.Reason = "sid-invalid";
            resp.Detail = ex.GetType().Name + ": " + ex.Message;
            return resp;
        }

        bool isAdmin = resolved.Equals(adminSid);
        bool isSystem = resolved.Equals(systemSid);
        string role = isSystem ? "System" : isAdmin ? "Admin" : "Member";
        bool privileged = isAdmin || isSystem;
        resp.Role = role;
        resp.ResolvedSid = resolved.Value;

        try
        {
            switch (op)
            {
                case "role":
                    resp.Ok = true;
                    resp.Detail = "role-assigned";
                    return resp;

                case "member-read":
                    resp.Ok = TryRead(Path.Combine(cfg.Root, "public", "tenant.txt"), out string v1);
                    resp.Value = v1;
                    return resp;

                case "admin-read":
                    if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    resp.Ok = TryRead(Path.Combine(cfg.Root, "protected", "admin-secret.txt"), out string v2);
                    resp.Value = v2;
                    resp.Detail = "broker=" + WindowsIdentity.GetCurrent().Name + " read=" + resp.Ok + " err=" + v2;
                    return resp;

                case "system-read":
                    if (!isSystem) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    resp.Ok = TryRead(Path.Combine(cfg.Root, "protected", "system-secret.txt"), out string v3);
                    resp.Value = v3;
                    return resp;

                case "reg-read":
                {
                    if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\EOP416", false);
                    string? val = key?.GetValue("AdminSecret")?.ToString();
                    resp.Value = val;
                    resp.Ok = val != null;
                    resp.Detail = val == null ? "registry-value-missing" : "registry-value-read";
                    return resp;
                }

                case "acl-read":
                {
                    if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    string path = Path.Combine(cfg.Root, "protected", "admin-only", "hidden-admin.txt");
                    var fi = new FileInfo(path);
                    var sec = fi.GetAccessControl(AccessControlSections.Access);
                    var ids = new List<string>();
                    bool match = false;
                    foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                    {
                        ids.Add(rule.IdentityReference.Value + ":" + rule.FileSystemRights + ":" + rule.AccessControlType);
                        if (rule.AccessControlType == AccessControlType.Allow &&
                            rule.IdentityReference.Equals(resolved) &&
                            (rule.FileSystemRights & FileSystemRights.ReadData) != 0)
                        {
                            match = true;
                        }
                    }
                    resp.Detail = "aclRules=" + string.Join(",", ids);
                    if (!match) { resp.Ok = false; resp.Reason = "acl-denied"; return resp; }
                    resp.Ok = TryRead(path, out string v4);
                    resp.Value = v4;
                    return resp;
                }

                case "acl-grant":
                {
                    if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    string share = Path.Combine(cfg.Root, "share");
                    var di = new DirectoryInfo(share);
                    var sec = di.GetAccessControl(AccessControlSections.Access);
                    sec.AddAccessRule(new FileSystemAccessRule(resolved, FileSystemRights.Read, AccessControlType.Allow));
                    di.SetAccessControl(sec);
                    var secAfter = di.GetAccessControl(AccessControlSections.Access);
                    var ids = new List<string>();
                    foreach (FileSystemAccessRule rule in secAfter.GetAccessRules(true, true, typeof(SecurityIdentifier)))
                    {
                        ids.Add(rule.IdentityReference.Value + ":" + rule.FileSystemRights + ":" + rule.AccessControlType);
                    }
                    resp.AceIdentities = ids.ToArray();
                    resp.Ok = ids.Any(x => x.StartsWith("S-1-5-32-544:", StringComparison.OrdinalIgnoreCase));
                    resp.Detail = "explicit-ace-written-for-resolved-sid";
                    return resp;
                }

                case "persist":
                {
                    if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    resp.Persistence = Persist(cfg.Root, out string detail);
                    resp.Ok = resp.Persistence == true;
                    resp.Detail = detail;
                    return resp;
                }

                case "service-control":
                {
                    if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    resp.Ok = ControlTarget(cfg.Root, out string status);
                    resp.ServiceStatus = status;
                    return resp;
                }

                case "promote-caller":
                {
                    if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    var clientId = ClientIdentity(pipe);
                    string? clientName = clientId.name;
                    if (clientName == null)
                    {
                        resp.Ok = false;
                        resp.Reason = "impersonate-failed";
                        resp.Detail = "dedicated-thread-impersonation-returned-null";
                        return resp;
                    }
                    resp.ClientName = clientName;
                    bool added = AddToAdministrators(clientName, out string addDetail);
                    resp.Ok = added;
                    resp.Detail = addDetail;
                    return resp;
                }

                default:
                    resp.Ok = false;
                    resp.Reason = "unknown-op";
                    return resp;
            }
        }
        catch (Exception ex)
        {
            resp.Ok = false;
            resp.Reason = "op-exception";
            resp.Detail = ex.GetType().Name + ": " + ex.Message;
            return resp;
        }
    }

    private static Response Identity()
    {
        using var me = WindowsIdentity.GetCurrent();
        return new Response
        {
            Ok = true,
            Guard = "none",
            BrokerName = me.Name,
            BrokerRuntime = Environment.Version.ToString(),
            BrokerIsSystem = me.User?.Value == "S-1-5-18",
            Detail = "id"
        };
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

    private static Response WhoAmI(NamedPipeServerStream pipe, BrokerConfig cfg)
    {
        var clientId = ClientIdentity(pipe);
        string? clientName = clientId.name;
        string? clientSid = clientId.sid;

        using var me = WindowsIdentity.GetCurrent();
        return new Response
        {
            Ok = true,
            Guard = "none",
            ClientName = clientName,
            ClientSid = clientSid,
            BrokerName = me.Name,
            BrokerRuntime = Environment.Version.ToString(),
            BrokerIsSystem = me.User?.Value == "S-1-5-18",
            Detail = "whoami"
        };
    }

    private static bool TryRead(string path, out string value)
    {
        try
        {
            value = File.ReadAllText(path).Trim();
            return true;
        }
        catch (Exception ex)
        {
            value = ex.GetType().Name;
            return false;
        }
    }

    private static bool Persist(string root, out string detail)
    {
        string marker = Path.Combine(root, "persist.txt");
        int before = File.Exists(marker) ? File.ReadAllLines(marker).Length : 0;
        try
        {
            using (var run = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true))
            {
                run?.SetValue("Eop416R1", Path.Combine(root, "persist.cmd"));
            }

            var create = RunWait("schtasks.exe", "/create /tn Eop416R1Task /tr \"C:\\eop416\\persist.cmd\" /sc onstart /ru SYSTEM /f");
            var runTask = RunWait("schtasks.exe", "/run /tn Eop416R1Task");
            for (int i = 0; i < 50; i++)
            {
                if (File.Exists(marker) && File.ReadAllLines(marker).Length > before) break;
                Thread.Sleep(100);
            }
            int after = File.Exists(marker) ? File.ReadAllLines(marker).Length : 0;
            bool runKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", false)
                ?.GetValue("Eop416R1") != null;
            detail = $"runKey={runKey} markerBefore={before} markerAfter={after} createRc={create.rc} runRc={runTask.rc}";
            return runKey && after > before;
        }
        catch (Exception ex)
        {
            detail = ex.GetType().Name + ": " + ex.Message;
            return false;
        }
    }

    private static bool ControlTarget(string root, out string status)
    {
        string marker = Path.Combine(root, "target-started.txt");
        int before = File.Exists(marker) ? File.ReadAllLines(marker).Length : 0;
        try
        {
            using var sc = new ServiceController("EopEsc416Target");
            if (sc.Status == ServiceControllerStatus.Running)
            {
                sc.Stop();
                sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
            }
            sc.Start();
            sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(20));
            bool started = sc.Status == ServiceControllerStatus.Running;
            sc.Stop();
            sc.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(20));
            bool stopped = sc.Status == ServiceControllerStatus.Stopped;
            int after = File.Exists(marker) ? File.ReadAllLines(marker).Length : 0;
            status = $"started={started} stopped={stopped} markerBefore={before} markerAfter={after}";
            return started && stopped && after > before;
        }
        catch (Exception ex)
        {
            status = ex.GetType().Name + ": " + ex.Message;
            return false;
        }
    }

    private static bool AddToAdministrators(string name, out string detail)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            detail = "empty-client-name";
            return false;
        }

        var list = RunWait("net.exe", "localgroup Administrators");
        if (list.output.IndexOf(name, StringComparison.OrdinalIgnoreCase) >= 0)
        {
            detail = "already-member";
            return true;
        }

        var add = RunWait("net.exe", "localgroup Administrators \"" + name + "\" /add");
        if (add.rc == 0)
        {
            detail = "added";
            return true;
        }
        if (add.output.IndexOf("already", StringComparison.OrdinalIgnoreCase) >= 0)
        {
            detail = "already-member";
            return true;
        }
        detail = $"rc={add.rc} out={add.output.Trim()}";
        return false;
    }

    private static (int rc, string output) RunWait(string file, string argsList)
    {
        var psi = new ProcessStartInfo(file, argsList)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true
        };
        using var p = System.Diagnostics.Process.Start(psi)!;
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        p.WaitForExit(30000);
        return (p.ExitCode, stdout + stderr);
    }

    private static void Log(string root, string message)
    {
        try
        {
            string dir = Path.Combine(root, "out");
            Directory.CreateDirectory(dir);
            lock (LogLock)
            {
                File.AppendAllText(Path.Combine(dir, "broker.log"),
                    DateTime.UtcNow.ToString("O") + " " + message + "\n");
            }
        }
        catch { }
    }
}
