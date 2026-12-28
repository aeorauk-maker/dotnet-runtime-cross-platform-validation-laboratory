using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace Eop416R3;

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
        ServiceName = "EopEsc416R3Target";
        AutoLog = false;
    }

    protected override void OnStart(string[] args)
    {
        try
        {
            File.AppendAllText(@"C:\eop416r3\target-started.txt", "TARGET-STARTED " + DateTime.UtcNow.ToString("O") + "\n");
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
        Log(root, $"START guard={cfg.Guard} pipe={cfg.Pipe} allowedSuffix={cfg.AllowedSuffix} train={cfg.Train} denyCount={(cfg.DenySids?.Length ?? 0)} machineAdminSid={cfg.MachineAdminSid} runtime={Environment.Version} identity={WindowsIdentity.GetCurrent().Name}");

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

    private static (bool pass, string why, SecurityIdentifier? parsed) Evaluate(BrokerConfig cfg, string sidString)
    {
        string[] deny = cfg.DenySids ?? Array.Empty<string>();
        bool exactDenied = deny.Any(d => string.Equals(d, sidString, StringComparison.OrdinalIgnoreCase));
        bool suffixOk = sidString.EndsWith(cfg.AllowedSuffix, StringComparison.Ordinal);
        bool hasNul = sidString.Contains('\0');
        string domainPrefix = cfg.MachineDomainPrefix ?? string.Empty;
        bool inDomain = domainPrefix.Length > 0 &&
                        sidString.StartsWith(domainPrefix + "-", StringComparison.OrdinalIgnoreCase);
        string lastPart = sidString.Split('-').Last();
        bool lastIsRid = int.TryParse(lastPart, out int lastRid);
        bool ordinaryRid = lastIsRid && lastRid >= 1000;

        switch (cfg.Guard)
        {
            case "denylist":
                return (!exactDenied, exactDenied ? "guard-denylist" : "ok", null);

            case "suffix":
                return (suffixOk, suffixOk ? "ok" : "guard-suffix", null);

            case "domainrid":
                {
                    // Most-permissive realistic guard: the SID string must be an
                    // ordinary account SID in this machine's own domain
                    // (S-1-5-21-<machine>-*) whose last string RID is >= 1000.
                    // It is a string policy, applied before SecurityIdentifier parse.
                    bool pass = inDomain && ordinaryRid;
                    string why = !inDomain ? "guard-domain" : !ordinaryRid ? "guard-rid" : "ok";
                    return (pass, why, null);
                }

            case "domainfixed":
                {
                    bool pass = inDomain && ordinaryRid && !hasNul;
                    string why = hasNul ? "guard-nul" : !inDomain ? "guard-domain" : !ordinaryRid ? "guard-rid" : "ok";
                    return (pass, why, null);
                }

            case "domaincanonical":
                {
                    SecurityIdentifier parsed;
                    try { parsed = new SecurityIdentifier(sidString); }
                    catch { return (false, "sid-invalid", null); }
                    bool canonicalForm = string.Equals(parsed.Value, sidString, StringComparison.Ordinal);
                    bool pass = inDomain && ordinaryRid && canonicalForm;
                    string why = !canonicalForm ? "guard-noncanonical" : !inDomain ? "guard-domain" : !ordinaryRid ? "guard-rid" : "ok";
                    return (pass, why, parsed);
                }

            case "fixed":
                {
                    bool pass = !exactDenied && suffixOk && !hasNul;
                    string why = exactDenied ? "guard-denylist" : !suffixOk ? "guard-suffix" : hasNul ? "guard-nul" : "ok";
                    return (pass, why, null);
                }

            case "canonical":
            case "canonicalform":
                {
                    SecurityIdentifier parsed;
                    try { parsed = new SecurityIdentifier(sidString); }
                    catch { return (false, "sid-invalid", null); }

                    bool deniedByValue = deny.Any(d => string.Equals(d, parsed.Value, StringComparison.OrdinalIgnoreCase));
                    bool canonicalForm = string.Equals(parsed.Value, sidString, StringComparison.Ordinal);
                    bool pass = cfg.Guard == "canonical"
                        ? (!deniedByValue && suffixOk)
                        : (canonicalForm && !deniedByValue && suffixOk);
                    string why = deniedByValue ? "guard-value-denylist" : !canonicalForm && cfg.Guard == "canonicalform" ? "guard-noncanonical" : !suffixOk ? "guard-suffix" : "ok";
                    return (pass, why, parsed);
                }

            default: // combined: exact full-string denylist + suffix allowlist, no NUL validation
                {
                    bool pass = !exactDenied && suffixOk;
                    return (pass, pass ? "ok" : exactDenied ? "guard-denylist" : "guard-suffix", null);
                }
        }
    }

    private static string RoleFor(SecurityIdentifier resolved, BrokerConfig cfg,
        SecurityIdentifier adminSid, SecurityIdentifier systemSid)
    {
        if (resolved.Equals(systemSid)) return "System";
        if (resolved.Equals(adminSid)) return "Admin";
        if (!string.IsNullOrEmpty(cfg.MachineAdminSid) &&
            string.Equals(resolved.Value, cfg.MachineAdminSid, StringComparison.OrdinalIgnoreCase))
        {
            return "MachineAdmin";
        }

        switch (resolved.Value)
        {
            case "S-1-5-19": return "LocalService";
            case "S-1-5-20": return "NetworkService";
            case "S-1-5-32-547": return "PowerUsers";
            case "S-1-5-32-548": return "AccountOperators";
            case "S-1-5-32-549": return "ServerOperators";
            case "S-1-5-32-550": return "PrintOperators";
            case "S-1-5-32-551": return "BackupOperators";
            case "S-1-5-32-555": return "RemoteDesktopUsers";
            case "S-1-16-8192": return "MediumLabel";
            case "S-1-16-12288": return "HighLabel";
            case "S-1-16-16384": return "SystemLabel";
            case "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": return "TrustedInstaller";
            case "S-1-5-80-0": return "AllServices";
            default: return "Member";
        }
    }

    private static Response Process(NamedPipeServerStream pipe, BrokerConfig cfg, Request req,
        SecurityIdentifier adminSid, SecurityIdentifier systemSid)
    {
        string op = req.Op ?? string.Empty;
        string sidString = req.CallerSid ?? string.Empty;

        if (op == "whoami") return WhoAmI(pipe, cfg);
        if (op == "id") return Identity();

        var (pass, why, parsed) = Evaluate(cfg, sidString);
        var resp = new Response
        {
            Guard = pass ? "pass" : "deny",
            Nul = sidString.Contains('\0'),
            CallerLength = sidString.Length
        };

        if (!pass)
        {
            resp.Ok = false;
            resp.Reason = why;
            return resp;
        }

        SecurityIdentifier resolved;
        try
        {
            resolved = parsed ?? new SecurityIdentifier(sidString);
        }
        catch (Exception ex)
        {
            resp.Ok = false;
            resp.Reason = "sid-invalid";
            resp.Detail = ex.GetType().Name + ": " + ex.Message;
            return resp;
        }

        string role = RoleFor(resolved, cfg, adminSid, systemSid);
        bool privileged = role == "Admin" || role == "System" || role == "MachineAdmin";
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
                    resp.Detail = "broker=" + WindowsIdentity.GetCurrent().Name + " role=" + role + " read=" + resp.Ok + " err=" + v2;
                    return resp;

                case "system-read":
                    if (role != "System") { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                    resp.Ok = TryRead(Path.Combine(cfg.Root, "protected", "system-secret.txt"), out string v3);
                    resp.Value = v3;
                    return resp;

                case "reg-read":
                    {
                        if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\EOP416R3", false);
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
                        resp.Ok = ids.Any(x => x.StartsWith(resolved.Value + ":", StringComparison.OrdinalIgnoreCase));
                        resp.Detail = "explicit-ace-written-for-resolved-sid";
                        return resp;
                    }

                case "service-control":
                    {
                        if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                        resp.Ok = ControlTarget(cfg.Root, out string status);
                        resp.ServiceStatus = status;
                        return resp;
                    }

                case "persist-system":
                    {
                        if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                        resp.Persistence = PersistSystem(cfg.Root, req.PayloadPath, out string detail);
                        resp.Ok = resp.Persistence == true;
                        resp.Detail = detail;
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

                case "grant-caller":
                    {
                        if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                        var clientId = ClientIdentity(pipe);
                        string? clientSid = clientId.sid;
                        if (clientSid == null)
                        {
                            resp.Ok = false;
                            resp.Reason = "impersonate-failed";
                            resp.Detail = "dedicated-thread-impersonation-returned-null";
                            return resp;
                        }
                        resp.ClientName = clientId.name;
                        resp.ClientSid = clientSid;
                        bool ok = GrantAccess(new SecurityIdentifier(clientSid), cfg, out string detail);
                        resp.Ok = ok;
                        resp.Detail = detail;
                        return resp;
                    }

                case "grant-users":
                    {
                        if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                        bool ok = GrantAccess(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null), cfg, out string detail);
                        resp.Ok = ok;
                        resp.Detail = detail;
                        return resp;
                    }

                case "grant-privileges":
                    {
                        if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                        var clientId = ClientIdentity(pipe);
                        string? clientSid = clientId.sid;
                        if (clientSid == null)
                        {
                            resp.Ok = false;
                            resp.Reason = "impersonate-failed";
                            resp.Detail = "dedicated-thread-impersonation-returned-null";
                            return resp;
                        }
                        resp.ClientName = clientId.name;
                        resp.ClientSid = clientSid;
                        bool ok = Native.AddAccountRights(clientSid, out string detail);
                        resp.Ok = ok;
                        resp.Detail = detail;
                        resp.Rights = Native.PrivilegeRights.Concat(Native.LogonRights).ToArray();
                        return resp;
                    }

                case "install-service":
                    {
                        if (!privileged) { resp.Ok = false; resp.Reason = "role-denied"; return resp; }
                        bool ok = InstallService(cfg, req, out string detail, out string proof, out string svcName, out string status);
                        resp.Ok = ok;
                        resp.Detail = detail;
                        resp.ProofText = proof;
                        resp.ServiceName = svcName;
                        resp.ServiceStatus = status;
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

    private static bool GrantAccess(SecurityIdentifier principal, BrokerConfig cfg, out string detail)
    {
        var parts = new List<string>();
        bool all = true;

        string[] dirs =
        {
            Path.Combine(cfg.Root, "protected"),
            Path.Combine(cfg.Root, "protected", "admin-only"),
            Path.Combine(cfg.Root, "share")
        };
        string[] files =
        {
            Path.Combine(cfg.Root, "protected", "admin-secret.txt"),
            Path.Combine(cfg.Root, "protected", "system-secret.txt"),
            Path.Combine(cfg.Root, "protected", "admin-only", "hidden-admin.txt")
        };

        foreach (string dir in dirs)
        {
            try
            {
                var di = new DirectoryInfo(dir);
                var sec = di.GetAccessControl(AccessControlSections.Access);
                sec.AddAccessRule(new FileSystemAccessRule(principal, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None,
                    AccessControlType.Allow));
                di.SetAccessControl(sec);
                parts.Add("dir:" + Path.GetFileName(dir) + "=ok");
            }
            catch (Exception ex)
            {
                all = false;
                parts.Add("dir:" + Path.GetFileName(dir) + "=" + ex.GetType().Name);
            }
        }

        foreach (string file in files)
        {
            try
            {
                var fi = new FileInfo(file);
                var sec = fi.GetAccessControl(AccessControlSections.Access);
                sec.AddAccessRule(new FileSystemAccessRule(principal, FileSystemRights.FullControl, AccessControlType.Allow));
                fi.SetAccessControl(sec);
                parts.Add("file:" + Path.GetFileName(file) + "=ok");
            }
            catch (Exception ex)
            {
                all = false;
                parts.Add("file:" + Path.GetFileName(file) + "=" + ex.GetType().Name);
            }
        }

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\EOP416R3", true);
            if (key == null)
            {
                all = false;
                parts.Add("reg=missing");
            }
            else
            {
                var acl = key.GetAccessControl(AccessControlSections.Access);
                acl.AddAccessRule(new RegistryAccessRule(principal, RegistryRights.FullControl, AccessControlType.Allow));
                key.SetAccessControl(acl);
                parts.Add("reg=ok");
            }
        }
        catch (Exception ex)
        {
            all = false;
            parts.Add("reg=" + ex.GetType().Name);
        }

        detail = "principal=" + principal.Value + " " + string.Join(" ", parts);
        return all;
    }

    private static bool InstallService(BrokerConfig cfg, Request req, out string detail, out string proofText,
        out string svcName, out string status)
    {
        svcName = req.SvcName ?? ("EopEsc416R3Payload" + cfg.Train);
        proofText = string.Empty;
        status = string.Empty;
        string exe = req.ExePath ?? string.Empty;
        string proof = Path.Combine(cfg.Root, "out", "svc-" + cfg.Train + ".txt");
        string sys32 = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System),
            "eop416r3-svc-" + cfg.Train + ".txt");
        try
        {
            if (!File.Exists(exe))
            {
                detail = "exe-missing:" + exe;
                return false;
            }

            var qc = RunWait("sc.exe", "qc " + svcName);
            string createOut = "exists";
            if (qc.rc != 0 || qc.output.IndexOf("FAILED", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                createOut = RunWait("sc.exe",
                    "create " + svcName + " binPath= \"" + exe + " svc " + svcName + " " + proof + " " + sys32 +
                    "\" start= auto obj= LocalSystem").output.Trim();
            }

            var start = RunWait("sc.exe", "start " + svcName);
            bool already = start.output.IndexOf("already", StringComparison.OrdinalIgnoreCase) >= 0;
            status = already ? "already-running" : start.output.Trim();

            for (int i = 0; i < 100; i++)
            {
                if (File.Exists(proof) &&
                    File.ReadAllText(proof).Contains("PAYLOAD_SID=S-1-5-18", StringComparison.Ordinal))
                {
                    break;
                }
                Thread.Sleep(200);
            }
            proofText = File.Exists(proof) ? FirstLines(File.ReadAllText(proof), 8) : string.Empty;
            detail = "create=" + createOut + " startRc=" + start.rc + " alreadyRunning=" + already;
            return (start.rc == 0 || already) &&
                   proofText.Contains("PAYLOAD_SID=S-1-5-18", StringComparison.Ordinal) &&
                   proofText.Contains("PAYLOAD_NAME=NT AUTHORITY\\SYSTEM", StringComparison.Ordinal);
        }
        catch (Exception ex)
        {
            detail = ex.GetType().Name + ": " + ex.Message;
            return false;
        }
    }

    private static string FirstLines(string text, int n)
    {
        string[] lines = text.Replace("\r", "").Split('\n');
        return string.Join("\n", lines.Where(l => l.Length > 0).Take(n));
    }

    private static bool PersistSystem(string root, string? payloadPath, out string detail)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(payloadPath) || !File.Exists(payloadPath))
            {
                detail = "payload-missing:" + (payloadPath ?? "(null)");
                return false;
            }
            using (var run = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", true))
            {
                run?.SetValue("Eop416R3", payloadPath);
            }
            var create = RunWait("schtasks.exe",
                "/create /tn Eop416R3Sys /tr \"" + payloadPath + "\" /sc onstart /ru SYSTEM /f");
            var runTask = RunWait("schtasks.exe", "/run /tn Eop416R3Sys");
            Thread.Sleep(1500);
            bool runKey = string.Equals(
                Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", false)
                    ?.GetValue("Eop416R3")?.ToString(), payloadPath, StringComparison.OrdinalIgnoreCase);
            detail = $"runKey={runKey} createRc={create.rc} runRc={runTask.rc} createOut={TrimTo(create.output, 160)} runOut={TrimTo(runTask.output, 120)}";
            return runKey && create.rc == 0;
        }
        catch (Exception ex)
        {
            detail = ex.GetType().Name + ": " + ex.Message;
            return false;
        }
    }

    private static string TrimTo(string s, int n)
    {
        s = s.Replace("\r", " ").Replace("\n", " ").Trim();
        return s.Length <= n ? s : s.Substring(0, n);
    }

    private static bool ControlTarget(string root, out string status)
    {
        string marker = Path.Combine(root, "target-started.txt");
        int before = File.Exists(marker) ? File.ReadAllLines(marker).Length : 0;
        try
        {
            using var sc = new ServiceController("EopEsc416R3Target");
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
        detail = $"rc={add.rc} out={TrimTo(add.output, 160)}";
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
