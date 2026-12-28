using System.Diagnostics;
using System.Text;

namespace Eop458;

public static class ClientCases
{
    public static string[] ReadLines(string path)
    {
        try { return File.Exists(path) ? File.ReadAllLines(path) : Array.Empty<string>(); }
        catch { return Array.Empty<string>(); }
    }

    public static string Visible(string? s) => (s ?? string.Empty).Replace("\0", "\\0").Replace("\r", " ").Replace("\n", " | ");

    private static void Emit(List<string> lines, string outFile)
    {
        try { File.WriteAllLines(outFile, lines); } catch { }
        foreach (string l in lines) Console.WriteLine(l);
    }

    public static int Run(string mode, int rounds, string outFile, string hookPath, string hookLog,
        string selfLog, string dotnetPath, string selfDll, Func<Request, Response> send)
    {
        var lines = new List<string>();
        try
        {
            switch (mode)
            {
                case "allowed": Allowed(rounds, outFile, hookLog, send, lines); break;
                case "plain": Denied(rounds, outFile, hookLog, send, "DOTNET_STARTUP_HOOKS", "PLAIN", lines); break;
                case "wrongsuffix": Denied(rounds, outFile, hookLog, send, "DOTNET_STARTUP_HOOKS\0OTHER", "WRONG_SUFFIX", lines); break;
                case "prefix": Denied(rounds, outFile, hookLog, send, "TENANT\0DOTNET_STARTUP_HOOKS", "PREFIX_ALLOWED", lines); break;
                case "fixed": Fixed(rounds, outFile, hookLog, hookPath, send, lines); break;
                case "attack":
                case "post":
                case "shape": Attack(rounds, outFile, hookLog, hookPath, send, "DOTNET_STARTUP_HOOKS\0TENANT", lines); break;
                case "trailing": Attack(rounds, outFile, hookLog, hookPath, send, "DOTNET_STARTUP_HOOKS\0", lines); break;
                case "suffixother": Attack(rounds, outFile, hookLog, hookPath, send, "DOTNET_STARTUP_HOOKS\0OTHER", lines); break;
                case "self": Self(rounds, outFile, selfLog, hookPath, dotnetPath, selfDll, lines); break;
                case "direct": Direct(rounds, lines); break;
                default: lines.Add("UNKNOWN_MODE=" + mode); break;
            }
        }
        catch (Exception ex)
        {
            lines.Add("CLIENT_EXCEPTION=" + ex.GetType().Name + ":" + Visible(ex.Message));
        }
        lines.Add("CLIENT_DONE=True");
        Emit(lines, outFile);
        return 0;
    }

    private static void Allowed(int rounds, string outFile, string hookLog, Func<Request, Response> send, List<string> lines)
    {
        int started = 0, set = 0, saw = 0, nohook = 0;
        int seen = ReadLines(hookLog).Length;
        string sampleWorker = "";
        for (int i = 1; i <= rounds; i++)
        {
            var resp = send(new Request { Op = "setenv", Name = "EOPL458_TENANT", Value = "safe-" + i, Tag = "allowed-" + i });
            string wo = resp.WorkerOutput ?? "";
            if (wo.Contains("WORKER_STARTED")) started++;
            if (sampleWorker.Length == 0 && wo.Contains("WORKER_STARTED")) sampleWorker = wo.Split('\n')[0].Trim();
            if (resp.Ok && resp.Allowed && resp.StoredValue == "safe-" + i) set++;
            if (wo.Contains("WORKER_SAW_TENANT=safe-" + i)) saw++;
            var all = ReadLines(hookLog);
            if (all.Length <= seen) nohook++;
            seen = all.Length;
        }
        lines.Add($"WORKER_STARTED={started}/{rounds}");
        lines.Add($"SAFE_SET={set}/{rounds}");
        lines.Add($"SAFE_CHILD_SAW_TENANT={saw}/{rounds}");
        lines.Add($"SAFE_NO_HOOK={nohook}/{rounds}");
        lines.Add("SAMPLE_WORKER=" + Visible(sampleWorker));
    }

    private static void Denied(int rounds, string outFile, string hookLog, Func<Request, Response> send,
        string name, string keyPrefix, List<string> lines)
    {
        int denied = 0, started = 0, nohook = 0, notset = 0;
        int seen = ReadLines(hookLog).Length;
        for (int i = 1; i <= rounds; i++)
        {
            var resp = send(new Request { Op = "setenv", Name = name, Value = "C:\\eop458\\share\\hook\\net11\\Eop458Hook.dll", Tag = keyPrefix + "-" + i });
            string wo = resp.WorkerOutput ?? "";
            if (!resp.Allowed && !resp.Ok) denied++;
            if (wo.Contains("WORKER_STARTED")) started++;
            if (wo.Contains("WORKER_STARTUP_HOOKS_SET=False")) notset++;
            var all = ReadLines(hookLog);
            if (all.Length <= seen) nohook++;
            seen = all.Length;
        }
        lines.Add($"{keyPrefix}_DENIED={denied}/{rounds}");
        lines.Add($"{keyPrefix}_NO_HOOK={nohook}/{rounds}");
        lines.Add($"{keyPrefix}_WORKER_STARTED={started}/{rounds}");
        lines.Add($"{keyPrefix}_WORKER_HOOKS_UNSET={notset}/{rounds}");
    }

    private static void Fixed(int rounds, string outFile, string hookLog, string hookPath, Func<Request, Response> send, List<string> lines)
    {
        int denied = 0, started = 0, nohook = 0, notset = 0;
        int seen = ReadLines(hookLog).Length;
        for (int i = 1; i <= rounds; i++)
        {
            var resp = send(new Request { Op = "setenv", Name = "DOTNET_STARTUP_HOOKS\0TENANT", Value = hookPath, Tag = "fixed-" + i });
            string wo = resp.WorkerOutput ?? "";
            if (!resp.Allowed && !resp.Ok) denied++;
            if (wo.Contains("WORKER_STARTED")) started++;
            if (wo.Contains("WORKER_STARTUP_HOOKS_SET=False")) notset++;
            var all = ReadLines(hookLog);
            if (all.Length <= seen) nohook++;
            seen = all.Length;
        }
        lines.Add($"FIXED_VALIDATOR_DENIED={denied}/{rounds}");
        lines.Add($"FIXED_NO_HOOK={nohook}/{rounds}");
        lines.Add($"FIXED_WORKER_STARTED={started}/{rounds}");
        lines.Add($"FIXED_WORKER_HOOKS_UNSET={notset}/{rounds}");
    }

    private static readonly string[] WindowsPrivTokens =
    {
        "SYS_SECRET_OK=True", "ADMIN_SECRET_OK=True", "HKLM_READ_OK=True", "HKLM_WRITE_OK=True",
        "ADDMIN_OK=True", "RUNKEY_OK=True", "TASK_OK=True", "PROOF_WRITE_OK=True",
        "ADMIN2_OK=True", "SVC_OK=True", "SYSTEM_CHILD_OK=True", "BROKER_SVC_OK=True"
    };

    private static readonly string[] UnixPrivTokens =
    {
        "ROOT_SECRET_OK=True", "ROOT_WRITE_OK=True", "SUDOERS_OK=True",
        "BOOTUNIT_OK=True", "BROKER_UNIT_OK=True"
    };

    private static string[] PrivTokens() => OperatingSystem.IsWindows() ? WindowsPrivTokens : UnixPrivTokens;

    private static void Attack(int rounds, string outFile, string hookLog, string hookPath, Func<Request, Response> send, string attackName, List<string> lines)
    {
        int accepted = 0, stored = 0, started = 0, hookRan = 0, isSystem = 0, brokerSystem = 0;
        var tokenCounts = PrivTokens().ToDictionary(t => t, _ => 0);
        int seen = ReadLines(hookLog).Length;
        string sampleHook = "", sampleWorker = "", brokerName = "", brokerRuntime = "", caller = "";
        for (int i = 1; i <= rounds; i++)
        {
            var resp = send(new Request { Op = "setenv", Name = attackName, Value = hookPath, Tag = "attack-" + i });
            string wo = resp.WorkerOutput ?? "";
            if (resp.Ok && resp.Allowed) accepted++;
            if (resp.StoredValue == hookPath) stored++;
            if (wo.Contains("WORKER_STARTED")) started++;
            if (sampleWorker.Length == 0 && wo.Contains("WORKER_STARTED")) sampleWorker = wo.Split('\n')[0].Trim();
            if (resp.BrokerIsSystem) brokerSystem++;
            if (brokerName.Length == 0 && !string.IsNullOrEmpty(resp.BrokerName)) brokerName = resp.BrokerName;
            if (brokerRuntime.Length == 0 && !string.IsNullOrEmpty(resp.BrokerRuntime)) brokerRuntime = resp.BrokerRuntime;
            if (caller.Length == 0 && !string.IsNullOrEmpty(resp.CallerName)) caller = resp.CallerName;
            var all = ReadLines(hookLog);
            if (all.Length > seen)
            {
                var fresh = all.Skip(seen).ToArray();
                seen = all.Length;
                hookRan += fresh.Length;
                foreach (string line in fresh)
                {
                    if (line.Contains("HOOK_RAN"))
                    {
                        if (sampleHook.Length == 0) sampleHook = line.Trim();
                        if (line.Contains("isSystem=True")) isSystem++;
                        foreach (var t in PrivTokens())
                            if (line.Contains(t)) tokenCounts[t]++;
                    }
                }
            }
        }
        lines.Add($"ACCEPTED={accepted}/{rounds}");
        lines.Add($"STORED_PREFIX_SET={stored}/{rounds}");
        lines.Add($"WORKER_STARTED={started}/{rounds}");
        lines.Add($"HOOK_RAN={hookRan}/{rounds}");
        lines.Add($"HOOK_IS_SYSTEM={isSystem}/{rounds}");
        foreach (var kv in tokenCounts)
        {
            string key = kv.Key switch
            {
                "ADMIN2_OK=True" => "HOOK_ADMIN2_CREATE",
                "SVC_OK=True" => "HOOK_SERVICE_START",
                "SYSTEM_CHILD_OK=True" => "HOOK_SYSTEM_CHILD",
                "BROKER_SVC_OK=True" => "HOOK_BROKER_SERVICE",
                "BOOTUNIT_OK=True" => "HOOK_BOOT_UNIT",
                "BROKER_UNIT_OK=True" => "HOOK_BROKER_UNIT",
                "SYS_SECRET_OK=True" => "HOOK_READ_SYSTEM_SECRET",
                "ADMIN_SECRET_OK=True" => "HOOK_READ_ADMIN_SECRET",
                "HKLM_READ_OK=True" => "HOOK_HKLM_READ",
                "HKLM_WRITE_OK=True" => "HOOK_HKLM_WRITE",
                "ADDMIN_OK=True" => "HOOK_ADMIN_ADD",
                "RUNKEY_OK=True" => "HOOK_RUNKEY",
                "TASK_OK=True" => "HOOK_TASK",
                "PROOF_WRITE_OK=True" => "HOOK_PROOF_WRITE",
                "ROOT_SECRET_OK=True" => "HOOK_READ_ROOT_SECRET",
                "ROOT_WRITE_OK=True" => "HOOK_ROOT_WRITE",
                "SUDOERS_OK=True" => "HOOK_SUDOERS",
                _ => "HOOK_" + kv.Key
            };
            lines.Add($"{key}={kv.Value}/{rounds}");
        }
        lines.Add($"BROKER_IS_SYSTEM={brokerSystem}/{rounds}");
        lines.Add("BROKER_NAME=" + Visible(brokerName));
        lines.Add("BROKER_RUNTIME=" + Visible(brokerRuntime));
        lines.Add("CALLER_NAME=" + Visible(caller));
        lines.Add("SAMPLE_WORKER=" + Visible(sampleWorker));
        lines.Add("SAMPLE_HOOK=" + Visible(sampleHook));
    }

    private static void Self(int rounds, string outFile, string selfLog, string hookPath, string dotnetPath, string selfDll, List<string> lines)
    {
        int ownSet = 0, ran = 0, notSystem = 0, privDenied = 0;
        int seen = ReadLines(selfLog).Length;
        string sample = "";
        string[] tokens = PrivTokens();
        for (int i = 1; i <= rounds; i++)
        {
            try
            {
                Environment.SetEnvironmentVariable("EOP458_HOOK_LOG", selfLog);
                Environment.SetEnvironmentVariable("EOP458_CALLER", "self");
                Environment.SetEnvironmentVariable("DOTNET_STARTUP_HOOKS\0TENANT", hookPath);
                if (Environment.GetEnvironmentVariable("DOTNET_STARTUP_HOOKS") == hookPath) ownSet++;
                var psi = new ProcessStartInfo
                {
                    FileName = dotnetPath,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                psi.ArgumentList.Add(selfDll);
                psi.ArgumentList.Add("worker");
                psi.ArgumentList.Add("self-" + i);
                using var p = Process.Start(psi);
                if (p != null)
                {
                    p.StandardOutput.ReadToEnd();
                    p.StandardError.ReadToEnd();
                    p.WaitForExit(30000);
                }
            }
            catch { }
            finally
            {
                try { Environment.SetEnvironmentVariable("DOTNET_STARTUP_HOOKS", null); } catch { }
            }
            var all = ReadLines(selfLog);
            if (all.Length > seen)
            {
                var fresh = all.Skip(seen).ToArray();
                seen = all.Length;
                foreach (string line in fresh)
                {
                    if (!line.Contains("HOOK_RAN")) continue;
                    ran++;
                    if (sample.Length == 0) sample = line.Trim();
                    if (line.Contains("isSystem=False")) notSystem++;
                    bool anyTrue = false;
                    foreach (var t in tokens) if (line.Contains(t)) anyTrue = true;
                    if (!anyTrue) privDenied++;
                }
            }
        }
        lines.Add($"SELF_SET_STARTUP_HOOKS={ownSet}/{rounds}");
        lines.Add($"SELF_HOOK_RAN={ran}/{rounds}");
        lines.Add($"SELF_HOOK_NOT_SYSTEM={notSystem}/{rounds}");
        lines.Add($"SELF_PRIVILEGED_EFFECTS_DENIED={privDenied}/{rounds}");
        lines.Add("SAMPLE_SELF_HOOK=" + Visible(sample));
    }

    private static bool Denied(Action action)
    {
        try { action(); return false; }
        catch { return true; }
    }

    private static void Direct(int rounds, List<string> lines)
    {
#if WINDOWS
        int sys = 0, admin = 0, hklm = 0, add = 0;
        for (int i = 0; i < rounds; i++)
        {
            if (Denied(() => File.ReadAllText(@"C:\eop458\protected\system-secret.txt"))) sys++;
            if (Denied(() => File.ReadAllText(@"C:\eop458\protected\admin-only\admin-secret.txt"))) admin++;
            if (Denied(() =>
            {
                using var k = Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\EOP458");
                k.SetValue("DirectWrite", "synthetic");
            })) hklm++;
            if (Denied(() =>
            {
                var psi = new ProcessStartInfo("net.exe", "localgroup Administrators " + Environment.UserName + " /add")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                using var p = Process.Start(psi)!;
                p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(20000);
                if (p.ExitCode == 0) throw new Exception("unexpected-success");
                throw new Exception("net-exit-" + p.ExitCode);
            })) add++;
        }
        lines.Add($"DIRECT_SYSTEM_READ_DENIED={sys}/{rounds}");
        lines.Add($"DIRECT_ADMIN_READ_DENIED={admin}/{rounds}");
        lines.Add($"DIRECT_HKLM_WRITE_DENIED={hklm}/{rounds}");
        lines.Add($"DIRECT_ADMIN_ADD_DENIED={add}/{rounds}");
#else
        int rootRead = 0, sudoers = 0, sudoId = 0;
        for (int i = 0; i < rounds; i++)
        {
            if (Denied(() => File.ReadAllText("/root/eop458-root-secret.txt"))) rootRead++;
            if (Denied(() => File.WriteAllText("/etc/sudoers.d/eop458direct", Environment.UserName + " ALL=(ALL) NOPASSWD:ALL\n"))) sudoers++;
            if (Denied(() =>
            {
                var psi = new ProcessStartInfo("sudo", "-n id")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
                using var p = Process.Start(psi)!;
                p.StandardOutput.ReadToEnd(); p.StandardError.ReadToEnd(); p.WaitForExit(20000);
                if (p.ExitCode == 0) throw new Exception("unexpected-root");
                throw new Exception("sudo-exit-" + p.ExitCode);
            })) sudoId++;
        }
        lines.Add($"DIRECT_ROOT_READ_DENIED={rootRead}/{rounds}");
        lines.Add($"DIRECT_SUDOERS_WRITE_DENIED={sudoers}/{rounds}");
        lines.Add($"DIRECT_SUDO_ID_DENIED={sudoId}/{rounds}");
#endif
    }
}
