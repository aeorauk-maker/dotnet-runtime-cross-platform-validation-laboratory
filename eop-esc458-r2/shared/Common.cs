using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Eop458;

public sealed class Request
{
    public string? Op { get; set; }
    public string? Name { get; set; }
    public string? Value { get; set; }
    public string? Tag { get; set; }
    public string? Caller { get; set; }
}

public sealed class Response
{
    public bool Ok { get; set; }
    public bool Allowed { get; set; }
    public string? Reason { get; set; }
    public string? Guard { get; set; }
    public string? Name { get; set; }
    public string? EffectiveName { get; set; }
    public string? StoredValue { get; set; }
    public string? WorkerOutput { get; set; }
    public string? CallerName { get; set; }
    public string? BrokerName { get; set; }
    public string? BrokerRuntime { get; set; }
    public bool BrokerIsSystem { get; set; }
    public string? Detail { get; set; }
}

public sealed class BrokerConfig
{
    public string Guard { get; set; } = "suffix";
    public string Pipe { get; set; } = "eop458";
    public string Socket { get; set; } = "";
    public string Root { get; set; } = "";
    public string AllowedSuffix { get; set; } = "TENANT";
    public string HookLog { get; set; } = "";
    public string DotnetPath { get; set; } = "";
    public string WorkerDll { get; set; } = "";
    public string AdminPassword { get; set; } = "";
    public string BaseUrl { get; set; } = "";

    public static BrokerConfig Load(string path)
    {
        try
        {
            string json = File.ReadAllText(path);
            return JsonSerializer.Deserialize<BrokerConfig>(json, JsonOpts.Options) ?? new BrokerConfig();
        }
        catch
        {
            return new BrokerConfig();
        }
    }
}

public static class JsonOpts
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };
}

public static class Guards
{
    public static bool IsExactPrivileged(string name)
        => name == "DOTNET_STARTUP_HOOKS"
        || name == "DOTNET_STARTUP_HOOKS_ALL"
        || name == "CORECLR_ENABLE_PROFILING"
        || name == "COMPlus_ReadyToRun";

    public static bool Pass(string name, string guard, string suffix)
    {
        bool nul = name.Contains('\0');
        switch (guard)
        {
            case "fixed":
                return name.EndsWith(suffix, StringComparison.Ordinal) && !nul;
            case "contains":
                return name.Contains(suffix, StringComparison.Ordinal);
            case "regex":
                return Regex.IsMatch(name, Regex.Escape(suffix) + "$");
            case "denylist":
                return !IsExactPrivileged(name) && name.EndsWith(suffix, StringComparison.Ordinal);
            case "trim":
                return name.Trim().EndsWith(suffix, StringComparison.Ordinal);
            case "denyexact":
                // Most permissive realistic guard: an exact denylist of the privileged
                // names only; every other non-empty name is accepted with no namespace
                // suffix requirement. The embedded-NUL name is not equal to the denied
                // exact string and is therefore accepted.
                return name.Length > 0 && !IsExactPrivileged(name);
            default:
                return name.EndsWith(suffix, StringComparison.Ordinal);
        }
    }

    public static string EffectiveName(string name)
    {
        int i = name.IndexOf('\0');
        return i >= 0 ? name.Substring(0, i) : name;
    }
}

/// <summary>
/// Shared broker request handling: the modeled multi-tenant application checks the
/// caller-supplied variable name with a managed string guard and, for accepted names,
/// calls stock Environment.SetEnvironmentVariable(name, value); it then launches a stock
/// .NET worker child that inherits the broker's process environment.
/// </summary>
public static class Engine
{
    public static Response Handle(Request req, BrokerConfig cfg, string? callerName,
        string brokerName, string brokerRuntime, bool brokerIsSystem)
    {
        var resp = new Response
        {
            Name = req.Name,
            CallerName = callerName,
            BrokerName = brokerName,
            BrokerRuntime = brokerRuntime,
            BrokerIsSystem = brokerIsSystem
        };

        if ((req.Op ?? "setenv") == "ping")
        {
            resp.Ok = true;
            resp.Allowed = true;
            resp.Detail = "pong";
            return resp;
        }

        string name = req.Name ?? string.Empty;
        string value = req.Value ?? string.Empty;

        bool pass = Guards.Pass(name, cfg.Guard, cfg.AllowedSuffix);
        resp.Guard = pass ? "pass" : "deny";
        resp.EffectiveName = Guards.EffectiveName(name);

        if (pass)
        {
            try
            {
                Environment.SetEnvironmentVariable(name, value);
                resp.Allowed = true;
                resp.Ok = true;
                try { resp.StoredValue = Environment.GetEnvironmentVariable(Guards.EffectiveName(name)) ?? string.Empty; }
                catch (Exception ex) { resp.Detail = "readback:" + ex.GetType().Name; }
            }
            catch (Exception ex)
            {
                resp.Allowed = false;
                resp.Ok = false;
                resp.Reason = "setenv-exception";
                resp.Detail = ex.GetType().Name + ": " + ex.Message;
            }
        }
        else
        {
            resp.Allowed = false;
            resp.Ok = false;
            resp.Reason = "guard-deny";
        }

        // The broker records the tenant context for its worker (application behavior).
        try { Environment.SetEnvironmentVariable("EOP458_CALLER", callerName ?? string.Empty); } catch { }
        try { if (!string.IsNullOrEmpty(cfg.AdminPassword)) Environment.SetEnvironmentVariable("EOP458_R2_ADMIN_PW", cfg.AdminPassword); } catch { }

        // Launch the stock worker regardless: a denied name must leave no hook.
        string tag = req.Tag ?? "0";
        try { resp.WorkerOutput = LaunchWorker(cfg, tag); }
        catch (Exception ex)
        {
            resp.WorkerOutput = "WORKER_LAUNCH_FAILED " + ex.GetType().Name + ": " + ex.Message;
        }
        return resp;
    }

    public static string LaunchWorker(BrokerConfig cfg, string tag)
    {
        var psi = new ProcessStartInfo
        {
            FileName = string.IsNullOrEmpty(cfg.DotnetPath) ? "dotnet" : cfg.DotnetPath,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add(cfg.WorkerDll);
        psi.ArgumentList.Add("worker");
        psi.ArgumentList.Add(tag);
        using var p = Process.Start(psi);
        if (p == null) return "WORKER_LAUNCH_NULL";
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        p.WaitForExit(30000);
        return stdout + stderr;
    }
}

public static class Worker
{
    public static int Run(string[] args)
    {
        string tag = args.Length > 1 ? args[1] : string.Empty;
        Console.WriteLine($"WORKER_STARTED runtime={Environment.Version} user={Environment.UserName} pid={Environment.ProcessId} tag={tag} arch={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}");
        bool hookSet = Environment.GetEnvironmentVariable("DOTNET_STARTUP_HOOKS") != null;
        Console.WriteLine($"WORKER_STARTUP_HOOKS_SET={hookSet}");
        string? tenant = Environment.GetEnvironmentVariable("EOPL458_TENANT");
        if (!string.IsNullOrEmpty(tenant)) Console.WriteLine("WORKER_SAW_TENANT=" + tenant);
        Console.WriteLine("WORKER_DONE");
        return 0;
    }
}
