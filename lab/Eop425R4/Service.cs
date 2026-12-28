using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace Eop425R4;

internal sealed class LabService : ServiceBase
{
    private readonly string _svcName;
    private readonly string _tag;
    private readonly string _guid;
    private readonly int _port;
    private readonly string _guard;
    private WebApplication? _app;

    public LabService(string[] args)
    {
        _svcName = args[1];
        _tag = args[2];
        _guid = args[3];
        _port = int.Parse(args[4]);
        _guard = args[5];
        ServiceName = _svcName;
    }

    protected override void OnStart(string[] args)
    {
        try
        {
            Start();
        }
        catch (Exception ex)
        {
            Log("STARTUP_EX=" + ex);
            throw;
        }
    }

    protected override void OnStop()
    {
        try { _app?.StopAsync(TimeSpan.FromSeconds(5)).GetAwaiter().GetResult(); } catch { }
        Log("STOPPED");
    }

    private static string SvcDir => Path.Combine(Lab.RootDir, "svc");

    private void Log(string text)
    {
        try
        {
            Directory.CreateDirectory(SvcDir);
            File.AppendAllText(Path.Combine(SvcDir, $"broker-{_tag}.log"),
                $"{DateTime.UtcNow:O} {text}{Environment.NewLine}");
        }
        catch { }
    }

    private void Start()
    {
        Directory.CreateDirectory(SvcDir);
        using WindowsIdentity id = WindowsIdentity.GetCurrent();
        Log($"START svc={_svcName} tag={_tag} guid={_guid} port={_port} guard={_guard} identity={id.Name}");
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions
        {
            ContentRootPath = AppContext.BaseDirectory,
            Args = Array.Empty<string>(),
        });
        builder.WebHost.UseUrls($"http://0.0.0.0:{_port}");
        WebApplication app = builder.Build();
        app.MapGet("/healthz", () =>
        {
            using WindowsIdentity hid = WindowsIdentity.GetCurrent();
            return Results.Json(new
            {
                identity = hid.Name,
                isSystem = hid.IsSystem,
                guard = _guard,
                runtime = System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription,
                pid = Environment.ProcessId,
                tag = _tag,
                service = _svcName,
            });
        });
        app.MapPost("/metadata/set", HandleSet);
        app.MapPost("/metadata/get", HandleGet);
        _app = app;
        app.StartAsync().GetAwaiter().GetResult();
        File.WriteAllText(Path.Combine(SvcDir, $"ready-{_tag}-{_guard}.txt"),
            $"port={_port};pid={Environment.ProcessId};guard={_guard}");
        Log("LISTEN");
    }

    private static bool GuardPass(string guard, string name)
    {
        return guard switch
        {
            "contains" => name.Contains(Lab.BrokerMarker, StringComparison.Ordinal),
            "endswith" => name.EndsWith(Lab.BrokerMarker, StringComparison.Ordinal),
            "exactdeny" => name != "Security Descr" && name != "Export Policy" && name != "Key Type",
            "prefixdeny" => !name.StartsWith("Security", StringComparison.Ordinal)
                            && !name.StartsWith("Export Policy", StringComparison.Ordinal)
                            && !name.StartsWith("Key Type", StringComparison.Ordinal),
            "fixed" => !name.Contains('\0') && name.Contains(Lab.BrokerMarker, StringComparison.Ordinal),
            _ => false,
        };
    }

    private static string? ResolveKey(string tag, string guid, string type, int index)
    {
        if (type == "I") return index == 0 ? Lab.KeyName(tag, guid, 'I') : null;
        if (index < 0 || index >= Lab.KeyCount) return null;
        return type switch
        {
            "P" => Lab.KeyName(tag, guid, 'P', index),
            "O" => Lab.KeyName(tag, guid, 'O', index),
            "D" => Lab.KeyName(tag, guid, 'D', index),
            "E" => Lab.KeyName(tag, guid, 'E', index),
            "X" => Lab.KeyName(tag, guid, 'X', index),
            "F" => Lab.KeyName(tag, guid, 'F', index),
            "H" => Lab.KeyName(tag, guid, 'H', index),
            "W" => Lab.KeyName(tag, guid, 'W', index),
            "V" => Lab.KeyName(tag, guid, 'V', index),
            _ => null,
        };
    }

    private static string Str(JsonElement root, string name)
    {
        return root.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.String ? e.GetString() ?? "" : "";
    }

    private async Task HandleSet(HttpContext ctx)
    {
        string? logName = null;
        bool ok = false;
        string error = "";
        string effective = "";
        string keyNameOut = "";
        try
        {
            using JsonDocument doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            JsonElement root = doc.RootElement;
            string type = Str(root, "type");
            int index = root.TryGetProperty("index", out JsonElement ie) ? ie.GetInt32() : 0;
            string name = Encoding.UTF8.GetString(Convert.FromBase64String(Str(root, "name64")));
            byte[] value = Convert.FromBase64String(Str(root, "value64"));
            int options = root.TryGetProperty("options", out JsonElement oe) ? oe.GetInt32() : 0;
            logName = name;
            effective = name.Split('\0')[0];

            if (!GuardPass(_guard, name))
            {
                error = "DENIED_NAME";
            }
            else
            {
                string? keyName = ResolveKey(_tag, _guid, type, index);
                if (keyName == null)
                {
                    error = "DENIED_KEY";
                }
                else
                {
                    keyNameOut = keyName;
                    try
                    {
                        using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
                        key.SetProperty(new CngProperty(name, value, (CngPropertyOptions)options));
                        ok = true;
                    }
                    catch (Exception ex)
                    {
                        error = ex.GetType().Name + ":" + ex.Message;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            error = "REQUEST_EX:" + ex.GetType().Name + ":" + ex.Message;
        }
        Log($"SET ok={ok} guard={_guard} nameB64={(logName == null ? "" : Convert.ToBase64String(Encoding.UTF8.GetBytes(logName)))} error={error}");
        await Results.Json(new Dictionary<string, object?>
        {
            ["ok"] = ok,
            ["error"] = error,
            ["guard"] = _guard,
            ["effectivePrefix"] = effective,
            ["key"] = keyNameOut,
        }).ExecuteAsync(ctx);
    }

    private async Task HandleGet(HttpContext ctx)
    {
        bool ok = false;
        string error = "";
        string value64 = "";
        string effective = "";
        try
        {
            using JsonDocument doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            JsonElement root = doc.RootElement;
            string type = Str(root, "type");
            int index = root.TryGetProperty("index", out JsonElement ie) ? ie.GetInt32() : 0;
            string name = Encoding.UTF8.GetString(Convert.FromBase64String(Str(root, "name64")));
            int options = root.TryGetProperty("options", out JsonElement oe) ? oe.GetInt32() : 0;
            effective = name.Split('\0')[0];
            if (!GuardPass(_guard, name))
            {
                error = "DENIED_NAME";
            }
            else
            {
                string? keyName = ResolveKey(_tag, _guid, type, index);
                if (keyName == null)
                {
                    error = "DENIED_KEY";
                }
                else
                {
                    try
                    {
                        using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
                        CngProperty prop = key.GetProperty(name, (CngPropertyOptions)options);
                        value64 = Convert.ToBase64String(prop.GetValue() ?? Array.Empty<byte>());
                        ok = true;
                    }
                    catch (Exception ex)
                    {
                        error = ex.GetType().Name + ":" + ex.Message;
                    }
                }
            }
        }
        catch (Exception ex)
        {
            error = "REQUEST_EX:" + ex.GetType().Name + ":" + ex.Message;
        }
        Log($"GET ok={ok} guard={_guard} effective={effective} error={error}");
        await Results.Json(new Dictionary<string, object?>
        {
            ["ok"] = ok,
            ["error"] = error,
            ["guard"] = _guard,
            ["effectivePrefix"] = effective,
            ["value64"] = value64,
        }).ExecuteAsync(ctx);
    }
}
