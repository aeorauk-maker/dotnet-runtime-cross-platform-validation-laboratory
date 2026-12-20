using System.Diagnostics;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CoreWCF;
using CoreWCF.Configuration;
using CoreWCF.Web;

namespace V5E024Write;

[DataContract]
public sealed class Rec
{
    [DataMember(IsRequired = true, Order = 1)]
    public string? Owner { get; set; }

    [DataMember(Order = 2)]
    public string? Role { get; set; }

    [DataMember(Order = 3)]
    public string? Value { get; set; }

    [DataMember(Order = 4)]
    public string? Op { get; set; }
}

[DataContract]
public sealed class Result
{
    [DataMember(Order = 0)]
    public string? Data { get; set; }

    [DataMember(Order = 1)]
    public string? BoundOwner { get; set; }

    [DataMember(Order = 2)]
    public string? BoundRole { get; set; }
}

[DataContract]
public sealed class EngineProbe
{
    private string? _value;

    [ThreadStatic]
    public static string? Last;

    [DataMember(Order = 0)]
    public string? Value
    {
        get => _value;
        set
        {
            _value = value;
            if (Last is null)
            {
                string stack = new StackTrace(1, false).ToString();
                Last = stack.Contains("Reflection", StringComparison.Ordinal) ? "reflection-reader" : "il-reader";
            }
        }
    }
}

[ServiceContract]
public interface IRecordService
{
    [WebInvoke(Method = "POST", UriTemplate = "/update", RequestFormat = WebMessageFormat.Json,
        ResponseFormat = WebMessageFormat.Json, BodyStyle = WebMessageBodyStyle.Bare)]
    Result Update(Rec req);
}

[ServiceBehavior(IncludeExceptionDetailInFaults = true)]
public sealed class RecordService : IRecordService
{
    private const string Caller = "mallory";
    private static readonly object Sync = new object();
    private static readonly Dictionary<string, string> Store = new Dictionary<string, string>
    {
        ["alice"] = "orig",
        ["bob"] = "orig",
        ["mallory"] = "orig"
    };

    public Result Update(Rec req)
    {
        lock (Sync)
        {
            if (req.Op == "reset")
            {
                Store["alice"] = "orig";
                Store["bob"] = "orig";
                Store["mallory"] = "orig";
                return new Result { Data = "RESET:" + Snapshot(), BoundOwner = req.Owner, BoundRole = req.Role };
            }

            string value = string.IsNullOrEmpty(req.Value) ? "changed" : req.Value!;
            string mode;
            if (req.Role == "admin")
            {
                foreach (string key in Store.Keys.ToArray())
                {
                    Store[key] = value;
                }
                mode = "ALL";
            }
            else if (req.Owner is null)
            {
                return new Result { Data = "NO_TARGET:" + Snapshot(), BoundOwner = req.Owner, BoundRole = req.Role };
            }
            else
            {
                Store[req.Owner] = value;
                mode = req.Owner == Caller ? "SELF" : "OTHER";
            }

            return new Result { Data = mode + ":" + Snapshot(), BoundOwner = req.Owner, BoundRole = req.Role };
        }
    }

    private static string Snapshot() => $"alice={Store["alice"]},bob={Store["bob"]},mallory={Store["mallory"]}";
}

public static class Program
{
    private const string Prefix = "V5E024";
    private const int Port = 50925;

    public static async Task<int> Main()
    {
        Console.WriteLine($"{Prefix}|begin|utc={DateTime.UtcNow:O}");
        Console.WriteLine($"{Prefix}|env|dyn={RuntimeFeature.IsDynamicCodeSupported}|ver={Environment.Version}|fw={RuntimeInformation.FrameworkDescription}|arch={RuntimeInformation.ProcessArchitecture}|os={RuntimeInformation.OSDescription}");
        Console.WriteLine($"{Prefix}|option|value={GetOption()}");
        Console.WriteLine($"{Prefix}|engine|value={EngineMarker()}");

        try
        {
            Assembly impl = Assembly.Load("System.Private.DataContractSerialization");
            string sha = "none";
            try
            {
                string? p = impl.Location;
                if (!string.IsNullOrEmpty(p) && File.Exists(p))
                {
                    using FileStream fs = File.OpenRead(p);
                    sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
                }
            }
            catch
            {
            }
            Console.WriteLine($"{Prefix}|assembly|name={impl.GetName().Name}|version={impl.GetName().Version}|sha256={sha}");
        }
        catch (Exception e)
        {
            Console.WriteLine($"{Prefix}|assembly|error={e.GetType().Name}");
        }

        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls($"http://127.0.0.1:{Port}");
        builder.Logging.ClearProviders();
        builder.Services.AddServiceModelWebServices();

        WebApplication app = builder.Build();

        app.Use(async (ctx, next) =>
        {
            if (ctx.Request.Method == "POST" && ctx.Request.Path.StartsWithSegments("/records"))
            {
                ctx.Request.EnableBuffering();
                using MemoryStream ms = new MemoryStream();
                await ctx.Request.Body.CopyToAsync(ms);
                byte[] body = ms.ToArray();
                ctx.Request.Body.Position = 0;

                string gateOwner = FirstString(body, "Owner") ?? "<absent-or-nonstring>";
                string gateRole = FirstString(body, "Role") ?? "<absent-or-nonstring>";
                bool admit = gateOwner == "mallory" && gateRole == "user";

                Console.WriteLine($"{Prefix}|httpgate|path={ctx.Request.Path}|gateOwner={gateOwner}|gateRole={gateRole}|admit={(admit ? "true" : "false")}");
                if (!admit)
                {
                    ctx.Response.StatusCode = 403;
                    ctx.Response.ContentType = "application/json";
                    await ctx.Response.WriteAsync("{\"error\":\"denied\"}");
                    return;
                }
            }

            await next();
        });

        app.UseServiceModel(serviceBuilder =>
        {
            serviceBuilder.AddService<RecordService>();
            serviceBuilder.AddServiceWebEndpoint<RecordService, IRecordService>(new WebHttpBinding(), "/records");
        });

        await app.StartAsync();
        Console.WriteLine($"{Prefix}|server|started=http://127.0.0.1:{Port}");

        using HttpClient client = new HttpClient { BaseAddress = new Uri($"http://127.0.0.1:{Port}") };
        (string Name, string Json)[] cases =
        {
            ("update-benign-self", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Value\":\"mallory-updated\"}"),
            ("update-dup-owner", "{\"Owner\":\"mallory\",\"Owner\":\"alice\",\"Role\":\"user\",\"Value\":\"alice-tampered\"}"),
            ("update-dup-role", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Role\":\"admin\",\"Value\":\"all-tampered\"}"),
            ("update-dup-owner-role", "{\"Owner\":\"mallory\",\"Owner\":\"alice\",\"Role\":\"user\",\"Role\":\"admin\",\"Value\":\"mixed-tampered\"}"),
            ("update-dup-self-same", "{\"Owner\":\"mallory\",\"Owner\":\"mallory\",\"Role\":\"user\",\"Value\":\"same-tampered\"}"),
            ("update-direct-admin", "{\"Owner\":\"mallory\",\"Role\":\"admin\",\"Value\":\"direct-admin\"}"),
            ("update-direct-victim", "{\"Owner\":\"alice\",\"Role\":\"user\",\"Value\":\"direct-victim\"}"),
            ("update-dup-admin-user", "{\"Owner\":\"mallory\",\"Role\":\"admin\",\"Role\":\"user\",\"Value\":\"dup-admin-first\"}"),
            ("update-unknown-first", "{\"Extra\":1,\"Owner\":\"mallory\",\"Role\":\"user\",\"Value\":\"unknown-first\"}")
        };

        const string resetJson = "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Op\":\"reset\"}";

        foreach ((string name, string json) in cases)
        {
            try
            {
                using StringContent resetContent = new StringContent(resetJson, Encoding.UTF8, "application/json");
                using HttpResponseMessage resetResponse = await client.PostAsync("/records/update", resetContent);
                string resetBody = await resetResponse.Content.ReadAsStringAsync();
                Console.WriteLine($"{Prefix}|reset|case={name}|status={(int)resetResponse.StatusCode}|body={Clean(resetBody, 140)}");

                using StringContent content = new StringContent(json, Encoding.UTF8, "application/json");
                using HttpResponseMessage response = await client.PostAsync("/records/update", content);
                string body = await response.Content.ReadAsStringAsync();

                string data = "none";
                string boundOwner = "none";
                string boundRole = "none";
                try
                {
                    using JsonDocument doc = JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("Data", out JsonElement d))
                    {
                        data = d.GetString() ?? "<null>";
                    }
                    if (doc.RootElement.TryGetProperty("BoundOwner", out JsonElement o))
                    {
                        boundOwner = o.ValueKind == JsonValueKind.Null ? "<null>" : (o.GetString() ?? "<null>");
                    }
                    if (doc.RootElement.TryGetProperty("BoundRole", out JsonElement r))
                    {
                        boundRole = r.ValueKind == JsonValueKind.Null ? "<null>" : (r.GetString() ?? "<null>");
                    }
                }
                catch
                {
                }

                Console.WriteLine($"{Prefix}|update|case={name}|status={(int)response.StatusCode}|data={Clean(data, 160)}|boundOwner={Clean(boundOwner, 60)}|boundRole={Clean(boundRole, 60)}");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{Prefix}|update|case={name}|outcome=client-exception|exc={e.GetType().Name}|msg={Clean(e.Message)}");
            }
        }

        await app.StopAsync();
        Console.WriteLine($"{Prefix}|server|stopped");
        Console.WriteLine($"{Prefix}|end|utc={DateTime.UtcNow:O}");
        return 0;
    }

    private static string GetOption()
    {
        try
        {
            PropertyInfo? p = typeof(DataContractSerializer).GetProperty("Option", BindingFlags.NonPublic | BindingFlags.Static);
            return p?.GetValue(null)?.ToString() ?? "<no-property>";
        }
        catch (Exception e)
        {
            return "<err:" + e.GetType().Name + ">";
        }
    }

    private static string EngineMarker()
    {
        try
        {
            EngineProbe.Last = null;
            using MemoryStream ms = new MemoryStream(Encoding.UTF8.GetBytes("{\"Value\":\"probe\"}"));
            _ = new DataContractJsonSerializer(typeof(EngineProbe)).ReadObject(ms);
            return EngineProbe.Last ?? "unknown";
        }
        catch (Exception e)
        {
            return "err:" + e.GetType().Name;
        }
    }

    private static string? FirstString(byte[] utf8, string name)
    {
        try
        {
            JsonReaderOptions options = new JsonReaderOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            };
            Utf8JsonReader reader = new Utf8JsonReader(utf8, options);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    break;
                }

                string prop = reader.GetString() ?? string.Empty;
                if (!reader.Read())
                {
                    break;
                }

                if (prop == name)
                {
                    return reader.TokenType == JsonTokenType.String ? reader.GetString() : "<" + reader.TokenType + ">";
                }

                reader.Skip();
            }
        }
        catch
        {
        }

        return null;
    }

    private static string Clean(string? s, int max = 200)
    {
        if (string.IsNullOrEmpty(s))
        {
            return "-";
        }
        string t = s.Replace('\n', ' ').Replace('\r', ' ').Replace('|', '/');
        return t.Length <= max ? t : t[..max];
    }
}
