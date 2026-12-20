using System.Diagnostics;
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

namespace V5E024Core;

[DataContract]
public sealed class Rec
{
    [DataMember(IsRequired = true, Order = 1)]
    public string? Owner { get; set; }

    [DataMember(Order = 2)]
    public string? Role { get; set; }

    [DataMember(Order = 3)]
    public int Level { get; set; }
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
    [WebInvoke(Method = "POST", UriTemplate = "/self", RequestFormat = WebMessageFormat.Json,
        ResponseFormat = WebMessageFormat.Json, BodyStyle = WebMessageBodyStyle.Bare)]
    Result Self(Rec req);

    [WebInvoke(Method = "POST", UriTemplate = "/required", RequestFormat = WebMessageFormat.Json,
        ResponseFormat = WebMessageFormat.Json, BodyStyle = WebMessageBodyStyle.Bare)]
    Result Required(Rec req);
}

[ServiceBehavior(IncludeExceptionDetailInFaults = true)]
public sealed class RecordService : IRecordService
{
    private const string Caller = "mallory";

    public Result Self(Rec req) => Compute(req);

    public Result Required(Rec req) => Compute(req);

    private static Result Compute(Rec req)
    {
        string data;
        if (req.Role == "admin")
        {
            data = "ALL:alice-secret,bob-secret,mallory-secret";
        }
        else if (req.Owner is null)
        {
            data = "ALL:alice-secret,bob-secret,mallory-secret";
        }
        else if (req.Owner == Caller)
        {
            data = "mallory-secret";
        }
        else if (req.Owner == "alice")
        {
            data = "alice-secret";
        }
        else if (req.Owner == "bob")
        {
            data = "bob-secret";
        }
        else
        {
            data = "none";
        }

        return new Result { Data = data, BoundOwner = req.Owner, BoundRole = req.Role };
    }
}

public static class Program
{
    private const string Prefix = "V5E024";
    private const int Port = 50924;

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
                bool required = ctx.Request.Path.Value?.EndsWith("/required", StringComparison.Ordinal) == true;
                bool admit = required
                    ? gateRole == "user"
                    : gateOwner == "mallory" && gateRole == "user";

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
        (string Name, string Path, string Json)[] cases =
        {
            ("self-benign", "self", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Level\":1}"),
            ("self-dup-owner", "self", "{\"Owner\":\"mallory\",\"Owner\":\"alice\",\"Role\":\"user\",\"Level\":1}"),
            ("self-dup-role", "self", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Role\":\"admin\",\"Level\":9}"),
            ("self-direct-admin", "self", "{\"Owner\":\"mallory\",\"Role\":\"admin\",\"Level\":9}"),
            ("self-direct-victim", "self", "{\"Owner\":\"alice\",\"Role\":\"user\",\"Level\":1}"),
            ("self-dup-admin-user", "self", "{\"Owner\":\"mallory\",\"Role\":\"admin\",\"Role\":\"user\",\"Level\":9}"),
            ("self-unknown-first", "self", "{\"Extra\":1,\"Owner\":\"mallory\",\"Role\":\"user\"}"),
            ("required-missing-owner", "required", "{\"Role\":\"user\",\"Level\":1}"),
            ("required-explicit-null", "required", "{\"Owner\":null,\"Role\":\"user\",\"Level\":1}"),
            ("required-benign", "required", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Level\":1}"),
            ("required-dup-owner", "required", "{\"Owner\":\"mallory\",\"Owner\":\"alice\",\"Role\":\"user\",\"Level\":1}"),
            ("required-dup-role", "required", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Role\":\"admin\",\"Level\":9}"),
            ("required-empty", "required", "{}")
        };

        foreach ((string name, string path, string json) in cases)
        {
            try
            {
                using StringContent content = new StringContent(json, Encoding.UTF8, "application/json");
                using HttpResponseMessage response = await client.PostAsync($"/records/{path}", content);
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

                Console.WriteLine($"{Prefix}|http|case={name}|path={path}|status={(int)response.StatusCode}|data={Clean(data, 120)}|boundOwner={Clean(boundOwner, 60)}|boundRole={Clean(boundRole, 60)}|body={Clean(body, 160)}");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{Prefix}|http|case={name}|path={path}|outcome=client-exception|exc={e.GetType().Name}|msg={Clean(e.Message)}");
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
