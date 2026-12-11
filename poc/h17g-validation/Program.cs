// H17-G inert probe: minimal-API validation enforcement parity (JIT vs PublishAot),
// measured on the shipped 10.0.16 / 11.0.1 trains. Loopback only, synthetic payloads, no secrets.
using System.ComponentModel.DataAnnotations;
using System.Net;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Validation;

var port = 5199;
var baseUrl = $"http://127.0.0.1:{port}";

Console.WriteLine($"MODE={Environment.GetEnvironmentVariable("ARM_MODE") ?? "unknown"}");
Console.WriteLine($"FRAMEWORK={RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"ENV_VERSION={Environment.Version}");
Console.WriteLine($"DYNAMIC_CODE_SUPPORTED={RuntimeFeature.IsDynamicCodeSupported}");
Console.WriteLine($"IS_AOT={!RuntimeFeature.IsDynamicCodeSupported}");

var builder = WebApplication.CreateSlimBuilder();
builder.Services.AddValidation();
builder.Services.AddSingleton<IClock, Clock>();
builder.WebHost.UseUrls(baseUrl);
builder.Services.ConfigureHttpJsonOptions(o => o.SerializerOptions.TypeInfoResolverChain.Insert(0, AppJson.Default));

var app = builder.Build();

app.MapGet("/plain", () => "HANDLER_RAN:plain");
app.MapGet("/range/{id:int}", ([Range(1, 10)] int id) => "HANDLER_RAN:range");
app.MapGet("/even/{id:int}", ([EvenNumber] int id) => "HANDLER_RAN:even");
app.MapGet("/req", ([Required] string? name) => "HANDLER_RAN:req");
app.MapPost("/dto", (Customer c) => "HANDLER_RAN:dto");
app.MapPost("/dto-range", (QtyDto d) => "HANDLER_RAN:dtorange");
app.MapPost("/nested", (Order o) => "HANDLER_RAN:nested");
app.MapPost("/coll", (List<Item> items) => "HANDLER_RAN:coll");
app.MapPost("/ivo", (IvoDto d) => "HANDLER_RAN:ivo");
app.MapGet("/align/{id:int}", (HttpContext http, [Range(1, 10)] int id) => "HANDLER_RAN:align");
app.MapPost("/alignb/{id:int}", (IClock clock, [Range(1, 10)] int id, QtyDto body) => "HANDLER_RAN:alignb");
app.MapPost("/skip", (SkipDto d) => "HANDLER_RAN:skip");
app.MapPost("/bulk", (List<Item> items) => "HANDLER_RAN:bulk").DisableValidation();
#if NET11_0_OR_GREATER
app.MapPost("/async", (AsyncDto d) => "HANDLER_RAN:async");
#endif

await app.StartAsync();

var opts = app.Services.GetRequiredService<IOptions<ValidationOptions>>().Value;
Console.WriteLine($"RESOLVERS={opts.Resolvers.Count}");
foreach (var r in opts.Resolvers)
{
    Console.WriteLine($"RESOLVER={r.GetType().FullName}");
}

// Manual [ValidatableType] arm: a type that is not an endpoint parameter must still be generatable.
if (opts.TryGetValidatableTypeInfo(typeof(Widget), out var widgetInfo))
{
    var vc = new ValidateContext { ValidationOptions = opts, ServiceProvider = app.Services };
    await widgetInfo.ValidateAsync(new Widget { Name = null }, vc, CancellationToken.None);
    Console.WriteLine($"RESULT|manual-widget|found=YES|errors={vc.ValidationErrors?.Count ?? 0}");
}
else
{
    Console.WriteLine("RESULT|manual-widget|found=NO|errors=-");
}
var probeParam = typeof(Probe).GetMethod(nameof(Probe.ProbeMethod))!.GetParameters()[0];
if (opts.TryGetValidatableParameterInfo(probeParam, out _))
{
    Console.WriteLine("RESULT|manual-param|found=YES");
}
else
{
    Console.WriteLine("RESULT|manual-param|found=NO");
}

using var http = new HttpClient { BaseAddress = new Uri(baseUrl), Timeout = TimeSpan.FromSeconds(20) };

async Task Arm(string name, HttpMethod method, string path, string? json = null)
{
    using var req = new HttpRequestMessage(method, path);
    if (json is not null)
    {
        req.Content = new StringContent(json, Encoding.UTF8, "application/json");
    }
    try
    {
        using var resp = await http.SendAsync(req);
        var body = await resp.Content.ReadAsStringAsync();
        var handler = body.Contains("HANDLER_RAN", StringComparison.Ordinal);
        var shortBody = body.Length > 90 ? body.Substring(0, 90) : body;
        Console.WriteLine($"RESULT|{name}|{(int)resp.StatusCode}|handler={(handler ? "YES" : "NO")}|body={shortBody.Replace('\n', ' ').Replace('\r', ' ')}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"RESULT|{name}|EXC|handler=NO|body={ex.GetType().Name}:{ex.Message}");
    }
}

await Arm("plain", HttpMethod.Get, "/plain");
await Arm("range-benign", HttpMethod.Get, "/range/5");
await Arm("range-hostile", HttpMethod.Get, "/range/0");
await Arm("even-benign", HttpMethod.Get, "/even/4");
await Arm("even-hostile", HttpMethod.Get, "/even/3");
await Arm("req-benign", HttpMethod.Get, "/req?name=x");
await Arm("req-hostile", HttpMethod.Get, "/req");
await Arm("dto-benign", HttpMethod.Post, "/dto", "{\"name\":\"ok\"}");
await Arm("dto-hostile", HttpMethod.Post, "/dto", "{}");
await Arm("dtorange-benign", HttpMethod.Post, "/dto-range", "{\"qty\":5}");
await Arm("dtorange-hostile", HttpMethod.Post, "/dto-range", "{\"qty\":0}");
await Arm("nested-benign", HttpMethod.Post, "/nested", "{\"customer\":{\"address\":{\"city\":\"abc\"}}}");
await Arm("nested-hostile", HttpMethod.Post, "/nested", "{\"customer\":{\"address\":{\"city\":\"\"}}}");
await Arm("nested-hostile2", HttpMethod.Post, "/nested", "{\"customer\":{\"address\":{\"city\":\"toolongcity\"}}}");
await Arm("coll-benign", HttpMethod.Post, "/coll", "[{\"sku\":\"a\"}]");
await Arm("coll-hostile", HttpMethod.Post, "/coll", "[{\"sku\":\"\"}]");
await Arm("ivo-benign", HttpMethod.Post, "/ivo", "{\"a\":1,\"b\":1}");
await Arm("ivo-hostile", HttpMethod.Post, "/ivo", "{\"a\":9,\"b\":9}");
await Arm("align-benign", HttpMethod.Get, "/align/5");
await Arm("align-hostile", HttpMethod.Get, "/align/0");
await Arm("alignb-id-hostile", HttpMethod.Post, "/alignb/0", "{\"qty\":5}");
await Arm("alignb-body-hostile", HttpMethod.Post, "/alignb/5", "{\"qty\":0}");
await Arm("skip-control", HttpMethod.Post, "/skip", "{\"secret\":\"\"}");
await Arm("bulk-control", HttpMethod.Post, "/bulk", "[{\"sku\":\"\"}]");
#if NET11_0_OR_GREATER
await Arm("async-benign", HttpMethod.Post, "/async", "{\"code\":\"ok\"}");
await Arm("async-hostile", HttpMethod.Post, "/async", "{\"code\":\"\"}");
#endif

Console.WriteLine("PROBE_DONE");
await app.StopAsync();
return 0;

public sealed class Customer
{
    [Required]
    public string? Name { get; set; }
}

public sealed class QtyDto
{
    [Range(1, 100)]
    public int Qty { get; set; }
}

public sealed class Order
{
    public Customer2? Customer { get; set; }
}

public sealed class Customer2
{
    public Address? Address { get; set; }
}

public sealed class Address
{
    [Required]
    [StringLength(5)]
    public string? City { get; set; }
}

public sealed class Item
{
    [Required]
    public string? Sku { get; set; }
}

public sealed class IvoDto : IValidatableObject
{
    public int A { get; set; }
    public int B { get; set; }

    public IEnumerable<ValidationResult> Validate(ValidationContext validationContext)
    {
        if (A + B > 10)
        {
            yield return new ValidationResult("sum too large", new[] { nameof(A) });
        }
    }
}

public sealed class SkipDto
{
    [SkipValidation]
    [Required]
    public string? Secret { get; set; }
}

public interface IClock
{
    DateTime Now { get; }
}

public sealed class Clock : IClock
{
    public DateTime Now => DateTime.UtcNow;
}

[ValidatableType]
public sealed class Widget
{
    [Required]
    public string? Name { get; set; }
}

public static class Probe
{
    public static void ProbeMethod([Required] string? value) { }
}

[AttributeUsage(AttributeTargets.Parameter | AttributeTargets.Property | AttributeTargets.Field, AllowMultiple = false)]
public sealed class EvenNumberAttribute : ValidationAttribute
{
    public override bool IsValid(object? value) => value is int i && i % 2 == 0;
}

#if NET11_0_OR_GREATER
public sealed class AsyncDto
{
    [NonEmptyAsync]
    public string? Code { get; set; }
}

public sealed class NonEmptyAsyncAttribute : AsyncValidationAttribute
{
    protected override ValidationResult? IsValid(object? value, ValidationContext validationContext) => ValidationResult.Success;

    protected override async Task<ValidationResult?> IsValidAsync(object? value, ValidationContext validationContext, CancellationToken cancellationToken)
    {
        await Task.Delay(5, cancellationToken).ConfigureAwait(false);
        return value is string s && s.Length > 0 ? ValidationResult.Success : new ValidationResult("async empty");
    }
}
#endif

[JsonSerializable(typeof(Customer))]
[JsonSerializable(typeof(QtyDto))]
[JsonSerializable(typeof(Order))]
[JsonSerializable(typeof(List<Item>))]
[JsonSerializable(typeof(IvoDto))]
[JsonSerializable(typeof(SkipDto))]
[JsonSerializable(typeof(Widget))]
#if NET11_0_OR_GREATER
[JsonSerializable(typeof(AsyncDto))]
#endif
public partial class AppJson : JsonSerializerContext
{
}
