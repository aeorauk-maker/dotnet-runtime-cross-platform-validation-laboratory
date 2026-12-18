using System.Collections.Concurrent;
using System.ComponentModel.DataAnnotations;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Validation;

var builder = WebApplication.CreateBuilder(args);
var repairRequested = args.Contains("--repair");
var port = Environment.GetEnvironmentVariable("PROBE_PORT") ?? "5321";

builder.Services.AddSingleton<RoleStore>();
builder.Services.AddValidation(o =>
{
    if (repairRequested)
    {
        o.Resolvers.Insert(0, new RepairedAttrResolver());
    }
});
builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = LabAuthDefaults.Scheme;
        options.DefaultChallengeScheme = LabAuthDefaults.Scheme;
        options.DefaultForbidScheme = LabAuthDefaults.Scheme;
    })
    .AddScheme<AuthenticationSchemeOptions, LabHeaderAuthHandler>(LabAuthDefaults.Scheme, _ => { });
builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("AdminOnly", policy => policy.RequireRole("admin"));
});

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();

app.MapPost("/reset", (RoleStore roles) =>
{
    roles.Reset();
    return Results.Ok("reset");
});

app.MapGet("/state", (RoleStore roles) => Results.Text(roles.Snapshot()));

app.MapGet("/me", (ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    return Results.Text($"caller={id};claim_role={user.FindFirstValue(ClaimTypes.Role)};store_role={roles.Get(id)}");
}).RequireAuthorization();

app.MapGet("/admin/secret", (ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    return Results.Text($"ADMIN_SECRET=V4E204-ADMIN-ONLY-CANARY;caller={id};store_role={roles.Get(id)}");
}).RequireAuthorization("AdminOnly");

app.MapPost("/me/role/explicit", (ExplicitAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"explicit RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/explicit-after", (ExplicitAfter dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"explicit-after RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/plain", (PlainAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"plain RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/private-public", (PrivateJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"private-public RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/private-only", (PrivateOnlyJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"private-only RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/public-json", (PublicJsonOnlyAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"public-json RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/private-propattr", (PrivateJsonPropertyAttr dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"private-propattr RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/account", (AccountUpdateMultiCtor dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text(
        $"account RAN role={dto.Role};caller={id};age={dto.Age};code={dto.Code};name={dto.Name}");
}).RequireAuthorization();

app.MapPost("/me/role/account-natural", (AccountUpdateNatural dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text(
        $"account-natural RAN role={dto.Role};caller={id};age={dto.Age};code={dto.Code};name={dto.Name}");
}).RequireAuthorization();

app.MapPost("/me/role/account-propattr", (AccountUpdatePropertyAttr dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text(
        $"account-propattr RAN role={dto.Role};caller={id};age={dto.Age};code={dto.Code};name={dto.Name}");
}).RequireAuthorization();

app.MapGet("/reflect", () =>
{
    var sb = new StringBuilder();
    DumpType(sb, typeof(PlainAllowed));
    DumpType(sb, typeof(ExplicitAllowed));
    DumpType(sb, typeof(ExplicitAfter));
    DumpType(sb, typeof(PrivateJsonAllowed));
    DumpType(sb, typeof(PrivateOnlyJsonAllowed));
    DumpType(sb, typeof(PublicJsonOnlyAllowed));
    DumpType(sb, typeof(PrivateJsonPropertyAttr));
    DumpType(sb, typeof(AccountUpdateMultiCtor));
    DumpType(sb, typeof(AccountUpdateNatural));
    DumpType(sb, typeof(AccountUpdatePropertyAttr));
    sb.AppendLine($"REPAIR={repairRequested}");
    return Results.Text(sb.ToString());
});

app.MapGet("/version", () =>
{
    var validationAssembly = typeof(ValidationOptions).Assembly;
    var aspNetCoreAssembly = typeof(WebApplication).Assembly;
    return Results.Text(
        $"{RuntimeInformation.FrameworkDescription}\n" +
        $"{Environment.Version}\n" +
        $"{RuntimeInformation.OSDescription}\n" +
        $"{RuntimeInformation.RuntimeIdentifier}\n" +
        $"repair={repairRequested}\n" +
        $"validation_assembly={validationAssembly.GetName().Name} {validationAssembly.GetName().Version} {validationAssembly.Location}\n" +
        $"aspnetcore_assembly={aspNetCoreAssembly.GetName().Version}\n");
});

app.Run($"http://127.0.0.1:{port}");

static string CallerId(ClaimsPrincipal user)
    => user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.Identity?.Name ?? "unknown";

static void DumpType(StringBuilder sb, Type type)
{
    sb.AppendLine($"TYPE {type.Name}");
    foreach (var property in type.GetProperties(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
    {
        var jsonName = JsonNameFor(property, property.Name);
        var attrs = string.Join("|", property.GetCustomAttributes<ValidationAttribute>(true).Select(a => a.GetType().Name));
        sb.AppendLine($"  PROP {property.Name} json={jsonName} attrs={attrs}");
    }

    foreach (var constructor in type.GetConstructors(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
    {
        var visibility = constructor.IsPublic ? "public" : constructor.IsPrivate ? "private" : "protected/internal";
        sb.AppendLine($"  CTOR ({string.Join(",", constructor.GetParameters().Select(p => p.Name))}) access={visibility} jsonCtor={constructor.IsDefined(typeof(JsonConstructorAttribute), false)}");
        foreach (var parameter in constructor.GetParameters())
        {
            var jsonName = JsonNameForParameter(parameter, parameter.Name ?? "");
            var jsonCtor = parameter.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? "-";
            var attrs = string.Join("|", parameter.GetCustomAttributes<ValidationAttribute>(true).Select(a => a.GetType().Name));
            sb.AppendLine($"    PARAM {parameter.Name} json={jsonName} jsonNameAttr={jsonCtor} attrs={attrs}");
        }
    }
}

static string JsonNameFor(MemberInfo member, string clrName)
    => member.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? JsonNamingPolicy.CamelCase.ConvertName(clrName);

static string JsonNameForParameter(ParameterInfo parameter, string clrName)
    => parameter.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? JsonNamingPolicy.CamelCase.ConvertName(clrName);

public static class LabAuthDefaults
{
    public const string Scheme = "V4E204LabHeader";
}

public sealed class RoleStore
{
    private readonly ConcurrentDictionary<string, string> _roles = new(StringComparer.Ordinal);

    public RoleStore() => Reset();

    public void Reset()
    {
        _roles.Clear();
        _roles["alice"] = "member";
        _roles["bob"] = "member";
        _roles["carol"] = "viewer";
    }

    public string? Get(string user) => _roles.TryGetValue(user, out var role) ? role : null;

    public void Set(string user, string role) => _roles[user] = role;

    public string Snapshot() => string.Join(
        ";",
        _roles.OrderBy(kvp => kvp.Key, StringComparer.Ordinal).Select(kvp => $"{kvp.Key}={kvp.Value}"));
}

public sealed class LabHeaderAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly RoleStore _roles;

    public LabHeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        System.Text.Encodings.Web.UrlEncoder encoder,
        RoleStore roles)
        : base(options, logger, encoder)
    {
        _roles = roles;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Caller-Id", out var values))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var caller = values.ToString();
        if (string.IsNullOrWhiteSpace(caller))
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        var role = _roles.Get(caller);
        if (role is null)
        {
            return Task.FromResult(AuthenticateResult.Fail($"unknown caller {caller}"));
        }

        var claims = new[]
        {
            new Claim(ClaimTypes.NameIdentifier, caller),
            new Claim(ClaimTypes.Name, caller),
            new Claim(ClaimTypes.Role, role),
        };
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, Scheme.Name));
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name)));
    }
}

public record PlainAllowed([AllowedValues("member", "viewer")] string? Role = "member");

public record ExplicitAllowed
{
    public string? Role { get; init; }
    public ExplicitAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    public ExplicitAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public record ExplicitAfter
{
    public string? Role { get; init; }

    [JsonConstructor]
    public ExplicitAfter([AllowedValues("member", "viewer")] string? role) { Role = role; }

    public ExplicitAfter(string? role, string tag) { Role = role; }
}

public record PrivateJsonAllowed
{
    public string? Role { get; init; }

    public PrivateJsonAllowed(string? role, string tag)
    {
        Role = role;
    }

    [JsonConstructor]
    private PrivateJsonAllowed([AllowedValues("member", "viewer")] string? role)
    {
        Role = role;
    }
}

public record PrivateOnlyJsonAllowed
{
    public string? Role { get; init; }

    [JsonConstructor]
    private PrivateOnlyJsonAllowed([AllowedValues("member", "viewer")] string? role)
    {
        Role = role;
    }
}

public record PublicJsonOnlyAllowed
{
    public string? Role { get; init; }

    [JsonConstructor]
    public PublicJsonOnlyAllowed([AllowedValues("member", "viewer")] string? role)
    {
        Role = role;
    }
}

public record PrivateJsonPropertyAttr
{
    [AllowedValues("member", "viewer")]
    public string? Role { get; init; }

    [JsonConstructor]
    private PrivateJsonPropertyAttr(string? role)
    {
        Role = role;
    }
}

public record AccountUpdateMultiCtor
{
    public string? Role { get; init; }
    public int Age { get; init; }
    public string? Code { get; init; }
    public string? Name { get; init; }

    public AccountUpdateMultiCtor(string? role, int age, string? code, string? name, string tag)
    {
        Role = role;
        Age = age;
        Code = code;
        Name = name;
    }

    [JsonConstructor]
    public AccountUpdateMultiCtor(
        [AllowedValues("member", "viewer")] string? role,
        [Range(10, 100)] int age,
        [StringLength(8, MinimumLength = 4), RegularExpression("^[a-z]+$")] string? code,
        [Required] string? name)
    {
        Role = role;
        Age = age;
        Code = code;
        Name = name;
    }
}

public record AccountUpdateNatural
{
    public string? Role { get; init; }
    public int Age { get; init; }
    public string? Code { get; init; }
    public string? Name { get; init; }

    public AccountUpdateNatural(
        [AllowedValues("member", "viewer")] string? role,
        [Range(10, 100)] int age,
        [StringLength(8, MinimumLength = 4), RegularExpression("^[a-z]+$")] string? code,
        [Required] string? name)
    {
        Role = role;
        Age = age;
        Code = code;
        Name = name;
    }
}

public record AccountUpdatePropertyAttr
{
    [AllowedValues("member", "viewer")]
    public string? Role { get; init; }

    [Range(10, 100)]
    public int Age { get; init; }

    [StringLength(8, MinimumLength = 4)]
    [RegularExpression("^[a-z]+$")]
    public string? Code { get; init; }

    [Required]
    public string? Name { get; init; }

    public AccountUpdatePropertyAttr(string? role, int age, string? code, string? name)
    {
        Role = role;
        Age = age;
        Code = code;
        Name = name;
    }
}

public static class RepairedAttributeLookup
{
    public static ValidationAttribute[] For(PropertyInfo property, Type declaringType)
    {
        var results = new List<ValidationAttribute>();
        results.AddRange(property.GetCustomAttributes<ValidationAttribute>(true));

        var allConstructors = declaringType.GetConstructors(
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        var selected = allConstructors.FirstOrDefault(
            constructor => constructor.IsDefined(typeof(JsonConstructorAttribute), false));

        if (selected is null)
        {
            var publicConstructors = declaringType.GetConstructors();
            var parameterized = publicConstructors.Where(c => c.GetParameters().Length > 0).ToArray();
            if (parameterized.Length == 1)
            {
                selected = parameterized[0];
            }
        }

        var selectedConstructors = selected is null ? declaringType.GetConstructors() : new[] { selected };
        var propertyJsonName = JsonNameFor(property, property.Name);

        foreach (var constructor in selectedConstructors)
        {
            foreach (var parameter in constructor.GetParameters())
            {
                var parameterName = parameter.Name ?? string.Empty;
                var parameterJsonName = JsonNameFor(parameter, parameterName);
                if (NamesMatch(parameterName, property.Name, parameterJsonName, propertyJsonName))
                {
                    results.AddRange(parameter.GetCustomAttributes<ValidationAttribute>(true));
                }
            }
        }

        return results.ToArray();
    }

    private static string JsonNameFor(MemberInfo member, string clrName)
        => member.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? JsonNamingPolicy.CamelCase.ConvertName(clrName);

    private static string JsonNameFor(ParameterInfo parameter, string clrName)
        => parameter.GetCustomAttribute<JsonPropertyNameAttribute>()?.Name ?? JsonNamingPolicy.CamelCase.ConvertName(clrName);

    private static bool NamesMatch(string parameterName, string propertyName, string parameterJsonName, string propertyJsonName)
        => string.Equals(parameterName, propertyName, StringComparison.OrdinalIgnoreCase)
           || string.Equals(parameterJsonName, propertyJsonName, StringComparison.OrdinalIgnoreCase)
           || string.Equals(parameterName, propertyJsonName, StringComparison.OrdinalIgnoreCase)
           || string.Equals(parameterJsonName, propertyName, StringComparison.OrdinalIgnoreCase);
}

public sealed class RepairedAttrResolver : IValidatableInfoResolver
{
    private static readonly HashSet<Type> RepairedTypes =
    [
        typeof(PlainAllowed),
        typeof(ExplicitAllowed),
        typeof(ExplicitAfter),
        typeof(PrivateJsonAllowed),
        typeof(PrivateOnlyJsonAllowed),
        typeof(PublicJsonOnlyAllowed),
        typeof(PrivateJsonPropertyAttr),
        typeof(AccountUpdateMultiCtor),
        typeof(AccountUpdateNatural),
        typeof(AccountUpdatePropertyAttr),
    ];

#if NET10_0
    public bool TryGetValidatableTypeInfo(Type type, out IValidatableInfo? validatableInfo)
    {
        validatableInfo = RepairedTypes.Contains(type) ? new RepairedInfo(type) : null;
        return validatableInfo is not null;
    }

    public bool TryGetValidatableParameterInfo(ParameterInfo parameterInfo, out IValidatableInfo? validatableParameterInfo)
    {
        validatableParameterInfo = null;
        return false;
    }
#else
    public bool TryGetValidatableTypeInfo(Type type, out IValidatableTypeInfo? validatableTypeInfo)
    {
        validatableTypeInfo = RepairedTypes.Contains(type) ? new RepairedInfo(type) : null;
        return validatableTypeInfo is not null;
    }

    public bool TryGetValidatableParameterInfo(ParameterInfo parameterInfo, out IValidatableParameterInfo? validatableParameterInfo)
    {
        validatableParameterInfo = null;
        return false;
    }
#endif
}

#if NET10_0
public sealed class RepairedInfo : IValidatableInfo
#else
public sealed class RepairedInfo : IValidatableTypeInfo
#endif
{
    private readonly Type _type;

    public RepairedInfo(Type type) => _type = type;

    public void Validate(object? value, ValidateContext context)
    {
        if (value is null)
        {
            return;
        }

        foreach (var property in _type.GetProperties(BindingFlags.Instance | BindingFlags.Public))
        {
            if (property.GetIndexParameters().Length != 0 || !property.CanRead)
            {
                continue;
            }

            var attributes = RepairedAttributeLookup.For(property, _type);
            if (attributes.Length == 0)
            {
                continue;
            }

            var propertyValue = property.GetValue(value);
            foreach (var attribute in attributes)
            {
                var result = attribute.GetValidationResult(
                    propertyValue,
                    new ValidationContext(value)
                    {
                        MemberName = property.Name,
                        DisplayName = property.Name,
                    });

                if (result is not null && result != ValidationResult.Success)
                {
                    RepairReport.Report(
                        context,
                        property.Name,
                        propertyValue,
                        value,
                        result.ErrorMessage ?? "invalid");
                    return;
                }
            }
        }
    }

    public Task ValidateAsync(object? value, ValidateContext context, CancellationToken cancellationToken)
    {
        Validate(value, context);
        return Task.CompletedTask;
    }

#if !NET10_0
    public bool TryFindProperty(
        string propertyName,
        ValidationOptions validationOptions,
        out IValidatablePropertyInfo? validatablePropertyInfo)
    {
        validatablePropertyInfo = null;
        return false;
    }
#endif
}

public static class RepairReport
{
    public static void Report(ValidateContext context, string name, object? containerValue, object? root, string message)
    {
#if NET10_0
        context.ValidationErrors ??= new Dictionary<string, string[]>();
        context.ValidationErrors[name] = new[] { message };
#else
        context.AddValidationError(new ValidationError
        {
            Name = name,
            Path = string.IsNullOrEmpty(context.CurrentValidationPath) ? name : context.CurrentValidationPath + "." + name,
            ErrorMessage = message,
            Container = containerValue,
        });
#endif
    }
}
