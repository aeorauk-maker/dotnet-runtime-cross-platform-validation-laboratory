using System.Collections.Concurrent;
using System.ComponentModel.DataAnnotations;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Security.Cryptography;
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
var stateFile = ArgValue(args, "--state-file");

builder.Services.AddSingleton(new RoleStore(stateFile));
builder.Services.AddSingleton<TenantStore>();
builder.Services.AddSingleton<TokenStore>();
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

app.MapGet("/tenant/state", (TenantStore tenants) => Results.Text(tenants.Snapshot()));

app.MapGet("/me", (ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    return Results.Text($"caller={id};claim_role={user.FindFirstValue(ClaimTypes.Role)};store_role={roles.Get(id)}");
}).RequireAuthorization();

app.MapGet("/admin/secret", (ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    return Results.Text($"ADMIN_SECRET=V4E303-ADMIN-ONLY-CANARY;caller={id};store_role={roles.Get(id)}");
}).RequireAuthorization("AdminOnly");

// Added downstream rung: an admin-only write to another principal and an admin-only tenant write.
app.MapPost("/admin/users/{id}/role", (string id, AdminRoleUpdate dto, RoleStore roles) =>
{
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"admin-write user={id};role={dto.Role}");
}).RequireAuthorization("AdminOnly");

app.MapPost("/admin/tenant/rename", (TenantRename dto, TenantStore tenants) =>
{
    tenants.Rename(dto.Id ?? "", dto.Name ?? "");
    return Results.Text($"admin-tenant-write id={dto.Id};name={dto.Name}");
}).RequireAuthorization("AdminOnly");

// Synthetic public self-registration variant. No caller identity is presented to this endpoint.
app.MapPost("/signup", (AnonymousSignup dto, RoleStore roles, TokenStore tokens) =>
{
    if (string.IsNullOrWhiteSpace(dto.UserId))
    {
        return Results.BadRequest("userId required");
    }

    roles.Set(dto.UserId!, dto.Role ?? "");
    var token = tokens.Issue(dto.UserId!);
    return Results.Text($"signup RAN user={dto.UserId};role={dto.Role};token={token}");
});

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

// ---- New class DTO arms (the Round 3 prerequisite-removal axis) ----

app.MapPost("/me/role/class-explicit", (ClassExplicitAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-explicit RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-explicit-after", (ClassExplicitAfter dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-explicit-after RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-plain", (ClassPlainAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-plain RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-public-json", (ClassPublicJsonOnlyAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-public-json RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-private-public", (ClassPrivateJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-private-public RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-private-only", (ClassPrivateOnlyJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-private-only RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-paramless-private", (ClassParamlessPrivateJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-paramless-private RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-paramless-public", (ClassParamlessPublicJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-paramless-public RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-propattr", (ClassJsonPropertyAttr dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-propattr RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-validatabletype", (ClassValidatableTypeExplicitAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-validatabletype RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/class-account", (ClassAccountUpdateMultiCtor dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text(
        $"class-account RAN role={dto.Role};caller={id};age={dto.Age};code={dto.Code};name={dto.Name}");
}).RequireAuthorization();

app.MapPost("/me/role/class-custom", (ClassCustomAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"class-custom RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/recordstruct-explicit", (RecordStructExplicitAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"recordstruct-explicit RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/recordstruct-after", (RecordStructAfter dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"recordstruct-after RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/custom", (CustomAttrAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"custom RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/custom-natural", (CustomAttrNatural dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"custom-natural RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/paramless-private", (ParameterlessPrivateJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"paramless-private RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/paramless-public", (ParameterlessPublicJsonAllowed dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"paramless-public RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/positional-extra", (PositionalExtra dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"positional-extra RAN role={dto.Role};caller={id}");
}).RequireAuthorization();

app.MapPost("/me/role/boundary-json-attr", (BoundaryJsonAttr dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"boundary-json-attr RAN role={dto.Role};caller={id};tag={dto.Tag}");
}).RequireAuthorization();

app.MapPost("/me/role/boundary-primary-attr", (BoundaryPrimaryAttr dto, ClaimsPrincipal user, RoleStore roles) =>
{
    var id = CallerId(user);
    roles.Set(id, dto.Role ?? "");
    return Results.Text($"boundary-primary-attr RAN role={dto.Role};caller={id};tag={dto.Tag}");
}).RequireAuthorization();

app.MapGet("/reflect", () =>
{
    var sb = new StringBuilder();
    foreach (var type in new[]
             {
                 typeof(PlainAllowed), typeof(ExplicitAllowed), typeof(ExplicitAfter),
                 typeof(PrivateJsonAllowed), typeof(PrivateOnlyJsonAllowed), typeof(PublicJsonOnlyAllowed),
                 typeof(PrivateJsonPropertyAttr), typeof(AccountUpdateMultiCtor),
                 typeof(ClassExplicitAllowed), typeof(ClassExplicitAfter), typeof(ClassPlainAllowed),
                 typeof(ClassPublicJsonOnlyAllowed), typeof(ClassPrivateJsonAllowed),
                 typeof(ClassPrivateOnlyJsonAllowed), typeof(ClassParamlessPrivateJsonAllowed),
                 typeof(ClassParamlessPublicJsonAllowed), typeof(ClassJsonPropertyAttr),
                 typeof(ClassAccountUpdateMultiCtor), typeof(ClassCustomAllowed),
                 typeof(ClassValidatableTypeExplicitAllowed),
                 typeof(RecordStructExplicitAllowed), typeof(RecordStructAfter), typeof(AnonymousSignup),
                 typeof(CustomAttrAllowed), typeof(CustomAttrNatural),
                 typeof(ParameterlessPrivateJsonAllowed), typeof(ParameterlessPublicJsonAllowed),
                 typeof(PositionalExtra), typeof(BoundaryJsonAttr), typeof(BoundaryPrimaryAttr),
             })
    {
        DumpType(sb, type);
    }

    sb.AppendLine($"REPAIR={repairRequested}");
    sb.AppendLine($"STATE_FILE={(stateFile is null ? "-" : stateFile)}");
    return Results.Text(sb.ToString());
});

app.MapGet("/validatable", (IOptions<ValidationOptions> validationOptions) =>
{
    var sb = new StringBuilder();
    foreach (var type in new[]
             {
                 typeof(PlainAllowed), typeof(ExplicitAllowed), typeof(ExplicitAfter),
                 typeof(PrivateJsonAllowed), typeof(PrivateOnlyJsonAllowed), typeof(PublicJsonOnlyAllowed),
                 typeof(PrivateJsonPropertyAttr), typeof(AccountUpdateMultiCtor),
                 typeof(AccountUpdateNatural), typeof(AccountUpdatePropertyAttr),
                 typeof(ClassExplicitAllowed), typeof(ClassExplicitAfter), typeof(ClassPlainAllowed),
                 typeof(ClassPublicJsonOnlyAllowed), typeof(ClassPrivateJsonAllowed),
                 typeof(ClassPrivateOnlyJsonAllowed), typeof(ClassParamlessPrivateJsonAllowed),
                 typeof(ClassParamlessPublicJsonAllowed), typeof(ClassJsonPropertyAttr),
                 typeof(ClassAccountUpdateMultiCtor), typeof(ClassCustomAllowed),
                 typeof(ClassValidatableTypeExplicitAllowed),
                 typeof(RecordStructExplicitAllowed), typeof(RecordStructAfter), typeof(AnonymousSignup),
                 typeof(CustomAttrAllowed), typeof(CustomAttrNatural),
                 typeof(ParameterlessPrivateJsonAllowed), typeof(ParameterlessPublicJsonAllowed),
                 typeof(PositionalExtra), typeof(BoundaryJsonAttr), typeof(BoundaryPrimaryAttr),
             })
    {
        var resolved = false;
        var resolverName = "-";
        foreach (var resolver in validationOptions.Value.Resolvers)
        {
            if (resolver.TryGetValidatableTypeInfo(type, out _))
            {
                resolved = true;
                resolverName = resolver.GetType().Name;
                break;
            }
        }

        sb.AppendLine($"{type.Name} resolvable={resolved} resolver={resolverName}");
    }

    sb.AppendLine("RESOLVERS=" + string.Join(",", validationOptions.Value.Resolvers.Select(r => r.GetType().Name)));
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
        $"state_file={(stateFile is null ? "-" : stateFile)}\n" +
        $"validation_assembly={validationAssembly.GetName().Name} {validationAssembly.GetName().Version} {validationAssembly.Location}\n" +
        $"aspnetcore_assembly={aspNetCoreAssembly.GetName().Version}\n");
});

app.Run($"http://127.0.0.1:{port}");

static string? ArgValue(string[] args, string name)
{
    var index = Array.IndexOf(args, name);
    return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
}

static string CallerId(ClaimsPrincipal user)
    => user.FindFirstValue(ClaimTypes.NameIdentifier) ?? user.Identity?.Name ?? "unknown";

static void DumpType(StringBuilder sb, Type type)
{
    sb.AppendLine($"TYPE {type.Name} kind={(type.IsValueType ? "struct" : "class")}");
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
    public const string Scheme = "V4E303LabHeader";
}

public sealed class RoleStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _roles = new(StringComparer.Ordinal);
    private readonly string? _stateFile;

    public RoleStore(string? stateFile = null)
    {
        _stateFile = stateFile;
        if (!string.IsNullOrWhiteSpace(_stateFile) && File.Exists(_stateFile))
        {
            foreach (var line in File.ReadAllLines(_stateFile))
            {
                var index = line.IndexOf('=');
                if (index > 0)
                {
                    _roles[line[..index]] = line[(index + 1)..];
                }
            }

            if (_roles.Count > 0)
            {
                return;
            }
        }

        SeedDefaults();
        Persist();
    }

    public void Reset()
    {
        lock (_gate)
        {
            SeedDefaults();
            Persist();
        }
    }

    public string? Get(string user)
    {
        lock (_gate)
        {
            return _roles.TryGetValue(user, out var role) ? role : null;
        }
    }

    public void Set(string user, string role)
    {
        lock (_gate)
        {
            _roles[user] = role;
            Persist();
        }
    }

    public string Snapshot()
    {
        lock (_gate)
        {
            return string.Join(
                ";",
                _roles.OrderBy(kvp => kvp.Key, StringComparer.Ordinal).Select(kvp => $"{kvp.Key}={kvp.Value}"));
        }
    }

    private void SeedDefaults()
    {
        _roles.Clear();
        _roles["alice"] = "member";
        _roles["bob"] = "member";
        _roles["carol"] = "viewer";
    }

    private void Persist()
    {
        if (string.IsNullOrWhiteSpace(_stateFile))
        {
            return;
        }

        File.WriteAllLines(
            _stateFile,
            _roles.OrderBy(kvp => kvp.Key, StringComparer.Ordinal).Select(kvp => $"{kvp.Key}={kvp.Value}"));
    }
}

public sealed class TenantStore
{
    private readonly object _gate = new();
    private readonly Dictionary<string, string> _names = new(StringComparer.Ordinal)
    {
        ["tenant-a"] = "Alpha",
        ["tenant-b"] = "Beta",
    };

    public string Snapshot()
    {
        lock (_gate)
        {
            return string.Join(
                ";",
                _names.OrderBy(kvp => kvp.Key, StringComparer.Ordinal).Select(kvp => $"{kvp.Key}={kvp.Value}"));
        }
    }

    public void Rename(string id, string name)
    {
        lock (_gate)
        {
            _names[id] = name;
        }
    }
}

public sealed class TokenStore
{
    private readonly ConcurrentDictionary<string, string> _tokens = new(StringComparer.Ordinal);

    public string Issue(string user)
    {
        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24))
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
        _tokens[token] = user;
        return token;
    }

    public string? Resolve(string token)
        => _tokens.TryGetValue(token, out var user) ? user : null;
}

public sealed class LabHeaderAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions>
{
    private readonly RoleStore _roles;
    private readonly TokenStore _tokens;

    public LabHeaderAuthHandler(
        IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger,
        System.Text.Encodings.Web.UrlEncoder encoder,
        RoleStore roles,
        TokenStore tokens)
        : base(options, logger, encoder)
    {
        _roles = roles;
        _tokens = tokens;
    }

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? caller = null;
        if (Request.Headers.TryGetValue("Authorization", out var authorization))
        {
            var header = authorization.ToString();
            const string prefix = "Bearer ";
            if (header.StartsWith(prefix, StringComparison.Ordinal))
            {
                caller = _tokens.Resolve(header[prefix.Length..].Trim());
            }
        }

        if (string.IsNullOrWhiteSpace(caller))
        {
            if (!Request.Headers.TryGetValue("X-Caller-Id", out var values))
            {
                return Task.FromResult(AuthenticateResult.NoResult());
            }

            caller = values.ToString();
        }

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

// ---- Baseline record DTOs (re-run of the Round 2 decisive shapes) ----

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

    public PrivateJsonAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    private PrivateJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public record PrivateOnlyJsonAllowed
{
    public string? Role { get; init; }

    [JsonConstructor]
    private PrivateOnlyJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public record PublicJsonOnlyAllowed
{
    public string? Role { get; init; }

    [JsonConstructor]
    public PublicJsonOnlyAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public record PrivateJsonPropertyAttr
{
    [AllowedValues("member", "viewer")]
    public string? Role { get; init; }

    [JsonConstructor]
    private PrivateJsonPropertyAttr(string? role) { Role = role; }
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

// ---- New class DTOs (Round 3) ----

public class ClassExplicitAllowed
{
    public string? Role { get; init; }
    public ClassExplicitAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    public ClassExplicitAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class ClassExplicitAfter
{
    public string? Role { get; init; }

    [JsonConstructor]
    public ClassExplicitAfter([AllowedValues("member", "viewer")] string? role) { Role = role; }

    public ClassExplicitAfter(string? role, string tag) { Role = role; }
}

public class ClassPlainAllowed
{
    public string? Role { get; init; }

    public ClassPlainAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class ClassPublicJsonOnlyAllowed
{
    public string? Role { get; init; }

    [JsonConstructor]
    public ClassPublicJsonOnlyAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class ClassPrivateJsonAllowed
{
    public string? Role { get; init; }

    public ClassPrivateJsonAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    private ClassPrivateJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class ClassPrivateOnlyJsonAllowed
{
    public string? Role { get; init; }

    [JsonConstructor]
    private ClassPrivateOnlyJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class ClassParamlessPrivateJsonAllowed
{
    public string? Role { get; init; }

    public ClassParamlessPrivateJsonAllowed() { }

    [JsonConstructor]
    private ClassParamlessPrivateJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class ClassParamlessPublicJsonAllowed
{
    public string? Role { get; init; }

    public ClassParamlessPublicJsonAllowed() { }

    [JsonConstructor]
    public ClassParamlessPublicJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class ClassJsonPropertyAttr
{
    [AllowedValues("member", "viewer")]
    public string? Role { get; init; }

    [JsonConstructor]
    private ClassJsonPropertyAttr(string? role) { Role = role; }
}

public class ClassAccountUpdateMultiCtor
{
    public string? Role { get; init; }
    public int Age { get; init; }
    public string? Code { get; init; }
    public string? Name { get; init; }

    public ClassAccountUpdateMultiCtor(string? role, int age, string? code, string? name, string tag)
    {
        Role = role;
        Age = age;
        Code = code;
        Name = name;
    }

    [JsonConstructor]
    public ClassAccountUpdateMultiCtor(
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

public class ClassCustomAllowed
{
    public string? Role { get; init; }
    public ClassCustomAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    public ClassCustomAllowed([NoPrivilegedRole] string? role) { Role = role; }
}

[AttributeUsage(AttributeTargets.Property | AttributeTargets.Field | AttributeTargets.Parameter, AllowMultiple = true, Inherited = true)]
public sealed class NoPrivilegedRoleAttribute : ValidationAttribute
{
    public override bool IsValid(object? value)
        => value is string text && (text == "member" || text == "viewer");

    public override string FormatErrorMessage(string name)
        => "V4E303 custom validator rejected a privileged role";
}

[ValidatableType]
public class ClassValidatableTypeExplicitAllowed
{
    public string? Role { get; init; }
    public ClassValidatableTypeExplicitAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    public ClassValidatableTypeExplicitAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public record struct RecordStructExplicitAllowed
{
    public string? Role { get; }
    public RecordStructExplicitAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    public RecordStructExplicitAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public record struct RecordStructAfter
{
    public string? Role { get; }

    [JsonConstructor]
    public RecordStructAfter([AllowedValues("member", "viewer")] string? role) { Role = role; }

    public RecordStructAfter(string? role, string tag) { Role = role; }
}

public record AnonymousSignup(string? UserId, string? Role)
{
    public string? Tag { get; init; }

    [JsonConstructor]
    public AnonymousSignup(
        string? UserId,
        [AllowedValues("member", "viewer")] string? Role,
        string? Tag) : this(UserId, Role)
    {
        this.Tag = Tag;
    }
}

[method: JsonConstructor]
public record PositionalExtra([AllowedValues("member", "viewer")] string? Role)
{
    public PositionalExtra(string? role, string tag) : this(role) { }
}

public record BoundaryJsonAttr(string? Role)
{
    public string? Tag { get; init; }

    [JsonConstructor]
    public BoundaryJsonAttr([AllowedValues("member", "viewer")] string? Role, string? Tag) : this(Role)
    {
        this.Tag = Tag;
    }
}

public record BoundaryPrimaryAttr([AllowedValues("member", "viewer")] string? Role)
{
    public string? Tag { get; init; }

    [JsonConstructor]
    public BoundaryPrimaryAttr(string? Role, string? Tag) : this(Role)
    {
        this.Tag = Tag;
    }
}

public record CustomAttrAllowed
{
    public string? Role { get; init; }
    public CustomAttrAllowed(string? role, string tag) { Role = role; }

    [JsonConstructor]
    public CustomAttrAllowed([NoPrivilegedRole] string? role) { Role = role; }
}

public record CustomAttrNatural
{
    public string? Role { get; init; }

    public CustomAttrNatural([NoPrivilegedRole] string? role) { Role = role; }
}

public record ParameterlessPrivateJsonAllowed
{
    public string? Role { get; init; }

    public ParameterlessPrivateJsonAllowed() { }

    [JsonConstructor]
    private ParameterlessPrivateJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public record ParameterlessPublicJsonAllowed
{
    public string? Role { get; init; }

    public ParameterlessPublicJsonAllowed() { }

    [JsonConstructor]
    public ParameterlessPublicJsonAllowed([AllowedValues("member", "viewer")] string? role) { Role = role; }
}

public class AdminRoleUpdate
{
    public string? Role { get; init; }
}

public class TenantRename
{
    public string? Id { get; init; }
    public string? Name { get; init; }
}

// ---- Repair simulation ----

public static class RepairedAttributeLookup
{
    public static ValidationAttribute[] For(PropertyInfo property, Type declaringType)
    {
        var results = new List<ValidationAttribute>();
        results.AddRange(property.GetCustomAttributes<ValidationAttribute>(true));

        // Synthetic repair: union every matching parameter attribute across all public and
        // non-public constructors. This preserves existing primary-constructor validation and
        // adds the [JsonConstructor]/private-constructor attributes the runtime cache misses.
        var allConstructors = declaringType.GetConstructors(
            BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic);
        foreach (var constructor in allConstructors)
        {
            foreach (var parameter in constructor.GetParameters())
            {
                if (string.Equals(parameter.Name, property.Name, StringComparison.OrdinalIgnoreCase))
                {
                    results.AddRange(parameter.GetCustomAttributes<ValidationAttribute>(true));
                }
            }
        }

        return results.ToArray();
    }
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
        typeof(ClassJsonPropertyAttr),
        typeof(RecordStructExplicitAllowed),
        typeof(RecordStructAfter),
        typeof(AnonymousSignup),
        typeof(CustomAttrAllowed),
        typeof(CustomAttrNatural),
        typeof(ParameterlessPrivateJsonAllowed),
        typeof(ParameterlessPublicJsonAllowed),
        typeof(PositionalExtra),
        typeof(BoundaryJsonAttr),
        typeof(BoundaryPrimaryAttr),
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
