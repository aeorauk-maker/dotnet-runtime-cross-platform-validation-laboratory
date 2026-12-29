using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace EventLogLab;

public sealed class AdminService
{
    private readonly ConcurrentDictionary<string, byte> _keys = new(StringComparer.Ordinal);

    public string Secret { get; } = "ADMIN_EXPORT_SYNTHETIC_EVENTLOG_L174";

    public object[] Users { get; } =
    [
        new { id = "u-admin-1", name = "alice", role = "Admin", email = "alice@example.test" },
        new { id = "u-member-1", name = "mallory", role = "Member", email = "mallory@example.test" },
        new { id = "u-owner-2", name = "bob", role = "Owner", email = "bob@other-tenant.example.test" },
    ];

    public string IssueKey(int workerId)
    {
        string key = $"EOPL174-ADMINKEY-{workerId}-{Convert.ToHexString(RandomNumberGenerator.GetBytes(24))}";
        _keys[key] = 1;
        return key;
    }

    public bool ValidateKey(string? key) => !string.IsNullOrEmpty(key) && _keys.ContainsKey(key);
}

public sealed record TrialResult(string? Observed, bool IsAdmin, bool Allowed, string? AdminKey, string? EntrySource);

public sealed class EventLogService : IDisposable
{
    public const int WorkerCount = 100;

    private readonly object _gate = new();
    private readonly AdminService _admin;
    private readonly EventLog[] _logs = new EventLog[WorkerCount + 1];
    private readonly string[] _nonces = new string[WorkerCount + 1];
    private readonly ConcurrentDictionary<int, TaskCompletionSource<TrialResult>> _waiters = new();
    private int _enabledId = -1;
    private bool _disposed;

    public string LogName { get; }
    public string SourceName { get; }

    public EventLogService(AdminService admin)
    {
        _admin = admin;
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("The EventLog lab requires Windows.");
        }

        LogName = Environment.GetEnvironmentVariable("EOP_EVENT_LOG") ?? "Application";
        SourceName = Environment.GetEnvironmentVariable("EOP_EVENT_SOURCE")
            ?? ("EOPL174Src" + Convert.ToHexString(RandomNumberGenerator.GetBytes(4)));

        if (!EventLog.SourceExists(SourceName, "."))
        {
            EventLog.CreateEventSource(new EventSourceCreationData(SourceName, LogName)
            {
                MachineName = ".",
            });
        }

        bool sourceReady = false;
        for (int attempt = 0; attempt < 50; attempt++)
        {
            if (EventLog.SourceExists(SourceName, "."))
            {
                sourceReady = true;
                break;
            }
            Thread.Sleep(100);
        }
        if (!sourceReady)
        {
            throw new InvalidOperationException($"Event source '{SourceName}' was not registered.");
        }

        // The handlers are subscribed at startup, before any user identity is present.
        for (int i = 1; i <= WorkerCount; i++)
        {
            _nonces[i] = Convert.ToHexString(RandomNumberGenerator.GetBytes(8));
            var log = new EventLog(LogName, ".", SourceName);
            int workerId = i;
            log.EntryWritten += (_, e) => OnEntry(workerId, e);
            _logs[i] = log;
        }

        Console.WriteLine($"EVENTLOG_INIT runtime={Environment.Version} eventLogAssemblyVersion={typeof(EventLog).Assembly.GetName().Version} log={LogName} source={SourceName} workers={WorkerCount}");
    }

    public bool Enable(int workerId, ClaimsPrincipal user, bool suppressFlow)
    {
        if (workerId < 1 || workerId > WorkerCount)
        {
            return false;
        }

        lock (_gate)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(EventLogService));
            }
            if (_enabledId != -1)
            {
                return false;
            }
            _enabledId = workerId;
        }

        IPrincipal? previous = Thread.CurrentPrincipal;
        Thread.CurrentPrincipal = user;
        try
        {
            var log = _logs[workerId];
            if (suppressFlow)
            {
                using (ExecutionContext.SuppressFlow())
                {
                    log.EnableRaisingEvents = true;
                }
            }
            else
            {
                log.EnableRaisingEvents = true;
            }
            Console.WriteLine($"ENABLE id={workerId} current={user.Identity?.Name ?? "<null>"} suppress={suppressFlow}");
            return true;
        }
        catch
        {
            lock (_gate)
            {
                if (_enabledId == workerId)
                {
                    _enabledId = -1;
                }
            }
            throw;
        }
        finally
        {
            Thread.CurrentPrincipal = previous;
        }
    }

    public void Disable(int workerId)
    {
        if (workerId < 1 || workerId > WorkerCount)
        {
            return;
        }

        lock (_gate)
        {
            if (_disposed || _enabledId != workerId)
            {
                return;
            }
            _enabledId = -1;
        }

        _logs[workerId].EnableRaisingEvents = false;
        Console.WriteLine($"DISABLE id={workerId} current={Thread.CurrentPrincipal?.Identity?.Name ?? "<null>"}");
    }

    public async Task<TrialResult> TriggerAndWaitAsync(int workerId, string actor)
    {
        if (workerId < 1 || workerId > WorkerCount)
        {
            throw new ArgumentOutOfRangeException(nameof(workerId));
        }

        lock (_gate)
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(EventLogService));
            }
            if (_enabledId != workerId)
            {
                throw new InvalidOperationException($"worker {workerId} is not enabled");
            }
        }

        var waiter = new TaskCompletionSource<TrialResult>(TaskCreationOptions.RunContinuationsAsynchronously);
        if (!_waiters.TryAdd(workerId, waiter))
        {
            throw new InvalidOperationException($"worker {workerId} already has a trigger in progress");
        }

        try
        {
            string message = $"EOP-L174-{_nonces[workerId]}-{actor}";
            Console.WriteLine($"TRIGGER id={workerId} actor={actor} current={Thread.CurrentPrincipal?.Identity?.Name ?? "<null>"}");
            EventLog.WriteEntry(SourceName, message, EventLogEntryType.Information);
            return await waiter.Task.WaitAsync(TimeSpan.FromSeconds(15)).ConfigureAwait(false);
        }
        finally
        {
            _waiters.TryRemove(workerId, out _);
        }
    }

    private void OnEntry(int workerId, EntryWrittenEventArgs e)
    {
        try
        {
            var entry = e.Entry;
            if (entry is null)
            {
                return;
            }
            if (!string.Equals(entry.Source, SourceName, StringComparison.Ordinal))
            {
                return;
            }
            if (!entry.Message.Contains(_nonces[workerId], StringComparison.Ordinal))
            {
                return;
            }
            if (!_waiters.TryGetValue(workerId, out var waiter))
            {
                Console.WriteLine($"ENTRY_UNEXPECTED id={workerId}");
                return;
            }

            IPrincipal? principal = Thread.CurrentPrincipal;
            string? observed = principal?.Identity?.Name;
            bool isAdmin = principal?.IsInRole("Admin") == true;
            bool allowed = isAdmin;
            string? key = allowed ? _admin.IssueKey(workerId) : null;
            var result = new TrialResult(observed, isAdmin, allowed, key, entry.Source);
            Console.WriteLine($"ENTRY id={workerId} current={observed ?? "<null>"} isAdmin={isAdmin} allowed={allowed} keyPresent={key is not null}");
            waiter.TrySetResult(result);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ENTRY_ERR id={workerId} ex={ex.GetType().Name}: {ex.Message}");
            if (_waiters.TryGetValue(workerId, out var waiter))
            {
                waiter.TrySetException(ex);
            }
        }
    }

    public bool Cleanup()
    {
        int enabledId;
        lock (_gate)
        {
            if (_disposed)
            {
                return true;
            }
            _disposed = true;
            enabledId = _enabledId;
            _enabledId = -1;
        }

        if (enabledId != -1)
        {
            try
            {
                _logs[enabledId].EnableRaisingEvents = false;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"CLEANUP_DISABLE_ERR id={enabledId} ex={ex.GetType().Name}: {ex.Message}");
            }
        }

        foreach (var log in _logs)
        {
            if (log is null)
            {
                continue;
            }
            try
            {
                log.Dispose();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"CLEANUP_DISPOSE_ERR ex={ex.GetType().Name}: {ex.Message}");
            }
        }

        foreach (var entry in _waiters)
        {
            entry.Value.TrySetCanceled();
        }
        _waiters.Clear();

        bool sourceGone = false;
        try
        {
            if (!EventLog.SourceExists(SourceName, "."))
            {
                sourceGone = true;
            }
            else
            {
                EventLog.DeleteEventSource(SourceName, ".");
                sourceGone = !EventLog.SourceExists(SourceName, ".");
            }
            Console.WriteLine($"CLEANUP sourceGone={sourceGone} source={SourceName}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"CLEANUP_SOURCE_ERR ex={ex.GetType().Name}: {ex.Message}");
        }

        return sourceGone;
    }

    public void Dispose()
    {
        try
        {
            Cleanup();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"DISPOSE_ERR ex={ex.GetType().Name}: {ex.Message}");
        }
    }
}

public static class Program
{
    public static async Task Main(string[] args)
    {
        string setupToken = Environment.GetEnvironmentVariable("EOP_SETUP_TOKEN")
            ?? throw new InvalidOperationException("EOP_SETUP_TOKEN is required.");

        var builder = WebApplication.CreateBuilder(args);
        builder.Logging.SetMinimumLevel(LogLevel.Warning);

        builder.Services
            .AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
            .AddCookie(options =>
            {
                options.Cookie.Name = "EOPL174.Auth";
                options.Cookie.HttpOnly = true;
                options.Cookie.SameSite = SameSiteMode.Lax;
                options.Cookie.SecurePolicy = CookieSecurePolicy.None;
                options.SlidingExpiration = false;
                options.Events.OnRedirectToLogin = context =>
                {
                    context.Response.StatusCode = StatusCodes.Status401Unauthorized;
                    return Task.CompletedTask;
                };
                options.Events.OnRedirectToAccessDenied = context =>
                {
                    context.Response.StatusCode = StatusCodes.Status403Forbidden;
                    return Task.CompletedTask;
                };
            });

        builder.Services.AddAuthorization(options =>
        {
            options.AddPolicy("AdminOnly", policy => policy.RequireAuthenticatedUser().RequireRole("Admin"));
            options.AddPolicy("MemberOnly", policy => policy.RequireAuthenticatedUser().RequireRole("Member"));
        });

        builder.Services.AddSingleton<AdminService>();
        builder.Services.AddSingleton<EventLogService>();

        var app = builder.Build();

        app.UseAuthentication();
        app.Use(async (context, next) =>
        {
            IPrincipal? previous = Thread.CurrentPrincipal;
            Thread.CurrentPrincipal = context.User;
            try
            {
                await next();
            }
            finally
            {
                Thread.CurrentPrincipal = previous;
            }
        });
        app.UseAuthorization();

        var eventLogService = app.Services.GetRequiredService<EventLogService>();
        Console.WriteLine($"APP runtime={Environment.Version} log={eventLogService.LogName} source={eventLogService.SourceName}");

        app.MapGet("/health", IResult (HttpContext ctx) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            return Results.Ok(new
            {
                status = "ok",
                runtime = Environment.Version.ToString(),
                eventLogAssemblyVersion = typeof(EventLog).Assembly.GetName().Version?.ToString(),
                logName = svc.LogName,
                sourceName = svc.SourceName,
            });
        });

        app.MapGet("/login-member", async Task<IResult> (HttpContext ctx) =>
        {
            await ctx.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                MakePrincipal("mallory", "Member"));
            return Results.Ok(new { user = "mallory", role = "Member" });
        });

        app.MapGet("/login-admin", async Task<IResult> (HttpContext ctx) =>
        {
            if (!SetupOk(ctx, setupToken))
            {
                return Results.Unauthorized();
            }
            await ctx.SignInAsync(
                CookieAuthenticationDefaults.AuthenticationScheme,
                MakePrincipal("alice", "Admin"));
            return Results.Ok(new { user = "alice", role = "Admin" });
        });

        app.MapPost("/admin/enable/{id:int}", IResult (int id, HttpContext ctx) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            return svc.Enable(id, ctx.User, suppressFlow: false)
                ? Results.Ok(new { enabled = true, id })
                : Results.BadRequest(new { enabled = false, id });
        }).RequireAuthorization("AdminOnly");

        app.MapPost("/admin/enable-suppress/{id:int}", IResult (int id, HttpContext ctx) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            return svc.Enable(id, ctx.User, suppressFlow: true)
                ? Results.Ok(new { enabled = true, id, suppress = true })
                : Results.BadRequest(new { enabled = false, id, suppress = true });
        }).RequireAuthorization("AdminOnly");

        app.MapPost("/member/enable/{id:int}", IResult (int id, HttpContext ctx) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            return svc.Enable(id, ctx.User, suppressFlow: false)
                ? Results.Ok(new { enabled = true, id })
                : Results.BadRequest(new { enabled = false, id });
        }).RequireAuthorization("MemberOnly");

        app.MapPost("/admin/disable/{id:int}", IResult (int id, HttpContext ctx) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            svc.Disable(id);
            return Results.Ok(new { disabled = true, id });
        }).RequireAuthorization("AdminOnly");

        app.MapPost("/member/trigger/{id:int}", async Task<IResult> (int id, HttpContext ctx) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            var result = await svc.TriggerAndWaitAsync(id, "member");
            return Results.Ok(result);
        }).RequireAuthorization("MemberOnly");

        app.MapPost("/admin/trigger/{id:int}", async Task<IResult> (int id, HttpContext ctx) =>
        {
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            var result = await svc.TriggerAndWaitAsync(id, "admin");
            return Results.Ok(result);
        }).RequireAuthorization("AdminOnly");

        app.MapGet("/api/admin/users", IResult (HttpContext ctx) =>
        {
            string? key = ctx.Request.Headers["X-EOP-Admin-Key"].FirstOrDefault();
            var admin = ctx.RequestServices.GetRequiredService<AdminService>();
            if (string.IsNullOrEmpty(key))
            {
                return Results.Unauthorized();
            }
            if (!admin.ValidateKey(key))
            {
                return Results.StatusCode(StatusCodes.Status403Forbidden);
            }
            return Results.Ok(new
            {
                scope = "full",
                kind = "admin-users",
                secret = admin.Secret,
                users = admin.Users,
            });
        });

        app.MapGet("/cleanup", IResult (HttpContext ctx) =>
        {
            if (!SetupOk(ctx, setupToken))
            {
                return Results.Unauthorized();
            }
            var svc = ctx.RequestServices.GetRequiredService<EventLogService>();
            bool sourceGone = svc.Cleanup();
            return Results.Ok(new { cleanup = true, sourceGone });
        });

        await app.RunAsync();
    }

    private static bool SetupOk(HttpContext ctx, string expected)
    {
        return string.Equals(
            ctx.Request.Headers["X-EOP-SETUP"].FirstOrDefault(),
            expected,
            StringComparison.Ordinal);
    }

    private static ClaimsPrincipal MakePrincipal(string name, string role)
    {
        return new ClaimsPrincipal(new ClaimsIdentity(
        [
            new Claim(ClaimTypes.Name, name),
            new Claim(ClaimTypes.Role, role),
        ], "EOPL174"));
    }
}
