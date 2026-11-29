// Consumers — lab observation harness for two stock .NET client libraries that sit on
// SocketsHttpHandler/SslStream: a gRPC client (Grpc.Net.Client) and a SignalR client
// (Microsoft.AspNetCore.SignalR.Client).
//
// The in-process Kestrel server presents the lab leaf for the identity under test. The
// server is fixture code; the disputed decision (chain + hostname validation) runs inside
// the client libraries, whose only trust input is either
//   * the documented X509ChainPolicy.CustomRootTrust anchor (run-custom), or
//   * the ambient platform trust store (run-system).
//
// Modes:
//   run-custom <root.pem> <intermediate.pem|-> <leaf.pem> <key.pem>
//   run-system <intermediate.pem|-> <leaf.pem> <key.pem>
//
// Output: one JSON object per client plus RESULT= markers. Exit 0 if every attempted
// client finished without a harness error (accept/deny are both recorded).

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Connections;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.SignalR;
using Microsoft.AspNetCore.SignalR.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

internal static class Program
{
    private const string Identity = "svc-b.lab.test";
    private const string Basic = "Basic bGFiLXZpY3RpbTpsYWItc2VjcmV0LTAzMQ==";
    private static readonly ConcurrentQueue<Dictionary<string, object?>> Observed = new();

    private static string Sha256(string s) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();

    private static string Json(params (string Key, object? Value)[] props)
    {
        var d = new Dictionary<string, object?>();
        foreach ((string k, object? v) in props) d[k] = v;
        return JsonSerializer.Serialize(d);
    }

    private static int Main(string[] args)
    {
        int needed = args.Length > 0 && args[0] == "run-system" ? 4 : 5;
        if (args.Length < needed)
        {
            Console.Error.WriteLine("usage: Consumers <run-custom|run-system> <root|-> <intermediate|-> <leaf> <key>");
            return 2;
        }

        try
        {
            return args[0] switch
            {
                "run-custom" => Run(args, custom: true),
                "run-system" => Run(args, custom: false),
                _ => 2,
            };
        }
        catch (Exception e)
        {
            Console.WriteLine(Json(("mode", "harness_error"), ("type", e.GetType().Name), ("message", e.Message)));
            return 2;
        }
    }

    private static X509Certificate2 Load(string p) => X509CertificateLoader.LoadCertificateFromFile(p);

    private static X509Certificate2 LoadWithKey(string cert, string key)
    {
        X509Certificate2 eph = X509Certificate2.CreateFromPemFile(cert, key);
        return X509CertificateLoader.LoadPkcs12(eph.Export(X509ContentType.Pkcs12), null);
    }

    private static X509ChainPolicy Policy(string root, string? intermediate)
    {
        var p = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            VerificationFlags = X509VerificationFlags.NoFlag,
        };
        p.CustomTrustStore.Add(Load(root));
        p.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        if (intermediate != null) p.ExtraStore.Add(Load(intermediate));
        return p;
    }

    private static int Run(string[] args, bool custom)
    {
        int off = custom ? 0 : -1;
        string? root = custom ? args[1] : null;
        string intermediate = args[2 + off];
        string leafPem = args[3 + off];
        string keyPem = args[4 + off];

        X509Certificate2 leaf = LoadWithKey(leafPem, keyPem);
        var extra = new X509Certificate2Collection();
        if (intermediate != "-") extra.Add(Load(intermediate));

        WebApplication app = BuildServer(leaf, extra);
        app.StartAsync().GetAwaiter().GetResult();
        int port = BoundPort(app);
        Console.WriteLine(Json(("event", "server_started"), ("port", port), ("identity", Identity),
            ("mode", custom ? "custom-root-trust" : "system-trust")));

        Func<HttpMessageHandler>? factory = null;
        if (custom)
        {
            string rootPath = root!;
            factory = () => new SocketsHttpHandler
            {
                UseProxy = false,
                ConnectTimeout = TimeSpan.FromSeconds(10),
                SslOptions = new System.Net.Security.SslClientAuthenticationOptions
                {
                    TargetHost = Identity,
                    CertificateChainPolicy = Policy(rootPath, intermediate == "-" ? null : intermediate),
                },
                ConnectCallback = async (_, ct) =>
                {
                    var socket = new System.Net.Sockets.Socket(System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp) { NoDelay = true };
                    await socket.ConnectAsync(IPAddress.Loopback, port, ct).ConfigureAwait(false);
                    return new NetworkStream(socket, ownsSocket: true);
                },
            };
        }

        RunGrpc(port, factory).GetAwaiter().GetResult();
        RunSignalR(port, factory, forceSse: custom).GetAwaiter().GetResult();

        Thread.Sleep(400);
        Console.WriteLine(Json(("event", "server_observed"), ("requests", Observed.ToArray())));
        app.StopAsync().GetAwaiter().GetResult();
        Console.WriteLine("RESULT=consumers_ran");
        return 0;
    }

    private static WebApplication BuildServer(X509Certificate2 leaf, X509Certificate2Collection extra)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { Args = Array.Empty<string>() });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k =>
        {
            k.Listen(IPAddress.Loopback, 0, lo =>
            {
                lo.Protocols = HttpProtocols.Http1AndHttp2;
                lo.UseHttps(leaf, o => o.ServerCertificateChain = extra);
            });
        });
        builder.Services.AddSignalR();
        WebApplication app = builder.Build();

        app.Use(async (ctx, next) =>
        {
            string auth = ctx.Request.Headers.Authorization.ToString();
            string? token = ctx.Request.Query["access_token"];
            Observed.Enqueue(new Dictionary<string, object?>
            {
                ["path"] = ctx.Request.Path.Value,
                ["method"] = ctx.Request.Method,
                ["authorization_present"] = auth.Length > 0,
                ["authorization_sha256"] = auth.Length > 0 ? Sha256(auth) : null,
                ["access_token_present"] = token is { Length: > 0 },
                ["access_token_sha256"] = token is { Length: > 0 } ? Sha256(token) : null,
                ["authorization_value"] = Environment.GetEnvironmentVariable("LAB_SHOW_AUTH") == "1" && auth.Length > 0 ? auth : null,
            });
            await next();
        });

        app.MapPost("/lab.Svc/Ping", async (HttpContext ctx) =>
        {
            using var ms = new MemoryStream();
            await ctx.Request.Body.CopyToAsync(ms);
            ctx.Response.ContentType = "application/grpc";
            ctx.Response.Headers["grpc-encoding"] = "identity";
            ctx.Response.AppendTrailer("grpc-status", "0");
            byte[] frame = new byte[5];
            frame[0] = 0;
            await ctx.Response.Body.WriteAsync(frame);
        });

        app.MapHub<LabHub>("/hub");
        return app;
    }

    private static int BoundPort(WebApplication app)
    {
        var feature = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>();
        string address = feature!.Addresses.First();
        return new Uri(address).Port;
    }

    private static async Task RunGrpc(int port, Func<HttpMessageHandler>? factory)
    {
        var options = new GrpcChannelOptions();
        if (factory != null) options.HttpHandler = factory();
        using var channel = GrpcChannel.ForAddress($"https://{Identity}:{port}", options);
        var method = new Method<byte[], byte[]>(
            MethodType.Unary, "lab.Svc", "Ping",
            Marshallers.Create(b => b, b => b),
            Marshallers.Create(b => b, b => b));
        var headers = new Metadata { { "authorization", Basic } };
        try
        {
            var call = channel.CreateCallInvoker().AsyncUnaryCall(
                method, null,
                new CallOptions(headers, deadline: DateTime.UtcNow.AddSeconds(20)),
                Array.Empty<byte>());
            byte[] response = await call.ResponseAsync;
            await call.ResponseHeadersAsync;
            Console.WriteLine(Json(("mode", "grpc"), ("accepted", true), ("response_bytes", response.Length)));
        }
        catch (Exception e)
        {
            Console.WriteLine(Json(("mode", "grpc"), ("accepted", false),
                ("exception", e.GetType().Name + ": " + e.Message),
                ("inner", e.InnerException?.GetType().Name + ": " + e.InnerException?.Message)));
        }
    }

    private static async Task RunSignalR(int port, Func<HttpMessageHandler>? factory, bool forceSse)
    {
        string url = $"https://{Identity}:{port}/hub";
        var connection = new HubConnectionBuilder()
            .WithUrl(url, options =>
            {
                options.Headers.Add("Authorization", Basic);
                options.AccessTokenProvider = () => Task.FromResult<string?>("lab-secret-031");
                if (factory != null)
                {
                    options.HttpMessageHandlerFactory = _ => factory();
                }

                if (forceSse)
                {
                    options.Transports = HttpTransportType.ServerSentEvents;
                }
            })
            .Build();

        try
        {
            Task start = connection.StartAsync();
            Task winner = await Task.WhenAny(start, Task.Delay(TimeSpan.FromSeconds(25)));
            if (winner != start)
            {
                throw new TimeoutException("SignalR start exceeded 25s");
            }

            await start;
            string result = await connection.InvokeAsync<string>("Ping", "hello");
            await connection.StopAsync();
            Console.WriteLine(Json(("mode", "signalr"), ("accepted", true), ("result", result),
                ("transport", forceSse ? "sse" : "default")));
        }
        catch (Exception e)
        {
            Console.WriteLine(Json(("mode", "signalr"), ("accepted", false),
                ("transport", forceSse ? "sse" : "default"),
                ("exception", e.GetType().Name + ": " + e.Message),
                ("inner", e.InnerException?.GetType().Name + ": " + e.InnerException?.Message)));
            try { await connection.DisposeAsync(); } catch { }
        }
    }
}

public sealed class LabHub : Hub
{
    public string Ping(string value) => "pong:" + value;
}
