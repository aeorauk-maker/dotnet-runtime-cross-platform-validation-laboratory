// H24-G — inert probe: does the managed Negotiate server enforce the TLS channel binding
// that Microsoft.AspNetCore.Authentication.Negotiate.NegotiateState supplies to SSPI?
//
// Shipped shape under test (aspnetcore v11.0.1 eaa350d1, src/Security/Authentication/Negotiate/src):
//   NegotiateHandler.GetChannelBindingToken()  -> ITlsConnectionFeature.TryGetChannelBindingBytes(Endpoint)
//   NegotiateState                            -> new NegotiateAuthentication(
//                                                    new NegotiateAuthenticationServerOptions { Binding = <cbt> })
// i.e. Binding is set, Policy is NEVER set. This harness reproduces exactly that object graph on the
// server side and drives a real NTLM exchange over a real TLS connection:
//   A  client sends no channel binding        (the NTLM-relay client / non-CBT client)
//   B  client sends the correct CBT           (tls-server-end-point over the server cert)
//   C  client sends a CBT computed over a *different* TLS endpoint (the relay condition)
//   D  correct CBT again                      (benign -> hostile -> benign on one build)
// and the reverse control on an HttpAuthenticationHardeningLevel.Legacy server, which cannot produce a CBT.
//
// Inert: loopback only, no external traffic, no secrets, no files, no persistence. Authorized target:
// Aeora public GitHub Actions runner.
using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.HttpSys;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

const string ProbeUser = "h24probe";
var probePass = Environment.GetEnvironmentVariable("H24PROBE_PASS") ?? "";

Console.WriteLine($"H24G ENV os={Environment.OSVersion.VersionString} runtime={Environment.Version} pass_set={probePass.Length > 0}");

static string Head32(ReadOnlySpan<byte> bytes)
    => bytes.Length == 0 ? "-" : Convert.ToHexString(bytes[..Math.Min(32, bytes.Length)]);

// ---- channel-binding wrapper: verbatim bytes, same pattern as NegotiateChannelBinding ----
sealed class RawChannelBinding : ChannelBinding
{
    public override int Size { get; }

    public RawChannelBinding(ReadOnlyMemory<byte> bytes)
    {
        Size = bytes.Length;
        SetHandle(Marshal.AllocHGlobal(Size));
        Marshal.Copy(bytes.ToArray(), 0, handle, Size);
    }

    protected override bool ReleaseHandle()
    {
        Marshal.FreeHGlobal(handle);
        return true;
    }
}

// ---- server state, one per HTTP connection (the handler persists state per connection) ----
sealed class ServerState
{
    public ServerState(ChannelBinding? binding)
    {
        Binding = binding;
        Auth = new NegotiateAuthentication(new NegotiateAuthenticationServerOptions { Binding = binding });
    }

    public ChannelBinding? Binding { get; }
    public NegotiateAuthentication Auth { get; }
}

var states = new ConcurrentDictionary<string, ServerState>();

WebApplication Build(string label, string level, params string[] prefixes)
{
    var builder = WebApplication.CreateBuilder(Array.Empty<string>());
    builder.Logging.ClearProviders();
    builder.WebHost.UseHttpSys(options =>
    {
        options.Authentication.Schemes = AuthenticationSchemes.None;
        options.Authentication.AllowAnonymous = true;
        options.HttpAuthenticationHardeningLevel = level switch
        {
            "Legacy" => HttpAuthenticationHardeningLevel.Legacy,
            "Strict" => HttpAuthenticationHardeningLevel.Strict,
            _ => HttpAuthenticationHardeningLevel.Medium,
        };
        foreach (var prefix in prefixes)
        {
            options.UrlPrefixes.Add(prefix);
        }
    });

    var app = builder.Build();
    app.Run(async context =>
    {
        var tls = context.Features.Get<ITlsConnectionFeature>();
        ReadOnlyMemory<byte> token = default;
        var hasCbt = context.Request.IsHttps
            && tls is not null
            && tls.TryGetChannelBindingBytes(ChannelBindingKind.Endpoint, out token);

        context.Response.Headers["X-H24-Server"] = label;
        context.Response.Headers["X-H24-Server-Cbt"] = hasCbt ? "true" : "false";
        context.Response.Headers["X-H24-Server-Cbt-Len"] = (hasCbt ? token.Length : 0).ToString();
        context.Response.Headers["X-H24-Server-Cbt-Head32"] = hasCbt ? Head32(token.Span) : "-";

        var authorization = context.Request.Headers.Authorization.ToString();
        if (string.IsNullOrEmpty(authorization))
        {
            context.Response.StatusCode = StatusCodes.Status401Unauthorized;
            context.Response.Headers.WWWAuthenticate = "Negotiate";
            return;
        }

        if (!authorization.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase))
        {
            context.Response.StatusCode = StatusCodes.Status400BadRequest;
            await context.Response.WriteAsync("bad scheme");
            return;
        }

        var incoming = Convert.FromBase64String(authorization["Negotiate ".Length..].Trim());
        var state = states.GetOrAdd(context.Connection.Id, _ => new ServerState(hasCbt ? new RawChannelBinding(token) : null));

        byte[]? outgoing;
        NegotiateAuthenticationStatusCode status;
        try
        {
            outgoing = state.Auth.GetOutgoingBlob(incoming, out status);
        }
        catch (Exception ex)
        {
            context.Response.StatusCode = StatusCodes.Status500InternalServerError;
            context.Response.Headers["X-H24-Status"] = "EXCEPTION:" + ex.GetType().Name;
            await context.Response.WriteAsync("server exception");
            return;
        }

        context.Response.Headers["X-H24-Status"] = status.ToString();
        if (status == NegotiateAuthenticationStatusCode.Completed)
        {
            context.Response.StatusCode = StatusCodes.Status200OK;
            await context.Response.WriteAsync($"user={state.Auth.RemoteIdentity?.Name ?? "<null>"}");
            return;
        }

        context.Response.StatusCode = StatusCodes.Status401Unauthorized;
        context.Response.Headers.WWWAuthenticate = outgoing is { Length: > 0 }
            ? "Negotiate " + Convert.ToBase64String(outgoing)
            : "Negotiate";
        await context.Response.WriteAsync("challenge");
    });
    return app;
}

async Task StopAsync(WebApplication app)
{
    try { await app.StopAsync(); } catch { }
    try { await app.DisposeAsync(); } catch { }
}

// ---- client ----
static (TcpClient Tcp, SslStream Ssl) Connect(int port)
{
    var tcp = new TcpClient();
    tcp.Connect("localhost", port);
    var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, userCertificateValidationCallback: (_, _, _, _) => true);
    ssl.AuthenticateAsClient(new SslClientAuthenticationOptions { TargetHost = "localhost" });
    return (tcp, ssl);
}

static ChannelBinding? GetCbt(SslStream ssl)
{
    try
    {
        return ssl.TransportContext?.GetChannelBinding(ChannelBindingKind.Endpoint);
    }
    catch
    {
        return null;
    }
}

static (int Code, Dictionary<string, string> Headers, string Body) DoRequest(SslStream ssl, string path, string? authorization)
{
    var sb = new StringBuilder();
    sb.Append($"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n");
    if (authorization is not null)
    {
        sb.Append($"Authorization: {authorization}\r\n");
    }
    sb.Append("\r\n");
    var requestBytes = Encoding.ASCII.GetBytes(sb.ToString());
    ssl.Write(requestBytes, 0, requestBytes.Length);
    ssl.Flush();

    var head = new List<byte>();
    while (true)
    {
        var b = ssl.ReadByte();
        if (b < 0)
        {
            break;
        }
        head.Add((byte)b);
        if (head.Count >= 4 && head[^4] == 13 && head[^3] == 10 && head[^2] == 13 && head[^1] == 10)
        {
            break;
        }
    }

    var headText = Encoding.ASCII.GetString(head.ToArray());
    var lines = headText.Split("\r\n");
    var code = lines.Length > 0 && lines[0].Contains(' ') ? int.TryParse(lines[0].Split(' ')[1], out var c) ? c : -1 : -1;
    var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    foreach (var line in lines.Skip(1))
    {
        var colon = line.IndexOf(':');
        if (colon > 0)
        {
            headers[line[..colon].Trim()] = line[(colon + 1)..].Trim();
        }
    }

    var contentLength = headers.TryGetValue("Content-Length", out var clText) && int.TryParse(clText, out var cl) ? cl : 0;
    var body = string.Empty;
    if (contentLength > 0)
    {
        var buffer = new byte[contentLength];
        var read = 0;
        while (read < contentLength)
        {
            var r = ssl.Read(buffer, read, contentLength - read);
            if (r <= 0)
            {
                break;
            }
            read += r;
        }
        body = Encoding.UTF8.GetString(buffer, 0, read);
    }
    return (code, headers, body);
}

void RunVariant(string name, int port, ChannelBinding? binding)
{
    var (tcp, ssl) = Connect(port);
    try
    {
        var ownCbt = GetCbt(ssl);
        var clientBinding = binding;
        var clientCbtLen = clientBinding?.Size ?? 0;
        string clientCbtHead = "-";
        if (clientBinding is not null)
        {
            var copy = new byte[clientBinding.Size];
            Marshal.Copy(clientBinding.DangerousGetHandle(), copy, 0, copy.Length);
            clientCbtHead = Head32(copy);
        }

        var client = new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
        {
            Package = "NTLM",
            Credential = new NetworkCredential(ProbeUser, probePass),
            TargetName = "HTTP/localhost",
            Binding = clientBinding,
        });

        var t1 = client.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out var s1);
        var (code1, headers1, body1) = DoRequest(ssl, "/whoami", "Negotiate " + Convert.ToBase64String(t1 ?? Array.Empty<byte>()));
        var serverCbt = headers1.GetValueOrDefault("X-H24-Server-Cbt") ?? "?";
        var serverLen = headers1.GetValueOrDefault("X-H24-Server-Cbt-Len") ?? "?";
        var serverHead = headers1.GetValueOrDefault("X-H24-Server-Cbt-Head32") ?? "?";
        var clientRound1 = $"step1={s1} http1={code1}";

        if (code1 == 401 && headers1.TryGetValue("WWW-Authenticate", out var wa) && wa.StartsWith("Negotiate ", StringComparison.OrdinalIgnoreCase))
        {
            var t2 = Convert.FromBase64String(wa["Negotiate ".Length..].Trim());
            var t3 = client.GetOutgoingBlob(t2, out var s2);
            var (code2, headers2, body2) = DoRequest(ssl, "/whoami", "Negotiate " + Convert.ToBase64String(t3 ?? Array.Empty<byte>()));
            Console.WriteLine(
                $"H24G RESULT variant={name} port={port} binding={(clientBinding is null ? "none" : "set")} " +
                $"client_cbt_len={clientCbtLen} client_cbt_head32={clientCbtHead} server_cbt={serverCbt} server_cbt_len={serverLen} " +
                $"server_cbt_head32={serverHead} step1={s1} http1={code1} step2={s2} http2={code2} " +
                $"server_status={headers2.GetValueOrDefault("X-H24-Status") ?? "-"} body2={body2}");
        }
        else
        {
            Console.WriteLine(
                $"H24G RESULT variant={name} port={port} binding={(clientBinding is null ? "none" : "set")} " +
                $"client_cbt_len={clientCbtLen} server_cbt={serverCbt} server_cbt_len={serverLen} " +
                $"{clientRound1} NO-CHALLENGE body1={body1}");
        }

        client.Dispose();
        ownCbt?.Dispose();
    }
    catch (Exception ex)
    {
        Console.WriteLine($"H24G RESULT variant={name} port={port} EXCEPTION {ex.GetType().Name}: {ex.Message}");
    }
    finally
    {
        try { ssl.Dispose(); } catch { }
        try { tcp.Dispose(); } catch { }
    }
}

// ---- servers: Medium (default) on 7001 + a foreign-cert endpoint on 7002; Legacy on 7003 ----
var medium = Build("medium", "Medium", "https://localhost:7001/", "https://localhost:7002/");
await medium.StartAsync();
Console.WriteLine("H24G SERVER medium started (7001, 7002)");

var legacy = Build("legacy", "Legacy", "https://localhost:7003/");
await legacy.StartAsync();
Console.WriteLine("H24G SERVER legacy started (7003)");

// client CBTs
ChannelBinding? correctCbt = null;
ChannelBinding? foreignCbt = null;
{
    var (tcp, ssl) = Connect(7001);
    correctCbt = GetCbt(ssl);
    var proto = ssl.SslProtocol.ToString();
    var cert = ssl.RemoteCertificate;
    var sha = cert is null ? "-" : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(cert.GetRawCertData()));
    Console.WriteLine($"H24G CLIENT correct-cbt len={correctCbt?.Size ?? 0} tls={proto} server_cert_sha256={sha}");
    if (correctCbt is not null)
    {
        var copy = new byte[correctCbt.Size];
        Marshal.Copy(correctCbt.DangerousGetHandle(), copy, 0, copy.Length);
        Console.WriteLine($"H24G CLIENT correct-cbt head32={Head32(copy)}");
    }
    ssl.Dispose();
    tcp.Dispose();
}
{
    var (tcp, ssl) = Connect(7002);
    foreignCbt = GetCbt(ssl);
    var cert = ssl.RemoteCertificate;
    var sha = cert is null ? "-" : Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(cert.GetRawCertData()));
    Console.WriteLine($"H24G CLIENT foreign-cbt len={foreignCbt?.Size ?? 0} foreign_cert_sha256={sha}");
    if (foreignCbt is not null)
    {
        var copy = new byte[foreignCbt.Size];
        Marshal.Copy(foreignCbt.DangerousGetHandle(), copy, 0, copy.Length);
        Console.WriteLine($"H24G CLIENT foreign-cbt head32={Head32(copy)}");
    }
    ssl.Dispose();
    tcp.Dispose();
}

try
{
    // benign -> hostile -> benign on one build, one minute
    RunVariant("M-A-no-cbt", 7001, null);
    RunVariant("M-B-correct-cbt", 7001, correctCbt);
    RunVariant("M-C-foreign-cbt", 7001, foreignCbt);
    RunVariant("M-D-correct-cbt-again", 7001, correctCbt);

    // reverse control: Legacy server cannot produce a CBT, so no binding is supplied to SSPI
    RunVariant("L-A-no-cbt", 7003, null);
    RunVariant("L-B-correct-cbt-against-legacy-server", 7003, correctCbt);
}
finally
{
    correctCbt?.Dispose();
    foreignCbt?.Dispose();
}

await StopAsync(legacy);
await StopAsync(medium);
Console.WriteLine("H24G PROBE-DONE");
