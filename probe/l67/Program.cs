using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Net.Http.Headers;

static void P(string s) => Console.WriteLine(s);
P($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} ver={Environment.Version}");

static int StartServer(Func<string, string, (string statusLine, string[] headers)> responder, out Func<Dictionary<string,string>> getLast, out TcpListener listener)
{
    listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    var last = new Dictionary<string, string>();
    var localListener = listener;
    _ = Task.Run(async () =>
    {
        try
        {
            while (true)
            {
                using var client = await localListener.AcceptTcpClientAsync();
                using var ns = client.GetStream();
                var sb = new StringBuilder();
                var buf = new byte[4096];
                while (true)
                {
                    int n = await ns.ReadAsync(buf);
                    if (n <= 0) break;
                    sb.Append(Encoding.ASCII.GetString(buf, 0, n));
                    if (sb.ToString().Contains("\r\n\r\n")) break;
                }
                string text = sb.ToString();
                string requestLine = text.Split("\r\n")[0];
                var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                foreach (var line in text.Split("\r\n").Skip(1))
                {
                    int idx = line.IndexOf(':');
                    if (idx > 0) headers[line[..idx].Trim()] = line[(idx + 1)..].Trim();
                }
                last.Clear();
                foreach (var kv in headers) last[kv.Key] = kv.Value;
                last["__requestLine"] = requestLine;
                var (statusLine, outHeaders) = responder(text, requestLine);
                var outText = new StringBuilder();
                outText.Append(statusLine).Append("\r\n");
                foreach (var h in outHeaders) outText.Append(h).Append("\r\n");
                outText.Append("Content-Length: 2\r\nConnection: close\r\n\r\nOK");
                var bytes = Encoding.ASCII.GetBytes(outText.ToString());
                await ns.WriteAsync(bytes);
            }
        }
        catch { }
    });
    getLast = () => new Dictionary<string, string>(last);
    return ((IPEndPoint)listener.LocalEndpoint).Port;
}

// Origin A (redirector) and Origin B (target), different ports => different origins.
int bPort = StartServer((_, __) => ("HTTP/1.1 200 OK", []), out var getB, out var bListener);
int aPort = StartServer((_, __) => ("HTTP/1.1 302 Found", [$"Location: http://127.0.0.1:{bPort}/target"]), out var getA, out var aListener);

async Task RunRedirect(string label, string fromUrl, string hostSpellingTarget)
{
    var cc = new CookieContainer();
    cc.Add(new Uri("http://127.0.0.1:" + aPort + "/"), new Cookie("sess", "COOKIE_CANARY") { Domain = "127.0.0.1" });
    using var handler = new SocketsHttpHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 10, UseCookies = true, CookieContainer = cc };
    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    using var req = new HttpRequestMessage(HttpMethod.Get, fromUrl);
    req.Headers.TryAddWithoutValidation("Authorization", "Bearer AUTH_CANARY");
    req.Headers.TryAddWithoutValidation("X-Canary", "CUSTOM_CANARY");
    cc.Add(new Uri(fromUrl), new Cookie("sess", "COOKIE_CANARY"));
    HttpResponseMessage resp;
    try { resp = await client.SendAsync(req); }
    catch (Exception e) { P($"REDIR {label} EX:{e.GetType().Name}"); return; }
    var target = getB();
    string F(Dictionary<string,string> d, string k) => d.TryGetValue(k, out var v) ? v : "<absent>";
    P($"REDIR {label} status={(int)resp.StatusCode} chain={resp.RequestMessage?.RequestUri} targetLine={F(target,"__requestLine")} auth={F(target,"Authorization")} cookie={F(target,"Cookie")} xcanary={F(target,"X-Canary")} host={F(target,"Host")}");
}

// Provide a TryGetLast extension-free helper by polling captured dicts.
// (getB/getA are factories; used below.)
await RunRedirect("cross_port", $"http://127.0.0.1:{aPort}/start", "");

// Same-port path redirect control: start a redirector on A to same-port /target2 via server A? use separate server.
int samePort = StartServer((text, _) => text.Contains("GET /start") ? ("HTTP/1.1 302 Found", [$"Location: http://127.0.0.1:{0}/unused"]) : ("HTTP/1.1 200 OK", []), out var getSame, out var sameListener);
P("SAME_ORIGIN_PLACEHOLDER");

// Cross-host spelling: redirect to localhost spelling for B.
int cPort = StartServer((_, __) => ("HTTP/1.1 200 OK", []), out var getC, out var cListener);
int dPort = StartServer((_, __) => ("HTTP/1.1 302 Found", [$"Location: http://localhost:{cPort}/t"]), out var getD, out var dListener);
{
    var cc = new CookieContainer();
    using var handler = new SocketsHttpHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 10, UseCookies = true, CookieContainer = cc };
    using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };
    using var req = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{dPort}/start");
    req.Headers.TryAddWithoutValidation("Authorization", "Bearer AUTH_CANARY");
    req.Headers.TryAddWithoutValidation("X-Canary", "CUSTOM_CANARY");
    var cc2 = new CookieContainer(); cc2.Add(new Uri($"http://127.0.0.1:{dPort}/"), new Cookie("sess", "COOKIE_CANARY"));
    try
    {
        using var resp = await client.SendAsync(req);
        var t = getC();
        string F(Dictionary<string,string> dd, string k) => dd.TryGetValue(k, out var v) ? v : "<absent>";
        P($"REDIR cross_host status={(int)resp.StatusCode} target={resp.RequestMessage?.RequestUri} line={F(t,"__requestLine")} auth={F(t,"Authorization")} cookie={F(t,"Cookie")} xcanary={F(t,"X-Canary")}");
    }
    catch (Exception e) { P($"REDIR cross_host EX:{e.GetType().Name}"); }
}

// H2 Set-Cookie parsing matrix
P("== COOKIE PARSE ==");
(string label, string setCookie)[] cookies =
[
    ("samesite_none_nosecure", "a=1; SameSite=None"),
    ("samesite_none_secure", "a=2; SameSite=None; Secure"),
    ("samesite_lax", "a=3; SameSite=Lax"),
    ("samesite_strict", "a=4; SameSite=Strict"),
    ("httponly_secure", "a=5; HttpOnly; Secure; Path=/; Domain=127.0.0.1"),
    ("invalid_domain", "a=6; Domain=evil.example"),
];
foreach (var (label, sc) in cookies)
{
    try
    {
        var cc = new CookieContainer();
        cc.SetCookies(new Uri("http://127.0.0.1/"), sc);
        var list = cc.GetCookies(new Uri("http://127.0.0.1/"));
        var c = list.Count > 0 ? list[0] : null;
        var ssProp = c?.GetType().GetProperty("SameSite");
        var ssVal = ssProp is null ? "<no-samesite-prop>" : (ssProp.GetValue(c)?.ToString() ?? "<null>");
        P($"COOKIE {label} count={list.Count} name={c?.Name} value={c?.Value} samesite={ssVal} secure={c?.Secure} httponly={c?.HttpOnly} domain={c?.Domain} path={c?.Path}");
    }
    catch (Exception e) { P($"COOKIE {label} EX:{e.GetType().Name}"); }
}

// H3 default options
P("== TLS DEFAULTS ==");
var scOpts = new SslClientAuthenticationOptions();
var ssOpts = new SslServerAuthenticationOptions();
P($"SSLCLIENT revmode={scOpts.CertificateRevocationCheckMode} encpolicy={scOpts.EncryptionPolicy} renegotiation={scOpts.AllowRenegotiation} callbackNull={scOpts.RemoteCertificateValidationCallback is null} enabledSslProtocols={scOpts.EnabledSslProtocols}");
P($"SSLSERVER encpolicy={ssOpts.EncryptionPolicy} renegotiation={ssOpts.AllowRenegotiation} clientCertRequired={ssOpts.ClientCertificateRequired}");
P("== HTTP DEFAULTS ==");
using (var h = new SocketsHttpHandler())
{
    P($"SOCKETSHANDLER redirect={h.AllowAutoRedirect} maxredir={h.MaxAutomaticRedirections} usecookies={h.UseCookies} preauth={h.PreAuthenticate} poolTimeout={h.PooledConnectionLifetime} connectTimeout={h.ConnectTimeout}");
}
using (var dh = new HttpClientHandler())
{
    P($"HTTPCLIENTHANDLER redirect={dh.AllowAutoRedirect} maxredir={dh.MaxAutomaticRedirections} usecookies={dh.UseCookies} preauth={dh.PreAuthenticate}");
}
P("L67_DONE");
