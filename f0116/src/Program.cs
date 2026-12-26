// Victim: stock Kestrel, stock bearer tokens (AddBearerToken), nothing about memory, limits or buffers is set.
// 8081 = HTTP/2 without TLS (for Envoy), 8443 = HTTPS with default protocols (for YARP, Traefik, and as a public port where stated).
using System.Collections.Concurrent; using System.Security.Claims; using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Authentication.BearerToken; using Microsoft.AspNetCore.Connections; using Microsoft.AspNetCore.DataProtection; using Microsoft.AspNetCore.Server.Kestrel.Core;
string data = Environment.GetEnvironmentVariable("DATA") ?? "/tmp/data"; Directory.CreateDirectory(data);
using var key = RSA.Create(2048); using var c0 = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(9));
var cert = X509CertificateLoader.LoadPkcs12(c0.Export(X509ContentType.Pfx), null);
var b = WebApplication.CreateBuilder(args); b.Logging.ClearProviders().AddConsole().SetMinimumLevel(Environment.GetEnvironmentVariable("DIAG") == "1" ? LogLevel.Debug : LogLevel.Critical);
// GUARD=1: the ONE factor of the repaired arm. Same shipped binaries. When Kestrel reports event 63 ("event loop in connection ... failed unexpectedly") the connection it names is aborted, inside that same log call.
bool guard = Environment.GetEnvironmentVariable("GUARD") == "1"; if (guard) b.Logging.AddProvider(new Guard());
b.WebHost.ConfigureKestrel(o => {
    void Reg(ListenOptions l) { if (guard) l.Use(n => async c => { Guard.Live[c.ConnectionId] = c; try { await n(c); } finally { Guard.Live.TryRemove(c.ConnectionId, out _); } }); }
    o.ListenAnyIP(8081, l => { l.Protocols = HttpProtocols.Http2; Reg(l); }); o.ListenAnyIP(8443, l => { l.UseHttps(cert); Reg(l); }); });
b.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(data + "/keys"));
b.Services.AddAuthentication(BearerTokenDefaults.AuthenticationScheme).AddBearerToken(); b.Services.AddAuthorization();
if (Environment.GetEnvironmentVariable("DIAG") == "1") b.Logging.AddFilter((c, l) => c.StartsWith("Microsoft.AspNetCore.Server.Kestrel") ? l >= LogLevel.Debug : l >= LogLevel.Error);
var app = b.Build(); app.UseAuthentication(); app.UseAuthorization();
byte[] catalogue = System.Text.Encoding.ASCII.GetBytes(string.Concat(Enumerable.Range(0, 80000).Select(i => $"item{i:d6} public\n")));   // public list, 18 bytes a line, at most 1.44 MB
if (Environment.GetEnvironmentVariable("CONNHDR") == "1") app.Use((c, n) => { c.Response.Headers["x-conn"] = c.Connection.Id; return n(c); });   // measuring only: which server connection carried the answer
// measuring only: where do allocations fail? one line for each OutOfMemoryException thrown, with the first Kestrel frame
if (Environment.GetEnvironmentVariable("OOMSTAT") == "1") { long oom = 0; AppDomain.CurrentDomain.FirstChanceException += (o, e) => { if (e.Exception is OutOfMemoryException) { try { var t = Environment.StackTrace.Split('\n').Where(x => x.Contains("Kestrel") || x.Contains("Sockets") || x.Contains("Pipelines")).Take(5).Select(x => x.Trim().Split('(')[0].Split('.')[^1]); Console.Error.WriteLine($"OOM {Interlocked.Increment(ref oom)} {string.Join(" < ", t)}"); } catch { } } }; }
app.MapGet("/", () => "hello"); app.MapGet("/catalogue", (int? take) => Results.Bytes(new ReadOnlyMemory<byte>(catalogue, 0, 18 * Math.Clamp(take ?? 900, 1, 80000)), "text/plain"));
// admins are kept on disk: what an administrator changes stays
string adm = data + "/admins.txt"; if (!File.Exists(adm)) File.WriteAllText(adm, string.Concat(Enumerable.Range(0,6).Select(i => (i==0?"admin":"user"+i)+"\n"))); var gate = new object(); bool IsAdmin(string u) { lock (gate) return File.ReadAllLines(adm).Contains(u); }
app.MapPost("/login", (Login l) => l.Password != "pw-" + l.User ? Results.Unauthorized() : Results.SignIn(new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, l.User)], BearerTokenDefaults.AuthenticationScheme)), authenticationScheme: BearerTokenDefaults.AuthenticationScheme));
app.MapGet("/me", (ClaimsPrincipal p) => new { user = p.Identity.Name, admin = IsAdmin(p.Identity.Name), iban = "GB29-" + p.Identity.Name, note = new string('.', 600) }).RequireAuthorization();
app.MapPost("/admin/admins", (Login l, ClaimsPrincipal p) => { if (!IsAdmin(p.Identity.Name)) return Results.StatusCode(403); lock (gate) File.AppendAllText(adm, l.User + "\n"); return Results.Ok("added " + l.User); }).RequireAuthorization();
// a public paste page: text an anonymous visitor wrote, served back as text/plain (only used in the active-form test)
var pages = new ConcurrentDictionary<string, byte[]>(); app.MapPut("/pages/{n}", async (string n, HttpContext c) => { var m = new MemoryStream(); await c.Request.Body.CopyToAsync(m); pages[n] = m.ToArray(); return "stored"; });
app.MapGet("/pages/{n}", (string n) => pages.TryGetValue(n, out var v) ? Results.Bytes(v, "text/plain") : Results.NotFound());
app.MapPost("/prices", (List<decimal> prices) => Results.Ok(prices.Count));   // an ordinary API method that takes a JSON list
app.MapGet("/stat", () => $"{Environment.Version} heap={GC.GetTotalMemory(false) >> 20}MB limit={GC.GetGCMemoryInfo().TotalAvailableMemoryBytes >> 20}MB pid={Environment.ProcessId} gen2={GC.CollectionCount(2)} server={System.Runtime.GCSettings.IsServerGC} up={(int)(DateTime.Now - System.Diagnostics.Process.GetCurrentProcess().StartTime).TotalSeconds}");
app.Run();
record Login(string User, string Password);
class Guard : ILoggerProvider, ILogger {
    public static readonly ConcurrentDictionary<string, ConnectionContext> Live = new(); static readonly ConnectionAbortedException Ex = new("guard");
    public ILogger CreateLogger(string c) => this; public void Dispose() { } public IDisposable BeginScope<T>(T s) => null; public bool IsEnabled(LogLevel l) => l == LogLevel.Critical;
    public void Log<T>(LogLevel l, EventId e, T s, Exception x, Func<T, Exception, string> f) { if (e.Id == 63 && s is IReadOnlyList<KeyValuePair<string, object>> k && k[0].Value is string id && Live.TryGetValue(id, out var c)) { c.Abort(Ex); Console.Error.WriteLine("GUARD"); } }
}
