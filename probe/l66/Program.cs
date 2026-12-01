using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;
using System.Text;

static void P(string s) => Console.WriteLine(s);
static string Esc(string? s) => s is null ? "<null>" : s.Replace("\r", "\\r").Replace("\n", "\\n");
P($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} ver={Environment.Version}");

string tmp = Path.Combine(Path.GetTempPath(), "l66-" + Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(tmp);
string N(string s) => s.Replace(tmp, "<TMP>").Replace(Path.GetTempPath().Replace('\\','/'), "<TEMPROOT>/").Replace(Path.GetTempPath(), "<TEMPROOT>");

// 1) Path canonicalization / containment
P("== PATH ==");
string[] pathInputs = [".", "..", "a/./b", "a//b", "../x", "..\\x", "a/../b", "a/b/", "a\\b\\", ".hidden", "..hidden", "file.txt.", "file.txt ", "CON", "NUL", "COM1", "a:b", "a::b$DATA", "\\\\?\\C:\\x\\..\\y", "//server/share/../x", "a/\u2024/b", "a/\uFF0E/b", "a/ /b"];
foreach (var input in pathInputs)
{
    string full = "<ex>";
    try { full = N(Path.GetFullPath(input)); } catch (Exception e) { full = "EX:" + e.GetType().Name; }
    string comb = "<ex>";
    try { comb = N(Path.Combine(tmp, input)); } catch (Exception e) { comb = "EX:" + e.GetType().Name; }
    bool exists = false;
    try { exists = File.Exists(Path.Combine(tmp, input)); } catch { }
    P($"PATH in={Esc(input)} full={full} combine={comb} exists={exists}");
}

// 2) URI authority confusion
P("== URI ==");
string[] uris =
[
    "http://example.com\\@evil.example/",
    "http://example.com%5c@evil.example/",
    "http://example.com/%2f%2fevil.example/",
    "http://example.com/../admin",
    "http://example.com\\.evil.example/x",
    "HTTP://EXAMPLE.COM/Path",
    "http://user:pass@example.com/",
    "http://example.com:80/",
    "http://[::1]/",
    "http://127.0.0.1/",
    "file://///server/share/x",
    "file:///C:/x",
    "http://example.com./x",
    "http://example.com:65536/",
    "https://exa\u043Cple.com/",
];
foreach (var s in uris)
{
    try
    {
        var u = new Uri(s);
        P($"URI in={Esc(s)} abs={Esc(u.AbsoluteUri)} host={Esc(u.Host)} dns={Esc(u.DnsSafeHost)} scheme={u.Scheme} loop={u.IsLoopback} user={Esc(u.UserInfo)} port={u.Port}");
    }
    catch (Exception e) { P($"URI in={Esc(s)} EX:{e.GetType().Name}"); }
}

// 3) TLS default client validation (self-signed loopback) + control
P("== TLS ==");
using (var rsa = RSA.Create(2048))
{
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
    req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
    using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    string? tlsDefault = null, tlsControl = null;
    for (int mode = 0; mode < 2; mode++)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverTask = Task.Run(async () =>
        {
            try
            {
                using var client = await listener.AcceptTcpClientAsync();
                using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions { ServerCertificate = cert }, CancellationToken.None);
            }
            catch { }
        });
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port);
            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false,
                mode == 1 ? (_, _, _, _) => true : null);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = "localhost" }, CancellationToken.None);
            if (mode == 0) tlsDefault = "ACCEPTED"; else tlsControl = "CONNECTED";
        }
        catch (Exception e)
        {
            if (mode == 0) tlsDefault = "EX:" + e.GetType().Name; else tlsControl = "EX:" + e.GetType().Name;
        }
        finally { listener.Stop(); await Task.WhenAny(serverTask, Task.Delay(2000)); }
    }
    P($"TLS default_client={tlsDefault} control_callback_true={tlsControl}");
}

// 4) X509 chain default policy for self-signed
P("== X509 ==");
using (var rsa = RSA.Create(2048))
{
    var req = new CertificateRequest("CN=l66-selfsigned", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    using var chain = new X509Chain();
    bool ok = chain.Build(cert);
    var statuses = string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()).OrderBy(x => x));
    P($"X509 selfsigned build={ok} statuses={statuses} revmode={chain.ChainPolicy.RevocationMode} flags={chain.ChainPolicy.VerificationFlags}");
}

// 5) ZIP extraction traversal containment
P("== ZIP ==");
try
{
    string zipPath = Path.Combine(tmp, "t.zip");
    using (var fs = File.Create(zipPath))
    using (var za = new ZipArchive(fs, ZipArchiveMode.Create))
    {
        foreach (var name in new[] { "../l66-escape-a.txt", "sub/../../l66-escape-b.txt", "..\\l66-escape-c.txt", "ok.txt" })
        {
            var e = za.CreateEntry(name);
            using var s = e.Open();
            s.Write(Encoding.UTF8.GetBytes("x"));
        }
    }
    string dest = Path.Combine(tmp, "dest");
    Directory.CreateDirectory(dest);
    string result;
    try { ZipFile.ExtractToDirectory(zipPath, dest, overwriteFiles: true); result = "NO_EXCEPTION"; }
    catch (Exception e) { result = "EX:" + e.GetType().Name; }
    string parent = Path.GetDirectoryName(dest)!;
    bool escaped = File.Exists(Path.Combine(parent, "l66-escape-a.txt")) || File.Exists(Path.Combine(parent, "l66-escape-b.txt")) || File.Exists(Path.Combine(tmp, "l66-escape-c.txt")) || File.Exists(Path.Combine(tmp, "l66-escape-a.txt"));
    P($"ZIP extract={result} escaped={escaped} files={string.Join(",", Directory.GetFiles(dest, "*", SearchOption.AllDirectories).Select(Path.GetFileName).OrderBy(x => x))}");
}
catch (Exception e) { P($"ZIP EX:{e.GetType().Name}"); }

// 6) Temp file permissions
P("== TMPFILE ==");
try
{
    string tf = Path.GetTempFileName();
    try
    {
        if (!OperatingSystem.IsWindows())
        {
            var mode = File.GetUnixFileMode(tf);
            P($"TMPFILE mode={mode}");
        }
        else { P("TMPFILE windows=no-unix-mode"); }
    }
    finally { File.Delete(tf); }
}
catch (Exception e) { P($"TMPFILE EX:{e.GetType().Name}"); }

try { Directory.Delete(tmp, recursive: true); } catch { }
P("L66_DONE");
