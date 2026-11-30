using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

static X509Certificate2 MakeRoot()
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=L40 Root CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
    var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
}

static X509Certificate2 MakeLeaf(X509Certificate2 root, string cn, string[] sans, string? eku, (string oid, bool critical)? ext)
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
    if (eku != null) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(eku) }, false));
    var san = new SubjectAlternativeNameBuilder();
    foreach (var s in sans)
    {
        if (IPAddress.TryParse(s, out var ip)) san.AddIpAddress(ip); else san.AddDnsName(s);
    }
    req.CertificateExtensions.Add(san.Build());
    if (ext is { } e)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence()) { using (w.PushOctetString()) { } }
        req.CertificateExtensions.Add(new X509Extension(new Oid(e.oid), w.Encode(), e.critical));
    }
    using var cert = req.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), new byte[] { 0x01, 0x02, 0x03, 0x04 });
    var withKey = cert.CopyWithPrivateKey(rsa);
    return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
}

static void InstallRoot(X509Certificate2 root)
{
    using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
    store.Open(OpenFlags.ReadWrite);
    store.Add(root);
    store.Close();
}
static void RemoveRoot(X509Certificate2 root)
{
    try
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        store.Open(OpenFlags.ReadWrite);
        store.Remove(root);
        store.Close();
    }
    catch { }
}

static string ChainInfo(X509Certificate2 cert, X509Certificate2? root, Oid? appPolicy)
{
    using var chain = new X509Chain();
    if (root != null)
    {
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
    }
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    if (appPolicy != null) chain.ChainPolicy.ApplicationPolicy.Add(appPolicy);
    bool ok = chain.Build(cert);
    var st = string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()));
    var el = string.Join(",", chain.ChainElements.Select(e => string.Join("|", e.ChainElementStatus.Select(s => s.Status.ToString()))));
    return $"ok={ok};status=[{st}];elements=[{el}]";
}

static (string accepted, string errors) Tls(X509Certificate2 leaf, string targetHost)
{
    string errors = "none";
    try
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverTask = Task.Run(() =>
        {
            try
            {
                using var client = listener.AcceptTcpClient();
                using var ssl = new SslStream(client.GetStream(), false);
                ssl.AuthenticateAsServer(new SslServerAuthenticationOptions { ServerCertificate = leaf });
                return "ok";
            }
            catch (Exception e) { return e.GetType().Name; }
        });
        string clientErr = "";
        try
        {
            using var tcp = new TcpClient();
            tcp.Connect(IPAddress.Loopback, port);
            using var ssl = new SslStream(tcp.GetStream(), false, (s, c, ch, e) => { errors = e.ToString(); return e == SslPolicyErrors.None; });
            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions { TargetHost = targetHost });
        }
        catch (Exception e) { clientErr = e.GetType().Name; }
        try { serverTask.Wait(4000); } catch { }
        return (clientErr == "" ? "yes" : "no", errors + (clientErr != "" ? ";EX:" + clientErr : ""));
    }
    catch (Exception e)
    {
        return ("no", errors + ";OUTER:" + e.GetType().Name);
    }
}

var root = MakeRoot();
var lines = new List<string>();
void Run(string name, string[] sans, string? eku, (string, bool)? ext, string targetHost)
{
    var leaf = MakeLeaf(root, name, sans, eku, ext);
    var (acc, errs) = Tls(leaf, targetHost);
    var custom = ChainInfo(leaf, root, null);
    var customApp = ChainInfo(leaf, root, new Oid("1.3.6.1.5.5.7.3.1"));
    var system = ChainInfo(leaf, null, null);
    lines.Add(JsonSerializer.Serialize(new { os = Environment.OSVersion.Platform.ToString(), rid = System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier, @case = name, host = targetHost, tls_accepted = acc, ssl_errors = errs, chain_custom = custom, chain_custom_serverauth = customApp, chain_system = system }));
    leaf.Dispose();
}
var cases = new (string name, string[] sans, string? eku, (string, bool)? ext, string host)[]
{
    ("valid-serverauth", new[]{"localhost"}, "1.3.6.1.5.5.7.3.1", null, "localhost"),
    ("eku-clientauth-only", new[]{"localhost"}, "1.3.6.1.5.5.7.3.2", null, "localhost"),
    ("no-eku", new[]{"localhost"}, null, null, "localhost"),
    ("unknown-critical-ext", new[]{"localhost"}, "1.3.6.1.5.5.7.3.1", ("1.2.3.4.5.6.7", true), "localhost"),
    ("unknown-noncritical-ext", new[]{"localhost"}, "1.3.6.1.5.5.7.3.1", ("1.2.3.4.5.6.8", false), "localhost"),
    ("san-mismatch", new[]{"other.example"}, "1.3.6.1.5.5.7.3.1", null, "localhost"),
    ("cn-only-no-san", Array.Empty<string>(), "1.3.6.1.5.5.7.3.1", null, "localhost"),
    ("wildcard-single-label", new[]{"*.example.com"}, "1.3.6.1.5.5.7.3.1", null, "a.example.com"),
    ("wildcard-multi-label", new[]{"*.example.com"}, "1.3.6.1.5.5.7.3.1", null, "a.b.example.com"),
};
try
{
    InstallRoot(root);
    foreach (var c in cases) Run(c.name, c.sans, c.eku, c.ext, c.host);
}
finally
{
    RemoveRoot(root);
}
Console.WriteLine(string.Join("\n", lines));
