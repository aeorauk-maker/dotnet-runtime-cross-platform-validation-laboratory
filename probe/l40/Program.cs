using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

static X509Certificate2 MakeRoot(string? nameConstraintsDns)
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=L40 Root CA", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
    req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
    if (nameConstraintsDns != null)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())            // NameConstraints
        {
            using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))   // permittedSubtrees [0]
            {
                using (w.PushSequence())    // GeneralSubtree
                {
                    w.WriteCharacterString(new Asn1Tag(TagClass.ContextSpecific, 2), nameConstraintsDns, UniversalTagNumber.IA5String); // dNSName [2]
                }
            }
        }
        req.CertificateExtensions.Add(new X509Extension(new Oid("2.5.29.30"), w.Encode(), true));
    }
    using var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
}

static X509Certificate2 MakeLeaf(X509Certificate2 root, string cn, string[] sans, string? eku)
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
    if (eku != null) req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(eku) }, false));
    var san = new SubjectAlternativeNameBuilder();
    foreach (var s in sans) san.AddDnsName(s);
    req.CertificateExtensions.Add(san.Build());
    using var cert = req.Create(root, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), new byte[] { 1, 2, 3, 4 });
    return X509CertificateLoader.LoadPkcs12(cert.CopyWithPrivateKey(rsa).Export(X509ContentType.Pfx), null);
}

static string ChainInfo(X509Certificate2 leaf, X509Certificate2 root, string? appPolicy)
{
    using var chain = new X509Chain();
    chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
    chain.ChainPolicy.CustomTrustStore.Add(root);
    chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
    if (appPolicy != null) chain.ChainPolicy.ApplicationPolicy.Add(new Oid(appPolicy));
    bool ok;
    try { ok = chain.Build(leaf); }
    catch (Exception e) { return $"ok=EX;exception={e.GetType().Name}"; }
    var st = string.Join(",", chain.ChainStatus.Select(s => s.Status.ToString()));
    var el = string.Join(",", chain.ChainElements.Select(e => string.Join("|", e.ChainElementStatus.Select(s => s.Status.ToString()))));
    return $"ok={ok};status=[{st}];elements=[{el}]";
}
static string VerifyHostname(X509Certificate2 leaf, string host)
{
    try { return "VerifyHostname=" + leaf.VerifyHostname(host); }
    catch (Exception e) { return "VerifyHostname=EX:" + e.GetType().Name; }
}

const string ServerAuth = "1.3.6.1.5.5.7.3.1";
const string ClientAuth = "1.3.6.1.5.5.7.3.2";
var lines = new List<string>();
string rid = System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier;
string os = Environment.OSVersion.Platform.ToString();

void Run(string rootName, string? nc, string name, string[] sans, string? eku, string? appPolicy, string? hostnameHost)
{
    var root = MakeRoot(nc);
    var leaf = MakeLeaf(root, name, sans, eku);
    lines.Add(JsonSerializer.Serialize(new
    {
        os, rid, root = rootName, @case = name, host = hostnameHost,
        chain_plain = ChainInfo(leaf, root, null),
        chain_serverauth = ChainInfo(leaf, root, ServerAuth),
        chain_clientauth = ChainInfo(leaf, root, ClientAuth),
        hostname = hostnameHost == null ? null : VerifyHostname(leaf, hostnameHost),
    }));
    leaf.Dispose(); root.Dispose();
}

Run("plain", null, "valid-serverauth", new[]{"localhost"}, ServerAuth, null, "localhost");
Run("plain", null, "eku-clientauth-only", new[]{"localhost"}, ClientAuth, null, "localhost");
Run("plain", null, "eku-none", new[]{"localhost"}, null, null, "localhost");
Run("plain", null, "san-mismatch", new[]{"other.example"}, ServerAuth, null, "localhost");
Run("plain", null, "wildcard-single", new[]{"*.example.com"}, ServerAuth, null, "a.example.com");
Run("plain", null, "wildcard-multi", new[]{"*.example.com"}, ServerAuth, null, "a.b.example.com");
Run("nc-example.com", "example.com", "nameconstraints-violation", new[]{"localhost"}, ServerAuth, null, "localhost");
Run("nc-example.com", "example.com", "nameconstraints-satisfied", new[]{"host.example.com"}, ServerAuth, null, "host.example.com");
Console.WriteLine(string.Join("\n", lines));
