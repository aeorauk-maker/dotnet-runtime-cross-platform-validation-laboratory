using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

static X509Certificate2 MakeCert(string cn)
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest($"CN={cn}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1"), new Oid("1.3.6.1.5.5.7.3.2") }, false));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName(cn);
    req.CertificateExtensions.Add(san.Build());
    using var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
}

var serverCert = MakeCert("localhost");
var clientCert = MakeCert("l49-client");
Console.WriteLine($"OS={Environment.OSVersion.Platform} RID={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}");

async Task<string> RunCase(string name, bool requireClientCert, Func<X509Certificate?, X509Chain?, SslPolicyErrors, bool>? validation, bool clientPresentsCert, SslProtocols protocols)
{
    var listener = new TcpListener(IPAddress.Loopback, 0);
    listener.Start();
    int port = ((IPEndPoint)listener.LocalEndpoint).Port;
    var serverTask = Task.Run(async () =>
    {
        using var tcp = await listener.AcceptTcpClientAsync();
        using var ssl = new SslStream(tcp.GetStream(), false);
        var opts = new SslServerAuthenticationOptions
        {
            ServerCertificate = serverCert,
            ClientCertificateRequired = requireClientCert,
            EnabledSslProtocols = protocols,
        };
        if (validation is not null) opts.RemoteCertificateValidationCallback = (_, cert, chain, errors) => validation(cert, chain, errors);
        try
        {
            await ssl.AuthenticateAsServerAsync(opts);
            var seen = ssl.RemoteCertificate is null ? "none" : ssl.RemoteCertificate.Subject;
            return "SERVER_OK cert=" + seen;
        }
        catch (Exception e) { return "SERVER_REJECT " + e.GetType().Name + " :: " + e.Message; }
    });
    string clientResult;
    try
    {
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, port);
        using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
        var copts = new SslClientAuthenticationOptions
        {
            TargetHost = "localhost",
            EnabledSslProtocols = protocols,
        };
        if (clientPresentsCert) copts.ClientCertificates = new X509CertificateCollection { clientCert };
        try
        {
            await ssl.AuthenticateAsClientAsync(copts);
            clientResult = "CLIENT_OK";
        }
        catch (Exception e) { clientResult = "CLIENT_REJECT " + e.GetType().Name + " :: " + e.Message; }
    }
    catch (Exception e) { clientResult = "CLIENT_ERR " + e.GetType().Name; }
    var serverResult = await serverTask.WaitAsync(TimeSpan.FromSeconds(10)).ContinueWith(t => t.IsCompletedSuccessfully ? t.Result : "SERVER_TIMEOUT");
    listener.Stop();
    return $"{name}: {serverResult} | {clientResult}";
}

bool RejectAll(X509Certificate? c, X509Chain? ch, SslPolicyErrors e) => false;
bool AcceptAll(X509Certificate? c, X509Chain? ch, SslPolicyErrors e) => true;

var tls12 = SslProtocols.Tls12;
var tls13 = SslProtocols.Tls13;
var any = SslProtocols.None;

Console.WriteLine(await RunCase("A_require_cb_reject_clientcert_tls12", true, RejectAll, true, tls12));
Console.WriteLine(await RunCase("A13_require_cb_reject_clientcert_tls13", true, RejectAll, true, tls13));
Console.WriteLine(await RunCase("B_require_cb_reject_nocert_tls12", true, RejectAll, false, tls12));
Console.WriteLine(await RunCase("C_require_cb_accept_clientcert_tls12", true, AcceptAll, true, tls12));
Console.WriteLine(await RunCase("D_allow_cb_reject_clientcert_tls12", false, RejectAll, true, tls12));
Console.WriteLine(await RunCase("D13_allow_cb_reject_clientcert_tls13", false, RejectAll, true, tls13));
Console.WriteLine(await RunCase("E_require_defaultcb_clientcert_tls12", true, null, true, tls12));
Console.WriteLine(await RunCase("E13_require_defaultcb_clientcert_tls13", true, null, true, tls13));
Console.WriteLine(await RunCase("F_any_version_require_cb_reject_clientcert", true, RejectAll, true, any));
Console.WriteLine("DONE");
