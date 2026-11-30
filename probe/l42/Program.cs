using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

static X509Certificate2 MakeCert()
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
    var san = new SubjectAlternativeNameBuilder();
    san.AddDnsName("localhost");
    san.AddIpAddress(IPAddress.Loopback);
    req.CertificateExtensions.Add(san.Build());
    using var c = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));
    return X509CertificateLoader.LoadPkcs12(c.Export(X509ContentType.Pfx), null);
}

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(k =>
{
    k.Listen(IPAddress.Loopback, 0, o =>
    {
        o.Protocols = HttpProtocols.Http3;
        o.UseHttps(MakeCert());
    });
});
var app = builder.Build();
app.MapGet("/q3", () => "HTTP3-OK");
await app.StartAsync();
var addr = app.Urls.FirstOrDefault();
Console.WriteLine($"KESTREL_STARTED {addr}");
var port = app.Services.GetRequiredService<Microsoft.AspNetCore.Hosting.Server.IServer>()
    .Features.Get<Microsoft.AspNetCore.Hosting.Server.Features.IServerAddressesFeature>()!.Addresses.First();
var uri = new Uri(port.Replace("https://", "https://"));
Console.WriteLine("ADDRESS=" + uri);
try
{
    var handler = new HttpClientHandler
    {
        ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator,
    };
    using var client = new HttpClient(handler);
    using var req = new HttpRequestMessage(HttpMethod.Get, uri.ToString());
    req.Version = HttpVersion.Version30;
    req.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
    var resp = await client.SendAsync(req);
    Console.WriteLine($"HTTP3_REQUEST status={(int)resp.StatusCode} version={resp.Version} body={await resp.Content.ReadAsStringAsync()}");
}
catch (Exception e)
{
    Console.WriteLine("HTTP3_REQUEST_FAIL " + e.GetType().FullName + " :: " + e.Message);
}
await app.StopAsync();
Console.WriteLine("DONE");
