using CoreWCF;
using CoreWCF.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

string mode = args[0];
string sock = args[1];
string prefix = args[2];
string log = args[3];
Cfg.Prefix = prefix;
Cfg.LogPath = log;

var builder = Host.CreateDefaultBuilder(Array.Empty<string>());
builder.UseContentRoot("/opt/v5e030/server");
builder.UseUnixDomainSocket(options =>
{
    options.Listen(new Uri("net.uds://" + sock));
});
builder.ConfigureServices(services =>
{
    services.AddServiceModelServices();
});

var host = builder.Build();
host.UseServiceModel(b =>
{
    b.AddService<EchoService>();
    UnixDomainSocketBinding uds;
    if (mode == "transport")
    {
        uds = new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.Transport);
    }
    else
    {
        uds = new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.TransportCredentialOnly);
        uds.Security.Transport.ClientCredentialType = UnixDomainSocketClientCredentialType.PosixIdentity;
    }
    Console.WriteLine($"SERVER_BINDING mode={uds.Security.Mode} cred={uds.Security.Transport.ClientCredentialType} prot={uds.Security.Transport.ProtectionLevel}");
    b.AddServiceEndpoint<EchoService, IEchoService>(uds, "net.uds://" + sock);
});
Console.WriteLine($"SERVER_READY mode={mode} sock={sock}");
Console.Out.Flush();
await host.RunAsync();

static class Cfg
{
    public static string Prefix = "";
    public static string LogPath = "";
}

[ServiceContract]
public interface IEchoService
{
    [OperationContract]
    string Echo(string s);
}

public class EchoService : IEchoService
{
    public string Echo(string s)
    {
        try
        {
            System.IO.File.AppendAllText(Cfg.LogPath, "RECEIVED_ARG=" + s + "\n");
        }
        catch (Exception ex)
        {
            Console.WriteLine("LOG_EX=" + ex.GetType().Name + ":" + ex.Message);
        }
        return Cfg.Prefix + ":" + s;
    }
}
