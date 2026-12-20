using System.ServiceModel;
using System.ServiceModel.Channels;

string which = args[0];
string sock = args[1];

Binding b;
if (which == "A" || which == "G")
{
    b = new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.Transport);
}
else if (which == "B")
{
    var u = new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.Transport);
    u.Security.Transport.ClientCredentialType = UnixDomainSocketClientCredentialType.None;
    b = u;
}
else if (which == "C")
{
    var u = new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.Transport);
    u.Security.Transport.ClientCredentialType = UnixDomainSocketClientCredentialType.Certificate;
    b = u;
}
else if (which == "F")
{
    b = new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.None);
}
else if (which == "FA")
{
    b = new GuardedUnixDomainSocketBinding(UnixDomainSocketSecurityMode.Transport);
}
else if (which == "FB")
{
    var g = new GuardedUnixDomainSocketBinding(UnixDomainSocketSecurityMode.Transport);
    g.Security.Transport.ClientCredentialType = UnixDomainSocketClientCredentialType.None;
    b = g;
}
else if (which == "FE")
{
    var g = new GuardedUnixDomainSocketBinding(UnixDomainSocketSecurityMode.TransportCredentialOnly);
    g.Security.Transport.ClientCredentialType = UnixDomainSocketClientCredentialType.PosixIdentity;
    b = g;
}
else
{
    var u = new UnixDomainSocketBinding(UnixDomainSocketSecurityMode.TransportCredentialOnly);
    u.Security.Transport.ClientCredentialType = UnixDomainSocketClientCredentialType.PosixIdentity;
    b = u;
}

EndpointAddress ep;
if (which == "G")
{
    ep = new EndpointAddress(new Uri("net.uds://" + sock), new DnsEndpointIdentity("expected.invalid"));
}
else
{
    ep = new EndpointAddress("net.uds://" + sock);
}

Console.WriteLine($"{which}|TYPE={b.GetType().Name}|SCHEME={b.Scheme}|EPID={(ep.Identity == null ? "null" : ep.Identity.GetType().Name)}");
try
{
    var elems = b.CreateBindingElements();
    Console.WriteLine($"{which}|ELEMS={string.Join(",", elems.Select(e => e.GetType().Name))}");
}
catch (Exception ex)
{
    Console.WriteLine($"{which}|ELEMS_EX={ex.GetType().FullName}:{ex.Message}");
}
try
{
    var factory = new ChannelFactory<IEchoService>(b, ep);
    try
    {
        var caps = b.GetProperty<ISecurityCapabilities>(new BindingParameterCollection());
        Console.WriteLine($"{which}|CAPS={(caps == null ? "null" : $"req={caps.SupportedRequestProtectionLevel};resp={caps.SupportedResponseProtectionLevel};serverAuth={caps.SupportsServerAuthentication};clientAuth={caps.SupportsClientAuthentication};win={caps.SupportsClientWindowsIdentity}")}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"{which}|CAPS_EX={ex.GetType().FullName}:{ex.Message}");
    }
    var ch = factory.CreateChannel();
    ((IChannel)ch).Open();
    Console.WriteLine($"{which}|OPENED");
    try
    {
        string r = ch.Echo("V5E030-R5-SENTINEL-" + which);
        Console.WriteLine($"{which}|REPLY={r}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"{which}|CALL_EX={ex.GetType().FullName}:{ex.Message}");
    }
    try { ((IChannel)ch).Close(); } catch { }
    try { factory.Close(); } catch { }
}
catch (Exception ex)
{
    Console.WriteLine($"{which}|EX={ex.GetType().FullName}:{ex.Message}");
}

[ServiceContract]
public interface IEchoService
{
    [OperationContract]
    string Echo(string s);
}

// Simulated repair control: the same predicate proposed for the product fix.
public sealed class GuardedUnixDomainSocketBinding : Binding
{
    private readonly UnixDomainSocketBinding _inner;
    public GuardedUnixDomainSocketBinding(UnixDomainSocketSecurityMode mode)
    {
        _inner = new UnixDomainSocketBinding(mode);
    }
    public UnixDomainSocketSecurity Security { get => _inner.Security; set => _inner.Security = value; }
    public override string Scheme => _inner.Scheme;
    public override BindingElementCollection CreateBindingElements()
    {
        var s = _inner.Security;
        if (s.Mode == UnixDomainSocketSecurityMode.Transport &&
            (s.Transport.ClientCredentialType == UnixDomainSocketClientCredentialType.PosixIdentity ||
             (!OperatingSystem.IsWindows() && s.Transport.ClientCredentialType == UnixDomainSocketClientCredentialType.Default)))
        {
            throw new NotSupportedException("SIMULATED_FIX: Transport mode cannot use a PosixIdentity-effective credential on Unix; select None or Certificate.");
        }
        return _inner.CreateBindingElements();
    }
}
