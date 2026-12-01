using System.Net;
using System.Net.Security;
using System.Text;

static string BuildType2()
{
    var nb = Encoding.Unicode.GetBytes("LAB");
    var nbDom = Encoding.Unicode.GetBytes("L50LAB");
    var ts = BitConverter.GetBytes(DateTime.UtcNow.ToFileTime());
    var ti = new List<byte>();
    void Av(ushort id, byte[] v) { ti.AddRange(BitConverter.GetBytes(id)); ti.AddRange(BitConverter.GetBytes((ushort)v.Length)); ti.AddRange(v); }
    Av(1, nb); Av(2, nbDom); Av(7, ts); ti.AddRange(new byte[4]);
    var targetInfo = ti.ToArray();
    const int headerLen = 56;
    var b = new byte[headerLen + targetInfo.Length];
    Encoding.ASCII.GetBytes("NTLMSSP\0").CopyTo(b, 0);
    BitConverter.GetBytes(2).CopyTo(b, 8);
    const uint flags = 0xA2888205;
    BitConverter.GetBytes(flags).CopyTo(b, 20);
    BitConverter.GetBytes(0x11223344u).CopyTo(b, 24);
    BitConverter.GetBytes(0x55667788u).CopyTo(b, 28);
    BitConverter.GetBytes((ushort)targetInfo.Length).CopyTo(b, 40);
    BitConverter.GetBytes((ushort)targetInfo.Length).CopyTo(b, 42);
    BitConverter.GetBytes(headerLen).CopyTo(b, 44);
    b[48] = 10; b[49] = 0; b[50] = 0; b[51] = 0;
    BitConverter.GetBytes((ushort)19045).CopyTo(b, 52);
    targetInfo.CopyTo(b, headerLen);
    return Convert.ToBase64String(b);
}

static void Try(string name, string type2b64)
{
    try
    {
        var opts = new NegotiateAuthenticationClientOptions
        {
            Package = "NTLM",
            TargetName = "HTTP/wpf-rebind.example.test",
            Credential = CredentialCache.DefaultNetworkCredentials,
        };
        var client = new NegotiateAuthentication(opts);
        var type1 = client.GetOutgoingBlob(ReadOnlySpan<byte>.Empty, out var s1);
        Console.WriteLine($"{name}: TYPE1 len={type1?.Length} status={s1}");
        var type2 = Convert.FromBase64String(type2b64);
        var type3 = client.GetOutgoingBlob(type2, out var s2);
        var msgType = type3 is { Length: >= 12 } ? BitConverter.ToInt32(type3, 8) : -1;
        Console.WriteLine($"{name}: TYPE3 len={type3?.Length} status={s2} msgType={msgType}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"{name}: EX {e.GetType().Name} :: {e.Message}");
    }
}

Try("OUR_TYPE2", BuildType2());
Try("KNOWN_TYPE2", "TlRMTVNTUAACAAAAAgACADAAAAAGgoEAc51AYVDgyNcAAAAAAAAAAG4AbgAyAAAA");
Console.WriteLine("DONE");
