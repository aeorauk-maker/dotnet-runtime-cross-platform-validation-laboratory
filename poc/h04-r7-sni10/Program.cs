// H04 r7 — inert SNI bound/canonicalisation probe (server side, loopback only).
// Hand-built ClientHello bytes from public protocol arithmetic. No attacker content,
// no files, no outbound network, no external process, no secrets.
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

internal static class Program
{
    private static X509Certificate2 s_cert = null!;

    private static int Main(string[] args)
    {
        Console.WriteLine($"H04R7 env framework={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription} " +
                          $"os={Environment.OSVersion.VersionString} arch={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}");
        s_cert = MakeCert();
        string[] arms = { "tlsclient", "valid253", "overlong300", "overlong16k", "invalidutf8", "nulname", "punycode", "trailingdot" };
        foreach (string arm in arms)
        {
            try
            {
                RunArm(arm);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"H04R7 arm={arm} HARNESS_EXC type={ex.GetType().Name} msg={ex.Message}");
            }
        }
        return 0;
    }

    private static X509Certificate2 MakeCert()
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest req = new("CN=h04-r7.invalid", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 tmp = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(tmp.Export(X509ContentType.Pfx), null);
    }

    private static byte[] WireName(string arm) => arm switch
    {
        "valid253" => Encoding.ASCII.GetBytes(new string('a', 245) + ".example"),
        "overlong300" => Encoding.ASCII.GetBytes(new string('a', 292) + ".example"),
        "overlong16k" => Encoding.ASCII.GetBytes(new string('a', 16000)),
        "invalidutf8" => new byte[] { (byte)'a', (byte)'b', 0xFF, (byte)'c', (byte)'.', (byte)'t' },
        "nulname" => new byte[] { (byte)'a', 0x00, (byte)'b', (byte)'.', (byte)'t' },
        "punycode" => Encoding.ASCII.GetBytes("xn--bcher-kva.example"),
        "trailingdot" => Encoding.ASCII.GetBytes("example.com."),
        "tlsclient" => Encoding.ASCII.GetBytes("example.com"),
        _ => Array.Empty<byte>(),
    };

    private static void RunArm(string arm)
    {
        byte[] wireName = WireName(arm);
        TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        TaskCompletionSource<string> result = new(TaskCreationOptions.RunContinuationsAsynchronously);

        Task server = Task.Run(async () =>
        {
            bool invoked = false;
            string? seen = null;
            string? exc = null;
            try
            {
                using TcpClient client = await listener.AcceptTcpClientAsync();
                using SslStream ssl = new(client.GetStream(), leaveInnerStreamOpen: false);
                SslServerAuthenticationOptions options = new()
                {
                    EnabledSslProtocols = SslProtocols.Tls12,
                    ServerOptionsSelectionCallback = (s, hello, state, ct) =>
                    {
                        invoked = true;
                        seen = hello.ServerName;
                        // Inert canary: stop the handshake the moment the app callback is reached.
                        throw new AuthenticationException("H04R7_CANARY");
                    },
                };
                try
                {
                    await ssl.AuthenticateAsServerAsync(options, CancellationToken.None);
                }
                catch (Exception ex)
                {
                    exc = ex.GetType().Name;
                }
            }
            catch (Exception ex)
            {
                exc = "accept:" + ex.GetType().Name;
            }
            result.TrySetResult(Describe(invoked, seen, exc));
        });

        try
        {
            using TcpClient tcp = new();
            tcp.Connect(IPAddress.Loopback, port);
            tcp.ReceiveTimeout = 5000;
            NetworkStream ns = tcp.GetStream();
            if (arm == "tlsclient")
            {
                using SslStream clientSsl = new(ns, leaveInnerStreamOpen: true);
                try
                {
                    clientSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                    {
                        TargetHost = "example.com",
                        EnabledSslProtocols = SslProtocols.Tls12,
                        RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    }, CancellationToken.None).GetAwaiter().GetResult();
                }
                catch
                {
                    // expected: the server canary aborts the handshake
                }
            }
            else
            {
                byte[] hello = BuildClientHello(wireName);
                ns.Write(hello, 0, hello.Length);
                ns.Flush();
                try
                {
                    ns.Read(new byte[16], 0, 16);
                }
                catch
                {
                    // expected: server closes after the canary
                }
            }
        }
        catch (Exception ex)
        {
            if (!result.Task.IsCompleted)
            {
                result.TrySetResult($"client_exc={ex.GetType().Name} cb=0");
            }
        }

        string line = result.Task.Wait(20000)
            ? result.Task.Result
            : "timeout cb=?";
        Console.WriteLine($"H04R7 arm={arm} wire_len={wireName.Length} {line}");
        listener.Stop();
    }

    private static string Describe(bool invoked, string? seen, string? exc)
    {
        string? head = seen is null ? "<null>" : Escape(seen.Length <= 24 ? seen : seen.Substring(0, 24));
        string? tail = seen is null ? "<null>" : Escape(seen.Length <= 16 ? "" : seen.Substring(seen.Length - 16));
        int len = seen?.Length ?? -1;
        bool asciiOnly = seen is not null && seen.All(c => c < 0x80);
        bool hasNonAscii = seen is not null && seen.Any(c => c >= 0x80);
        bool nul = seen is not null && seen.Contains('\0');
        return $"cb_invoked={(invoked ? 1 : 0)} seen_len={len} ascii_only={(asciiOnly ? 1 : 0)} nonascii={(hasNonAscii ? 1 : 0)} seen_nul={(nul ? 1 : 0)} head='{head}' tail='{tail}' ssl_exc={exc ?? "<none>"}";
    }

    private static string Escape(string s)
    {
        StringBuilder sb = new();
        foreach (char c in s)
        {
            if (c >= 0x20 && c < 0x7F) sb.Append(c);
            else sb.Append("\\u").Append(((int)c).ToString("x4"));
        }
        return sb.ToString();
    }

    private static byte[] BuildClientHello(byte[] hostName)
    {
        List<byte> hs = new();
        hs.Add(0x03); hs.Add(0x03);                 // legacy_version = TLS 1.2
        hs.AddRange(new byte[32]);                  // random
        hs.Add(0x00);                               // session_id length 0
        byte[] ciphers = { 0x13, 0x01, 0xC0, 0x2F, 0x00, 0x9C };
        hs.Add((byte)(ciphers.Length >> 8)); hs.Add((byte)ciphers.Length);
        hs.AddRange(ciphers);
        hs.Add(0x01); hs.Add(0x00);                 // compression methods: null

        List<byte> nameEntry = new();
        nameEntry.Add(0x00);                        // NameType.host_name
        nameEntry.Add((byte)(hostName.Length >> 8)); nameEntry.Add((byte)hostName.Length);
        nameEntry.AddRange(hostName);

        List<byte> sniData = new();
        sniData.Add((byte)(nameEntry.Count >> 8)); sniData.Add((byte)nameEntry.Count);
        sniData.AddRange(nameEntry);

        List<byte> exts = new();
        exts.Add(0x00); exts.Add(0x00);             // ExtensionType.server_name
        exts.Add((byte)(sniData.Count >> 8)); exts.Add((byte)sniData.Count);
        exts.AddRange(sniData);

        hs.Add((byte)(exts.Count >> 8)); hs.Add((byte)exts.Count);
        hs.AddRange(exts);

        List<byte> handshake = new();
        handshake.Add(0x01);                        // ClientHello
        handshake.Add((byte)(hs.Count >> 16)); handshake.Add((byte)(hs.Count >> 8)); handshake.Add((byte)hs.Count);
        handshake.AddRange(hs);

        List<byte> record = new();
        record.Add(0x16); record.Add(0x03); record.Add(0x01);   // handshake, TLS 1.0 record version
        record.Add((byte)(handshake.Count >> 8)); record.Add((byte)handshake.Count);
        record.AddRange(handshake);
        return record.ToArray();
    }
}
