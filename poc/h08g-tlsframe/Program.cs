// H08 G-round — inert loopback SslStream probe.
// No network beyond 127.0.0.1, no files, no secrets, no customer data.
// Arms: malformed TLS frame handling + certificate-validation matrix.
using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;

internal static class Program
{
    private static readonly List<ECDsa> s_keys = new();
    private static int s_arm;
    private static int s_ioor;
    private static int s_timeout;
    private static int s_other;

    private static async Task<int> Main()
    {
        Console.WriteLine($"RUNTIME {Environment.Version}");
        Console.WriteLine($"OS {System.Runtime.InteropServices.RuntimeInformation.OSDescription}");
        Assembly asm = typeof(SslStream).Assembly;
        Console.WriteLine($"ASM {asm.GetName().Name} {asm.GetName().Version} info={asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion}");
        string sw = Environment.GetEnvironmentVariable("DOTNET_SYSTEM_NET_SECURITY_USELEGACYSSLSTREAMHANDSHAKE") ?? "<unset>";
        Console.WriteLine($"SWITCH legacy_env={sw}");

        using X509Certificate2 serverCert = MakeCert("localhost");
        using X509Certificate2 wrongHostCert = MakeCert("wronghost.test");
        using X509Certificate2 clientCert = MakeCert("client.test");
        Console.WriteLine($"CERT server_haskey={serverCert.HasPrivateKey} client_haskey={clientCert.HasPrivateKey}");

        // ---- Family A: malformed TLS frames (attacker-controlled, unauthenticated) ----
        await A("A1_server_zero_handshake_record", Reject, () => RawClientToServer(serverCert, Hex("1603030000")));
        await A("A2_server_one_byte_handshake", Reject, () => RawClientToServer(serverCert, Hex("160303000100")));
        await A("A3_server_zero_ccs_record", Reject, () => RawClientToServer(serverCert, Hex("1403030000")));
        await A("A4_server_valid_real_client", BothOk, () => PairHandshake(serverCert, clientCert, requireClientCert: false, serverCb: AnyCert, clientCb: AnyCert, clientSends: false));
        await A("A5_client_zero_handshake_record", Reject, () => RawServerToClient(Hex("1603030000"), serverCert));
        await A("A6_client_one_byte_handshake", Reject, () => RawServerToClient(Hex("160303000100"), serverCert));
        await A("A7_client_zero_ccs_record", Reject, () => RawServerToClient(Hex("1403030000"), serverCert));
        // A8: the zero-length handshake record already buffered behind a real ClientHello
        await A("A8_server_zero_record_leftover", Reject, () => ServerLeftoverZeroRecord(serverCert));

        // ---- Family B: client-side certificate validation matrix ----
        await A("B1_no_callback_selfsigned", Reject, () => ClientAuth(serverCert, "localhost", null, null));
        await A("B2_callback_false", Reject, () => ClientAuth(serverCert, "localhost", null, false));
        await A("B3_callback_true", Accept, () => ClientAuth(serverCert, "localhost", null, true));
        await A("B4_custom_trust_name_match", Accept, () => ClientAuth(serverCert, "localhost", serverCert, null));
        await A("B5_custom_trust_name_mismatch", Reject, () => ClientAuth(wrongHostCert, "localhost", wrongHostCert, null));

        SslPolicyErrors seen = SslPolicyErrors.None;
        string b6 = await A("B6_seen_errors_on_name_mismatch", Accept,
            () => ClientAuth(wrongHostCert, "localhost", wrongHostCert, true, e => seen = e));
        Console.WriteLine($"SEEN B6 SslPolicyErrors={seen}");

        // ---- Family C: server-required client certificate ----
        await A("C1_require_client_no_cert_request_only", BothOk, () => PairHandshake(serverCert, clientCert, requireClientCert: true, serverCb: AnyCert, clientCb: AnyCert, clientSends: false));
        await A("C2_require_client_cb_false", ServerReject, () => PairHandshake(serverCert, clientCert, requireClientCert: true, serverCb: NoCert, clientCb: AnyCert, clientSends: true));
        await A("C3_require_client_cb_true", BothOk, () => PairHandshake(serverCert, clientCert, requireClientCert: true, serverCb: AnyCert, clientCb: AnyCert, clientSends: true));

        string detect = DetectEngine();
        Console.WriteLine($"ENGINE_DETECT {detect}");
        Console.WriteLine($"SUMMARY arms={s_arm} ioor={s_ioor} timeout={s_timeout} other={s_other}");
        Console.WriteLine(s_ioor > 0 ? "VERDICT g_tls_frame=IOORE_OBSERVED" : "VERDICT g_tls_frame=NO_IOORE");
        return 0;
    }

    // ---------------- classification ----------------
    private static readonly RemoteCertificateValidationCallback AnyCert = (_, _, _, _) => true;
    private static readonly RemoteCertificateValidationCallback NoCert = (_, _, _, _) => false;
    private const string Accept = "accept";
    private const string Reject = "reject";
    private const string BothOk = "both-ok";
    private const string ServerReject = "server-reject";

    private static async Task<string> A(string name, string expected, Func<Task<string>> body)
    {
        s_arm++;
        string got;
        try
        {
            got = await body().WaitAsync(TimeSpan.FromSeconds(15));
        }
        catch (TimeoutException)
        {
            got = "timeout";
        }
        catch (Exception ex)
        {
            got = "harness:" + ex.GetType().Name;
        }

        string cls = Classify(expected, got);
        if (got == "timeout") s_timeout++;
        else if (cls == "IOORE") s_ioor++;
        else if (cls is "FAIL" or "REJECT-OTHER" or "SERVER-ACCEPTED" or "INCONCLUSIVE-EOF") s_other++;
        Console.WriteLine($"ARM {name} expected={expected} got={got} -> {cls}");
        return got;
    }

    private static string Classify(string expected, string got)
    {
        if (got.Contains("IndexOutOfRangeException")) return "IOORE";
        bool authFail = got.Contains("AuthenticationException");
        bool ioFail = got.Contains("IOException") || got.Contains("OpenSslCryptographicException") || got.Contains("SocketException");

        if (expected == Accept) return got is "ok" or "server=ok client=ok" ? "PASS" : "FAIL";

        if (expected == BothOk) return got == "server=ok client=ok" ? "PASS" : "FAIL";

        if (expected == ServerReject)
        {
            // the server side is authoritative: it must reject the handshake
            if (got.StartsWith("server=ex:AuthenticationException")) return "PASS-DOCUMENTED-REJECT";
            if (got == "both-rejected") return "PASS-DOCUMENTED-REJECT";
            if (got.StartsWith("server=ex:IOException")) return "INCONCLUSIVE-EOF";
            return "SERVER-ACCEPTED";
        }

        // single-sided reject arm
        if (authFail) return "PASS-DOCUMENTED-REJECT";
        if (ioFail) return "PASS-DOCUMENTED-REJECT";
        if (got == "both-rejected") return "PASS-DOCUMENTED-REJECT";
        return "REJECT-OTHER";
    }

    // ---------------- arm bodies ----------------
    private static async Task<string> RawClientToServer(X509Certificate2 cert, byte[] raw)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task<string> serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient sock = await listener.AcceptTcpClientAsync();
                using NetworkStream ns = sock.GetStream();
                using var ssl = new SslStream(ns, leaveInnerStreamOpen: false);
                try
                {
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = cert,
                        ClientCertificateRequired = false,
                        RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    }).WaitAsync(TimeSpan.FromSeconds(6));
                    return "ok";
                }
                catch (Exception ex)
                {
                    return "ex:" + ex.GetType().Name;
                }
            }
            finally
            {
                listener.Stop();
            }
        });

        try
        {
            using var cli = new TcpClient();
            await cli.ConnectAsync(IPAddress.Loopback, port);
            NetworkStream ns = cli.GetStream();
            await ns.WriteAsync(raw);
            await ns.FlushAsync();
            await Task.Delay(1200);
            return await serverTask.WaitAsync(TimeSpan.FromSeconds(8));
        }
        catch (Exception ex)
        {
            return "harness:" + ex.GetType().Name;
        }
    }

    private static async Task<string> RawServerToClient(byte[] raw, X509Certificate2 cert)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient sock = await listener.AcceptTcpClientAsync();
                using NetworkStream ns = sock.GetStream();
                byte[] buf = new byte[8192];
                await ns.ReadAsync(buf);
                await ns.WriteAsync(raw);
                await ns.FlushAsync();
                await Task.Delay(1200);
            }
            finally
            {
                listener.Stop();
            }
        });

        try
        {
            using var cli = new TcpClient();
            await cli.ConnectAsync(IPAddress.Loopback, port);
            using var ssl = new SslStream(cli.GetStream(), leaveInnerStreamOpen: false);
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = (_, _, _, _) => true,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            }).WaitAsync(TimeSpan.FromSeconds(6));
            return "ok";
        }
        catch (Exception ex)
        {
            return "ex:" + ex.GetType().Name;
        }
        finally
        {
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }
    }

    private static async Task<string> PairHandshake(
        X509Certificate2 serverCert, X509Certificate2 clientCert,
        bool requireClientCert,
        RemoteCertificateValidationCallback serverCb,
        RemoteCertificateValidationCallback clientCb,
        bool clientSends)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task<string> serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient sock = await listener.AcceptTcpClientAsync();
                using NetworkStream ns = sock.GetStream();
                using var ssl = new SslStream(ns, leaveInnerStreamOpen: false);
                try
                {
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        ClientCertificateRequired = requireClientCert,
                        RemoteCertificateValidationCallback = serverCb,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    }).WaitAsync(TimeSpan.FromSeconds(6));
                    return "ok";
                }
                catch (Exception ex)
                {
                    return "ex:" + ex.GetType().Name;
                }
            }
            finally
            {
                listener.Stop();
            }
        });

        string clientResult;
        try
        {
            using var cli = new TcpClient();
            await cli.ConnectAsync(IPAddress.Loopback, port);
            using var ssl = new SslStream(cli.GetStream(), leaveInnerStreamOpen: false);
            var opts = new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                RemoteCertificateValidationCallback = clientCb,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            };
            if (clientSends)
            {
                opts.ClientCertificates = new X509CertificateCollection { clientCert };
            }
            try
            {
                await ssl.AuthenticateAsClientAsync(opts).WaitAsync(TimeSpan.FromSeconds(6));
                clientResult = "ok";
                await ssl.WriteAsync(new byte[] { 1, 2, 3 });
            }
            catch (Exception ex)
            {
                clientResult = "ex:" + ex.GetType().Name;
            }

            // Hold the socket open briefly so the server-side verdict is its own
            // (certificate-required alert), not a client-side EOF.
            await Task.Delay(700).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            clientResult = "harness:" + ex.GetType().Name;
        }

        string srv;
        try { srv = await serverTask.WaitAsync(TimeSpan.FromSeconds(8)); }
        catch (Exception ex) { srv = "harness:" + ex.GetType().Name; }

        // normalise a single-sided result into the arm vocabulary
        if (srv == "ok" && clientResult == "ok") return "server=ok client=ok";
        if (srv == "ok" || clientResult == "ok") return $"server={srv} client={clientResult}";
        return "both-rejected";
    }

    private static async Task<string> ClientAuth(
        X509Certificate2 serverCert, string targetHost,
        X509Certificate2? trustAnchor,
        bool? callbackResult,
        Action<SslPolicyErrors>? observe = null)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient sock = await listener.AcceptTcpClientAsync();
                using NetworkStream ns = sock.GetStream();
                using var ssl = new SslStream(ns, leaveInnerStreamOpen: false);
                try
                {
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = serverCert,
                        RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    }).WaitAsync(TimeSpan.FromSeconds(6));
                    byte[] b = new byte[8];
                    await ssl.ReadAsync(b);
                }
                catch { }
            }
            finally
            {
                listener.Stop();
            }
        });

        try
        {
            using var cli = new TcpClient();
            await cli.ConnectAsync(IPAddress.Loopback, port);
            using var ssl = new SslStream(cli.GetStream(), leaveInnerStreamOpen: false);
            var opts = new SslClientAuthenticationOptions
            {
                TargetHost = targetHost,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            };
            if (callbackResult.HasValue || observe is not null)
            {
                bool ret = callbackResult ?? true;
                opts.RemoteCertificateValidationCallback = (_, _, _, e) =>
                {
                    observe?.Invoke(e);
                    return ret;
                };
            }
            if (trustAnchor is not null)
            {
                var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust };
                policy.CustomTrustStore.Add(trustAnchor);
                opts.CertificateChainPolicy = policy;
            }
            try
            {
                await ssl.AuthenticateAsClientAsync(opts).WaitAsync(TimeSpan.FromSeconds(6));
                return "ok";
            }
            catch (Exception ex)
            {
                return "ex:" + ex.GetType().Name;
            }
            finally
            {
                await Task.Delay(600);
                try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            }
        }
        catch (Exception ex)
        {
            return "harness:" + ex.GetType().Name;
        }
    }


    // Capture a genuine ClientHello from a real SslStream client, then replay it to a
    // real SslStream server in one write followed by a zero-length handshake record.
    private static async Task<string> ServerLeftoverZeroRecord(X509Certificate2 cert)
    {
        byte[] hello = Array.Empty<byte>();
        var cap = new TcpListener(IPAddress.Loopback, 0);
        cap.Start();
        int capPort = ((IPEndPoint)cap.LocalEndpoint).Port;
        Task capTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient s = await cap.AcceptTcpClientAsync();
                using NetworkStream ns = s.GetStream();
                byte[] buf = new byte[4096];
                int n = await ns.ReadAsync(buf);
                if (n > 0) hello = buf.AsSpan(0, n).ToArray();
                await Task.Delay(200);
            }
            catch { }
            finally { cap.Stop(); }
        });
        try
        {
            using var c = new TcpClient();
            await c.ConnectAsync(IPAddress.Loopback, capPort);
            using var ssl = new SslStream(c.GetStream(), leaveInnerStreamOpen: false);
            try
            {
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    RemoteCertificateValidationCallback = (_, _, _, _) => true,
                    EnabledSslProtocols = SslProtocols.Tls12,
                }).WaitAsync(TimeSpan.FromSeconds(2));
            }
            catch { }
        }
        catch { }
        try { await capTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
        Console.WriteLine($"HELLO captured={hello.Length}");

        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task<string> serverTask = Task.Run(async () =>
        {
            try
            {
                using TcpClient sock = await listener.AcceptTcpClientAsync();
                using NetworkStream ns = sock.GetStream();
                using var ssl = new SslStream(ns, leaveInnerStreamOpen: false);
                try
                {
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = cert,
                        RemoteCertificateValidationCallback = (_, _, _, _) => true,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    }).WaitAsync(TimeSpan.FromSeconds(6));
                    return "ok";
                }
                catch (Exception ex)
                {
                    return "ex:" + ex.GetType().Name;
                }
            }
            finally { listener.Stop(); }
        });

        try
        {
            using var cli = new TcpClient();
            await cli.ConnectAsync(IPAddress.Loopback, port);
            NetworkStream ns = cli.GetStream();
            byte[] payload = new byte[hello.Length + 5];
            hello.CopyTo(payload, 0);
            Hex("1603030000").CopyTo(payload, hello.Length);
            await ns.WriteAsync(payload);
            await ns.FlushAsync();
            await Task.Delay(1500);
            return await serverTask.WaitAsync(TimeSpan.FromSeconds(8));
        }
        catch (Exception ex)
        {
            return "harness:" + ex.GetType().Name;
        }
    }

    // ---------------- helpers ----------------
    private static string DetectEngine()
    {
        FieldInfo? f = typeof(SslStream).GetField("_tlsSession", BindingFlags.NonPublic | BindingFlags.Instance);
        return f is null ? "tlsSession_field=absent" : "tlsSession_field=present";
    }

    private static X509Certificate2 MakeCert(string cn)
    {
        ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        s_keys.Add(ecdsa);
        var req = new CertificateRequest("CN=" + cn, ecdsa, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(cn);
        req.CertificateExtensions.Add(san.Build());
        X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        if (!cert.HasPrivateKey)
        {
            cert = cert.CopyWithPrivateKey(ecdsa);
        }
        return cert;
    }

    private static byte[] Hex(string s)
    {
        byte[] b = new byte[s.Length / 2];
        for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
        return b;
    }
}
