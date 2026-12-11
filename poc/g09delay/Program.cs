// H09 G (fresh) — inert delayed / post-handshake client-certificate validation probe, Windows leg.
// Every certificate is minted in process at run time; the only socket is 127.0.0.1 loopback.
// No external host, no secrets, no customer data, no artifact uploads, no persistence.
//
// Question: on Windows (and the same matrix on Linux as the cross-platform control), when the
// server asks for a client certificate AFTER the initial handshake
// (SslStream.NegotiateClientCertificateAsync — the API Kestrel ClientCertificateMode.DelayCertificate
// drives through TlsConnectionFeature.GetClientCertificateAsync):
//   - is the delayed certificate delivered to the managed RemoteCertificateValidationCallback,
//   - is a callback rejection honoured,
//   - is RemoteCertificate updated to the delayed certificate,
//   - and, the sharp arm: does a certificate that the OS store trusts but the app callback REJECTS
//     get accepted (callback bypass / fail-open) or rejected (guard holds)?
//
// Windows-specific harness rule (H09R6-5): Schannel cannot use ephemeral keys, so every certificate
// that carries a private key is exported and re-imported with UserKeySet|PersistKeySet|Exportable
// and added to CurrentUser\My for the duration of the run, then removed.
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace H09G;

internal static class Program
{
    private static readonly Oid ServerAuthOid = new("1.3.6.1.5.5.7.3.1", null);
    private static readonly Oid ClientAuthOid = new("1.3.6.1.5.5.7.3.2", null);
    private static readonly bool IsWindows = OperatingSystem.IsWindows();
    private static readonly List<X509Certificate2> s_persisted = new();

    private static X509Certificate2 s_rootA = null!;
    private static X509Certificate2 s_rootB = null!;
    private static X509Certificate2 s_srv = null!;
    private static X509Certificate2 s_cliA = null!; // chains to rootA (the accept leaf)
    private static X509Certificate2 s_cliB = null!; // chains to rootB (the reject leaf)

    private static int Main()
    {
        Console.WriteLine($"ENV os={Environment.OSVersion.VersionString} runtime={Environment.Version} " +
                          $"rid={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier} " +
                          $"legacy_switch={Environment.GetEnvironmentVariable("DOTNET_SYSTEM_NET_SECURITY_USELEGACYSSLSTREAMHANDSHAKE") ?? "(unset)"}");

        s_rootA = Persist(CreateCa("CN=H09G Root A accept"));
        s_rootB = Persist(CreateCa("CN=H09G Root B reject"));
        s_srv = Persist(CreateLeaf(s_rootA, "CN=localhost", new[] { ServerAuthOid }, "localhost"));
        s_cliA = Persist(CreateLeaf(s_rootA, "CN=h09g-client-accept", new[] { ClientAuthOid }, null));
        s_cliB = Persist(CreateLeaf(s_rootB, "CN=h09g-client-reject", new[] { ClientAuthOid }, null));

        try
        {
            // Control first: initial handshake with a required, trusted client certificate.
            RunArm("A1_INITIAL_REQUIRED_TRUSTED", SslProtocols.Tls12, requireCert: true, delayed: false,
                   clientCert: s_cliA, selectInitially: true, useCallback: true, accept: false);

            // Delayed negotiation: client withholds the certificate during the initial request.
            RunArm("A2_DELAY_TRUSTED_ACCEPT", SslProtocols.Tls12, requireCert: false, delayed: true,
                   clientCert: s_cliA, selectInitially: false, useCallback: true, accept: true);
            RunArm("A3_DELAY_UNTRUSTED_REJECT", SslProtocols.Tls12, requireCert: false, delayed: true,
                   clientCert: s_cliB, selectInitially: false, useCallback: true, accept: false);
            RunArm("A4_DELAY_NOCALLBACK_UNTRUSTED", SslProtocols.Tls12, requireCert: false, delayed: true,
                   clientCert: s_cliB, selectInitially: false, useCallback: false, accept: false);
            // Positive control: proves the delayed certificate is delivered and reaches the callback.
            RunArm("A5_DELAY_UNTRUSTED_ACCEPT_ALL", SslProtocols.Tls12, requireCert: false, delayed: true,
                   clientCert: s_cliB, selectInitially: false, useCallback: true, accept: true);
            // TLS 1.3 post-handshake authentication (PHA) face of the same API.
            RunArm("A6_DELAY_TRUSTED_TLS13", SslProtocols.Tls13, requireCert: false, delayed: true,
                   clientCert: s_cliA, selectInitially: false, useCallback: true, accept: true);
            RunArm("A7_DELAY_UNTRUSTED_REJECT_TLS13", SslProtocols.Tls13, requireCert: false, delayed: true,
                   clientCert: s_cliB, selectInitially: false, useCallback: true, accept: false);

            // THE SHARP ARM (Windows only): rootB is installed into CurrentUser\Root, so the OS trusts
            // leafB, but the application callback rejects it. A9 (no callback) must accept; A8 (callback
            // rejects) must reject. A8 failing open means the app validation callback is bypassed for a
            // post-handshake client certificate on this platform.
            if (IsWindows)
            {
                bool installed = InstallRoot(rootB: true);
                Console.WriteLine($"ARM_STORE rootB_installed={installed}");
                try
                {
                    RunArm("A9_TRUSTED_LEAF_NOCALLBACK_WIN", SslProtocols.Tls12, requireCert: false, delayed: true,
                           clientCert: s_cliB, selectInitially: false, useCallback: false, accept: false);
                    RunArm("A8_TRUSTED_LEAF_CALLBACK_REJECTS_WIN", SslProtocols.Tls12, requireCert: false, delayed: true,
                           clientCert: s_cliB, selectInitially: false, useCallback: true, accept: false);
                    RunArm("A10_TRUSTED_LEAF_CALLBACK_REJECTS_WIN_TLS13", SslProtocols.Tls13, requireCert: false, delayed: true,
                           clientCert: s_cliB, selectInitially: false, useCallback: true, accept: false);
                }
                finally
                {
                    bool removed = InstallRoot(rootB: false);
                    Console.WriteLine($"ARM_STORE rootB_removed={removed}");
                }
            }
            else
            {
                Console.WriteLine("ARM A8_TRUSTED_LEAF_CALLBACK_REJECTS_WIN proto=(skipped) srv[(skipped: Windows-only arm)] cli[(skipped)]");
                Console.WriteLine("ARM A9_TRUSTED_LEAF_NOCALLBACK_WIN proto=(skipped) srv[(skipped: Windows-only arm)] cli[(skipped)]");
                Console.WriteLine("ARM A10_TRUSTED_LEAF_CALLBACK_REJECTS_WIN_TLS13 proto=(skipped) srv[(skipped: Windows-only arm)] cli[(skipped)]");
            }
        }
        finally
        {
            Console.WriteLine($"CLEANUP persisted_certs_removed={CleanupPersisted()}");
        }

        Console.WriteLine("DONE");
        return 0;
    }

    private static void RunArm(string name, SslProtocols proto, bool requireCert, bool delayed,
                               X509Certificate2 clientCert, bool selectInitially, bool useCallback, bool accept)
    {
        string srv = "(not-run)";
        string cli = "(not-run)";
        int[] cbCount = new int[1];
        string[] cbLast = new string[] { "none" };
        bool[] allowSelect = new bool[] { selectInitially };
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        SslStreamCertificateContext ctx = SslStreamCertificateContext.Create(s_srv, additionalCertificates: null);

        Task serverTask = Task.Run(async () =>
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
                using TcpClient tcp = await listener.AcceptTcpClientAsync(cts.Token);
                using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
                var options = new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = ctx,
                    ClientCertificateRequired = requireCert,
                    AllowRenegotiation = true,
                    EnabledSslProtocols = proto,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                };
                if (useCallback)
                {
                    options.RemoteCertificateValidationCallback = (s, c, ch, e) =>
                    {
                        cbCount[0]++;
                        cbLast[0] = $"n={cbCount[0]} errors={e} presented={(c is null ? "none" : c.Subject)}";
                        if (c is null)
                        {
                            // Optional client certificate: absence is acceptable; only a presented
                            // certificate is judged (the app reads ClientCertificate and decides).
                            return true;
                        }
                        if (accept)
                        {
                            return true; // positive control: accept every presented certificate
                        }
                        return c.GetCertHashString(HashAlgorithmName.SHA256) ==
                               s_cliA.GetCertHashString(HashAlgorithmName.SHA256);
                    };
                }
                await ssl.AuthenticateAsServerAsync(options, cts.Token);
                srv = $"hs=ok req={requireCert}";
                srv += $" remote@hs={(ssl.RemoteCertificate is null ? "null" : ssl.RemoteCertificate.Subject)}";

                byte[] buf = new byte[2];
                int ping = await ssl.ReadAsync(buf, cts.Token);
                srv += $" ping={ping}";

                if (delayed)
                {
                    try
                    {
                        await ssl.NegotiateClientCertificateAsync(cts.Token);
                        srv += " neg=ok";
                    }
                    catch (Exception e)
                    {
                        srv += $" neg={Describe(e)}";
                    }
                    srv += $" remote@neg={(ssl.RemoteCertificate is null ? "null" : ssl.RemoteCertificate.Subject)}";
                }

                srv += $" cbcount={cbCount[0]} last[{cbLast[0]}]";
                try
                {
                    await ssl.WriteAsync(new byte[] { 0x53 }, cts.Token);
                    srv += " write=ok";
                }
                catch (Exception e)
                {
                    srv += $" write={Describe(e)}";
                }
            }
            catch (Exception e)
            {
                srv += $" hs/read={Describe(e)} cbcount={cbCount[0]} last[{cbLast[0]}]";
            }
        });

        Task clientTask = Task.Run(async () =>
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(25));
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, port, cts.Token);
                using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (s, c, ch, e) => true);
                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    EnabledSslProtocols = proto,
                    AllowRenegotiation = true,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    // Present in the collection so the stack advertises support, but the selection
                    // callback withholds it until the server asks the second time.
                    ClientCertificates = new X509CertificateCollection { clientCert },
                    LocalCertificateSelectionCallback = (s, h, l, r, i) =>
                        allowSelect[0] ? clientCert : null,
                };
                await ssl.AuthenticateAsClientAsync(options, cts.Token);
                cli = "hs=ok";
                allowSelect[0] = true; // step-up available from now on
                await ssl.WriteAsync(new byte[] { 0x43 }, cts.Token);
                cli += " ping=ok";
                byte[] buf = new byte[4];
                try
                {
                    int n = await ssl.ReadAsync(buf, cts.Token);
                    cli += $" read={n}";
                }
                catch (Exception e)
                {
                    cli += $" read={Describe(e)}";
                }
            }
            catch (Exception e)
            {
                cli += $" hs/write={Describe(e)}";
            }
        });

        try
        {
            Task.WaitAll(new[] { serverTask, clientTask }, TimeSpan.FromSeconds(40));
        }
        catch (Exception e)
        {
            srv += $" wait={e.GetType().Name}";
        }

        Console.WriteLine($"ARM {name} proto={proto} srv[{srv}] cli[{cli}]");
        try { listener.Stop(); } catch { }
    }

    private static string Describe(Exception e)
    {
        var parts = new List<string>();
        Exception? cur = e;
        int depth = 0;
        while (cur is not null && depth < 4)
        {
            string msg = cur.Message.Replace('\n', ' ').Replace('\r', ' ');
            if (msg.Length > 130)
            {
                msg = msg.Substring(0, 130);
            }
            parts.Add($"{cur.GetType().Name}<{msg}>");
            cur = cur.InnerException;
            depth++;
        }
        return string.Join("<<", parts);
    }

    /// <summary>Windows Schannel cannot use ephemeral keys (H09R6-5): persist every private key.</summary>
    private static X509Certificate2 Persist(X509Certificate2 cert)
    {
        if (!IsWindows || !cert.HasPrivateKey)
        {
            return cert;
        }

        byte[] pfx = cert.Export(X509ContentType.Pfx, "h09g");
        cert.Dispose();
        var persisted = new X509Certificate2(pfx, "h09g",
            X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable);
        using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadWrite);
            store.Add(persisted);
        }
        s_persisted.Add(persisted);
        return persisted;
    }

    private static int CleanupPersisted()
    {
        int removed = 0;
        using var store = new X509Store(StoreName.My, StoreLocation.CurrentUser);
        try
        {
            store.Open(OpenFlags.ReadWrite);
            foreach (X509Certificate2 cert in s_persisted)
            {
                try
                {
                    store.Remove(cert);
                    removed++;
                }
                catch
                {
                    // best effort on an ephemeral runner
                }
            }
        }
        catch
        {
            // store unavailable: nothing else to do
        }
        foreach (X509Certificate2 cert in s_persisted)
        {
            try { cert.Dispose(); } catch { }
        }
        return removed;
    }

    private static bool InstallRoot(bool rootB)
    {
        // rootB==true installs, false removes. Only the Windows sharp arm uses this.
        X509Certificate2 cert = rootB ? s_rootB : s_rootB;
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser);
        try
        {
            store.Open(OpenFlags.ReadWrite);
            if (rootB)
            {
                store.Add(cert);
            }
            else
            {
                store.Remove(cert);
            }
            return true;
        }
        catch (Exception e)
        {
            Console.WriteLine($"ARM_STORE_ERROR {Describe(e)}");
            return false;
        }
    }

    private static X509Certificate2 CreateCa(string subject)
    {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
    }

    private static X509Certificate2 CreateLeaf(X509Certificate2 issuer, string subject, Oid[] ekus, string? dns)
    {
        using RSA key = RSA.Create(2048);
        var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));

        var ekuCollection = new OidCollection();
        foreach (Oid oid in ekus)
        {
            ekuCollection.Add(oid);
        }
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(ekuCollection, false));

        if (dns is not null)
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(dns);
            request.CertificateExtensions.Add(san.Build());
        }

        using X509Certificate2 unsigned = request.Create(
            issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(20),
            RandomNumberGenerator.GetBytes(8));
        return unsigned.CopyWithPrivateKey(key);
    }
}
