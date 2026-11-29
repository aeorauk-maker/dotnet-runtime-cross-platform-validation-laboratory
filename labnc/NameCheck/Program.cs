// NameCheck — cross-platform TLS identity-validation observation harness.
//
// This program does not implement a validation decision of its own. It exercises the
// stock .NET client composition:
//    SslStream/SocketsHttpHandler -> CertificateValidation.BuildChainAndVerifyProperties
// with the documented X509ChainPolicy.CustomRootTrust anchor set (or the platform trust
// store when no root is given), and reports the decision as JSON.
//
// Modes
//   chain <root.pem> <intermediate.pem|-> <leaf.pem> <host> [host...]
//       X509Chain.Build + X509Certificate2.MatchesHostname for each host.
//   tls-custom <root.pem> <intermediate.pem|-> <leaf.pem> <key.pem> <host>
//       Loopback TLS server presenting <leaf>; stock SslStream client with a
//       CustomRootTrust policy, TargetHost=<host>, no RemoteCertificateValidationCallback.
//   tls-system <intermediate.pem|-> <leaf.pem> <key.pem> <host>
//       Same but the client uses the ambient platform trust store (no policy override).
//
// Exit codes: 0 = accepted, 1 = denied, 2 = harness error.
// Every run prints one JSON object (plus a RESULT= marker the caller can assert on).

using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Formats.Asn1;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

internal static class Program
{
    private const string Marker = "MARKER-INTEROP-ACCEPTED";
    private static int _port;

    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: NameCheck <chain|tls-custom|tls-system> ...");
            return 2;
        }

        try
        {
            return args[0] switch
            {
                "gen" => Gen(args),
                "chain" => Chain(args),
                "tls-custom" => Tls(args, customRoot: true),
                "tls-system" => Tls(args, customRoot: false),
                _ => Fail($"unknown mode {args[0]}"),
            };
        }
        catch (Exception e)
        {
            PrintException(e);
            Console.WriteLine("RESULT=harness_error");
            return 2;
        }
    }

    private static int Fail(string message)
    {
        Console.Error.WriteLine(message);
        Console.WriteLine($"RESULT=usage_error message={message}");
        return 2;
    }

    private static string Fx() => System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription;
    private static string Os() => System.Runtime.InteropServices.RuntimeInformation.OSDescription;
    private static string Arch() => System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture.ToString();

    private static string Sha256(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static string Json(params (string Key, object? Value)[] properties)
    {
        var d = new Dictionary<string, object?>();
        foreach ((string key, object? value) in properties)
        {
            d[key] = value;
        }

        return JsonSerializer.Serialize(d);
    }

    private static void PrintException(Exception e)
    {
        int depth = 0;
        for (Exception? cur = e; cur is not null && depth < 6; cur = cur.InnerException, depth++)
        {
            Console.WriteLine(Json(("mode", "exception"), ("depth", depth),
                ("type", cur.GetType().FullName), ("message", cur.Message)));
        }
    }

    private static X509Certificate2 Load(string path) => X509CertificateLoader.LoadCertificateFromFile(path);

    private static X509Certificate2 LoadWithKey(string certPem, string keyPem)
    {
        X509Certificate2 ephemeral = X509Certificate2.CreateFromPemFile(certPem, keyPem);
        return X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pkcs12), null);
    }

    private static X509ChainPolicy BuildPolicy(string rootPem, string? intermediatePem)
    {
        var policy = new X509ChainPolicy
        {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = X509RevocationMode.NoCheck,
            VerificationFlags = X509VerificationFlags.NoFlag,
        };
        policy.CustomTrustStore.Add(Load(rootPem));
        policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        if (intermediatePem is not null)
        {
            policy.ExtraStore.Add(Load(intermediatePem));
        }

        return policy;
    }

    private static string[] CnValues(X509Certificate2 cert) =>
        cert.SubjectName.EnumerateRelativeDistinguishedNames()
            .Where(r => r.GetSingleElementType()?.Value == "2.5.4.3" && !r.HasMultipleElements)
            .Select(r => r.GetSingleElementValue() ?? string.Empty)
            .ToArray();


    // ---- lab PKI generation (no key material is committed anywhere) ----
    private static readonly DateTimeOffset Nb = DateTimeOffset.UtcNow.AddMinutes(-5);
    private static readonly DateTimeOffset Na = DateTimeOffset.UtcNow.AddDays(30);

    private static byte[] Serial()
    {
        var b = new byte[8];
        RandomNumberGenerator.Fill(b);
        b[0] &= 0x7F;
        if (b[0] == 0) b[0] = 1;
        return b;
    }

    private static byte[] NameConstraints(bool permitted, string dns)
    {
        var w = new AsnWriter(AsnEncodingRules.DER);
        using (w.PushSequence())
        using (w.PushSequence(new Asn1Tag(TagClass.ContextSpecific, permitted ? 0 : 1)))
        using (w.PushSequence())
        {
            // GeneralName.dNSName is [2] IMPLICIT IA5String.
            w.WriteCharacterString(UniversalTagNumber.IA5String, dns, new Asn1Tag(TagClass.ContextSpecific, 2));
        }

        return w.Encode();
    }

    private static void CaExtensions(CertificateRequest req, int pathLen, string? permittedDns, string? excludedDns)
    {
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, pathLen, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        if (permittedDns is not null)
        {
            req.CertificateExtensions.Add(new X509Extension("2.5.29.30", NameConstraints(true, permittedDns), true));
        }

        if (excludedDns is not null)
        {
            req.CertificateExtensions.Add(new X509Extension("2.5.29.30", NameConstraints(false, excludedDns), true));
        }
    }

    private static void LeafExtensions(CertificateRequest req, string? sanDns, X509Certificate2 issuer)
    {
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        try
        {
            req.CertificateExtensions.Add(
                X509AuthorityKeyIdentifierExtension.CreateFromCertificate(issuer, true, false));
        }
        catch
        {
            // older API surface: AKI is optional for this lab
        }

        if (sanDns is not null)
        {
            var san = new SubjectAlternativeNameBuilder();
            san.AddDnsName(sanDns);
            req.CertificateExtensions.Add(san.Build());
        }
    }

    private static void Save(string dir, string name, X509Certificate2 cert, RSA key, bool derToo)
    {
        File.WriteAllText(Path.Combine(dir, name + ".pem"), cert.ExportCertificatePem());
        File.WriteAllText(Path.Combine(dir, name + ".key"), key.ExportPkcs8PrivateKeyPem());
        if (derToo)
        {
            File.WriteAllBytes(Path.Combine(dir, name + ".cer"), cert.Export(X509ContentType.Cert));
        }
    }

    private static int Gen(string[] args)
    {
        string dir = args.Length > 1 ? args[1] : "pki";
        Directory.CreateDirectory(Path.Combine(dir, "leaves"));

        var rootKey = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=Interop Lab Root 2026", rootKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        CaExtensions(rootReq, 1, null, null);
        X509Certificate2 root = rootReq.CreateSelfSigned(Nb, Na);

        var root2Key = RSA.Create(2048);
        var root2Req = new CertificateRequest("CN=Interop Lab Constrained Anchor", root2Key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        CaExtensions(root2Req, 1, "svc-a.lab.test", null);
        X509Certificate2 root2 = root2Req.CreateSelfSigned(Nb, Na);

        X509Certificate2 MakeCa(string cn, RSA key, X509Certificate2 issuer, string? permitted, string? excluded)
        {
            var req = new CertificateRequest("CN=" + cn, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            CaExtensions(req, 0, permitted, excluded);
            var gen = X509SignatureGenerator.CreateForRSA(
                (RSA)issuer.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1);
            return req.Create(issuer.SubjectName, gen, Nb, Na, Serial());
        }

        var caKey = RSA.Create(2048);
        X509Certificate2 ca = MakeCa("Interop Lab Constrained CA", caKey, root, "svc-a.lab.test", null);
        var exKey = RSA.Create(2048);
        X509Certificate2 exCa = MakeCa("Interop Lab Excluding CA", exKey, root, null, "svc-b.lab.test");
        var ca2Key = RSA.Create(2048);
        X509Certificate2 ca2 = MakeCa("Interop Lab Plain CA", ca2Key, root2, null, null);

        Save(dir, "root", root, rootKey, true);
        Save(dir, "root2", root2, root2Key, true);
        Save(dir, "ca", ca, caKey, true);
        Save(dir, "excluded-ca", exCa, exKey, false);
        Save(dir, "ca2", ca2, ca2Key, false);

        X509Certificate2 MakeLeaf(string name, X509Certificate2 issuer, RSA issuerKey, RSA key, string subject, string? san)
        {
            var req = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            LeafExtensions(req, san, issuer);
            var gen = X509SignatureGenerator.CreateForRSA(issuerKey, RSASignaturePadding.Pkcs1);
            return req.Create(issuer.SubjectName, gen, Nb, Na, Serial());
        }

        var leaves = new (string Name, X509Certificate2 Issuer, RSA IssuerKey, string Subject, string? San)[]
        {
            ("cn-outside", ca, caKey, "CN=svc-b.lab.test", null),
            ("san-outside", ca, caKey, "CN=svc-b.lab.test", "svc-b.lab.test"),
            ("san-inside", ca, caKey, "CN=svc-a.lab.test", "svc-a.lab.test"),
            ("cn-inside", ca, caKey, "CN=svc-a.lab.test", null),
            ("cn-outside-dot", ca, caKey, "CN=svc-b.lab.test.", null),
            ("cn-wildcard", ca, caKey, "CN=*.svc-b.lab.test", null),
            ("cn-ip", ca, caKey, "CN=198.51.100.7", null),
            ("cn-twocn", ca, caKey, "CN=svc-a.lab.test, CN=svc-b.lab.test", null),
            ("cn-idn", ca, caKey, "CN=xn--bcher-kva.svc-b.lab.test", null),
            ("cn-outside-excluded", exCa, exKey, "CN=svc-b.lab.test", null),
            ("cn-outside-anchor", ca2, ca2Key, "CN=svc-b.lab.test", null),
        };

        var manifest = new List<string>();
        foreach ((string name, X509Certificate2 issuer, RSA issuerKey, string subject, string? san) in leaves)
        {
            var key = RSA.Create(2048);
            X509Certificate2 cert = MakeLeaf(name, issuer, issuerKey, key, subject, san);
            Save(Path.Combine(dir, "leaves"), name, cert, key, false);
            manifest.Add(Json(("leaf", name), ("subject", cert.Subject), ("issuer", cert.Issuer),
                ("san", san), ("sha256", Sha256(cert.RawData))));
        }

        foreach (string line in manifest)
        {
            Console.WriteLine(line);
        }

        Console.WriteLine(Json(("mode", "gen"), ("dir", Path.GetFullPath(dir)),
            ("root_sha256", Sha256(root.RawData)), ("root2_sha256", Sha256(root2.RawData)),
            ("framework", Fx()), ("os", Os())));
        Console.WriteLine("RESULT=generated");
        return 0;
    }

    private static int Chain(string[] args)
    {
        if (args.Length < 5)
        {
            return Fail("usage: chain <root.pem> <intermediate.pem|-> <leaf.pem> <host> [host...]");
        }

        X509Certificate2 root = Load(args[1]);
        string? intermediate = args[2] == "-" ? null : args[2];
        X509Certificate2 leaf = Load(args[3]);
        string[] hosts = args.Skip(4).ToArray();

        using var chain = new X509Chain();
        chain.ChainPolicy = BuildPolicy(args[1], intermediate);
        bool built = chain.Build(leaf);
        string[] statuses = chain.ChainStatus.Select(s => s.Status.ToString()).ToArray();
        string[] subjects = chain.ChainElements.Cast<X509ChainElement>().Select(e => e.Certificate.Subject).ToArray();

        foreach (string host in hosts)
        {
            bool match = leaf.MatchesHostname(host);
            bool matchNoCn = false;
            try
            {
                matchNoCn = leaf.MatchesHostname(host, allowCommonName: false);
            }
            catch (Exception e)
            {
                Console.WriteLine(Json(("event", "matcher_error"), ("host", host), ("error", e.Message)));
            }

            Console.WriteLine(Json(
                ("mode", "chain"),
                ("host", host),
                ("root_sha256", Sha256(root.RawData)),
                ("leaf", Path.GetFileName(args[3])),
                ("leaf_sha256", Sha256(leaf.RawData)),
                ("subject", leaf.Subject),
                ("issuer", leaf.Issuer),
                ("cn_values", CnValues(leaf)),
                ("san_extension_instances", leaf.Extensions.Count(e => e.Oid?.Value == "2.5.29.17")),
                ("san_dns_names", SanDns(leaf)),
                ("name_info_dns", NameInfo(leaf)),
                ("chain_build", built),
                ("chain_status", statuses),
                ("chain_elements", chain.ChainElements.Count),
                ("chain_subjects", subjects),
                ("matches_hostname_allow_cn", match),
                ("matches_hostname_no_cn", matchNoCn),
                ("framework", Fx()),
                ("os", Os()),
                ("arch", Arch())));
        }

        Console.WriteLine("RESULT=chain_ran");
        return 0;
    }

    private static string[] SanDns(X509Certificate2 leaf)
    {
        try
        {
            var san = leaf.Extensions.FirstOrDefault(e => e.Oid?.Value == "2.5.29.17");
            if (san is null) return Array.Empty<string>();
            var parsed = new X509SubjectAlternativeNameExtension();
            parsed.CopyFrom(san);
            return parsed.EnumerateDnsNames().ToArray();
        }
        catch
        {
            return Array.Empty<string>();
        }
    }

    private static string? NameInfo(X509Certificate2 leaf)
    {
        try
        {
            return leaf.GetNameInfo(X509NameType.DnsName, forIssuer: false);
        }
        catch
        {
            return null;
        }
    }

    private static int Tls(string[] args, bool customRoot)
    {
        // tls-custom <root.pem> <intermediate.pem|-> <leaf.pem> <key.pem> <host>
        // tls-system <intermediate.pem|-> <leaf.pem> <key.pem> <host>
        int offset = customRoot ? 1 : 0;
        if (args.Length < 5 + offset)
        {
            return Fail(customRoot
                ? "usage: tls-custom <root.pem> <intermediate.pem|-> <leaf.pem> <key.pem> <host>"
                : "usage: tls-system <intermediate.pem|-> <leaf.pem> <key.pem> <host>");
        }

        string? rootPem = customRoot ? args[1] : null;
        string intermediate = args[1 + offset];
        string leafPem = args[2 + offset];
        string keyPem = args[3 + offset];
        string host = args[4 + offset];

        X509Certificate2 leaf = LoadWithKey(leafPem, keyPem);
        var extra = new X509Certificate2Collection();
        if (intermediate != "-")
        {
            extra.Add(Load(intermediate));
        }

        var ready = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        _port = ((IPEndPoint)listener.LocalEndpoint).Port;

        var serverTask = Task.Run(async () =>
        {
            string? sni = null;
            bool handshakeOk = false;
            bool requestOk = false;
            string? serverError = null;
            try
            {
                using TcpClient tcp = await listener.AcceptTcpClientAsync();
                tcp.ReceiveTimeout = 10000;
                using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificateContext = SslStreamCertificateContext.Create(leaf, extra, offline: true),
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    ClientCertificateRequired = false,
                });
                handshakeOk = true;
                sni = ssl.TargetHostName;
                string request = await ReadHeaders(ssl);
                requestOk = request.StartsWith("GET ", StringComparison.Ordinal);
                byte[] body = Encoding.UTF8.GetBytes(Marker);
                string head = "HTTP/1.1 200 OK\r\nContent-Length: " + body.Length +
                              "\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
                await ssl.WriteAsync(Encoding.ASCII.GetBytes(head));
                await ssl.WriteAsync(body);
                await ssl.FlushAsync();
            }
            catch (Exception e)
            {
                serverError = e.GetType().Name + ": " + e.Message;
            }
            finally
            {
                ready.TrySetResult(0);
            }

            return (sni, handshakeOk, requestOk, serverError);
        });

        using var client = new TcpClient();
        Exception? clientError = null;
        bool accepted = false;
        string? bodyText = null;

        var options = new SslClientAuthenticationOptions
        {
            TargetHost = host,
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        };
        if (rootPem is not null)
        {
            options.CertificateChainPolicy = BuildPolicy(rootPem, intermediate == "-" ? null : intermediate);
        }

        try
        {
            client.Connect(IPAddress.Loopback, _port);
            using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            ssl.AuthenticateAsClient(options);
            accepted = true;
            string request = "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n";
            ssl.Write(Encoding.ASCII.GetBytes(request));
            ssl.Flush();
            string response = ReadHeaders(ssl).GetAwaiter().GetResult();
            bodyText = response;
        }
        catch (Exception e)
        {
            clientError = e;
        }

        try
        {
            ready.Task.Wait(TimeSpan.FromSeconds(15));
        }
        catch
        {
            // server may still be blocked on accept when the client never connected
        }

        (string? sni, bool handshakeOk, bool requestOk, string? serverError) srv = (null, false, false, null);
        try
        {
            srv = serverTask.Wait(TimeSpan.FromSeconds(15)) ? serverTask.Result : srv;
        }
        catch
        {
            // ignore
        }

        // A chain-only status report for the same input (helps explain TLS denials).
        string[] chainStatus = Array.Empty<string>();
        bool chainBuilt = false;
        try
        {
            using var ch = new X509Chain();
            ch.ChainPolicy = rootPem is not null
                ? BuildPolicy(rootPem, intermediate == "-" ? null : intermediate)
                : new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck };
            if (rootPem is null)
            {
                ch.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
                if (intermediate != "-")
                {
                    ch.ChainPolicy.ExtraStore.Add(Load(intermediate));
                }
            }

            chainBuilt = ch.Build(Load(leafPem));
            chainStatus = ch.ChainStatus.Select(x => x.Status.ToString()).ToArray();
        }
        catch
        {
            // no status
        }

        if (clientError is not null)
        {
            PrintException(clientError);
        }

        Console.WriteLine(Json(
            ("mode", customRoot ? "tls-custom" : "tls-system"),
            ("host", host),
            ("port", _port),
            ("accepted", accepted),
            ("marker_ok", bodyText?.Contains(Marker, StringComparison.Ordinal) ?? false),
            ("server_handshake_ok", srv.handshakeOk),
            ("server_sni", srv.sni),
            ("server_received_request", srv.requestOk),
            ("server_error", srv.serverError),
            ("client_error", clientError is null ? null : clientError.GetType().Name + ": " + clientError.Message),
            ("chain_build", chainBuilt),
            ("chain_status", chainStatus),
            ("framework", Fx()),
            ("os", Os()),
            ("arch", Arch())));

        Console.WriteLine(accepted ? "RESULT=accepted" : "RESULT=denied");
        return accepted ? 0 : 1;
    }

    private static async Task<string> ReadHeaders(Stream stream)
    {
        var buffer = new byte[8192];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await stream.ReadAsync(buffer.AsMemory(total));
            if (read <= 0)
            {
                break;
            }

            total += read;
            if (Encoding.ASCII.GetString(buffer, 0, total).Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                break;
            }
        }

        return Encoding.ASCII.GetString(buffer, 0, total);
    }

}
