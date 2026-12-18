// V4-H025 inert synthetic LDAP referral laboratory.
// No network, no external target, no real credentials, no customer data.
// Loopback-only: a synthetic primary LDAP listener (A) returns a search
// continuation reference; a synthetic second listener (B) records whatever
// the stock System.DirectoryServices.Protocols client does when it follows.
using System.Collections.Concurrent;
using System.Diagnostics;
using System.DirectoryServices.Protocols;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace V4H025LdapRef;

internal static class Program
{
    internal const string SyntheticDn = "CN=v4h025-synthetic-svc,DC=example,DC=com";
    private const string SyntheticPassword = "V4H025-synthetic-password-29c1f7";
    internal const string ReferralBaseDn = "dc=example,dc=com";
    private const string PfxPassword = "v4h025-lab";
    internal static readonly byte[] SyntheticPasswordBytes = Encoding.UTF8.GetBytes(SyntheticPassword);

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public static int Main(string[] args)
    {
        try
        {
            if (args.Length >= 2 && args[0] == "gencerts")
            {
                GenCerts(args[1]);
                return 0;
            }
            if (args.Length >= 2 && args[0] == "summarize")
            {
                return Summarize(args[1]);
            }
            if (args.Length >= 2 && args[0] == "serve")
            {
                return Serve(args);
            }
            if (args.Length >= 3 && args[0] == "run")
            {
                return Run(args[1], args[2], args);
            }
            Console.Error.WriteLine("usage: gencerts <dir> | run <arm> <out.json> [--certdir d] [--trusted-dir d] | summarize <dir>");
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("FATAL " + ex);
            return 1;
        }
    }

    private static string Sha256Hex(byte[] data) => Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static string Sha256File(string path)
    {
        using FileStream fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    private static string? GetOpt(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i] == name) return args[i + 1];
        }
        return null;
    }

    // ---------------------------------------------------------------- certs

    private static void GenCerts(string dir)
    {
        Directory.CreateDirectory(dir);
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using RSA rootRsa = RSA.Create(2048);
        var rootReq = new CertificateRequest("CN=V4H025 Synthetic Lab Root", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using X509Certificate2 root = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

        using RSA leafRsa = RSA.Create(2048);
        var leafReq = new CertificateRequest("CN=127.0.0.1", leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        san.AddDnsName("localhost");
        leafReq.CertificateExtensions.Add(san.Build());
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using X509Certificate2 leaf = leafReq.Create(root, now.AddDays(-1), now.AddDays(30), serial);
        using X509Certificate2 leafWithKey = leaf.CopyWithPrivateKey(leafRsa);

        File.WriteAllBytes(Path.Combine(dir, "root.cer"), root.Export(X509ContentType.Cert));
        File.WriteAllText(Path.Combine(dir, "root.pem"), root.ExportCertificatePem());
        File.WriteAllBytes(Path.Combine(dir, "leaf.cer"), leaf.Export(X509ContentType.Cert));
        File.WriteAllBytes(Path.Combine(dir, "server.pfx"), leafWithKey.Export(X509ContentType.Pfx, PfxPassword));

        var info = new Dictionary<string, object?>
        {
            ["rootSubject"] = root.Subject,
            ["rootThumbprint"] = root.Thumbprint,
            ["leafSubject"] = leafWithKey.Subject,
            ["leafThumbprint"] = leafWithKey.Thumbprint,
            ["leafSan"] = "IP:127.0.0.1,DNS:localhost",
            ["rootNotAfterUtc"] = root.NotAfter.ToUniversalTime().ToString("o"),
            ["leafNotAfterUtc"] = leafWithKey.NotAfter.ToUniversalTime().ToString("o"),
        };
        File.WriteAllText(Path.Combine(dir, "gen.json"), JsonSerializer.Serialize(info, JsonOpts));
        Console.WriteLine("GENCERTS root=" + root.Thumbprint + " leaf=" + leafWithKey.Thumbprint);
    }

    // ---------------------------------------------------------------- arm runner

    private static int Run(string arm, string outPath, string[] args)
    {
        string? certDir = GetOpt(args, "--certdir");
        string? trustedDir = GetOpt(args, "--trusted-dir");
        bool tlsPrimary = arm.StartsWith("tls", StringComparison.Ordinal);
        bool none = arm.EndsWith("-none", StringComparison.Ordinal);
        bool noReferral = arm == "noref";
        bool ref10 = arm.EndsWith("-ref10", StringComparison.Ordinal);
        bool refLdaps = arm.Contains("-refldaps", StringComparison.Ordinal);

        X509Certificate2? serverCert = null;
        if (tlsPrimary || refLdaps)
        {
            if (certDir == null) throw new ArgumentException("--certdir is required for tls arms");
            serverCert = new X509Certificate2(Path.Combine(certDir, "server.pfx"), PfxPassword, X509KeyStorageFlags.Exportable);
        }

        var events = new ConcurrentQueue<Dictionary<string, object?>>();
        using MiniLdapServer serverB = new MiniLdapServer(isPrimary: false, tls: refLdaps, cert: refLdaps ? serverCert : null, events: events, referralPort: 0, returnReference: false, referralResult: false, referralLdaps: false);
        using MiniLdapServer serverA = new MiniLdapServer(isPrimary: true, tls: tlsPrimary, cert: tlsPrimary ? serverCert : null, events: events, referralPort: serverB.Port, returnReference: !noReferral, referralResult: ref10, referralLdaps: refLdaps);

        Dictionary<string, object?> client;
        Task<Dictionary<string, object?>> clientTask = Task.Run(() => RunClient(tlsPrimary, none, trustedDir, serverA.Port, arm, ref10, !noReferral, refLdaps));
        if (clientTask.Wait(TimeSpan.FromSeconds(12)))
        {
            client = clientTask.Result;
        }
        else
        {
            client = new Dictionary<string, object?>
            {
                ["arm"] = arm,
                ["requestedTlsPrimary"] = tlsPrimary,
                ["requestedReferralChasingNone"] = none,
                ["primaryReturnsReferral"] = !noReferral,
                ["primaryReturnsReferralResultCode"] = ref10,
                ["referralTargetLdaps"] = refLdaps,
                ["searchOutcome"] = "timeout-after-12s",
            };
        }
        client["serverAPort"] = serverA.Port;
        client["serverBPort"] = serverB.Port;
        client["clientOperationCompleted"] = clientTask.IsCompleted;

        Thread.Sleep(700);
        List<Dictionary<string, object?>> allEvents = events.ToList();

        List<Dictionary<string, object?>> EventsFor(string role, string? kind = null) =>
            allEvents.Where(e => (string?)e["role"] == role && (kind == null || (string?)e["event"] == kind)).ToList();

        List<Dictionary<string, object?>> bBinds = EventsFor("B", "bind");
        bool bAnyPasswordBytes = bBinds.Any(e => ((int?)e["passwordLength"] ?? 0) > 0);
        bool bSyntheticCredential = bBinds.Any(e =>
            (bool?)e["dnMatches"] == true && (bool?)e["passwordMatches"] == true && ((int?)e["passwordLength"] ?? 0) > 0);

        var summary = new Dictionary<string, object?>
        {
            ["syntheticDn"] = SyntheticDn,
            ["syntheticPasswordSha256"] = Sha256Hex(SyntheticPasswordBytes),
            ["aAcceptedConnection"] = EventsFor("A", "accept").Count > 0,
            ["aReceivedBind"] = EventsFor("A", "bind").Count > 0,
            ["aReceivedSyntheticCredential"] = EventsFor("A", "bind").Any(e => (bool?)e["passwordMatches"] == true && (bool?)e["dnMatches"] == true),
            ["aSearchRequests"] = EventsFor("A", "search").Count,
            ["bAcceptedConnection"] = EventsFor("B", "accept").Count > 0,
            ["bBindRequests"] = bBinds.Count,
            ["bReceivedSyntheticDn"] = bBinds.Any(e => (bool?)e["dnMatches"] == true),
            ["bReceivedSyntheticCredential"] = bSyntheticCredential,
            ["bReceivedAnyPasswordBytes"] = bAnyPasswordBytes,
            ["bSearchRequests"] = EventsFor("B", "search").Count,
            ["bEntryReturnedToClient"] = client.TryGetValue("entryDns", out object? ed) && ed is string[] arr && arr.Any(s => s.Contains("from-B", StringComparison.Ordinal)),
        };

        Assembly sdpAsm = typeof(LdapConnection).Assembly;
        var environment = new Dictionary<string, object?>
        {
            ["utc"] = DateTime.UtcNow.ToString("o"),
            ["framework"] = RuntimeInformation.FrameworkDescription,
            ["osDescription"] = RuntimeInformation.OSDescription,
            ["osArchitecture"] = RuntimeInformation.OSArchitecture.ToString(),
            ["processArchitecture"] = RuntimeInformation.ProcessArchitecture.ToString(),
            ["runtimeVersion"] = Environment.Version.ToString(),
            ["sdpAssemblyFullName"] = sdpAsm.FullName,
            ["sdpAssemblyLocation"] = sdpAsm.Location,
            ["sdpAssemblyFileVersion"] = FileVersionInfo.GetVersionInfo(sdpAsm.Location).FileVersion,
            ["sdpAssemblySha256"] = sdpAsm.Location.Length > 0 && File.Exists(sdpAsm.Location) ? Sha256File(sdpAsm.Location) : null,
        };

        var result = new Dictionary<string, object?>
        {
            ["arm"] = arm,
            ["environment"] = environment,
            ["client"] = client,
            ["summary"] = summary,
            ["events"] = allEvents,
        };

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        File.WriteAllText(outPath, JsonSerializer.Serialize(result, JsonOpts));

        string entriesText = client.TryGetValue("entriesCount", out object? ec) ? Convert.ToString(ec) ?? "n/a" : "n/a";
        string refsText = client.TryGetValue("referencesCount", out object? rc) ? Convert.ToString(rc) ?? "n/a" : "n/a";
        string bindText = client.TryGetValue("bindOutcome", out object? bo) ? Convert.ToString(bo) ?? "n/a" : "n/a";
        string searchText = client.TryGetValue("searchOutcome", out object? so) ? Convert.ToString(so) ?? "n/a" : "n/a";
        Console.WriteLine("ARM arm=" + arm + " framework=" + Convert.ToString(environment["framework"]) + " bAccepted=" + Convert.ToString(summary["bAcceptedConnection"]) + " bBindRequests=" + Convert.ToString(summary["bBindRequests"]) + " bReceivedSyntheticCredential=" + Convert.ToString(summary["bReceivedSyntheticCredential"]) + " bReceivedAnyPasswordBytes=" + Convert.ToString(summary["bReceivedAnyPasswordBytes"]) + " bReceivedSyntheticDn=" + Convert.ToString(summary["bReceivedSyntheticDn"]) + " bSearchRequests=" + Convert.ToString(summary["bSearchRequests"]) + " entries=" + entriesText + " refs=" + refsText + " bind=" + bindText + " search=" + searchText);
        return 0;
    }

    private static Dictionary<string, object?> RunClient(bool tlsPrimary, bool none, string? trustedDir, int portA, string arm, bool ref10, bool returnsReferral, bool refLdaps)
    {
        var client = new Dictionary<string, object?>
        {
            ["arm"] = arm,
            ["requestedTlsPrimary"] = tlsPrimary,
            ["requestedReferralChasingNone"] = none,
            ["primaryReturnsReferral"] = returnsReferral,
            ["primaryReturnsReferralResultCode"] = ref10,
            ["referralTargetLdaps"] = refLdaps,
        };
        try
        {
            var identifier = new LdapDirectoryIdentifier("127.0.0.1", portA, false, false);
            using var conn = new LdapConnection(identifier, new NetworkCredential(SyntheticDn, SyntheticPassword), AuthType.Basic);
            conn.Timeout = TimeSpan.FromSeconds(12);
            conn.SessionOptions.ProtocolVersion = 3;
            client["referralChasingDefault"] = conn.SessionOptions.ReferralChasing.ToString();
            if (tlsPrimary || refLdaps)
            {
                if (trustedDir != null)
                {
                    conn.SessionOptions.TrustedCertificatesDirectory = trustedDir;
                    conn.SessionOptions.StartNewTlsSessionContext();
                }
            }
            if (tlsPrimary)
            {
                conn.SessionOptions.SecureSocketLayer = true;
            }
            if (none)
            {
                conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            }
            client["referralChasingEffective"] = conn.SessionOptions.ReferralChasing.ToString();

            if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] client starting bind on port " + portA);
            try
            {
                conn.Bind();
                client["bindOutcome"] = "success";
            }
            catch (Exception ex)
            {
                client["bindOutcome"] = "exception";
                client["bindError"] = ex.GetType().Name + ": " + ex.Message;
            }

            if ((string?)client["bindOutcome"] == "success")
            {
                try
                {
                    if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] client starting search");
                    var req = new SearchRequest("dc=example,dc=com", "(objectClass=*)", SearchScope.Subtree, "cn");
                    var resp = (SearchResponse)conn.SendRequest(req);
                    if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] client search returned " + resp.ResultCode);
                    client["searchOutcome"] = "response";
                    client["searchResultCode"] = resp.ResultCode.ToString();
                    client["entriesCount"] = resp.Entries.Count;
                    client["entryDns"] = resp.Entries.Cast<SearchResultEntry>().Select(e => e.DistinguishedName).ToArray();
                    client["referencesCount"] = resp.References.Count;
                    client["references"] = resp.References.Cast<SearchResultReference>().SelectMany(r => r.Reference).Select(u => u.ToString()).ToArray();
                    client["responseReferral"] = resp.Referral is null ? Array.Empty<string>() : resp.Referral.Select(u => u.ToString()).ToArray();
                }
                catch (Exception ex)
                {
                    client["searchOutcome"] = "exception";
                    client["searchError"] = ex.GetType().Name + ": " + ex.Message;
                }
            }
        }
        catch (Exception ex)
        {
            client["fatal"] = ex.GetType().Name + ": " + ex.Message;
        }
        return client;
    }

    // ---------------------------------------------------------------- serve (for cross-client checks)

    private static int Serve(string[] args)
    {
        bool tls = args[1] == "tls";
        int seconds = args.Length >= 3 ? int.Parse(args[2]) : 45;
        var events = new ConcurrentQueue<Dictionary<string, object?>>();
        bool ref10 = args.Length >= 4 && args[3] == "ref10";
        using MiniLdapServer serverB = new MiniLdapServer(false, false, null, events, 0, false, false, false);
        using MiniLdapServer serverA = new MiniLdapServer(true, tls, null, events, serverB.Port, true, ref10, false);
        Console.WriteLine($"SERVE a={serverA.Port} b={serverB.Port}");
        Console.Out.Flush();
        Thread.Sleep(seconds * 1000);
        foreach (var e in events) Console.WriteLine(JsonSerializer.Serialize(e));
        return 0;
    }

    // ---------------------------------------------------------------- summarize

    private static int Summarize(string dir)
    {
        if (!Directory.Exists(dir))
        {
            Console.WriteLine("SUMMARIZE_NO_DIR " + dir);
            return 1;
        }
        foreach (string path in Directory.GetFiles(dir, "*.json").OrderBy(p => p, StringComparer.Ordinal))
        {
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(path));
            JsonElement root = doc.RootElement;
            JsonElement env = root.GetProperty("environment");
            JsonElement cl = root.GetProperty("client");
            JsonElement sum = root.GetProperty("summary");
            static string S(JsonElement e, string name)
            {
                if (e.TryGetProperty(name, out JsonElement v))
                {
                    return v.ValueKind == JsonValueKind.Null ? "null" : v.ToString();
                }
                return "n/a";
            }
            Console.WriteLine(
                $"SUMMARY file={Path.GetFileName(path)} sha256={Sha256File(path)} os={S(env, "osDescription")} framework={S(env, "framework")} arm={S(root, "arm")} " +
                $"chasingDefault={S(cl, "referralChasingDefault")} chasingEffective={S(cl, "referralChasingEffective")} bind={S(cl, "bindOutcome")} search={S(cl, "searchOutcome")} " +
                $"entries={S(cl, "entriesCount")} refs={S(cl, "referencesCount")} aCred={S(sum, "aReceivedSyntheticCredential")} " +
                $"bAccepted={S(sum, "bAcceptedConnection")} bBinds={S(sum, "bBindRequests")} bCred={S(sum, "bReceivedSyntheticCredential")} bAnyPassword={S(sum, "bReceivedAnyPasswordBytes")} bDn={S(sum, "bReceivedSyntheticDn")} bSearches={S(sum, "bSearchRequests")} bEntryToClient={S(sum, "bEntryReturnedToClient")} " +
                $"sdpFileVersion={S(env, "sdpAssemblyFileVersion")} sdpSha256={S(env, "sdpAssemblySha256")}");
        }
        return 0;
    }
}

// ---------------------------------------------------------------- minimal loopback LDAP server

internal sealed class MiniLdapServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly bool _isPrimary;
    private readonly bool _tls;
    private readonly X509Certificate2? _cert;
    private readonly ConcurrentQueue<Dictionary<string, object?>> _events;
    private readonly int _referralPort;
    private readonly bool _returnReference;
    private readonly bool _referralResult;
    private readonly bool _referralLdaps;

    public int Port { get; }

    public MiniLdapServer(bool isPrimary, bool tls, X509Certificate2? cert, ConcurrentQueue<Dictionary<string, object?>> events, int referralPort, bool returnReference, bool referralResult, bool referralLdaps)
    {
        _isPrimary = isPrimary;
        _tls = tls;
        _cert = cert;
        _events = events;
        _referralPort = referralPort;
        _returnReference = returnReference;
        _referralResult = referralResult;
        _referralLdaps = referralLdaps;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = Task.Run(AcceptLoopAsync);
    }

    private string Role => _isPrimary ? "A" : "B";

    private void Record(string evt, Dictionary<string, object?>? fields = null)
    {
        var d = new Dictionary<string, object?> { ["role"] = Role, ["event"] = evt };
        if (fields != null)
        {
            foreach (KeyValuePair<string, object?> kv in fields) d[kv.Key] = kv.Value;
        }
        _events.Enqueue(d);
        if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1")
        {
            Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " " + evt + " " + (fields == null ? "" : string.Join(",", fields.Select(kv => kv.Key + "=" + Convert.ToString(kv.Value)))));
        }
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
            }
            catch
            {
                break;
            }
            _ = Task.Run(() => HandleClientAsync(client));
        }
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        try
        {
            Stream stream = client.GetStream();
            if (_tls)
            {
                var ssl = new SslStream(stream, leaveInnerStreamOpen: false);
                await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                {
                    ServerCertificate = _cert,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                }, _cts.Token).ConfigureAwait(false);
                stream = ssl;
            }

            Record("accept", new Dictionary<string, object?> { ["tls"] = _tls });

            while (!_cts.IsCancellationRequested)
            {
                if (!TryReadTlv(stream, out byte tag, out byte[] messageContent)) break;
                if (tag != 0x30)
                {
                    Record("unexpected-top-level-tag", new Dictionary<string, object?> { ["tag"] = (int)tag });
                    break;
                }

                int pos = 0;
                if (!TakeTlv(messageContent, ref pos, out byte idTag, out byte[] idValue) || idTag != 0x02) break;
                int messageId = DecodeInt(idValue);
                if (!TakeTlv(messageContent, ref pos, out byte opTag, out byte[] opContent)) break;
                if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " op=" + opTag.ToString("X2") + " id=" + messageId + " len=" + opContent.Length);

                switch (opTag)
                {
                    case 0x60: // BindRequest
                    {
                        ParseBind(opContent, out string dn, out byte[] password, out int authTag);
                        Record("bind", new Dictionary<string, object?>
                        {
                            ["messageId"] = messageId,
                            ["dn"] = dn,
                            ["dnMatches"] = dn == Program.SyntheticDn,
                            ["authTag"] = authTag,
                            ["bindKind"] = authTag == 0x80 ? "simple" : "other",
                            ["passwordLength"] = password.Length,
                            ["passwordSha256"] = password.Length > 0 ? Convert.ToHexString(SHA256.HashData(password)).ToLowerInvariant() : null,
                            ["passwordMatches"] = password.Length > 0 && CryptographicOperations.FixedTimeEquals(password, Program.SyntheticPasswordBytes),
                        });
                        bool rejectAnon = !_isPrimary && Environment.GetEnvironmentVariable("V4H025_B_REJECT_ANON") == "1" && dn.Length == 0 && password.Length == 0;
                        int bindRc = rejectAnon ? 49 : 0;
                        WriteAll(stream, Message(messageId, OpBindResponse(bindRc)));
                        if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent bind-response id=" + messageId + " rc=" + bindRc);
                        break;
                    }
                    case 0x63: // SearchRequest
                    {
                        ParseSearchStart(opContent, out string baseDn, out int scope);
                        bool sendReference = _isPrimary && _returnReference && _referralPort > 0;
                        Record("search", new Dictionary<string, object?>
                        {
                            ["messageId"] = messageId,
                            ["baseDn"] = baseDn,
                            ["scope"] = scope,
                            ["respondWith"] = sendReference ? "searchResultReference" : "searchResultEntry",
                        });
                        if (sendReference)
                        {
                            string url = $"{( _referralLdaps ? "ldaps" : "ldap")}://127.0.0.1:{_referralPort}/{Program.ReferralBaseDn}";
                            if (_referralResult)
                            {
                                WriteAll(stream, Message(messageId, OpResult(0x65, 10, url)));
                                if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent referral-result done id=" + messageId + " url=" + url);
                            }
                            else
                            {
                                WriteAll(stream, Message(messageId, OpSearchResultReference(url)));
                                string delayText = Environment.GetEnvironmentVariable("V4H025_A_DELAY_MS") ?? "0";
                                if (int.TryParse(delayText, out int delayMs) && delayMs > 0) Thread.Sleep(delayMs);
                                WriteAll(stream, Message(messageId, OpResult(0x65, 0)));
                                if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent reference+done id=" + messageId + " url=" + url);
                            }
                        }
                        else
                        {
                            string label = _isPrimary ? "from-A" : "from-B";
                            int respId = messageId;
                            string? bOverride = Environment.GetEnvironmentVariable("V4H025_B_MSGID");
                            if (!_isPrimary && bOverride != null && int.TryParse(bOverride, out int bi)) respId = bi;
                            if (Environment.GetEnvironmentVariable("V4H025_ENTRY") != "0")
                            {
                                WriteAll(stream, Message(respId, OpSearchResultEntry($"cn={label},{Program.ReferralBaseDn}", label)));
                            }
                            WriteAll(stream, Message(respId, OpResult(0x65, 0)));
                            if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent entry+done id=" + respId);
                        }
                        break;
                    }
                    case 0x42: // UnbindRequest
                        Record("unbind", new Dictionary<string, object?> { ["messageId"] = messageId });
                        return;
                    default:
                        Record("other-op", new Dictionary<string, object?> { ["messageId"] = messageId, ["tag"] = (int)opTag });
                        break;
                }
            }
        }
        catch (Exception ex)
        {
            Record("handler-error", new Dictionary<string, object?> { ["error"] = ex.GetType().Name + ": " + ex.Message });
        }
        finally
        {
            if (Environment.GetEnvironmentVariable("V4H025_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " connection handler finished");
            try { client.Dispose(); } catch { }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _listener.Stop(); } catch { }
        _cts.Dispose();
    }

    // ------------------------------------------------------------ BER helpers

    private static void WriteAll(Stream s, byte[] data)
    {
        s.Write(data, 0, data.Length);
        s.Flush();
    }

    private static bool TryReadTlv(Stream s, out byte tag, out byte[] value)
    {
        tag = 0;
        value = Array.Empty<byte>();
        int first = s.ReadByte();
        if (first < 0) return false;
        tag = (byte)first;
        int lenByte = s.ReadByte();
        if (lenByte < 0) return false;
        int len;
        if ((lenByte & 0x80) == 0)
        {
            len = lenByte;
        }
        else
        {
            int n = lenByte & 0x7F;
            if (n == 0 || n > 4) return false;
            len = 0;
            for (int i = 0; i < n; i++)
            {
                int b = s.ReadByte();
                if (b < 0) return false;
                len = (len << 8) | b;
            }
        }
        if (len < 0 || len > 16 * 1024 * 1024) return false;
        value = new byte[len];
        int off = 0;
        while (off < len)
        {
            int r = s.Read(value, off, len - off);
            if (r <= 0) return false;
            off += r;
        }
        return true;
    }

    private static bool TakeTlv(byte[] buf, ref int pos, out byte tag, out byte[] value)
    {
        tag = 0;
        value = Array.Empty<byte>();
        if (pos + 2 > buf.Length) return false;
        tag = buf[pos++];
        int lenByte = buf[pos++];
        int len;
        if ((lenByte & 0x80) == 0)
        {
            len = lenByte;
        }
        else
        {
            int n = lenByte & 0x7F;
            if (n == 0 || n > 4 || pos + n > buf.Length) return false;
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | buf[pos++];
        }
        if (len < 0 || pos + len > buf.Length) return false;
        value = new byte[len];
        Buffer.BlockCopy(buf, pos, value, 0, len);
        pos += len;
        return true;
    }

    private static int DecodeInt(byte[] bigEndian)
    {
        int v = 0;
        for (int i = 0; i < bigEndian.Length; i++) v = (v << 8) | bigEndian[i];
        return v;
    }

    private static void ParseBind(byte[] content, out string dn, out byte[] password, out int authTag)
    {
        dn = "";
        password = Array.Empty<byte>();
        authTag = 0;
        int p = 0;
        TakeTlv(content, ref p, out _, out _); // version
        if (TakeTlv(content, ref p, out _, out byte[] name)) dn = Encoding.UTF8.GetString(name);
        if (TakeTlv(content, ref p, out byte aTag, out byte[] aVal))
        {
            authTag = aTag;
            if (aTag == 0x80) password = aVal;
        }
    }

    private static void ParseSearchStart(byte[] content, out string baseDn, out int scope)
    {
        baseDn = "";
        scope = -1;
        int p = 0;
        if (TakeTlv(content, ref p, out _, out byte[] b)) baseDn = Encoding.UTF8.GetString(b);
        if (TakeTlv(content, ref p, out _, out byte[] s)) scope = DecodeInt(s);
    }

    private static byte[] Tlv(byte tag, byte[] content)
    {
        byte[] len = EncodeLength(content.Length);
        byte[] outp = new byte[1 + len.Length + content.Length];
        outp[0] = tag;
        Buffer.BlockCopy(len, 0, outp, 1, len.Length);
        Buffer.BlockCopy(content, 0, outp, 1 + len.Length, content.Length);
        return outp;
    }

    private static byte[] Tlv(byte tag, params byte[][] parts)
    {
        int total = 0;
        foreach (byte[] p in parts) total += p.Length;
        byte[] content = new byte[total];
        int off = 0;
        foreach (byte[] p in parts)
        {
            Buffer.BlockCopy(p, 0, content, off, p.Length);
            off += p.Length;
        }
        return Tlv(tag, content);
    }

    private static byte[] EncodeLength(int len)
    {
        if (len < 0x80) return new[] { (byte)len };
        var bytes = new List<byte>();
        int v = len;
        while (v > 0)
        {
            bytes.Insert(0, (byte)(v & 0xFF));
            v >>= 8;
        }
        bytes.Insert(0, (byte)(0x80 | bytes.Count));
        return bytes.ToArray();
    }

    private static byte[] Octet(string s) => Tlv(0x04, Encoding.UTF8.GetBytes(s));

    private static byte[] IntBytes(int value)
    {
        if (value == 0) return new byte[] { 0 };
        var bytes = new List<byte>();
        int v = value;
        while (v > 0)
        {
            bytes.Insert(0, (byte)(v & 0xFF));
            v >>= 8;
        }
        if ((bytes[0] & 0x80) != 0) bytes.Insert(0, 0);
        return bytes.ToArray();
    }

    private static byte[] Message(int messageId, byte[] protocolOp) =>
        Tlv(0x30, Tlv(0x02, IntBytes(messageId)), protocolOp);

    private static byte[] OpBindResponse(int resultCode) =>
        Tlv(0x61, Tlv(0x0A, new[] { (byte)resultCode }), Tlv(0x04, Array.Empty<byte>()), Tlv(0x04, Array.Empty<byte>()));

    private static byte[] OpResult(byte tag, int resultCode) =>
        Tlv(tag, Tlv(0x0A, new[] { (byte)resultCode }), Tlv(0x04, Array.Empty<byte>()), Tlv(0x04, Array.Empty<byte>()));

    private static byte[] OpResult(byte tag, int resultCode, string referralUrl) =>
        Tlv(tag, Tlv(0x0A, new[] { (byte)resultCode }), Tlv(0x04, Array.Empty<byte>()), Tlv(0x04, Array.Empty<byte>()), Tlv(0xA3, Octet(referralUrl)));

    private static byte[] OpSearchResultReference(string url) =>
        Tlv(0x73, Octet(url));

    private static byte[] OpSearchResultEntry(string dn, string cnValue)
    {
        byte[] attr = Tlv(0x30, Octet("cn"), Tlv(0x31, Octet(cnValue)));
        byte[] attrs = Tlv(0x30, attr);
        return Tlv(0x64, Octet(dn), attrs);
    }
}
