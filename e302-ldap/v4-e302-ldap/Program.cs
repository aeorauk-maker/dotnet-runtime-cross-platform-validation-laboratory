// V4-E302 inert synthetic LDAP referral laboratory.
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

namespace V4E302LdapUltra;

internal static class Program
{
    internal const string SyntheticDn = "CN=v4e302-synthetic-svc,DC=example,DC=com";
    internal const string SyntheticPassword = "V4E302-synthetic-password-5b7d2e9a";
    internal const string ReferralBaseDn = "dc=example,dc=com";
    internal const string RefHost = "ref-target.test";
    internal const string WrongHost = "wrong-target.test";
    internal const string RefIp = "127.0.0.2";
    private const string PfxPassword = "v4e302-lab";
    internal static readonly byte[] SyntheticPasswordBytes = Encoding.UTF8.GetBytes(SyntheticPassword);
    private static readonly List<LdapConnection> CallbackConnections = new();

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
            if (args.Length >= 1 && args[0] == "ntlmselftest")
            {
                Console.Write(Ntlm.SelfTest());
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
            if (args.Length >= 2 && args[0] == "reach")
            {
                return Reach(args);
            }
            if (args.Length >= 2 && args[0] == "protected")
            {
                return Protected(args);
            }
            Console.Error.WriteLine("usage: gencerts <dir> | ntlmselftest | run <arm> <out.json> [--certdir d] [--trusted-dir d] | reach <out.json> [options] | protected <out.json> [options] | summarize <dir>");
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
        var rootReq = new CertificateRequest("CN=V4E302 Synthetic Lab Root", rootRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        using X509Certificate2 root = rootReq.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));

        var leaves = new List<Dictionary<string, object?>>();

        void AddLeaf(string name, string subject, Action<SubjectAlternativeNameBuilder> configureSan, string sanText)
        {
            using RSA leafRsa = RSA.Create(2048);
            var leafReq = new CertificateRequest(subject, leafRsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
            var san = new SubjectAlternativeNameBuilder();
            configureSan(san);
            leafReq.CertificateExtensions.Add(san.Build());
            byte[] serial = RandomNumberGenerator.GetBytes(16);
            serial[0] &= 0x7F;
            using X509Certificate2 leaf = leafReq.Create(root, now.AddDays(-1), now.AddDays(30), serial);
            using X509Certificate2 leafWithKey = leaf.CopyWithPrivateKey(leafRsa);
            File.WriteAllBytes(Path.Combine(dir, name + ".cer"), leaf.Export(X509ContentType.Cert));
            File.WriteAllBytes(Path.Combine(dir, name + ".pfx"), leafWithKey.Export(X509ContentType.Pfx, PfxPassword));
            leaves.Add(new Dictionary<string, object?>
            {
                ["name"] = name,
                ["subject"] = leafWithKey.Subject,
                ["thumbprint"] = leafWithKey.Thumbprint,
                ["san"] = sanText,
                ["notAfterUtc"] = leafWithKey.NotAfter.ToUniversalTime().ToString("o"),
            });
            Console.WriteLine("GENCERT leaf=" + name + " subject=" + leafWithKey.Subject + " thumbprint=" + leafWithKey.Thumbprint + " san=" + sanText);
        }

        AddLeaf("server", "CN=localhost", san =>
        {
            san.AddIpAddress(IPAddress.Loopback);
            san.AddDnsName("localhost");
        }, "IP:127.0.0.1,DNS:localhost");

        AddLeaf("ref", "CN=ref-target.test", san => san.AddDnsName(RefHost), "DNS:" + RefHost);
        AddLeaf("wrong", "CN=wrong-target.test", san => san.AddDnsName(WrongHost), "DNS:" + WrongHost);
        AddLeaf("ip", "CN=127.0.0.2", san => san.AddIpAddress(IPAddress.Parse(RefIp)), "IP:" + RefIp);

        File.WriteAllBytes(Path.Combine(dir, "root.cer"), root.Export(X509ContentType.Cert));
        File.WriteAllText(Path.Combine(dir, "root.pem"), root.ExportCertificatePem());

        var info = new Dictionary<string, object?>
        {
            ["rootSubject"] = root.Subject,
            ["rootThumbprint"] = root.Thumbprint,
            ["rootNotAfterUtc"] = root.NotAfter.ToUniversalTime().ToString("o"),
            ["rootSha256"] = Sha256Hex(root.Export(X509ContentType.Cert)),
            ["leaves"] = leaves,
        };
        File.WriteAllText(Path.Combine(dir, "gen.json"), JsonSerializer.Serialize(info, JsonOpts));
        Console.WriteLine("GENCERTS root=" + root.Thumbprint);
    }

    // ---------------------------------------------------------------- arm runner

    private static int Run(string arm, string outPath, string[] args)
    {
        string? certDir = GetOpt(args, "--certdir");
        string? trustedDir = GetOpt(args, "--trusted-dir");
        ArmSpec spec = ArmSpec.Parse(arm);
        bool tlsPrimary = spec.TlsPrimary;
        bool none = spec.None;
        bool refLdaps = spec.RefLdaps;
        bool wrongCert = spec.WrongCert;
        bool hostRef = spec.ReferralHost == RefHost;
        string referralHost = spec.ReferralHost;
        bool replay = spec.Replay;
        bool useCallback = spec.CallbackMode != "none";
        string callbackMode = spec.CallbackMode;
        string bCertName = wrongCert ? "wrong" : hostRef ? "ref" : "server";
        IPAddress bBindAddress = spec.ReferralHost == RefIp ? IPAddress.Parse(RefIp) : IPAddress.Loopback;

        X509Certificate2? primaryCert = null;
        X509Certificate2? referralCert = null;
        if (tlsPrimary || refLdaps)
        {
            if (certDir == null) throw new ArgumentException("--certdir is required for tls arms");
            primaryCert = tlsPrimary ? new X509Certificate2(Path.Combine(certDir, "server.pfx"), PfxPassword, X509KeyStorageFlags.Exportable) : null;
            referralCert = refLdaps ? new X509Certificate2(Path.Combine(certDir, bCertName + ".pfx"), PfxPassword, X509KeyStorageFlags.Exportable) : null;
        }

        var events = new ConcurrentQueue<Dictionary<string, object?>>();
        using MiniLdapServer serverB = new MiniLdapServer(
            isPrimary: false, tls: refLdaps, cert: referralCert, events: events,
            referralPort: 0, returnReference: false, referralResult: false, referralLdaps: false,
            referralHost: "127.0.0.1", listenPort: 0, bindAddress: bBindAddress,
            requireSyntheticBind: false, serveProtected: false,
            expectedNtlmUser: spec.NtlmUser, expectedNtlmPassword: SyntheticPassword);
        using MiniLdapServer? serverC = spec.Relay ? new MiniLdapServer(
            isPrimary: true, tls: false, cert: null, events: events,
            referralPort: 0, returnReference: false, referralResult: false, referralLdaps: false,
            referralHost: "127.0.0.1", listenPort: 0, bindAddress: IPAddress.Loopback,
            requireSyntheticBind: false, serveProtected: true,
            expectedNtlmUser: spec.NtlmUser, expectedNtlmPassword: SyntheticPassword,
            roleName: "C") : null;
        if (serverC != null) serverB.SetRelayTarget("127.0.0.1", serverC.Port);
        using MiniLdapServer serverA = new MiniLdapServer(
            isPrimary: true, tls: tlsPrimary, cert: primaryCert, events: events,
            referralPort: serverB.Port, returnReference: !spec.NoReferral, referralResult: spec.ReferralResult10, referralLdaps: refLdaps,
            referralHost: referralHost, listenPort: 0, bindAddress: IPAddress.Loopback,
            requireSyntheticBind: false, serveProtected: false,
            expectedNtlmUser: spec.NtlmUser, expectedNtlmPassword: SyntheticPassword);

        Dictionary<string, object?> client;
        Task<Dictionary<string, object?>> clientTask = Task.Run(() => RunClient(
            tlsPrimary, none, trustedDir, serverA.Port, arm, spec.ReferralResult10, !spec.NoReferral, refLdaps,
            referralHost, useCallback, callbackMode, spec, replay));
        if (clientTask.Wait(TimeSpan.FromSeconds(20)))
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
                ["primaryReturnsReferral"] = !spec.NoReferral,
                ["primaryReturnsReferralResultCode"] = spec.ReferralResult10,
                ["referralTargetLdaps"] = refLdaps,
                ["referralHost"] = referralHost,
                ["searchOutcome"] = "timeout-after-20s",
            };
        }
        client["serverAPort"] = serverA.Port;
        client["serverBPort"] = serverB.Port;
        client["clientOperationCompleted"] = clientTask.IsCompleted;
        client["authMode"] = spec.Auth.ToString();
        client["credentialMode"] = spec.CurrentUser ? "current-user" : spec.Auth == AuthKind.Basic ? "explicit-dn-password" : "explicit-negotiate-credential";
        client["referralHostSpec"] = spec.ReferralHost;
        client["callbackModeSpec"] = spec.CallbackMode;
        client["relayEnabled"] = spec.Relay;

        Thread.Sleep(700);
        List<Dictionary<string, object?>> allEvents = events.ToList();

        List<Dictionary<string, object?>> EventsFor(string role, string? kind = null) =>
            allEvents.Where(e => (string?)e["role"] == role && (kind == null || (string?)e["event"] == kind)).ToList();

        List<Dictionary<string, object?>> bBinds = EventsFor("B", "bind");
        bool bAnyPasswordBytes = bBinds.Any(e => ((int?)e.GetValueOrDefault("passwordLength") ?? 0) > 0);
        bool bSyntheticCredential = bBinds.Any(e =>
            (bool?)e.GetValueOrDefault("dnMatches") == true && (bool?)e.GetValueOrDefault("passwordMatches") == true && ((int?)e.GetValueOrDefault("passwordLength") ?? 0) > 0);
        bool bSaslBind = bBinds.Any(e => ((int?)e.GetValueOrDefault("authTag") ?? 0) == 0xA3);
        List<Dictionary<string, object?>> bType3 = bBinds.Where(e => (int?)e.GetValueOrDefault("ntlmType") == 3).ToList();
        List<Dictionary<string, object?>> bNtlmBinds = bBinds.Where(e => e.GetValueOrDefault("ntlmType") != null).ToList();
        List<Dictionary<string, object?>> aBinds = EventsFor("A", "bind");
        List<Dictionary<string, object?>> aType3 = aBinds.Where(e => (int?)e.GetValueOrDefault("ntlmType") == 3).ToList();
        List<Dictionary<string, object?>> aNtlmBinds = aBinds.Where(e => e.GetValueOrDefault("ntlmType") != null).ToList();
        List<Dictionary<string, object?>> cBinds = EventsFor("C", "bind");
        List<Dictionary<string, object?>> cType3 = cBinds.Where(e => (int?)e.GetValueOrDefault("ntlmType") == 3).ToList();
        List<Dictionary<string, object?>> cModifies = EventsFor("C", "modify");
        List<Dictionary<string, object?>> bRelayBinds = bBinds.Where(e => (bool?)e.GetValueOrDefault("relay") == true).ToList();

        var summary = new Dictionary<string, object?>
        {
            ["syntheticDn"] = SyntheticDn,
            ["syntheticPasswordSha256"] = Sha256Hex(SyntheticPasswordBytes),
            ["referralHost"] = referralHost,
            ["referralTargetLdaps"] = refLdaps,
            ["aAcceptedConnection"] = EventsFor("A", "accept").Count > 0,
            ["aReceivedBind"] = aBinds.Count > 0,
            ["aBindKinds"] = aBinds.Select(e => (string?)e.GetValueOrDefault("bindKind") ?? "other").ToArray(),
            ["aReceivedSimpleBind"] = aBinds.Any(e => (string?)e.GetValueOrDefault("bindKind") == "simple"),
            ["aReceivedNtlm"] = aNtlmBinds.Count > 0,
            ["aReceivedNtlmType3"] = aType3.Count,
            ["aNtlmUser"] = aType3.Select(e => (string?)e.GetValueOrDefault("ntlmUser")).FirstOrDefault(u => !string.IsNullOrEmpty(u)),
            ["aNtlmDomain"] = aType3.Select(e => (string?)e.GetValueOrDefault("ntlmDomain")).FirstOrDefault(u => !string.IsNullOrEmpty(u)),
            ["aNtlmV2VerifiedWithSynthetic"] = aType3.Any(e => (bool?)e.GetValueOrDefault("ntlmV2VerifiedWithSynthetic") == true),
            ["aReceivedSaslBind"] = aBinds.Any(e => ((int?)e.GetValueOrDefault("authTag") ?? 0) == 0xA3),
            ["aSearchRequests"] = EventsFor("A", "search").Count,
            ["bAcceptedConnection"] = EventsFor("B", "accept").Count > 0,
            ["bBindRequests"] = bBinds.Count,
            ["bBindKinds"] = bBinds.Select(e => (string?)e.GetValueOrDefault("bindKind") ?? "other").ToArray(),
            ["bReceivedSyntheticDn"] = bBinds.Any(e => (bool?)e.GetValueOrDefault("dnMatches") == true),
            ["bReceivedSyntheticCredential"] = bSyntheticCredential,
            ["bReceivedAnyPasswordBytes"] = bAnyPasswordBytes,
            ["bReceivedAnonymousBind"] = bBinds.Any(e => (string?)e.GetValueOrDefault("bindKind") == "simple" && ((string?)e.GetValueOrDefault("dn") ?? "").Length == 0 && ((int?)e.GetValueOrDefault("passwordLength") ?? 0) == 0),
            ["bReceivedSaslBind"] = bSaslBind,
            ["bReceivedNtlm"] = bNtlmBinds.Count > 0,
            ["bReceivedNtlmType3"] = bType3.Count,
            ["bNtlmUser"] = bType3.Select(e => (string?)e.GetValueOrDefault("ntlmUser")).FirstOrDefault(u => !string.IsNullOrEmpty(u)),
            ["bNtlmDomain"] = bType3.Select(e => (string?)e.GetValueOrDefault("ntlmDomain")).FirstOrDefault(u => !string.IsNullOrEmpty(u)),
            ["bNtlmV2Present"] = bType3.Any(e => (bool?)e.GetValueOrDefault("ntlmV2Present") == true),
            ["bNtlmV2VerifiedWithSynthetic"] = bType3.Any(e => (bool?)e.GetValueOrDefault("ntlmV2VerifiedWithSynthetic") == true),
            ["bSearchRequests"] = EventsFor("B", "search").Count,
            ["bEntryReturnedToClient"] = client.TryGetValue("entryDns", out object? ed) && ed is string[] arr && arr.Any(s => s.Contains("from-B", StringComparison.Ordinal)),
            ["relayRequested"] = spec.Relay,
            ["cAcceptedConnection"] = EventsFor("C", "accept").Count > 0,
            ["cBindKinds"] = cBinds.Select(e => (string?)e.GetValueOrDefault("bindKind") ?? "other").ToArray(),
            ["cReceivedNtlm"] = cBinds.Any(e => e.GetValueOrDefault("ntlmType") != null),
            ["cReceivedNtlmType3"] = cType3.Count,
            ["cNtlmUser"] = cType3.Select(e => (string?)e.GetValueOrDefault("ntlmUser")).FirstOrDefault(u => !string.IsNullOrEmpty(u)),
            ["cNtlmDomain"] = cType3.Select(e => (string?)e.GetValueOrDefault("ntlmDomain")).FirstOrDefault(u => !string.IsNullOrEmpty(u)),
            ["cNtlmV2VerifiedWithSynthetic"] = cType3.Any(e => (bool?)e.GetValueOrDefault("ntlmV2VerifiedWithSynthetic") == true),
            ["cModifyCount"] = cModifies.Count,
            ["cModifySuccessCount"] = cModifies.Count(e => (int?)e.GetValueOrDefault("resultCode") == 0),
            ["cProtectedValue"] = serverC?.ProtectedValue,
            ["bRelayBindCount"] = bRelayBinds.Count,
            ["bRelayAuthenticated"] = bRelayBinds.Any(e => (bool?)e.GetValueOrDefault("relayAuthenticated") == true),
            ["bRelayProtectedEntryFound"] = bRelayBinds.Any(e => (bool?)e.GetValueOrDefault("relayProtectedEntryFound") == true),
            ["bRelayProtectedDescription"] = bRelayBinds.Select(e => (string?)e.GetValueOrDefault("relayProtectedDescription")).FirstOrDefault(x => !string.IsNullOrEmpty(x)),
            ["bRelayProtectedSearchResultCode"] = bRelayBinds.Select(e => (object?)e.GetValueOrDefault("relayProtectedSearchResultCode")).FirstOrDefault(v => v != null),
            ["bRelayProtectedModifyResultCode"] = bRelayBinds.Select(e => (object?)e.GetValueOrDefault("relayProtectedModifyResultCode")).FirstOrDefault(v => v != null),
            ["bRelayProtectedModifyValue"] = bRelayBinds.Select(e => (string?)e.GetValueOrDefault("relayProtectedModifyValue")).FirstOrDefault(x => !string.IsNullOrEmpty(x)),
            ["bRelayProtectedReadbackDescription"] = bRelayBinds.Select(e => (string?)e.GetValueOrDefault("relayProtectedReadbackDescription")).FirstOrDefault(x => !string.IsNullOrEmpty(x)),
            ["bRelayProtectedReadbackResultCode"] = bRelayBinds.Select(e => (object?)e.GetValueOrDefault("relayProtectedReadbackResultCode")).FirstOrDefault(v => v != null),
        };

        var environment = EnvironmentInfo();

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
        Console.WriteLine("ARM arm=" + arm + " auth=" + spec.Auth + " framework=" + Convert.ToString(environment["framework"])
            + " aNtlm=" + Convert.ToString(summary["aReceivedNtlmType3"]) + " aNtlmVerified=" + Convert.ToString(summary["aNtlmV2VerifiedWithSynthetic"])
            + " bAccepted=" + Convert.ToString(summary["bAcceptedConnection"]) + " bBindRequests=" + Convert.ToString(summary["bBindRequests"])
            + " bNtlm=" + Convert.ToString(summary["bReceivedNtlm"]) + " bNtlmType3=" + Convert.ToString(summary["bReceivedNtlmType3"])
            + " bNtlmUser=" + Convert.ToString(summary["bNtlmUser"]) + " bNtlmVerified=" + Convert.ToString(summary["bNtlmV2VerifiedWithSynthetic"])
            + " bSimpleCred=" + Convert.ToString(summary["bReceivedSyntheticCredential"])
            + " bSasl=" + Convert.ToString(summary["bReceivedSaslBind"])
            + " bSearchRequests=" + Convert.ToString(summary["bSearchRequests"])
            + " entries=" + entriesText + " refs=" + refsText + " bind=" + bindText + " search=" + searchText);
        return 0;
    }

    private static bool TryDecodeReferralTarget(string raw, out string host, out int port)
    {
        host = "";
        port = 389;
        if (string.IsNullOrEmpty(raw)) return false;
        int lastColon = raw.LastIndexOf(':');
        string prefix = raw;
        string portPart = "";
        if (lastColon >= 0)
        {
            prefix = raw.Substring(0, lastColon);
            portPart = raw.Substring(lastColon + 1);
            if (!int.TryParse(portPart, out port) || port <= 0 || port > 65535) port = 389;
        }
        var bytes = new List<byte>();
        foreach (char c in prefix)
        {
            bytes.Add((byte)(c & 0xFF));
            bytes.Add((byte)(c >> 8));
        }
        var hostChars = new List<char>();
        foreach (byte b in bytes)
        {
            if (b == 0) break;
            bool ok = (b >= (byte)'a' && b <= (byte)'z') || (b >= (byte)'A' && b <= (byte)'Z') || (b >= (byte)'0' && b <= (byte)'9') || b == (byte)'.' || b == (byte)'-';
            if (!ok) break;
            hostChars.Add((char)b);
        }
        host = new string(hostChars.ToArray());
        return host.Length > 0;
    }

    private static string[] DescriptionsOf(SearchResultEntry e)
    {
        try
        {
            if (e.Attributes.Contains("description"))
            {
                return e.Attributes["description"].GetValues(typeof(string)).Cast<object>().Select(v => Convert.ToString(v) ?? "").ToArray();
            }
        }
        catch
        {
        }
        return Array.Empty<string>();
    }

    private static Dictionary<string, object?> RunClient(
        bool tlsPrimary, bool none, string? trustedDir, int portA, string arm, bool ref10, bool returnsReferral, bool refLdaps,
        string referralHost, bool useCallback, string callbackMode, ArmSpec spec, bool replay)
    {
        var client = new Dictionary<string, object?>
        {
            ["arm"] = arm,
            ["requestedTlsPrimary"] = tlsPrimary,
            ["requestedReferralChasingNone"] = none,
            ["primaryReturnsReferral"] = returnsReferral,
            ["primaryReturnsReferralResultCode"] = ref10,
            ["referralTargetLdaps"] = refLdaps,
            ["referralHost"] = referralHost,
            ["callbackMode"] = callbackMode,
        };
        var callbackEvents = new ConcurrentQueue<Dictionary<string, object?>>();
        var configuredCredential = new NetworkCredential(SyntheticDn, SyntheticPassword);
        try
        {
            var identifier = new LdapDirectoryIdentifier("127.0.0.1", portA, false, false);
            LdapConnection conn;
            if (spec.Auth == AuthKind.Negotiate || spec.Auth == AuthKind.Ntlm || spec.Auth == AuthKind.DefaultAuthExplicit)
            {
                var idCredential = new NetworkCredential(spec.NtlmUser, SyntheticPassword);
                if (spec.CurrentUser)
                {
                    conn = new LdapConnection(identifier);
                }
                else if (spec.Auth == AuthKind.DefaultAuthExplicit)
                {
                    // Stock constructor with credentials; does not set AuthType (default Negotiate).
                    conn = new LdapConnection(identifier, idCredential);
                }
                else
                {
                    conn = new LdapConnection(identifier, idCredential, spec.Auth == AuthKind.Ntlm ? AuthType.Ntlm : AuthType.Negotiate);
                }
            }
            else if (spec.Auth == AuthKind.Anonymous)
            {
                conn = new LdapConnection(identifier, null, AuthType.Anonymous);
            }
            else
            {
                conn = new LdapConnection(identifier, configuredCredential, AuthType.Basic);
            }

            using (conn)
            {
                conn.Timeout = TimeSpan.FromSeconds(15);
                conn.SessionOptions.ProtocolVersion = 3;
                client["authType"] = conn.AuthType.ToString();
                client["authMode"] = spec.Auth.ToString();
                client["usedDefaultAuthTypeConstructor"] = spec.Auth == AuthKind.DefaultAuthExplicit;
                client["currentUserCredentials"] = spec.CurrentUser;
                client["ntlmUser"] = spec.Auth == AuthKind.Basic ? null : spec.NtlmUser;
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

                if (useCallback)
                {
                    var callback = new ReferralCallback();
                    callback.QueryForConnection = (primary, from, newDn, id, credential, token) =>
                    {
                        string targetHost = id.Servers.Length > 0 ? id.Servers[0] : "";
                        int targetPort = id.PortNumber;
                        bool repairMode = callbackMode == "repairanon" || callbackMode == "repairability";
                        var ev = new Dictionary<string, object?>
                        {
                            ["event"] = "queryForConnection",
                            ["targetHostRaw"] = targetHost,
                            ["targetPortRaw"] = targetPort,
                            ["newDn"] = newDn,
                            ["credentialUserName"] = credential?.UserName,
                            ["credentialDomain"] = credential?.Domain,
                            ["credentialPasswordSha256"] = credential?.Password != null ? Sha256Hex(Encoding.UTF8.GetBytes(credential.Password)) : null,
                            ["mode"] = callbackMode,
                        };
                        if (repairMode && TryDecodeReferralTarget(targetHost, out string decodedHost, out int decodedPort))
                        {
                            ev["decodedHost"] = decodedHost;
                            ev["decodedPort"] = decodedPort;
                            targetHost = decodedHost;
                            targetPort = decodedPort;
                        }
                        callbackEvents.Enqueue(ev);
                        try
                        {
                            if (callbackMode == "deny")
                            {
                                ev["returned"] = "null";
                                return null;
                            }
                            bool sameHost = targetHost.Equals("127.0.0.1", StringComparison.OrdinalIgnoreCase)
                                || targetHost.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                                || targetHost.Equals("::1", StringComparison.OrdinalIgnoreCase);
                            bool allowCreds = (callbackMode == "allow" || callbackMode == "repairability") && sameHost;
                            NetworkCredential? chosenCredential = allowCreds ? (credential != null && !string.IsNullOrEmpty(credential.UserName) ? credential : configuredCredential) : null;
                            LdapConnection cbConn;
                            if (repairMode)
                            {
                                var cbId = new LdapDirectoryIdentifier(targetHost, targetPort);
                                cbConn = allowCreds
                                    ? new LdapConnection(cbId, chosenCredential, AuthType.Basic)
                                    : new LdapConnection(cbId, null, AuthType.Anonymous);
                            }
                            else
                            {
                                cbConn = allowCreds
                                    ? new LdapConnection(id, chosenCredential, AuthType.Basic)
                                    : new LdapConnection(id, null, AuthType.Anonymous);
                            }
                            cbConn.SessionOptions.ProtocolVersion = 3;
                            cbConn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                            if (refLdaps)
                            {
                                if (trustedDir != null)
                                {
                                    cbConn.SessionOptions.TrustedCertificatesDirectory = trustedDir;
                                    cbConn.SessionOptions.StartNewTlsSessionContext();
                                }
                                cbConn.SessionOptions.SecureSocketLayer = true;
                            }
                            ev["allowCredentials"] = allowCreds;
                            cbConn.Bind();
                            ev["bindOutcome"] = "success";
                            CallbackConnections.Add(cbConn);
                            return cbConn;
                        }
                        catch (Exception ex)
                        {
                            ev["error"] = ex.GetType().Name + ": " + ex.Message;
                            return null;
                        }
                    };
                    conn.SessionOptions.ReferralCallback = callback;
                }

                if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] client starting bind on port " + portA);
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
                        if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] client starting search");
                        var req = new SearchRequest("dc=example,dc=com", "(objectClass=*)", SearchScope.Subtree, "cn", "description");
                        var resp = (SearchResponse)conn.SendRequest(req);
                        if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] client search returned " + resp.ResultCode);
                        client["searchOutcome"] = "response";
                        client["searchResultCode"] = resp.ResultCode.ToString();
                        client["entriesCount"] = resp.Entries.Count;
                        client["entryDns"] = resp.Entries.Cast<SearchResultEntry>().Select(e => e.DistinguishedName).ToArray();
                        client["entryDescriptions"] = resp.Entries.Cast<SearchResultEntry>()
                            .Select(e => new Dictionary<string, object?> { ["dn"] = e.DistinguishedName, ["description"] = DescriptionsOf(e) })
                            .ToArray();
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

                if (replay)
                {
                    var replayResult = new Dictionary<string, object?>
                    {
                        ["capturedServiceDn"] = SyntheticDn,
                        ["capturedServicePasswordSha256"] = Sha256Hex(SyntheticPasswordBytes),
                    };
                    try
                    {
                        var replayId = new LdapDirectoryIdentifier("127.0.0.1", portA, false, false);
                        using var rc = new LdapConnection(replayId, new NetworkCredential(SyntheticDn, SyntheticPassword), AuthType.Basic);
                        rc.Timeout = TimeSpan.FromSeconds(10);
                        rc.SessionOptions.ProtocolVersion = 3;
                        rc.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                        rc.Bind();
                        var creq = new SearchRequest("cn=protected-service-data,dc=example,dc=com", "(objectClass=*)", SearchScope.Base, "cn", "description");
                        var cresp = (SearchResponse)rc.SendRequest(creq);
                        replayResult["withCapturedCredential"] = new Dictionary<string, object?>
                        {
                            ["bindOutcome"] = "success",
                            ["searchOutcome"] = "response",
                            ["resultCode"] = cresp.ResultCode.ToString(),
                            ["entriesCount"] = cresp.Entries.Count,
                            ["descriptions"] = cresp.Entries.Cast<SearchResultEntry>().SelectMany(DescriptionsOf).ToArray(),
                        };
                    }
                    catch (Exception ex)
                    {
                        replayResult["withCapturedCredential"] = new Dictionary<string, object?> { ["error"] = ex.GetType().Name + ": " + ex.Message };
                    }
                    try
                    {
                        var wrongId = new LdapDirectoryIdentifier("127.0.0.1", portA, false, false);
                        using var wc = new LdapConnection(wrongId, new NetworkCredential(SyntheticDn, "wrong-synthetic-password"), AuthType.Basic);
                        wc.Timeout = TimeSpan.FromSeconds(10);
                        wc.SessionOptions.ProtocolVersion = 3;
                        wc.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                        wc.Bind();
                        replayResult["withWrongPassword"] = new Dictionary<string, object?> { ["bindOutcome"] = "success" };
                    }
                    catch (Exception ex)
                    {
                        replayResult["withWrongPassword"] = new Dictionary<string, object?> { ["bindOutcome"] = "exception", ["error"] = ex.GetType().Name + ": " + ex.Message };
                    }
                    try
                    {
                        var anonId = new LdapDirectoryIdentifier("127.0.0.1", portA, false, false);
                        using var ac = new LdapConnection(anonId, null, AuthType.Anonymous);
                        ac.Timeout = TimeSpan.FromSeconds(10);
                        ac.SessionOptions.ProtocolVersion = 3;
                        ac.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
                        ac.Bind();
                        var areq = new SearchRequest("cn=protected-service-data,dc=example,dc=com", "(objectClass=*)", SearchScope.Base, "cn", "description");
                        var aresp = (SearchResponse)ac.SendRequest(areq);
                        replayResult["anonymous"] = new Dictionary<string, object?>
                        {
                            ["bindOutcome"] = "success",
                            ["searchOutcome"] = "response",
                            ["resultCode"] = aresp.ResultCode.ToString(),
                            ["entriesCount"] = aresp.Entries.Count,
                        };
                    }
                    catch (Exception ex)
                    {
                        replayResult["anonymous"] = new Dictionary<string, object?> { ["error"] = ex.GetType().Name + ": " + ex.Message };
                    }
                    client["replay"] = replayResult;
                }
            }
        }
        catch (Exception ex)
        {
            client["fatal"] = ex.GetType().Name + ": " + ex.Message;
        }
        client["callbackEvents"] = callbackEvents.ToArray();
        return client;
    }

    private static Dictionary<string, object?> EnvironmentInfo()
    {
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
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            try
            {
                string wldap = Path.Combine(Environment.SystemDirectory, "wldap32.dll");
                environment["wldap32Path"] = wldap;
                environment["wldap32FileVersion"] = FileVersionInfo.GetVersionInfo(wldap).FileVersion;
                environment["wldap32Sha256"] = File.Exists(wldap) ? Sha256File(wldap) : null;
            }
            catch (Exception ex)
            {
                environment["wldap32Error"] = ex.GetType().Name + ": " + ex.Message;
            }
        }
        else
        {
            try
            {
                var libs = new List<Dictionary<string, object?>>();
                var seen = new HashSet<string>(StringComparer.Ordinal);
                foreach (string line in File.ReadAllLines("/proc/self/maps"))
                {
                    int slash = line.IndexOf('/');
                    if (slash < 0) continue;
                    string path = line.Substring(slash).Trim();
                    if (!path.Contains("libldap", StringComparison.OrdinalIgnoreCase)) continue;
                    if (!path.EndsWith(".so", StringComparison.Ordinal) && !path.Contains(".so.", StringComparison.Ordinal)) continue;
                    if (!File.Exists(path) || !seen.Add(path)) continue;
                    libs.Add(new Dictionary<string, object?> { ["path"] = path, ["sha256"] = Sha256File(path) });
                }
                environment["nativeLdapLibraries"] = libs;
            }
            catch (Exception ex)
            {
                environment["nativeLdapError"] = ex.GetType().Name + ": " + ex.Message;
            }
        }
        return environment;
    }

    private static int Reach(string[] args)
    {
        string outPath = args[1];
        string? certDir = GetOpt(args, "--certdir");
        string? trustedDir = GetOpt(args, "--trusted-dir");
        string label = GetOpt(args, "--label") ?? GetOpt(args, "--arm") ?? "attack";
        string arm = GetOpt(args, "--arm") ?? "attack";
        bool none = arm == "none";
        string primaryHost = GetOpt(args, "--primary-host") ?? "127.0.0.1";
        int primaryPort = int.Parse(GetOpt(args, "--primary-port") ?? "16360");
        string serviceDn = GetOpt(args, "--service-dn") ?? SyntheticDn;
        string servicePassword = GetOpt(args, "--service-password") ?? SyntheticPassword;
        int listenPort = int.Parse(GetOpt(args, "--listen-port") ?? "26360");
        string referralHost = GetOpt(args, "--referral-host") ?? RefHost;
        string bCertName = GetOpt(args, "--b-cert") ?? "ref";
        if (certDir == null) throw new ArgumentException("--certdir is required for reach");

        var events = new ConcurrentQueue<Dictionary<string, object?>>();
        using var refCert = new X509Certificate2(Path.Combine(certDir, bCertName + ".pfx"), PfxPassword, X509KeyStorageFlags.Exportable);
        using var serverB = new MiniLdapServer(false, true, refCert, events, 0, false, false, false, "127.0.0.1", listenPort, IPAddress.Loopback, false, false);

        var client = new Dictionary<string, object?>
        {
            ["arm"] = label,
            ["primaryHost"] = primaryHost,
            ["primaryPort"] = primaryPort,
            ["requestedReferralChasingNone"] = none,
            ["referralHostExpected"] = referralHost,
            ["listenPort"] = listenPort,
        };
        try
        {
            var identifier = new LdapDirectoryIdentifier(primaryHost, primaryPort);
            using var conn = new LdapConnection(identifier, new NetworkCredential(serviceDn, servicePassword), AuthType.Basic);
            conn.Timeout = TimeSpan.FromSeconds(20);
            conn.SessionOptions.ProtocolVersion = 3;
            conn.SessionOptions.SecureSocketLayer = true;
            if (trustedDir != null)
            {
                conn.SessionOptions.TrustedCertificatesDirectory = trustedDir;
                conn.SessionOptions.StartNewTlsSessionContext();
            }
            client["referralChasingDefault"] = conn.SessionOptions.ReferralChasing.ToString();
            if (none)
            {
                conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
            }
            client["referralChasingEffective"] = conn.SessionOptions.ReferralChasing.ToString();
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
                    var req = new SearchRequest("ou=people,dc=example,dc=com", "(objectClass=*)", SearchScope.Subtree, "cn", "description");
                    var resp = (SearchResponse)conn.SendRequest(req);
                    client["searchOutcome"] = "response";
                    client["searchResultCode"] = resp.ResultCode.ToString();
                    client["entriesCount"] = resp.Entries.Count;
                    client["entryDns"] = resp.Entries.Cast<SearchResultEntry>().Select(e => e.DistinguishedName).ToArray();
                    client["entryDescriptions"] = resp.Entries.Cast<SearchResultEntry>()
                        .Select(e => new Dictionary<string, object?> { ["dn"] = e.DistinguishedName, ["description"] = DescriptionsOf(e) })
                        .ToArray();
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

        Thread.Sleep(700);
        List<Dictionary<string, object?>> allEvents = events.ToList();
        List<Dictionary<string, object?>> EventsFor(string role, string? kind = null) =>
            allEvents.Where(e => (string?)e["role"] == role && (kind == null || (string?)e["event"] == kind)).ToList();
        List<Dictionary<string, object?>> bBinds = EventsFor("B", "bind");
        bool bAnyPasswordBytes = bBinds.Any(e => ((int?)e.GetValueOrDefault("passwordLength") ?? 0) > 0);
        bool bSyntheticCredential = bBinds.Any(e =>
            (bool?)e.GetValueOrDefault("dnMatches") == true && (bool?)e.GetValueOrDefault("passwordMatches") == true && ((int?)e.GetValueOrDefault("passwordLength") ?? 0) > 0);

        var summary = new Dictionary<string, object?>
        {
            ["syntheticDn"] = SyntheticDn,
            ["syntheticPasswordSha256"] = Sha256Hex(SyntheticPasswordBytes),
            ["bAcceptedConnection"] = EventsFor("B", "accept").Count > 0,
            ["bBindRequests"] = bBinds.Count,
            ["bReceivedSyntheticDn"] = bBinds.Any(e => (bool?)e.GetValueOrDefault("dnMatches") == true),
            ["bReceivedSyntheticCredential"] = bSyntheticCredential,
            ["bReceivedAnyPasswordBytes"] = bAnyPasswordBytes,
            ["bReceivedAnonymousBind"] = bBinds.Any(e => ((string?)e.GetValueOrDefault("dn") ?? "").Length == 0 && ((int?)e.GetValueOrDefault("passwordLength") ?? 0) == 0),
            ["bReceivedSaslBind"] = bBinds.Any(e => ((int?)e.GetValueOrDefault("authTag") ?? 0) == 0xA3),
            ["bSearchRequests"] = EventsFor("B", "search").Count,
            ["bEntryReturnedToClient"] = client.TryGetValue("entryDns", out object? ed) && ed is string[] arr && arr.Any(s => s.Contains("from-B", StringComparison.Ordinal)),
        };

        var result = new Dictionary<string, object?>
        {
            ["arm"] = label,
            ["environment"] = EnvironmentInfo(),
            ["client"] = client,
            ["summary"] = summary,
            ["events"] = allEvents,
        };
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        File.WriteAllText(outPath, JsonSerializer.Serialize(result, JsonOpts));
        Console.WriteLine("REACH label=" + label + " bind=" + (client.TryGetValue("bindOutcome", out object? bo) ? Convert.ToString(bo) : "n/a")
            + " search=" + (client.TryGetValue("searchOutcome", out object? so) ? Convert.ToString(so) : "n/a")
            + " entries=" + (client.TryGetValue("entriesCount", out object? ec) ? Convert.ToString(ec) : "n/a")
            + " bAccepted=" + Convert.ToString(summary["bAcceptedConnection"])
            + " bBinds=" + Convert.ToString(summary["bBindRequests"])
            + " bCred=" + Convert.ToString(summary["bReceivedSyntheticCredential"])
            + " bAnon=" + Convert.ToString(summary["bReceivedAnonymousBind"])
            + " bEntryToClient=" + Convert.ToString(summary["bEntryReturnedToClient"]));
        return 0;
    }

    private static LdapConnection OpenDirectoryConnection(string host, int port, string dn, string password, bool ssl, string? trustedDir)
    {
        var id = new LdapDirectoryIdentifier(host, port);
        var conn = new LdapConnection(id, new NetworkCredential(dn, password), AuthType.Basic);
        conn.Timeout = TimeSpan.FromSeconds(20);
        conn.SessionOptions.ProtocolVersion = 3;
        conn.SessionOptions.ReferralChasing = ReferralChasingOptions.None;
        if (ssl)
        {
            if (trustedDir != null)
            {
                conn.SessionOptions.TrustedCertificatesDirectory = trustedDir;
                conn.SessionOptions.StartNewTlsSessionContext();
            }
            conn.SessionOptions.SecureSocketLayer = true;
        }
        conn.Bind();
        return conn;
    }

    private static string[] ReadDescriptions(LdapConnection conn, string targetDn)
    {
        var req = new SearchRequest(targetDn, "(objectClass=*)", SearchScope.Base, "description");
        var resp = (SearchResponse)conn.SendRequest(req);
        return resp.Entries.Cast<SearchResultEntry>().SelectMany(DescriptionsOf).ToArray();
    }

    private static int Protected(string[] args)
    {
        string outPath = args[1];
        string? trustedDir = GetOpt(args, "--trusted-dir");
        string primaryHost = GetOpt(args, "--primary-host") ?? "127.0.0.1";
        int primaryPort = int.Parse(GetOpt(args, "--primary-port") ?? "16360");
        string targetDn = GetOpt(args, "--target-dn") ?? "cn=protected-service-data,dc=example,dc=com";
        string writerDn = GetOpt(args, "--writer-dn") ?? "uid=v4e302-writer,ou=people,dc=example,dc=com";
        string writerPassword = GetOpt(args, "--writer-password") ?? "V4E302-Writer-Pass-7c52!bd";
        string serviceDn = GetOpt(args, "--service-dn") ?? SyntheticDn;
        string servicePassword = GetOpt(args, "--service-password") ?? SyntheticPassword;
        string value = GetOpt(args, "--value") ?? ("v4e202-protected-write-" + DateTime.UtcNow.ToString("yyyyMMddHHmmss"));
        bool ssl = !string.Equals(GetOpt(args, "--ssl") ?? "true", "false", StringComparison.OrdinalIgnoreCase);

        var result = new Dictionary<string, object?>
        {
            ["targetDn"] = targetDn,
            ["attemptedValue"] = value,
            ["writerDn"] = writerDn,
            ["serviceDn"] = serviceDn,
            ["serviceCredentialSha256"] = Sha256Hex(Encoding.UTF8.GetBytes(servicePassword)),
            ["ssl"] = ssl,
        };

        Dictionary<string, object?> Attempt(string label, string dn, string password)
        {
            var r = new Dictionary<string, object?> { ["dn"] = dn };
            try
            {
                using var conn = OpenDirectoryConnection(primaryHost, primaryPort, dn, password, ssl, trustedDir);
                r["bindOutcome"] = "success";
                try
                {
                    var mod = new ModifyRequest(targetDn);
                    var attr = new DirectoryAttributeModification { Name = "description", Operation = DirectoryAttributeOperation.Replace };
                    attr.Add(value + "-" + label);
                    mod.Modifications.Add(attr);
                    var resp = conn.SendRequest(mod);
                    r["modifyOutcome"] = "success";
                    r["modifyResultCode"] = resp.ResultCode.ToString();
                }
                catch (DirectoryOperationException ex)
                {
                    r["modifyOutcome"] = "denied";
                    r["modifyResultCode"] = ex.Response?.ResultCode.ToString();
                    r["modifyMessage"] = ex.Message;
                }
                catch (Exception ex)
                {
                    r["modifyOutcome"] = "exception";
                    r["modifyError"] = ex.GetType().Name + ": " + ex.Message;
                }
                try
                {
                    r["readbackDescriptions"] = ReadDescriptions(conn, targetDn);
                }
                catch (Exception ex)
                {
                    r["readbackError"] = ex.GetType().Name + ": " + ex.Message;
                }
            }
            catch (Exception ex)
            {
                r["bindOutcome"] = "exception";
                r["bindError"] = ex.GetType().Name + ": " + ex.Message;
            }
            return r;
        }

        result["writerAttempt"] = Attempt("writer", writerDn, writerPassword);
        result["serviceAttempt"] = Attempt("service", serviceDn, servicePassword);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        File.WriteAllText(outPath, JsonSerializer.Serialize(result, JsonOpts));
        var writerAttempt = (Dictionary<string, object?>)result["writerAttempt"]!;
        var serviceAttempt = (Dictionary<string, object?>)result["serviceAttempt"]!;
        Console.WriteLine("PROTECTED writer=" + (writerAttempt.TryGetValue("modifyOutcome", out object? wo) ? Convert.ToString(wo) : "bindfailed:" + Convert.ToString(writerAttempt.GetValueOrDefault("bindError")))
            + " service=" + (serviceAttempt.TryGetValue("modifyOutcome", out object? so) ? Convert.ToString(so) : "bindfailed:" + Convert.ToString(serviceAttempt.GetValueOrDefault("bindError"))));
        return 0;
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
            if (!root.TryGetProperty("environment", out JsonElement env)
                || !root.TryGetProperty("client", out JsonElement cl)
                || !root.TryGetProperty("summary", out JsonElement sum))
            {
                Console.WriteLine("SUMMARY_SKIP file=" + Path.GetFileName(path) + " (not a mini-arm result)");
                continue;
            }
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
    private readonly string _referralHost;
    private readonly bool _requireSyntheticBind;
    private readonly bool _serveProtected;
    private readonly string _expectedNtlmUser;
    private readonly string _expectedNtlmPassword;
    private readonly string? _roleName;
    private string? _relayHost;
    private int _relayPort;
    private string _protectedValue = "v4e302-protected-record-value";

    public int Port { get; }
    public string ProtectedValue => _protectedValue;
    public void SetRelayTarget(string host, int port) { _relayHost = host; _relayPort = port; }

    public MiniLdapServer(bool isPrimary, bool tls, X509Certificate2? cert, ConcurrentQueue<Dictionary<string, object?>> events, int referralPort, bool returnReference, bool referralResult, bool referralLdaps,
        string referralHost = "127.0.0.1", int listenPort = 0, IPAddress? bindAddress = null, bool requireSyntheticBind = false, bool serveProtected = false,
        string expectedNtlmUser = "", string expectedNtlmPassword = "", string? roleName = null)
    {
        _isPrimary = isPrimary;
        _tls = tls;
        _cert = cert;
        _events = events;
        _referralPort = referralPort;
        _returnReference = returnReference;
        _referralResult = referralResult;
        _referralLdaps = referralLdaps;
        _referralHost = referralHost;
        _requireSyntheticBind = requireSyntheticBind;
        _serveProtected = serveProtected;
        _expectedNtlmUser = expectedNtlmUser;
        _expectedNtlmPassword = expectedNtlmPassword;
        _roleName = roleName;
        _listener = new TcpListener(bindAddress ?? IPAddress.Loopback, listenPort);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _ = Task.Run(AcceptLoopAsync);
    }

    private string Role => _roleName ?? (_isPrimary ? "A" : "B");

    private void Record(string evt, Dictionary<string, object?>? fields = null)
    {
        var d = new Dictionary<string, object?> { ["role"] = Role, ["event"] = evt };
        if (fields != null)
        {
            foreach (KeyValuePair<string, object?> kv in fields) d[kv.Key] = kv.Value;
        }
        _events.Enqueue(d);
        if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1")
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
        TcpClient? relayTcp = null;
        Stream? relayStream = null;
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
            bool syntheticBind = false;
            bool ntlmAuthenticated = false;
            byte[]? ntlmChallenge = null;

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
                if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " op=" + opTag.ToString("X2") + " id=" + messageId + " len=" + opContent.Length);

                switch (opTag)
                {
                    case 0x60: // BindRequest
                    {
                        ParseBind(opContent, out string dn, out byte[] password, out int authTag, out string? saslMech, out byte[] saslCreds, out byte[] authValue);
                        if (authTag == 0x89 || authTag == 0x8A || authTag == 0x8B)
                        {
                            string sKind = authTag == 0x89 ? "sicily-discovery" : authTag == 0x8A ? "sicily-negotiate" : "sicily-response";
                            var sFields = new Dictionary<string, object?>
                            {
                                ["messageId"] = messageId,
                                ["dn"] = dn,
                                ["authTag"] = authTag,
                                ["bindKind"] = sKind,
                                ["tokenLength"] = authValue.Length,
                            };
                            if (authTag == 0x8A && Ntlm.HasSignature(authValue, 1))
                            {
                                uint cflags = Ntlm.Type1Flags(authValue);
                                byte[] challenge = RandomNumberGenerator.GetBytes(8);
                                ntlmChallenge = challenge;
                                byte[] type2 = Ntlm.BuildType2(cflags, challenge, "SRV-E302", "EXAMPLE", "srv-e302.example.test", "example.test");
                                sFields["ntlmType"] = 1;
                                sFields["ntlmFlags"] = "0x" + cflags.ToString("x8");
                                sFields["challengeSha256"] = Convert.ToHexString(SHA256.HashData(challenge)).ToLowerInvariant();
                                sFields["type2Length"] = type2.Length;
                                sFields["type2Sha256"] = Convert.ToHexString(SHA256.HashData(type2)).ToLowerInvariant();
                                Record("bind", sFields);
                                WriteAll(stream, Message(messageId, OpSicilyBindResponse(0, type2, "")));
                            }
                            else if (authTag == 0x8B && Ntlm.HasSignature(authValue, 3))
                            {
                                var t3 = Ntlm.ParseType3(authValue);
                                sFields["ntlmType"] = 3;
                                sFields["ntlmUser"] = t3.User;
                                sFields["ntlmDomain"] = t3.Domain;
                                sFields["ntlmWorkstation"] = t3.Workstation;
                                sFields["ntlmType3Length"] = authValue.Length;
                                sFields["ntlmV2Present"] = t3.HasNtlmV2;
                                sFields["ntlmType3Sha256"] = Convert.ToHexString(SHA256.HashData(authValue)).ToLowerInvariant();
                                sFields["ntlmNtResponseLength"] = t3.NtResponse.Length;
                                sFields["ntlmNtResponseSha256"] = t3.NtResponse.Length > 0 ? Convert.ToHexString(SHA256.HashData(t3.NtResponse)).ToLowerInvariant() : null;
                                sFields["ntlmNtResponseBase64"] = t3.NtResponse.Length > 0 ? Convert.ToBase64String(t3.NtResponse) : null;
                                sFields["ntlmChallengeHex"] = ntlmChallenge != null ? Convert.ToHexString(ntlmChallenge).ToLowerInvariant() : null;
                                bool verified = false;
                                if (ntlmChallenge != null && t3.HasNtlmV2 && _expectedNtlmPassword.Length > 0
                                    && string.Equals(t3.User, _expectedNtlmUser, StringComparison.OrdinalIgnoreCase))
                                {
                                    verified = Ntlm.VerifyNtlmV2(t3.NtResponse, ntlmChallenge, t3.User, t3.Domain, _expectedNtlmPassword, out string detail);
                                    sFields["ntlmV2VerifyDetail"] = detail;
                                }
                                sFields["ntlmV2VerifiedWithSynthetic"] = verified;
                                if (verified) ntlmAuthenticated = true;
                                Record("bind", sFields);
                                WriteAll(stream, Message(messageId, OpSicilyBindResponse(0, Array.Empty<byte>(), "")));
                            }
                            else if (authTag == 0x89)
                            {
                                sFields["packageDiscovery"] = true;
                                Record("bind", sFields);
                                WriteAll(stream, Message(messageId, OpSicilyBindResponse(0, Encoding.ASCII.GetBytes("NTLM"), "")));
                            }
                            else
                            {
                                sFields["sicilyUnexpectedToken"] = true;
                                if (authValue.Length >= 8) sFields["tokenPrefix"] = Convert.ToBase64String(authValue.Take(Math.Min(authValue.Length, 32)).ToArray());
                                Record("bind", sFields);
                                WriteAll(stream, Message(messageId, OpSicilyBindResponse(49, Array.Empty<byte>(), "inert lab: unexpected sicily token")));
                            }
                            break;
                        }
                        if (authTag == 0xA3)
                        {
                            var saslFields = new Dictionary<string, object?>
                            {
                                ["messageId"] = messageId,
                                ["dn"] = dn,
                                ["authTag"] = authTag,
                                ["bindKind"] = "sasl",
                                ["saslMechanism"] = saslMech,
                                ["saslCredentialLength"] = saslCreds.Length,
                                ["saslCredentialSha256"] = saslCreds.Length > 0 ? Convert.ToHexString(SHA256.HashData(saslCreds)).ToLowerInvariant() : null,
                                ["saslCredentialBase64Prefix"] = saslCreds.Length > 0 ? Convert.ToBase64String(saslCreds.Take(Math.Min(saslCreds.Length, 96)).ToArray()) : null,
                                ["saslHasNtlmssp"] = saslCreds.Length > 0 && IndexOfBytes(saslCreds, Encoding.ASCII.GetBytes("NTLMSSP\0")) >= 0,
                            };
                            int ntlmIndex = saslCreds.Length > 0 ? IndexOfBytes(saslCreds, Encoding.ASCII.GetBytes("NTLMSSP\0")) : -1;
                            if (ntlmIndex >= 0)
                            {
                                byte[] token = saslCreds[ntlmIndex..];
                                if (Ntlm.HasSignature(token, 1))
                                {
                                    uint cflags = Ntlm.Type1Flags(token);
                                    saslFields["ntlmType"] = 1;
                                    saslFields["ntlmFlags"] = "0x" + cflags.ToString("x8");
                                    if (_relayHost != null && _relayPort > 0)
                                    {
                                        try
                                        {
                                            if (relayTcp == null)
                                            {
                                                relayTcp = new TcpClient();
                                                relayTcp.ReceiveTimeout = 5000;
                                                relayTcp.SendTimeout = 5000;
                                                relayTcp.Connect(_relayHost, _relayPort);
                                                relayStream = relayTcp.GetStream();
                                            }
                                            WriteAll(relayStream, Message(1, BuildSaslBindOp("GSS-SPNEGO", token)));
                                            if (ReadBindResponse(relayStream, out int relayRc, out byte[] relayCreds) && relayRc == 14 && relayCreds.Length > 0)
                                            {
                                                saslFields["relay"] = true;
                                                saslFields["relayTarget"] = _relayHost + ":" + _relayPort;
                                                saslFields["relayBindResultCode"] = relayRc;
                                                saslFields["relayServerCredsLength"] = relayCreds.Length;
                                                Record("bind", saslFields);
                                                WriteAll(stream, Message(messageId, OpSaslBindResponse(14, relayCreds)));
                                            }
                                            else
                                            {
                                                saslFields["relay"] = true;
                                                saslFields["relayFailed"] = true;
                                                Record("bind", saslFields);
                                                WriteAll(stream, Message(messageId, OpBindResponse(49)));
                                            }
                                        }
                                        catch (Exception ex)
                                        {
                                            saslFields["relayError"] = ex.GetType().Name + ": " + ex.Message;
                                            Record("bind", saslFields);
                                            WriteAll(stream, Message(messageId, OpBindResponse(49)));
                                        }
                                    }
                                    else
                                    {
                                        byte[] challenge = RandomNumberGenerator.GetBytes(8);
                                        ntlmChallenge = challenge;
                                        byte[] type2 = Ntlm.BuildType2(cflags, challenge, "SRV-E302", "EXAMPLE", "srv-e302.example.test", "example.test");
                                        saslFields["challengeSha256"] = Convert.ToHexString(SHA256.HashData(challenge)).ToLowerInvariant();
                                        saslFields["type2Length"] = type2.Length;
                                        saslFields["type2Sha256"] = Convert.ToHexString(SHA256.HashData(type2)).ToLowerInvariant();
                                        Record("bind", saslFields);
                                        WriteAll(stream, Message(messageId, OpSaslBindResponse(14, type2)));
                                    }
                                }
                                else if (Ntlm.HasSignature(token, 3))
                                {
                                    var t3 = Ntlm.ParseType3(token);
                                    saslFields["ntlmType"] = 3;
                                    saslFields["ntlmUser"] = t3.User;
                                    saslFields["ntlmDomain"] = t3.Domain;
                                    saslFields["ntlmWorkstation"] = t3.Workstation;
                                    saslFields["ntlmType3Length"] = token.Length;
                                    saslFields["ntlmV2Present"] = t3.HasNtlmV2;
                                    saslFields["ntlmNtResponseLength"] = t3.NtResponse.Length;
                                    saslFields["ntlmNtResponseSha256"] = t3.NtResponse.Length > 0 ? Convert.ToHexString(SHA256.HashData(t3.NtResponse)).ToLowerInvariant() : null;
                                    saslFields["ntlmNtResponseBase64"] = t3.NtResponse.Length > 0 ? Convert.ToBase64String(t3.NtResponse) : null;
                                    saslFields["ntlmChallengeHex"] = ntlmChallenge != null ? Convert.ToHexString(ntlmChallenge).ToLowerInvariant() : null;
                                    if (relayStream != null)
                                    {
                                        try
                                        {
                                            saslFields["relay"] = true;
                                            WriteAll(relayStream, Message(2, BuildSaslBindOp("GSS-SPNEGO", token)));
                                            if (ReadBindResponse(relayStream, out int relayRc, out _))
                                            {
                                                saslFields["relayBindResultCode"] = relayRc;
                                                if (relayRc == 0)
                                                {
                                                    saslFields["relayAuthenticated"] = true;
                                                    Dictionary<string, object?> ops = RelayProtectedOps(relayStream);
                                                    foreach (KeyValuePair<string, object?> kv in ops) saslFields[kv.Key] = kv.Value;
                                                    Record("bind", saslFields);
                                                    WriteAll(stream, Message(messageId, OpSaslBindResponse(0, Array.Empty<byte>())));
                                                }
                                                else
                                                {
                                                    Record("bind", saslFields);
                                                    WriteAll(stream, Message(messageId, OpBindResponse(49)));
                                                }
                                            }
                                            else
                                            {
                                                saslFields["relayFailed"] = true;
                                                Record("bind", saslFields);
                                                WriteAll(stream, Message(messageId, OpBindResponse(49)));
                                            }
                                        }
                                        catch (Exception ex)
                                        {
                                            saslFields["relayError"] = ex.GetType().Name + ": " + ex.Message;
                                            Record("bind", saslFields);
                                            WriteAll(stream, Message(messageId, OpBindResponse(49)));
                                        }
                                    }
                                    else
                                    {
                                        bool verified = false;
                                        if (ntlmChallenge != null && t3.HasNtlmV2 && _expectedNtlmPassword.Length > 0
                                            && string.Equals(t3.User, _expectedNtlmUser, StringComparison.OrdinalIgnoreCase))
                                        {
                                            verified = Ntlm.VerifyNtlmV2(t3.NtResponse, ntlmChallenge, t3.User, t3.Domain, _expectedNtlmPassword, out string detail);
                                            saslFields["ntlmV2VerifyDetail"] = detail;
                                        }
                                        saslFields["ntlmV2VerifiedWithSynthetic"] = verified;
                                        if (verified) ntlmAuthenticated = true;
                                        Record("bind", saslFields);
                                        WriteAll(stream, Message(messageId, OpSaslBindResponse(0, Array.Empty<byte>())));
                                    }
                                }
                                else
                                {
                                    saslFields["saslNtlmUnexpected"] = true;
                                    Record("bind", saslFields);
                                    WriteAll(stream, Message(messageId, OpBindResponse(7)));
                                }
                            }
                            else
                            {
                                Record("bind", saslFields);
                                WriteAll(stream, Message(messageId, OpBindResponse(7)));
                            }
                            break;
                        }
                        bool simpleSynthetic = authTag == 0x80 && dn == Program.SyntheticDn && password.Length > 0 && CryptographicOperations.FixedTimeEquals(password, Program.SyntheticPasswordBytes);
                        var bindFields = new Dictionary<string, object?>
                        {
                            ["messageId"] = messageId,
                            ["dn"] = dn,
                            ["dnMatches"] = dn == Program.SyntheticDn,
                            ["authTag"] = authTag,
                            ["bindKind"] = authTag == 0x80 ? "simple" : authTag == 0xA3 ? "sasl" : "other",
                            ["passwordLength"] = password.Length,
                            ["passwordSha256"] = password.Length > 0 ? Convert.ToHexString(SHA256.HashData(password)).ToLowerInvariant() : null,
                            ["passwordMatches"] = password.Length > 0 && CryptographicOperations.FixedTimeEquals(password, Program.SyntheticPasswordBytes),
                        };
                        if (authTag == 0xA3)
                        {
                            bindFields["saslMechanism"] = saslMech;
                            bindFields["saslCredentialLength"] = saslCreds.Length;
                            bindFields["saslCredentialSha256"] = saslCreds.Length > 0 ? Convert.ToHexString(SHA256.HashData(saslCreds)).ToLowerInvariant() : null;
                            bindFields["saslCredentialBase64Prefix"] = saslCreds.Length > 0 ? Convert.ToBase64String(saslCreds.Take(Math.Min(saslCreds.Length, 128)).ToArray()) : null;
                            bindFields["saslHasNtlmssp"] = Encoding.ASCII.GetString(saslCreds).Contains("NTLMSSP", StringComparison.Ordinal);
                        }
                        if (_requireSyntheticBind)
                        {
                            bindFields["requireSyntheticBind"] = true;
                            bindFields["syntheticBind"] = simpleSynthetic;
                        }
                        Record("bind", bindFields);
                        bool rejectAnon = !_isPrimary && Environment.GetEnvironmentVariable("V4E302_B_REJECT_ANON") == "1" && dn.Length == 0 && password.Length == 0;
                        int bindRc = rejectAnon ? 49 : 0;
                        if (_requireSyntheticBind && !simpleSynthetic) bindRc = 49;
                        if (bindRc == 0) syntheticBind = simpleSynthetic;
                        WriteAll(stream, Message(messageId, OpBindResponse(bindRc)));
                        if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent bind-response id=" + messageId + " rc=" + bindRc);
                        break;
                    }
                    case 0x63: // SearchRequest
                    {
                        ParseSearchStart(opContent, out string baseDn, out int scope);
                        bool isRootDse = baseDn.Length == 0;
                        bool sendProtected = _isPrimary && _serveProtected && baseDn.StartsWith("cn=protected-service-data", StringComparison.OrdinalIgnoreCase);
                        bool sendReference = _isPrimary && _returnReference && _referralPort > 0 && !sendProtected && !isRootDse;
                        Record("search", new Dictionary<string, object?>
                        {
                            ["messageId"] = messageId,
                            ["baseDn"] = baseDn,
                            ["scope"] = scope,
                            ["respondWith"] = isRootDse ? "rootDSE" : sendProtected ? "protectedEntry" : sendReference ? "searchResultReference" : "searchResultEntry",
                            ["syntheticBind"] = syntheticBind,
                        });
                        if (isRootDse)
                        {
                            WriteAll(stream, Message(messageId, OpRootDseEntry()));
                            WriteAll(stream, Message(messageId, OpResult(0x65, 0)));
                            break;
                        }
                        if (sendProtected)
                        {
                            if (syntheticBind || ntlmAuthenticated)
                            {
                                WriteAll(stream, Message(messageId, OpSearchResultEntry("cn=protected-service-data," + Program.ReferralBaseDn, "protected-service-data", _protectedValue)));
                                WriteAll(stream, Message(messageId, OpResult(0x65, 0)));
                            }
                            else
                            {
                                WriteAll(stream, Message(messageId, OpResult(0x65, 50)));
                            }
                            break;
                        }
                        if (sendReference)
                        {
                            string url = $"{( _referralLdaps ? "ldaps" : "ldap")}://{_referralHost}:{_referralPort}/{Program.ReferralBaseDn}";
                            if (_referralResult)
                            {
                                WriteAll(stream, Message(messageId, OpResult(0x65, 10, url)));
                                if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent referral-result done id=" + messageId + " url=" + url);
                            }
                            else
                            {
                                WriteAll(stream, Message(messageId, OpSearchResultReference(url)));
                                string delayText = Environment.GetEnvironmentVariable("V4E302_A_DELAY_MS") ?? "0";
                                if (int.TryParse(delayText, out int delayMs) && delayMs > 0) Thread.Sleep(delayMs);
                                WriteAll(stream, Message(messageId, OpResult(0x65, 0)));
                                if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent reference+done id=" + messageId + " url=" + url);
                            }
                        }
                        else
                        {
                            string label = _isPrimary ? "from-A" : "from-B";
                            int respId = messageId;
                            string? bOverride = Environment.GetEnvironmentVariable("V4E302_B_MSGID");
                            if (!_isPrimary && bOverride != null && int.TryParse(bOverride, out int bi)) respId = bi;
                            if (Environment.GetEnvironmentVariable("V4E302_ENTRY") != "0")
                            {
                                WriteAll(stream, Message(respId, OpSearchResultEntry($"cn={label},{Program.ReferralBaseDn}", label, "lab-entry-" + label)));
                            }
                            WriteAll(stream, Message(respId, OpResult(0x65, 0)));
                            if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " sent entry+done id=" + respId);
                        }
                        break;
                    }
                    case 0x66: // ModifyRequest
                    {
                        ParseModify(opContent, out string targetDn, out string attrType, out string attrValue);
                        bool authorized = syntheticBind || ntlmAuthenticated;
                        int modifyRc = 50;
                        if (authorized && targetDn.StartsWith("cn=protected-service-data", StringComparison.OrdinalIgnoreCase)
                            && attrType.Equals("description", StringComparison.OrdinalIgnoreCase))
                        {
                            _protectedValue = attrValue;
                            modifyRc = 0;
                        }
                        Record("modify", new Dictionary<string, object?>
                        {
                            ["messageId"] = messageId,
                            ["dn"] = targetDn,
                            ["attribute"] = attrType,
                            ["newValue"] = attrValue,
                            ["authenticated"] = authorized,
                            ["resultCode"] = modifyRc,
                        });
                        WriteAll(stream, Message(messageId, OpResult(0x67, modifyRc)));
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
            if (Environment.GetEnvironmentVariable("V4E302_DEBUG") == "1") Console.Error.WriteLine("[" + DateTime.UtcNow.ToString("HH:mm:ss.fff") + "] " + Role + " connection handler finished");
            try { relayStream?.Dispose(); } catch { }
            try { relayTcp?.Dispose(); } catch { }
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

    private static byte[] BuildSaslBindOp(string mechanism, byte[] token) =>
        Tlv(0x60, Tlv(0x02, new byte[] { 3 }), Tlv(0x04, Array.Empty<byte>()),
            Tlv(0xA3, Tlv(0x04, Encoding.UTF8.GetBytes(mechanism)), Tlv(0x04, token)));

    private static byte[] BuildSearchRequestOp(string baseDn, params string[] attributes)
    {
        var attrParts = new List<byte[]>();
        foreach (string a in attributes) attrParts.Add(Octet(a));
        byte[] filter = Tlv(0x87, Encoding.UTF8.GetBytes("objectClass"));
        return Tlv(0x63,
            Octet(baseDn),
            Tlv(0x0A, new byte[] { 0 }),
            Tlv(0x0A, new byte[] { 0 }),
            Tlv(0x02, new byte[] { 0 }),
            Tlv(0x02, new byte[] { 0 }),
            Tlv(0x01, new byte[] { 0 }),
            filter,
            Tlv(0x30, attrParts.ToArray()));
    }

    private static byte[] BuildModifyRequestOp(string dn, string attr, string value) =>
        Tlv(0x66, Octet(dn), Tlv(0x30, Tlv(0x30, Tlv(0x0A, new byte[] { 2 }), Tlv(0x30, Octet(attr), Tlv(0x31, Octet(value))))));

    private static bool TryReadLdapMessage(Stream s, out int messageId, out byte opTag, out byte[] opContent)
    {
        messageId = 0;
        opTag = 0;
        opContent = Array.Empty<byte>();
        if (!TryReadTlv(s, out byte tag, out byte[] message) || tag != 0x30) return false;
        int pos = 0;
        if (!TakeTlv(message, ref pos, out byte idTag, out byte[] idVal) || idTag != 0x02) return false;
        messageId = DecodeInt(idVal);
        if (!TakeTlv(message, ref pos, out opTag, out opContent)) return false;
        return true;
    }

    private static bool ReadBindResponse(Stream s, out int resultCode, out byte[] serverSaslCreds)
    {
        resultCode = -1;
        serverSaslCreds = Array.Empty<byte>();
        if (!TryReadLdapMessage(s, out _, out byte opTag, out byte[] opContent) || opTag != 0x61) return false;
        int pos = 0;
        if (!TakeTlv(opContent, ref pos, out byte rcTag, out byte[] rcVal) || rcTag != 0x0A) return false;
        resultCode = DecodeInt(rcVal);
        while (TakeTlv(opContent, ref pos, out byte t, out byte[] v))
        {
            if (t == 0x87) serverSaslCreds = v;
        }
        return true;
    }

    private static int ParseResultCode(byte[] content)
    {
        int pos = 0;
        if (TakeTlv(content, ref pos, out byte rcTag, out byte[] rcVal) && rcTag == 0x0A) return DecodeInt(rcVal);
        return -1;
    }

    private static string? ParseSearchEntryDescription(byte[] content)
    {
        int pos = 0;
        if (!TakeTlv(content, ref pos, out _, out _)) return null;
        if (!TakeTlv(content, ref pos, out byte attrsTag, out byte[] attrsContent) || attrsTag != 0x30) return null;
        int ap = 0;
        while (TakeTlv(attrsContent, ref ap, out byte attrTag, out byte[] attrContent))
        {
            if (attrTag != 0x30) continue;
            int p = 0;
            if (!TakeTlv(attrContent, ref p, out _, out byte[] typeVal)) continue;
            string type = Encoding.UTF8.GetString(typeVal);
            if (!TakeTlv(attrContent, ref p, out _, out byte[] setContent)) continue;
            if (type.Equals("description", StringComparison.OrdinalIgnoreCase))
            {
                int vp = 0;
                if (TakeTlv(setContent, ref vp, out _, out byte[] val)) return Encoding.UTF8.GetString(val);
            }
        }
        return null;
    }

    private static void ParseModify(byte[] content, out string dn, out string attrType, out string attrValue)
    {
        dn = "";
        attrType = "";
        attrValue = "";
        int p = 0;
        if (TakeTlv(content, ref p, out _, out byte[] dnVal)) dn = Encoding.UTF8.GetString(dnVal);
        if (!TakeTlv(content, ref p, out _, out byte[] changes)) return;
        int cp = 0;
        if (!TakeTlv(changes, ref cp, out _, out byte[] change)) return;
        int chp = 0;
        TakeTlv(change, ref chp, out _, out _); // operation
        if (!TakeTlv(change, ref chp, out _, out byte[] mod)) return;
        int mp = 0;
        if (TakeTlv(mod, ref mp, out _, out byte[] type)) attrType = Encoding.UTF8.GetString(type);
        if (TakeTlv(mod, ref mp, out _, out byte[] set))
        {
            int sp = 0;
            if (TakeTlv(set, ref sp, out _, out byte[] val)) attrValue = Encoding.UTF8.GetString(val);
        }
    }

    private Dictionary<string, object?> RelayProtectedOps(Stream relayStream)
    {
        var r = new Dictionary<string, object?>();
        string protectedDn = "cn=protected-service-data,dc=example,dc=com";

        (bool found, string? desc, int rc) RelaySearch(int searchMessageId)
        {
            WriteAll(relayStream, Message(searchMessageId, BuildSearchRequestOp(protectedDn, "description")));
            bool found = false;
            string? desc = null;
            int rc = -1;
            for (int i = 0; i < 8; i++)
            {
                if (!TryReadLdapMessage(relayStream, out _, out byte opTag, out byte[] content)) break;
                if (opTag == 0x64) { found = true; desc = ParseSearchEntryDescription(content); }
                else if (opTag == 0x65) { rc = ParseResultCode(content); break; }
            }
            return (found, desc, rc);
        }

        var before = RelaySearch(3);
        r["relayProtectedEntryFound"] = before.found;
        r["relayProtectedDescription"] = before.desc;
        r["relayProtectedSearchResultCode"] = before.rc;

        string newValue = "v4e302-relay-protected-write-" + DateTime.UtcNow.ToString("HHmmss");
        WriteAll(relayStream, Message(4, BuildModifyRequestOp(protectedDn, "description", newValue)));
        int modRc = -1;
        if (TryReadLdapMessage(relayStream, out _, out byte modTag, out byte[] modContent) && modTag == 0x67)
        {
            modRc = ParseResultCode(modContent);
        }
        r["relayProtectedModifyResultCode"] = modRc;
        r["relayProtectedModifyValue"] = newValue;

        var after = RelaySearch(5);
        r["relayProtectedReadbackFound"] = after.found;
        r["relayProtectedReadbackDescription"] = after.desc;
        r["relayProtectedReadbackResultCode"] = after.rc;
        return r;
    }

    private static void ParseBind(byte[] content, out string dn, out byte[] password, out int authTag, out string? saslMechanism, out byte[] saslCredentials, out byte[] authValue)
    {
        dn = "";
        password = Array.Empty<byte>();
        authTag = 0;
        saslMechanism = null;
        saslCredentials = Array.Empty<byte>();
        authValue = Array.Empty<byte>();
        int p = 0;
        TakeTlv(content, ref p, out _, out _); // version
        if (TakeTlv(content, ref p, out _, out byte[] name)) dn = Encoding.UTF8.GetString(name);
        if (TakeTlv(content, ref p, out byte aTag, out byte[] aVal))
        {
            authTag = aTag;
            authValue = aVal;
            if (aTag == 0x80)
            {
                password = aVal;
            }
            else if (aTag == 0xA3)
            {
                int q = 0;
                if (TakeTlv(aVal, ref q, out _, out byte[] mech)) saslMechanism = Encoding.UTF8.GetString(mech);
                if (TakeTlv(aVal, ref q, out _, out byte[] creds)) saslCredentials = creds;
            }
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

    private static byte[] OpSearchResultEntryAttrs(string dn, Dictionary<string, string[]> attributes)
    {
        var attrParts = new List<byte[]>();
        foreach (KeyValuePair<string, string[]> kv in attributes)
        {
            var values = new List<byte[]>();
            foreach (string v in kv.Value) values.Add(Octet(v));
            attrParts.Add(Tlv(0x30, new[] { Octet(kv.Key), Tlv(0x31, values.ToArray()) }));
        }
        return Tlv(0x64, Octet(dn), Tlv(0x30, attrParts.ToArray()));
    }

    private static byte[] OpRootDseEntry() => OpSearchResultEntryAttrs("", new Dictionary<string, string[]>
    {
        ["supportedLDAPVersion"] = new[] { "3" },
        ["defaultNamingContext"] = new[] { "dc=example,dc=com" },
        ["dnsHostName"] = new[] { "dc.example.test" },
        ["supportedCapabilities"] = new[] { "1.2.840.113556.1.4.800", "1.2.840.113556.1.4.1670" },
        ["supportedSASLMechanisms"] = new[] { "GSSAPI", "GSS-SPNEGO" },
        ["supportedControl"] = new[] { "1.2.840.113556.1.4.319" },
    });

    private static byte[] OpSicilyBindResponse(int resultCode, byte[] serverCreds, string errorMessage) =>
        Tlv(0x61, Tlv(0x0A, new[] { (byte)resultCode }), Tlv(0x04, serverCreds), Tlv(0x04, Encoding.UTF8.GetBytes(errorMessage ?? "")));

    private static byte[] OpSaslBindResponse(int resultCode, byte[] serverCreds)
    {
        if (serverCreds.Length == 0)
        {
            return Tlv(0x61, Tlv(0x0A, new[] { (byte)resultCode }), Tlv(0x04, Array.Empty<byte>()), Tlv(0x04, Array.Empty<byte>()));
        }
        return Tlv(0x61, Tlv(0x0A, new[] { (byte)resultCode }), Tlv(0x04, Array.Empty<byte>()), Tlv(0x04, Array.Empty<byte>()), Tlv(0x87, serverCreds));
    }

    private static int IndexOfBytes(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0 || haystack.Length < needle.Length) return -1;
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j]) { match = false; break; }
            }
            if (match) return i;
        }
        return -1;
    }

    private static byte[] OpSearchResultEntry(string dn, string cnValue, string? description = null)
    {
        byte[] cnAttr = Tlv(0x30, Octet("cn"), Tlv(0x31, Octet(cnValue)));
        byte[] attrs;
        if (description != null)
        {
            byte[] descAttr = Tlv(0x30, Octet("description"), Tlv(0x31, Octet(description)));
            attrs = Tlv(0x30, cnAttr, descAttr);
        }
        else
        {
            attrs = Tlv(0x30, cnAttr);
        }
        return Tlv(0x64, Octet(dn), attrs);
    }
}
