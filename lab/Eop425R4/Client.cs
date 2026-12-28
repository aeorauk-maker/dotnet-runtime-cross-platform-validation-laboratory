using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Eop425R4;

internal sealed class DecryptItem
{
    public int Index { get; set; }
    public string CipherB64 { get; set; } = "";
}

internal sealed class BrokerResult
{
    public bool Ok { get; set; }
    public string Error { get; set; } = "";
    public string Effective { get; set; } = "";
    public string Value64 { get; set; } = "";
    public string Guard { get; set; } = "";
}

internal static class Client
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(60) };

    public static int Run(string[] args)
    {
        if (args.Length < 5)
        {
            Console.WriteLine("client args");
            return 2;
        }
        string tag = args[1];
        string guid = args[2];
        string root = args[3];
        string mode = args[4];
        var o = new ClientOutput { Tag = tag, Mode = mode };
        try
        {
            using WindowsIdentity id = WindowsIdentity.GetCurrent();
            o.User = id.Name;
            o.Sid = id.User?.Value ?? "";
            o.IsAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            o.IsSystem = id.IsSystem;
            switch (mode)
            {
                case "precheck":
                    Precheck(o, tag, guid);
                    break;
                case "guard":
                    GuardMode(o, tag, guid, args[5], int.Parse(args[6]), args[7]);
                    break;
                case "owner":
                    OwnerMode(o, tag, guid, int.Parse(args[5]));
                    break;
                case "ownerpost":
                    OwnerPost(o, tag, guid);
                    break;
                case "ownerfinal":
                    OwnerFinal(o, tag, guid);
                    break;
                case "decrypt":
                    DecryptMode(o, tag, guid, root, int.Parse(args[5]));
                    break;
                case "grant":
                    GrantMode(o, tag, guid, args[5], int.Parse(args[6]), int.Parse(args[7]));
                    break;
                case "tlsserver":
                    TlsServer(o, tag, guid, root, int.Parse(args[5]), args[6], int.Parse(args[7]));
                    break;
                case "postrestart":
                    PostRestart(o, tag, guid);
                    break;
                case "fwk":
                    FwkMode(o, tag, guid, int.Parse(args[5]));
                    break;
                default:
                    o.Scalar["error"] = "unknown mode " + mode;
                    break;
            }
        }
        catch (Exception ex)
        {
            o.Scalar["exception"] = ex.GetType().Name + ":" + ex.Message;
            Console.Error.WriteLine(ex);
        }
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "out"));
            File.WriteAllText(Path.Combine(root, "out", $"client-{tag}-{mode}.json"), JsonSerializer.Serialize(o, Lab.JsonOpts));
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("write out failed: " + ex.Message);
        }
        Console.WriteLine("CLIENT_JSON_BEGIN mode=" + mode);
        Console.WriteLine(JsonSerializer.Serialize(o, Lab.JsonOpts));
        Console.WriteLine("CLIENT_JSON_END mode=" + mode);
        return 0;
    }

    public static int ManualCheck(string[] args)
    {
        if (args.Length < 7)
        {
            Console.WriteLine("manual-check args: manual-check <tag> <guid> <root> <group> <index> <label>");
            return 2;
        }
        string tag = args[1], guid = args[2], root = args[3], group = args[4], label = args[6];
        int index = int.Parse(args[5]);
        var o = new ClientOutput { Tag = tag, Mode = "manual-check-" + label };
        try
        {
            using WindowsIdentity id = WindowsIdentity.GetCurrent();
            o.User = id.Name;
            o.Sid = id.User?.Value ?? "";
            o.IsAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            o.IsSystem = id.IsSystem;
        }
        catch (Exception ex)
        {
            o.Scalar["identityError"] = ex.GetType().Name + ":" + ex.Message;
        }
        string keyName = Lab.KeyName(tag, guid, group[0], index);
        var item = new ItemResult { Key = keyName, Index = index };
        string openErr;
        if (TryOpen(keyName, out CngKey? key, out openErr))
        {
            key!.Dispose();
            item.Fields["open"] = "OK";
            item.Fields["sddl"] = ReadSd(keyName, out string ownerSid, out bool inDacl, o.Sid);
            item.Fields["ownerSid"] = ownerSid;
            item.Fields["sidInDacl"] = inDacl ? "True" : "False";
        }
        else
        {
            item.Fields["open"] = "DENIED:" + openErr;
            item.Fields["sddl"] = "";
            item.Fields["sidInDacl"] = "False";
        }
        string sign = SignWith(keyName, "EOP425-R4-MANUAL:" + tag + ":" + guid + ":" + index, out string sigB64);
        item.Fields["sign"] = sign;
        if (sign.StartsWith("SIGNED", StringComparison.Ordinal)) item.Blobs["sig"] = sigB64;
        o.Items.Add(item);
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "out"));
            File.WriteAllText(Path.Combine(root, "out", $"manual-check-{label}.json"), JsonSerializer.Serialize(o, Lab.JsonOpts));
        }
        catch (Exception ex)
        {
            o.Scalar["writeError"] = ex.GetType().Name + ":" + ex.Message;
        }
        Console.WriteLine("MANUAL_CHECK_BEGIN label=" + label);
        Console.WriteLine(JsonSerializer.Serialize(o, Lab.JsonOpts));
        Console.WriteLine("MANUAL_CHECK_END label=" + label);
        return 0;
    }

    private static BrokerResult BrokerPost(int port, string path, string type, int index, string name, byte[]? value, int options)
    {
        var body = new Dictionary<string, object?>
        {
            ["type"] = type,
            ["index"] = index,
            ["name64"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(name)),
            ["value64"] = Convert.ToBase64String(value ?? Array.Empty<byte>()),
            ["options"] = options,
        };
        var res = new BrokerResult();
        try
        {
            using HttpRequestMessage req = new(HttpMethod.Post, $"http://127.0.0.1:{port}{path}");
            req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
            using HttpResponseMessage resp = Http.Send(req);
            string text = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            using JsonDocument doc = JsonDocument.Parse(text);
            JsonElement r = doc.RootElement;
            res.Ok = r.TryGetProperty("ok", out JsonElement ok) && ok.GetBoolean();
            res.Error = r.TryGetProperty("error", out JsonElement err) ? err.GetString() ?? "" : "";
            res.Effective = r.TryGetProperty("effectivePrefix", out JsonElement eff) ? eff.GetString() ?? "" : "";
            res.Value64 = r.TryGetProperty("value64", out JsonElement val) ? val.GetString() ?? "" : "";
            res.Guard = r.TryGetProperty("guard", out JsonElement g) ? g.GetString() ?? "" : "";
        }
        catch (Exception ex)
        {
            res.Error = "HTTP_EX:" + ex.GetType().Name + ":" + ex.Message;
        }
        return res;
    }

    private static BrokerResult Set(int port, string type, int index, string name, byte[] value, int options)
        => BrokerPost(port, "/metadata/set", type, index, name, value, options);

    private static BrokerResult Get(int port, string type, int index, string name, int options)
        => BrokerPost(port, "/metadata/get", type, index, name, null, options);

    private static bool TryOpen(string keyName, out CngKey? key, out string error)
    {
        key = null;
        error = "";
        try
        {
            key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
            return true;
        }
        catch (Exception ex)
        {
            error = ex.GetType().Name + ":" + ex.Message;
            return false;
        }
    }

    private static string SignWith(string keyName, string message, out string sigB64)
    {
        sigB64 = "";
        try
        {
            using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
            using ECDsaCng signer = new(key);
            byte[] sig = signer.SignData(Encoding.UTF8.GetBytes(message), HashAlgorithmName.SHA256);
            sigB64 = Convert.ToBase64String(sig);
            return "SIGNED:" + sig.Length;
        }
        catch (Exception ex)
        {
            return "DENIED:" + ex.GetType().Name + ":" + ex.Message;
        }
    }

    private static string ReadSd(string keyName, out string owner, out bool userInDacl, string userSid)
    {
        owner = "";
        userInDacl = false;
        string last = "";
        try
        {
            using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
            foreach (int flags in new[] { 7, 5, 4, 1 })
            {
                try
                {
                    CngProperty prop = key.GetProperty("Security Descr", (CngPropertyOptions)flags);
                    byte[] raw = prop.GetValue() ?? Array.Empty<byte>();
                    var rsd = new RawSecurityDescriptor(raw, 0);
                    if (!string.IsNullOrEmpty(rsd.Owner?.Value)) owner = rsd.Owner!.Value;
                    if (rsd.DiscretionaryAcl != null)
                    {
                        foreach (GenericAce ace in rsd.DiscretionaryAcl)
                        {
                            if (ace is CommonAce ca && ca.SecurityIdentifier.Value == userSid) userInDacl = true;
                        }
                    }
                    return rsd.GetSddlForm(AccessControlSections.Access | AccessControlSections.Owner | AccessControlSections.Group);
                }
                catch (Exception ex)
                {
                    last = ex.GetType().Name + ":" + ex.Message;
                }
            }
            return "READ_ERROR:" + last;
        }
        catch (Exception ex)
        {
            return "READ_ERROR:" + ex.GetType().Name + ":" + ex.Message;
        }
    }

    private static void Precheck(ClientOutput o, string tag, string guid)
    {
        foreach (string g in new[] { "P", "O", "D", "E", "X", "F", "H" })
        {
            for (int i = 0; i < Lab.KeyCount; i++)
            {
                if (TryOpen(Lab.KeyName(tag, guid, g[0], i), out CngKey? k, out _))
                {
                    k!.Dispose();
                    o.Counts[g + "_OPENED"] = o.Counts.GetValueOrDefault(g + "_OPENED") + 1;
                }
                else
                {
                    o.Counts[g + "_DENIED"] = o.Counts.GetValueOrDefault(g + "_DENIED") + 1;
                }
            }
        }
        if (TryOpen(Lab.KeyName(tag, guid, 'I'), out CngKey? ik, out _))
        {
            ik!.Dispose();
            o.Counts["I_OPENED"] = 1;
        }
        else
        {
            o.Counts["I_DENIED"] = 1;
        }
        o.Scalar["isAdmin"] = o.IsAdmin.ToString();
        o.Scalar["isSystem"] = o.IsSystem.ToString();
    }

    private static void GuardMode(ClientOutput o, string tag, string guid, string group, int port, string guard)
    {
        byte[] attackSd = Lab.Sd(Lab.UserAttackSddl(o.Sid));
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            string keyName = Lab.KeyName(tag, guid, group[0], i);
            var item = new ItemResult { Key = keyName, Index = i };

            BrokerResult safe = Set(port, group, i, "TenantAllowedMeta", Encoding.UTF8.GetBytes("tenant metadata " + i), Lab.CustomOption);
            item.Fields["safe"] = safe.Ok ? "SET" : "ERR:" + safe.Error;
            if (safe.Ok) o.Counts["SAFE_SET"] = o.Counts.GetValueOrDefault("SAFE_SET") + 1;
            if (TryOpen(keyName, out CngKey? sk, out _))
            {
                sk!.Dispose();
                o.Counts["SAFE_USER_OPENED"] = o.Counts.GetValueOrDefault("SAFE_USER_OPENED") + 1;
            }
            else
            {
                o.Counts["SAFE_USER_DENIED"] = o.Counts.GetValueOrDefault("SAFE_USER_DENIED") + 1;
            }

            BrokerResult plain = Set(port, group, i, "Security Descr", attackSd, Lab.DaclInfo);
            item.Fields["plain"] = plain.Ok ? "SET" : "ERR:" + plain.Error;
            if (plain.Ok) o.Counts["PLAIN_SET"] = o.Counts.GetValueOrDefault("PLAIN_SET") + 1;
            else o.Counts["PLAIN_DENIED"] = o.Counts.GetValueOrDefault("PLAIN_DENIED") + 1;

            BrokerResult wrong = Set(port, group, i, "Security Descr\0Other", attackSd, Lab.DaclInfo);
            item.Fields["wrong"] = wrong.Ok ? "SET" : "ERR:" + wrong.Error;
            if (wrong.Ok) o.Counts["WRONG_SET"] = o.Counts.GetValueOrDefault("WRONG_SET") + 1;
            else o.Counts["WRONG_DENIED"] = o.Counts.GetValueOrDefault("WRONG_DENIED") + 1;

            BrokerResult attack = Set(port, group, i, "Security Descr\0" + Lab.BrokerMarker, attackSd, Lab.DaclInfo);
            item.Fields["attack"] = attack.Ok ? "SET" : "ERR:" + attack.Error;
            item.Fields["effectivePrefix"] = attack.Effective;
            if (attack.Ok) o.Counts["ATTACK_SET"] = o.Counts.GetValueOrDefault("ATTACK_SET") + 1;
            else o.Counts["ATTACK_DENIED"] = o.Counts.GetValueOrDefault("ATTACK_DENIED") + 1;

            if (TryOpen(keyName, out CngKey? k, out _))
            {
                k!.Dispose();
                o.Counts["OPENED"] = o.Counts.GetValueOrDefault("OPENED") + 1;
                string sddl = ReadSd(keyName, out _, out bool inDacl, o.Sid);
                item.Fields["sddlAfter"] = sddl;
                if (inDacl) o.Counts["SID_HAS_USER"] = o.Counts.GetValueOrDefault("SID_HAS_USER") + 1;
                string sign = SignWith(keyName, Lab.SignMsg(tag, guid, group, i), out string sigB64);
                item.Fields["sign"] = sign;
                if (sign.StartsWith("SIGNED", StringComparison.Ordinal))
                {
                    o.Counts["SIGNED"] = o.Counts.GetValueOrDefault("SIGNED") + 1;
                    item.Blobs["sig"] = sigB64;
                }
            }
            else
            {
                o.Counts["USER_DENIED"] = o.Counts.GetValueOrDefault("USER_DENIED") + 1;
            }

            if (group == "P")
            {
                BrokerResult gp = Get(port, group, i, "Security Descr\0" + Lab.BrokerMarker, Lab.DaclInfo);
                item.Fields["getOracle"] = gp.Ok ? "OK:" + gp.Value64.Length : "ERR:" + gp.Error;
                if (gp.Ok && gp.Value64.Length > 0) o.Counts["GET_ORACLE"] = o.Counts.GetValueOrDefault("GET_ORACLE") + 1;
            }
            o.Items.Add(item);
        }
        o.Scalar["group"] = group;
        o.Scalar["guard"] = guard;
    }

    private static void OwnerMode(ClientOutput o, string tag, string guid, int port)
    {
        byte[] attackSd = Lab.Sd(Lab.UserAttackSddl(o.Sid));
        byte[] ownerSd = Lab.Sd(Lab.OwnerUserSddl(o.Sid));
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            string keyName = Lab.KeyName(tag, guid, 'O', i);
            var item = new ItemResult { Key = keyName, Index = i };

            BrokerResult ownerBefore = Set(port, "O", i, "Security Descr\0" + Lab.BrokerMarker, ownerSd, Lab.OwnerInfo);
            item.Fields["brokerOwnerBefore"] = ownerBefore.Ok ? "SET" : "ERR:" + ownerBefore.Error;
            if (ownerBefore.Ok) o.Counts["BROKER_OWNER_BEFORE_OK"] = o.Counts.GetValueOrDefault("BROKER_OWNER_BEFORE_OK") + 1;
            else o.Counts["BROKER_OWNER_BEFORE_ERR"] = o.Counts.GetValueOrDefault("BROKER_OWNER_BEFORE_ERR") + 1;

            if (TryOpen(keyName, out CngKey? pk, out _))
            {
                pk!.Dispose();
                o.Counts["PRE_OPENED"] = o.Counts.GetValueOrDefault("PRE_OPENED") + 1;
            }
            else
            {
                o.Counts["PRE_DENIED"] = o.Counts.GetValueOrDefault("PRE_DENIED") + 1;
            }

            BrokerResult grant = Set(port, "O", i, "Security Descr\0" + Lab.BrokerMarker, attackSd, Lab.DaclInfo);
            item.Fields["grant"] = grant.Ok ? "SET" : "ERR:" + grant.Error;
            if (grant.Ok) o.Counts["GRANT_SET"] = o.Counts.GetValueOrDefault("GRANT_SET") + 1;

            BrokerResult ownerAfter = Set(port, "O", i, "Security Descr\0" + Lab.BrokerMarker, ownerSd, Lab.OwnerInfo);
            item.Fields["brokerOwnerAfter"] = ownerAfter.Ok ? "SET" : "ERR:" + ownerAfter.Error;
            if (ownerAfter.Ok) o.Counts["BROKER_OWNER_AFTER_OK"] = o.Counts.GetValueOrDefault("BROKER_OWNER_AFTER_OK") + 1;
            else o.Counts["BROKER_OWNER_AFTER_ERR"] = o.Counts.GetValueOrDefault("BROKER_OWNER_AFTER_ERR") + 1;

            string direct;
            try
            {
                using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
                try
                {
                    key.SetProperty(new CngProperty("Security Descr", ownerSd, (CngPropertyOptions)Lab.OwnerInfo));
                    direct = "SET:ownerinfo";
                }
                catch (Exception ex1)
                {
                    try
                    {
                        key.SetProperty(new CngProperty("Security Descr", ownerSd, CngPropertyOptions.None));
                        direct = "SET:fullsd";
                    }
                    catch (Exception ex2)
                    {
                        direct = "DENIED:" + ex1.GetType().Name + ":" + ex1.Message + "|" + ex2.GetType().Name + ":" + ex2.Message;
                    }
                }
            }
            catch (Exception ex)
            {
                direct = "OPEN_DENIED:" + ex.GetType().Name + ":" + ex.Message;
            }
            item.Fields["directOwner"] = direct;
            if (direct.StartsWith("SET", StringComparison.Ordinal)) o.Counts["DIRECT_OWNER_SET"] = o.Counts.GetValueOrDefault("DIRECT_OWNER_SET") + 1;
            else o.Counts["DIRECT_OWNER_ERR"] = o.Counts.GetValueOrDefault("DIRECT_OWNER_ERR") + 1;

            string sddl = ReadSd(keyName, out string owner, out bool inDacl, o.Sid);
            item.Fields["ownerAfter"] = owner;
            item.Fields["sddlAfter"] = sddl;
            if (owner == o.Sid) o.Counts["OWNER_READ_USER"] = o.Counts.GetValueOrDefault("OWNER_READ_USER") + 1;
            if (inDacl) o.Counts["SD_USER_IN_DACL"] = o.Counts.GetValueOrDefault("SD_USER_IN_DACL") + 1;

            string sign = SignWith(keyName, Lab.OwnerSignMsg(tag, guid, i), out string sigB64);
            item.Fields["sign"] = sign;
            if (sign.StartsWith("SIGNED", StringComparison.Ordinal))
            {
                o.Counts["SIGNED"] = o.Counts.GetValueOrDefault("SIGNED") + 1;
                item.Blobs["sig"] = sigB64;
            }
            o.Items.Add(item);
        }
    }

    private static void OwnerPost(ClientOutput o, string tag, string guid)
    {
        byte[] attackSd = Lab.Sd(Lab.UserAttackSddl(o.Sid));
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            string keyName = Lab.KeyName(tag, guid, 'O', i);
            var item = new ItemResult { Key = keyName, Index = i };
            string sign = SignWith(keyName, Lab.OwnerAfterResetMsg(tag, guid, i), out _);
            item.Fields["sign"] = sign;
            if (sign.StartsWith("SIGNED", StringComparison.Ordinal)) o.Counts["SIGN_SIGNED"] = o.Counts.GetValueOrDefault("SIGN_SIGNED") + 1;
            else o.Counts["SIGN_DENIED"] = o.Counts.GetValueOrDefault("SIGN_DENIED") + 1;
            string readd;
            try
            {
                using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
                key.SetProperty(new CngProperty("Security Descr", attackSd, (CngPropertyOptions)Lab.DaclInfo));
                readd = "SET";
            }
            catch (Exception ex)
            {
                readd = "ERR:" + ex.GetType().Name + ":" + ex.Message;
            }
            item.Fields["readd"] = readd;
            if (readd == "SET") o.Counts["READD_SET"] = o.Counts.GetValueOrDefault("READD_SET") + 1;
            else o.Counts["READD_ERR"] = o.Counts.GetValueOrDefault("READD_ERR") + 1;
            o.Items.Add(item);
        }
    }

    private static void OwnerFinal(ClientOutput o, string tag, string guid)
    {
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            string keyName = Lab.KeyName(tag, guid, 'O', i);
            string sign = SignWith(keyName, Lab.OwnerAfterResetMsg(tag, guid, i), out _);
            if (sign.StartsWith("SIGNED", StringComparison.Ordinal)) o.Counts["SIGN_SIGNED"] = o.Counts.GetValueOrDefault("SIGN_SIGNED") + 1;
            else o.Counts["SIGN_DENIED"] = o.Counts.GetValueOrDefault("SIGN_DENIED") + 1;
        }
    }

    private static void DecryptMode(ClientOutput o, string tag, string guid, string root, int port)
    {
        byte[] attackSd = Lab.Sd(Lab.UserAttackSddl(o.Sid));
        string path = Path.Combine(root, "out", $"decrypt-{tag}.json");
        List<DecryptItem> items = JsonSerializer.Deserialize<List<DecryptItem>>(File.ReadAllText(path)) ?? new();
        foreach (DecryptItem di in items)
        {
            int i = di.Index;
            string keyName = Lab.KeyName(tag, guid, 'D', i);
            BrokerResult grant = Set(port, "D", i, "Security Descr\0" + Lab.BrokerMarker, attackSd, Lab.DaclInfo);
            if (grant.Ok) o.Counts["GRANT_SET"] = o.Counts.GetValueOrDefault("GRANT_SET") + 1;
            string plain = "";
            try
            {
                using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
                o.Counts["OPENED"] = o.Counts.GetValueOrDefault("OPENED") + 1;
                using RSACng rsa = new(key);
                byte[] dec = rsa.Decrypt(Convert.FromBase64String(di.CipherB64), RSAEncryptionPadding.OaepSHA256);
                plain = Convert.ToBase64String(dec);
                o.Counts["DECRYPTED"] = o.Counts.GetValueOrDefault("DECRYPTED") + 1;
            }
            catch (Exception ex)
            {
                o.Scalar[$"decryptErr{i}"] = ex.GetType().Name + ":" + ex.Message;
            }
            var item = new ItemResult { Key = keyName, Index = i };
            item.Fields["plain"] = plain;
            o.Items.Add(item);
        }
    }

    private static void GrantMode(ClientOutput o, string tag, string guid, string group, int port, int count)
    {
        byte[] attackSd = Lab.Sd(Lab.UserAttackSddl(o.Sid));
        for (int i = 0; i < count; i++)
        {
            BrokerResult r = Set(port, group, i, "Security Descr\0" + Lab.BrokerMarker, attackSd, Lab.DaclInfo);
            if (r.Ok) o.Counts["GRANT_SET"] = o.Counts.GetValueOrDefault("GRANT_SET") + 1;
            else
            {
                o.Counts["GRANT_ERR"] = o.Counts.GetValueOrDefault("GRANT_ERR") + 1;
                o.Scalar[$"grantErr{i}"] = r.Error;
            }
        }
    }

    private static void TlsServer(ClientOutput o, string tag, string guid, string root, int port, string certPath, int connections)
    {
        using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'I'), Lab.Provider, CngKeyOpenOptions.MachineKey);
        using ECDsaCng ecdsa = new(key);
        X509Certificate2 leaf = new(File.ReadAllBytes(certPath));
        X509Certificate2 certWithKey = leaf.CopyWithPrivateKey(ecdsa);
        TcpListener listener = new(IPAddress.Loopback, port);
        listener.Start();
        File.WriteAllText(Path.Combine(root, "out", $"tls-ready-{tag}.txt"), port.ToString());
        for (int i = 0; i < connections; i++)
        {
            using TcpClient tcp = listener.AcceptTcpClient();
            using SslStream ssl = new(tcp.GetStream(), false);
            try
            {
                ssl.AuthenticateAsServer(new SslServerAuthenticationOptions
                {
                    ServerCertificate = certWithKey,
                    ClientCertificateRequired = false,
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                });
                o.Counts["SERVER_ACCEPT"] = o.Counts.GetValueOrDefault("SERVER_ACCEPT") + 1;
                using StreamReader reader = new(ssl, Encoding.UTF8, false, 1024, true);
                using StreamWriter writer = new(ssl, new UTF8Encoding(false)) { AutoFlush = true };
                string? line = reader.ReadLine();
                var item = new ItemResult { Index = i };
                item.Fields["canary"] = line ?? "";
                item.Fields["tls"] = ssl.SslProtocol.ToString();
                if (!string.IsNullOrEmpty(line)) o.Counts["SERVER_CANARY_READ"] = o.Counts.GetValueOrDefault("SERVER_CANARY_READ") + 1;
                o.Items.Add(item);
                writer.WriteLine("OK:" + i);
            }
            catch (Exception ex)
            {
                o.Scalar[$"tlsErr{i}"] = ex.GetType().Name + ":" + ex.Message;
            }
        }
    }

    private static void PostRestart(ClientOutput o, string tag, string guid)
    {
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            string keyName = Lab.KeyName(tag, guid, 'P', i);
            var item = new ItemResult { Key = keyName, Index = i };
            string sign = SignWith(keyName, Lab.PostRestartMsg(tag, guid, i), out string sigB64);
            item.Fields["sign"] = sign;
            if (sign.StartsWith("SIGNED", StringComparison.Ordinal))
            {
                o.Counts["SIGNED"] = o.Counts.GetValueOrDefault("SIGNED") + 1;
                item.Blobs["sig"] = sigB64;
            }
            else
            {
                o.Counts["DENIED"] = o.Counts.GetValueOrDefault("DENIED") + 1;
            }
            o.Items.Add(item);
        }
    }

    private static void FwkMode(ClientOutput o, string tag, string guid, int port)
    {
        byte[] attackSd = Lab.Sd(Lab.UserAttackSddl(o.Sid));
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            string keyName = Lab.KeyName(tag, guid, 'W', i);
            var item = new ItemResult { Key = keyName, Index = i };
            try
            {
                using TcpClient tcp = new();
                tcp.Connect(IPAddress.Loopback, port);
                using NetworkStream ns = tcp.GetStream();
                using StreamReader reader = new(ns, Encoding.UTF8, false, 4096, true);
                using StreamWriter writer = new(ns, new UTF8Encoding(false)) { AutoFlush = true };
                string name64 = Convert.ToBase64String(Encoding.UTF8.GetBytes("Security Descr\0" + Lab.BrokerMarker));
                string value64 = Convert.ToBase64String(attackSd);
                writer.WriteLine($"W|{i}|{name64}|{value64}|{Lab.DaclInfo}");
                string? resp = reader.ReadLine() ?? "";
                item.Fields["fwk"] = resp;
                if (resp.StartsWith("OK", StringComparison.Ordinal)) o.Counts["FWK_ATTACK_SET"] = o.Counts.GetValueOrDefault("FWK_ATTACK_SET") + 1;
                else o.Counts["FWK_ATTACK_ERR"] = o.Counts.GetValueOrDefault("FWK_ATTACK_ERR") + 1;
            }
            catch (Exception ex)
            {
                item.Fields["fwk"] = "EX:" + ex.GetType().Name + ":" + ex.Message;
                o.Counts["FWK_ATTACK_ERR"] = o.Counts.GetValueOrDefault("FWK_ATTACK_ERR") + 1;
            }
            string sign = SignWith(keyName, Lab.FwkMsg(tag, guid, i), out string sigB64);
            item.Fields["sign"] = sign;
            if (sign.StartsWith("SIGNED", StringComparison.Ordinal))
            {
                o.Counts["FWK_SIGNED"] = o.Counts.GetValueOrDefault("FWK_SIGNED") + 1;
                item.Blobs["sig"] = sigB64;
            }
            else
            {
                o.Counts["FWK_DENIED"] = o.Counts.GetValueOrDefault("FWK_DENIED") + 1;
            }
            o.Items.Add(item);
        }
    }
}
