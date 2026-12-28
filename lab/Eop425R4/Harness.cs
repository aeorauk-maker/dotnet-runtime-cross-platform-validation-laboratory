using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Eop425R4;

internal static class Harness
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };
    private static readonly string[] Guards = { "contains", "endswith", "exactdeny", "fixed", "prefixdeny" };
    private static readonly char[] GuardGroups = { 'P', 'E', 'X', 'F', 'H' };

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID_AND_ATTRIBUTES
    {
        public LUID Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES_ONE
    {
        public int PrivilegeCount;
        public LUID_AND_ATTRIBUTES Privilege;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string? systemName, string name, out LUID luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr tokenHandle, bool disableAllPrivileges,
        ref TOKEN_PRIVILEGES_ONE newState, int bufferLength, IntPtr previousState, IntPtr returnLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr processHandle, uint desiredAccess, out IntPtr tokenHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    private static string ExePath => Environment.ProcessPath ?? throw new InvalidOperationException("no process path");

    private static string GuardPort(int basePort, string guard) => (basePort + Array.IndexOf(Guards, guard)).ToString();

    public static int ManualSetup(string[] args)
    {
        if (args.Length < 5)
        {
            Console.WriteLine("manual-setup args: manual-setup <tag> <guid> <root> <port>");
            return 2;
        }
        string tag = args[1], guid = args[2], root = args[3];
        int port = int.Parse(args[4]);
        try
        {
            Directory.CreateDirectory(root);
            Directory.CreateDirectory(Path.Combine(root, "svc"));
            Directory.CreateDirectory(Path.Combine(root, "out"));
            Directory.CreateDirectory(Path.Combine(root, "trusted"));
            byte[] initialSd = Lab.Sd(Lab.InitialSddl);
            for (int i = 0; i < Lab.KeyCount; i++)
            {
                CreateKey(Lab.KeyName(tag, guid, 'P', i), CngAlgorithm.ECDsaP256, CngKeyUsages.Signing, CngExportPolicies.None, initialSd);
            }
            string svc = $"Eop425R4{tag}contains";
            InstallService(svc, tag, guid, port.ToString(), "contains");
            StartService(svc);
            WaitReady(tag, "contains");
            string health = Health(port.ToString());
            var setup = new Dictionary<string, object?>
            {
                ["tag"] = tag,
                ["guid"] = guid,
                ["service"] = svc,
                ["port"] = port,
                ["keys"] = Lab.KeyCount,
                ["health"] = health,
            };
            File.WriteAllText(Path.Combine(root, "out", "manual-setup.json"), JsonSerializer.Serialize(setup, Lab.JsonOpts));
            Console.WriteLine($"MANUAL_SETUP_OK keys={Lab.KeyCount} service={svc} port={port} health={health}");
            return 0;
        }
        catch (Exception ex)
        {
            Console.WriteLine("MANUAL_SETUP_ERR=" + ex);
            return 1;
        }
    }

    public static int Cleanup(string[] args)
    {
        if (args.Length < 4) return 2;
        return CleanupCore(args[1], args[2], args[3]);
    }

    private static int CleanupCore(string tag, string guid, string root)
    {
        foreach (string g in Guards)
        {
            try { StopService(tag, $"Eop425R4{tag}{g}"); } catch { }
            try { RunSc("delete", $"Eop425R4{tag}{g}"); } catch { }
        }
        int deleted = 0, absent = 0, errors = 0;
        var names = new List<string>();
        foreach (char g in new[] { 'P', 'O', 'D', 'E', 'X', 'F', 'H', 'V', 'W' })
        {
            for (int i = 0; i < Lab.KeyCount; i++) names.Add(Lab.KeyName(tag, guid, g, i));
        }
        names.Add(Lab.KeyName(tag, guid, 'I'));
        foreach (string name in names)
        {
            try
            {
                if (!CngKey.Exists(name, Lab.Provider, CngKeyOpenOptions.MachineKey))
                {
                    absent++;
                    continue;
                }
                using CngKey key = CngKey.Open(name, Lab.Provider, CngKeyOpenOptions.MachineKey);
                key.Delete();
                deleted++;
            }
            catch
            {
                errors++;
            }
        }
        int roots = RemoveRootCerts(tag, root);
        Console.WriteLine($"CLEANUP tag={tag} deleted={deleted} absent={absent} errors={errors} rootsRemoved={roots}");
        return 0;
    }

    public static int Run(string[] args)
    {
        if (args.Length < 8)
        {
            Console.WriteLine("run args: run <tag> <guid> <root> <user> <pass> <basePort> <doFwk>");
            return 2;
        }
        string tag = args[1];
        string guid = args[2];
        string root = args[3];
        string user = args[4];
        string pass = args[5];
        int basePort = int.Parse(args[6]);
        bool doFwk = args[7] == "1";

        var s = new Summary
        {
            Tag = tag,
            Guid = guid,
            Runtime = RuntimeInformation.FrameworkDescription,
            User = user,
            RunAtUtc = DateTime.UtcNow.ToString("O"),
        };
        bool useFreshCleanup = false;
        var pSpki = new Dictionary<int, byte[]>();

        void C(string key, int value) => s.Counts[key] = value;
        void F(string key, bool value) => s.Flags[key] = value;
        void N(string key, string value) => s.Notes[key] = value;
        void Expect(string key, int actual, int expected)
        {
            C(key, actual);
            F(key + "_OK", actual == expected);
            if (actual != expected) s.Failures.Add($"{key}: actual={actual} expected={expected}");
        }
        void ExpectTrue(string key, bool value)
        {
            F(key, value);
            if (!value) s.Failures.Add(key + ": false");
        }

        try
        {
            Directory.CreateDirectory(root);
            Directory.CreateDirectory(Path.Combine(root, "svc"));
            Directory.CreateDirectory(Path.Combine(root, "out"));
            Directory.CreateDirectory(Path.Combine(root, "trusted"));
            Directory.CreateDirectory(Path.Combine(root, "logs"));

            string fwkExe = Path.Combine(root, "fwk", "FwBroker.exe");
            if (doFwk && !File.Exists(fwkExe))
            {
                N("FWK_SKIPPED", "FwBroker.exe absent");
                doFwk = false;
            }

            byte[] initialSd = Lab.Sd(Lab.InitialSddl);
            foreach (char g in new[] { 'P', 'O', 'E', 'X', 'F', 'H', 'V' })
            {
                for (int i = 0; i < Lab.KeyCount; i++)
                {
                    CreateKey(Lab.KeyName(tag, guid, g, i), CngAlgorithm.ECDsaP256, CngKeyUsages.Signing, CngExportPolicies.None, initialSd);
                }
            }
            for (int i = 0; i < Lab.KeyCount; i++)
            {
                CreateKey(Lab.KeyName(tag, guid, 'D', i), CngAlgorithm.Rsa, CngKeyUsages.Decryption, CngExportPolicies.None, initialSd, 2048);
            }
            CreateKey(Lab.KeyName(tag, guid, 'I'), CngAlgorithm.ECDsaP256, CngKeyUsages.Signing, CngExportPolicies.None, initialSd);
            if (doFwk)
            {
                for (int i = 0; i < Lab.KeyCount; i++)
                {
                    CreateKey(Lab.KeyName(tag, guid, 'W', i), CngAlgorithm.ECDsaP256, CngKeyUsages.Signing, CngExportPolicies.None, initialSd);
                }
            }
            C("KEYS_CREATED", doFwk ? 9 * Lab.KeyCount + 1 : 8 * Lab.KeyCount + 1);

            byte[] identitySpki = GetIdentitySpki(tag, guid);
            (X509Certificate2 rootCert, X509Certificate2 leafCert) = CreateAndInstallCerts(tag, guid, root, identitySpki);
            N("ROOT_THUMBPRINT", rootCert.Thumbprint);
            N("LEAF_THUMBPRINT", leafCert.Thumbprint);

            foreach (string guard in Guards)
            {
                string port = GuardPort(basePort, guard);
                string svc = $"Eop425R4{tag}{guard}";
                InstallService(svc, tag, guid, port, guard);
                StartService(svc);
                WaitReady(tag, guard);
                string health = Health(port);
                N($"HEALTH_{guard.ToUpperInvariant()}", health);
                if (guard == "contains")
                {
                    string qc = ScQc(svc);
                    string startLine = qc.Split('\n').FirstOrDefault(l => l.Contains("SERVICE_START_NAME", StringComparison.OrdinalIgnoreCase))?.Trim() ?? "";
                    N("SERVICE_START_NAME_LINE", startLine);
                    N("SERVICE_HEALTH", health);
                    ExpectTrue("SERVICE_IS_SYSTEM", health.Contains("\"isSystem\":true", StringComparison.OrdinalIgnoreCase));
                }
            }

            // .NET Framework 4.8 SYSTEM broker starts before the user tests.
            if (doFwk)
            {
                int fwkPort = 17450;
                RunSchtasks("create", "Eop425R4Fw" + tag, fwkExe, tag, guid, fwkPort);
                RunSchtasks("run", "Eop425R4Fw" + tag, "", tag, guid, fwkPort);
                DateTime deadline = DateTime.UtcNow.AddSeconds(60);
                string fwkInfo = "";
                while (DateTime.UtcNow < deadline)
                {
                    string p = Path.Combine(root, "out", "fwkinfo.txt");
                    if (File.Exists(p))
                    {
                        fwkInfo = File.ReadAllText(p);
                        if (fwkInfo.Contains("FWK_READY", StringComparison.Ordinal)) break;
                    }
                    Thread.Sleep(500);
                }
                N("FWK_INFO", fwkInfo);
                ExpectTrue("FWK_BROKER_READY", fwkInfo.Contains("FWK_READY", StringComparison.Ordinal));
            }

            ClientOutput pre = RunClient(user, pass, tag, guid, root, "precheck");
            ExpectTrue("USER_NOT_ADMIN", !pre.IsAdmin);
            ExpectTrue("USER_NOT_SYSTEM", !pre.IsSystem);
            N("USER_SID", pre.Sid);
            N("USER_NAME", pre.User);
            foreach (char g in new[] { 'P', 'O', 'D', 'E', 'X', 'F', 'H' })
            {
                Expect($"PRECHECK_{g}_DENIED", pre.Counts.GetValueOrDefault(g + "_DENIED"), Lab.KeyCount);
            }
            Expect("PRECHECK_I_DENIED", pre.Counts.GetValueOrDefault("I_DENIED"), 1);

            // Guard-shape matrix.
            foreach (int gidx in Enumerable.Range(0, Guards.Length))
            {
                string guard = Guards[gidx];
                char group = GuardGroups[gidx];
                string port = GuardPort(basePort, guard);
                ClientOutput g = RunClient(user, pass, tag, guid, root, "guard", group.ToString(), port, guard);
                string pfx = guard.ToUpperInvariant();
                Expect($"{pfx}_SAFE_SET", g.Counts.GetValueOrDefault("SAFE_SET"), Lab.KeyCount);
                Expect($"{pfx}_PLAIN_DENIED", g.Counts.GetValueOrDefault("PLAIN_DENIED"), Lab.KeyCount);
                Expect($"{pfx}_SAFE_USER_DENIED", g.Counts.GetValueOrDefault("SAFE_USER_DENIED"), Lab.KeyCount);
                bool grants = guard is "contains" or "endswith" or "exactdeny";
                if (grants)
                {
                    Expect($"{pfx}_ATTACK_SET", g.Counts.GetValueOrDefault("ATTACK_SET"), Lab.KeyCount);
                    Expect($"{pfx}_OPENED", g.Counts.GetValueOrDefault("OPENED"), Lab.KeyCount);
                    Expect($"{pfx}_SID_HAS_USER", g.Counts.GetValueOrDefault("SID_HAS_USER"), Lab.KeyCount);
                    Expect($"{pfx}_SIGNED", g.Counts.GetValueOrDefault("SIGNED"), Lab.KeyCount);
                    int verified = VerifySigs(g, group.ToString(), tag, guid, "sign");
                    Expect($"{pfx}_ADMIN_VERIFIED", verified, Lab.KeyCount);
                    if (guard == "exactdeny")
                    {
                        Expect($"{pfx}_WRONG_SET", g.Counts.GetValueOrDefault("WRONG_SET"), Lab.KeyCount);
                    }
                    else
                    {
                        Expect($"{pfx}_WRONG_DENIED", g.Counts.GetValueOrDefault("WRONG_DENIED"), Lab.KeyCount);
                    }
                }
                else
                {
                    Expect($"{pfx}_ATTACK_DENIED", g.Counts.GetValueOrDefault("ATTACK_DENIED"), Lab.KeyCount);
                    Expect($"{pfx}_USER_DENIED", g.Counts.GetValueOrDefault("USER_DENIED"), Lab.KeyCount);
                    if (guard == "fixed")
                    {
                        Expect($"{pfx}_WRONG_DENIED", g.Counts.GetValueOrDefault("WRONG_DENIED"), Lab.KeyCount);
                    }
                }
                if (guard == "contains")
                {
                    Expect("CONTAINS_GET_ORACLE", g.Counts.GetValueOrDefault("GET_ORACLE"), Lab.KeyCount);
                    if (g.Items.Count > 0) N("CONTAINS_FIRST_ATTACK", g.Items[0].Fields.GetValueOrDefault("attack", ""));
                }
            }

            // On-disk CNG key-file ACL for P keys after the grant.
            int keyFileFound = 0, keyFileUser = 0;
            for (int i = 0; i < Lab.KeyCount; i++)
            {
                try
                {
                    using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'P', i), Lab.Provider, CngKeyOpenOptions.MachineKey);
                    string unique = key.UniqueName;
                    string[] cands =
                    {
                        Path.Combine(@"C:\ProgramData\Microsoft\Crypto\Keys", unique),
                        Path.Combine(@"C:\ProgramData\Microsoft\Crypto\RSA\MachineKeys", unique),
                    };
                    string? found = cands.FirstOrDefault(File.Exists);
                    if (found != null)
                    {
                        keyFileFound++;
                        string acl = GetAclText(found);
                        if (acl.Contains(pre.Sid, StringComparison.OrdinalIgnoreCase)) keyFileUser++;
                        if (i == 0) N("KEYFILE_PATH", found);
                    }
                }
                catch (Exception ex)
                {
                    N($"KEYFILE_ERR_{i}", ex.GetType().Name + ":" + ex.Message);
                }
            }
            C("KEYFILE_FOUND", keyFileFound);
            C("KEYFILE_ACL_HAS_USER", keyFileUser);

            // Persistence: restart the LocalSystem broker and sign without the broker.
            try { File.Delete(Path.Combine(root, "svc", $"ready-{tag}-contains.txt")); } catch { }
            StopService(tag, "Eop425R4" + tag + "contains");
            StartService("Eop425R4" + tag + "contains");
            WaitReady(tag, "contains");
            ClientOutput pr = RunClient(user, pass, tag, guid, root, "postrestart");
            Expect("P_SIGN_AFTER_SERVICE_RESTART", pr.Counts.GetValueOrDefault("SIGNED"), Lab.KeyCount);
            int prVerified = VerifySigs(pr, "P", tag, guid, "post");
            Expect("P_VERIFY_AFTER_SERVICE_RESTART", prVerified, Lab.KeyCount);

            // Owner reconciliation.
            string ownerPort = GuardPort(basePort, "contains");
            ClientOutput ow = RunClient(user, pass, tag, guid, root, "owner", ownerPort);
            Expect("OWNER_PRE_DENIED", ow.Counts.GetValueOrDefault("PRE_DENIED"), Lab.KeyCount);
            Expect("OWNER_BROKER_BEFORE_ERR", ow.Counts.GetValueOrDefault("BROKER_OWNER_BEFORE_ERR"), Lab.KeyCount);
            Expect("OWNER_BROKER_BEFORE_OK", ow.Counts.GetValueOrDefault("BROKER_OWNER_BEFORE_OK"), 0);
            Expect("OWNER_GRANT_SET", ow.Counts.GetValueOrDefault("GRANT_SET"), Lab.KeyCount);
            Expect("OWNER_BROKER_AFTER_ERR", ow.Counts.GetValueOrDefault("BROKER_OWNER_AFTER_ERR"), Lab.KeyCount);
            Expect("OWNER_BROKER_AFTER_OK", ow.Counts.GetValueOrDefault("BROKER_OWNER_AFTER_OK"), 0);
            Expect("OWNER_DIRECT_SET", ow.Counts.GetValueOrDefault("DIRECT_OWNER_SET"), Lab.KeyCount);
            Expect("OWNER_READ_USER", ow.Counts.GetValueOrDefault("OWNER_READ_USER"), Lab.KeyCount);
            Expect("OWNER_SD_USER_IN_DACL", ow.Counts.GetValueOrDefault("SD_USER_IN_DACL"), Lab.KeyCount);
            Expect("OWNER_SIGNED", ow.Counts.GetValueOrDefault("SIGNED"), Lab.KeyCount);
            int owVerified = VerifySigs(ow, "O", tag, guid, "owner");
            Expect("OWNER_ADMIN_VERIFIED", owVerified, Lab.KeyCount);
            if (ow.Items.Count > 0)
            {
                N("OWNER_BROKER_BEFORE_FIRST", ow.Items[0].Fields.GetValueOrDefault("brokerOwnerBefore", ""));
                N("OWNER_BROKER_AFTER_FIRST", ow.Items[0].Fields.GetValueOrDefault("brokerOwnerAfter", ""));
                N("OWNER_DIRECT_FIRST", ow.Items[0].Fields.GetValueOrDefault("directOwner", ""));
            }
            int resetDacl = ResetDaclAsAdmin(tag, guid);
            Expect("OWNER_ADMIN_DACL_RESET", resetDacl, Lab.KeyCount);
            ClientOutput op = RunClient(user, pass, tag, guid, root, "ownerpost");
            Expect("OWNER_SIGN_AFTER_DACL_RESET_DENIED", op.Counts.GetValueOrDefault("SIGN_DENIED"), Lab.KeyCount);
            Expect("OWNER_SIGN_AFTER_DACL_RESET_SIGNED", op.Counts.GetValueOrDefault("SIGN_SIGNED"), 0);
            Expect("OWNER_READD_AFTER_RESET_ERR", op.Counts.GetValueOrDefault("READD_ERR"), Lab.KeyCount);
            int ownerAdminReset = SetOwnerAndDaclAsAdmin(tag, guid, root);
            Expect("OWNER_ADMIN_OWNER_DACL_RESET", ownerAdminReset, Lab.KeyCount);
            ClientOutput ofc = RunClient(user, pass, tag, guid, root, "ownerfinal");
            Expect("OWNER_FINAL_SIGN_DENIED", ofc.Counts.GetValueOrDefault("SIGN_DENIED"), Lab.KeyCount);

            // Owner mechanism: SeRestorePrivilege explains the broker's ERROR_INVALID_OWNER.
            (int noPrivOk, string noPrivErr) = OwnerWithoutPrivilege(tag, guid, ow.Sid, root);
            Expect("V_OWNER_WITHOUT_PRIV_SET", noPrivOk, 0);
            N("V_OWNER_WITHOUT_PRIV_FIRST", noPrivErr);
            (bool seRestore, bool seTake) = EnablePrivileges();
            F("V_SE_RESTORE_ENABLED", seRestore);
            F("V_SE_TAKE_OWNERSHIP_ENABLED", seTake);
            (int withPrivOk, int resetOk, string detail) = OwnerWithPrivilege(tag, guid, ow.Sid, root);
            Expect("V_OWNER_WITH_PRIV_SET", withPrivOk, Lab.KeyCount);
            Expect("V_OWNER_WITH_PRIV_RESET", resetOk, Lab.KeyCount);
            N("V_OWNER_WITH_PRIV_DETAIL", detail);

            // RSA decryption of an admin-only ciphertext.
            byte[] decryptCipher = new byte[0];
            string decryptPath = Path.Combine(root, "out", $"decrypt-{tag}.json");
            for (int i = 0; i < Lab.KeyCount; i++)
            {
                string secret = Lab.DecryptSecret(tag, guid, i);
                using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'D', i), Lab.Provider, CngKeyOpenOptions.MachineKey);
                using RSACng rsa = new(key);
                byte[] cipher = rsa.Encrypt(Encoding.UTF8.GetBytes(secret), RSAEncryptionPadding.OaepSHA256);
                if (i == 0) decryptCipher = cipher;
                decryptItems.Add(new DecryptItem { Index = i, CipherB64 = Convert.ToBase64String(cipher) });
            }
            File.WriteAllText(decryptPath, JsonSerializer.Serialize(decryptItems, Lab.JsonOpts));
            ClientOutput dc = RunClient(user, pass, tag, guid, root, "decrypt", GuardPort(basePort, "contains"));
            Expect("RSA_GRANT_SET", dc.Counts.GetValueOrDefault("GRANT_SET"), Lab.KeyCount);
            Expect("RSA_OPENED", dc.Counts.GetValueOrDefault("OPENED"), Lab.KeyCount);
            Expect("RSA_DECRYPTED", dc.Counts.GetValueOrDefault("DECRYPTED"), Lab.KeyCount);
            int matched = 0;
            foreach (ItemResult item in dc.Items)
            {
                string expected = Convert.ToBase64String(Encoding.UTF8.GetBytes(Lab.DecryptSecret(tag, guid, item.Index)));
                if (item.Fields.GetValueOrDefault("plain", "") == expected) matched++;
            }
            Expect("RSA_PLAINTEXT_MATCH", matched, Lab.KeyCount);

            // Stock SslStream TLS server impersonation using the SYSTEM identity key.
            ClientOutput gi = RunClient(user, pass, tag, guid, root, "grant", "I", GuardPort(basePort, "contains"), "1");
            Expect("TLS_IDENTITY_GRANT_SET", gi.Counts.GetValueOrDefault("GRANT_SET"), 1);
            string ready = Path.Combine(root, "out", $"tls-ready-{tag}.txt");
            try { File.Delete(ready); } catch { }
            string certPath = Path.Combine(root, "trusted", $"leaf-{tag}.cer");
            int tlsPort = basePort + 9;
            Process tlsProc = StartClient(user, pass, tag, guid, root, "tlsserver", tlsPort.ToString(), certPath, Lab.KeyCount.ToString());
            DateTime tlsDeadline = DateTime.UtcNow.AddSeconds(90);
            while (DateTime.UtcNow < tlsDeadline && !File.Exists(ready)) Thread.Sleep(300);
            ExpectTrue("TLS_SERVER_READY", File.Exists(ready));
            (int tlsAccepted, int tlsDefault, int tlsFallback, string tlsDetail) = AdminTlsClient(tag, guid, rootCert, leafCert, tlsPort, Lab.KeyCount);
            Expect("TLS_CLIENT_ACCEPTED", tlsAccepted, Lab.KeyCount);
            N("TLS_CLIENT_DEFAULT_OK", tlsDefault.ToString());
            N("TLS_CLIENT_FALLBACK_OK", tlsFallback.ToString());
            N("TLS_CLIENT_DETAIL", tlsDetail);
            if (!tlsProc.WaitForExit(90000))
            {
                try { tlsProc.Kill(true); } catch { }
            }
            ClientOutput ts = ReadClient(tag, root, "tlsserver");
            Expect("TLS_SERVER_ACCEPTED", ts.Counts.GetValueOrDefault("SERVER_ACCEPT"), Lab.KeyCount);
            Expect("TLS_SERVER_CANARY_READ", ts.Counts.GetValueOrDefault("SERVER_CANARY_READ"), Lab.KeyCount);
            int canaryMatch = 0;
            foreach (ItemResult item in ts.Items)
            {
                if (item.Fields.GetValueOrDefault("canary", "") == Lab.TlsCanary(tag, guid, item.Index)) canaryMatch++;
            }
            Expect("TLS_SERVER_CANARY_MATCH", canaryMatch, Lab.KeyCount);

            // .NET Framework 4.8 SYSTEM broker attack.
            if (doFwk)
            {
                ClientOutput fw = RunClient(user, pass, tag, guid, root, "fwk", "17450");
                Expect("FWK_ATTACK_SET", fw.Counts.GetValueOrDefault("FWK_ATTACK_SET"), Lab.KeyCount);
                Expect("FWK_SIGNED", fw.Counts.GetValueOrDefault("FWK_SIGNED"), Lab.KeyCount);
                int fwVerified = VerifySigs(fw, "W", tag, guid, "fwk");
                Expect("FWK_ADMIN_VERIFIED", fwVerified, Lab.KeyCount);
                RunSchtasks("end", "Eop425R4Fw" + tag, "", tag, guid, 17450);
                TryKill("FwBroker");
                RunSchtasks("delete", "Eop425R4Fw" + tag, "", tag, guid, 17450);
            }

            // CNG Key Isolation service restart, at the end so a failed restart cannot
            // invalidate the other arms. Export the P public keys first: the long-lived
            // harness process cannot use CNG after KeyIso restarts, but a fresh user
            // process can sign and a plain ECDsa public-key verify needs no CNG handle.
            for (int i = 0; i < Lab.KeyCount; i++)
            {
                using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'P', i), Lab.Provider, CngKeyOpenOptions.MachineKey);
                using ECDsaCng signer = new(key);
                pSpki[i] = signer.ExportSubjectPublicKeyInfo();
            }
            useFreshCleanup = true;
            (bool keyIsoOk, string keyIsoDetail) = RestartKeyIso();
            F("KEYISO_RESTART_OK", keyIsoOk);
            N("KEYISO_RESTART_DETAIL", keyIsoDetail);
            if (keyIsoOk)
            {
                ClientOutput pk = RunClient(user, pass, tag, guid, root, "postrestart");
                Expect("P_SIGN_AFTER_KEYISO_RESTART", pk.Counts.GetValueOrDefault("SIGNED"), Lab.KeyCount);
                var verifyItems = new List<VerifyItem>();
                foreach (ItemResult item in pk.Items)
                {
                    if (!item.Blobs.TryGetValue("sig", out string? sig)) continue;
                    if (!pSpki.TryGetValue(item.Index, out byte[]? pub)) continue;
                    verifyItems.Add(new VerifyItem
                    {
                        Index = item.Index,
                        MessageB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(Lab.PostRestartMsg(tag, guid, item.Index))),
                        SigB64 = sig,
                        SpkiB64 = Convert.ToBase64String(pub),
                    });
                }
                File.WriteAllText(Path.Combine(root, "out", $"verify-input-{tag}.json"), JsonSerializer.Serialize(verifyItems, Lab.JsonOpts));
                VerifyOutput vo = RunVerifyProcess(tag, guid, root);
                Expect("P_VERIFY_AFTER_KEYISO_RESTART", vo.Verified, Lab.KeyCount);
                N("P_VERIFY_AFTER_KEYISO_ERRORS", string.Join("|", vo.Errors));
            }

            C("KEYS_EXPECTED", doFwk ? 9 * Lab.KeyCount + 1 : 8 * Lab.KeyCount + 1);
        }
        catch (Exception ex)
        {
            s.Failures.Add("HARNESS_EXCEPTION: " + ex);
            Console.WriteLine("HARNESS_EXCEPTION=" + ex);
        }
        finally
        {
            try
            {
                if (useFreshCleanup)
                {
                    string fresh = RunCleanupProcess(tag, guid, root);
                    s.Notes["FRESH_CLEANUP_OUTPUT"] = fresh.Trim();
                }
                else
                {
                    CleanupCore(tag, guid, root);
                }
            }
            catch (Exception ex) { s.Failures.Add("CLEANUP_EXCEPTION: " + ex.Message); }
            try { RunSchtasks("delete", "Eop425R4Fw" + tag, "", tag, guid, 17450); } catch { }
            try { TryKill("FwBroker"); } catch { }
        }

        try
        {
            File.WriteAllText(Path.Combine(root, "out", $"summary-{tag}.json"), JsonSerializer.Serialize(s, Lab.JsonOpts));
        }
        catch { }
        Console.WriteLine("SUMMARY_BEGIN tag=" + tag);
        Console.WriteLine(JsonSerializer.Serialize(s, Lab.JsonOpts));
        Console.WriteLine("SUMMARY_END tag=" + tag);
        Console.WriteLine($"FAILURES={s.Failures.Count}");
        return s.Failures.Count == 0 ? 0 : 1;
    }

    private static readonly List<DecryptItem> decryptItems = new();

    private static string GetAclText(string path)
    {
        try
        {
            string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
            var psi = new ProcessStartInfo(ps) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-Command");
            psi.ArgumentList.Add($"(Get-Acl -LiteralPath '{path.Replace("'", "''")}').Access | ForEach-Object {{ try {{ $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value }} catch {{ $_.IdentityReference.Value }} }}");
            using Process p = Process.Start(psi)!;
            string so = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15000);
            return so;
        }
        catch
        {
            return "";
        }
    }

    private static bool TryKill(string name)
    {
        try
        {
            var psi = new ProcessStartInfo("taskkill.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            psi.ArgumentList.Add("/F");
            psi.ArgumentList.Add("/IM");
            psi.ArgumentList.Add(name + ".exe");
            using Process p = Process.Start(psi)!;
            p.WaitForExit(15000);
            return p.ExitCode == 0;
        }
        catch { return false; }
    }

    private static void RunSchtasks(string verb, string taskName, string exe, string tag, string guid, int port)
    {
        var psi = new ProcessStartInfo("schtasks.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        psi.ArgumentList.Add("/" + verb);
        if (verb == "create")
        {
            psi.ArgumentList.Add("/tn"); psi.ArgumentList.Add(taskName);
            psi.ArgumentList.Add("/tr"); psi.ArgumentList.Add($"{exe} {tag} {guid} {port}");
            psi.ArgumentList.Add("/sc"); psi.ArgumentList.Add("ONCE");
            psi.ArgumentList.Add("/st"); psi.ArgumentList.Add("23:59");
            psi.ArgumentList.Add("/ru"); psi.ArgumentList.Add("SYSTEM");
            psi.ArgumentList.Add("/f");
        }
        else
        {
            psi.ArgumentList.Add("/tn"); psi.ArgumentList.Add(taskName);
            if (verb == "delete") psi.ArgumentList.Add("/f");
        }
        using Process p = Process.Start(psi)!;
        string so = p.StandardOutput.ReadToEnd();
        string se = p.StandardError.ReadToEnd();
        p.WaitForExit(30000);
        if (verb == "create" || verb == "run")
        {
            Console.WriteLine($"SCHTASKS {verb} {taskName} exit={p.ExitCode} out={so.Trim()} err={se.Trim()}");
        }
    }

    private static void CreateKey(string name, CngAlgorithm alg, CngKeyUsages usage, CngExportPolicies policy, byte[] initialSd, int? lengthBits = null)
    {
        var parameters = new CngKeyCreationParameters
        {
            Provider = Lab.Provider,
            ExportPolicy = policy,
            KeyUsage = usage,
            KeyCreationOptions = CngKeyCreationOptions.MachineKey,
        };
        if (lengthBits.HasValue)
        {
            parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(lengthBits.Value), CngPropertyOptions.None));
        }
        using CngKey key = CngKey.Create(alg, name, parameters);
        key.SetProperty(new CngProperty("Security Descr", initialSd, (CngPropertyOptions)Lab.DaclInfo));
    }

    private static byte[] GetIdentitySpki(string tag, string guid)
    {
        using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'I'), Lab.Provider, CngKeyOpenOptions.MachineKey);
        using ECDsaCng signer = new(key);
        return signer.ExportSubjectPublicKeyInfo();
    }

    private static (X509Certificate2 root, X509Certificate2 leaf) CreateAndInstallCerts(string tag, string guid, string rootDir, byte[] identitySpki)
    {
        using ECDsa rootKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var rootReq = new CertificateRequest("CN=EOP425-R4-Synthetic-Test-Root", rootKey, HashAlgorithmName.SHA256);
        rootReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        rootReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        rootReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(rootReq.PublicKey, false));
        X509Certificate2 rootCert = rootReq.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(2));

        using ECDsa pub = ECDsa.Create();
        pub.ImportSubjectPublicKeyInfo(identitySpki, out _);
        var leafReq = new CertificateRequest("CN=localhost", pub, HashAlgorithmName.SHA256);
        leafReq.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        leafReq.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        leafReq.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid(Lab.EkuServerAuth) }, false));
        leafReq.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(leafReq.PublicKey, false));
        leafReq.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(rootCert, true, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("localhost");
        leafReq.CertificateExtensions.Add(san.Build());
        byte[] serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        if (serial[0] == 0) serial[0] = 1;
        X509Certificate2 leafCert = leafReq.Create(rootCert, rootCert.NotBefore, rootCert.NotAfter, serial);

        string trusted = Path.Combine(rootDir, "trusted");
        File.WriteAllBytes(Path.Combine(trusted, $"root-{tag}.cer"), rootCert.Export(X509ContentType.Cert));
        File.WriteAllBytes(Path.Combine(trusted, $"leaf-{tag}.cer"), leafCert.Export(X509ContentType.Cert));
        InstallRootCert(rootCert);
        Console.WriteLine($"CERT_CREATED tag={tag} rootThumbprint={rootCert.Thumbprint} leafThumbprint={leafCert.Thumbprint}");
        return (rootCert, leafCert);
    }

    private static void InstallRootCert(X509Certificate2 rootCert)
    {
        using X509Certificate2 pub = new(rootCert.Export(X509ContentType.Cert));
        using (X509Store lm = new(StoreName.Root, StoreLocation.LocalMachine))
        {
            lm.Open(OpenFlags.ReadWrite);
            lm.Add(pub);
        }
        using (X509Store cu = new(StoreName.Root, StoreLocation.CurrentUser))
        {
            cu.Open(OpenFlags.ReadWrite);
            cu.Add(pub);
        }
    }

    private static int RemoveRootCerts(string tag, string rootDir)
    {
        int removed = 0;
        string path = Path.Combine(rootDir, "trusted", $"root-{tag}.cer");
        if (!File.Exists(path)) return 0;
        using X509Certificate2 pub = new(File.ReadAllBytes(path));
        foreach (StoreLocation loc in new[] { StoreLocation.LocalMachine, StoreLocation.CurrentUser })
        {
            try
            {
                using X509Store store = new(StoreName.Root, loc);
                store.Open(OpenFlags.ReadWrite);
                store.Remove(pub);
                removed++;
            }
            catch { }
        }
        return removed;
    }

    private static int VerifySigsWithSpki(ClientOutput o, string kind, string tag, string guid, string messageKind, Dictionary<int, byte[]> spki)
    {
        int ok = 0;
        foreach (ItemResult item in o.Items)
        {
            if (!item.Blobs.TryGetValue("sig", out string? sig)) continue;
            if (!spki.TryGetValue(item.Index, out byte[]? pub)) continue;
            string message = Lab.PostRestartMsg(tag, guid, item.Index);
            try
            {
                using ECDsa ecdsa = ECDsa.Create();
                ecdsa.ImportSubjectPublicKeyInfo(pub, out _);
                if (ecdsa.VerifyData(Encoding.UTF8.GetBytes(message), Convert.FromBase64String(sig), HashAlgorithmName.SHA256)) ok++;
            }
            catch { }
        }
        return ok;
    }

    private static VerifyOutput RunVerifyProcess(string tag, string guid, string root)
    {
        var psi = new ProcessStartInfo(ExePath) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        psi.ArgumentList.Add("verify");
        psi.ArgumentList.Add(tag);
        psi.ArgumentList.Add(guid);
        psi.ArgumentList.Add(root);
        using Process p = Process.Start(psi)!;
        string so = p.StandardOutput.ReadToEnd();
        string se = p.StandardError.ReadToEnd();
        p.WaitForExit(120000);
        string path = Path.Combine(root, "out", $"verify-{tag}.json");
        if (!File.Exists(path)) throw new Exception("verify output missing: " + so + se);
        return JsonSerializer.Deserialize<VerifyOutput>(File.ReadAllText(path)) ?? new VerifyOutput { Tag = tag, Errors = { "null verify output" } };
    }

    private static string RunCleanupProcess(string tag, string guid, string root)
    {
        var psi = new ProcessStartInfo(ExePath) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
        psi.ArgumentList.Add("cleanup");
        psi.ArgumentList.Add(tag);
        psi.ArgumentList.Add(guid);
        psi.ArgumentList.Add(root);
        using Process p = Process.Start(psi)!;
        string so = p.StandardOutput.ReadToEnd();
        string se = p.StandardError.ReadToEnd();
        p.WaitForExit(120000);
        return so + se;
    }

    private static int VerifySigs(ClientOutput o, string kind, string tag, string guid, string messageKind)
    {
        int ok = 0;
        foreach (ItemResult item in o.Items)
        {
            if (!item.Blobs.TryGetValue("sig", out string? sig)) continue;
            string message = messageKind switch
            {
                "sign" => Lab.SignMsg(tag, guid, kind, item.Index),
                "post" => Lab.PostRestartMsg(tag, guid, item.Index),
                "owner" => Lab.OwnerSignMsg(tag, guid, item.Index),
                "fwk" => Lab.FwkMsg(tag, guid, item.Index),
                _ => "",
            };
            if (VerifyKeySig(Lab.KeyName(tag, guid, kind[0], item.Index), message, sig)) ok++;
        }
        return ok;
    }

    private static bool VerifyKeySig(string keyName, string message, string sigB64)
    {
        try
        {
            using CngKey key = CngKey.Open(keyName, Lab.Provider, CngKeyOpenOptions.MachineKey);
            using ECDsaCng verifier = new(key);
            return verifier.VerifyData(Encoding.UTF8.GetBytes(message), Convert.FromBase64String(sigB64), HashAlgorithmName.SHA256);
        }
        catch { return false; }
    }

    private static (int ok, string firstError) OwnerWithoutPrivilege(string tag, string guid, string userSid, string root)
    {
        byte[] ownerSd = Lab.Sd(Lab.OwnerUserSddl(userSid));
        int ok = 0;
        string first = "";
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            try
            {
                using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'V', i), Lab.Provider, CngKeyOpenOptions.MachineKey);
                key.SetProperty(new CngProperty("Security Descr", ownerSd, (CngPropertyOptions)Lab.OwnerInfo));
                ok++;
            }
            catch (Exception ex)
            {
                if (first.Length == 0) first = ex.GetType().Name + ":" + ex.Message + ":" + ex.HResult.ToString("X8");
            }
        }
        return (ok, first);
    }

    private static (bool seRestore, bool seTake) EnablePrivileges()
    {
        return (EnablePrivilege("SeRestorePrivilege"), EnablePrivilege("SeTakeOwnershipPrivilege"));
    }

    private static bool EnablePrivilege(string name)
    {
        try
        {
            if (!LookupPrivilegeValue(null, name, out LUID luid)) return false;
            var tp = new TOKEN_PRIVILEGES_ONE
            {
                PrivilegeCount = 1,
                Privilege = new LUID_AND_ATTRIBUTES { Luid = luid, Attributes = 0x00000002 },
            };
            if (!OpenProcessToken(GetCurrentProcess(), 0x0020 | 0x0008, out IntPtr token)) return false;
            try
            {
                Marshal.SetLastPInvokeError(0);
                bool ok = AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
                int err = Marshal.GetLastWin32Error();
                return ok && err == 0;
            }
            finally
            {
                CloseHandle(token);
            }
        }
        catch { return false; }
    }

    private static (int withPrivOk, int resetOk, string detail) OwnerWithPrivilege(string tag, string guid, string userSid, string root)
    {
        byte[] ownerSd = Lab.Sd(Lab.OwnerUserSddl(userSid));
        string adminSid = WindowsIdentity.GetCurrent().User?.Value ?? "";
        byte[] adminSd = Lab.Sd(Lab.OwnerAdminSddl(adminSid));
        int ok = 0, reset = 0;
        string detail = "";
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            try
            {
                using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'V', i), Lab.Provider, CngKeyOpenOptions.MachineKey);
                try
                {
                    key.SetProperty(new CngProperty("Security Descr", ownerSd, (CngPropertyOptions)Lab.OwnerInfo));
                    ok++;
                }
                catch (Exception ex)
                {
                    if (detail.Length == 0) detail = "set:" + ex.GetType().Name + ":" + ex.Message + ":" + ex.HResult.ToString("X8");
                }
                try
                {
                    key.SetProperty(new CngProperty("Security Descr", adminSd, (CngPropertyOptions)Lab.OwnerInfo));
                    reset++;
                }
                catch (Exception ex)
                {
                    if (detail.Length == 0) detail = "reset:" + ex.GetType().Name + ":" + ex.Message + ":" + ex.HResult.ToString("X8");
                }
            }
            catch (Exception ex)
            {
                if (detail.Length == 0) detail = "open:" + ex.GetType().Name + ":" + ex.Message;
            }
        }
        return (ok, reset, detail);
    }

    private static int ResetDaclAsAdmin(string tag, string guid)
    {
        byte[] initialSd = Lab.Sd(Lab.InitialSddl);
        int ok = 0;
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            try
            {
                using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'O', i), Lab.Provider, CngKeyOpenOptions.MachineKey);
                key.SetProperty(new CngProperty("Security Descr", initialSd, (CngPropertyOptions)Lab.DaclInfo));
                ok++;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"ADMIN_RESET_DACL_FAIL kind=O i={i} {ex.GetType().Name}:{ex.Message}");
            }
        }
        Console.WriteLine($"ADMIN_DACL_RESET kind=O ok={ok}");
        return ok;
    }

    private static int SetOwnerAndDaclAsAdmin(string tag, string guid, string root)
    {
        string adminSid = WindowsIdentity.GetCurrent().User?.Value ?? "";
        byte[] ownerSd = Lab.Sd(Lab.OwnerAdminSddl(adminSid));
        byte[] initialSd = Lab.Sd(Lab.InitialSddl);
        int ok = 0;
        for (int i = 0; i < Lab.KeyCount; i++)
        {
            try
            {
                using CngKey key = CngKey.Open(Lab.KeyName(tag, guid, 'O', i), Lab.Provider, CngKeyOpenOptions.MachineKey);
                key.SetProperty(new CngProperty("Security Descr", ownerSd, (CngPropertyOptions)Lab.OwnerInfo));
                key.SetProperty(new CngProperty("Security Descr", initialSd, (CngPropertyOptions)Lab.DaclInfo));
                ok++;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"ADMIN_SET_OWNER_FAIL kind=O i={i} {ex.GetType().Name}:{ex.Message}");
                if (i == 0) EnablePrivileges();
            }
        }
        Console.WriteLine($"ADMIN_OWNER_AND_DACL_RESET kind=O ok={ok}");
        return ok;
    }

    private static (bool ok, string detail) RestartKeyIso()
    {
        string detail = "";
        try
        {
            int stop = RunSc("stop", "KeyIso");
            detail += $"stopRc={stop};";
            DateTime deadline = DateTime.UtcNow.AddSeconds(30);
            bool stopped = false;
            while (DateTime.UtcNow < deadline)
            {
                string q = ScQuery("KeyIso");
                if (q.Contains("STOPPED", StringComparison.OrdinalIgnoreCase)) { stopped = true; break; }
                if (!q.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) && !q.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase)) { stopped = true; break; }
                Thread.Sleep(500);
            }
            detail += $"stopped={stopped};";
            int start = RunSc("start", "KeyIso");
            detail += $"startRc={start};";
            deadline = DateTime.UtcNow.AddSeconds(30);
            bool running = false;
            while (DateTime.UtcNow < deadline)
            {
                string q = ScQuery("KeyIso");
                if (q.Contains("RUNNING", StringComparison.OrdinalIgnoreCase)) { running = true; break; }
                Thread.Sleep(500);
            }
            detail += $"running={running}";
            return (stop == 0 && start == 0 && stopped && running, detail);
        }
        catch (Exception ex)
        {
            return (false, detail + ex.GetType().Name + ":" + ex.Message);
        }
    }

    private static (int accepted, int defaultOk, int fallbackOk, string detail) AdminTlsClient(string tag, string guid, X509Certificate2 rootCert, X509Certificate2 leafCert, int port, int count)
    {
        int accepted = 0, defaultOk = 0, fallbackOk = 0;
        string detail = "";
        for (int i = 0; i < count; i++)
        {
            string canary = Lab.TlsCanary(tag, guid, i);
            try
            {
                using TcpClient tcp = new();
                tcp.Connect(IPAddress.Loopback, port);
                using SslStream ssl = new(tcp.GetStream(), false);
                ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
                {
                    TargetHost = "localhost",
                    EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                });
                defaultOk++;
                ssl.Write(Encoding.UTF8.GetBytes(canary + "\n"));
                ssl.Flush();
                using StreamReader reader = new(ssl, Encoding.UTF8, false, 1024, true);
                string? resp = reader.ReadLine();
                if (resp == "OK:" + i) accepted++;
                if (i == 0) detail = "default:proto=" + ssl.SslProtocol + " resp=" + resp;
            }
            catch (Exception ex1)
            {
                if (i == 0) detail = "defaultErr=" + ex1.GetType().Name + ":" + ex1.Message;
                try
                {
                    using TcpClient tcp = new();
                    tcp.Connect(IPAddress.Loopback, port);
                    using SslStream ssl = new(tcp.GetStream(), false, (sender, cert, chain, errors) =>
                    {
                        if (cert is not X509Certificate2 c2) return false;
                        if (c2.Thumbprint != leafCert.Thumbprint) return false;
                        using X509Chain ch = new();
                        ch.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                        ch.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;
                        ch.ChainPolicy.ApplicationPolicy.Add(new Oid(Lab.EkuServerAuth));
                        ch.ChainPolicy.DisableCertificateDownloads = true;
                        ch.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                        ch.ChainPolicy.CustomTrustStore.Add(rootCert);
                        return ch.Build(c2);
                    });
                    ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
                    {
                        TargetHost = "localhost",
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                        CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                    });
                    fallbackOk++;
                    ssl.Write(Encoding.UTF8.GetBytes(canary + "\n"));
                    ssl.Flush();
                    using StreamReader reader = new(ssl, Encoding.UTF8, false, 1024, true);
                    string? resp = reader.ReadLine();
                    if (resp == "OK:" + i) accepted++;
                    if (i == 0) detail += ";fallback:proto=" + ssl.SslProtocol + " resp=" + resp;
                }
                catch (Exception ex2)
                {
                    if (i == 0) detail += ";fallbackErr=" + ex2.GetType().Name + ":" + ex2.Message;
                }
            }
        }
        return (accepted, defaultOk, fallbackOk, detail);
    }

    private static string Health(string port)
    {
        try
        {
            using HttpResponseMessage resp = Http.GetAsync($"http://127.0.0.1:{port}/healthz").GetAwaiter().GetResult();
            return resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            return "HEALTH_ERR:" + ex.GetType().Name + ":" + ex.Message;
        }
    }

    private static void InstallService(string svc, string tag, string guid, string port, string guard)
    {
        int rc = RunSc("create", svc, "binPath=", $"\"{ExePath}\" service {svc} {tag} {guid} {port} {guard}", "start=", "demand", "obj=", "LocalSystem");
        Console.WriteLine($"SERVICE_INSTALLED {svc} scExit={rc}");
        if (rc != 0) throw new Exception($"sc create failed exit={rc} service={svc}");
    }

    private static void StartService(string svc)
    {
        int rc = RunSc("start", svc);
        if (rc != 0 && rc != 1056) throw new Exception($"sc start failed exit={rc} service={svc}");
    }

    private static void WaitReady(string tag, string guard)
    {
        string ready = Path.Combine(Lab.RootDir, "svc", $"ready-{tag}-{guard}.txt");
        DateTime deadline = DateTime.UtcNow.AddSeconds(120);
        while (DateTime.UtcNow < deadline)
        {
            if (File.Exists(ready)) return;
            Thread.Sleep(500);
        }
        throw new Exception($"service {tag}/{guard} did not become ready");
    }

    private static void StopService(string tag, string svc)
    {
        RunSc("stop", svc);
        DateTime deadline = DateTime.UtcNow.AddSeconds(60);
        while (DateTime.UtcNow < deadline)
        {
            string state = ScQuery(svc);
            if (string.IsNullOrWhiteSpace(state)) return;
            if (state.Contains("STOPPED", StringComparison.OrdinalIgnoreCase)) return;
            if (!state.Contains("STOP_PENDING", StringComparison.OrdinalIgnoreCase) &&
                !state.Contains("RUNNING", StringComparison.OrdinalIgnoreCase) &&
                !state.Contains("START_PENDING", StringComparison.OrdinalIgnoreCase)) return;
            Thread.Sleep(500);
        }
    }

    private static int RunSc(params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo("sc.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            foreach (string a in args) psi.ArgumentList.Add(a);
            using Process p = Process.Start(psi)!;
            string so = p.StandardOutput.ReadToEnd();
            string se = p.StandardError.ReadToEnd();
            p.WaitForExit(60000);
            return p.ExitCode;
        }
        catch { return -1; }
    }

    private static string ScQc(string svc)
    {
        try
        {
            var psi = new ProcessStartInfo("sc.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            psi.ArgumentList.Add("qc");
            psi.ArgumentList.Add(svc);
            using Process p = Process.Start(psi)!;
            string so = p.StandardOutput.ReadToEnd();
            p.WaitForExit(30000);
            return so;
        }
        catch (Exception ex)
        {
            return "SCQC_ERROR:" + ex.GetType().Name + ":" + ex.Message;
        }
    }

    private static string ScQuery(string svc)
    {
        try
        {
            var psi = new ProcessStartInfo("sc.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true, CreateNoWindow = true };
            psi.ArgumentList.Add("query");
            psi.ArgumentList.Add(svc);
            using Process p = Process.Start(psi)!;
            string so = p.StandardOutput.ReadToEnd();
            p.WaitForExit(15000);
            return so;
        }
        catch { return ""; }
    }

    private static Process StartClient(string user, string pass, string tag, string guid, string root, string mode, params string[] extra)
    {
        string pwsh = PwshPath();
        var psi = new ProcessStartInfo(pwsh)
        {
            UseShellExecute = false,
            WorkingDirectory = root,
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-ExecutionPolicy");
        psi.ArgumentList.Add("Bypass");
        psi.ArgumentList.Add("-File");
        psi.ArgumentList.Add(Path.Combine(root, "launch.ps1"));
        psi.ArgumentList.Add("-Exe");
        psi.ArgumentList.Add(ExePath);
        string arguments = $"client {tag} {guid} {root} {mode}";
        foreach (string e in extra) arguments += " " + e;
        psi.ArgumentList.Add("-Arguments");
        psi.ArgumentList.Add(arguments);
        psi.ArgumentList.Add("-User");
        psi.ArgumentList.Add(user);
        psi.ArgumentList.Add("-Password");
        psi.ArgumentList.Add(pass);
        psi.ArgumentList.Add("-WorkingDirectory");
        psi.ArgumentList.Add(root);
        return Process.Start(psi)!;
    }

    private static ClientOutput RunClient(string user, string pass, string tag, string guid, string root, string mode, params string[] extra)
    {
        using Process p = StartClient(user, pass, tag, guid, root, mode, extra);
        p.WaitForExit(180000);
        if (!p.HasExited)
        {
            try { p.Kill(true); } catch { }
            throw new Exception($"client {mode} timeout");
        }
        return ReadClient(tag, root, mode);
    }

    private static ClientOutput ReadClient(string tag, string root, string mode)
    {
        string path = Path.Combine(root, "out", $"client-{tag}-{mode}.json");
        for (int i = 0; i < 20 && !File.Exists(path); i++) Thread.Sleep(250);
        ClientOutput? o = JsonSerializer.Deserialize<ClientOutput>(File.ReadAllText(path));
        if (o == null) throw new Exception("null client output " + path);
        return o;
    }

    private static string PwshPath()
    {
        string ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "PowerShell", "7", "pwsh.exe");
        if (!File.Exists(ps))
        {
            ps = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");
        }
        return ps;
    }
}
