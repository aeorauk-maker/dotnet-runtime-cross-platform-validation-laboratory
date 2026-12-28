using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace Eop439R3;

public sealed class LdapServer
{
    private sealed class Entry
    {
        public string Dn { get; set; } = "";
        public Dictionary<string, List<string>> Attributes { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private sealed class EntryDto
    {
        public string Dn { get; set; } = "";
        public Dictionary<string, List<string>> Attributes { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly DirectoryConfig _cfg;
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly object _sync = new();
    private TcpListener? _listener;
    private TcpListener? _secureListener;
    private X509Certificate2? _cert;
    private readonly string _adminUserDn;
    private readonly string _adminGroupDn;
    private readonly string _privilegedGroupDn;

    public LdapServer(DirectoryConfig cfg)
    {
        _cfg = cfg;
        _adminUserDn = cfg.AdminUserDn;
        _adminGroupDn = cfg.AdminGroupDn;
        _privilegedGroupDn = cfg.PrivilegedGroupDn;
    }

    private static string Norm(string s) => s.Trim().ToLowerInvariant();

    public void Run()
    {
        LoadOrSeed();
        _listener = new TcpListener(IPAddress.Loopback, _cfg.Port);
        _listener.Start();
        if (_cfg.SecurePort > 0 && !string.IsNullOrEmpty(_cfg.CertPath) && File.Exists(_cfg.CertPath))
        {
            try
            {
                _cert = new X509Certificate2(_cfg.CertPath, _cfg.CertPassword);
                _secureListener = new TcpListener(IPAddress.Loopback, _cfg.SecurePort);
                _secureListener.Start();
                _ = Task.Run(() => AcceptLoop(_secureListener, true));
            }
            catch (Exception ex)
            {
                Log($"DIR_TLS_SETUP_ERROR {ex.GetType().Name}: {ex.Message}");
            }
        }
        Log($"DIR_READY port={_cfg.Port} securePort={_cfg.SecurePort} tls={(_cert != null)} svcUser={_cfg.SvcUser} state={_cfg.StatePath}");
        if (!string.IsNullOrEmpty(_cfg.ReadyPath)) File.WriteAllText(_cfg.ReadyPath, $"ready port={_cfg.Port} securePort={_cfg.SecurePort} tls={(_cert != null)}\n");
        AcceptLoop(_listener, false);
    }

    private void AcceptLoop(TcpListener listener, bool tls)
    {
        while (true)
        {
            TcpClient client;
            try { client = listener.AcceptTcpClient(); }
            catch { break; }
            _ = Task.Run(() => HandleClient(client, tls));
        }
    }

    private void HandleClient(TcpClient client, bool tls)
    {
        try
        {
            using (client)
            {
                Stream stream = client.GetStream();
                if (tls && _cert != null)
                {
                    var ssl = new SslStream(stream, false);
                    ssl.AuthenticateAsServer(_cert, false, SslProtocols.Tls12 | SslProtocols.Tls13, false);
                    stream = ssl;
                }
                Handle(stream, tls);
            }
        }
        catch (Exception ex)
        {
            Log($"EVENT=conn_error tls={tls} error={ex.GetType().Name}");
            try { client.Close(); } catch { }
        }
    }

    private void LoadOrSeed()
    {
        lock (_sync)
        {
            if (!string.IsNullOrEmpty(_cfg.StatePath) && File.Exists(_cfg.StatePath))
            {
                try
                {
                    var dto = JsonSerializer.Deserialize<List<EntryDto>>(File.ReadAllText(_cfg.StatePath));
                    if (dto != null && dto.Count > 0)
                    {
                        foreach (var d in dto)
                        {
                            var e = new Entry { Dn = d.Dn };
                            foreach (var kv in d.Attributes) e.Attributes[kv.Key] = new List<string>(kv.Value);
                            _entries[Norm(d.Dn)] = e;
                        }
                        Log($"DIR_STATE_LOADED entries={_entries.Count} path={_cfg.StatePath}");
                        return;
                    }
                }
                catch (Exception ex) { Log($"DIR_STATE_LOAD_ERROR {ex.GetType().Name}: {ex.Message}"); }
            }
            Seed();
            SaveStateLocked();
            Log($"DIR_SEEDED entries={_entries.Count}");
        }
    }

    private void Seed()
    {
        AddEntryRaw("DC=corp,DC=example", new() { ["objectClass"] = new() { "top", "domain", "domainDNS" }, ["dc"] = new() { "corp" } });
        AddEntryRaw("CN=Users,DC=corp,DC=example", new() { ["objectClass"] = new() { "top", "container" }, ["cn"] = new() { "Users" } });
        AddEntryRaw("OU=Groups,DC=corp,DC=example", new() { ["objectClass"] = new() { "top", "organizationalUnit" }, ["ou"] = new() { "Groups" } });
        AddEntryRaw(_cfg.SvcUser, new()
        {
            ["objectClass"] = new() { "top", "person", "organizationalPerson", "user" },
            ["cn"] = new() { "svc-ldap" },
            ["userPassword"] = new() { _cfg.SvcPassword }
        });
        AddEntryRaw(_adminUserDn, new()
        {
            ["objectClass"] = new() { "top", "person", "organizationalPerson", "user" },
            ["cn"] = new() { "eop439admin" },
            ["userPassword"] = new() { _cfg.AdminUserPassword }
        });
        AddEntryRaw(_adminGroupDn, new()
        {
            ["objectClass"] = new() { "top", "group" },
            ["cn"] = new() { "DomainAdmins" },
            ["member"] = new() { _adminUserDn }
        });
        // Nested-group model: PrivilegedAdmins contains the svc account and the DomainAdmins group.
        AddEntryRaw(_privilegedGroupDn, new()
        {
            ["objectClass"] = new() { "top", "group" },
            ["cn"] = new() { "PrivilegedAdmins" },
            ["member"] = new() { _cfg.SvcUser, _adminGroupDn }
        });
        AddEntryRaw(_cfg.SecretSearchBase, new()
        {
            ["objectClass"] = new() { "top", "directorySecret" },
            ["cn"] = new() { "DirectorySecrets" },
            ["secret"] = new() { _cfg.TenantSecret }
        });
        AddEntryRaw(_cfg.AdminSecretSearchBase, new()
        {
            ["objectClass"] = new() { "top", "directorySecret" },
            ["cn"] = new() { "AdminSecrets" },
            ["adminSecret"] = new() { _cfg.AdminSecret }
        });
    }

    private void AddEntryRaw(string dn, Dictionary<string, List<string>> attrs)
    {
        var e = new Entry { Dn = dn };
        foreach (var kv in attrs) e.Attributes[kv.Key] = new List<string>(kv.Value);
        _entries[Norm(dn)] = e;
    }

    private void SaveStateLocked()
    {
        if (string.IsNullOrEmpty(_cfg.StatePath)) return;
        try
        {
            var list = _entries.Values.Select(e => new EntryDto { Dn = e.Dn, Attributes = e.Attributes.ToDictionary(kv => kv.Key, kv => new List<string>(kv.Value)) }).ToList();
            string json = JsonSerializer.Serialize(list, new JsonSerializerOptions { WriteIndented = false });
            string tmp = _cfg.StatePath + ".tmp";
            File.WriteAllText(tmp, json, Encoding.UTF8);
            File.Move(tmp, _cfg.StatePath, true);
        }
        catch (Exception ex) { Log($"DIR_STATE_SAVE_ERROR {ex.GetType().Name}: {ex.Message}"); }
    }

    private void Log(string line)
    {
        lock (_sync)
        {
            try
            {
                if (!string.IsNullOrEmpty(_cfg.LogPath)) File.AppendAllText(_cfg.LogPath, line + "\n", Encoding.UTF8);
            }
            catch { }
        }
    }

    private bool IsSvc(string boundDn) => !string.IsNullOrEmpty(boundDn) && Norm(boundDn) == Norm(_cfg.SvcUser);

    private bool IsMemberOf(string boundDn, string groupDn, int depth = 0)
    {
        if (string.IsNullOrEmpty(boundDn) || depth > 8) return false;
        if (Norm(boundDn) == Norm(groupDn)) return false;
        if (!_entries.TryGetValue(Norm(groupDn), out var group)) return false;
        if (!group.Attributes.TryGetValue("member", out var members)) return false;
        foreach (var m in members)
        {
            if (Norm(m) == Norm(boundDn)) return true;
            if (_entries.TryGetValue(Norm(m), out var memberEntry) && memberEntry.Attributes.TryGetValue("objectClass", out var oc) && oc.Any(c => c.Equals("group", StringComparison.OrdinalIgnoreCase)))
            {
                if (IsMemberOf(boundDn, m, depth + 1)) return true;
            }
        }
        return false;
    }

    private bool IsDomainAdmin(string boundDn) => IsMemberOf(boundDn, _adminGroupDn);

    private bool CanReadTenantSecret(string boundDn) => IsSvc(boundDn) || IsMemberOf(boundDn, _privilegedGroupDn);

    private bool CanReadAdminSecret(string boundDn) => IsMemberOf(boundDn, _adminGroupDn);

    private bool CanAdd(string boundDn) => IsSvc(boundDn) || IsDomainAdmin(boundDn);

    private bool CanModify(string boundDn, string dn, List<Change> changes)
    {
        if (string.IsNullOrEmpty(boundDn)) return false;
        if (IsSvc(boundDn) || IsDomainAdmin(boundDn)) return true;
        if (Norm(boundDn) == Norm(dn) && changes.All(c => c.Attribute.Equals("userPassword", StringComparison.OrdinalIgnoreCase))) return true;
        return false;
    }

    private string? FindUserDnByCn(string cn)
    {
        foreach (var e in _entries.Values)
        {
            if (e.Attributes.TryGetValue("cn", out var vals) && vals.Any(v => v.Equals(cn, StringComparison.OrdinalIgnoreCase))) return e.Dn;
        }
        return null;
    }

    private void Handle(Stream stream, bool tls)
    {
        string boundDn = "";
        byte[]? saslChallenge = null;
        try
        {
            stream.ReadTimeout = 8000;
            stream.WriteTimeout = 8000;
            while (true)
            {
                if (!Ber.ReadMessage(stream, out byte[] msg)) break;
                if (!Ber.TryParseMessage(msg, out int messageId, out byte opTag, out byte[] opContent)) break;
                switch (opTag)
                {
                    case 0x60:
                    {
                        if (Ber.TryParseBindSasl(opContent, out string mechanism, out byte[] creds))
                        {
                            if (!Ntlm.TryGetType(creds, out int ntlmType))
                            {
                                Log($"EVENT=bind_sasl result=49 tls={tls} mech={mechanism} reason=bad-token");
                                Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, 49, "invalid credentials")));
                                break;
                            }
                            if (ntlmType == 1)
                            {
                                saslChallenge = RandomNumberGenerator.GetBytes(8);
                                byte[] challenge = Ntlm.BuildChallenge(creds, saslChallenge, "corp", "tenant");
                                Log($"EVENT=bind_sasl stage=challenge tls={tls} mech={mechanism} challenge={Convert.ToHexString(saslChallenge)}");
                                Send(stream, Ber.BindSaslResponse(messageId, 14, challenge));
                                break;
                            }
                            if (ntlmType == 3 && Ntlm.TryParseType3(creds, out NtlmType3? t3) && t3 != null && saslChallenge != null)
                            {
                                string? userDn = FindUserDnByCn(t3.User);
                                bool ok = false;
                                if (userDn != null && _entries.TryGetValue(Norm(userDn), out var ue) && ue.Attributes.TryGetValue("userPassword", out var upw) && upw.Count > 0)
                                    ok = Ntlm.VerifyNtlmv2(t3, upw[0], saslChallenge);
                                if (ok && userDn != null)
                                {
                                    boundDn = userDn;
                                    string kind = IsSvc(boundDn) ? "ntlm_svc" : "ntlm_entry";
                                    Log($"EVENT=bind result=0 type={kind} tls={tls} bound={boundDn} ntlmUser={t3.User} ntlmDomain={t3.Domain} ntlmBytes={t3.Bytes}");
                                    Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, 0)));
                                }
                                else
                                {
                                    boundDn = "";
                                    Log($"EVENT=bind result=49 type=ntlm_invalid tls={tls} ntlmUser={t3.User} ntlmDomain={t3.Domain} ntlmBytes={t3.Bytes} resolved={userDn ?? "none"}");
                                    Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, 49, "invalid credentials")));
                                }
                                saslChallenge = null;
                                break;
                            }
                            Log($"EVENT=bind_sasl result=2 tls={tls} mech={mechanism} type={ntlmType}");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, 2, "malformed sasl")));
                            break;
                        }
                        if (!Ber.TryParseBind(opContent, out string name, out string password))
                        {
                            Log($"EVENT=bind result=2 diagnostic=malformed bound={boundDn} tls={tls}");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, 2, "malformed")));
                            break;
                        }
                        int rc;
                        if (name.Length == 0 && password.Length == 0)
                        {
                            boundDn = ""; rc = 0;
                            Log($"EVENT=bind result=0 type=anonymous tls={tls} bound=");
                        }
                        else if (_entries.TryGetValue(Norm(name), out var entry) &&
                                 entry.Attributes.TryGetValue("userPassword", out var pw) &&
                                 pw.Count > 0 && pw[0] == password && password.Length > 0)
                        {
                            boundDn = entry.Dn; rc = 0;
                            string kind = IsSvc(boundDn) ? "svc" : "entry";
                            Log($"EVENT=bind result=0 type={kind} tls={tls} bound={boundDn}");
                        }
                        else
                        {
                            boundDn = "";
                            rc = 49;
                            Log($"EVENT=bind result=49 type=invalid tls={tls} name={name}");
                        }
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, rc, rc == 0 ? "" : "invalid credentials")));
                        break;
                    }
                    case 0x63:
                    {
                        int p = 0;
                        Ber.TryReadTlv(opContent, ref p, out _, out byte[] baseBytes);
                        string baseDn = Encoding.UTF8.GetString(baseBytes);
                        if (Norm(baseDn) == Norm(_cfg.SecretSearchBase))
                        {
                            bool allowed = CanReadTenantSecret(boundDn);
                            Log($"EVENT=search base=tenant bound={boundDn} allowed={allowed} tls={tls}");
                            if (!allowed) { Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x65, 50, "Insufficient access rights"))); break; }
                            Send(stream, Ber.SearchEntry(messageId, baseDn, new[] { ("secret", new[] { _cfg.TenantSecret }) }));
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x65, 0)));
                        }
                        else if (Norm(baseDn) == Norm(_cfg.AdminSecretSearchBase))
                        {
                            bool allowed = CanReadAdminSecret(boundDn);
                            Log($"EVENT=search base=admin bound={boundDn} allowed={allowed} tls={tls}");
                            if (!allowed) { Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x65, 50, "Insufficient access rights"))); break; }
                            Send(stream, Ber.SearchEntry(messageId, baseDn, new[] { ("adminSecret", new[] { _cfg.AdminSecret }) }));
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x65, 0)));
                        }
                        else
                        {
                            Log($"EVENT=search base=other bound={boundDn} allowed=other tls={tls}");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x65, 0)));
                        }
                        break;
                    }
                    case 0x66:
                    {
                        int p = 0;
                        Ber.TryReadTlv(opContent, ref p, out _, out byte[] objBytes);
                        string dn = Encoding.UTF8.GetString(objBytes);
                        var changes = ParseChanges(opContent, ref p);
                        if (!CanModify(boundDn, dn, changes))
                        {
                            Log($"EVENT=modify dn={dn} bound={boundDn} result=50 tls={tls}");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x67, 50, "Insufficient access rights")));
                            break;
                        }
                        int rc = ApplyChanges(dn, changes);
                        if (rc == 0) { lock (_sync) { SaveStateLocked(); } }
                        Log($"EVENT=modify dn={dn} bound={boundDn} result={rc} tls={tls} attrs={string.Join(',', changes.Select(c => c.Attribute))}");
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x67, rc)));
                        break;
                    }
                    case 0x68:
                    {
                        int p = 0;
                        Ber.TryReadTlv(opContent, ref p, out _, out byte[] dnBytes);
                        string dn = Encoding.UTF8.GetString(dnBytes);
                        var attrs = ParseAttributes(opContent, ref p);
                        if (!CanAdd(boundDn))
                        {
                            Log($"EVENT=add dn={dn} bound={boundDn} result=50 tls={tls}");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x69, 50, "Insufficient access rights")));
                            break;
                        }
                        int rc = AddEntry(dn, attrs);
                        if (rc == 0) { lock (_sync) { SaveStateLocked(); } }
                        Log($"EVENT=add dn={dn} bound={boundDn} result={rc} tls={tls}");
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x69, rc)));
                        break;
                    }
                    case 0x42:
                        Log($"EVENT=unbind bound={boundDn} tls={tls}");
                        return;
                    default:
                        Log($"EVENT=unsupported op=0x{opTag:X2} bound={boundDn} tls={tls}");
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp((byte)(opTag + 1), 2, "unsupported")));
                        break;
                }
            }
        }
        catch { }
        finally
        {
            try { stream.Close(); } catch { }
        }
    }

    private static void Send(Stream s, byte[] msg)
    {
        s.Write(msg, 0, msg.Length);
        s.Flush();
    }

    private sealed class Change
    {
        public int Operation;
        public string Attribute = "";
        public List<string> Values = new();
    }

    private static List<Change> ParseChanges(byte[] content, ref int p)
    {
        var result = new List<Change>();
        if (!Ber.TryReadTlv(content, ref p, out byte seqTag, out byte[] seqVal) || seqTag != 0x30) return result;
        int q = 0;
        while (q < seqVal.Length)
        {
            if (!Ber.TryReadTlv(seqVal, ref q, out byte chTag, out byte[] chVal) || chTag != 0x30) break;
            int r = 0;
            if (!Ber.TryReadTlv(chVal, ref r, out byte opTag, out byte[] opVal) || opTag != 0x0A) continue;
            int operation = opVal.Length > 0 ? opVal[0] : -1;
            if (!Ber.TryReadTlv(chVal, ref r, out byte modTag, out byte[] modVal) || modTag != 0x30) continue;
            int s = 0;
            if (!Ber.TryReadTlv(modVal, ref s, out byte typeTag, out byte[] typeVal) || typeTag != 0x04) continue;
            if (!Ber.TryReadTlv(modVal, ref s, out byte setTag, out byte[] setVal) || setTag != 0x31) continue;
            var ch = new Change { Operation = operation, Attribute = Encoding.UTF8.GetString(typeVal) };
            int t = 0;
            while (t < setVal.Length)
            {
                if (!Ber.TryReadTlv(setVal, ref t, out byte vt, out byte[] vv)) break;
                ch.Values.Add(Encoding.UTF8.GetString(vv));
            }
            result.Add(ch);
        }
        return result;
    }

    private static Dictionary<string, List<string>> ParseAttributes(byte[] content, ref int p)
    {
        var result = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        if (!Ber.TryReadTlv(content, ref p, out byte seqTag, out byte[] seqVal) || seqTag != 0x30) return result;
        int q = 0;
        while (q < seqVal.Length)
        {
            if (!Ber.TryReadTlv(seqVal, ref q, out byte aTag, out byte[] aVal) || aTag != 0x30) break;
            int r = 0;
            if (!Ber.TryReadTlv(aVal, ref r, out byte typeTag, out byte[] typeVal) || typeTag != 0x04) continue;
            if (!Ber.TryReadTlv(aVal, ref r, out byte setTag, out byte[] setVal) || setTag != 0x31) continue;
            var vals = new List<string>();
            int t = 0;
            while (t < setVal.Length)
            {
                if (!Ber.TryReadTlv(setVal, ref t, out byte vt, out byte[] vv)) break;
                vals.Add(Encoding.UTF8.GetString(vv));
            }
            result[Encoding.UTF8.GetString(typeVal)] = vals;
        }
        return result;
    }

    private int ApplyChanges(string dn, List<Change> changes)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(Norm(dn), out var entry)) return 32;
            foreach (var ch in changes)
            {
                if (!entry.Attributes.TryGetValue(ch.Attribute, out var existing))
                {
                    existing = new List<string>();
                    entry.Attributes[ch.Attribute] = existing;
                }
                foreach (var v in ch.Values)
                {
                    if (ch.Operation == 0) { if (!existing.Contains(v)) existing.Add(v); }
                    else if (ch.Operation == 1) existing.Remove(v);
                    else if (ch.Operation == 2) { existing.Clear(); existing.Add(v); }
                }
            }
            return 0;
        }
    }

    private int AddEntry(string dn, Dictionary<string, List<string>> attrs)
    {
        lock (_sync)
        {
            if (_entries.ContainsKey(Norm(dn))) return 68;
            var e = new Entry { Dn = dn };
            foreach (var kv in attrs) e.Attributes[kv.Key] = new List<string>(kv.Value);
            _entries[Norm(dn)] = e;
            return 0;
        }
    }
}
