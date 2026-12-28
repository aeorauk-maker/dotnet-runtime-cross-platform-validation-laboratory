using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Eop439;

public sealed class LdapServer
{
    private sealed class Entry
    {
        public string Dn { get; set; } = "";
        public Dictionary<string, List<string>> Attributes { get; } = new(StringComparer.OrdinalIgnoreCase);
    }

    private readonly DirectoryConfig _cfg;
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly object _sync = new();
    private TcpListener? _listener;

    public LdapServer(DirectoryConfig cfg) { _cfg = cfg; }

    private static string Norm(string s) => s.Trim().ToLowerInvariant();

    public void Run()
    {
        Seed();
        _listener = new TcpListener(IPAddress.Loopback, _cfg.Port);
        _listener.Start();
        Log($"DIR_READY port={_cfg.Port} svcUser={_cfg.SvcUser}");
        if (!string.IsNullOrEmpty(_cfg.ReadyPath)) File.WriteAllText(_cfg.ReadyPath, $"ready port={_cfg.Port}\n");
        while (true)
        {
            TcpClient client;
            try { client = _listener.AcceptTcpClient(); }
            catch { break; }
            _ = Task.Run(() => Handle(client));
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
        AddEntryRaw("CN=PrivilegedAdmins,OU=Groups,DC=corp,DC=example", new()
        {
            ["objectClass"] = new() { "top", "group" },
            ["cn"] = new() { "PrivilegedAdmins" },
            ["member"] = new() { _cfg.SvcUser }
        });
        AddEntryRaw("CN=DirectorySecrets,DC=corp,DC=example", new()
        {
            ["objectClass"] = new() { "top", "directorySecret" },
            ["cn"] = new() { "DirectorySecrets" },
            ["secret"] = new() { _cfg.SecretToken }
        });
    }

    private void AddEntryRaw(string dn, Dictionary<string, List<string>> attrs)
    {
        var e = new Entry { Dn = dn };
        foreach (var kv in attrs) e.Attributes[kv.Key] = new List<string>(kv.Value);
        _entries[Norm(dn)] = e;
    }

    private void Log(string line)
    {
        lock (_sync)
        {
            try
            {
                if (!string.IsNullOrEmpty(_cfg.LogPath))
                    File.AppendAllText(_cfg.LogPath, line + "\n", Encoding.UTF8);
            }
            catch { }
        }
    }

    private bool IsPrivileged(string boundDn)
    {
        if (string.IsNullOrEmpty(boundDn)) return false;
        if (Norm(boundDn) == Norm(_cfg.SvcUser)) return true;
        var groupDn = "CN=PrivilegedAdmins,OU=Groups,DC=corp,DC=example";
        if (!_entries.TryGetValue(Norm(groupDn), out var group)) return false;
        if (!group.Attributes.TryGetValue("member", out var members)) return false;
        return members.Any(m => Norm(m) == Norm(boundDn));
    }

    private void Handle(TcpClient client)
    {
        string boundDn = "";
        try
        {
            using var stream = client.GetStream();
            stream.ReadTimeout = 5000;
            stream.WriteTimeout = 5000;
            while (true)
            {
                if (!Ber.ReadMessage(stream, out byte[] msg)) break;
                if (!Ber.TryParseMessage(msg, out int messageId, out byte opTag, out byte[] opContent)) break;
                switch (opTag)
                {
                    case 0x60:
                    {
                        if (!Ber.TryParseBind(opContent, out string name, out string password))
                        {
                            Log($"EVENT=bind result=2 diagnostic=malformed bound={boundDn}");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, 2, "malformed")));
                            break;
                        }
                        int rc;
                        if (name.Length == 0 && password.Length == 0)
                        {
                            boundDn = ""; rc = 0;
                            Log("EVENT=bind result=0 type=anonymous bound=");
                        }
                        else if (Norm(name) == Norm(_cfg.SvcUser) && password == _cfg.SvcPassword)
                        {
                            boundDn = name; rc = 0;
                            Log($"EVENT=bind result=0 type=svc bound={boundDn}");
                        }
                        else if (_entries.TryGetValue(Norm(name), out var entry) &&
                                 entry.Attributes.TryGetValue("userPassword", out var pw) &&
                                 pw.Count > 0 && pw[0] == password && password.Length > 0)
                        {
                            boundDn = name; rc = 0;
                            Log($"EVENT=bind result=0 type=entry bound={boundDn}");
                        }
                        else
                        {
                            boundDn = "";
                            rc = 49;
                            Log($"EVENT=bind result=49 type=invalid name={name}");
                        }
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x61, rc, rc == 0 ? "" : "invalid credentials")));
                        break;
                    }
                    case 0x63:
                    {
                        int p = 0;
                        Ber.TryReadTlv(opContent, ref p, out _, out byte[] baseBytes);
                        string baseDn = Encoding.UTF8.GetString(baseBytes);
                        bool secretBase = Norm(baseDn) == Norm("CN=DirectorySecrets,DC=corp,DC=example");
                        if (secretBase)
                        {
                            bool allowed = IsPrivileged(boundDn);
                            Log($"EVENT=search base={baseDn} bound={boundDn} allowed={allowed}");
                            if (!allowed)
                            {
                                Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x65, 50, "Insufficient access rights")));
                                break;
                            }
                            Send(stream, Ber.Message(messageId, SearchEntry(baseDn, "secret", _cfg.SecretToken)));
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x65, 0)));
                        }
                        else
                        {
                            Log($"EVENT=search base={baseDn} bound={boundDn} allowed=other");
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
                        bool authorized = Norm(boundDn) == Norm(_cfg.SvcUser);
                        if (!authorized)
                        {
                            Log($"EVENT=modify dn={dn} bound={boundDn} result=50");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x67, 50, "Insufficient access rights")));
                            break;
                        }
                        int rc = ApplyChanges(dn, changes);
                        Log($"EVENT=modify dn={dn} bound={boundDn} result={rc}");
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x67, rc)));
                        break;
                    }
                    case 0x68:
                    {
                        int p = 0;
                        Ber.TryReadTlv(opContent, ref p, out _, out byte[] dnBytes);
                        string dn = Encoding.UTF8.GetString(dnBytes);
                        var attrs = ParseAttributes(opContent, ref p);
                        bool authorized = Norm(boundDn) == Norm(_cfg.SvcUser);
                        if (!authorized)
                        {
                            Log($"EVENT=add dn={dn} bound={boundDn} result=50");
                            Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x69, 50, "Insufficient access rights")));
                            break;
                        }
                        int rc = AddEntry(dn, attrs);
                        Log($"EVENT=add dn={dn} bound={boundDn} result={rc}");
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp(0x69, rc)));
                        break;
                    }
                    case 0x42:
                        Log($"EVENT=unbind bound={boundDn}");
                        return;
                    default:
                        Log($"EVENT=unsupported op=0x{opTag:X2} bound={boundDn}");
                        Send(stream, Ber.Message(messageId, Ber.ResponseOp((byte)(opTag + 1), 2, "unsupported")));
                        break;
                }
            }
        }
        catch { }
        finally
        {
            try { client.Close(); } catch { }
        }
    }

    private static void Send(Stream s, byte[] msg)
    {
        s.Write(msg, 0, msg.Length);
        s.Flush();
    }

    private static byte[] SearchEntry(string dn, string attrName, string attrValue)
    {
        var partial = Ber.Seq(Ber.Octet(attrName), Ber.Set(Ber.Octet(attrValue)));
        var attrs = Ber.Seq(partial);
        using var ms = new MemoryStream();
        foreach (var part in new[] { Ber.Octet(dn), attrs }) ms.Write(part, 0, part.Length);
        return Ber.Tlv(0x64, ms.ToArray());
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
