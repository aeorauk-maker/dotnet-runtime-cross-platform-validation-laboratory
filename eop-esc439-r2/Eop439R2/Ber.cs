using System.Text;

namespace Eop439R2;

public static class Ber
{
    public static byte[] EncodeLength(int len)
    {
        if (len < 0x80) return new[] { (byte)len };
        var bytes = new List<byte>();
        int v = len;
        while (v > 0) { bytes.Insert(0, (byte)(v & 0xFF)); v >>= 8; }
        bytes.Insert(0, (byte)(0x80 | bytes.Count));
        return bytes.ToArray();
    }

    public static byte[] Tlv(byte tag, byte[] content)
    {
        var len = EncodeLength(content.Length);
        var result = new byte[1 + len.Length + content.Length];
        result[0] = tag;
        Array.Copy(len, 0, result, 1, len.Length);
        Array.Copy(content, 0, result, 1 + len.Length, content.Length);
        return result;
    }

    public static byte[] Int(int value)
    {
        if (value >= 0 && value <= 0x7F) return Tlv(0x02, new[] { (byte)value });
        var list = new List<byte>();
        int v = value;
        while (v > 0) { list.Insert(0, (byte)(v & 0xFF)); v >>= 8; }
        if ((list[0] & 0x80) != 0) list.Insert(0, 0);
        if (list.Count == 0) list.Add(0);
        return Tlv(0x02, list.ToArray());
    }

    public static byte[] Enum(int value) => Tlv(0x0A, new[] { (byte)value });

    public static byte[] Octet(string s) => Tlv(0x04, Encoding.UTF8.GetBytes(s));
    public static byte[] Octet(byte[] b) => Tlv(0x04, b);

    public static byte[] Seq(params byte[][] parts)
    {
        using var ms = new MemoryStream();
        foreach (var p in parts) ms.Write(p, 0, p.Length);
        return Tlv(0x30, ms.ToArray());
    }

    public static byte[] Set(params byte[][] parts)
    {
        using var ms = new MemoryStream();
        foreach (var p in parts) ms.Write(p, 0, p.Length);
        return Tlv(0x31, ms.ToArray());
    }

    public static bool ReadMessage(Stream s, out byte[] message)
    {
        message = Array.Empty<byte>();
        int tag = s.ReadByte();
        if (tag < 0) return false;
        int first = s.ReadByte();
        if (first < 0) return false;
        int len;
        var header = new List<byte> { (byte)tag, (byte)first };
        if ((first & 0x80) == 0) len = first;
        else
        {
            int n = first & 0x7F;
            if (n == 0 || n > 4) return false;
            len = 0;
            for (int i = 0; i < n; i++)
            {
                int b = s.ReadByte();
                if (b < 0) return false;
                header.Add((byte)b);
                len = (len << 8) | b;
            }
        }
        if (len < 0 || len > 4 * 1024 * 1024) return false;
        var content = new byte[len];
        int read = 0;
        while (read < len)
        {
            int n = s.Read(content, read, len - read);
            if (n <= 0) return false;
            read += n;
        }
        message = new byte[header.Count + len];
        Array.Copy(header.ToArray(), 0, message, 0, header.Count);
        Array.Copy(content, 0, message, header.Count, len);
        return true;
    }

    public static bool TryReadTlv(byte[] buf, ref int pos, out byte tag, out byte[] value)
    {
        tag = 0; value = Array.Empty<byte>();
        if (pos >= buf.Length) return false;
        tag = buf[pos++];
        if (pos >= buf.Length) return false;
        int first = buf[pos++];
        int len;
        if ((first & 0x80) == 0) len = first;
        else
        {
            int n = first & 0x7F;
            if (n == 0 || n > 4 || pos + n > buf.Length) return false;
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | buf[pos++];
        }
        if (len < 0 || pos + len > buf.Length) return false;
        value = new byte[len];
        Array.Copy(buf, pos, value, 0, len);
        pos += len;
        return true;
    }

    /// <summary>Strip the outer LDAPMessage SEQUENCE, returning messageID, protocolOp tag and content.</summary>
    public static bool TryParseMessage(byte[] msg, out int messageId, out byte opTag, out byte[] opContent)
    {
        messageId = 0; opTag = 0; opContent = Array.Empty<byte>();
        if (msg.Length < 2 || msg[0] != 0x30) return false;
        int pos = 1;
        int first = msg[pos++];
        int len;
        if ((first & 0x80) == 0) len = first;
        else
        {
            int n = first & 0x7F;
            if (n == 0 || n > 4 || pos + n > msg.Length) return false;
            len = 0;
            for (int i = 0; i < n; i++) len = (len << 8) | msg[pos++];
        }
        if (pos + len != msg.Length) return false;
        var body = new byte[len];
        Array.Copy(msg, pos, body, 0, len);
        int p = 0;
        if (!TryReadTlv(body, ref p, out byte idTag, out byte[] idVal) || idTag != 0x02) return false;
        int id = 0;
        foreach (var b in idVal) id = (id << 8) | b;
        messageId = id;
        if (!TryReadTlv(body, ref p, out opTag, out opContent)) return false;
        return true;
    }

    public static byte[] Message(int messageId, byte[] op) => Seq(Int(messageId), op);

    public static byte[] BindRequest(string dn, string password)
    {
        var auth = Tlv(0x80, Encoding.UTF8.GetBytes(password));
        using var ms = new MemoryStream();
        foreach (var part in new[] { Int(3), Octet(dn), auth }) ms.Write(part, 0, part.Length);
        return Tlv(0x60, ms.ToArray());
    }

    public static byte[] SaslBindOp(string mechanism, byte[] creds)
    {
        var auth = Tlv(0xA3, Concat(Octet(mechanism), Octet(creds)));
        using var ms = new MemoryStream();
        foreach (var part in new[] { Int(3), Octet(""), auth }) ms.Write(part, 0, part.Length);
        return Tlv(0x60, ms.ToArray());
    }

    public static byte[] SaslBindMessage(int messageId, string mechanism, byte[] creds) => Message(messageId, SaslBindOp(mechanism, creds));

    public static byte[] Concat(params byte[][] parts)
    {
        using var ms = new MemoryStream();
        foreach (var p in parts) ms.Write(p, 0, p.Length);
        return ms.ToArray();
    }

    public static bool TryParseBind(byte[] opContent, out string dn, out string password)
    {
        dn = ""; password = "";
        int p = 0;
        if (!TryReadTlv(opContent, ref p, out byte vt, out _)) return false;
        if (!TryReadTlv(opContent, ref p, out byte nt, out byte[] nv) || nt != 0x04) return false;
        if (!TryReadTlv(opContent, ref p, out byte at, out byte[] av) || at != 0x80) return false;
        dn = Encoding.UTF8.GetString(nv);
        password = Encoding.UTF8.GetString(av);
        return true;
    }

    public static bool TryParseBindSasl(byte[] opContent, out string mechanism, out byte[] creds)
    {
        mechanism = ""; creds = Array.Empty<byte>();
        int p = 0;
        if (!TryReadTlv(opContent, ref p, out _, out _)) return false;
        if (!TryReadTlv(opContent, ref p, out _, out _)) return false;
        if (!TryReadTlv(opContent, ref p, out byte at, out byte[] av) || at != 0xA3) return false;
        int r = 0;
        if (!TryReadTlv(av, ref r, out byte mt, out byte[] mv) || mt != 0x04) return false;
        mechanism = Encoding.ASCII.GetString(mv);
        if (r < av.Length && TryReadTlv(av, ref r, out byte ct, out byte[] cv) && ct == 0x04) creds = cv;
        return true;
    }

    public static bool TryParseSearchBase(byte[] opContent, out string baseDn)
    {
        baseDn = "";
        int p = 0;
        if (!TryReadTlv(opContent, ref p, out byte t, out byte[] v) || t != 0x04) return false;
        baseDn = Encoding.UTF8.GetString(v);
        return true;
    }

    public static bool TryParseBindOuter(byte[] msg, out BindCapture? capture)
    {
        capture = null;
        if (!TryParseMessage(msg, out _, out byte opTag, out byte[] opContent)) return false;
        if (opTag != 0x60) return false;
        if (!TryParseBind(opContent, out string dn, out string pw)) return false;
        capture = new BindCapture { User = dn, Password = pw, Bytes = msg.Length, Hex = Convert.ToHexString(msg) };
        return true;
    }

    public static byte[] ResponseOp(byte tag, int resultCode, string diagnostic = "")
    {
        using var ms = new MemoryStream();
        foreach (var part in new[] { Enum(resultCode), Octet(""), Octet(diagnostic) }) ms.Write(part, 0, part.Length);
        return Tlv(tag, ms.ToArray());
    }

    public static byte[] BindSaslResponse(int messageId, int resultCode, byte[] serverCreds)
    {
        var diag = Tlv(0x87, serverCreds);
        using var ms = new MemoryStream();
        foreach (var part in new[] { Enum(resultCode), Octet(""), Octet(""), diag }) ms.Write(part, 0, part.Length);
        return Message(messageId, Tlv(0x61, ms.ToArray()));
    }

    public static byte[] SearchEntry(int messageId, string dn, (string name, string[] values)[] attrs)
    {
        using var body = new MemoryStream();
        body.Write(Octet(dn));
        using var al = new MemoryStream();
        foreach (var a in attrs)
        {
            using var av = new MemoryStream();
            av.Write(Octet(a.name));
            using var vals = new MemoryStream();
            foreach (var v in a.values) vals.Write(Octet(v));
            av.Write(Tlv(0x31, vals.ToArray()));
            al.Write(Tlv(0x30, av.ToArray()));
        }
        body.Write(Tlv(0x30, al.ToArray()));
        return Message(messageId, Tlv(0x64, body.ToArray()));
    }

    public static byte[] RootDseResponse(int messageId, string dnsHostName, string namingContext)
    {
        return SearchEntry(messageId, "", new[]
        {
            ("objectClass", new[] { "top" }),
            ("supportedCapabilities", new[] { "1.2.840.113556.1.4.800" }),
            ("supportedLDAPVersion", new[] { "3" }),
            ("namingContexts", new[] { namingContext }),
            ("defaultNamingContext", new[] { namingContext }),
            ("rootDomainNamingContext", new[] { namingContext }),
            ("configurationNamingContext", new[] { "CN=Configuration," + namingContext }),
            ("schemaNamingContext", new[] { "CN=Schema,CN=Configuration," + namingContext }),
            ("dnsHostName", new[] { dnsHostName }),
            ("supportedSASLMechanisms", new[] { "GSSAPI", "GSS-SPNEGO", "EXTERNAL" }),
        });
    }

    public static byte[] Bool(bool value) => Tlv(0x01, new[] { value ? (byte)0xFF : (byte)0x00 });

    public static byte[] SearchRequestOp(string baseDn, params string[] attrs)
    {
        var filter = Tlv(0x87, Encoding.UTF8.GetBytes("objectClass"));
        var attrList = Tlv(0x30, Concat(attrs.Select(Octet).ToArray()));
        using var ms = new MemoryStream();
        foreach (var part in new[] { Octet(baseDn), Enum(0), Enum(0), Int(0), Int(0), Bool(false), filter, attrList }) ms.Write(part, 0, part.Length);
        return Tlv(0x63, ms.ToArray());
    }

    public static bool TryParseBindResponseSasl(byte[] opContent, out int rc, out byte[] serverCreds)
    {
        rc = -1; serverCreds = Array.Empty<byte>();
        int p = 0;
        if (!TryReadTlv(opContent, ref p, out byte rt, out byte[] rv) || rt != 0x0A) return false;
        rc = rv.Length > 0 ? rv[0] : -1;
        if (!TryReadTlv(opContent, ref p, out _, out _)) return false;
        if (!TryReadTlv(opContent, ref p, out _, out _)) return false;
        if (p < opContent.Length && TryReadTlv(opContent, ref p, out byte ct, out byte[] cv) && ct == 0x87) serverCreds = cv;
        return true;
    }

    public static bool TryParseSearchEntry(byte[] opContent, out string dn, out Dictionary<string, string> values)
    {
        dn = ""; values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        int p = 0;
        if (!TryReadTlv(opContent, ref p, out byte dt, out byte[] dv) || dt != 0x04) return false;
        dn = Encoding.UTF8.GetString(dv);
        if (!TryReadTlv(opContent, ref p, out byte st, out byte[] sv) || st != 0x30) return false;
        int q = 0;
        while (q < sv.Length)
        {
            if (!TryReadTlv(sv, ref q, out byte at, out byte[] av) || at != 0x30) break;
            int r = 0;
            if (!TryReadTlv(av, ref r, out byte nt, out byte[] nv) || nt != 0x04) continue;
            if (!TryReadTlv(av, ref r, out byte vt, out byte[] vv) || vt != 0x31) continue;
            int t = 0;
            string first = "";
            if (TryReadTlv(vv, ref t, out byte ft, out byte[] fv) && ft == 0x04) first = Encoding.UTF8.GetString(fv);
            values[Encoding.UTF8.GetString(nv)] = first;
        }
        return true;
    }

    public static bool TryParseSearchDone(byte[] opContent, out int rc)
    {
        rc = -1;
        int p = 0;
        if (!TryReadTlv(opContent, ref p, out byte rt, out byte[] rv) || rt != 0x0A) return false;
        rc = rv.Length > 0 ? rv[0] : -1;
        return true;
    }
}
