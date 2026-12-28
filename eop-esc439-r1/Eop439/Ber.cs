using System.Text;

namespace Eop439;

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

    public static byte[] Message(int messageId, byte[] op)
    {
        return Seq(Int(messageId), op);
    }

    public static byte[] BindRequest(string dn, string password)
    {
        var auth = Tlv(0x80, Encoding.UTF8.GetBytes(password));
        using var ms = new MemoryStream();
        foreach (var part in new[] { Int(3), Octet(dn), auth }) ms.Write(part, 0, part.Length);
        return Tlv(0x60, ms.ToArray());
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

    public static bool TryParseBindOuter(byte[] msg, out BindCapture? capture)
    {
        capture = null;
        if (!TryParseMessage(msg, out _, out byte opTag, out byte[] opContent)) return false;
        if (opTag != 0x60) return false;
        if (!TryParseBind(opContent, out string dn, out string pw)) return false;
        capture = new BindCapture
        {
            User = dn,
            Password = pw,
            Bytes = msg.Length,
            Hex = Convert.ToHexString(msg)
        };
        return true;
    }

    public static byte[] ResponseOp(byte tag, int resultCode, string diagnostic = "")
    {
        using var ms = new MemoryStream();
        foreach (var part in new[] { Enum(resultCode), Octet(""), Octet(diagnostic) }) ms.Write(part, 0, part.Length);
        return Tlv(tag, ms.ToArray());
    }
}
