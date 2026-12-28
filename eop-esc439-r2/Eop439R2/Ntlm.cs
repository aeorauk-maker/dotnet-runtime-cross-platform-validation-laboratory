using System.Security.Cryptography;
using System.Text;

namespace Eop439R2;

public sealed class NtlmType3
{
    public string User { get; set; } = "";
    public string Domain { get; set; } = "";
    public string Workstation { get; set; } = "";
    public byte[] NtResponse { get; set; } = Array.Empty<byte>();
    public byte[] LmResponse { get; set; } = Array.Empty<byte>();
    public uint Flags { get; set; }
    public int Bytes { get; set; }
    public string Hex { get; set; } = "";
}

public static class Ntlm
{
    private const uint ChallengeFlags = 0xE08A8235u;

    public static bool TryGetType(byte[] msg, out int type)
    {
        type = -1;
        if (msg.Length < 12) return false;
        if (msg[0] != (byte)'N' || msg[1] != (byte)'T' || msg[2] != (byte)'L' || msg[3] != (byte)'M') return false;
        type = BitConverter.ToInt32(msg, 8);
        return true;
    }

    public static byte[] BuildChallenge(byte[] type1, byte[] challenge, string domain, string serverName)
    {
        uint cflags = type1.Length >= 16 ? BitConverter.ToUInt32(type1, 12) : 0;
        uint flags = ChallengeFlags | (cflags & 0x00800200u);
        byte[] targetName = Encoding.Unicode.GetBytes(domain.ToUpperInvariant());
        byte[] targetInfo = BuildTargetInfo(domain, serverName);
        int off = 48;
        int nameOff = off;
        int infoOff = off + targetName.Length;
        using var ms = new MemoryStream();
        ms.Write(Encoding.ASCII.GetBytes("NTLMSSP\0"));
        ms.Write(BitConverter.GetBytes((uint)2));
        ms.Write(BitConverter.GetBytes((ushort)targetName.Length));
        ms.Write(BitConverter.GetBytes((ushort)targetName.Length));
        ms.Write(BitConverter.GetBytes((uint)nameOff));
        ms.Write(BitConverter.GetBytes(flags));
        ms.Write(challenge);
        ms.Write(new byte[8]);
        ms.Write(BitConverter.GetBytes((ushort)targetInfo.Length));
        ms.Write(BitConverter.GetBytes((ushort)targetInfo.Length));
        ms.Write(BitConverter.GetBytes((uint)infoOff));
        ms.Write(targetName);
        ms.Write(targetInfo);
        return ms.ToArray();
    }

    private static byte[] BuildTargetInfo(string domain, string serverName)
    {
        using var ms = new MemoryStream();
        void Av(ushort id, byte[] value)
        {
            ms.Write(BitConverter.GetBytes(id));
            ms.Write(BitConverter.GetBytes((ushort)value.Length));
            ms.Write(value);
        }
        Av(1, Encoding.Unicode.GetBytes(domain.ToUpperInvariant()));
        Av(2, Encoding.Unicode.GetBytes(serverName.ToUpperInvariant()));
        Av(4, Encoding.Unicode.GetBytes(domain.ToLowerInvariant()));
        Av(3, Encoding.Unicode.GetBytes(serverName.ToLowerInvariant() + "." + domain.ToLowerInvariant()));
        Av(7, BitConverter.GetBytes(DateTime.UtcNow.ToFileTimeUtc()));
        Av(0, Array.Empty<byte>());
        return ms.ToArray();
    }

    public static bool TryParseType3(byte[] msg, out NtlmType3? t)
    {
        t = null;
        if (!TryGetType(msg, out int type) || type != 3 || msg.Length < 64) return false;
        int lmLen = BitConverter.ToUInt16(msg, 12), lmOff = (int)BitConverter.ToUInt32(msg, 16);
        int ntLen = BitConverter.ToUInt16(msg, 20), ntOff = (int)BitConverter.ToUInt32(msg, 24);
        int domLen = BitConverter.ToUInt16(msg, 28), domOff = (int)BitConverter.ToUInt32(msg, 32);
        int usrLen = BitConverter.ToUInt16(msg, 36), usrOff = (int)BitConverter.ToUInt32(msg, 40);
        int wksLen = BitConverter.ToUInt16(msg, 44), wksOff = (int)BitConverter.ToUInt32(msg, 48);
        byte[] Slice(int off, int len) => (off >= 0 && len >= 0 && off + len <= msg.Length) ? msg.AsSpan(off, len).ToArray() : Array.Empty<byte>();
        t = new NtlmType3
        {
            LmResponse = Slice(lmOff, lmLen),
            NtResponse = Slice(ntOff, ntLen),
            Domain = Encoding.Unicode.GetString(Slice(domOff, domLen)),
            User = Encoding.Unicode.GetString(Slice(usrOff, usrLen)),
            Workstation = Encoding.Unicode.GetString(Slice(wksOff, wksLen)),
            Flags = BitConverter.ToUInt32(msg, 60),
            Bytes = msg.Length,
            Hex = Convert.ToHexString(msg),
        };
        return true;
    }

    /// <summary>Verify an NTLMv2 response against a known password and the 8-byte server challenge.</summary>
    public static bool VerifyNtlmv2(NtlmType3 t3, string password, byte[] challenge)
    {
        if (t3.NtResponse.Length < 24 || challenge.Length != 8) return false;
        byte[] ntHash = Md4(Encoding.Unicode.GetBytes(password));
        byte[] v2Key = HmacMd5(ntHash, Encoding.Unicode.GetBytes(t3.User.ToUpperInvariant() + t3.Domain));
        byte[] clientBlob = t3.NtResponse.AsSpan(16).ToArray();
        byte[] expected = HmacMd5(v2Key, Ber.Concat(challenge, clientBlob));
        return expected.AsSpan().SequenceEqual(t3.NtResponse.AsSpan(0, 16));
    }

    private static byte[] HmacMd5(byte[] key, byte[] data)
    {
        using var h = new HMACMD5(key);
        return h.ComputeHash(data);
    }

    public static byte[] Md4(byte[] input)
    {
        uint a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
        int origLen = input.Length;
        int padLen = ((input.Length + 8) / 64 + 1) * 64;
        var padded = new byte[padLen];
        Array.Copy(input, padded, input.Length);
        padded[input.Length] = 0x80;
        ulong bits = (ulong)input.Length * 8;
        for (int i = 0; i < 8; i++) padded[padLen - 8 + i] = (byte)(bits >> (8 * i));
        uint[] X = new uint[16];
        for (int block = 0; block < padLen; block += 64)
        {
            for (int i = 0; i < 16; i++) X[i] = BitConverter.ToUInt32(padded, block + i * 4);
            uint aa = a, bb = b, cc = c, dd = d;
            void F(int k, int s, ref uint x, uint y, uint z, uint w) => x = Rotl(x + ((y & z) | (~y & w)) + X[k], s);
            F(0, 3, ref a, b, c, d); F(1, 7, ref d, a, b, c); F(2, 11, ref c, d, a, b); F(3, 19, ref b, c, d, a);
            F(4, 3, ref a, b, c, d); F(5, 7, ref d, a, b, c); F(6, 11, ref c, d, a, b); F(7, 19, ref b, c, d, a);
            F(8, 3, ref a, b, c, d); F(9, 7, ref d, a, b, c); F(10, 11, ref c, d, a, b); F(11, 19, ref b, c, d, a);
            F(12, 3, ref a, b, c, d); F(13, 7, ref d, a, b, c); F(14, 11, ref c, d, a, b); F(15, 19, ref b, c, d, a);
            void G(int k, int s, ref uint x, uint y, uint z, uint w) => x = Rotl(x + ((y & z) | (y & w) | (z & w)) + X[k] + 0x5A827999u, s);
            G(0, 3, ref a, b, c, d); G(4, 5, ref d, a, b, c); G(8, 9, ref c, d, a, b); G(12, 13, ref b, c, d, a);
            G(1, 3, ref a, b, c, d); G(5, 5, ref d, a, b, c); G(9, 9, ref c, d, a, b); G(13, 13, ref b, c, d, a);
            G(2, 3, ref a, b, c, d); G(6, 5, ref d, a, b, c); G(10, 9, ref c, d, a, b); G(14, 13, ref b, c, d, a);
            G(3, 3, ref a, b, c, d); G(7, 5, ref d, a, b, c); G(11, 9, ref c, d, a, b); G(15, 13, ref b, c, d, a);
            void H(int k, int s, ref uint x, uint y, uint z, uint w) => x = Rotl(x + (y ^ z ^ w) + X[k] + 0x6ED9EBA1u, s);
            H(0, 3, ref a, b, c, d); H(8, 9, ref d, a, b, c); H(4, 11, ref c, d, a, b); H(12, 15, ref b, c, d, a);
            H(2, 3, ref a, b, c, d); H(10, 9, ref d, a, b, c); H(6, 11, ref c, d, a, b); H(14, 15, ref b, c, d, a);
            H(1, 3, ref a, b, c, d); H(9, 9, ref d, a, b, c); H(5, 11, ref c, d, a, b); H(13, 15, ref b, c, d, a);
            H(3, 3, ref a, b, c, d); H(11, 9, ref d, a, b, c); H(7, 11, ref c, d, a, b); H(15, 15, ref b, c, d, a);
            a += aa; b += bb; c += cc; d += dd;
        }
        var result = new byte[16];
        BitConverter.GetBytes(a).CopyTo(result, 0);
        BitConverter.GetBytes(b).CopyTo(result, 4);
        BitConverter.GetBytes(c).CopyTo(result, 8);
        BitConverter.GetBytes(d).CopyTo(result, 12);
        return result;
    }

    private static uint Rotl(uint x, int n) => (x << n) | (x >> (32 - n));
}
