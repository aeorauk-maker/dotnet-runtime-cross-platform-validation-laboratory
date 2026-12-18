// V4-E302 inert synthetic NTLM/Sicily helper for the local LDAP referral lab.
// Synthetic only: no real credential, no external target.
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace V4E302LdapUltra;

internal static class Ntlm
{
    public const uint NegotiateUnicode = 0x00000001;
    public const uint NegotiateOem = 0x00000002;
    public const uint RequestTarget = 0x00000004;
    public const uint NegotiateSign = 0x00000010;
    public const uint NegotiateSeal = 0x00000020;
    public const uint NegotiateLmKey = 0x00000080;
    public const uint NegotiateNtlm = 0x00000200;
    public const uint NegotiateAlwaysSign = 0x00008000;
    public const uint TargetTypeDomain = 0x00010000;
    public const uint NegotiateExtendedSessionSecurity = 0x00080000;
    public const uint NegotiateTargetInfo = 0x00800000;
    public const uint NegotiateVersion = 0x02000000;
    public const uint Negotiate128 = 0x20000000;
    public const uint NegotiateKeyExch = 0x40000000;
    public const uint Negotiate56 = 0x80000000;

    public static string Hex(byte[] data) => Convert.ToHexString(data).ToLowerInvariant();

    public static bool HasSignature(byte[] data, int messageType)
    {
        if (data.Length < 12) return false;
        return data[0] == (byte)'N' && data[1] == (byte)'T' && data[2] == (byte)'L' && data[3] == (byte)'M'
            && data[4] == (byte)'S' && data[5] == (byte)'S' && data[6] == (byte)'P' && data[7] == 0
            && BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(8, 4)) == (uint)messageType;
    }

    public static uint Type1Flags(byte[] message)
    {
        if (message.Length < 16) return 0;
        return BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(12, 4));
    }

    private static void AddAv(List<byte> targetInfo, ushort id, byte[] value)
    {
        targetInfo.Add((byte)(id & 0xff));
        targetInfo.Add((byte)(id >> 8));
        targetInfo.Add((byte)(value.Length & 0xff));
        targetInfo.Add((byte)(value.Length >> 8));
        targetInfo.AddRange(value);
    }

    public static byte[] BuildType2(uint clientFlags, byte[] challenge, string nbComputer, string nbDomain, string dnsComputer, string dnsDomain)
    {
        uint flags = clientFlags & (NegotiateUnicode | RequestTarget | NegotiateNtlm | NegotiateAlwaysSign
                                    | NegotiateExtendedSessionSecurity | NegotiateTargetInfo | Negotiate128 | Negotiate56);
        flags |= NegotiateUnicode | RequestTarget | NegotiateNtlm | NegotiateExtendedSessionSecurity | NegotiateTargetInfo;
        flags &= ~(NegotiateOem | NegotiateSign | NegotiateSeal | NegotiateKeyExch | NegotiateVersion | NegotiateLmKey);
        flags |= TargetTypeDomain;

        byte[] targetName = Encoding.Unicode.GetBytes(nbDomain);
        var targetInfo = new List<byte>();
        AddAv(targetInfo, 1, Encoding.Unicode.GetBytes(nbComputer));
        AddAv(targetInfo, 2, Encoding.Unicode.GetBytes(nbDomain));
        AddAv(targetInfo, 3, Encoding.Unicode.GetBytes(dnsComputer));
        AddAv(targetInfo, 4, Encoding.Unicode.GetBytes(dnsDomain));
        long fileTime = DateTime.UtcNow.ToFileTimeUtc();
        byte[] ft = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(ft, fileTime);
        AddAv(targetInfo, 7, ft);
        AddAv(targetInfo, 0, Array.Empty<byte>());
        byte[] ti = targetInfo.ToArray();

        int headerSize = 48;
        int targetNameOffset = headerSize;
        int targetInfoOffset = targetNameOffset + targetName.Length;
        byte[] msg = new byte[targetInfoOffset + ti.Length];
        Buffer.BlockCopy(new byte[] { (byte)'N', (byte)'T', (byte)'L', (byte)'M', (byte)'S', (byte)'S', (byte)'P', 0 }, 0, msg, 0, 8);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(8, 4), 2);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(12, 2), (ushort)targetName.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(14, 2), (ushort)targetName.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(16, 4), (uint)targetNameOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(20, 4), flags);
        Buffer.BlockCopy(challenge, 0, msg, 24, 8);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(40, 2), (ushort)ti.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(42, 2), (ushort)ti.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(44, 4), (uint)targetInfoOffset);
        Buffer.BlockCopy(targetName, 0, msg, targetNameOffset, targetName.Length);
        Buffer.BlockCopy(ti, 0, msg, targetInfoOffset, ti.Length);
        return msg;
    }

    public sealed class Type3Info
    {
        public string User = "";
        public string Domain = "";
        public string Workstation = "";
        public uint Flags;
        public byte[] NtResponse = Array.Empty<byte>();
        public byte[] LmResponse = Array.Empty<byte>();
        public bool HasNtlmV2;
        public bool ValidStructure;
    }

    public static Type3Info ParseType3(byte[] message)
    {
        var info = new Type3Info();
        if (!HasSignature(message, 3) || message.Length < 64) return info;
        info.Flags = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(60, 4));
        bool unicode = (info.Flags & NegotiateUnicode) != 0;
        (int len, int off) Field(int pos)
        {
            int l = BinaryPrimitives.ReadUInt16LittleEndian(message.AsSpan(pos, 2));
            int o = (int)BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(pos + 4, 4));
            return (l, o);
        }
        string Str(int pos)
        {
            var (l, o) = Field(pos);
            if (l <= 0 || o < 0 || o + l > message.Length) return "";
            return unicode ? Encoding.Unicode.GetString(message, o, l) : Encoding.Latin1.GetString(message, o, l);
        }
        byte[] Bytes(int pos)
        {
            var (l, o) = Field(pos);
            if (l <= 0 || o < 0 || o + l > message.Length) return Array.Empty<byte>();
            byte[] b = new byte[l];
            Buffer.BlockCopy(message, o, b, 0, l);
            return b;
        }
        info.LmResponse = Bytes(12);
        info.NtResponse = Bytes(20);
        info.Domain = Str(28);
        info.User = Str(36);
        info.Workstation = Str(44);
        info.HasNtlmV2 = info.NtResponse.Length > 24;
        info.ValidStructure = info.User.Length > 0 || info.Domain.Length > 0 || info.NtResponse.Length > 0;
        return info;
    }

    public static byte[] NtlmV2Hash(string user, string domain, string password)
    {
        byte[] ntHash = Md4(Encoding.Unicode.GetBytes(password));
        byte[] identity = Encoding.Unicode.GetBytes(user.ToUpperInvariant() + domain);
        return HMACMD5.HashData(ntHash, identity);
    }

    public static bool VerifyNtlmV2(byte[] ntResponse, byte[] challenge, string user, string domain, string password, out string detail)
    {
        detail = "";
        if (ntResponse.Length <= 24) { detail = "not-ntlmv2"; return false; }
        if (challenge.Length != 8) { detail = "bad-challenge"; return false; }
        byte[] blob = ntResponse[16..];
        byte[] composed = new byte[8 + blob.Length];
        Buffer.BlockCopy(challenge, 0, composed, 0, 8);
        Buffer.BlockCopy(blob, 0, composed, 8, blob.Length);
        byte[] v2Hash = NtlmV2Hash(user, domain, password);
        byte[] expected = HMACMD5.HashData(v2Hash, composed);
        bool ok = CryptographicOperations.FixedTimeEquals(expected, ntResponse.AsSpan(0, 16));
        detail = "ntlmv2-hmac-" + (ok ? "ok" : "mismatch");
        return ok;
    }

    // RFC 1320 MD4 (needed for the NTLM NT hash; not exposed by .NET).
    public static byte[] Md4(byte[] input)
    {
        long bitLength = (long)input.Length * 8;
        int paddedLength = ((input.Length + 8) / 64 + 1) * 64;
        byte[] msg = new byte[paddedLength];
        Buffer.BlockCopy(input, 0, msg, 0, input.Length);
        msg[input.Length] = 0x80;
        for (int i = 0; i < 8; i++) msg[paddedLength - 8 + i] = (byte)(bitLength >> (8 * i));
        uint a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
        int[] round2Order = { 0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15 };
        int[] round3Order = { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 };
        int[] shifts1 = { 3, 7, 11, 19 };
        int[] shifts2 = { 3, 5, 9, 13 };
        int[] shifts3 = { 3, 9, 11, 15 };
        uint[] x = new uint[16];
        for (int off = 0; off < paddedLength; off += 64)
        {
            for (int i = 0; i < 16; i++) x[i] = BinaryPrimitives.ReadUInt32LittleEndian(msg.AsSpan(off + i * 4, 4));
            uint a = a0, b = b0, c = c0, d = d0;
            unchecked
            {
                for (int i = 0; i < 16; i++)
                {
                    int s = shifts1[i % 4];
                    switch (i % 4)
                    {
                        case 0: a = Rol(a + F(b, c, d) + x[i], s); break;
                        case 1: d = Rol(d + F(a, b, c) + x[i], s); break;
                        case 2: c = Rol(c + F(d, a, b) + x[i], s); break;
                        default: b = Rol(b + F(c, d, a) + x[i], s); break;
                    }
                }
                for (int i = 0; i < 16; i++)
                {
                    int s = shifts2[i % 4];
                    uint k = x[round2Order[i]] + 0x5A827999;
                    switch (i % 4)
                    {
                        case 0: a = Rol(a + G(b, c, d) + k, s); break;
                        case 1: d = Rol(d + G(a, b, c) + k, s); break;
                        case 2: c = Rol(c + G(d, a, b) + k, s); break;
                        default: b = Rol(b + G(c, d, a) + k, s); break;
                    }
                }
                for (int i = 0; i < 16; i++)
                {
                    int s = shifts3[i % 4];
                    uint k = x[round3Order[i]] + 0x6ED9EBA1;
                    switch (i % 4)
                    {
                        case 0: a = Rol(a + H(b, c, d) + k, s); break;
                        case 1: d = Rol(d + H(a, b, c) + k, s); break;
                        case 2: c = Rol(c + H(d, a, b) + k, s); break;
                        default: b = Rol(b + H(c, d, a) + k, s); break;
                    }
                }
            }
            a0 = unchecked(a0 + a);
            b0 = unchecked(b0 + b);
            c0 = unchecked(c0 + c);
            d0 = unchecked(d0 + d);
        }
        byte[] output = new byte[16];
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(0, 4), a0);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(4, 4), b0);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(8, 4), c0);
        BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(12, 4), d0);
        return output;
    }

    private static uint F(uint x, uint y, uint z) => (x & y) | (~x & z);
    private static uint G(uint x, uint y, uint z) => (x & y) | (x & z) | (y & z);
    private static uint H(uint x, uint y, uint z) => x ^ y ^ z;

    private static uint Rol(uint value, int shift) => (value << shift) | (value >> (32 - shift));

    public static string SelfTest()
    {
        var sb = new StringBuilder();
        void Add(string label, byte[] data, string expected)
        {
            string got = Hex(Md4(data));
            sb.AppendLine("MD4 " + label + " got=" + got + " expected=" + expected + " " + (got == expected ? "OK" : "FAIL"));
        }
        Add("empty", Array.Empty<byte>(), "31d6cfe0d16ae931b73c59d7e0c089c0");
        Add("abc", Encoding.ASCII.GetBytes("abc"), "a448017aaf21d8525fc10ae87aa6729d");
        Add("password-ascii", Encoding.ASCII.GetBytes("password"), "8a9d093f14f8701df17732b2bb182c74");
        Add("password-ntlm-utf16le", Encoding.Unicode.GetBytes("password"), "8846f7eaee8fb117ad06bdd830b7586c");

        // Build a synthetic Type3 NTLMv2 message for "password" against a known challenge.
        byte[] challenge = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 };
        byte[] blob = new byte[16 + 28];
        RandomNumberGenerator.Fill(blob);
        byte[] v2Hash = NtlmV2Hash("synthetic-user", "SYNTHETIC", "password");
        byte[] composed = challenge.Concat(blob).ToArray();
        byte[] hmac = HMACMD5.HashData(v2Hash, composed);
        byte[] ntResp = hmac.Concat(blob).ToArray();
        byte[] type3 = BuildSyntheticType3("synthetic-user", "SYNTHETIC", ntResp, challenge.Length);
        var parsed = ParseType3(type3);
        sb.AppendLine("TYPE3 parsed user=" + parsed.User + " domain=" + parsed.Domain + " ntLen=" + parsed.NtResponse.Length + " valid=" + parsed.ValidStructure);
        bool ok = VerifyNtlmV2(parsed.NtResponse, challenge, parsed.User, parsed.Domain, "password", out string detail);
        bool bad = VerifyNtlmV2(parsed.NtResponse, challenge, parsed.User, parsed.Domain, "wrong-password", out string badDetail);
        sb.AppendLine("NTLMV2 verify-correct=" + ok + " (" + detail + ") verify-wrong=" + bad + " (" + badDetail + ")");
        return sb.ToString();
    }

    private static byte[] BuildSyntheticType3(string user, string domain, byte[] ntResponse, int challengeLen)
    {
        byte[] userBytes = Encoding.Unicode.GetBytes(user);
        byte[] domainBytes = Encoding.Unicode.GetBytes(domain);
        byte[] workstationBytes = Encoding.Unicode.GetBytes("LAB");
        byte[] lm = new byte[24];
        int header = 64;
        int offLm = header;
        int offNt = offLm + lm.Length;
        int offDomain = offNt + ntResponse.Length;
        int offUser = offDomain + domainBytes.Length;
        int offWork = offUser + userBytes.Length;
        byte[] msg = new byte[offWork + workstationBytes.Length];
        Buffer.BlockCopy(new byte[] { (byte)'N', (byte)'T', (byte)'L', (byte)'M', (byte)'S', (byte)'S', (byte)'P', 0 }, 0, msg, 0, 8);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(8, 4), 3);
        void SetField(int pos, int len, int off)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(pos, 2), (ushort)len);
            BinaryPrimitives.WriteUInt16LittleEndian(msg.AsSpan(pos + 2, 2), (ushort)len);
            BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(pos + 4, 4), (uint)off);
        }
        SetField(12, lm.Length, offLm);
        SetField(20, ntResponse.Length, offNt);
        SetField(28, domainBytes.Length, offDomain);
        SetField(36, userBytes.Length, offUser);
        SetField(44, workstationBytes.Length, offWork);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(56, 4), 0);
        BinaryPrimitives.WriteUInt32LittleEndian(msg.AsSpan(60, 4), NegotiateUnicode | NegotiateNtlm | NegotiateExtendedSessionSecurity | NegotiateTargetInfo);
        Buffer.BlockCopy(lm, 0, msg, offLm, lm.Length);
        Buffer.BlockCopy(ntResponse, 0, msg, offNt, ntResponse.Length);
        Buffer.BlockCopy(domainBytes, 0, msg, offDomain, domainBytes.Length);
        Buffer.BlockCopy(userBytes, 0, msg, offUser, userBytes.Length);
        Buffer.BlockCopy(workstationBytes, 0, msg, offWork, workstationBytes.Length);
        return msg;
    }
}
