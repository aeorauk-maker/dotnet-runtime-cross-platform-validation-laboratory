using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;

static void Emit(string s) => Console.WriteLine(s);
static byte[] H(string s) => Convert.FromHexString(s.Replace(" ", ""));

Emit($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} ver={Environment.Version}");

int pass = 0, fail = 0;
void Check(string label, bool ok)
{
    if (ok) pass++; else { fail++; Emit($"CHECK_FAIL {label}"); }
}

static bool TryDecrypt(Aes aes, byte[] wrapped, out byte[]? plain)
{
    try { plain = aes.DecryptKeyWrap(wrapped); return true; }
    catch (CryptographicException) { plain = null; return false; }
}
static bool TryDecryptPadded(Aes aes, byte[] wrapped, out byte[]? plain)
{
    try { plain = aes.DecryptKeyWrapPadded(wrapped); return true; }
    catch (CryptographicException) { plain = null; return false; }
}

// RFC 3394 test vectors (KEK, plaintext, expected wrapped).
(string kek, string pt, string ct)[] kat =
[
    ("000102030405060708090A0B0C0D0E0F", "00112233445566778899AABBCCDDEEFF", "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"),
    ("000102030405060708090A0B0C0D0E0F1011121314151617", "00112233445566778899AABBCCDDEEFF", "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D"),
    ("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF", "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7"),
    ("000102030405060708090A0B0C0D0E0F1011121314151617", "00112233445566778899AABBCCDDEEFF0001020304050607", "031D33264E15D33268F24EC260743EDCE1C6C7DDEE725A936BA814915C6762D2"),
    ("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F", "00112233445566778899AABBCCDDEEFF0001020304050607", "A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1"),
];
foreach (var (kekHex, ptHex, ctHex) in kat)
{
    using var aes = Aes.Create();
    aes.Key = H(kekHex);
    byte[] wrapped = aes.EncryptKeyWrap(H(ptHex));
    Check($"RFC3394_KAT_CT_{kekHex.Length / 2}", wrapped.AsSpan().SequenceEqual(H(ctHex)));
    byte[] plain = aes.DecryptKeyWrap(wrapped);
    Check($"RFC3394_KAT_RT_{kekHex.Length / 2}", plain.AsSpan().SequenceEqual(H(ptHex)));
}

// RFC 5649 §6 examples (KEK 24 bytes).
{
    string kek = "5840DF6E29B02AF1AB493B705BF16EA1AE8338F4DCC176A8";
    using var aes = Aes.Create(); aes.Key = H(kek);
    byte[] pt = H("C37B7E6492584340BED12207808941155068F738");
    byte[] wrapped = aes.EncryptKeyWrapPadded(pt);
    byte[] expected = H("138BDEAA9B8FA7FC61F97742E72248EE5AE6AE5360D1AE6A5F54F373FA543B6A");
    Check("RFC5649_KAT1_CT", wrapped.AsSpan().SequenceEqual(expected));
    Check("RFC5649_KAT1_RT", aes.DecryptKeyWrapPadded(wrapped).AsSpan().SequenceEqual(pt));

    byte[] pt2 = H("466F7250617369");
    byte[] w2 = aes.EncryptKeyWrapPadded(pt2);
    byte[] e2 = H("AFBEB0F07DFBF5419200F2CCB50BB24F");
    Check("RFC5649_KAT2_CT", w2.AsSpan().SequenceEqual(e2));
    Check("RFC5649_KAT2_RT", aes.DecryptKeyWrapPadded(w2).AsSpan().SequenceEqual(pt2));
}

// Tamper matrix: every byte of wrapped 32-byte key (AES-256 KEK) must be rejected.
{
    using var aes = Aes.Create();
    aes.Key = H("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
    byte[] pt = H("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F");
    byte[] wrapped = aes.EncryptKeyWrap(pt);
    int accepted = 0;
    for (int i = 0; i < wrapped.Length; i++)
    {
        var t = (byte[])wrapped.Clone();
        t[i] ^= 0x01;
        if (TryDecrypt(aes, t, out _)) accepted++;
    }
    Check("RFC3394_TAMPER_ALL_BYTES_REJECTED", accepted == 0);
    if (accepted != 0) Emit($"TAMPER_ACCEPTED_COUNT RFC3394={accepted}/{wrapped.Length}");

    using var wrong = Aes.Create();
    wrong.Key = H("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF");
    Check("RFC3394_WRONG_KEY_REJECTED", !TryDecrypt(wrong, wrapped, out _));
    Check("RFC3394_TRUNCATED_REJECTED", !TryDecrypt(aes, wrapped.AsSpan(0, wrapped.Length - 8).ToArray(), out _));
    Check("RFC3394_EXTENDED_REJECTED", !TryDecrypt(aes, [.. wrapped, 0, 0, 0, 0, 0, 0, 0, 0], out _));
}

// Tamper matrix: padded (RFC 5649) every byte must be rejected.
{
    using var aes = Aes.Create();
    aes.Key = H("5840DF6E29B02AF1AB493B705BF16EA1AE8338F4DCC176A8");
    byte[] pt = H("466F7250617369");
    byte[] wrapped = aes.EncryptKeyWrapPadded(pt);
    int accepted = 0;
    for (int i = 0; i < wrapped.Length; i++)
    {
        var t = (byte[])wrapped.Clone();
        t[i] ^= 0x80;
        if (TryDecryptPadded(aes, t, out _)) accepted++;
    }
    Check("RFC5649_TAMPER_ALL_BYTES_REJECTED", accepted == 0);
    if (accepted != 0) Emit($"TAMPER_ACCEPTED_COUNT RFC5649={accepted}/{wrapped.Length}");
}

// Roundtrips across key sizes/lengths.
foreach (int keyBytes in new[] { 16, 24, 32 })
{
    using var aes = Aes.Create();
    aes.Key = RandomNumberGenerator.GetBytes(keyBytes);
    foreach (int len in new[] { 16, 24, 32, 40 })
    {
        byte[] pt = RandomNumberGenerator.GetBytes(len);
        Check($"RT_WRAP_K{keyBytes}_L{len}", aes.DecryptKeyWrap(aes.EncryptKeyWrap(pt)).AsSpan().SequenceEqual(pt));
    }
    foreach (int len in new[] { 1, 7, 8, 9, 15, 16, 17, 23, 24, 25 })
    {
        byte[] pt = RandomNumberGenerator.GetBytes(len);
        Check($"RT_PAD_K{keyBytes}_L{len}", aes.DecryptKeyWrapPadded(aes.EncryptKeyWrapPadded(pt)).AsSpan().SequenceEqual(pt));
    }
}

Emit($"L59_RESULT pass={pass} fail={fail}");
Emit("L59_DONE");
