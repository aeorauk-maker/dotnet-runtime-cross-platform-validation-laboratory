using System.Security.Cryptography;
using System.Runtime.InteropServices;
using System.Text;

static void Emit(string s) => Console.WriteLine(s);
static byte[] H(string s) => Convert.FromHexString(s.Replace(" ", "").Replace("\n", ""));

Emit($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} ver={Environment.Version}");

int pass = 0, fail = 0;
void Check(string label, bool ok) { if (ok) pass++; else { fail++; Emit($"CHECK_FAIL {label}"); } }

var suite = new HpkeSuite(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM);
Emit($"HPKE_SUITE {suite.Name} supported={Hpke.IsSupported(suite)}");
if (!Hpke.IsSupported(suite)) { Emit("L63_SKIP unsupported"); return; }

byte[] info = H("4f6465206f6e2061204772656369616e2055726e");
byte[] pt = H("4265617574792069732074727574682c20747275746820626561757479");
byte[] exporterContext = H("54657374436f6e74657874");

// ---------- RFC 9180 A.1.1 Base mode ----------
{
    byte[] skRm = H("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
    byte[] enc = H("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4d4ea6d44c150f741f1bf4431".Replace("d4d4", "4d"));
    enc = H("37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
    using var hpke = Hpke.ImportDecapsulationKey(suite, skRm);
    using var r = hpke.CreateRecipient(enc, info);

    (string aad, string ct)[] encs =
    [
        ("436f756e742d30", "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a"),
        ("436f756e742d31", "af2d7e9ac9ae7e270f46ba1f975be53c09f8d875bdc8535458c2494e8a6eab251c03d0c22a56b8ca42c2063b84"),
        ("436f756e742d32", "498dfcabd92e8acedc281e85af1cb4e3e31c7dc394a1ca20e173cb72516491588d96a19ad4a683518973dcc180"),
    ];
    for (int i = 0; i < encs.Length; i++)
    {
        byte[] got = r.Open(H(encs[i].ct), H(encs[i].aad));
        Check($"A1_BASE_SEQ{i}", got.AsSpan().SequenceEqual(pt));
    }
    (string ctx, string val)[] exports =
    [
        ("", "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee"),
        ("00", "2e8f0b54673c7029649d4eb9d5e33bf1872cf76d623ff164ac185da9e88c21a5"),
        ("54657374436f6e74657874", "e9e43065102c3836401bed8c3c3c75ae46be1639869391d62c61f1ec7af54931"),
    ];
    foreach (var (ctx, val) in exports)
        Check($"A1_BASE_EXPORT_{ctx.Length}", r.Export(H(ctx), 32).AsSpan().SequenceEqual(H(val)));

    // Controls on a fresh recipient: replay of seq0 as first message is fine; but after proper sequence it must fail.
    using var r2 = hpke.CreateRecipient(enc, info);
    byte[] first = r2.Open(H(encs[0].ct), H(encs[0].aad));
    Check("A1_BASE_SEQ0_FRESH", first.AsSpan().SequenceEqual(pt));
    try { r2.Open(H(encs[0].ct), H(encs[0].aad)); Check("A1_BASE_REPLAY_REJECTED", false); }
    catch (CryptographicException) { Check("A1_BASE_REPLAY_REJECTED", true); }
    using var r3 = hpke.CreateRecipient(enc, info);
    try { r3.Open(H(encs[0].ct), H("436f756e742d31")); Check("A1_BASE_WRONG_AAD_REJECTED", false); }
    catch (CryptographicException) { Check("A1_BASE_WRONG_AAD_REJECTED", true); }
    using var r4 = hpke.CreateRecipient(enc, info);
    byte[] tampered = H(encs[0].ct);
    tampered[0] ^= 0x01;
    try { r4.Open(tampered, H(encs[0].aad)); Check("A1_BASE_TAMPER_REJECTED", false); }
    catch (CryptographicException) { Check("A1_BASE_TAMPER_REJECTED", true); }
    using var r5 = hpke.CreateRecipient(enc, H("00"));
    try { r5.Open(H(encs[0].ct), H(encs[0].aad)); Check("A1_BASE_WRONG_INFO_REJECTED", false); }
    catch (CryptographicException) { Check("A1_BASE_WRONG_INFO_REJECTED", true); }
}

// ---------- RFC 9180 A.1.2 PSK mode ----------
{
    byte[] skRm = H("c5eb01eb457fe6c6f57577c5413b931550a162c71a03ac8d196babbd4e5ce0fd");
    byte[] enc = H("0ad0950d9fb9588e59690b74f1237ecdf1d775cd60be2eca57af5a4b0471c91b");
    byte[] psk = H("0247fd33b913760fa1fa51e1892d9f307fbe65eb171e8132c2af18555a738b82");
    byte[] pskId = H("456e6e796e20447572696e206172616e204d6f726961");
    using var hpke = Hpke.ImportDecapsulationKey(suite, skRm);
    using var r = hpke.CreatePskRecipient(enc, psk, pskId, info);
    (string aad, string ct)[] encs =
    [
        ("436f756e742d30", "e52c6fed7f758d0cf7145689f21bc1be6ec9ea097fef4e959440012f4feb73fb611b946199e681f4cfc34db8ea"),
        ("436f756e742d31", "49f3b19b28a9ea9f43e8c71204c00d4a490ee7f61387b6719db765e948123b45b61633ef059ba22cd62437c8ba"),
        ("436f756e742d32", "257ca6a08473dc851fde45afd598cc83e326ddd0abe1ef23baa3baa4dd8cde99fce2c1e8ce687b0b47ead1adc9"),
    ];
    for (int i = 0; i < encs.Length; i++)
    {
        byte[] got = r.Open(H(encs[i].ct), H(encs[i].aad));
        Check($"A1_PSK_SEQ{i}", got.AsSpan().SequenceEqual(pt));
    }
    Check("A1_PSK_EXPORT_T", r.Export(exporterContext, 32).AsSpan().SequenceEqual(H("8aff52b45a1be3a734bc7a41e20b4e055ad4c4d22104b0c20285a7c4302401cd")));
    Check("A1_PSK_EXPORT_EMPTY", r.Export(ReadOnlySpan<byte>.Empty, 32).AsSpan().SequenceEqual(H("dff17af354c8b41673567db6259fd6029967b4e1aad13023c2ae5df8f4f43bf6")));

    // Wrong psk / wrong pskId must fail.
    using var wrongPsk = hpke.CreatePskRecipient(enc, H("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"), pskId, info);
    try { wrongPsk.Open(H(encs[0].ct), H(encs[0].aad)); Check("A1_PSK_WRONG_PSK_REJECTED", false); }
    catch (CryptographicException) { Check("A1_PSK_WRONG_PSK_REJECTED", true); }
    using var wrongId = hpke.CreatePskRecipient(enc, psk, H("00"), info);
    try { wrongId.Open(H(encs[0].ct), H(encs[0].aad)); Check("A1_PSK_WRONG_ID_REJECTED", false); }
    catch (CryptographicException) { Check("A1_PSK_WRONG_ID_REJECTED", true); }
}

Emit($"L63_RESULT pass={pass} fail={fail}");
Emit("L63_DONE");
