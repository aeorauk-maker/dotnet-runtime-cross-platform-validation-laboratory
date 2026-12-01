using System.Security.Cryptography;
using System.Runtime.InteropServices;

static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b);
static void Emit(string s) => Console.WriteLine(s);

Emit($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} ver={Environment.Version}");
Emit($"X25519_SUPPORTED={X25519DiffieHellman.IsSupported}");

// ---------- X25519 low-order tests ----------
try
{
    using var alice = X25519DiffieHellman.GenerateKey();
    using var bob = X25519DiffieHellman.GenerateKey();
    byte[] valid = alice.DeriveRawSecretAgreement(bob.ExportPublicKey());
    byte[] validBack = bob.DeriveRawSecretAgreement(alice.ExportPublicKey());
    Emit($"X25519_VALID_OK len={valid.Length} match={valid.AsSpan().SequenceEqual(validBack)} prv={Hex(valid.AsSpan(0, 8))}");
}
catch (Exception e) { Emit($"X25519_VALID_EX {e.GetType().Name} {e.Message}"); }

byte[] zero = new byte[32];
try
{
    using var alice = X25519DiffieHellman.GenerateKey();
    byte[] s = alice.DeriveRawSecretAgreement(zero);
    Emit($"X25519_ZERO_PEER_RETURNED len={s.Length} allzero={s.AsSpan().IndexOfAnyExcept((byte)0) < 0} hex={Hex(s)}");
}
catch (Exception e) { Emit($"X25519_ZERO_PEER_EX {e.GetType().Name} {e.Message}"); }

try
{
    using var alice = X25519DiffieHellman.GenerateKey();
    using var zeroPeer = X25519DiffieHellman.ImportPublicKey(zero);
    byte[] s = alice.DeriveRawSecretAgreement(zeroPeer);
    Emit($"X25519_ZERO_IMPORT_RETURNED allzero={s.AsSpan().IndexOfAnyExcept((byte)0) < 0} hex={Hex(s)}");
}
catch (Exception e) { Emit($"X25519_ZERO_IMPORT_EX {e.GetType().Name} {e.Message}"); }

string[] lowOrder =
[
    "00" + new string('0', 62),
    "01" + new string('0', 62),
    "E0EB7A7C3B41B8AE1656E3FAF19FC46ADA098DEB9C32B1FD866205165F49B800",
    "5F9C95BCA3508C24B1D0B1559C83EF5B04445CC4581C8E86D8224EDDD09F1157",
    "ECFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7F",
];
foreach (var h in lowOrder)
{
    try
    {
        byte[] peer = Convert.FromHexString(h);
        using var alice = X25519DiffieHellman.GenerateKey();
        byte[] s = alice.DeriveRawSecretAgreement(peer);
        Emit($"X25519_LOWORDER {h[..8]} RETURNED allzero={s.AsSpan().IndexOfAnyExcept((byte)0) < 0} hex={Hex(s.AsSpan(0, Math.Min(16, s.Length)))}");
    }
    catch (Exception e) { Emit($"X25519_LOWORDER {h[..8]} EX {e.GetType().Name}"); }
}

try
{
    using var alice = X25519DiffieHellman.GenerateKey();
    byte[] bad = alice.DeriveRawSecretAgreement(new byte[31]);
    Emit($"X25519_WRONGLEN_RETURNED len={bad.Length}");
}
catch (Exception e) { Emit($"X25519_WRONGLEN_EX {e.GetType().Name}"); }

// ---------- HPKE X25519 KEM tests ----------
HpkeSuite suite;
try
{
    suite = new HpkeSuite(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM);
    Emit($"HPKE_SUITE {suite.Name}");
}
catch (Exception e) { Emit($"HPKE_SUITE_EX {e.GetType().Name} {e.Message}"); return; }

Emit($"HPKE_SUPPORTED={Hpke.IsSupported(suite)}");
if (Hpke.IsSupported(suite))
{
    try
    {
        using var victim = Hpke.GenerateKey(suite);
        byte[] victimPub = victim.ExportEncapsulationKey();
        Emit($"HPKE_KEYS victim_pub_hex={Hex(victimPub.AsSpan(0, 8))}");

        // Control: normal sender/recipient roundtrip.
        using (var sender = victim.CreateSender(out byte[] enc))
        {
            byte[] ct = sender.Seal(System.Text.Encoding.UTF8.GetBytes("L53-CONTROL"), default);
            using var recipient = victim.CreateRecipient(enc);
            byte[] pt = recipient.Open(ct);
            Emit($"HPKE_CONTROL_ROUNDTRIP pt={System.Text.Encoding.UTF8.GetString(pt)}");
        }

        byte[] zeroEnc = new byte[suite.EncapsulatedSecretSizeInBytes];
        try
        {
            using var recipient = victim.CreateRecipient(zeroEnc);
            byte[] exporter = recipient.Export("l53-exporter"u8.ToArray(), 32);
            Emit($"HPKE_ZERO_ENC_RECIPIENT_OK exporter={Hex(exporter)}");

            // Independent "attacker" key: if the low-order enc yields the same DH (all-zero),
            // its recipient context must derive the same exporter secret.
            using var attacker = Hpke.GenerateKey(suite);
            using var attackerRecipient = attacker.CreateRecipient(zeroEnc);
            byte[] attackerExporter = attackerRecipient.Export("l53-exporter"u8.ToArray(), 32);
            Emit($"HPKE_ZERO_ENC_ATTACKER exporter={Hex(attackerExporter)} equal={exporter.AsSpan().SequenceEqual(attackerExporter)}");
        }
        catch (Exception e) { Emit($"HPKE_ZERO_ENC_EX {e.GetType().Name} {e.Message}"); }
    }
    catch (Exception e) { Emit($"HPKE_TEST_EX {e.GetType().Name} {e.Message}"); }
}
Emit("L53_DONE");
