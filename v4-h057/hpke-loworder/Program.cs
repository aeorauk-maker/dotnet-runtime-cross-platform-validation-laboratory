// Inert synthetic probe: X25519 low-order public keys and HPKE (RFC 9180) on served .NET 11.0.1.
// No external target, no credentials, no production data. Loopback/local crypto only.
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

const string Hex = "0000000000000000000000000000000000000000000000000000000000000000";
string[] lowOrderHex =
[
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

Console.WriteLine($"runtime={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription} os={System.Runtime.InteropServices.RuntimeInformation.OSDescription} arch={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}");
Console.WriteLine($"X25519DiffieHellman.IsSupported={X25519DiffieHellman.IsSupported}");
Console.WriteLine($"AES-GCM supported probe: {AesGcm.IsSupported}");

var suite = new HpkeSuite(HpkeKem.DHKEM_X25519_HKDF_SHA256, HpkeKdf.HKDF_SHA256, HpkeAead.AES_128_GCM);
Console.WriteLine($"Hpke.IsSupported(X25519/HKDF-SHA256/AES128GCM)={Hpke.IsSupported(suite)}");

// ---------- arm 1: X25519DiffieHellman raw agreement with low-order public keys ----------
using var key = X25519DiffieHellman.GenerateKey();
byte[] peerValid = X25519DiffieHellman.GenerateKey().ExportPublicKey();
var validAgreement = key.DeriveRawSecretAgreement(peerValid);
Console.WriteLine($"ARM1 valid-peer agreement nonzero={validAgreement.Any(b => b != 0)} len={validAgreement.Length}");

int arm1Zero = 0, arm1Threw = 0;
foreach (string h in lowOrderHex)
{
    byte[] pk = Convert.FromHexString(h);
    string importResult;
    X25519DiffieHellman? peer = null;
    try
    {
        peer = X25519DiffieHellman.ImportPublicKey(pk);
        importResult = "IMPORT_OK";
    }
    catch (Exception e)
    {
        importResult = $"IMPORT_THREW {e.GetType().Name}";
    }

    string result;
    try
    {
        byte[] ss = key.DeriveRawSecretAgreement(pk);
        bool allZero = ss.All(b => b == 0);
        if (allZero) arm1Zero++;
        result = $"AGREEMENT_OK allZero={allZero} ss={Convert.ToHexString(ss)}";
    }
    catch (Exception e)
    {
        arm1Threw++;
        result = $"AGREEMENT_THREW {e.GetType().Name}: {e.Message}";
    }
    peer?.Dispose();
    Console.WriteLine($"ARM1 pk={h[..8]}.. import={importResult} result={result}");
}
Console.WriteLine($"ARM1_SUMMARY lowOrder=7 zeroReturned={arm1Zero} threw={arm1Threw}");

// ---------- arm 2: HPKE sender with low-order recipient public key ----------
byte[] plaintext = Encoding.UTF8.GetBytes("HPKE-LOW-ORDER-SYNTHETIC-CONFIDENTIAL-MARKER-20261218");
byte[] aad = Encoding.UTF8.GetBytes("h057-aad");
byte[] info = Encoding.UTF8.GetBytes("h057-info");
var senderKey = Hpke.ImportEncapsulationKey(suite, Convert.FromHexString(lowOrderHex[0]));
byte[] enc2;
HpkeSender? sender2 = null;
try
{
    sender2 = senderKey.CreateSender(out enc2, info);
    byte[] ct2 = sender2.Seal(plaintext, aad);
    Console.WriteLine($"ARM2 lowOrderPk=00..00 CreateSender=OK sealLen={ct2.Length} enc={Convert.ToHexString(enc2)} ct={Convert.ToHexString(ct2)}");
    // Independent observation: an observer with only public values derives the same key.
    byte[] attackerKey = DeriveHpkeBaseKey(enc2, Convert.FromHexString(lowOrderHex[0]), info, kemId: 0x0020, kdfId: 0x0001, aeadId: 0x0001);
    byte[] attackerNonce = DeriveHpkeBaseNonce(enc2, Convert.FromHexString(lowOrderHex[0]), info, kemId: 0x0020, kdfId: 0x0001, aeadId: 0x0001);
    byte[] dec = new byte[ct2.Length - 16];
    byte[] tag = ct2[^16..];
    using var gcm = new AesGcm(attackerKey, 16);
    try
    {
        gcm.Decrypt(attackerNonce, ct2[..^16], tag, dec, aad);
        Console.WriteLine($"ARM2_ATTACKER_DECRYPT_OK plaintextMatch={dec.AsSpan().SequenceEqual(plaintext)} decrypted={Encoding.UTF8.GetString(dec)}");
    }
    catch (Exception e)
    {
        Console.WriteLine($"ARM2_ATTACKER_DECRYPT_FAILED {e.GetType().Name}: {e.Message}");
    }
}
catch (Exception e)
{
    enc2 = [];
    Console.WriteLine($"ARM2 CreateSender THREW {e.GetType().Name}: {e.Message}");
}
sender2?.Dispose();
senderKey.Dispose();

// ---------- arm 3: HPKE recipient with low-order encapsulated secret ----------
using var recipientKey = Hpke.GenerateKey(suite);
byte[] pkR = recipientKey.ExportEncapsulationKey();
byte[] ctxBytes = Encoding.UTF8.GetBytes("h057-exporter");
byte[] attackerEnc = Convert.FromHexString(lowOrderHex[0]);
try
{
    using var rcpt = recipientKey.CreateRecipient(attackerEnc, info);
    byte[] exported = rcpt.Export(ctxBytes, 32);
    byte[] attackerExport = DeriveHpkeBaseExport(attackerEnc, pkR, info, ctxBytes, kemId: 0x0020, kdfId: 0x0001, aeadId: 0x0001);
    Console.WriteLine($"ARM3 CreateRecipient(lowOrderEnc)=OK export={Convert.ToHexString(exported)}");
    Console.WriteLine($"ARM3_ATTACKER_EXPORT_MATCH={exported.AsSpan().SequenceEqual(attackerExport)} attackerExport={Convert.ToHexString(attackerExport)}");
}
catch (Exception e)
{
    Console.WriteLine($"ARM3 CreateRecipient THREW {e.GetType().Name}: {e.Message}");
}

// ---------- arm 4: positive control, genuine X25519 HPKE roundtrip ----------
using var k = Hpke.GenerateKey(suite);
byte[] pub = k.ExportEncapsulationKey();
using var importPub = Hpke.ImportEncapsulationKey(suite, pub);
using var s = importPub.CreateSender(out byte[] encCtl, info);
byte[] ctCtl = s.Seal(plaintext, aad);
using var r = k.CreateRecipient(encCtl, info);
byte[] ptCtl = r.Open(ctCtl, aad);
Console.WriteLine($"ARM4_CONTROL roundtrip={ptCtl.AsSpan().SequenceEqual(plaintext)}");

static byte[] LabeledExtract(string label, ReadOnlySpan<byte> suiteId, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> ikm)
{
    byte[] labeled = new byte[7 + suiteId.Length + Encoding.ASCII.GetByteCount(label) + ikm.Length];
    int o = 0;
    "HPKE-v1"u8.CopyTo(labeled); o += 7;
    suiteId.CopyTo(labeled.AsSpan(o)); o += suiteId.Length;
    Encoding.ASCII.GetBytes(label).CopyTo(labeled.AsSpan(o)); o += Encoding.ASCII.GetByteCount(label);
    ikm.CopyTo(labeled.AsSpan(o));
    return HKDF.Extract(HashAlgorithmName.SHA256, labeled, salt.ToArray());
}

static byte[] LabeledExpand(string label, ReadOnlySpan<byte> suiteId, ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, int length)
{
    byte[] labeledInfo = new byte[2 + 7 + suiteId.Length + Encoding.ASCII.GetByteCount(label) + info.Length];
    int o = 0;
    BinaryPrimitives.WriteUInt16BigEndian(labeledInfo, (ushort)length); o += 2;
    "HPKE-v1"u8.CopyTo(labeledInfo.AsSpan(o)); o += 7;
    suiteId.CopyTo(labeledInfo.AsSpan(o)); o += suiteId.Length;
    Encoding.ASCII.GetBytes(label).CopyTo(labeledInfo.AsSpan(o)); o += Encoding.ASCII.GetByteCount(label);
    info.CopyTo(labeledInfo.AsSpan(o));
    return HKDF.Expand(HashAlgorithmName.SHA256, prk.ToArray(), length, labeledInfo);
}

static byte[] KemSuiteId(ushort kemId) => [(byte)'K', (byte)'E', (byte)'M', (byte)(kemId >> 8), (byte)kemId];

static byte[] HpkeSuiteId(ushort kemId, ushort kdfId, ushort aeadId) =>
    [(byte)'H', (byte)'P', (byte)'K', (byte)'E', (byte)(kemId >> 8), (byte)kemId, (byte)(kdfId >> 8), (byte)kdfId, (byte)(aeadId >> 8), (byte)aeadId];

static (byte[] key, byte[] nonce) DeriveBase(byte[] enc, byte[] pkR, byte[] info, ushort kemId, ushort kdfId, ushort aeadId)
{
    // Low-order peer: DH output is the all-zero string (32 bytes).
    byte[] dh = new byte[32];
    byte[] kemContext = [.. enc, .. pkR];
    byte[] kemSuite = KemSuiteId(kemId);
    byte[] eaePrk = LabeledExtract("eae_prk", kemSuite, [], dh);
    byte[] sharedSecret = LabeledExpand("shared_secret", kemSuite, eaePrk, kemContext, 32);
    byte[] suiteId = HpkeSuiteId(kemId, kdfId, aeadId);
    byte[] pskIdHash = LabeledExtract("psk_id_hash", suiteId, [], []);
    byte[] infoHash = LabeledExtract("info_hash", suiteId, [], info);
    byte[] context = [0x00, .. pskIdHash, .. infoHash];
    byte[] secret = LabeledExtract("secret", suiteId, sharedSecret, []);
    byte[] key = LabeledExpand("key", suiteId, secret, context, 16);
    byte[] nonce = LabeledExpand("base_nonce", suiteId, secret, context, 12);
    return (key, nonce);
}

static byte[] DeriveHpkeBaseKey(byte[] enc, byte[] pkR, byte[] info, ushort kemId, ushort kdfId, ushort aeadId) => DeriveBase(enc, pkR, info, kemId, kdfId, aeadId).key;
static byte[] DeriveHpkeBaseNonce(byte[] enc, byte[] pkR, byte[] info, ushort kemId, ushort kdfId, ushort aeadId) => DeriveBase(enc, pkR, info, kemId, kdfId, aeadId).nonce;

static byte[] DeriveHpkeBaseExport(byte[] enc, byte[] pkR, byte[] info, byte[] exporterContext, ushort kemId, ushort kdfId, ushort aeadId)
{
    byte[] dh = new byte[32];
    byte[] kemContext = [.. enc, .. pkR];
    byte[] kemSuite = KemSuiteId(kemId);
    byte[] eaePrk = LabeledExtract("eae_prk", kemSuite, [], dh);
    byte[] sharedSecret = LabeledExpand("shared_secret", kemSuite, eaePrk, kemContext, 32);
    byte[] suiteId = HpkeSuiteId(kemId, kdfId, aeadId);
    byte[] pskIdHash = LabeledExtract("psk_id_hash", suiteId, [], []);
    byte[] infoHash = LabeledExtract("info_hash", suiteId, [], info);
    byte[] context = [0x00, .. pskIdHash, .. infoHash];
    byte[] secret = LabeledExtract("secret", suiteId, sharedSecret, []);
    byte[] exporterSecret = LabeledExpand("exp", suiteId, secret, context, 32);
    return LabeledExpand("sec", suiteId, exporterSecret, exporterContext, 32);
}
