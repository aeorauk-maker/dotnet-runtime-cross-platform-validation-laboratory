using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Runtime.InteropServices;
using System.Text;

static void Emit(string s) => Console.WriteLine(s);
static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b);

Emit($"ENV os={RuntimeInformation.OSDescription} arch={RuntimeInformation.ProcessArchitecture} ver={Environment.Version}");
Emit($"MLDSA_SUPPORTED={MLDsa.IsSupported} SLHDSA_SUPPORTED={SlhDsa.IsSupported}");

static byte[]? PatchOid(byte[] der, byte[] find, byte last, bool fromEnd = false)
{
    int found = -1;
    for (int i = 0; i <= der.Length - find.Length; i++)
    {
        bool ok = true;
        for (int j = 0; j < find.Length; j++) { if (der[i + j] != find[j]) { ok = false; break; } }
        if (ok) { found = i; if (!fromEnd) break; }
    }
    if (found < 0) return null;
    byte[] copy = (byte[])der.Clone();
    copy[found + find.Length - 1] = last;
    return copy;
}

static void TryLoad(string label, byte[] der)
{
    try
    {
        var r = CertificateRequest.LoadSigningRequest(der, HashAlgorithmName.SHA256);
        Emit($"{label} ACCEPTED subject={r.SubjectName.Name} keyalgo={r.PublicKey.Oid.Value}");
    }
    catch (Exception e) { Emit($"{label} REJECTED {e.GetType().Name}"); }
}

if (MLDsa.IsSupported)
{
    using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
    var req = new CertificateRequest("CN=l56-pqc", key);
    byte[] csr = req.CreateSigningRequest();
    Emit($"CSR_LEN={csr.Length} KEY={key.Algorithm.Name} CSR_OID_HEX={Hex(csr.AsSpan(Math.Max(0, csr.Length - 60)))}");

    TryLoad("MLDSA65_CONTROL", csr);

    byte[] oid65 = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
    var patched44 = PatchOid(csr, oid65, 0x11, fromEnd: true);
    var patched87 = PatchOid(csr, oid65, 0x13, fromEnd: true);
    Emit($"PATCH44_FOUND={patched44 is not null} PATCH87_FOUND={patched87 is not null}");
    if (patched44 is not null) TryLoad("MLDSA_OID_65_TO_44", patched44);
    if (patched87 is not null) TryLoad("MLDSA_OID_65_TO_87", patched87);

    // Negative control: corrupt the signature (last byte of the CSR structure).
    byte[] badSig = (byte[])csr.Clone();
    badSig[^1] ^= 0xFF;
    TryLoad("MLDSA_CORRUPT_SIG", badSig);

    // Negative control: corrupt the signed certificationRequestInfo (early bytes).
    byte[] badTbs = (byte[])csr.Clone();
    badTbs[20] ^= 0xFF;
    TryLoad("MLDSA_CORRUPT_TBS", badTbs);
}

// RSA control: same outer-OID patch should be rejected because the OID selects the hash.
try
{
    using var rsa = RSA.Create(2048);
    var req = new CertificateRequest("CN=l56-rsa", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    byte[] csr = req.CreateSigningRequest();
    TryLoad("RSA_CONTROL", csr);
    byte[] oidSha256 = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    var patched384 = PatchOid(csr, oidSha256, 0x0C, fromEnd: true);
    Emit($"RSA_PATCH_FOUND={patched384 is not null}");
    if (patched384 is not null) TryLoad("RSA_OID_SHA256_TO_SHA384", patched384);
}
catch (Exception e) { Emit($"RSA_TEST_EX {e.GetType().Name} {e.Message}"); }

Emit("L56_DONE");
