// F1 PQC capability probe (inert; no credentials, no real secrets).
using System;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

static string Ex(Exception e) => e.GetType().Name + ": " + e.Message;
static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b);
static string B(bool b) => b ? "ACCEPT" : "REJECT";

var asm = typeof(MLKem).Assembly;
Console.WriteLine($"== ENV ==");
Console.WriteLine($"runtime={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"os={System.Runtime.InteropServices.RuntimeInformation.OSDescription} arch={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture} rid={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}");
Console.WriteLine($"ssc_asm={asm.Location}");
Console.WriteLine($"ssc_sha256={Hex(SHA256.HashData(System.IO.File.ReadAllBytes(asm.Location)))}");
Console.WriteLine($"openssl_env_override={(Environment.GetEnvironmentVariable("DOTNET_OPENSSL_VERSION_OVERRIDE") ?? "<null>")}");
Console.WriteLine($"ld_library_path={(Environment.GetEnvironmentVariable("LD_LIBRARY_PATH") ?? "<null>")}");
Console.WriteLine();
Console.WriteLine($"MLDsa.IsSupported={MLDsa.IsSupported}");
Console.WriteLine($"MLKem.IsSupported={MLKem.IsSupported}");

// which libssl/libcrypto is actually mapped into this process (Linux)
try {
    if (System.IO.File.Exists("/proc/self/maps")) {
        var lines = System.IO.File.ReadAllLines("/proc/self/maps").Where(l => l.Contains("libssl") || l.Contains("libcrypto")).Distinct();
        Console.WriteLine("== mapped libssl/libcrypto ==");
        foreach (var l in lines) Console.WriteLine("  " + l);
    }
} catch (Exception e) { Console.WriteLine("maps read failed: " + Ex(e)); }

Console.WriteLine();
Console.WriteLine("== ML-DSA ==");
if (!MLDsa.IsSupported) { Console.WriteLine("MLDsa unsupported -> skip"); }
else {
    try {
        foreach (var alg in new[]{MLDsaAlgorithm.MLDsa44, MLDsaAlgorithm.MLDsa65, MLDsaAlgorithm.MLDsa87}) {
            using var key = MLDsa.GenerateKey(alg);
            byte[] msg = Encoding.UTF8.GetBytes("inert-f1-pqc-baseline");
            byte[] sig = key.SignData(msg);
            Console.WriteLine($"alg={alg.Name} pub={key.ExportMLDsaPublicKey().Length} priv={key.ExportMLDsaPrivateKey().Length} sig={sig.Length} verify={B(key.VerifyData(msg, sig))}");
            var bad = (byte[])sig.Clone(); bad[bad.Length/2] ^= 1;
            Console.WriteLine($"  tampered-sig verify={B(key.VerifyData(msg, bad))}");
            Console.WriteLine($"  wrong-msg verify={B(key.VerifyData(Encoding.UTF8.GetBytes("inert-f1-pqc-BASELINE"), sig))}");
            byte[] shortSig = sig[..^1];
            try { Console.WriteLine($"  truncated-sig verify={B(key.VerifyData(msg, shortSig))}"); } catch (Exception e) { Console.WriteLine($"  truncated-sig THREW {Ex(e)}"); }
            byte[] longSig = new byte[sig.Length + 1]; sig.CopyTo(longSig, 0);
            try { Console.WriteLine($"  extended-sig verify={B(key.VerifyData(msg, longSig))}"); } catch (Exception e) { Console.WriteLine($"  extended-sig THREW {Ex(e)}"); }
            foreach (int ctxLen in new[]{0, 1, 255, 256, 257}) {
                try {
                    byte[] ctx = new byte[ctxLen]; for (int i = 0; i < ctxLen; i++) ctx[i] = (byte)(i + 1);
                    byte[] csig = key.SignData(msg, ctx);
                    bool v = key.VerifyData(msg, csig, ctx);
                    bool vOther = key.VerifyData(msg, csig, new byte[]{(byte)0xAA});
                    Console.WriteLine($"  ctx len={ctxLen}: sign ok sig={csig.Length} verify(same-ctx)={B(v)} verify(other-ctx)={B(vOther)}");
                } catch (Exception e) { Console.WriteLine($"  ctx len={ctxLen}: THREW {Ex(e)}"); }
            }
            // cross-parameter-set signature under this key
            try {
                using var other = MLDsa.GenerateKey(alg == MLDsaAlgorithm.MLDsa44 ? MLDsaAlgorithm.MLDsa65 : MLDsaAlgorithm.MLDsa44);
                byte[] otherSig = other.SignData(msg);
                try { Console.WriteLine($"  cross-param-sig verify={B(key.VerifyData(msg, otherSig))}"); } catch (Exception e) { Console.WriteLine($"  cross-param-sig THREW {Ex(e)}"); }
            } catch (Exception e) { Console.WriteLine("  cross-param setup failed " + Ex(e)); }
        }
    } catch (Exception e) { Console.WriteLine("MLDsa matrix failed: " + Ex(e)); }
}

Console.WriteLine();
Console.WriteLine("== ML-KEM ==");
if (!MLKem.IsSupported) { Console.WriteLine("MLKem unsupported -> skip"); }
else {
    try {
        foreach (var alg in new[]{MLKemAlgorithm.MLKem512, MLKemAlgorithm.MLKem768, MLKemAlgorithm.MLKem1024}) {
            using var key = MLKem.GenerateKey(alg);
            key.Encapsulate(out byte[] ct, out byte[] ss);
            byte[] ss2 = key.Decapsulate(ct);
            Console.WriteLine($"alg={alg.Name} ek={key.ExportEncapsulationKey().Length} dk={key.ExportDecapsulationKey().Length} ct={ct.Length} ss={ss.Length} decap_match={B(ss.SequenceEqual(ss2))}");
            byte[] bad = (byte[])ct.Clone(); bad[bad.Length/2] ^= 1;
            try { byte[] ssBad = key.Decapsulate(bad); Console.WriteLine($"  bitflip-ct decap_len={ssBad.Length} equals_real_ss={B(ssBad.SequenceEqual(ss))} distinct={B(!ssBad.SequenceEqual(ss))}"); }
            catch (Exception e) { Console.WriteLine($"  bitflip-ct THREW {Ex(e)}"); }
            try { byte[] ssShort = key.Decapsulate(ct[..^1]); Console.WriteLine($"  short-ct decap_len={ssShort.Length}"); } catch (Exception e) { Console.WriteLine($"  short-ct THREW {Ex(e)}"); }
            try { byte[] ssLong = key.Decapsulate(new byte[ct.Length + 1]); Console.WriteLine($"  long-ct-zero decap_len={ssLong.Length}"); } catch (Exception e) { Console.WriteLine($"  long-ct-zero THREW {Ex(e)}"); }
            try { byte[] ssZero = key.Decapsulate(new byte[ct.Length]); Console.WriteLine($"  allzero-ct decap_len={ssZero.Length} equals_real={B(ssZero.SequenceEqual(ss))}"); } catch (Exception e) { Console.WriteLine($"  allzero-ct THREW {Ex(e)}"); }
            try {
                byte[] wrongPriv = key.ExportDecapsulationKey(); // same key; use other key of same alg
                using var other = MLKem.GenerateKey(alg);
                try { byte[] ssOther = other.Decapsulate(ct); Console.WriteLine($"  wrong-key decap equals_real={B(ssOther.SequenceEqual(ss))}"); } catch (Exception e) { Console.WriteLine($"  wrong-key decap THREW {Ex(e)}"); }
            } catch (Exception e) { Console.WriteLine("  wrong-key setup failed " + Ex(e)); }
        }
        // cross-parameter-set ciphertext
        try {
            using var k512 = MLKem.GenerateKey(MLKemAlgorithm.MLKem512);
            using var k768 = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
            k512.Encapsulate(out byte[] ct512, out _);
            k768.Encapsulate(out byte[] ct768, out _);
            try { k768.Decapsulate(ct512); Console.WriteLine("  cross-param 512ct->768key ACCEPTED (!)"); } catch (Exception e) { Console.WriteLine($"  cross-param 512ct->768key THREW {Ex(e)}"); }
            try { k512.Decapsulate(ct768); Console.WriteLine("  cross-param 768ct->512key ACCEPTED (!)"); } catch (Exception e) { Console.WriteLine($"  cross-param 768ct->512key THREW {Ex(e)}"); }
        } catch (Exception e) { Console.WriteLine("  cross-param failed " + Ex(e)); }
    } catch (Exception e) { Console.WriteLine("MLKem matrix failed: " + Ex(e)); }
}

Console.WriteLine();
Console.WriteLine("== Composite ML-KEM ==");
var compAlgType = asm.GetType("System.Security.Cryptography.CompositeMLKemAlgorithm");
var compType = asm.GetType("System.Security.Cryptography.CompositeMLKem");
foreach (var p in compAlgType.GetProperties(BindingFlags.Public | BindingFlags.Static)) {
    var alg = p.GetValue(null);
    bool supported = (bool)compType.GetMethod("IsAlgorithmSupported").Invoke(null, new[] { alg });
    Console.WriteLine($"alg={p.Name} supported={supported}");
    if (!supported) continue;
    try {
        object key = compType.GetMethod("GenerateKey", new[]{compAlgType}).Invoke(null, new[]{alg});
        byte[] ek = (byte[])compType.GetMethod("ExportEncapsulationKey", Type.EmptyTypes).Invoke(key, null);
        byte[] dk = (byte[])compType.GetMethod("ExportDecapsulationKey", Type.EmptyTypes).Invoke(key, null);
        var encapMi = compType.GetMethod("Encapsulate", new[]{ typeof(byte[]).MakeByRefType(), typeof(byte[]).MakeByRefType() });
        object[] encapArgs = new object[]{null, null};
        encapMi.Invoke(key, encapArgs);
        byte[] ct = (byte[])encapArgs[0], ss = (byte[])encapArgs[1];
        var decapMi = compType.GetMethod("Decapsulate", new[]{ typeof(byte[]) });
        byte[] ss2 = (byte[])decapMi.Invoke(key, new object[]{ct});
        Console.WriteLine($"  ek={ek.Length} dk={dk.Length} ct={ct.Length} ss={ss.Length} match={B(ss.SequenceEqual(ss2))}");
        byte[] badct = (byte[])ct.Clone(); badct[badct.Length/2] ^= 1;
        try { byte[] ssBad = (byte[])decapMi.Invoke(key, new object[]{badct}); Console.WriteLine($"  bitflip-ct decap len={ssBad.Length} equals={B(ssBad.SequenceEqual(ss))}"); }
        catch (Exception e) { Console.WriteLine($"  bitflip-ct THREW {Ex(e.InnerException ?? e)}"); }
        try { byte[] ssShort = (byte[])decapMi.Invoke(key, new object[]{ct[..^1]}); Console.WriteLine($"  short-ct ACCEPTED len={ssShort.Length}"); }
        catch (Exception e) { Console.WriteLine($"  short-ct THREW {Ex(e.InnerException ?? e)}"); }
        try { byte[] ssLong = (byte[])decapMi.Invoke(key, new object[]{new byte[ct.Length+1]}); Console.WriteLine($"  long-ct-zero ACCEPTED len={ssLong.Length}"); }
        catch (Exception e) { Console.WriteLine($"  long-ct-zero THREW {Ex(e.InnerException ?? e)}"); }
        // import round-trip and truncation
        try { object ik = compType.GetMethod("ImportEncapsulationKey", new[]{compAlgType, typeof(byte[])}).Invoke(null, new object[]{alg, ek}); Console.WriteLine("  import-ek roundtrip OK"); }
        catch (Exception e) { Console.WriteLine($"  import-ek roundtrip THREW {Ex(e.InnerException ?? e)}"); }
        try { object ik = compType.GetMethod("ImportEncapsulationKey", new[]{compAlgType, typeof(byte[])}).Invoke(null, new object[]{alg, ek[..^1]}); Console.WriteLine("  import-short-ek ACCEPTED (!)"); }
        catch (Exception e) { Console.WriteLine($"  import-short-ek THREW {Ex(e.InnerException ?? e)}"); }
        try { object ik = compType.GetMethod("ImportEncapsulationKey", new[]{compAlgType, typeof(byte[])}).Invoke(null, new object[]{alg, new byte[ek.Length]}); Console.WriteLine("  import-zero-ek ACCEPTED (!)"); }
        catch (Exception e) { Console.WriteLine($"  import-zero-ek THREW {Ex(e.InnerException ?? e)}"); }
        compType.GetMethod("Dispose", Type.EmptyTypes).Invoke(key, null);
    } catch (Exception e) { Console.WriteLine($"  composite ops failed: {Ex(e.InnerException ?? e)}"); }
}
Console.WriteLine("== DONE ==");
