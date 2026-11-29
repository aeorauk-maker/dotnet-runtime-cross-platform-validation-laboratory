// F1 PQC crafted-artifact matrix. Inert: ephemeral generated keys only, no credentials/data.
using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

static class M
{
    public static int Cases, Pass, Fail, Info;
    public static StringBuilder Log = new();
    public static void Raw(string s) { Console.WriteLine(s); Log.AppendLine(s); }
    public static void Case(string id, string expect, Func<(string observed, string detail)> f)
    {
        Cases++;
        try
        {
            var (observed, detail) = f();
            bool ok = observed == expect;
            if (ok) Pass++; else Fail++;
            Raw($"CASE|{id}|expect={expect}|observed={observed}|{(ok ? "PASS" : "FAIL")}|{detail}");
        }
        catch (Exception e)
        {
            Info++;
            Raw($"CASE|{id}|expect={expect}|observed=THREW:{e.GetType().Name}|INFO|{OneLine(e.Message)}");
        }
    }
    public static string OneLine(string s) => (s ?? "").Replace('\n', ' ').Replace('\r', ' ');
    public static string Hex(ReadOnlySpan<byte> b) => Convert.ToHexString(b)[..Math.Min(32, b.Length * 2)] + (b.Length > 16 ? ".." : "");
}

static class Program
{
    static byte[] Msg = Encoding.UTF8.GetBytes("inert-f1-pqc-message");
    static byte[] Msg2 = Encoding.UTF8.GetBytes("inert-f1-pqc-MESSAGE");

    static void Main()
    {
        var asm = typeof(MLKem).Assembly;
        M.Raw($"ENV|runtime={System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}|os={System.Runtime.InteropServices.RuntimeInformation.OSDescription}|arch={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}|rid={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}");
        M.Raw($"ENV|ssc_loc={asm.Location}");
        M.Raw($"ENV|ssc_sha256={Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(asm.Location)))}");
        M.Raw($"ENV|mldsa_supported={MLDsa.IsSupported}|mlkem_supported={MLKem.IsSupported}");
        try
        {
            if (File.Exists("/proc/self/maps"))
                foreach (var l in File.ReadAllLines("/proc/self/maps").Where(l => l.Contains("libssl") || l.Contains("libcrypto")).Distinct().Take(4))
                    M.Raw("ENV|mapped|" + l);
        }
        catch { }
        M.Raw("SECTION|MLDSA");
        if (MLDsa.IsSupported) MLDsaMatrix(); else M.Raw("SKIP|MLDsa unsupported");
        M.Raw("SECTION|MLKEM");
        if (MLKem.IsSupported) MLKemMatrix(); else M.Raw("SKIP|MLKem unsupported");
        M.Raw("SECTION|COMPOSITE");
        CompositeMatrix();
        M.Raw("SECTION|X509CSR");
        if (MLDsa.IsSupported) X509Matrix(); else M.Raw("SKIP|MLDsa unsupported");
        M.Raw($"SUMMARY|cases={M.Cases}|pass={M.Pass}|fail={M.Fail}|info={M.Info}");
    }

    static MLDsaAlgorithm Alg(int bits) => bits switch { 44 => MLDsaAlgorithm.MLDsa44, 65 => MLDsaAlgorithm.MLDsa65, _ => MLDsaAlgorithm.MLDsa87 };

    static void MLDsaMatrix()
    {
        foreach (int bits in new[] { 44, 65, 87 })
        {
            var alg = Alg(bits);
            using var key = MLDsa.GenerateKey(alg);
            int sigLen = alg.SignatureSizeInBytes;
            byte[] sig = key.SignData(Msg);
            M.Case($"mldsa{bits}.baseline.accept", "ACCEPT", () => (key.VerifyData(Msg, sig) ? "ACCEPT" : "REJECT", $"siglen={sig.Length} expected={sigLen}"));
            M.Case($"mldsa{bits}.wrongmsg.reject", "REJECT", () => (key.VerifyData(Msg2, sig) ? "ACCEPT" : "REJECT", ""));
            foreach (int pos in new[] { 0, sig.Length / 2, sig.Length - 1 })
            {
                var bad = (byte[])sig.Clone(); bad[pos] ^= 0x01;
                int p = pos;
                M.Case($"mldsa{bits}.tamper.pos{p}.reject", "REJECT", () => (key.VerifyData(Msg, bad) ? "ACCEPT" : "REJECT", ""));
            }
            M.Case($"mldsa{bits}.trunc.reject", "REJECT", () => { try { return (key.VerifyData(Msg, sig.AsSpan(0, sigLen - 1)) ? "ACCEPT" : "REJECT", "len-1"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            M.Case($"mldsa{bits}.extend.reject", "REJECT", () => { var longSig = new byte[sigLen + 1]; sig.CopyTo(longSig, 0); try { return (key.VerifyData(Msg, longSig) ? "ACCEPT" : "REJECT", "len+1"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            foreach (int other in new[] { 44, 65, 87 }.Where(b => b != bits))
            {
                using var okey = MLDsa.GenerateKey(Alg(other));
                byte[] osig = okey.SignData(Msg);
                M.Case($"mldsa{bits}.cross{alg.Name}_sig_from_{other}.reject", "REJECT", () => { try { return (key.VerifyData(Msg, osig) ? "ACCEPT" : "REJECT", $"siglen={osig.Length}"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            }
            // context matrix
            byte[] ctxA = Enumerable.Range(1, 32).Select(i => (byte)i).ToArray();
            byte[] ctxB = Enumerable.Range(1, 32).Select(i => (byte)(i + 1)).ToArray();
            foreach (int ctxLen in new[] { 0, 1, 32, 255 })
            {
                byte[] ctx = Enumerable.Range(1, Math.Max(1, ctxLen)).Select(i => (byte)(i & 0xFF)).ToArray()[..ctxLen];
                try
                {
                    byte[] csig = key.SignData(Msg, ctx);
                    M.Case($"mldsa{bits}.ctx{ctxLen}.sign_verify.accept", "ACCEPT", () => (key.VerifyData(Msg, csig, ctx) ? "ACCEPT" : "REJECT", ""));
                    M.Case($"mldsa{bits}.ctx{ctxLen}.otherctx.reject", "REJECT", () => (key.VerifyData(Msg, csig, ctxB) ? "ACCEPT" : "REJECT", ""));
                    M.Case($"mldsa{bits}.ctx{ctxLen}.nocontext.reject", "REJECT", () => (key.VerifyData(Msg, csig) ? "ACCEPT" : "REJECT", ""));
                }
                catch (Exception e) { M.Raw($"CASE|mldsa{bits}.ctx{ctxLen}.setup|observed=THREW:{e.GetType().Name}|INFO|{M.OneLine(e.Message)}"); }
            }
            foreach (int badLen in new[] { 256, 257 })
            {
                M.Case($"mldsa{bits}.ctx{badLen}.reject", "THREW:ArgumentException", () => { try { byte[] c = new byte[badLen]; byte[] s = key.SignData(Msg, c); return ("ACCEPTED_SIGN", "siglen=" + s.Length); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            }
            // pre-hash / OID binding
            byte[] h256 = SHA256.HashData(Msg);
            byte[] h384 = SHA384.HashData(Msg);
            const string OidSha256 = "2.16.840.1.101.3.4.2.1";
            const string OidSha384 = "2.16.840.1.101.3.4.2.2";
            try
            {
                byte[] phSig = key.SignPreHash(h256, OidSha256);
                M.Case($"mldsa{bits}.prehash.self.accept", "ACCEPT", () => (key.VerifyPreHash(h256, phSig, OidSha256) ? "ACCEPT" : "REJECT", ""));
                M.Case($"mldsa{bits}.prehash.wrongoid.reject", "REJECT", () => (key.VerifyPreHash(h256, phSig, OidSha384) ? "ACCEPT" : "REJECT", "sha256-hash under sha384 OID"));
                M.Case($"mldsa{bits}.prehash.wronghash.reject", "REJECT", () => (key.VerifyPreHash(h384, phSig, OidSha256) ? "ACCEPT" : "REJECT", "sha384-hash under sha256 OID"));
                M.Case($"mldsa{bits}.prehash.crossmode_pure.reject", "REJECT", () => (key.VerifyData(Msg, phSig) ? "ACCEPT" : "REJECT", "prehash sig as pure"));
                M.Case($"mldsa{bits}.pure.crossmode_prehash.reject", "REJECT", () => { try { return (key.VerifyPreHash(h256, sig, OidSha256) ? "ACCEPT" : "REJECT", "pure sig as prehash"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
                M.Case($"mldsa{bits}.prehash.arbitrary_hashlen.record", "ACCEPT?", () => { byte[] weird = new byte[7]; byte[] s = key.SignPreHash(weird, OidSha256); return (key.VerifyPreHash(weird, s, OidSha256) ? "ACCEPT" : "REJECT", "7-byte 'hash' under SHA-256 OID"); });
            }
            catch (Exception e) { M.Raw($"CASE|mldsa{bits}.prehash.setup|observed=THREW:{e.GetType().Name}|INFO|{M.OneLine(e.Message)}"); }
            // external mu
            try
            {
                byte[] mu = new byte[alg.MuSizeInBytes]; RandomNumberGenerator.Fill(mu);
                byte[] muSig = key.SignMu(mu);
                M.Case($"mldsa{bits}.mu.self.accept", "ACCEPT", () => (key.VerifyMu(mu, muSig) ? "ACCEPT" : "REJECT", $"musize={mu.Length}"));
                byte[] mu2 = (byte[])mu.Clone(); mu2[0] ^= 1;
                M.Case($"mldsa{bits}.mu.wrong.reject", "REJECT", () => (key.VerifyMu(mu2, muSig) ? "ACCEPT" : "REJECT", ""));
                M.Case($"mldsa{bits}.mu.short.record", "REJECT?", () => { try { return (key.VerifyMu(mu.AsSpan(0, mu.Length - 1), muSig) ? "ACCEPT" : "REJECT", "truncated mu"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            }
            catch (Exception e) { M.Raw($"CASE|mldsa{bits}.mu.setup|observed=THREW:{e.GetType().Name}|INFO|{M.OneLine(e.Message)}"); }
            // raw import parameter binding
            byte[] rawPub = key.ExportMLDsaPublicKey();
            M.Case($"mldsa{bits}.import_raw_roundtrip.accept", "ACCEPT", () => { using var k2 = MLDsa.ImportMLDsaPublicKey(alg, rawPub); return (k2.VerifyData(Msg, sig) ? "ACCEPT" : "REJECT", ""); });
            foreach (int other in new[] { 44, 65, 87 }.Where(b => b != bits))
            {
                M.Case($"mldsa{bits}.import_raw_as_{other}.reject", "THREW:CryptographicException", () => { try { using var k3 = MLDsa.ImportMLDsaPublicKey(Alg(other), rawPub); return ("ACCEPTED_IMPORT", $"declared={Alg(other).Name} real_len={rawPub.Length} expected={Alg(other).PublicKeySizeInBytes}"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            }
            // SPKI with swapped OID: take ML-Dsa-X SPKI, rewrite OID to another ML-Dsa set, import, verify genuine sig
            M.Case($"mldsa{bits}.spki_oid_swap.record", "THREW:CryptographicException", () => { try { byte[] spki = key.ExportSubjectPublicKeyInfo(); byte[] swapped = SwapMldsaOid(spki, bits, bits == 44 ? 65 : 44); using var k4 = MLDsa.ImportSubjectPublicKeyInfo(swapped); return ("IMPORTED", "alg=" + k4.Algorithm.Name); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
        }
    }

    static byte[] SwapMldsaOid(byte[] der, int fromBits, int toBits)
    {
        // OID 2.16.840.1.101.3.4.3.{17,18,19}: DER 06 09 60 86 48 01 65 03 04 03 XX
        byte fromLast = (byte)(16 + fromBits / 10); // 44->17? no: 44->17 is wrong; map explicitly
        fromLast = fromBits switch { 44 => (byte)0x11, 65 => (byte)0x12, _ => (byte)0x13 };
        byte toLast = toBits switch { 44 => (byte)0x11, 65 => (byte)0x12, _ => (byte)0x13 };
        byte[] pat = new byte[] { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, fromLast };
        byte[] rep = (byte[])pat.Clone(); rep[^1] = toLast;
        byte[] outp = (byte[])der.Clone();
        int idx = IndexOf(outp, pat);
        if (idx < 0) throw new Exception("OID pattern not found");
        Array.Copy(rep, 0, outp, idx, rep.Length);
        return outp;
    }

    static int IndexOf(byte[] hay, byte[] needle)
    {
        for (int i = 0; i <= hay.Length - needle.Length; i++) { bool m = true; for (int j = 0; j < needle.Length; j++) if (hay[i + j] != needle[j]) { m = false; break; } if (m) return i; }
        return -1;
    }

    static void MLKemMatrix()
    {
        foreach (var alg in new[] { MLKemAlgorithm.MLKem512, MLKemAlgorithm.MLKem768, MLKemAlgorithm.MLKem1024 })
        {
            using var key = MLKem.GenerateKey(alg);
            byte[] ek = key.ExportEncapsulationKey();
            key.Encapsulate(out byte[] ct, out byte[] ss);
            M.Case($"mlkem{alg.Name}.baseline.decap_match", "ACCEPT", () => (key.Decapsulate(ct).SequenceEqual(ss) ? "ACCEPT" : "REJECT", $"ct={ct.Length} ss={ss.Length}"));
            foreach (int pos in new[] { 0, ct.Length / 2, ct.Length - 1 })
            {
                var bad = (byte[])ct.Clone(); bad[pos] ^= 0x01;
                M.Case($"mlkem{alg.Name}.bitflip{pos}.distinct_secret", "ACCEPT", () => { byte[] s1 = key.Decapsulate(bad); byte[] s2 = key.Decapsulate(bad); return (s1.SequenceEqual(ss) ? "REJECT" : (s1.SequenceEqual(s2) ? "ACCEPT" : "NONDETERMINISTIC"), $"equals_real=no deterministic={s1.SequenceEqual(s2)}"); });
            }
            M.Case($"mlkem{alg.Name}.zerzoct.distinct", "ACCEPT", () => { byte[] s = key.Decapsulate(new byte[ct.Length]); return (s.SequenceEqual(ss) ? "REJECT" : "ACCEPT", "all-zero ct"); });
            var ff = Enumerable.Repeat((byte)0xFF, ct.Length).ToArray();
            M.Case($"mlkem{alg.Name}.ffct.distinct", "ACCEPT", () => { try { byte[] s = key.Decapsulate(ff); return (s.SequenceEqual(ss) ? "REJECT" : "ACCEPT", "all-FF ct"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            M.Case($"mlkem{alg.Name}.trunc.reject", "REJECT", () => { try { key.Decapsulate(ct.AsSpan(0, ct.Length - 1).ToArray()); return ("ACCEPTED", ""); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            using var other = MLKem.GenerateKey(alg);
            M.Case($"mlkem{alg.Name}.wrongkey.distinct", "ACCEPT", () => { try { byte[] s = other.Decapsulate(ct); return (s.SequenceEqual(ss) ? "REJECT" : "ACCEPT", ""); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            // ecapsulation-key validation: modulus check (first 12-bit coeff = q-1 invalid >= 3329)
            var badEk = (byte[])ek.Clone(); badEk[0] = 0xFF; badEk[1] = 0xFF;
            M.Case($"mlkem{alg.Name}.badmodulus_ek.import_or_encap_reject", "REJECT", () => { try { using var bk = MLKem.ImportEncapsulationKey(alg, badEk); try { bk.Encapsulate(out byte[] bct, out byte[] bss); return ("ENCAPSULATED", "no modulus-check rejection"); } catch (Exception e2) { return ("THREW:" + e2.GetType().Name, "import ok, encap threw: " + M.OneLine(e2.Message)); } } catch (Exception e) { return ("THREW:" + e.GetType().Name, "import rejected: " + M.OneLine(e.Message)); } });
            M.Case($"mlkem{alg.Name}.zero_ek.record", "REJECT", () => { try { using var zk = MLKem.ImportEncapsulationKey(alg, new byte[ek.Length]); try { zk.Encapsulate(out byte[] zct, out byte[] zss); return ("ENCAPSULATED", "all-zero ek accepted+encapsulated ct=" + zct.Length); } catch (Exception e2) { return ("THREW:" + e2.GetType().Name, "import ok, encap threw"); } } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            // decapsulation-key import: crafted consistency (seed only vs full dk)
            byte[] seed = key.ExportPrivateSeed();
            byte[] dk = key.ExportDecapsulationKey();
            M.Case($"mlkem{alg.Name}.seed_roundtrip.decap_match", "ACCEPT", () => { using var sk = MLKem.ImportPrivateSeed(alg, seed); return (sk.Decapsulate(ct).SequenceEqual(ss) ? "ACCEPT" : "REJECT", ""); });
            M.Case($"mlkem{alg.Name}.zero_dk.record", "REJECT", () => { try { using var zk = MLKem.ImportDecapsulationKey(alg, new byte[dk.Length]); byte[] s = zk.Decapsulate(ct); return ("IMPORTED_DECAPPED", "all-zero dk accepted; ss_len=" + s.Length); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            M.Case($"mlkem{alg.Name}.badlen_dk.record", "THREW:CryptographicException", () => { try { using var zk = MLKem.ImportDecapsulationKey(alg, dk.AsSpan(0, dk.Length - 1).ToArray()); return ("IMPORTED", ""); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
        }
        // cross-parameter-set ciphertexts
        using var k512 = MLKem.GenerateKey(MLKemAlgorithm.MLKem512);
        using var k768 = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        k512.Encapsulate(out byte[] c512, out _);
        k768.Encapsulate(out byte[] c768, out _);
        M.Case("mlkem.crossparam.512ct_to_768key.reject", "REJECT", () => { try { k768.Decapsulate(c512); return ("ACCEPTED", ""); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
        M.Case("mlkem.crossparam.768ct_to_512key.reject", "REJECT", () => { try { k512.Decapsulate(c768); return ("ACCEPTED", ""); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
    }

    static void CompositeMatrix()
    {
        var compType = typeof(MLKem).Assembly.GetType("System.Security.Cryptography.CompositeMLKem");
        var algType = typeof(MLKem).Assembly.GetType("System.Security.Cryptography.CompositeMLKemAlgorithm");
        var algProps = algType.GetProperties(BindingFlags.Public | BindingFlags.Static);
        foreach (var p in algProps)
        {
            object alg = p.GetValue(null);
            bool supported = (bool)compType.GetMethod("IsAlgorithmSupported").Invoke(null, new[] { alg });
            M.Raw($"COMP|alg={p.Name}|supported={supported}");
            if (!supported) continue;
            try { CompositeOne(compType, algType, alg, p.Name); }
            catch (Exception e) { M.Raw($"COMP|{p.Name}|SETUP_FAILED|{e.GetType().Name}|{M.OneLine(e.Message)}"); }
        }
    }

    static void CompositeOne(Type compType, Type algType, object alg, string name)
    {
        var genKey = compType.GetMethod("GenerateKey", new[] { algType });
        var encap = compType.GetMethod("Encapsulate", new[] { typeof(byte[]).MakeByRefType(), typeof(byte[]).MakeByRefType() });
        var decap = compType.GetMethod("Decapsulate", new[] { typeof(byte[]) });
        var exportEk = compType.GetMethod("ExportEncapsulationKey", Type.EmptyTypes);
        var exportDk = compType.GetMethod("ExportDecapsulationKey", Type.EmptyTypes);
        var importEk = compType.GetMethod("ImportEncapsulationKey", new[] { algType, typeof(byte[]) });
        var importDk = compType.GetMethod("ImportDecapsulationKey", new[] { algType, typeof(byte[]) });

        object key = genKey.Invoke(null, new[] { alg });
        byte[] ek = (byte[])exportEk.Invoke(key, null);
        byte[] dk = (byte[])exportDk.Invoke(key, null);
        var args = new object[] { null, null };
        encap.Invoke(key, args);
        byte[] ct = (byte[])args[0], ss = (byte[])args[1];
        byte[] ss2 = (byte[])decap.Invoke(key, new object[] { ct });
        M.Case($"comp.{name}.baseline.match", "ACCEPT", () => (ss.SequenceEqual(ss2) ? "ACCEPT" : "REJECT", $"ek={ek.Length} dk={dk.Length} ct={ct.Length} ss={ss.Length}"));
        // ciphertext component tamper: first byte (ML-KEM component) and last byte (traditional component)
        foreach (var (label, pos) in new[] { ("mlkem_comp", 0), ("trad_comp", ct.Length - 1) })
        {
            var bad = (byte[])ct.Clone(); bad[pos] ^= 0x01;
            M.Case($"comp.{name}.ct_{label}_tamper.record", "REJECT?", () => { try { byte[] s = (byte[])decap.Invoke(key, new object[] { bad }); return (s.SequenceEqual(ss) ? "COLLISION" : "DISTINCT_NO_THROW", "decap returned len=" + s.Length); } catch (Exception e) { return ("THREW:" + (e.InnerException ?? e).GetType().Name, M.OneLine((e.InnerException ?? e).Message)); } });
        }
        M.Case($"comp.{name}.ct_trunc.reject", "REJECT", () => { try { decap.Invoke(key, new object[] { ct.AsSpan(0, ct.Length - 1).ToArray() }); return ("ACCEPTED", ""); } catch (Exception e) { return ("THREW:" + (e.InnerException ?? e).GetType().Name, M.OneLine((e.InnerException ?? e).Message)); } });
        M.Case($"comp.{name}.ek_short.reject", "REJECT", () => { try { importEk.Invoke(null, new object[] { alg, ek.AsSpan(0, ek.Length - 1).ToArray() }); return ("IMPORTED", ""); } catch (Exception e) { return ("THREW:" + (e.InnerException ?? e).GetType().Name, M.OneLine((e.InnerException ?? e).Message)); } });
        M.Case($"comp.{name}.ek_zero.record", "REJECT", () => { try { object zk = importEk.Invoke(null, new object[] { alg, new byte[ek.Length] }); var zargs = new object[] { null, null }; try { zk.GetType().GetMethod("Encapsulate", new[] { typeof(byte[]).MakeByRefType(), typeof(byte[]).MakeByRefType() })?.Invoke(zk, zargs); return ("IMPORTED_ENCAPSULATED", "all-zero composite ek accepted; ct_len=" + ((byte[])zargs[0]).Length); } catch (Exception e2) { return ("IMPORTED_ENCAP_THREW", "zero ek imported, encap threw " + (e2.InnerException ?? e2).GetType().Name); } } catch (Exception e) { return ("THREW:" + (e.InnerException ?? e).GetType().Name, M.OneLine((e.InnerException ?? e).Message)); } });
        // peer/attacker two-party: A owns key, B imports A's ek, encapsulates, A decapsulates
        M.Case($"comp.{name}.twoparty.match", "ACCEPT", () => { object bEk = importEk.Invoke(null, new object[] { alg, ek }); var bArgs = new object[] { null, null }; bEk.GetType().GetMethod("Encapsulate", new[] { typeof(byte[]).MakeByRefType(), typeof(byte[]).MakeByRefType() }).Invoke(bEk, bArgs); byte[] bct = (byte[])bArgs[0], bss = (byte[])bArgs[1]; byte[] aSS = (byte[])decap.Invoke(key, new object[] { bct }); return (aSS.SequenceEqual(bss) ? "ACCEPT" : "REJECT", "B(sender) ss == A(receiver) ss"); });
        // component-splice decapsulation key: same ML-KEM seed, different traditional key
        try
        {
            object key2 = genKey.Invoke(null, new[] { alg });
            byte[] dk2 = (byte[])exportDk.Invoke(key2, null);
            // find mlkem seed length: dk layout = mlkem_seed || tradSK. Seed is 64 for all ML-KEM sets.
            byte[] spliced = new byte[dk.Length];
            Array.Copy(dk, 0, spliced, 0, 64);
            Array.Copy(dk2, 64, spliced, 64, dk.Length - 64);
            M.Case($"comp.{name}.dk_splice.import_record", "REJECT", () => { try { object sk = importDk.Invoke(null, new object[] { alg, spliced }); return ("IMPORTED", "spliced dk (same mlkem seed, other traditional key) accepted"); } catch (Exception e) { return ("THREW:" + (e.InnerException ?? e).GetType().Name, M.OneLine((e.InnerException ?? e).Message)); } });
            M.Case($"comp.{name}.dk_splice.secret_differs", "ACCEPT", () => { object sk = importDk.Invoke(null, new object[] { alg, spliced }); byte[] s = (byte[])decap.Invoke(sk, new object[] { ct }); return (s.SequenceEqual(ss) ? "COLLISION" : "ACCEPT", "spliced receiver secret != original receiver secret (no cross-key collision)"); });
            key2.GetType().GetMethod("Dispose", Type.EmptyTypes)?.Invoke(key2, null);
        }
        catch (Exception e) { M.Raw($"COMP|{name}|splice_failed|{e.GetType().Name}|{M.OneLine((e.InnerException ?? e).Message)}"); }
        key.GetType().GetMethod("Dispose", Type.EmptyTypes)?.Invoke(key, null);
    }

    static void X509Matrix()
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa44);
        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        var notAfter = DateTimeOffset.UtcNow.AddDays(1);
        byte[] certDer = null;
        try
        {
            var req = new CertificateRequest("CN=F1-PQC-TEST", key);
            var cert = req.CreateSelfSigned(notBefore, notAfter);
            certDer = cert.RawData;
            M.Raw($"X509|selfsigned_created|len={certDer.Length}|subject={cert.Subject}");
            M.Case("x509.selfsigned.chain_build.accept", "ACCEPT", () => (ChainBuild(certDer, certDer) ? "ACCEPT" : "REJECT", "custom-root trust, genuine cert"));
            // content tamper: flip one byte in CN value ("F1-PQC-TEST")
            byte[] cn = Encoding.ASCII.GetBytes("F1-PQC-TEST");
            byte[] tampered = (byte[])certDer.Clone();
            int idx = IndexOf(tampered, cn);
            if (idx < 0) M.Raw("X509|content_tamper|CN pattern not found|INFO");
            else
            {
                tampered[idx + cn.Length - 1] ^= 0x01;
                M.Case("x509.content_tamper.chain_build.reject", "REJECT", () => (ChainBuild(tampered, certDer) ? "ACCEPT" : "REJECT", "TBS content changed after signing"));
                M.Case("x509.content_tamper.verify2.reject", "REJECT", () => { using var c = X509CertificateLoader.LoadCertificate(tampered); return (c.Verify() ? "ACCEPT" : "REJECT", "Verify() without custom trust (expect false either way; only informative)"); });
            }
            // signature value tamper: last byte of DER
            byte[] sigTamper = (byte[])certDer.Clone();
            sigTamper[^1] ^= 0x01;
            M.Case("x509.signature_tamper.chain_build.reject", "REJECT", () => (ChainBuild(sigTamper, certDer) ? "ACCEPT" : "REJECT", "signatureValue changed"));
            // signature algorithm OID swap: ML-Dsa-44 -> ML-Dsa-65 in the outer AlgorithmIdentifier (last occurrence)
            byte[] oidSwap = SwapLastMldsaOid(certDer, 44, 65);
            M.Case("x509.sigalg_oid_swap_44to65.chain_build.reject", "REJECT", () => (ChainBuild(oidSwap, certDer) ? "ACCEPT" : "REJECT", "outer sig alg OID claims ML-DSA-65 but signature is 44"));
            // signature algorithm OID swap to RSA PKCS1-SHA256
            byte[] rsaSwapped = SwapOidToRsa(certDer);
            M.Case("x509.sigalg_oid_swap_to_rsa.chain_build.reject", "REJECT", () => { try { return (ChainBuild(rsaSwapped, certDer) ? "ACCEPT" : "REJECT", "sig alg OID rewritten to RSA"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
        }
        catch (Exception e) { M.Raw($"X509|setup_failed|{e.GetType().Name}|{M.OneLine(e.Message)}"); }

        // CSR path
        try
        {
            var req = new CertificateRequest("CN=F1-PQC-CSR", key);
            byte[] csr = req.CreateSigningRequest();
            M.Raw($"CSR|created|len={csr.Length}");
            M.Case("csr.baseline.load.accept", "ACCEPT", () => { try { var r = CertificateRequest.LoadSigningRequest(csr, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default); return ("ACCEPT", "subject=" + r.SubjectName.Name); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            byte[] csrSigTamper = (byte[])csr.Clone(); csrSigTamper[^1] ^= 0x01;
            M.Case("csr.signature_tamper.load.reject", "REJECT", () => { try { CertificateRequest.LoadSigningRequest(csrSigTamper, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default); return ("ACCEPTED", "tampered CSR signature loaded"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            byte[] csrOidSwap = SwapLastMldsaOid(csr, 44, 65);
            M.Case("csr.sigalg_oid_swap_44to65.load.reject", "REJECT", () => { try { var r = CertificateRequest.LoadSigningRequest(csrOidSwap, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default); return ("ACCEPTED", "CSR sig alg OID claims ML-DSA-65, key+signature are ML-DSA-44"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            byte[] csrOidSwap87 = SwapLastMldsaOid(csr, 44, 87);
            M.Case("csr.sigalg_oid_swap_44to87.load.reject", "REJECT", () => { try { var r = CertificateRequest.LoadSigningRequest(csrOidSwap87, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default); return ("ACCEPTED", "CSR sig alg OID claims ML-DSA-87, signature is ML-DSA-44"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
            byte[] csrOidRsa = SwapOidToRsa(csr);
            M.Case("csr.sigalg_oid_swap_to_rsa.load.reject", "REJECT", () => { try { var r = CertificateRequest.LoadSigningRequest(csrOidRsa, HashAlgorithmName.SHA256, CertificateRequestLoadOptions.Default); return ("ACCEPTED", "CSR sig alg OID claims RSA-SHA256, key is ML-DSA-44"); } catch (Exception e) { return ("THREW:" + e.GetType().Name, M.OneLine(e.Message)); } });
        }
        catch (Exception e) { M.Raw($"CSR|setup_failed|{e.GetType().Name}|{M.OneLine(e.Message)}"); }
    }

    static bool ChainBuild(byte[] leafDer, byte[] rootDer)
    {
        using var leaf = X509CertificateLoader.LoadCertificate(leafDer);
        using var root = X509CertificateLoader.LoadCertificate(rootDer);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Clear();
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationTime = DateTime.UtcNow;
        return chain.Build(leaf);
    }

    static byte[] SwapLastMldsaOid(byte[] der, int fromBits, int toBits)
    {
        byte fromLast = fromBits switch { 44 => (byte)0x11, 65 => (byte)0x12, _ => (byte)0x13 };
        byte toLast = toBits switch { 44 => (byte)0x11, 65 => (byte)0x12, _ => (byte)0x13 };
        byte[] pat = new byte[] { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, fromLast };
        byte[] outp = (byte[])der.Clone();
        int last = -1, from = 0;
        while (true) { int i = IndexOf(outp.AsSpan(from).ToArray(), pat); if (i < 0) break; last = from + i; from = last + 1; }
        if (last < 0) throw new Exception("sig OID pattern not found");
        outp[last + pat.Length - 1] = toLast;
        return outp;
    }

    static byte[] SwapOidToRsa(byte[] der)
    {
        byte[] pat = new byte[] { 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11 };
        byte[] rsa = new byte[] { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
        byte[] outp = (byte[])der.Clone();
        int last = -1, from = 0;
        while (true) { int i = IndexOf(outp.AsSpan(from).ToArray(), pat); if (i < 0) break; last = from + i; from = last + 1; }
        if (last < 0) throw new Exception("sig OID pattern not found");
        Array.Copy(rsa, 0, outp, last, rsa.Length);
        return outp;
    }
}
