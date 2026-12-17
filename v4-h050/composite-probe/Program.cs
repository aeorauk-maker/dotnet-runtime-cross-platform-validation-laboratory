#pragma warning disable SYSLIB5006
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

internal static class Program
{
    private static int s_pass;
    private static int s_fail;

    private static void Report(string name, bool ok, string detail = "")
    {
        if (ok) { s_pass++; } else { s_fail++; }
        Console.WriteLine($"ARM {name} ok={ok} {detail}");
    }

    private static int Main()
    {
        Console.WriteLine("PROBE_BEGIN V4-H050 composite-mldsa-verify");
        Console.WriteLine($"runtime={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"os={RuntimeInformation.OSDescription}");
        Console.WriteLine($"arch={RuntimeInformation.ProcessArchitecture}");
        try
        {
            Console.WriteLine($"platform_support={CompositeMLDsa.IsSupported}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"platform_support_exception={ex.GetType().Name}:{ex.Message}");
        }

        var all = new (string Name, CompositeMLDsaAlgorithm Alg)[]
        {
            ("MLDsa44WithRSA2048Pss", CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss),
            ("MLDsa44WithRSA2048Pkcs15", CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pkcs15),
            ("MLDsa44WithEd25519", CompositeMLDsaAlgorithm.MLDsa44WithEd25519),
            ("MLDsa44WithECDsaP256", CompositeMLDsaAlgorithm.MLDsa44WithECDsaP256),
            ("MLDsa65WithRSA3072Pss", CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pss),
            ("MLDsa65WithRSA3072Pkcs15", CompositeMLDsaAlgorithm.MLDsa65WithRSA3072Pkcs15),
            ("MLDsa65WithRSA4096Pss", CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pss),
            ("MLDsa65WithRSA4096Pkcs15", CompositeMLDsaAlgorithm.MLDsa65WithRSA4096Pkcs15),
            ("MLDsa65WithECDsaP256", CompositeMLDsaAlgorithm.MLDsa65WithECDsaP256),
            ("MLDsa65WithECDsaP384", CompositeMLDsaAlgorithm.MLDsa65WithECDsaP384),
            ("MLDsa65WithECDsaBrainpoolP256r1", CompositeMLDsaAlgorithm.MLDsa65WithECDsaBrainpoolP256r1),
            ("MLDsa65WithEd25519", CompositeMLDsaAlgorithm.MLDsa65WithEd25519),
            ("MLDsa87WithECDsaP384", CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384),
            ("MLDsa87WithECDsaBrainpoolP384r1", CompositeMLDsaAlgorithm.MLDsa87WithECDsaBrainpoolP384r1),
            ("MLDsa87WithEd448", CompositeMLDsaAlgorithm.MLDsa87WithEd448),
            ("MLDsa87WithRSA3072Pss", CompositeMLDsaAlgorithm.MLDsa87WithRSA3072Pss),
            ("MLDsa87WithRSA4096Pss", CompositeMLDsaAlgorithm.MLDsa87WithRSA4096Pss),
            ("MLDsa87WithECDsaP521", CompositeMLDsaAlgorithm.MLDsa87WithECDsaP521),
        };

        var supported = new List<(string Name, CompositeMLDsaAlgorithm Alg)>();
        foreach (var entry in all)
        {
            bool sup = false;
            string note = "";
            try { sup = CompositeMLDsa.IsAlgorithmSupported(entry.Alg); }
            catch (Exception ex) { note = $"{ex.GetType().Name}"; }
            Console.WriteLine($"ALG {entry.Name} supported={sup} maxSig={entry.Alg.MaxSignatureSizeInBytes} {note}");
            if (sup) { supported.Add(entry); }
        }

        byte[] message = Encoding.UTF8.GetBytes("V4-H050 inert composite signature probe message");
        byte[] message2 = Encoding.UTF8.GetBytes("V4-H050 inert composite signature probe message (different)");
        byte[] ctx1 = new byte[] { 0x41, 0x42, 0x43 };
        byte[] ctx2 = new byte[] { 0x41, 0x42, 0x44 };

        var keys = new Dictionary<string, CompositeMLDsa>();
        var sigs = new Dictionary<string, byte[]>();
        try
        {
            foreach (var entry in supported)
            {
                try
                {
                    var key = CompositeMLDsa.GenerateKey(entry.Alg);
                    var sig = key.SignData(message, ctx1);
                    keys[entry.Name] = key;
                    sigs[entry.Name] = sig;
                    bool genuine = key.VerifyData(message, sig, ctx1);
                    Report($"genuine[{entry.Name}]", genuine, $"siglen={sig.Length}");

                    // Negative: same public key, one message byte changed.
                    bool diffMsg = key.VerifyData(message2, sig, ctx1);
                    Report($"diffmsg[{entry.Name}]", !diffMsg, $"verify={diffMsg}");

                    // Negative: context changed.
                    bool diffCtx = key.VerifyData(message, sig, ctx2);
                    Report($"diffctx[{entry.Name}]", !diffCtx, $"verify={diffCtx}");

                    // Negative: empty context.
                    bool emptyCtx = key.VerifyData(message, sig, ReadOnlySpan<byte>.Empty);
                    Report($"emptyctx[{entry.Name}]", !emptyCtx, $"verify={emptyCtx}");

                    // Negative: ML-DSA component corrupted (first byte).
                    var badMl = (byte[])sig.Clone();
                    badMl[0] ^= 0x01;
                    bool vMl = key.VerifyData(message, badMl, ctx1);
                    Report($"corrupt-mldsa[{entry.Name}]", !vMl, $"verify={vMl}");

                    // Negative: traditional component corrupted (last byte).
                    var badTrad = (byte[])sig.Clone();
                    badTrad[badTrad.Length - 1] ^= 0x01;
                    bool vTrad = key.VerifyData(message, badTrad, ctx1);
                    Report($"corrupt-traditional[{entry.Name}]", !vTrad, $"verify={vTrad}");

                    // Negative: truncated and extended signature.
                    bool vShort = key.VerifyData(message, sig.AsSpan(0, sig.Length - 1), ctx1);
                    Report($"truncated[{entry.Name}]", !vShort, $"verify={vShort}");
                    var extended = new byte[sig.Length + 1];
                    Array.Copy(sig, extended, sig.Length);
                    bool vExt = key.VerifyData(message, extended, ctx1);
                    Report($"extended[{entry.Name}]", !vExt, $"verify={vExt}");
                    bool vEmpty = key.VerifyData(message, ReadOnlySpan<byte>.Empty, ctx1);
                    Report($"emptysig[{entry.Name}]", !vEmpty, $"verify={vEmpty}");

                    // Negative: signature transplanted to a different key of the same algorithm.
                    using var key2 = CompositeMLDsa.GenerateKey(entry.Alg);
                    bool vCrossKey = key2.VerifyData(message, sig, ctx1);
                    Report($"cross-key[{entry.Name}]", !vCrossKey, $"verify={vCrossKey}");

                    // Public-key export/import roundtrip and positive re-verify.
                    byte[] pub = key.ExportCompositeMLDsaPublicKey();
                    using var imported = CompositeMLDsa.ImportCompositeMLDsaPublicKey(entry.Alg, pub);
                    bool vReimport = imported.VerifyData(message, sig, ctx1);
                    Report($"reimport-samealg[{entry.Name}]", vReimport, $"verify={vReimport}");
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"ALG_RUN_ERROR {entry.Name} {ex.GetType().Name}:{ex.Message}");
                }
            }

            // Cross-algorithm transplant for size-compatible sibling algorithms with different labels.
            var pairs = new (string A, string B)[]
            {
                ("MLDsa44WithRSA2048Pss", "MLDsa44WithRSA2048Pkcs15"),
                ("MLDsa65WithRSA3072Pss", "MLDsa65WithRSA3072Pkcs15"),
                ("MLDsa65WithRSA4096Pss", "MLDsa65WithRSA4096Pkcs15"),
                ("MLDsa65WithECDsaP256", "MLDsa65WithECDsaBrainpoolP256r1"),
                ("MLDsa87WithECDsaP384", "MLDsa87WithECDsaBrainpoolP384r1"),
            };

            foreach (var (aName, bName) in pairs)
            {
                if (!keys.TryGetValue(aName, out var keyA) || !sigs.TryGetValue(aName, out var sigA))
                {
                    Console.WriteLine($"PAIR_SKIP {aName}->{bName} reason=A-unavailable");
                    continue;
                }

                if (!supported.Any(e => e.Name == bName) || !keys.TryGetValue(bName, out var keyB))
                {
                    Console.WriteLine($"PAIR_SKIP {aName}->{bName} reason=B-unavailable");
                    continue;
                }

                byte[] pubA = keyA.ExportCompositeMLDsaPublicKey();
                try
                {
                    using var importedAasB = CompositeMLDsa.ImportCompositeMLDsaPublicKey(
                        supported.First(e => e.Name == bName).Alg, pubA);
                    bool vAasB = importedAasB.VerifyData(message, sigA, ctx1);
                    Report($"cross-alg-pubkey[{aName}->{bName}]", !vAasB, $"pubimport=accepted verify={vAasB}");
                }
                catch (Exception ex)
                {
                    // Structural import rejection is also fail-closed.
                    Report($"cross-alg-pubkey[{aName}->{bName}]", true, $"pubimport={ex.GetType().Name}:{ex.Message}");
                }

                // Control: A's signature still verifies under A after export/import.
                using var importedA = CompositeMLDsa.ImportCompositeMLDsaPublicKey(
                    supported.First(e => e.Name == aName).Alg, pubA);
                bool vA = importedA.VerifyData(message, sigA, ctx1);
                Report($"cross-alg-control-A[{aName}]", vA, $"verify={vA}");

                // B's signature must not verify under A's public key (control in the other direction).
                byte[] sigB = sigs[bName];
                try
                {
                    using var importedB = CompositeMLDsa.ImportCompositeMLDsaPublicKey(
                        supported.First(e => e.Name == aName).Alg, keyB.ExportCompositeMLDsaPublicKey());
                    bool vBasA = importedB.VerifyData(message, sigB, ctx1);
                    Report($"cross-alg-reverse[{bName}->{aName}]", !vBasA, $"pubimport=accepted verify={vBasA}");
                }
                catch (Exception ex)
                {
                    Report($"cross-alg-reverse[{bName}->{aName}]", true, $"pubimport={ex.GetType().Name}:{ex.Message}");
                }
            }

            // Wrong-length public key import must be rejected.
            if (keys.TryGetValue("MLDsa44WithRSA2048Pss", out var k))
            {
                byte[] pub = k.ExportCompositeMLDsaPublicKey();
                try
                {
                    using var bad = CompositeMLDsa.ImportCompositeMLDsaPublicKey(CompositeMLDsaAlgorithm.MLDsa44WithRSA2048Pss, pub.AsSpan(0, pub.Length - 1));
                    Report("pubkey-short-import", false, "import=accepted");
                }
                catch (Exception ex)
                {
                    Report("pubkey-short-import", true, $"import={ex.GetType().Name}");
                }
            }
        }
        finally
        {
            foreach (var kv in keys) kv.Value.Dispose();
        }

        Console.WriteLine($"PROBE_SUMMARY pass={s_pass} fail={s_fail}");
        Console.WriteLine(s_fail == 0 ? "PROBE_VERDICT=GUARD_HOLDS" : "PROBE_VERDICT=HOSTILE_ACCEPT_OR_ERROR");
        return s_fail == 0 ? 0 : 2;
    }
}
