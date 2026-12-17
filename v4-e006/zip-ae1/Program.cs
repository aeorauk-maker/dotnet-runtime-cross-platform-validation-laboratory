// V4-E006 inert synthetic lab: WinZip AES AE-1 metadata truncation on served .NET 11.0.1
// and on locally built fixed-control assemblies. No network, no external targets, no real credentials.
// Extends the V4-E003 26-check lab with central-header-minimal edits, AES-192, and a
// known-plaintext prefix -> synthetic script security-decision demonstration.
using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;

static class Lab
{
    const string Password = "inert-lab-password";
    const int PayloadLen = 65536;

    // Synthetic known-prefix policy script. The prefix is a fixed public template;
    // the tail contains the approval gate. No real security effect; inert shell only.
    const string PolicyPrefixText =
        "#!/bin/sh\n" +
        "# V4-E006 inert synthetic policy script (known prefix)\n" +
        "set -eu\n" +
        "echo policy=loaded\n";
    const string PolicyTailText =
        "if [ \"${V4E006_APPROVED:-no}\" != \"yes\" ]; then\n" +
        "  echo decision=deny\n" +
        "  exit 1\n" +
        "fi\n" +
        "echo decision=allow\n" +
        "exit 0\n";

    static byte[] s_plaintext = Array.Empty<byte>();
    static byte[] s_policyPrefix = Array.Empty<byte>();
    static byte[] s_policyFull = Array.Empty<byte>();
    static byte[] s_policyTampered = Array.Empty<byte>();
    static int s_checked, s_failed;

    static void Main(string[] args)
    {
        string profile = args.Length > 0 ? args[0] : "baseline";
        s_profile = profile;
        Console.WriteLine("=== V4-E006 WinZip AES AE-1 ultra-max lab ===");
        Console.WriteLine($"profile={profile}");
        Console.WriteLine($"utc={DateTime.UtcNow:O}");
        Console.WriteLine($"runtime={Environment.Version} os={System.Runtime.InteropServices.RuntimeInformation.OSDescription}");
        System.Reflection.Assembly asm = typeof(ZipArchive).Assembly;
        Console.WriteLine($"assembly={asm.Location}");
        Console.WriteLine($"assembly_fullname={asm.FullName}");
        Console.WriteLine($"file_version={FileVersionInfo.GetVersionInfo(asm.Location).FileVersion}");
        Console.WriteLine($"product_version={FileVersionInfo.GetVersionInfo(asm.Location).ProductVersion}");
        Console.WriteLine($"assembly_sha256={Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(asm.Location))).ToLowerInvariant()}");

        s_plaintext = new byte[PayloadLen];
        new Random(1234).NextBytes(s_plaintext);
        uint fullCrc = Crc32(s_plaintext);
        Console.WriteLine($"plaintext_len={PayloadLen} plaintext_crc32={fullCrc:x8}");

        byte[] aes256 = BuildArchive(ZipEncryptionMethod.Aes256, CompressionLevel.Optimal);
        byte[] aes128 = BuildArchive(ZipEncryptionMethod.Aes128, CompressionLevel.Optimal);
        byte[] aes192 = BuildArchive(ZipEncryptionMethod.Aes192, CompressionLevel.Optimal);
        byte[] stored = BuildArchive(ZipEncryptionMethod.Aes256, CompressionLevel.NoCompression);
        byte[] plain = BuildArchive(ZipEncryptionMethod.None, CompressionLevel.Optimal);

        s_policyPrefix = Encoding.UTF8.GetBytes(PolicyPrefixText);
        s_policyFull = Encoding.UTF8.GetBytes(PolicyPrefixText + PolicyTailText);
        byte[] policyUntouched = BuildContentArchive("policy.sh", s_policyFull, ZipEncryptionMethod.Aes256, CompressionLevel.Optimal);
        s_policyTampered = SetCrc(SetSize(SetVendor(policyUntouched, 1), (uint)s_policyPrefix.Length), Crc32(s_policyPrefix));

        Console.WriteLine("--- archive metadata ---");
        Dump("aes256_deflate", aes256);
        Dump("aes128_deflate", aes128);
        Dump("aes192_deflate", aes192);
        Dump("aes256_stored", stored);
        Dump("plain_deflate", plain);

        byte[] ae1FromAe2Size0 = SetSize(SetVendor(aes256, 1), 0);
        byte[] ae1VendorOnly = SetVendor(aes256, 1);
        byte[] ae1Size128 = SetSize(SetVendor(aes256, 1), 128);
        byte[] ae1Size1024 = SetSize(SetVendor(aes256, 1), 1024);
        byte[] ae1Trunc1024Known = SetCrc(SetSize(SetVendor(aes256, 1), 1024), Crc32(s_plaintext.AsSpan(0, 1024)));
        byte[] ae1Genuine = SetCrc(SetVendor(aes256, 1), fullCrc);
        byte[] ae1GenuineSize0CrcFull = SetSize(ae1Genuine, 0);
        byte[] ae1GenuineSize0Crc0 = SetCrc(SetSize(ae1Genuine, 0), 0);
        byte[] ae1Aes128Size0 = SetSize(SetVendor(aes128, 1), 0);
        byte[] ae1Aes192Size0 = SetSize(SetVendor(aes192, 1), 0);
        byte[] ae1StoredSize0 = SetSize(SetVendor(stored, 1), 0);
        byte[] ae1CdOnlySize0 = SetCentralSize(SetVendor(aes256, 1), 0);
        byte[] ae1LocalOnlySize0 = SetLocalSize(SetVendor(aes256, 1), 0);
        byte[] ae2Size0 = SetSize(aes256, 0);
        byte[] plainSize0 = SetSize(plain, 0);

        if (args.Length > 1)
        {
            string dumpDir = args[1];
            Directory.CreateDirectory(dumpDir);
            var dumps = new (string name, byte[] bytes)[]
            {
                ("ae2_untouched", aes256),
                ("ae2_size0", ae2Size0),
                ("ae1_vendor_only", ae1VendorOnly),
                ("ae1_from_ae2_size0", ae1FromAe2Size0),
                ("ae1_cd_only_size0", ae1CdOnlySize0),
                ("ae1_local_only_size0", ae1LocalOnlySize0),
                ("ae1_size128_crc0", ae1Size128),
                ("ae1_size1024_crc0", ae1Size1024),
                ("ae1_trunc1024_known", ae1Trunc1024Known),
                ("ae1_genuine_untouched", ae1Genuine),
                ("ae1_genuine_size0_crc_full", ae1GenuineSize0CrcFull),
                ("ae1_genuine_size0_crc0", ae1GenuineSize0Crc0),
                ("ae1_aes128_size0", ae1Aes128Size0),
                ("ae1_aes192_size0", ae1Aes192Size0),
                ("ae1_aes256_stored_size0", ae1StoredSize0),
                ("plain_untouched", plain),
                ("plain_size0", plainSize0),
                ("policy_untouched", policyUntouched),
                ("policy_truncated_known", s_policyTampered),
            };
            foreach ((string name, byte[] bytes) in dumps)
            {
                string path = Path.Combine(dumpDir, name + ".zip");
                File.WriteAllBytes(path, bytes);
                Console.WriteLine($"dump={name} path={path} len={bytes.Length} sha256={Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant()}");
            }
            Console.WriteLine($"summary dump={dumps.Length} profile={profile}");
            return;
        }

        Console.WriteLine("--- metadata-only diffs ---");
        Diff("vendor_only", aes256, ae1VendorOnly);
        Diff("ae1_from_ae2_size0", aes256, ae1FromAe2Size0);
        Diff("ae1_cd_only_size0", aes256, ae1CdOnlySize0);
        Diff("ae1_local_only_size0", aes256, ae1LocalOnlySize0);
        Diff("ae1_aes192_size0", aes192, ae1Aes192Size0);
        Diff("ae1_size128", aes256, ae1Size128);
        Diff("ae1_genuine", aes256, ae1Genuine);
        Diff("ae1_genuine_size0_crc0", ae1Genuine, ae1GenuineSize0Crc0);
        Diff("ae2_size0", aes256, ae2Size0);
        Diff("policy_truncated_known", policyUntouched, s_policyTampered);

        bool ae2Fixed = profile != "baseline";     // main + PR #138582 (and the AE-1 repair) cap/reject AE-2 size 0
        bool ae1Repaired = profile == "repair";    // local AE-1 repair additionally uncaps AE-1
        string ae2Size0Expect = ae2Fixed ? "THROW" : "EMPTY_OK";
        string ae1Size0Expect = ae1Repaired ? "THROW" : "EMPTY_OK";

        Console.WriteLine("--- stream reads (same password unless stated) ---");
        Check("ae2_untouched", ReadCase("ae2_untouched", aes256), "SAME");
        Check("ae2_size0", ReadCase("ae2_size0", ae2Size0), ae2Size0Expect);
        Check("ae1_vendor_only", ReadCase("ae1_vendor_only", ae1VendorOnly), "THROW");
        Check("ae1_from_ae2_size0", ReadCase("ae1_from_ae2_size0", ae1FromAe2Size0), ae1Size0Expect);
        Check("ae1_cd_only_size0", ReadCase("ae1_cd_only_size0", ae1CdOnlySize0), ae1Size0Expect);
        Check("ae1_local_only_size0", ReadCase("ae1_local_only_size0", ae1LocalOnlySize0), "THROW");
        Check("ae1_aes192_size0", ReadCase("ae1_aes192_size0", ae1Aes192Size0), ae1Size0Expect);
        Check("ae1_size128_crc0_control", ReadCase("ae1_size128_crc0_control", ae1Size128), "THROW");
        Check("ae1_size1024_crc0_control", ReadCase("ae1_size1024_crc0_control", ae1Size1024), "THROW");
        Check("ae1_trunc1024_known_plaintext", ReadCase("ae1_trunc1024_known_plaintext", ae1Trunc1024Known), ae1Repaired ? "THROW" : "TRUNC_1024");
        Check("ae1_genuine_untouched", ReadCase("ae1_genuine_untouched", ae1Genuine), "SAME");
        Check("ae1_genuine_size0_crc_full_control", ReadCase("ae1_genuine_size0_crc_full_control", ae1GenuineSize0CrcFull), "THROW");
        Check("ae1_genuine_size0_crc0", ReadCase("ae1_genuine_size0_crc0", ae1GenuineSize0Crc0), ae1Size0Expect);
        Check("ae1_aes128_size0", ReadCase("ae1_aes128_size0", ae1Aes128Size0), ae1Size0Expect);
        Check("ae1_aes256_stored_size0", ReadCase("ae1_aes256_stored_size0", ae1StoredSize0), ae1Size0Expect);
        Check("unencrypted_size0_crc_original", ReadCase("unencrypted_size0_crc_original", plainSize0), "THROW");
        Print("ae1_from_ae2_size0_wrong_password", ReadCase("ae1_from_ae2_size0_wrong_password", ae1FromAe2Size0, "wrong-password"));
        Check("ae1_from_ae2_size0_async", ReadAsyncCase("ae1_from_ae2_size0_async", ae1FromAe2Size0).GetAwaiter().GetResult(), ae1Size0Expect);
        Check("ae1_genuine_size0_crc0_async", ReadAsyncCase("ae1_genuine_size0_crc0_async", ae1GenuineSize0Crc0).GetAwaiter().GetResult(), ae1Size0Expect);
        Check("ae2_untouched_async", ReadAsyncCase("ae2_untouched_async", aes256).GetAwaiter().GetResult(), "SAME");

        Console.WriteLine("--- stock ZipFile.ExtractToDirectory (ZipExtractionOptions) ---");
        Check("extract_ae2_untouched", Extract("extract_ae2_untouched", aes256, overwrite: false), "EXTRACT_OK:65536");
        Check("extract_ae1_from_ae2_size0_fresh_dir", Extract("extract_ae1_from_ae2_size0_fresh_dir", ae1FromAe2Size0, overwrite: false), ae1Repaired ? "EXTRACT_THROW" : "EXTRACT_OK:0");
        Check("extract_ae1_cd_only_size0_fresh_dir", Extract("extract_ae1_cd_only_size0_fresh_dir", ae1CdOnlySize0, overwrite: false), ae1Repaired ? "EXTRACT_THROW" : "EXTRACT_OK:0");
        Check("extract_ae1_genuine_size0_fresh_dir", Extract("extract_ae1_genuine_size0_fresh_dir", ae1GenuineSize0Crc0, overwrite: false), ae1Repaired ? "EXTRACT_THROW" : "EXTRACT_OK:0");
        Check("extract_ae2_size0", Extract("extract_ae2_size0", ae2Size0, overwrite: false), ae2Fixed ? "EXTRACT_THROW" : "EXTRACT_OK:0");
        Check("extract_unencrypted_size0", Extract("extract_unencrypted_size0", plainSize0, overwrite: false, encrypted: false), "EXTRACT_THROW");
        Check("extract_ae1_size0_over_existing_default", Extract("extract_ae1_size0_over_existing_default", ae1FromAe2Size0, overwrite: false, preexisting: true), "EXTRACT_THROW");
        Check("extract_ae1_size0_over_existing_overwrite_true", Extract("extract_ae1_size0_over_existing_overwrite_true", ae1FromAe2Size0, overwrite: true, preexisting: true), ae1Repaired ? "EXTRACT_THROW" : "EXTRACT_OK:0");
        Check("extract_ae1_known_prefix_1024", Extract("extract_ae1_known_prefix_1024", ae1Trunc1024Known, overwrite: false), ae1Repaired ? "EXTRACT_THROW" : "EXTRACT_OK:1024");

        Console.WriteLine("--- stock ZipFile.OpenRead + ZipArchiveEntry.ExtractToFile ---");
        Check("extracttofile_ae1_size0_new", ExtractToFile("extracttofile_ae1_size0_new", ae1FromAe2Size0), ae1Repaired ? "EXTRACT_THROW" : "EXTRACT_OK:0");
        Check("extracttofile_ae2_untouched_new", ExtractToFile("extracttofile_ae2_untouched_new", aes256), "EXTRACT_OK:65536");

        RunPolicyChecks();
        RunZeroFileControls();

        Console.WriteLine($"summary profile={profile} checks={s_checked} fail={s_failed}");
        Console.WriteLine("--- done ---");
        Environment.ExitCode = s_failed == 0 ? 0 : 1;
    }

    static byte[] BuildArchive(ZipEncryptionMethod enc, CompressionLevel level)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            ZipArchiveEntry e = enc == ZipEncryptionMethod.None
                ? zip.CreateEntry("data.bin", level)
                : zip.CreateEntry("data.bin", level, Password, enc);
            using Stream s = enc == ZipEncryptionMethod.None ? e.Open() : e.Open(Password);
            s.Write(s_plaintext);
        }
        return ms.ToArray();
    }

    static byte[] BuildContentArchive(string name, byte[] content, ZipEncryptionMethod enc, CompressionLevel level)
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            ZipArchiveEntry e = zip.CreateEntry(name, level, Password, enc);
            using Stream s = e.Open(Password);
            s.Write(content);
        }
        return ms.ToArray();
    }

    static byte[] SetSize(byte[] zip, uint value)
    {
        byte[] b = (byte[])zip.Clone();
        int lh = FindLocal(b);
        int cd = CentralDirectory(b);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(lh + 22), value);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(cd + 24), value);
        return b;
    }

    static byte[] SetCentralSize(byte[] zip, uint value)
    {
        byte[] b = (byte[])zip.Clone();
        int cd = CentralDirectory(b);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(cd + 24), value);
        return b;
    }

    static byte[] SetLocalSize(byte[] zip, uint value)
    {
        byte[] b = (byte[])zip.Clone();
        int lh = FindLocal(b);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(lh + 22), value);
        return b;
    }

    static byte[] SetCrc(byte[] zip, uint newValue)
    {
        byte[] b = (byte[])zip.Clone();
        int lh = FindLocal(b);
        int cd = CentralDirectory(b);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(lh + 14), newValue);
        BinaryPrimitives.WriteUInt32LittleEndian(b.AsSpan(cd + 16), newValue);
        return b;
    }

    static byte[] SetVendor(byte[] zip, ushort version)
    {
        byte[] b = (byte[])zip.Clone();
        int cd = CentralDirectory(b);
        int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(cd + 28));
        int extraLen = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(cd + 30));
        int pos = cd + 46 + nameLen;
        int end = pos + extraLen;
        while (pos + 4 <= end)
        {
            ushort tag = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(pos));
            ushort size = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(pos + 2));
            if (tag == 0x9901)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(b.AsSpan(pos + 4), version);
                return b;
            }
            pos += 4 + size;
        }
        throw new InvalidDataException("0x9901 AES extra field not found in central directory");
    }

    // Known-plaintext prefix -> synthetic script security decision.
    // The stock ZipFile.ExtractToDirectory path extracts the truncated script; /bin/sh then
    // decides by exit code. This is a synthetic consumer harness, not a first-party product.
    static void RunPolicyChecks()
    {
        Console.WriteLine("--- known-plaintext prefix -> synthetic script security decision ---");
        if (OperatingSystem.IsWindows())
        {
            Console.WriteLine("policy_skip=windows_no_posix_shell");
            return;
        }

        string dir = Path.Combine(Path.GetTempPath(), "v4e006-policy-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            string fullZip = Path.Combine(dir, "full.zip");
            string truncZip = Path.Combine(dir, "trunc.zip");
            string fullDir = Path.Combine(dir, "full");
            string truncDir = Path.Combine(dir, "trunc");
            Directory.CreateDirectory(fullDir);
            Directory.CreateDirectory(truncDir);
            File.WriteAllBytes(fullZip, BuildContentArchive("policy.sh", s_policyFull, ZipEncryptionMethod.Aes256, CompressionLevel.Optimal));
            File.WriteAllBytes(truncZip, s_policyTampered);

            var options = new ZipExtractionOptions { Password = Password.AsMemory(), OverwriteFiles = false };
            ZipFile.ExtractToDirectory(fullZip, fullDir, options);
            string fullPath = Path.Combine(fullDir, "policy.sh");
            byte[] fullExtracted = File.ReadAllBytes(fullPath);
            Console.WriteLine($"policy_prefix_len={s_policyPrefix.Length} policy_full_len={s_policyFull.Length} full_extracted={fullExtracted.Length}");
            Check("policy_full_extract_is_full_script", fullExtracted.AsSpan().SequenceEqual(s_policyFull) ? "YES" : "NO", "YES");
            (int fullExit, string fullOut, string fullErr) = RunShell(fullPath);
            Console.WriteLine($"policy_full_shell exit={fullExit} stdout={Clean(fullOut)} stderr={Clean(fullErr)}");
            Check("policy_full_shell_exit", fullExit.ToString(), "1");
            Check("policy_full_shell_deny_line", fullOut.Contains("decision=deny") ? "DENY" : "MISSING", "DENY");

            bool truncThrew = false;
            try
            {
                ZipFile.ExtractToDirectory(truncZip, truncDir, options);
            }
            catch (Exception ex)
            {
                truncThrew = true;
                Console.WriteLine($"policy_truncated_extract_error={ex.GetType().Name}: {Clean(ex.Message)}");
            }
            if (s_profile == "repair")
            {
                Check("policy_repair_truncated_extract_rejects", truncThrew ? "THROW" : "NO_THROW", "THROW");
                return;
            }
            if (truncThrew)
            {
                Check("policy_truncated_extract_succeeds", "THROW", "EXTRACT_OK");
                return;
            }

            string truncPath = Path.Combine(truncDir, "policy.sh");
            byte[] truncExtracted = File.ReadAllBytes(truncPath);
            Console.WriteLine($"truncated_extracted={truncExtracted.Length} policy_truncated_bytes_equal_prefix={truncExtracted.AsSpan().SequenceEqual(s_policyPrefix)}");
            Check("policy_truncated_extract_is_known_prefix", truncExtracted.AsSpan().SequenceEqual(s_policyPrefix) ? "YES" : "NO", "YES");
            (int truncExit, string truncOut, string truncErr) = RunShell(truncPath);
            Console.WriteLine($"policy_truncated_shell exit={truncExit} stdout={Clean(truncOut)} stderr={Clean(truncErr)}");
            Check("policy_truncated_shell_exit", truncExit.ToString(), "0");
            Check("policy_truncated_shell_no_deny_line", truncOut.Contains("decision=deny") ? "PRESENT" : "ABSENT", "ABSENT");
            Console.WriteLine("policy_note=metadata-only prefix truncation changes the inert script's exit decision from 1 (deny) to 0 (caller allow); synthetic harness, no first-party product consumer.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"policy_error={ex.GetType().Name}: {Clean(ex.Message)}");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    static (int exit, string stdout, string stderr) RunShell(string scriptPath)
    {
        var psi = new ProcessStartInfo("/bin/sh")
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        psi.ArgumentList.Add(scriptPath);
        psi.Environment["V4E006_APPROVED"] = "no";
        using Process p = Process.Start(psi)!;
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        return (p.ExitCode, stdout, stderr);
    }

    // Stock .NET format-loader controls for a zero-byte file (no encrypted archive involved).
    // Establishes that common stock security-relevant parsers fail closed on an empty file.
    static void RunZeroFileControls()
    {
        Console.WriteLine("--- stock .NET format-loader controls on a zero-byte file ---");
        string dir = Path.Combine(Path.GetTempPath(), "v4e006-zero-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(dir);
            string empty = Path.Combine(dir, "empty.bin");
            File.WriteAllBytes(empty, Array.Empty<byte>());
            try
            {
                using JsonDocument doc = JsonDocument.Parse(File.ReadAllBytes(empty));
                Console.WriteLine("stock_empty_json=ACCEPTED");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"stock_empty_json=REJECT {ex.GetType().Name}");
            }
            try
            {
                X509Certificate2 cert = X509CertificateLoader.LoadCertificate(File.ReadAllBytes(empty));
                Console.WriteLine($"stock_empty_x509=ACCEPTED subject={cert.Subject}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"stock_empty_x509=REJECT {ex.GetType().Name}");
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"zero_control_error={ex.GetType().Name}: {Clean(ex.Message)}");
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    static void Dump(string label, byte[] zip)
    {
        int lh = FindLocal(zip);
        int cd = CentralDirectory(zip);
        int method = BinaryPrimitives.ReadUInt16LittleEndian(zip.AsSpan(lh + 8));
        int cdMethod = BinaryPrimitives.ReadUInt16LittleEndian(zip.AsSpan(cd + 10));
        uint lsize = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(lh + 22));
        uint lcrc = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(lh + 14));
        uint csize = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(cd + 24));
        uint ccrc = BinaryPrimitives.ReadUInt32LittleEndian(zip.AsSpan(cd + 16));
        (int vendor, int strength, int inner) = AesField(zip, cd);
        Console.WriteLine($"archive={label} len={zip.Length} local_method={method} central_method={cdMethod} local_size={lsize} central_size={csize} local_crc={lcrc:x8} central_crc={ccrc:x8} aes_vendor={vendor} aes_strength={strength} aes_inner_method={inner}");
    }

    static (int vendor, int strength, int inner) AesField(byte[] b, int cd)
    {
        int nameLen = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(cd + 28));
        int extraLen = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(cd + 30));
        int pos = cd + 46 + nameLen;
        int end = pos + extraLen;
        while (pos + 4 <= end)
        {
            ushort tag = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(pos));
            ushort size = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(pos + 2));
            if (tag == 0x9901)
            {
                int vendor = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(pos + 4));
                int strength = b[pos + 8];
                int inner = BinaryPrimitives.ReadUInt16LittleEndian(b.AsSpan(pos + 9));
                return (vendor, strength, inner);
            }
            pos += 4 + size;
        }
        return (-1, -1, -1);
    }

    static void Diff(string label, byte[] a, byte[] b)
    {
        var offs = new List<int>();
        int n = Math.Min(a.Length, b.Length);
        for (int i = 0; i < n; i++) if (a[i] != b[i]) offs.Add(i);
        Console.WriteLine($"diff={label} lenA={a.Length} lenB={b.Length} changed={offs.Count} offsets=[{string.Join(",", offs.Take(24))}{(offs.Count > 24 ? ",..." : "")}]");
        if (a.Length != b.Length) Console.WriteLine($"diff={label} LENGTH_CHANGED");
    }

    static string ReadCase(string label, byte[] zip, string password = Password)
    {
        try
        {
            using var src = new MemoryStream(zip);
            using var z = new ZipArchive(src, ZipArchiveMode.Read);
            ZipArchiveEntry e = z.Entries[0];
            long declared = e.Length;
            long compressed = e.CompressedLength;
            using var dst = new MemoryStream();
            using (Stream s = e.Open(password))
            {
                s.CopyTo(dst);
            }
            byte[] got = dst.ToArray();
            string outcome = Describe(got);
            Console.WriteLine($"case={label} declaredLen={declared} compressedLength={compressed} read={got.Length} error=NONE outcome={outcome}");
            return outcome;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"case={label} declaredLen=- read=- error={ex.GetType().Name}: {Clean(ex.Message)}");
            return "THROW";
        }
    }

    static async Task<string> ReadAsyncCase(string label, byte[] zip)
    {
        try
        {
            using var src = new MemoryStream(zip);
            using var z = new ZipArchive(src, ZipArchiveMode.Read);
            ZipArchiveEntry e = z.Entries[0];
            long declared = e.Length;
            using var dst = new MemoryStream();
            using (Stream s = e.Open(Password))
            {
                await s.CopyToAsync(dst);
            }
            byte[] got = dst.ToArray();
            string outcome = Describe(got);
            Console.WriteLine($"case={label} declaredLen={declared} read={got.Length} error=NONE outcome={outcome}");
            return outcome;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"case={label} declaredLen=- read=- error={ex.GetType().Name}: {Clean(ex.Message)}");
            return "THROW";
        }
    }

    static string Describe(byte[] got)
    {
        if (got.Length == s_plaintext.Length && got.AsSpan().SequenceEqual(s_plaintext)) return "SAME";
        if (got.Length == 0) return "EMPTY_OK";
        if (got.Length < s_plaintext.Length && got.AsSpan().SequenceEqual(s_plaintext.AsSpan(0, got.Length)))
            return got.Length == 1024 ? "TRUNC_1024" : $"TRUNC_{got.Length}";
        return $"DIFFERENT({got.Length})";
    }

    static string Extract(string label, byte[] zip, bool overwrite, bool encrypted = true, bool preexisting = false)
    {
        string dir = Path.Combine(Path.GetTempPath(), "v4e006-" + Guid.NewGuid().ToString("N"));
        string archivePath = Path.Combine(dir, "in.zip");
        string outDir = Path.Combine(dir, "out");
        try
        {
            Directory.CreateDirectory(outDir);
            File.WriteAllBytes(archivePath, zip);
            if (preexisting)
            {
                File.WriteAllBytes(Path.Combine(outDir, "data.bin"), new byte[PayloadLen]);
            }
            try
            {
                var options = new ZipExtractionOptions { Password = Password.AsMemory(), OverwriteFiles = overwrite };
                if (encrypted)
                {
                    ZipFile.ExtractToDirectory(archivePath, outDir, options);
                }
                else
                {
                    ZipFile.ExtractToDirectory(archivePath, outDir);
                }
                string file = Path.Combine(outDir, "data.bin");
                long onDisk = File.Exists(file) ? new FileInfo(file).Length : -1;
                Console.WriteLine($"extract={label} overwriteFiles={overwrite} preexisting={preexisting} returned=NORMAL fileBytes={onDisk}");
                return $"EXTRACT_OK:{onDisk}";
            }
            catch (Exception ex)
            {
                string file = Path.Combine(outDir, "data.bin");
                long onDisk = File.Exists(file) ? new FileInfo(file).Length : -1;
                Console.WriteLine($"extract={label} overwriteFiles={overwrite} preexisting={preexisting} returned=THROW error={ex.GetType().Name}: {Clean(ex.Message)} fileBytesAfter={onDisk}");
                return "EXTRACT_THROW";
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    static string ExtractToFile(string label, byte[] zip)
    {
        string dir = Path.Combine(Path.GetTempPath(), "v4e006-" + Guid.NewGuid().ToString("N"));
        string archivePath = Path.Combine(dir, "in.zip");
        string dest = Path.Combine(dir, "data.bin");
        try
        {
            Directory.CreateDirectory(dir);
            File.WriteAllBytes(archivePath, zip);
            try
            {
                using ZipArchive z = ZipFile.OpenRead(archivePath);
                z.Entries[0].ExtractToFile(dest, new ZipExtractionOptions { Password = Password.AsMemory(), OverwriteFiles = false });
                long onDisk = File.Exists(dest) ? new FileInfo(dest).Length : -1;
                Console.WriteLine($"extracttofile={label} returned=NORMAL fileBytes={onDisk}");
                return $"EXTRACT_OK:{onDisk}";
            }
            catch (Exception ex)
            {
                long onDisk = File.Exists(dest) ? new FileInfo(dest).Length : -1;
                Console.WriteLine($"extracttofile={label} returned=THROW error={ex.GetType().Name}: {Clean(ex.Message)} fileBytesAfter={onDisk}");
                return "EXTRACT_THROW";
            }
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    static void Check(string label, string actual, string expected)
    {
        bool ok = actual == expected;
        s_checked++;
        if (!ok) s_failed++;
        Console.WriteLine($"CHECK case={label} expected={expected} actual={actual} verdict={(ok ? "PASS" : "FAIL")}");
    }

    static string s_profile = "baseline";

    static void Print(string label, string outcome)
    {
        Console.WriteLine($"OBSERVE case={label} outcome={outcome}");
    }

    static int FindLocal(byte[] b)
    {
        for (int i = 0; i + 4 <= b.Length; i++)
        {
            if (b[i] == 0x50 && b[i + 1] == 0x4B && b[i + 2] == 0x03 && b[i + 3] == 0x04) return i;
        }
        throw new InvalidDataException("local header not found");
    }

    static int CentralDirectory(byte[] b)
    {
        for (int i = b.Length - 22; i >= 0; i--)
        {
            if (b[i] == 0x50 && b[i + 1] == 0x4B && b[i + 2] == 0x05 && b[i + 3] == 0x06)
                return BinaryPrimitives.ReadInt32LittleEndian(b.AsSpan(i + 16));
        }
        throw new InvalidDataException("EOCD not found");
    }

    static string Clean(string s) => s.Replace('\r', ' ').Replace('\n', ' ');

    static uint Crc32(ReadOnlySpan<byte> data)
    {
        uint crc = 0xFFFFFFFF;
        foreach (byte x in data)
        {
            crc ^= x;
            for (int i = 0; i < 8; i++)
                crc = (crc >> 1) ^ (0xEDB88320u & (uint)(-(int)(crc & 1)));
        }
        return ~crc;
    }
}
