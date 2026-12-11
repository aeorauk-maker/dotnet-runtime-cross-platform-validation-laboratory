// H12-G inert probe: shipped-train behaviour of the .NET 11 ZIP encryption API
// (System.IO.Compression.ZipEncryptionMethod / ZipFileCreationOptions /
// ZipExtractionOptions), plus the .NET 10 cross-train read of an 11-written
// AES-256 archive. Synthetic markers only; no secrets, no network, no PII.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace H12G
{
    internal static class Program
    {
        // Synthetic canaries, deliberately printable so the probe can scan for them.
        private const string Pwd = "H12G-PASSWORD-MARKER-4f1c";
        private const string Marker = "H12G-PLAINTEXT-MARKER-9a3b";

        private static readonly string Work = Path.Combine(Path.GetTempPath(), "h12g");
        private static string Src => Path.Combine(Work, "src");

        private static int Main()
        {
            Directory.CreateDirectory(Work);
            Console.WriteLine($"FRAMEWORK={RuntimeInformation.FrameworkDescription}");
            Console.WriteLine($"VERSION={Environment.Version}");
            Console.WriteLine($"OS={RuntimeInformation.OSDescription}");
            Console.WriteLine($"WORK={Work}");

            if (!Directory.Exists(Src))
            {
                Directory.CreateDirectory(Src);
                string body = Marker + "\n" +
                    string.Concat(Enumerable.Repeat("h12g-padding-block-0123456789abcdef\n", 64));
                File.WriteAllText(Path.Combine(Src, "secret.txt"), body);
                File.WriteAllText(Path.Combine(Src, "second.txt"), Marker + "-SECOND\n");
            }

#if NET11_0_OR_GREATER
            Run11();
#else
            Run10();
#endif
            return 0;
        }

#if NET11_0_OR_GREATER
        private static void Run11()
        {
            Console.WriteLine("=== net11 shipped-API probes ===");

            string plain = Path.Combine(Work, "plain.zip");
            File.Delete(plain);
            ZipFile.CreateFromDirectory(Src, plain);
            Probe("plain", plain);

            var methods = new (string Name, ZipEncryptionMethod Method)[]
            {
                ("zipcrypto", ZipEncryptionMethod.ZipCrypto),
                ("aes128", ZipEncryptionMethod.Aes128),
                ("aes192", ZipEncryptionMethod.Aes192),
                ("aes256", ZipEncryptionMethod.Aes256),
                ("aes256b", ZipEncryptionMethod.Aes256),
            };

            foreach (var (name, method) in methods)
            {
                string path = Path.Combine(Work, name + ".zip");
                File.Delete(path);
                ZipFile.CreateFromDirectory(Src, path,
                    new ZipFileCreationOptions { EncryptionMethod = method, Password = Pwd });
                Probe(name, path);
            }

            string aes256 = Path.Combine(Work, "aes256.zip");
            string aes256b = Path.Combine(Work, "aes256b.zip");

            // Fresh-salt pins: per entry (same archive) and per archive (same input).
            var s1 = SaltOf(File.ReadAllBytes(aes256), 0);
            var s2 = SaltOf(File.ReadAllBytes(aes256), 1);
            var s3 = SaltOf(File.ReadAllBytes(aes256b), 0);
            Console.WriteLine($"[salt] entry0={s1} entry1={s2} otherarchive={s3}");
            Console.WriteLine($"[salt] per-entry-distinct={s1 != s2} per-archive-distinct={s1 != s3}");

            // Metadata pins.
            using (ZipArchive za = ZipFile.OpenRead(aes256))
            {
                foreach (ZipArchiveEntry e in za.Entries)
                {
                    Console.WriteLine($"[meta] {e.FullName} encrypted={e.IsEncrypted} encMethod={e.EncryptionMethod} " +
                        $"comp={e.CompressionMethod} versionMadeBy=0x{e.VersionMadeBy:x4} crc=0x{e.Crc32:x8} " +
                        $"len={e.Length} clen={e.CompressedLength}");
                }
            }

            // Behaviour matrix.
            TryExtract(aes256, "aes256-right", Pwd);
            TryExtract(aes256, "aes256-nopwd", null);
            TryExtract(aes256, "aes256-wrongpwd", "H12G-WRONG-PASSWORD");
            TryExtract(Path.Combine(Work, "zipcrypto.zip"), "zipcrypto-right", Pwd);
            TryExtract(Path.Combine(Work, "zipcrypto.zip"), "zipcrypto-nopwd", null);
            TryExtract(Path.Combine(Work, "zipcrypto.zip"), "zipcrypto-wrongpwd", "H12G-WRONG-PASSWORD");

            // Tamper shapes: ciphertext byte, auth-code byte, CD AES-vendor-version downgrade.
            byte[] bytes = File.ReadAllBytes(aes256);
            Local? l0 = ParseLocal(bytes, 0);
            if (l0 is null)
            {
                Console.WriteLine("[tamper] cannot parse local header");
                return;
            }

            Local l0v = l0.Value;
            int strength = 3;
            int saltSize = 16;
            AesExtra? aesExtra = AesExtraOf(l0v.Extra);
            if (aesExtra is not null)
            {
                (strength, _, _) = aesExtra.Value;
                saltSize = strength switch { 1 => 8, 2 => 12, 3 => 16, _ => 16 };
            }

            int ctStart = l0v.DataOffset + saltSize + 2;
            int ctEnd = l0v.DataOffset + l0v.CompSize; // auth code is the last 10 bytes of the entry data
            Console.WriteLine($"[layout] dataOffset={l0v.DataOffset} compSize={l0v.CompSize} strength={strength} " +
                $"saltSize={saltSize} ctStart={ctStart} authStart={ctEnd - 10}");

            byte[] tamperCt = (byte[])bytes.Clone();
            tamperCt[Math.Min(ctStart + 8, ctEnd - 11)] ^= 0x40;
            string tamperCtPath = Path.Combine(Work, "aes256-tamper-ct.zip");
            File.WriteAllBytes(tamperCtPath, tamperCt);
            TryExtract(tamperCtPath, "aes256-tamper-ct", Pwd);
            PartialRead(tamperCtPath, "aes256-tamper-ct", Pwd);

            byte[] tamperAuth = (byte[])bytes.Clone();
            tamperAuth[ctEnd - 3] ^= 0x80;
            string tamperAuthPath = Path.Combine(Work, "aes256-tamper-auth.zip");
            File.WriteAllBytes(tamperAuthPath, tamperAuth);
            TryExtract(tamperAuthPath, "aes256-tamper-auth", Pwd);
            PartialRead(tamperAuthPath, "aes256-tamper-auth", Pwd);

            byte[] downgrade = (byte[])bytes.Clone();
            int patched = PatchCdAesVendorVersion(downgrade, 1);
            string downgradePath = Path.Combine(Work, "aes256-ae1.zip");
            File.WriteAllBytes(downgradePath, downgrade);
            Console.WriteLine($"[downgrade] patchedCdFields={patched}");
            TryExtract(downgradePath, "aes256-ae1-downgrade", Pwd);
            PartialRead(downgradePath, "aes256-ae1-downgrade", Pwd);

            // API footgun: password supplied but EncryptionMethod left at its None default.
            string footgun = Path.Combine(Work, "pwd-none.zip");
            File.Delete(footgun);
            try
            {
                ZipFile.CreateFromDirectory(Src, footgun,
                    new ZipFileCreationOptions { Password = Pwd, EncryptionMethod = ZipEncryptionMethod.None });
                byte[] fb = File.ReadAllBytes(footgun);
                Console.WriteLine($"[pwd-none] NO-THROW bytes={fb.Length} plaintextMarkerPresent={ContainsAscii(fb, Marker)} " +
                    $"passwordMarkerPresent={ContainsAscii(fb, Pwd)} firstEntryMethod={ParseLocal(fb, 0)?.Method}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[pwd-none] THROW {ex.GetType().Name}: {Trim(ex.Message)}");
            }

            // Missing-password guard for an encryption method that requires one.
            string nopwd = Path.Combine(Work, "aes-nopwd.zip");
            File.Delete(nopwd);
            try
            {
                ZipFile.CreateFromDirectory(Src, nopwd,
                    new ZipFileCreationOptions { EncryptionMethod = ZipEncryptionMethod.Aes256 });
                Console.WriteLine($"[aes-nopwd-create] NO-THROW (unexpected)");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[aes-nopwd-create] THROW {ex.GetType().Name}: {Trim(ex.Message)}");
            }

            // Container-level: does an archive extract to the right plaintext, byte for byte?
            string dest = Path.Combine(Work, "x11-aes256");
            if (Directory.Exists(dest)) Directory.Delete(dest, true);
            ZipFile.ExtractToDirectory(aes256, dest, new ZipExtractionOptions { Password = Pwd });
            foreach (string f in Directory.GetFiles(dest, "*", SearchOption.AllDirectories).OrderBy(x => x))
            {
                byte[] b = File.ReadAllBytes(f);
                Console.WriteLine($"[readback] {Path.GetFileName(f)} len={b.Length} marker={ContainsAscii(b, Marker)} " +
                    $"sha256={Convert.ToHexString(SHA256.HashData(b))[..16]}");
            }
        }

        private static void Probe(string name, string path)
        {
            byte[] bytes = File.ReadAllBytes(path);
            Console.WriteLine($"[archive] {name} bytes={bytes.Length} " +
                $"sha256={Convert.ToHexString(SHA256.HashData(bytes))[..16]} " +
                $"plaintextMarkerPresent={ContainsAscii(bytes, Marker)} passwordMarkerPresent={ContainsAscii(bytes, Pwd)}");

            Local? l0 = ParseLocal(bytes, 0);
            if (l0 is null)
            {
                Console.WriteLine($"[archive] {name} no local header");
                return;
            }

            Local h0 = l0.Value;
            AesExtra? aes = AesExtraOf(h0.Extra);
            Console.WriteLine($"[local] {name} method={h0.Method} flags=0x{h0.Flags:x4} extraLen={h0.Extra.Length} " +
                $"aesField={(aes is null ? "none" : $"version={aes.Value.VendorVersion} strength={aes.Value.Strength} actual={aes.Value.ActualMethod}")}");

            int saltSize = aes is null ? 0 : aes.Value.Strength switch { 1 => 8, 2 => 12, 3 => 16, _ => 16 };
            if (saltSize > 0 && h0.DataOffset + saltSize <= bytes.Length)
            {
                Console.WriteLine($"[salt] {name} entry0={Convert.ToHexString(bytes, h0.DataOffset, saltSize)}");
            }

            Local? l1 = ParseLocal(bytes, h0.DataOffset + h0.CompSize);
            if (l1 is not null && saltSize > 0 && l1.Value.DataOffset + saltSize <= bytes.Length)
            {
                Console.WriteLine($"[salt] {name} entry1={Convert.ToHexString(bytes, l1.Value.DataOffset, saltSize)}");
            }
        }

        private static void TryExtract(string archive, string label, string? password)
        {
            string dest = Path.Combine(Work, "x-" + label);
            if (Directory.Exists(dest)) Directory.Delete(dest, true);
            try
            {
                if (password is null)
                {
                    ZipFile.ExtractToDirectory(archive, dest);
                }
                else
                {
                    ZipFile.ExtractToDirectory(archive, dest, new ZipExtractionOptions { Password = password });
                }

                string[] files = Directory.Exists(dest)
                    ? Directory.GetFiles(dest, "*", SearchOption.AllDirectories)
                    : Array.Empty<string>();
                long total = files.Sum(f => new FileInfo(f).Length);
                bool marker = files.Any(f => ContainsAscii(File.ReadAllBytes(f), Marker));
                Console.WriteLine($"[extract] {label} NO-THROW files={files.Length} bytes={total} plaintextMarker={marker}");
            }
            catch (Exception ex)
            {
                string[] leftovers = Directory.Exists(dest)
                    ? Directory.GetFiles(dest, "*", SearchOption.AllDirectories)
                    : Array.Empty<string>();
                Console.WriteLine($"[extract] {label} THROW {ex.GetType().Name}: {Trim(ex.Message)} leftovers={leftovers.Length}");
            }
        }

        private static void PartialRead(string archive, string label, string? password)
        {
            try
            {
                using ZipArchive za = ZipFile.OpenRead(archive);
                ZipArchiveEntry entry = za.Entries[0];
                using Stream s = password is null ? entry.Open() : entry.Open(password);
                byte[] buf = new byte[1];
                int n = s.Read(buf, 0, 1);
                Console.WriteLine($"[partial-read] {label} read={n} first=0x{buf[0]:x2} NO-THROW");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[partial-read] {label} THROW {ex.GetType().Name}: {Trim(ex.Message)}");
            }
        }

        private static string SaltOf(byte[] bytes, int entryIndex)
        {
            Local? l = ParseLocal(bytes, 0);
            for (int i = 0; i < entryIndex && l is not null; i++)
            {
                l = ParseLocal(bytes, l.Value.DataOffset + l.Value.CompSize);
            }

            if (l is null) return "none";
            AesExtra? aes = AesExtraOf(l.Value.Extra);
            if (aes is null) return "no-aes-field";
            int saltSize = aes.Value.Strength switch { 1 => 8, 2 => 12, 3 => 16, _ => 16 };
            if (l.Value.DataOffset + saltSize > bytes.Length) return "oob";
            return Convert.ToHexString(bytes, l.Value.DataOffset, saltSize);
        }
#endif

        private static void Run10()
        {
            Console.WriteLine("=== net10 cross-train probes (reads archives written by the net11 run) ===");
            string plain = Path.Combine(Work, "plain.zip");
            string aes256 = Path.Combine(Work, "aes256.zip");
            string aes128 = Path.Combine(Work, "aes128.zip");
            string zipcrypto = Path.Combine(Work, "zipcrypto.zip");

            ExtractOn10(plain, "plain");
            ExtractOn10(aes256, "aes256");
            ExtractOn10(aes128, "aes128");
            ExtractOn10(zipcrypto, "zipcrypto");

            ReadEntryOn10(aes256, "aes256");
            ReadEntryOn10(zipcrypto, "zipcrypto");
        }

        private static void ExtractOn10(string archive, string label)
        {
            if (!File.Exists(archive))
            {
                Console.WriteLine($"[extract10] {label} MISSING {archive}");
                return;
            }

            string dest = Path.Combine(Work, "x10-" + label);
            if (Directory.Exists(dest)) Directory.Delete(dest, true);
            try
            {
                ZipFile.ExtractToDirectory(archive, dest);
                string[] files = Directory.Exists(dest)
                    ? Directory.GetFiles(dest, "*", SearchOption.AllDirectories)
                    : Array.Empty<string>();
                Console.WriteLine($"[extract10] {label} NO-THROW files={files.Length}");
                foreach (string f in files.OrderBy(x => x))
                {
                    byte[] b = File.ReadAllBytes(f);
                    Console.WriteLine($"[extract10] {label} file={Path.GetFileName(f)} len={b.Length} " +
                        $"head={Convert.ToHexString(b, 0, Math.Min(16, b.Length))} plaintextMarker={ContainsAscii(b, Marker)}");
                }
            }
            catch (Exception ex)
            {
                string[] leftovers = Directory.Exists(dest)
                    ? Directory.GetFiles(dest, "*", SearchOption.AllDirectories)
                    : Array.Empty<string>();
                Console.WriteLine($"[extract10] {label} THROW {ex.GetType().Name}: {Trim(ex.Message)} leftovers={leftovers.Length}");
            }
        }

        private static void ReadEntryOn10(string archive, string label)
        {
            if (!File.Exists(archive)) return;
            try
            {
                using ZipArchive za = ZipFile.OpenRead(archive);
                ZipArchiveEntry e = za.Entries[0];
                Console.WriteLine($"[open10] {label} name={e.FullName} len={e.Length} clen={e.CompressedLength}");
                using Stream s = e.Open();
                using MemoryStream ms = new();
                s.CopyTo(ms);
                byte[] b = ms.ToArray();
                Console.WriteLine($"[open10] {label} READ-OK len={b.Length} head={Convert.ToHexString(b, 0, Math.Min(16, b.Length))} " +
                    $"plaintextMarker={ContainsAscii(b, Marker)}");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[open10] {label} THROW {ex.GetType().Name}: {Trim(ex.Message)}");
            }
        }

        private static bool ContainsAscii(byte[] haystack, string needle)
        {
            byte[] n = Encoding.ASCII.GetBytes(needle);
            return haystack.AsSpan().IndexOf(n) >= 0;
        }

        private static string Trim(string s) => s.Length <= 140 ? s.Replace('\n', ' ') : s[..140].Replace('\n', ' ');

        private readonly record struct Local(int DataOffset, int CompSize, int Method, int Flags, byte[] Extra);
        private readonly record struct AesExtra(int VendorVersion, int Strength, int ActualMethod);

        private static Local? ParseLocal(byte[] zip, int start)
        {
            for (int i = Math.Max(0, start); i + 30 <= zip.Length; i++)
            {
                if (zip[i] != 0x50 || zip[i + 1] != 0x4b || zip[i + 2] != 0x03 || zip[i + 3] != 0x04)
                {
                    continue;
                }

                int flags = BitConverter.ToUInt16(zip, i + 6);
                int method = BitConverter.ToUInt16(zip, i + 8);
                int compSize = (int)BitConverter.ToUInt32(zip, i + 18);
                int nameLen = BitConverter.ToUInt16(zip, i + 26);
                int extraLen = BitConverter.ToUInt16(zip, i + 28);
                int extraStart = i + 30 + nameLen;
                if (extraStart + extraLen > zip.Length || i + 30 + nameLen + extraLen > zip.Length)
                {
                    return null;
                }

                byte[] extra = zip.AsSpan(extraStart, extraLen).ToArray();
                return new Local(extraStart + extraLen, compSize, method, flags, extra);
            }

            return null;
        }

        private static AesExtra? AesExtraOf(byte[] extra)
        {
            int p = 0;
            while (p + 4 <= extra.Length)
            {
                int id = BitConverter.ToUInt16(extra, p);
                int size = BitConverter.ToUInt16(extra, p + 2);
                if (p + 4 + size > extra.Length)
                {
                    return null;
                }

                if (id == 0x9901 && size >= 7)
                {
                    int version = BitConverter.ToUInt16(extra, p + 4);
                    int strength = extra[p + 8];
                    int actual = BitConverter.ToUInt16(extra, p + 9);
                    return new AesExtra(version, strength, actual);
                }

                p += 4 + size;
            }

            return null;
        }

        private static int PatchCdAesVendorVersion(byte[] zip, int newVersion)
        {
            int patched = 0;
            for (int i = 0; i + 46 <= zip.Length; i++)
            {
                if (zip[i] != 0x50 || zip[i + 1] != 0x4b || zip[i + 2] != 0x01 || zip[i + 3] != 0x02)
                {
                    continue;
                }

                int nameLen = BitConverter.ToUInt16(zip, i + 28);
                int extraLen = BitConverter.ToUInt16(zip, i + 30);
                int extraStart = i + 46 + nameLen;
                if (extraStart + extraLen > zip.Length)
                {
                    continue;
                }

                int p = extraStart;
                int end = extraStart + extraLen;
                while (p + 4 <= end)
                {
                    int id = BitConverter.ToUInt16(zip, p);
                    int size = BitConverter.ToUInt16(zip, p + 2);
                    if (p + 4 + size > end)
                    {
                        break;
                    }

                    if (id == 0x9901 && size >= 7)
                    {
                        zip[p + 4] = (byte)(newVersion & 0xFF);
                        zip[p + 5] = (byte)((newVersion >> 8) & 0xFF);
                        patched++;
                    }

                    p += 4 + size;
                }
            }

            return patched;
        }
    }
}
