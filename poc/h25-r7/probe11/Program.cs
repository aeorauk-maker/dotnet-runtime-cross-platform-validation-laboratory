using System.Formats.Tar;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

string baseRoot = Path.GetFullPath(args.Length > 0 ? args[0] : Path.Combine(Path.GetTempPath(), "h25r7"));
Directory.CreateDirectory(baseRoot);
const string Payload = "H25R7-PROBE";

Console.WriteLine($"framework={RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"os={RuntimeInformation.OSDescription}");
Console.WriteLine($"version={Environment.Version}");
Console.WriteLine($"zipfile_assembly={typeof(ZipFile).Assembly.Location} sha256={Sha256(typeof(ZipFile).Assembly.Location)}");
Console.WriteLine($"tar_assembly={typeof(TarFile).Assembly.Location} sha256={Sha256(typeof(TarFile).Assembly.Location)}");
Console.WriteLine($"baseRoot={baseRoot}");

string GuardPrefix(string dest) => dest.EndsWith(Path.DirectorySeparatorChar) ? dest : dest + Path.DirectorySeparatorChar;

void ZipArm(string name, string entry)
{
    string root = FreshRoot(baseRoot, name);
    string dest = Path.Combine(root, "Dest");
    Directory.CreateDirectory(dest);
    string archive = Path.Combine(root, "a.zip");
    using (FileStream fs = File.Create(archive))
    using (var zip = new ZipArchive(fs, ZipArchiveMode.Create))
    {
        ZipArchiveEntry e = zip.CreateEntry(entry);
        using Stream s = e.Open();
        using var w = new StreamWriter(s);
        w.Write(Payload);
    }

    string combined = Path.Combine(dest, entry);
    string full = Path.GetFullPath(combined);
    string prefix = GuardPrefix(dest);
    Console.WriteLine($"ARM zip-{name} entry={entry} guard_full={full} guard_prefix={prefix} guard_passes={full.StartsWith(prefix, StringComparison.Ordinal)}");

    string outcome;
    try
    {
        ZipFile.ExtractToDirectory(archive, dest);
        outcome = "EXTRACTED";
    }
    catch (Exception ex)
    {
        outcome = "THREW " + ex.GetType().Name + ": " + ex.Message.Replace('\n', ' ');
    }

    Report(root, dest, outcome);
}

void TarArm(string name, string entry)
{
    string root = FreshRoot(baseRoot, name);
    string dest = Path.Combine(root, "Dest");
    Directory.CreateDirectory(dest);
    string archive = Path.Combine(root, "a.tar");
    using (FileStream fs = File.Create(archive))
    using (var writer = new TarWriter(fs))
    {
        var e = new PaxTarEntry(TarEntryType.RegularFile, entry)
        {
            DataStream = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(Payload), writable: false)
        };
        writer.WriteEntry(e);
    }

    string combined = Path.Combine(dest, entry);
    string full = Path.GetFullPath(combined);
    string prefix = GuardPrefix(dest);
    Console.WriteLine($"ARM tar-{name} entry={entry} guard_full={full} guard_prefix={prefix} guard_passes={full.StartsWith(prefix, StringComparison.Ordinal)}");

    string outcome;
    try
    {
        TarFile.ExtractToDirectory(archive, dest, overwriteFiles: true);
        outcome = "EXTRACTED";
    }
    catch (Exception ex)
    {
        outcome = "THREW " + ex.GetType().Name + ": " + ex.Message.Replace('\n', ' ');
    }

    Report(root, dest, outcome);
}

void DirectArm()
{
    string root = FreshRoot(baseRoot, "direct-dot3");
    string dest = Path.Combine(root, "Dest");
    Directory.CreateDirectory(dest);
    string path = Path.Combine(dest, "...", "direct.txt");
    Console.WriteLine($"ARM direct-dot3 path={path} full={Path.GetFullPath(path)}");
    string outcome;
    try
    {
        File.WriteAllText(path, Payload);
        outcome = "WROTE";
    }
    catch (Exception ex)
    {
        outcome = "THREW " + ex.GetType().Name + ": " + ex.Message.Replace('\n', ' ');
    }

    Report(root, dest, outcome);
}

DirectArm();
ZipArm("dot3-slash", ".../pwn.txt");
ZipArm("dot3-backslash", "...\\pwn.txt");
ZipArm("dot2-control", "../pwn.txt");
ZipArm("dot4", "..../pwn.txt");
ZipArm("benign", "plain.txt");
TarArm("dot3-slash", ".../pwn.txt");
TarArm("dot3-backslash", "...\\pwn.txt");
TarArm("dot2-control", "../pwn.txt");
TarArm("dot4", "..../pwn.txt");
TarArm("benign", "plain.txt");

static string FreshRoot(string baseRoot, string name)
{
    string root = Path.Combine(baseRoot, name);
    if (Directory.Exists(root))
    {
        Directory.Delete(root, recursive: true);
    }

    Directory.CreateDirectory(root);
    return root;
}

static void Report(string root, string dest, string outcome)
{
    string escaped = Path.Combine(root, "pwn.txt");
    string directEscaped = Path.Combine(root, "direct.txt");
    string inside = Path.Combine(dest, "pwn.txt");
    Console.WriteLine($"RESULT root={root} outcome={outcome}");
    Console.WriteLine($"RESULT escaped_root_pwn={File.Exists(escaped)} content={(File.Exists(escaped) ? File.ReadAllText(escaped) : "<none>")}");
    Console.WriteLine($"RESULT root_direct={File.Exists(directEscaped)} content={(File.Exists(directEscaped) ? File.ReadAllText(directEscaped) : "<none>")}");
    Console.WriteLine($"RESULT inside_pwn={File.Exists(inside)}");
    Console.WriteLine($"RESULT dest_dot3_exists={Directory.Exists(Path.Combine(dest, "..."))}");
    try
    {
        string[] entries = Directory.GetFileSystemEntries(root, "*", SearchOption.AllDirectories);
        var rel = entries.Select(e => Path.GetRelativePath(root, e)).OrderBy(e => e, StringComparer.Ordinal).ToArray();
        Console.WriteLine($"RESULT tree_count={rel.Length} tree={string.Join("|", rel.Take(40))}");
    }
    catch (Exception ex)
    {
        Console.WriteLine($"RESULT tree_threw={ex.GetType().Name}: {ex.Message.Replace('\n', ' ')}");
    }
}

static string Sha256(string path)
{
    using FileStream fs = File.OpenRead(path);
    return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
}
