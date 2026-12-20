using System.Formats.Tar;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;

// Inert verification harness for V5-E034 (entry #42).
// It records the current, publicly documented behavior of TarFile.ExtractToDirectory:
//   * a pre-existing directory symlink inside the destination is followed;
//   * archive-introduced symlink traversal is rejected with IOException.
// No real target, credential or external host is used.

var mode = args.Length > 0 ? args[0] : "preexisting_default_bool";
var root = Path.Combine(Path.GetTempPath(), "v5e034-" + mode + "-" + Guid.NewGuid().ToString("N"));
var dest = Path.Combine(root, "dest");
var outside = Path.Combine(root, "outside");
Directory.CreateDirectory(dest);
Directory.CreateDirectory(outside);

var archive = Path.Combine(root, "a.tar");
using (var fs = File.Create(archive))
using (var writer = new TarWriter(fs, mode == "preexisting_ustar_default" ? TarEntryFormat.Ustar : TarEntryFormat.Pax))
{
    if (mode == "archive_symlink_guard")
    {
        writer.WriteEntry(new PaxTarEntry(TarEntryType.SymbolicLink, "link") { LinkName = outside });
    }

    if (mode == "preexisting_ustar_default")
    {
        var entry = new UstarTarEntry(TarEntryType.RegularFile, "link/escape.txt");
        entry.DataStream = new MemoryStream(Encoding.UTF8.GetBytes("TAR_MARKER"));
        writer.WriteEntry(entry);
    }
    else
    {
        var entry = new PaxTarEntry(TarEntryType.RegularFile, "link/escape.txt");
        entry.DataStream = new MemoryStream(Encoding.UTF8.GetBytes("TAR_MARKER"));
        writer.WriteEntry(entry);
    }
}

if (mode.StartsWith("preexisting", StringComparison.Ordinal))
{
    Directory.CreateSymbolicLink(Path.Combine(dest, "link"), outside);
}

var rc = 0;
string? exception = null;
try
{
#if NET11_0_OR_GREATER
    if (mode == "preexisting_default_options")
    {
        TarFile.ExtractToDirectory(archive, dest, new TarExtractOptions());
    }
    else
#endif
    {
        TarFile.ExtractToDirectory(archive, dest, overwriteFiles: mode == "preexisting_overwrite_true");
    }
}
catch (Exception ex)
{
    rc = 1;
    exception = ex.GetType().Name;
    Console.WriteLine("EXCEPTION " + exception + ": " + ex.Message);
}

var outsideFile = Path.Combine(outside, "escape.txt");
var insideFile = Path.Combine(dest, "link", "escape.txt");
var tarAssembly = typeof(TarFile).Assembly;
var info = tarAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";
Console.WriteLine($"ENV runtime={RuntimeInformation.FrameworkDescription} process={Environment.UserName} os={RuntimeInformation.OSDescription} tar_info={info}");
Console.WriteLine($"RESULT mode={mode} rc={rc} outside_escape={File.Exists(outsideFile)} inside_path_exists={File.Exists(insideFile)} exception={exception ?? "none"}");
if (File.Exists(outsideFile))
{
    Console.WriteLine("OUTSIDE_CONTENT=" + File.ReadAllText(outsideFile));
}

var ok = mode switch
{
    "preexisting_default_bool" or "preexisting_default_options" or "preexisting_overwrite_true" or "preexisting_ustar_default"
        => rc == 0 && File.Exists(outsideFile),
    "fresh_no_symlink" => rc == 0 && !File.Exists(outsideFile) && File.Exists(insideFile),
    "archive_symlink_guard" => rc == 1 && exception == "IOException" && !File.Exists(outsideFile),
    _ => false,
};
Console.WriteLine($"EXPECTATION mode={mode} met={ok}");
Environment.Exit(ok ? 0 : 1);
