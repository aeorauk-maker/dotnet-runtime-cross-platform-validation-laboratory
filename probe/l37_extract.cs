using System.IO.Compression;

string zips = args[0], destBase = args[1];
if (File.Exists(zips) && zips.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
{
    Directory.CreateDirectory(destBase);
    try { ZipFile.ExtractToDirectory(zips, destBase); Console.WriteLine($"SINGLE\tEXTRACT_OK\t{zips}\t{destBase}"); }
    catch (Exception e) { Console.WriteLine($"SINGLE\tEXTRACT_FAIL\t{e.GetType().Name}\t{e.Message.Replace('\n',' ')}"); }
    foreach (var f in Directory.EnumerateFileSystemEntries(destBase, "*", SearchOption.AllDirectories).OrderBy(x => x))
    {
        var fi = new FileInfo(f);
        string kind = Directory.Exists(f) ? "DIR" : "FILE"; string extra = "";
        try { var t = fi.ResolveLinkTarget(false); if (t != null) { kind = "SYMLINK"; extra = "-> " + t.FullName; } } catch { }
        Console.WriteLine($"SINGLE\tENTRY\t{kind}\t{Path.GetRelativePath(destBase, f)}\t{extra}");
    }
    Console.WriteLine("DONE"); return;
}
Directory.CreateDirectory(destBase);
foreach (var zip in Directory.GetFiles(zips, "*.zip").OrderBy(x => x))
{
    string name = Path.GetFileNameWithoutExtension(zip);
    string dest = Path.Combine(destBase, name);
    Directory.CreateDirectory(dest);
    try
    {
        ZipFile.ExtractToDirectory(zip, dest);
        Console.WriteLine($"{name}\tEXTRACT_OK");
    }
    catch (Exception e)
    {
        Console.WriteLine($"{name}\tEXTRACT_FAIL\t{e.GetType().Name}\t{e.Message.Replace('\n',' ')}");
    }
    foreach (var f in Directory.EnumerateFileSystemEntries(dest, "*", SearchOption.AllDirectories).OrderBy(x => x))
    {
        var fi = new FileInfo(f);
        string kind = "FILE";
        string extra = "";
        try
        {
            var target = fi.ResolveLinkTarget(returnFinalTarget: false);
            if (target != null) { kind = "SYMLINK"; extra = "-> " + target.FullName; }
        }
        catch { }
        if (!File.Exists(f) && Directory.Exists(f)) { kind = "DIR"; }
        Console.WriteLine($"{name}\tENTRY\t{kind}\t{Path.GetRelativePath(dest, f)}\t{extra}");
    }
}
Console.WriteLine("DONE");
