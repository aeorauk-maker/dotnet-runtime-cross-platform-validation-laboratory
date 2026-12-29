using System.Runtime.InteropServices;
using Microsoft.Extensions.FileProviders;

const string Secret = "SYNTHETIC_ABOVE_ROOT_SECRET_EOP_L961_A4D2";
string root = Path.Combine(Path.GetTempPath(), "eop-l961-" + Guid.NewGuid().ToString("N"));
string webroot = Path.Combine(root, "wwwroot");
Directory.CreateDirectory(webroot);
File.WriteAllText(Path.Combine(root, "secret.txt"), Secret);
File.WriteAllText(Path.Combine(webroot, "inside.txt"), "INSIDE_OK");
var provider = new PhysicalFileProvider(webroot);

Console.WriteLine($"RUNTIME={Environment.Version} RID={RuntimeInformation.RuntimeIdentifier} OS={RuntimeInformation.OSDescription}");
Console.WriteLine($"ROOT={root}");
Console.WriteLine($"WEBROOT={webroot}");
Console.WriteLine($"SECRET={Secret}");

var cases = new (string Name, string Subpath)[]
{
    ("exact_dotdot", ".." + Path.DirectorySeparatorChar + "secret.txt"),
    ("dotdot_space", ".. " + Path.DirectorySeparatorChar + "secret.txt"),
    ("dotdot_2spaces", "..  " + Path.DirectorySeparatorChar + "secret.txt"),
    ("dotdot_space_dot", ".. ." + Path.DirectorySeparatorChar + "secret.txt"),
    ("dotdot_dot_space", "... " + Path.DirectorySeparatorChar + "secret.txt"),
    ("dot_space", ". " + Path.DirectorySeparatorChar + "secret.txt"),
    ("inside_control", "inside.txt")
};

foreach (var (name, subpath) in cases)
{
    string combined = Path.Combine(webroot, subpath);
    string full;
    try { full = Path.GetFullPath(combined); } catch (Exception ex) { full = "ERROR:" + ex.GetType().Name; }
    bool rawExists;
    try { rawExists = File.Exists(combined); } catch (Exception) { rawExists = false; }
    var info = provider.GetFileInfo(subpath);
    bool exists = false;
    string content = "";
    try
    {
        exists = info.Exists;
        if (exists)
        {
            using var stream = info.CreateReadStream();
            using var reader = new StreamReader(stream);
            content = reader.ReadToEnd();
        }
    }
    catch (Exception ex)
    {
        content = "ERROR:" + ex.GetType().Name;
    }
    Console.WriteLine($"CASE={name} SUBPATH={subpath.Replace(" ", "<SP>")} FULL={full.Replace(" ", "<SP>")} RAW_EXISTS={rawExists} PROVIDER_EXISTS={exists} CONTENT={content}");
}

try { Directory.Delete(root, recursive: true); } catch { }
