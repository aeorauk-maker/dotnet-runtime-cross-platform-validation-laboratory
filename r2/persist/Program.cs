// Inert synthetic proof writer used only by the owner-controlled lab to show
// that a root/SYSTEM scheduled task runs after the portal exits.
var path = args.Length > 0 ? args[0] : @"C:\eop034-r2-proof\out\persist-proof.txt";
var dir = Path.GetDirectoryName(path);
if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
string identity;
try { identity = OperatingSystem.IsWindows() ? System.Security.Principal.WindowsIdentity.GetCurrent().Name : Environment.UserDomainName + "\\" + Environment.UserName; }
catch { identity = Environment.UserDomainName + "\\" + Environment.UserName; }
File.WriteAllText(path,
    "EOP034-R2-PERSIST\n" +
    "identity=" + identity + "\n" +
    "whoami=" + Environment.UserDomainName + "\\" + Environment.UserName + "\n" +
    "utc=" + DateTime.UtcNow.ToString("o") + "\n");
