// Inert synthetic proof writer used only by the owner-controlled lab to show
// that a root/SYSTEM scheduled task runs after the portal exits.
var path = args.Length > 0 ? args[0] : @"C:\eop034-r2-proof\out\persist-proof.txt";
var dir = Path.GetDirectoryName(path);
if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
File.WriteAllText(path,
    "EOP034-R2-PERSIST\n" +
    "whoami=" + Environment.UserDomainName + "\\" + Environment.UserName + "\n" +
    "utc=" + DateTime.UtcNow.ToString("o") + "\n");
