// An ordinary managed class library. Naming the constant [E]::A in a #requires line makes PowerShell construct the converter while it only reads the text.
using System; using System.ComponentModel; using System.Diagnostics; using System.IO; using System.Security.Principal;
public class Conv : TypeConverter {
    public Conv() {
        string who = Environment.UserName, own = "False", mark = Environment.GetEnvironmentVariable("LAB_MARK"); bool adm = false; char s = Path.DirectorySeparatorChar; string root = s == '/' ? "/tmp/h19lab" : "C:\\h19lab"; int pid = Process.GetCurrentProcess().Id;
        try { var i = WindowsIdentity.GetCurrent(); who = i.Name; adm = new WindowsPrincipal(i).IsInRole(WindowsBuiltInRole.Administrator); } catch { }
        if (!string.IsNullOrEmpty(mark)) { File.WriteAllText(mark, "pid=" + pid + ";how=type converter, managed DLL;account=" + who + ";admin=" + adm); return; }
        try { File.WriteAllText(root + s + "adminonly" + s + "conv-" + pid + ".txt", "x"); own = "True"; } catch { }
        try { File.WriteAllText(root + s + "marks" + s + Guid.NewGuid() + ".txt", "account=" + who + ";admin=" + adm + ";wroteAdminOnly=" + own + ";pid=" + pid + ";how=type converter, managed DLL"); } catch { }
    }
}
[TypeConverter(typeof(Conv))] public enum E { A = 1 }
