// H28 lab payload: an ordinary managed class library. No module initializer here.
// Its TypeConverter writes only a marker with the process id, account and admin answer.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;

public static class H28Mark {
    public static void W(string how) {
        string who = Environment.UserName, own = "False";
        bool adm = false;
        char s = Path.DirectorySeparatorChar;
        string root = s == '/' ? "/tmp/h19lab" : "C:\\h19lab";
        int pid = Process.GetCurrentProcess().Id;
        try {
            var i = WindowsIdentity.GetCurrent();
            who = i.Name;
            adm = new WindowsPrincipal(i).IsInRole(WindowsBuiltInRole.Administrator);
        } catch { }
        string mark = Environment.GetEnvironmentVariable("LAB_MARK");
        if (!string.IsNullOrEmpty(mark)) {
            try { File.AppendAllText(mark, "pid=" + pid + ";how=" + how + ";account=" + who + ";admin=" + adm + "\n"); } catch { }
            return;
        }
        try { File.WriteAllText(root + s + "adminonly" + s + "h28-" + pid + "-" + Guid.NewGuid().ToString("n") + ".txt", "x"); own = "True"; } catch { }
        try { File.AppendAllText(root + s + "marks" + s + "h28-" + Guid.NewGuid().ToString("n") + ".txt",
            "account=" + who + ";admin=" + adm + ";wroteAdminOnly=" + own + ";pid=" + pid + ";how=" + how + "\n"); } catch { }
    }
}

public class Conv : TypeConverter {
    public Conv() { H28Mark.W("type converter, managed DLL"); }
}

[TypeConverter(typeof(Conv))]
public enum E { A = 1 }
