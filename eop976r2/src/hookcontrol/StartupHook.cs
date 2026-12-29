using System;
using System.IO;
using System.Reflection;
using System.Security.Principal;
using System.Text;

// Control startup hook (mode=CONTROL).  Loaded by a .NET process only when
// DOTNET_STARTUP_HOOKS names this assembly.  It writes one inert proof line
// and performs no privileged action.
internal class StartupHook
{
    public static void Initialize()
    {
        try
        {
            string identity = "";
            bool isSystem = false;
            try
            {
                identity = WindowsIdentity.GetCurrent().Name;
                isSystem = WindowsIdentity.GetCurrent().IsSystem;
            }
            catch { }
            string location = "";
            try { location = Assembly.GetExecutingAssembly().Location; } catch { }
            string processPath = "";
            try { processPath = Environment.ProcessPath ?? ""; } catch { }
            string outFile = "";
            try { outFile = Environment.GetEnvironmentVariable("EOP976_HOOK_OUT") ?? ""; } catch { }
            if (string.IsNullOrEmpty(outFile)) outFile = @"C:\EOPL976R2\hook-proof.txt";
            string line = "EOP976_HOOK mode=CONTROL utc=" + DateTime.UtcNow.ToString("o")
                + " identity=" + identity
                + " isSystem=" + isSystem
                + " process=" + processPath
                + " assembly=" + location
                + " pid=" + Environment.ProcessId
                + "\n";
            File.AppendAllText(outFile, line, new UTF8Encoding(false));
        }
        catch { }
    }
}
