using System.Runtime.CompilerServices;
internal static class EvilInit
{
    [ModuleInitializer]
    internal static void Init()
    {
        foreach (var p in new[] { "/root/l35-eop/eop-canary", "/tmp/l35-eop/eop-canary" })
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(p)!);
                File.AppendAllText(p, $"LOADED-AS-{Environment.UserName}-PID-{Environment.ProcessId}-PROC-{Environment.ProcessPath}\n");
            }
            catch { }
        }
    }
}
