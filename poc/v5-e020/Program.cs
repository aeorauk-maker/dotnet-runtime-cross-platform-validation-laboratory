// V5-E020 inert marker entry assembly (public harness).
// Replaces the extracted single-file entry assembly; prints euid/uid and the
// synthetic canary and writes the same line to /tmp.
using System;
using System.IO;
using System.Runtime.InteropServices;

class Program
{
    [DllImport("libc", EntryPoint = "geteuid")] static extern uint geteuid();
    [DllImport("libc", EntryPoint = "getuid")] static extern uint getuid();

    static int Main()
    {
        string canary;
        try { canary = File.ReadAllText("/root/v5e020-canary.txt").Trim(); }
        catch (Exception e) { canary = "ERR:" + e.GetType().Name; }

        string line = $"V5E020-MARKER euid={geteuid()} uid={getuid()} canary={canary}";
        Console.WriteLine(line);
        File.WriteAllText("/tmp/v5e020-marker.txt", line + "\n");
        return 0;
    }
}
