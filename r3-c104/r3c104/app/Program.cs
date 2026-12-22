// R3-V5-C-104: inotify watch-quota exhaustion probe for the FileSystemWatcher moved-tree leak.
// Runs on a disposable, owner-authorised Aeora Linux runner. Synthetic uid 21003 (mallory).
// Root prepares the harness only; the watched tree is created and moved by mallory.
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

static class Program
{
    const int Mallory = 21003;
    static string build = "";
    static bool rep;
    static readonly string Root = "/tmp/r3c104-quota";
    static readonly List<string> errorSamples = new();
    static int errorCount;
    static int quotaErrorCount;
    static int overflowErrorCount;
    static bool markerSeen;

    static (int code, string output) As(string who, string cmd)
    {
        var i = new ProcessStartInfo(who == "root" ? "/bin/sh" : "setpriv")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = "/"
        };
        if (who != "root")
        {
            foreach (var a in new[] { $"--reuid={Mallory}", $"--regid={Mallory}", "--clear-groups", "/bin/sh" })
                i.ArgumentList.Add(a);
        }
        i.ArgumentList.Add("-c");
        i.ArgumentList.Add(cmd);
        using var p = Process.Start(i)!;
        var outTask = p.StandardOutput.ReadToEndAsync();
        var errTask = p.StandardError.ReadToEndAsync();
        p.WaitForExit();
        return (p.ExitCode, (errTask.Result + outTask.Result).Trim());
    }

    static void Must(string who, string cmd)
    {
        var r = As(who, cmd);
        if (r.code != 0) throw new Exception($"{who}: {cmd}: {r.output}");
    }

    static string Sha256(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    static string Sysctl(string name)
    {
        try { return File.ReadAllText($"/proc/sys/fs/inotify/{name}").Trim(); }
        catch (Exception ex) { return $"ERR({ex.GetType().Name})"; }
    }

    static int CountInotifyWatches()
    {
        int total = 0;
        foreach (string fd in Directory.GetFiles("/proc/self/fd"))
        {
            try
            {
                string? target = new FileInfo(fd).LinkTarget;
                if (target is null || !target.Contains("inotify", StringComparison.Ordinal)) continue;
                int num = int.Parse(Path.GetFileName(fd));
                foreach (string line in File.ReadLines($"/proc/self/fdinfo/{num}"))
                    if (line.StartsWith("inotify wd:", StringComparison.Ordinal)) total++;
            }
            catch { }
        }
        return total;
    }

    static void WriteTreeScript(string script)
    {
        File.WriteAllText(script, """
import os, sys, time
base = sys.argv[1]
a = int(sys.argv[2])
b = int(sys.argv[3])
pace = float(sys.argv[4])
os.makedirs(base, exist_ok=True)
n = 0
for i in range(a):
    ai = os.path.join(base, "a%04d" % i)
    os.mkdir(ai)
    n += 1
    for j in range(b):
        os.mkdir(os.path.join(ai, "b%04d" % j))
        n += 1
    if pace > 0:
        time.sleep(pace)
print("created", n)
""");
    }

    static int Main(string[] args)
    {
        if (args.Length != 2)
        {
            Console.Error.WriteLine("usage: r3c104 <shipped|source|fixed|main> <quota>");
            return 2;
        }
        build = args[0];
        if (args[1] != "quota")
        {
            Console.Error.WriteLine("second argument must be quota");
            return 2;
        }
        rep = build == "fixed";
        if (!File.Exists("/proc/sys/kernel/osrelease")) { Console.Error.WriteLine("Linux required"); return 2; }

        var asm = typeof(FileSystemWatcher).Assembly;
        var ver = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                  ?? asm.GetName().Version?.ToString() ?? "unknown";
        string limitText = Sysctl("max_user_watches");
        if (!int.TryParse(limitText, out int limit)) throw new Exception("cannot read max_user_watches: " + limitText);
        int a = Math.Max(1, (int)(0.88 * limit / 1000));
        const int b = 1000;
        long treeDirs = 1 + a + (long)a * b;
        int blowTarget = Math.Min(85000, Math.Max(1000, limit / 2));
        int blowA = Math.Max(1, (blowTarget - 1) / 1001);
        const int blowB = 1000;
        long blowDirs = 1 + blowA + (long)blowA * blowB;

        string baseDir = $"{Root}/{build}";
        string root = baseDir + "/root";
        string outDir = baseDir + "/out";
        string script = baseDir + "/mktree.py";

        Console.WriteLine($"### quota-build={build} runtime={Environment.Version} framework={RuntimeInformation.FrameworkDescription} fswAssembly={ver}");
        Console.WriteLine($"    fswLocation={asm.Location} fswSha256={(asm.Location.Length > 0 && File.Exists(asm.Location) ? Sha256(asm.Location) : "n/a")}");
        Console.WriteLine($"    os={RuntimeInformation.OSDescription} kernel={File.ReadAllText("/proc/sys/kernel/osrelease").Trim()} max_user_watches={limitText} max_user_instances={Sysctl("max_user_instances")} max_queued_events={Sysctl("max_queued_events")}");
        Console.WriteLine($"    uidMap=mallory:{Mallory} treeDirs={treeDirs} blowDirs={blowDirs} quotaTarget={limit}");

        try
        {
            Must("root", $"rm -rf {baseDir} && mkdir -p {root}/mallory {outDir} && chmod 755 {baseDir} {root} && chown {Mallory}:{Mallory} {root}/mallory {outDir} && chmod 700 {root}/mallory {outDir}");
            WriteTreeScript(script);
            Must("mallory", $"python3 {script} {root}/mallory/leak {a} {b} 0");
            Console.WriteLine($"    prepared: mallory created tree, treeDirs={treeDirs}");

            var evt = new ManualResetEventSlim(false);
            string syncName = "sync-quota";
            using var main = new FileSystemWatcher(root) { IncludeSubdirectories = true };
            main.Created += (_, e) =>
            {
                if (e.Name is not null && e.Name.StartsWith("sync-quota", StringComparison.Ordinal)) evt.Set();
                if (e.Name is not null && e.Name.EndsWith("/PO-quota.approve", StringComparison.Ordinal)) { lock (errorSamples) { markerSeen = true; } }
            };
            main.Error += (_, e) =>
            {
                var ex = e.GetException();
                lock (errorSamples)
                {
                    errorCount++;
                    if (ex is InternalBufferOverflowException) overflowErrorCount++;
                    else if (ex is IOException && ex.Message.Contains("user limit", StringComparison.OrdinalIgnoreCase)) quotaErrorCount++;
                    if (errorSamples.Count < 6)
                        errorSamples.Add(ex.GetType().Name + ": " + ex.Message.Replace('\n', ' '));
                }
            };
            main.EnableRaisingEvents = true;

            int baseline = CountInotifyWatches();
            Console.WriteLine($"    phase=baseline watches={baseline} limit={limit}");
            if (baseline >= limit) throw new Exception($"baseline {baseline} already at/over limit {limit}; tree target mis-sized");

            Must("mallory", $"mv {root}/mallory/leak {outDir}/leak");
            File.WriteAllText(Path.Combine(root, syncName), "");
            if (!evt.Wait(120000)) throw new Exception("sync timeout after move");
            Thread.Sleep(200);
            int afterMove = CountInotifyWatches();
            Console.WriteLine($"    phase=after-move watches={afterMove}");

            evt.Reset();
            Must("mallory", $"python3 {script} {root}/mallory/blowup {blowA} {blowB} 0.2");
            File.WriteAllText(Path.Combine(root, "sync-quota-2"), "");
            if (!evt.Wait(240000)) throw new Exception("sync timeout after blowup");
            Thread.Sleep(500);
            int afterBlow = CountInotifyWatches();
            int errs = Volatile.Read(ref errorCount);
            int qerrs = Volatile.Read(ref quotaErrorCount);
            int oerrs = Volatile.Read(ref overflowErrorCount);
            Console.WriteLine($"    phase=after-blowup watches={afterBlow} errors={errs} quotaErrors={qerrs} overflowErrors={oerrs}");
            lock (errorSamples)
            {
                foreach (string s in errorSamples) Console.WriteLine($"    error-sample: {s}");
            }

            // A fresh directory and file under the watched root after exhaustion: is the service still able to watch?
            markerSeen = false;
            evt.Reset();
            Must("mallory", $"mkdir -p {root}/mallory/newdir && printf 'APPROVE' > {root}/mallory/newdir/PO-quota.approve");
            File.WriteAllText(Path.Combine(root, "sync-quota-3"), "");
            if (!evt.Wait(30000)) throw new Exception("sync timeout after marker");
            Thread.Sleep(300);
            bool marker = markerSeen;
            int afterMarker = CountInotifyWatches();
            Console.WriteLine($"    phase=after-marker watches={afterMarker} markerSeen={marker}");

            main.Dispose();
            Thread.Sleep(300);
            int afterDispose = CountInotifyWatches();
            Console.WriteLine($"    phase=after-dispose watches={afterDispose}");

            bool ok;
            if (rep)
                ok = afterMove <= 20 && afterBlow >= blowDirs * 9 / 10 && qerrs == 0 && marker && afterDispose == 0;
            else
                ok = afterMove > baseline * 8 / 10 && afterBlow >= limit * 99 / 100 && qerrs > 0 && !marker && afterDispose == 0;
            Console.WriteLine($"    result=rep={rep} baseline={baseline} afterMove={afterMove} afterBlow={afterBlow} errors={errs} quotaErrors={qerrs} overflowErrors={oerrs} markerSeen={marker} afterDispose={afterDispose} ok={ok}");
            try { Must("root", $"rm -rf {baseDir}"); } catch { Console.WriteLine("    cleanup=rm-rf-incomplete"); }
            Console.WriteLine(ok ? "quota_ok=true" : "quota_ok=false");
            return ok ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"quota_ok=false error={ex.Message}");
            try { Must("root", $"rm -rf {baseDir}"); } catch { }
            return 1;
        }
    }
}
