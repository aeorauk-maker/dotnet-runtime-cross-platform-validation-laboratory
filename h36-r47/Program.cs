// H36 R47 inert probe: MemoryCache retry budget + MemoryDistributedCache 200MB default silent-rejection chain.
// Synthetic only: loopback-free, no network, no credentials, no real data. Canary keys are generated in-process.
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

internal static class Program
{
    private const long DefaultLimit = 200L * 1024 * 1024; // 209,715,200 = MemoryDistributedCacheOptions default
    private static readonly byte[] Small = new byte[16];

    private static string Sha256File(string path)
    {
        using FileStream fs = File.OpenRead(path);
        using SHA256 sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
    }

    private static long ParseKb(string line)
    {
        string[] parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 1 && long.TryParse(parts[1], out long v) ? v : -1;
    }

    private static string Mem()
    {
        try
        {
            long rss = -1, hwm = -1;
            foreach (string line in File.ReadLines("/proc/self/status"))
            {
                if (line.StartsWith("VmRSS:")) rss = ParseKb(line);
                else if (line.StartsWith("VmHWM:")) hwm = ParseKb(line);
            }
            return $"rss_mb={rss / 1024} hwm_mb={hwm / 1024}";
        }
        catch
        {
            return "rss_mb=na hwm_mb=na";
        }
    }

    private static void Asm(string label, Assembly asm)
    {
        string loc = asm.Location;
        string sha = loc.Length > 0 && File.Exists(loc) ? Sha256File(loc) : "n/a";
        long bytes = loc.Length > 0 && File.Exists(loc) ? new FileInfo(loc).Length : -1;
        AssemblyName name = asm.GetName();
        Console.WriteLine($"R47_ASM {label} name={name.Name} version={name.Version} mvid={asm.ManifestModule.ModuleVersionId} bytes={bytes} sha256={sha} location={loc}");
    }

    private static string CacheStats(MemoryDistributedCache cache)
    {
        try
        {
            FieldInfo? f = typeof(MemoryDistributedCache).GetField("_memCache", BindingFlags.NonPublic | BindingFlags.Instance);
            if (f?.GetValue(cache) is MemoryCache mc)
            {
                MemoryCacheStatistics? st = mc.GetCurrentStatistics();
                string size = "null";
                if (st is not null && st.CurrentEstimatedSize.HasValue)
                {
                    size = st.CurrentEstimatedSize.Value.ToString();
                }
                return $"stats_entries={st?.CurrentEntryCount} stats_size={size}";
            }
            return "stats=NO_FIELD";
        }
        catch (Exception ex)
        {
            return "stats=ERR_" + ex.GetType().Name;
        }
    }

    private static MemoryDistributedCache NewDistCache(bool unlimited, out long limit)
    {
        var opts = new MemoryDistributedCacheOptions { TrackStatistics = true };
        if (unlimited)
        {
            opts.SizeLimit = null;
        }
        limit = opts.SizeLimit ?? -1;
        return new MemoryDistributedCache(Options.Create(opts));
    }

    private static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "identity";
        try
        {
            switch (mode)
            {
                case "identity":
                    Identity();
                    return 0;
                case "overlimit":
                    Overlimit();
                    return 0;
                case "contend":
                    return Contend(args);
                default:
                    Console.WriteLine("R47_UNKNOWN_MODE " + mode);
                    return 2;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"R47_FATAL mode={mode} {ex.GetType().Name}: {ex.Message}");
            Console.WriteLine(ex.StackTrace);
            return 1;
        }
    }

    private static void Identity()
    {
        Console.WriteLine($"R47_ENV framework={RuntimeInformation.FrameworkDescription} os={RuntimeInformation.OSDescription} arch={RuntimeInformation.OSArchitecture} cores={Environment.ProcessorCount} ptr={IntPtr.Size * 8} {Mem()}");
        Asm("Memory", typeof(MemoryCache).Assembly);
        Asm("MemoryDistributed", typeof(MemoryDistributedCache).Assembly);
        Asm("CachingAbstractions", typeof(DistributedCacheEntryOptions).Assembly);
        Asm("Options", typeof(IOptions<>).Assembly);
        Asm("CoreLib", typeof(object).Assembly);
        var mco = new MemoryCacheOptions();
        var mdco = new MemoryDistributedCacheOptions();
        Console.WriteLine($"R47_OPT MemoryCacheOptions.SizeLimit={(mco.SizeLimit.HasValue ? mco.SizeLimit.Value.ToString() : "null")} TrackStatistics={mco.TrackStatistics}");
        Console.WriteLine($"R47_OPT MemoryDistributedCacheOptions.SizeLimit={(mdco.SizeLimit.HasValue ? mdco.SizeLimit.Value.ToString() : "null")} TrackStatistics={mdco.TrackStatistics} SubclassOfMemoryCacheOptions={typeof(MemoryDistributedCacheOptions).IsSubclassOf(typeof(MemoryCacheOptions))}");
        Console.WriteLine($"R47_DEFAULT_LIMIT_BYTES {DefaultLimit}");
        Console.WriteLine($"R47_SETASYNC_RETURNTYPE {typeof(MemoryDistributedCache).GetMethod("SetAsync")?.ReturnType.Name}");
    }

    private static void Overlimit()
    {
        OverlimitAtLimit();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        OverlimitOverSilent();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        OverlimitSmall();
        OverlimitNoLimit();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        OverlimitDirect();
        GC.Collect();
        GC.WaitForPendingFinalizers();
        GC.Collect();
        OverlimitDirectSmall();
    }

    private static void OverlimitAtLimit()
    {
        MemoryDistributedCache cache = NewDistCache(false, out long limit);
        var atLimit = new byte[DefaultLimit];
        Console.WriteLine($"R47_E1_BEGIN default_200MiB_limit value_bytes={atLimit.Length} limit_bytes={limit}");
        try
        {
            cache.SetAsync("r47-e1-at-limit", atLimit, new DistributedCacheEntryOptions()).GetAwaiter().GetResult();
            Console.WriteLine("R47_E1 set_exception=NONE set_returned=SUCCESS");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"R47_E1 set_exception={ex.GetType().Name}:{ex.Message}");
        }
        byte[]? got = cache.GetAsync("r47-e1-at-limit").GetAwaiter().GetResult();
        Console.WriteLine($"R47_E1 get_is_null={(got is null ? "YES" : "NO")} get_bytes={got?.Length ?? 0} {CacheStats(cache)}");
    }

    private static void OverlimitOverSilent()
    {
        MemoryDistributedCache cache = NewDistCache(false, out long limit);
        var over = new byte[DefaultLimit + 1];
        Console.WriteLine($"R47_E2_BEGIN default_200MiB_limit value_bytes={over.Length} limit_bytes={limit}");
        bool threw = false;
        try
        {
            cache.SetAsync("r47-e2-over", over, new DistributedCacheEntryOptions()).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            threw = true;
            Console.WriteLine($"R47_E2 set_exception={ex.GetType().Name}:{ex.Message}");
        }
        byte[]? got = cache.GetAsync("r47-e2-over").GetAwaiter().GetResult();
        Console.WriteLine($"R47_E2 set_exception={(threw ? "YES" : "NONE")} set_returned=SUCCESS get_is_null={(got is null ? "YES" : "NO")} get_bytes={got?.Length ?? 0} {CacheStats(cache)}");
    }

    private static void OverlimitSmall()
    {
        MemoryDistributedCache cache = NewDistCache(false, out long limit);
        var small = new byte[1024];
        cache.SetAsync("r47-e3-small", small, new DistributedCacheEntryOptions()).GetAwaiter().GetResult();
        byte[]? got = cache.GetAsync("r47-e3-small").GetAwaiter().GetResult();
        Console.WriteLine($"R47_E3 default_200MiB_limit_small_1024B get_is_null={(got is null ? "YES" : "NO")} get_bytes={got?.Length ?? 0} {CacheStats(cache)}");
    }

    private static void OverlimitNoLimit()
    {
        MemoryDistributedCache cache = NewDistCache(true, out long limit);
        var over = new byte[DefaultLimit + 1];
        Console.WriteLine($"R47_E4_BEGIN SizeLimit=null value_bytes={over.Length}");
        cache.SetAsync("r47-e4-over-nolimit", over, new DistributedCacheEntryOptions()).GetAwaiter().GetResult();
        byte[]? got = cache.GetAsync("r47-e4-over-nolimit").GetAwaiter().GetResult();
        Console.WriteLine($"R47_E4 unlimited_200MiB_plus_1 get_is_null={(got is null ? "YES" : "NO")} get_bytes={got?.Length ?? 0} {CacheStats(cache)}");
    }

    private static void OverlimitDirect()
    {
        var opts = new MemoryCacheOptions { SizeLimit = DefaultLimit, TrackStatistics = true };
        using var mc = new MemoryCache(opts);
        long cap = 0;
        var other = new ConcurrentDictionary<string, int>();
        var eo = new MemoryCacheEntryOptions { Size = DefaultLimit + 1 };
        eo.RegisterPostEvictionCallback((k, v, r, s) =>
        {
            if (r == EvictionReason.Capacity) Interlocked.Increment(ref cap);
            else other.AddOrUpdate(r.ToString(), 1, (_, n) => n + 1);
        });
        var over = new byte[DefaultLimit + 1];
        Console.WriteLine($"R47_E5_BEGIN direct_MemoryCache SizeLimit=200MiB value_bytes={over.Length}");
        mc.Set("r47-e5-over-direct", over, eo);
        MemoryCacheStatistics? st = mc.GetCurrentStatistics();
        string otherText = other.IsEmpty ? "none" : string.Join(",", other.Select(kv => kv.Key + "=" + kv.Value));
        string statsSize = st is not null && st.CurrentEstimatedSize.HasValue ? st.CurrentEstimatedSize.Value.ToString() : "null";
        Console.WriteLine($"R47_E5 direct_over_200MiB_plus_1 capacity_callbacks={cap} other_reasons={otherText} stats_entries={st?.CurrentEntryCount} stats_size={statsSize}");
    }

    private static void OverlimitDirectSmall()
    {
        var opts = new MemoryCacheOptions { SizeLimit = DefaultLimit, TrackStatistics = true };
        using var mc = new MemoryCache(opts);
        long cap = 0;
        var eo = new MemoryCacheEntryOptions { Size = 1024 };
        eo.RegisterPostEvictionCallback((k, v, r, s) =>
        {
            if (r == EvictionReason.Capacity) Interlocked.Increment(ref cap);
        });
        mc.Set("r47-e6-small-direct", new byte[1024], eo);
        MemoryCacheStatistics? st = mc.GetCurrentStatistics();
        string statsSize = st is not null && st.CurrentEstimatedSize.HasValue ? st.CurrentEstimatedSize.Value.ToString() : "null";
        Console.WriteLine($"R47_E6 direct_small_1024B capacity_callbacks={cap} stats_entries={st?.CurrentEntryCount} stats_size={statsSize}");
    }

    private static int Contend(string[] args)
    {
        if (args.Length < 5)
        {
            Console.WriteLine("R47_USAGE contend <name> <threads> <perThread> <default|unlimited|direct|direct-unlimited>");
            return 2;
        }
        string name = args[1];
        int threads = int.Parse(args[2]);
        int perThread = int.Parse(args[3]);
        string mode = args[4];
        if (mode == "default" || mode == "unlimited")
        {
            ContendDistributed(name, threads, perThread, mode == "unlimited");
            return 0;
        }
        if (mode == "direct" || mode == "direct-unlimited")
        {
            ContendDirect(name, threads, perThread, mode == "direct-unlimited");
            return 0;
        }
        Console.WriteLine("R47_BAD_MODE " + mode);
        return 2;
    }

    private static void ContendDistributed(string name, int threads, int perThread, bool unlimited)
    {
        MemoryDistributedCache cache = NewDistCache(unlimited, out long limit);
        var dco = new DistributedCacheEntryOptions();
        long total = (long)threads * perThread;
        long setOk = 0, setEx = 0;
        var start = new ManualResetEventSlim(false);
        var workers = new Thread[threads];
        for (int t = 0; t < threads; t++)
        {
            int tt = t;
            workers[t] = new Thread(() =>
            {
                start.Wait();
                for (int i = 0; i < perThread; i++)
                {
                    string key = "r47-" + name + "-" + tt + "-" + i;
                    try
                    {
                        cache.SetAsync(key, Small, dco).GetAwaiter().GetResult();
                        Interlocked.Increment(ref setOk);
                    }
                    catch
                    {
                        Interlocked.Increment(ref setEx);
                    }
                }
            })
            { IsBackground = true, Name = "r47-w" + t };
            workers[t].Start();
        }
        Stopwatch sw = Stopwatch.StartNew();
        start.Set();
        foreach (Thread w in workers)
        {
            w.Join();
        }
        sw.Stop();
        long insertMs = sw.ElapsedMilliseconds;

        int vt = Math.Min(threads, 32);
        long nulls = 0, hits = 0, verifyEx = 0;
        var vstart = new ManualResetEventSlim(false);
        var vworkers = new Thread[vt];
        for (int t = 0; t < vt; t++)
        {
            int tt = t;
            vworkers[t] = new Thread(() =>
            {
                vstart.Wait();
                for (int th = 0; th < threads; th++)
                {
                    for (int i = tt; i < perThread; i += vt)
                    {
                        string key = "r47-" + name + "-" + th + "-" + i;
                        try
                        {
                            byte[]? v = cache.GetAsync(key).GetAwaiter().GetResult();
                            if (v is null)
                            {
                                Interlocked.Increment(ref nulls);
                            }
                            else
                            {
                                Interlocked.Increment(ref hits);
                            }
                        }
                        catch
                        {
                            Interlocked.Increment(ref verifyEx);
                        }
                    }
                }
            })
            { IsBackground = true };
            vworkers[t].Start();
        }
        Stopwatch vsw = Stopwatch.StartNew();
        vstart.Set();
        foreach (Thread w in vworkers)
        {
            w.Join();
        }
        vsw.Stop();

        Console.WriteLine($"R47_CONTEND name={name} layer=distributed threads={threads} per_thread={perThread} total={total} value_bytes={Small.Length} limit_bytes={(unlimited ? "null" : limit.ToString())} expected_fit_bytes={total * (long)Small.Length} inserts_ok={setOk} insert_exceptions={setEx} set_reported_success={setOk} silent_drops_get_null={nulls} verify_hits={hits} verify_exceptions={verifyEx} insert_ms={insertMs} verify_ms={vsw.ElapsedMilliseconds} {CacheStats(cache)} {Mem()}");
    }

    private static void ContendDirect(string name, int threads, int perThread, bool unlimited)
    {
        var opts = new MemoryCacheOptions { TrackStatistics = true };
        if (!unlimited)
        {
            opts.SizeLimit = DefaultLimit;
        }
        using var cache = new MemoryCache(opts);
        long cap = 0;
        var other = new ConcurrentDictionary<string, int>();
        var eo = new MemoryCacheEntryOptions { Size = Small.Length };
        eo.RegisterPostEvictionCallback((k, v, r, s) =>
        {
            if (r == EvictionReason.Capacity) Interlocked.Increment(ref cap);
            else other.AddOrUpdate(r.ToString(), 1, (_, n) => n + 1);
        });
        long total = (long)threads * perThread;
        var start = new ManualResetEventSlim(false);
        var workers = new Thread[threads];
        for (int t = 0; t < threads; t++)
        {
            int tt = t;
            workers[t] = new Thread(() =>
            {
                start.Wait();
                for (int i = 0; i < perThread; i++)
                {
                    string key = "r47-" + name + "-" + tt + "-" + i;
                    cache.Set(key, Small, eo);
                }
            })
            { IsBackground = true, Name = "r47-d" + t };
            workers[t].Start();
        }
        Stopwatch sw = Stopwatch.StartNew();
        start.Set();
        foreach (Thread w in workers)
        {
            w.Join();
        }
        sw.Stop();
        MemoryCacheStatistics? st = cache.GetCurrentStatistics();
        string otherText = other.IsEmpty ? "none" : string.Join(",", other.Select(kv => kv.Key + "=" + kv.Value));
        string statsSize = st is not null && st.CurrentEstimatedSize.HasValue ? st.CurrentEstimatedSize.Value.ToString() : "null";
        Console.WriteLine($"R47_CONTEND name={name} layer=direct threads={threads} per_thread={perThread} total={total} value_bytes={Small.Length} limit_bytes={(unlimited ? "null" : DefaultLimit.ToString())} expected_fit_bytes={total * (long)Small.Length} capacity_rejects={cap} other_reasons={otherText} stats_entries={st?.CurrentEntryCount} stats_size={statsSize} insert_ms={sw.ElapsedMilliseconds} {Mem()}");
    }
}
