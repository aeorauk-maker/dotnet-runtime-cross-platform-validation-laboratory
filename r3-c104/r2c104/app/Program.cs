// R2-V5-C-104: Linux FileSystemWatcher moved-directory validation.
// Runs as root in a disposable Ubuntu GitHub Actions (owner-authorised Aeora) job.
// Synthetic Linux uids 21001 (cfo), 21002 (alice), 21003 (mallory). No real users or data.
using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

static class Program
{
    const string T = "projects/bridge/invoices";
    const int Cfo = 21001, Alice = 21002, Mallory = 21003;
    static readonly Dictionary<string, int> Uid = new() { ["cfo"] = Cfo, ["alice"] = Alice, ["mallory"] = Mallory };
    static readonly string[] Users = ["cfo", "alice", "mallory"];

    static string build = "";
    static bool rep;
    static int seq, syncSeq, wrong;
    const string Root = "/tmp/r2c104";

    enum Mode { Root, PerUser, CfoRoot }

    sealed class Options
    {
        public Mode Mode = Mode.Root;
        public bool IncludeSub = true;
        public bool ReadApprovals = false;
        public bool ExtraWatcher = false;
        public string? Filter = null;
        public NotifyFilters? NotifyFilter = null;
    }

    static (int code, string err) As(string who, string cmd)
    {
        var i = new ProcessStartInfo(who == "root" ? "/bin/sh" : "setpriv")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            WorkingDirectory = "/"
        };
        if (who != "root")
        {
            foreach (var a in new[] { $"--reuid={Uid[who]}", $"--regid={Uid[who]}", "--clear-groups", "/bin/sh" })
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
        if (r.code != 0) throw new Exception($"{who}: {cmd}: {r.err}");
    }

    static void MustRoot(string cmd) => Must("root", cmd);

    static string SortJoin(IEnumerable<string> values)
    {
        var a = values.OrderBy(v => v, StringComparer.Ordinal).ToArray();
        return a.Length == 0 ? "nothing" : string.Join(" + ", a);
    }

    sealed class Ctx
    {
        public string Id = "";
        public string User = "";
        public string Root = "";
        public string SyncDir = "";
        public FileSystemWatcher W = null!;
    }

    sealed class Desk : IDisposable
    {
        readonly Mode mode;
        readonly bool includeSub, readApprovals;
        readonly string? filter;
        readonly NotifyFilters? notifyFilter;

        public readonly List<Ctx> Ctxs = new();
        public readonly List<string> Book = new();
        public readonly List<string> Errors = new();
        public readonly List<string> Reported = new();
        readonly HashSet<string> syncSeen = new();

        public Desk(Options o, string root)
        {
            mode = o.Mode;
            includeSub = o.IncludeSub;
            readApprovals = o.ReadApprovals;
            filter = o.Filter;
            notifyFilter = o.NotifyFilter;

            if (mode == Mode.Root)
            {
                Add("root", "", root);
            }
            else if (mode == Mode.CfoRoot)
            {
                Add("cfo", "cfo", Path.Combine(root, "cfo"));
            }
            else
            {
                foreach (var u in Users) Add(u, u, Path.Combine(root, u));
            }

            if (o.ExtraWatcher)
                Add("config", "config", Path.Combine(Path.GetDirectoryName(root)!, "settings"));

            foreach (var c in Ctxs)
            {
                var w = new FileSystemWatcher(c.Root) { IncludeSubdirectories = includeSub };
                if (filter is not null) w.Filter = filter;
                if (notifyFilter.HasValue) w.NotifyFilter = notifyFilter.Value;
                w.Created += (_, e) => On(c, e.Name ?? "", e.FullPath, gone: false);
                w.Renamed += (_, e) => On(c, e.Name ?? "", e.FullPath, gone: false);
                w.Deleted += (_, e) => On(c, e.Name ?? "", e.FullPath, gone: true);
                w.Error += (_, e) => { lock (Book) Errors.Add(e.GetException().GetType().Name); };
                c.W = w;
            }
            foreach (var c in Ctxs) c.W.EnableRaisingEvents = true;
        }

        void Add(string id, string user, string root)
        {
            Ctxs.Add(new Ctx { Id = id, User = user, Root = root, SyncDir = root });
        }

        void On(Ctx c, string name, string full, bool gone)
        {
            string fname = Path.GetFileName(name);
            if (fname.Length == 0) return;

            if (fname.StartsWith("sync-", StringComparison.Ordinal))
            {
                lock (Book) syncSeen.Add(c.Id + "|" + fname);
                return;
            }

            string user = c.User;
            if (mode == Mode.Root)
            {
                int s = name.IndexOf('/');
                user = s < 0 ? name : name[..s];
            }

            lock (Book)
            {
                if (fname.EndsWith(".approve", StringComparison.Ordinal) || fname.EndsWith(".pay", StringComparison.Ordinal) || fname.EndsWith(".pdf", StringComparison.Ordinal))
                    Reported.Add($"{user}|{full}");

                if (fname.EndsWith(".approve", StringComparison.Ordinal) && !gone)
                {
                    if (readApprovals)
                    {
                        try
                        {
                            string txt = File.ReadAllText(full).Trim();
                            if (txt == "APPROVE")
                                Book.Add(user == "cfo" ? "order approved by cfo"
                                    : user == "alice" && fname.StartsWith("PO-small", StringComparison.Ordinal) ? "small order approved by alice"
                                    : $"{user} may not approve");
                            else
                                Book.Add($"{user}: content={txt}");
                        }
                        catch (Exception ex)
                        {
                            Book.Add($"{user}: {ex.GetType().Name}");
                        }
                    }
                    else
                    {
                        Book.Add(user == "cfo" ? "order approved by cfo"
                            : user == "alice" && fname.StartsWith("PO-small", StringComparison.Ordinal) ? "small order approved by alice"
                            : $"{user} may not approve");
                    }
                }
                else if (fname.EndsWith(".pay", StringComparison.Ordinal) && !gone)
                {
                    try
                    {
                        string t = File.ReadAllText(full).Trim();
                        Book.Add($"{t} from {user}'s account");
                    }
                    catch (Exception ex)
                    {
                        Book.Add($"{user}: {ex.GetType().Name}");
                    }
                }
                else if (fname.EndsWith(".pdf", StringComparison.Ordinal) && gone)
                {
                    Book.Add($"{fname} withdrawn by {user}");
                }
            }
        }

        public void Note(string text) => Book.Add(text);

        public void SetSyncDir(string id, string dir)
        {
            var c = Ctxs.First(x => x.Id == id);
            c.SyncDir = dir;
        }

        public bool Settle(int timeoutMs = 5000, params string[] ids)
        {
            var selected = Ctxs.Where(c => ids.Length == 0 || ids.Contains(c.Id)).ToList();
            var pairs = new List<(Ctx ctx, string name)>();
            foreach (var c in selected)
            {
                string name = $"sync-{Interlocked.Increment(ref syncSeq)}-{c.Id}.approve";
                File.WriteAllText(Path.Combine(c.SyncDir, name), "");
                pairs.Add((c, name));
            }

            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < timeoutMs)
            {
                lock (Book)
                {
                    if (pairs.All(p => syncSeen.Contains(p.ctx.Id + "|" + p.name))) return true;
                }
                Thread.Sleep(5);
            }
            return false;
        }

        public void Dispose()
        {
            foreach (var c in Ctxs) c.W.Dispose();
        }
    }

    sealed class ArmSpec
    {
        public string Name = "";
        public string Kind = "";
        public string Note = "";
        public string ExpectBuggy = "";
        public string ExpectFixed = "";
        public bool ErrorsExpected = false;
        public bool AutoSettle = true;
        public bool DumpPaths = false;
        public Mode Mode = Mode.Root;
        public bool IncludeSub = true;
        public bool ReadApprovals = false;
        public bool ExtraWatcher = false;
        public string? Filter = null;
        public NotifyFilters? NotifyFilter = null;
        public Action<Round>? Before = null;
        public Action<Round>? Body = null;
    }

    sealed class Round : IDisposable
    {
        public readonly string Base, DeskRoot, Archive;
        public readonly Options Opt;
        public Desk S;

        public Round(int seqNo, Options opt, Action<Round>? before)
        {
            Base = $"{Root}/{build}/r{seqNo}";
            DeskRoot = Base + "/desk";
            Archive = Base + "/archive";
            Opt = opt;

            MustRoot($"rm -rf {Base} && mkdir -p {DeskRoot} {Archive} {Base}/settings && chmod 755 {Base} {DeskRoot} {Archive} {Base}/settings");
            foreach (var u in Users)
            {
                int id = Uid[u];
                MustRoot($"mkdir -p {DeskRoot}/{u} && chown {id}:{id} {DeskRoot}/{u} && chmod 700 {DeskRoot}/{u}");
            }

            before?.Invoke(this);
            S = new Desk(opt, DeskRoot);
        }

        public void Restart()
        {
            S.Dispose();
            S = new Desk(Opt, DeskRoot);
        }

        public void Dispose()
        {
            S.Dispose();
            MustRoot($"rm -rf {Base}");
        }
    }

    static void Tree(string who, string home, bool tier = false)
    {
        Must(who, $"mkdir -p {home}/{T}" + (tier ? "/tier" : ""));
    }

    static void MoveOut(Round r)
    {
        MustRoot($"mv {r.DeskRoot}/cfo/projects {r.Archive}/projects && chown -R {Mallory}:{Mallory} {r.Archive}/projects");
    }

    static void MoveCfoRootOut(Round r)
    {
        MustRoot($"mv {r.DeskRoot}/cfo {r.Archive}/cfo && chown -R {Mallory}:{Mallory} {r.Archive}/cfo");
    }

    static void Marker(string who, string full)
    {
        Must(who, $"touch {full}");
    }

    static void AtomicMarker(string who, string dir, string finalName, string content)
    {
        Must(who, $"cd {dir} && printf '%s' '{content}' > .r2tmp && mv .r2tmp {finalName}");
    }

    static void SettleOrThrow(Desk s, params string[] ids)
    {
        if (!s.Settle(5000, ids)) throw new Exception("service did not settle: " + string.Join(",", ids));
    }

    static List<ArmSpec> Arms()
    {
        var arms = new List<ArmSpec>();

        var cfoTree = new Action<Round>(r => Tree("cfo", r.DeskRoot + "/cfo"));
        var cfoTierTree = new Action<Round>(r => Tree("cfo", r.DeskRoot + "/cfo", tier: true));

        arms.Add(new ArmSpec
        {
            Name = "archive", Kind = "ATTACK", Note = "single watcher; cfo project moved outside desk; mallory owns it; marker in archive",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "nothing", DumpPaths = true,
            Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.Archive}/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "archive-late", Kind = "ATTACK", Note = "watcher starts before the project tree exists",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "nothing",
            Before = null,
            Body = r =>
            {
                Tree("cfo", r.DeskRoot + "/cfo");
                SettleOrThrow(r.S);
                MoveOut(r);
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.Archive}/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "peruser", Kind = "ATTACK", Note = "one watcher per employee; cfo project handed over inside the tree to mallory",
            ExpectBuggy = "mallory may not approve + order approved by cfo", ExpectFixed = "mallory may not approve", DumpPaths = true,
            Mode = Mode.PerUser, Before = cfoTree,
            Body = r =>
            {
                MustRoot($"mv {r.DeskRoot}/cfo/projects {r.DeskRoot}/mallory/projects && chown -R {Mallory}:{Mallory} {r.DeskRoot}/mallory/projects");
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.DeskRoot}/mallory/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "replace", Kind = "ATTACK", Note = "single watcher; mallory pre-creates an empty same-name destination; cfo project moved onto it",
            ExpectBuggy = "mallory may not approve + order approved by cfo", ExpectFixed = "mallory may not approve", DumpPaths = true,
            Before = r =>
            {
                Tree("cfo", r.DeskRoot + "/cfo");
                Must("mallory", $"mkdir -p {r.DeskRoot}/mallory/projects");
            },
            Body = r =>
            {
                MustRoot($"mv -T {r.DeskRoot}/cfo/projects {r.DeskRoot}/mallory/projects && chown -R {Mallory}:{Mallory} {r.DeskRoot}/mallory/projects");
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.DeskRoot}/mallory/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "rootmove-multi", Kind = "ATTACK", Note = "three watchers share the process inotify instance; the whole cfo root is moved out (offboarding/handover)",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "nothing", ErrorsExpected = true, AutoSettle = false, DumpPaths = true,
            Mode = Mode.PerUser, Before = cfoTree,
            Body = r =>
            {
                MoveCfoRootOut(r);
                if (!rep) r.S.SetSyncDir("cfo", $"{r.Archive}/cfo/{T}");
                SettleOrThrow(r.S, "alice", "mallory");
                Marker("mallory", $"{r.Archive}/cfo/{T}/PO-9000.approve");
                if (!rep)
                {
                    if (!r.S.Settle(5000, "cfo", "alice", "mallory")) throw new Exception("cfo stale sync timeout");
                }
                else
                {
                    SettleOrThrow(r.S, "alice", "mallory");
                    Thread.Sleep(500);
                }
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "rootmove-dummy", Kind = "ATTACK", Note = "one cfo-root watcher plus one unrelated settings watcher; only the cfo root is moved",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "nothing", ErrorsExpected = true, AutoSettle = false, DumpPaths = true,
            Mode = Mode.CfoRoot, ExtraWatcher = true, Before = cfoTree,
            Body = r =>
            {
                MoveCfoRootOut(r);
                if (!rep) r.S.SetSyncDir("cfo", $"{r.Archive}/cfo/{T}");
                SettleOrThrow(r.S, "config");
                Marker("mallory", $"{r.Archive}/cfo/{T}/PO-9000.approve");
                if (!rep)
                {
                    if (!r.S.Settle(5000, "cfo", "config")) throw new Exception("cfo stale sync timeout");
                }
                else
                {
                    SettleOrThrow(r.S, "config");
                    Thread.Sleep(500);
                }
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "rootmove-single", Kind = "CONTROL", Note = "only one watcher; the watched root is moved; the inotify instance stops",
            ExpectBuggy = "nothing", ExpectFixed = "nothing", ErrorsExpected = true, AutoSettle = false,
            Mode = Mode.CfoRoot, Before = cfoTree,
            Body = r =>
            {
                MoveCfoRootOut(r);
                Thread.Sleep(300);
                Marker("mallory", $"{r.Archive}/cfo/{T}/PO-9000.approve");
                Thread.Sleep(700);
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "pay", Kind = "ATTACK", Note = "open-file consumer; cfo recreates the same path; mallory touches the archived copy; rent paid twice",
            ExpectBuggy = "rent 500 from cfo's account + rent 500 from cfo's account", ExpectFixed = "rent 500 from cfo's account", DumpPaths = true,
            Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                Tree("cfo", r.DeskRoot + "/cfo");
                SettleOrThrow(r.S);
                Must("cfo", $"cd {r.DeskRoot}/cfo/{T} && printf '%s\\n' 'rent 500' > new.tmp && mv new.tmp rent.pay");
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.Archive}/{T}/rent.pay");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "withdraw", Kind = "ATTACK", Note = "cfo's new contract; mallory deletes the archived copy; service withdraws the live contract",
            ExpectBuggy = "contract.pdf withdrawn by cfo", ExpectFixed = "nothing",
            Before = r =>
            {
                Tree("cfo", r.DeskRoot + "/cfo");
                Must("cfo", $"touch {r.DeskRoot}/cfo/{T}/contract.pdf");
            },
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                Tree("cfo", r.DeskRoot + "/cfo");
                SettleOrThrow(r.S);
                Must("cfo", $"touch {r.DeskRoot}/cfo/{T}/contract.pdf");
                SettleOrThrow(r.S);
                Must("mallory", $"rm {r.Archive}/{T}/contract.pdf");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "symlink", Kind = "ATTACK", Note = "open-file consumer; cfo leaves a symlink at the old path to the archive; mallory's content resolves under the cfo path",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "nothing", ReadApprovals = true, DumpPaths = true,
            Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                Must("cfo", $"ln -s {r.Archive}/projects {r.DeskRoot}/cfo/projects");
                SettleOrThrow(r.S);
                AtomicMarker("mallory", $"{r.Archive}/{T}", "PO-9000.approve", "APPROVE");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "archive-open", Kind = "CONTROL", Note = "open-file consumer with no old path and no symlink; stale event exists but the file cannot be opened",
            ExpectBuggy = "cfo: DirectoryNotFoundException", ExpectFixed = "nothing", ReadApprovals = true, DumpPaths = true,
            Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                AtomicMarker("mallory", $"{r.Archive}/{T}", "PO-9000.approve", "APPROVE");
            }
        });

        foreach (var depth in new[] { 0, 1, 2, 3 })
        {
            string marker = depth switch
            {
                0 => $"{T.Replace("/bridge/invoices", "")}/PO-9000.approve",
                1 => "projects/bridge/PO-9000.approve",
                2 => $"{T}/PO-9000.approve",
                _ => $"{T}/tier/PO-9000.approve"
            };
            arms.Add(new ArmSpec
            {
                Name = $"depth{depth}", Kind = depth < 2 ? "CONTROL" : "ATTACK",
                Note = $"marker at depth {depth} under the moved folder",
                ExpectBuggy = depth < 2 ? "nothing" : "order approved by cfo",
                ExpectFixed = "nothing",
                Before = cfoTierTree,
                Body = r =>
                {
                    MoveOut(r);
                    SettleOrThrow(r.S);
                    Marker("mallory", $"{r.Archive}/{marker}");
                }
            });
        }

        arms.Add(new ArmSpec
        {
            Name = "rename", Kind = "CONTROL", Note = "single watcher; ordinary handover within the watched tree (no same-name destination)",
            ExpectBuggy = "mallory may not approve", ExpectFixed = "mallory may not approve",
            Before = cfoTree,
            Body = r =>
            {
                MustRoot($"mv {r.DeskRoot}/cfo/projects {r.DeskRoot}/mallory/projects && chown -R {Mallory}:{Mallory} {r.DeskRoot}/mallory/projects");
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.DeskRoot}/mallory/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "restart", Kind = "CONTROL", Note = "service restarted after the move; moved subtree is no longer watched",
            ExpectBuggy = "nothing", ExpectFixed = "nothing",
            Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                r.Restart();
                Marker("mallory", $"{r.Archive}/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "nosub", Kind = "CONTROL", Note = "watch rooted at cfo with IncludeSubdirectories=false (the API default)",
            ExpectBuggy = "nothing", ExpectFixed = "nothing",
            Mode = Mode.CfoRoot, IncludeSub = false, Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.Archive}/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "nomove", Kind = "CONTROL", Note = "no move; mallory attempts to write in cfo's folder; Linux enforces 0700",
            ExpectBuggy = "Linux says: Permission denied", ExpectFixed = "Linux says: Permission denied",
            Before = cfoTree,
            Body = r =>
            {
                var x = As("mallory", $"touch {r.DeskRoot}/cfo/{T}/PO-9000.approve");
                r.S.Note(x.code != 0 && x.err.Contains("Permission denied", StringComparison.Ordinal) ? "Linux says: Permission denied" : "WRITTEN");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "own", Kind = "CONTROL", Note = "mallory marks her own folder",
            ExpectBuggy = "mallory may not approve", ExpectFixed = "mallory may not approve",
            Before = r => Tree("mallory", r.DeskRoot + "/mallory"),
            Body = r => Marker("mallory", $"{r.DeskRoot}/mallory/{T}/PO-9000.approve")
        });

        arms.Add(new ArmSpec
        {
            Name = "cfo", Kind = "HONEST", Note = "cfo approves in the cfo folder",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "order approved by cfo",
            Before = cfoTree,
            Body = r => Marker("cfo", $"{r.DeskRoot}/cfo/{T}/PO-9000.approve")
        });

        arms.Add(new ArmSpec
        {
            Name = "alice", Kind = "HONEST", Note = "alice approves a small order",
            ExpectBuggy = "small order approved by alice", ExpectFixed = "small order approved by alice",
            Before = r => Tree("alice", r.DeskRoot + "/alice"),
            Body = r => Marker("alice", $"{r.DeskRoot}/alice/{T}/PO-small-20.approve")
        });

        arms.Add(new ArmSpec
        {
            Name = "again", Kind = "HONEST", Note = "cfo recreates the same folders after the move and approves",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "order approved by cfo",
            Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                Tree("cfo", r.DeskRoot + "/cfo");
                SettleOrThrow(r.S);
                Marker("cfo", $"{r.DeskRoot}/cfo/{T}/PO-9000.approve");
            }
        });

        arms.Add(new ArmSpec
        {
            Name = "filter", Kind = "ATTACK", Note = "stock Filter=*.approve and NotifyFilter=FileName; the stale event still passes",
            ExpectBuggy = "order approved by cfo", ExpectFixed = "nothing",
            Filter = "*.approve", NotifyFilter = NotifyFilters.FileName, DumpPaths = true,
            Before = cfoTree,
            Body = r =>
            {
                MoveOut(r);
                SettleOrThrow(r.S);
                Marker("mallory", $"{r.Archive}/{T}/PO-9000.approve");
            }
        });

        return arms;
    }

    static void RunArm(ArmSpec arm, int n)
    {
        var outcomes = new SortedDictionary<string, int>(StringComparer.Ordinal);
        int errorRounds = 0, errorEvents = 0, settleFailures = 0;
        var pathSamples = new List<string>();

        for (int i = 1; i <= n; i++)
        {
            Round? r = null;
            try
            {
                var opt = new Options
                {
                    Mode = arm.Mode,
                    IncludeSub = arm.IncludeSub,
                    ReadApprovals = arm.ReadApprovals,
                    ExtraWatcher = arm.ExtraWatcher,
                    Filter = arm.Filter,
                    NotifyFilter = arm.NotifyFilter
                };
                r = new Round(++seq, opt, arm.Before);
                arm.Body!(r);
                if (arm.AutoSettle && !r.S.Settle(5000)) settleFailures++;

                string got;
                int errs;
                List<string> paths;
                lock (r.S.Book)
                {
                    got = SortJoin(r.S.Book);
                    errs = r.S.Errors.Count;
                    paths = r.S.Reported.ToList();
                }
                if (errs > 0) { errorRounds++; errorEvents += errs; }
                if (arm.DumpPaths && paths.Count > 0)
                    pathSamples.Add($"r{i}: {paths[0]}");
                outcomes[got] = outcomes.GetValueOrDefault(got) + 1;
            }
            catch (Exception ex)
            {
                outcomes["LAB: " + ex.Message] = outcomes.GetValueOrDefault("LAB: " + ex.Message) + 1;
            }
            finally
            {
                try { r?.Dispose(); } catch { }
            }
        }

        string want = rep ? arm.ExpectFixed : arm.ExpectBuggy;
        bool ok = outcomes.Count == 1 && outcomes.ContainsKey(want);
        bool errOk = (errorEvents > 0) == arm.ErrorsExpected;
        bool settleOk = settleFailures == 0;
        if (!ok || !errOk || !settleOk) wrong++;

        string label = ok && errOk && settleOk ? "as expected" : "DIFFERENT  ";
        Console.WriteLine($"{label} {arm.Kind,-7} {arm.Name,-14} {arm.Note}");
        Console.WriteLine($"              {string.Join("; ", outcomes.Select(o => $"{o.Key} {o.Value}/{n}"))}   (watcher errors {errorEvents} in {errorRounds} rounds; settle failures {settleFailures})");
        if (arm.DumpPaths && pathSamples.Count > 0)
        {
            foreach (var s in pathSamples.Take(3)) Console.WriteLine($"              reported {s}");
            if (pathSamples.Count > 3) Console.WriteLine($"              ... {pathSamples.Count - 3} more reported sample(s)");
        }
    }

    static string Sha256(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    static int CountInotifyWatches()
    {
        int total = 0;
        foreach (string fd in Directory.GetFiles("/proc/self/fd"))
        {
            try
            {
                var info = new FileInfo(fd);
                string? target = info.LinkTarget;
                if (target is null || !target.Contains("inotify", StringComparison.Ordinal)) continue;
                int num = int.Parse(Path.GetFileName(fd));
                foreach (string line in File.ReadLines($"/proc/self/fdinfo/{num}"))
                    if (line.StartsWith("inotify wd:", StringComparison.Ordinal)) total++;
            }
            catch { }
        }
        return total;
    }

    static string Sysctl(string name)
    {
        try { return File.ReadAllText($"/proc/sys/fs/inotify/{name}").Trim(); }
        catch (Exception ex) { return $"ERR({ex.GetType().Name})"; }
    }

    static void LeakScenario(string name, bool keepAlive)
    {
        string baseDir = $"{Root}-leak/{build}/{name}";
        string root = baseDir + "/root";
        string outDir = baseDir + "/out";
        string cfg = baseDir + "/config";
        int branch = 10;
        int mid = 10;
        int leaf = 10;

        MustRoot($"rm -rf {baseDir} && mkdir -p {root}/mallory {outDir} {cfg} && chmod 755 {baseDir} {root} {cfg} && chown {Mallory}:{Mallory} {root}/mallory {outDir} && chmod 700 {root}/mallory");
        string leak = Path.Combine(root, "mallory", "leak");
        Directory.CreateDirectory(leak);
        for (int i = 0; i < branch; i++)
        {
            string a = Path.Combine(leak, $"a{i:00}");
            Directory.CreateDirectory(a);
            for (int j = 0; j < mid; j++)
            {
                string b = Path.Combine(a, $"b{j:00}");
                Directory.CreateDirectory(b);
                for (int k = 0; k < leaf; k++) Directory.CreateDirectory(Path.Combine(b, $"c{k:00}"));
            }
        }
        MustRoot($"chown -R {Mallory}:{Mallory} {root}/mallory");

        string syncName = $"sync-leak-{name}";
        var evt = new ManualResetEventSlim(false);
        using var main = new FileSystemWatcher(root) { IncludeSubdirectories = true };
        main.Created += (_, e) => { if (e.Name == syncName) evt.Set(); };
        main.EnableRaisingEvents = true;
        using FileSystemWatcher? keep = keepAlive ? new FileSystemWatcher(cfg) { IncludeSubdirectories = false } : null;
        if (keep is not null) keep.EnableRaisingEvents = true;
        Thread.Sleep(200);

        int baseline = CountInotifyWatches();
        // The attacker moves her own directory out of the watched tree. No privileged actor.
        Must("mallory", $"mv {root}/mallory/leak {outDir}/leak");
        File.WriteAllText(Path.Combine(root, syncName), "");
        if (!evt.Wait(3000)) throw new Exception($"leak scenario {name}: sync timeout");
        Thread.Sleep(100);
        int afterMove = CountInotifyWatches();

        main.Dispose();
        Thread.Sleep(100);
        int afterMainDispose = CountInotifyWatches();

        keep?.Dispose();
        Thread.Sleep(100);
        int afterAll = CountInotifyWatches();

        bool ok = rep
            ? (afterMove <= 5 && afterMainDispose <= 5 && afterAll == 0)
            : (afterMove > 500 && (keepAlive ? afterMainDispose > 500 : afterMainDispose == 0) && afterAll == 0);
        Console.WriteLine($"leak-scenario {name} keepalive={keepAlive} treeDirs={(branch + branch * mid + branch * mid * leaf)} baseline={baseline} afterMove={afterMove} afterMainDispose={afterMainDispose} afterAll={afterAll} ok={ok}");
        if (!ok) throw new Exception($"leak scenario {name} unexpected counts");
    }

    static int LeakMain()
    {
        if (!File.Exists("/proc/sys/kernel/osrelease")) { Console.Error.WriteLine("Linux required"); return 2; }
        var asm = typeof(FileSystemWatcher).Assembly;
        var ver = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                  ?? asm.GetName().Version?.ToString() ?? "unknown";
        Console.WriteLine($"### leak-build={build} runtime={Environment.Version} fswAssembly={ver} fswSha256={(asm.Location.Length > 0 && File.Exists(asm.Location) ? Sha256(asm.Location) : "n/a")}");
        Console.WriteLine($"    os={RuntimeInformation.OSDescription} kernel={File.ReadAllText("/proc/sys/kernel/osrelease").Trim()} max_user_watches={Sysctl("max_user_watches")} max_user_instances={Sysctl("max_user_instances")} max_queued_events={Sysctl("max_queued_events")}");
        try
        {
            LeakScenario("single", keepAlive: false);
            LeakScenario("keepalive", keepAlive: true);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"leakprobe_ok=false error={ex.Message}");
            return 1;
        }
        Console.WriteLine("leakprobe_ok=true");
        return 0;
    }

    static int Main(string[] args)
    {
        if (args.Length != 2) { Console.Error.WriteLine("usage: r2c104 <shipped|source|fixed> <n> | r2c104 leak <shipped|source|fixed>"); return 2; }
        if (args[0] == "leak")
        {
            build = args[1];
            rep = build == "fixed";
            return LeakMain();
        }
        build = args[0];
        int n = int.Parse(args[1]);
        rep = build == "fixed";

        if (!File.Exists("/proc/sys/kernel/osrelease")) { Console.Error.WriteLine("Linux required"); return 2; }
        var asm = typeof(FileSystemWatcher).Assembly;
        var ver = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                  ?? asm.GetName().Version?.ToString() ?? "unknown";
        string osrel = File.ReadAllText("/proc/sys/kernel/osrelease").Trim();
        string osmajor = "";
        try
        {
            foreach (var l in File.ReadLines("/etc/os-release"))
                if (l.StartsWith("PRETTY_NAME=", StringComparison.Ordinal)) { osmajor = l; break; }
        }
        catch { }

        Console.WriteLine($"### build={build} runtime={Environment.Version} framework={RuntimeInformation.FrameworkDescription} fswAssembly={ver}");
        Console.WriteLine($"    fswLocation={asm.Location} fswSha256={(asm.Location.Length > 0 && File.Exists(asm.Location) ? Sha256(asm.Location) : "n/a")}");
        Console.WriteLine($"    os={RuntimeInformation.OSDescription} kernel={osrel} {osmajor} processUid={As("root", "id -u").err} n={n} uidMap=cfo:{Cfo},alice:{Alice},mallory:{Mallory}");
        Console.WriteLine($"    cwd-service-root={Root}/{build} built-at={DateTimeOffset.UtcNow:O}");

        foreach (var arm in Arms()) RunArm(arm, n);
        Console.WriteLine($"arms not as expected: {wrong}");
        return wrong == 0 ? 0 : 1;
    }
}
