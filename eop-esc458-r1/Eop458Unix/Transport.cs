using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace Eop458;

public static class UnixTransport
{
    public static Response Send(string socketPath, Request req)
    {
        using var s = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        s.Connect(new UnixDomainSocketEndPoint(socketPath));
        using var ns = new NetworkStream(s, ownsSocket: false);
        using var writer = new StreamWriter(ns, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
        using var reader = new StreamReader(ns, new UTF8Encoding(false), false, 4096, leaveOpen: true);
        writer.WriteLine(JsonSerializer.Serialize(req, JsonOpts.Options));
        string? line = reader.ReadLine();
        if (line == null) throw new IOException("no response from broker");
        return JsonSerializer.Deserialize<Response>(line, JsonOpts.Options) ?? new Response { Detail = "empty response" };
    }
}

public static class UnixBroker
{
    private static readonly object LogLock = new();

    private struct Ucred
    {
        public int pid;
        public uint uid;
        public uint gid;
    }

    [DllImport("libc", SetLastError = true)]
    private static extern int getsockopt(int sockfd, int level, int optname, out Ucred optval, ref int optlen);

    public static void Log(BrokerConfig cfg, string msg)
    {
        try
        {
            string dir = Path.Combine(cfg.Root, "out");
            Directory.CreateDirectory(dir);
            lock (LogLock)
                File.AppendAllText(Path.Combine(dir, "broker.log"), DateTime.UtcNow.ToString("O") + " " + msg + "\n");
        }
        catch { }
    }

    private static string UserFromUid(uint uid)
    {
        try
        {
            foreach (string line in File.ReadAllLines("/etc/passwd"))
            {
                string[] p = line.Split(':');
                if (p.Length > 2 && p[2] == uid.ToString()) return p[0];
            }
        }
        catch { }
        return "uid:" + uid;
    }

    private static string PeerName(Socket client)
    {
        try
        {
            Ucred cred;
            int len = Marshal.SizeOf<Ucred>();
            int rc = getsockopt(client.Handle.ToInt32(), 1, 17, out cred, ref len);
            if (rc == 0) return UserFromUid(cred.uid);
        }
        catch { }
        return "unknown";
    }

    public static void Run(string configPath)
    {
        BrokerConfig cfg = BrokerConfig.Load(configPath);
        string self = UserFromUid(geteuid());
        Log(cfg, $"START guard={cfg.Guard} socket={cfg.Socket} identity={self} runtime={Environment.Version}");

        try { Environment.SetEnvironmentVariable("DOTNET_STARTUP_HOOKS", null); } catch { }
        try { Environment.SetEnvironmentVariable("EOP458_HOOK_LOG", cfg.HookLog); } catch { }

        try { if (File.Exists(cfg.Socket)) File.Delete(cfg.Socket); } catch { }

        using var listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        listener.Bind(new UnixDomainSocketEndPoint(cfg.Socket));
        try { File.SetUnixFileMode(cfg.Socket, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.OtherRead | UnixFileMode.OtherWrite); } catch { }
        listener.Listen(16);
        Log(cfg, "LISTENING " + cfg.Socket);

        while (true)
        {
            Socket client;
            try { client = listener.Accept(); }
            catch (Exception ex) { Log(cfg, "ACCEPT_ERROR " + ex.GetType().Name + ": " + ex.Message); continue; }
            try
            {
                string peer = PeerName(client);
                using var ns = new NetworkStream(client, ownsSocket: true);
                using var reader = new StreamReader(ns, new UTF8Encoding(false), false, 4096, leaveOpen: true);
                using var writer = new StreamWriter(ns, new UTF8Encoding(false), 4096, leaveOpen: true) { AutoFlush = true };
                string? line = reader.ReadLine();
                if (line == null) continue;
                Request? req;
                try { req = JsonSerializer.Deserialize<Request>(line, JsonOpts.Options); }
                catch { continue; }
                if (req == null) continue;
                Log(cfg, $"REQ op={req.Op} name={(req.Name ?? "").Replace("\0", "\\0")} guard={cfg.Guard} caller={peer}");
                Response resp;
                try
                {
                    resp = Engine.Handle(req, cfg, peer, self, Environment.Version.ToString(), geteuid() == 0);
                }
                catch (Exception ex)
                {
                    resp = new Response { Ok = false, Reason = "exception", Detail = ex.GetType().Name + ": " + ex.Message };
                }
                try { writer.WriteLine(JsonSerializer.Serialize(resp, JsonOpts.Options)); } catch { }
            }
            catch (Exception ex) { Log(cfg, "HANDLE_ERROR " + ex.GetType().Name + ": " + ex.Message); }
            finally { try { client.Dispose(); } catch { } }
        }
    }

    [DllImport("libc")]
    private static extern uint geteuid();
}
