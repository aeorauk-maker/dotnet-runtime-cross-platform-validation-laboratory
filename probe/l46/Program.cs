using System.Net.Sockets;
using System.Text;

string mode = args.Length > 0 ? args[0] : "kestrel";
string path = args.Length > 1 ? args[1] : "/tmp/l46k.sock";
bool chmod = Environment.GetEnvironmentVariable("L46_CHMOD") == "1";

if (mode == "kestrel")
{
    var builder = WebApplication.CreateBuilder(args);
    builder.Logging.SetMinimumLevel(LogLevel.Warning);
    builder.WebHost.ConfigureKestrel(k => k.ListenUnixSocket(path));
    var app = builder.Build();
    app.MapGet("/secret", () => "L46-UDS-KESTREL-OK");
    await app.StartAsync();
    if (chmod) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    Console.WriteLine($"L46_KESTREL_LISTENING path={path} chmod={chmod}");
    await app.WaitForShutdownAsync();
}
else
{
    // raw Socket UDS server (runtime default, no permission handling)
    var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
    sock.Bind(new UnixDomainSocketEndPoint(path));
    sock.Listen(50);
    if (chmod) File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    Console.WriteLine($"L46_RAW_LISTENING path={path} chmod={chmod}");
    while (true)
    {
        using var conn = await sock.AcceptAsync();
        var buf = new byte[4096];
        try { await conn.ReceiveAsync(buf); } catch { }
        var body = Encoding.ASCII.GetBytes("L46-UDS-RAW-OK");
        var resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 15\r\nConnection: close\r\n\r\nL46-UDS-RAW-OK");
        try { await conn.SendAsync(resp); } catch { }
    }
}
