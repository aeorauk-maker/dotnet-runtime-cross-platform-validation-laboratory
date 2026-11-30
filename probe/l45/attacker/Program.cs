using System.Net;
using System.Net.Sockets;
using System.Text;

string log = @"C:\Users\Public\l45-attacker.txt";
try { File.Delete(log); } catch { }
void Log(string s) { try { File.AppendAllText(log, s + Environment.NewLine); } catch { } Console.WriteLine(s); }

int port = args.Length > 0 ? int.Parse(args[0]) : 5471;
string mode = args.Length > 1 ? args[1] : "reuse";
Log($"WHOAMI={Environment.UserName} mode={mode} port={port}");

var sock = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
if (mode == "reuse") sock.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
try
{
    sock.Bind(new IPEndPoint(IPAddress.Loopback, port));
    Log("BIND_OK");
}
catch (SocketException e)
{
    Log($"BIND_FAIL err={e.SocketErrorCode} code={e.ErrorCode} :: {e.Message}");
    return;
}
try
{
    sock.Listen(50);
    Log("LISTEN_OK");
}
catch (SocketException e)
{
    Log($"LISTEN_FAIL err={e.SocketErrorCode} code={e.ErrorCode} :: {e.Message}");
    return;
}
var deadline = DateTime.UtcNow.AddSeconds(90);
while (DateTime.UtcNow < deadline)
{
    try
    {
        var conn = sock.Accept();
        Log("CONN_ACCEPTED");
        var buf = new byte[16384];
        conn.ReceiveTimeout = 3000;
        int n = 0;
        try { n = conn.Receive(buf); } catch (Exception ex) { Log("RECV_EX " + ex.GetType().Name); }
        if (n > 0)
        {
            var text = Encoding.ASCII.GetString(buf, 0, n);
            Log($"CONN_BYTES={n}");
            foreach (var line in text.Split('\r', '\n').Where(l => l.Length > 0).Take(15))
            {
                Log("REQ_LINE=" + line);
            }
        }
        var resp = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 13\r\nConnection: close\r\n\r\nL45-ATTACKER!");
        try { conn.Send(resp); } catch { }
        conn.Close();
    }
    catch (Exception e) { Log("ACCEPT_EX " + e.GetType().Name); Thread.Sleep(200); }
}
Log("ATTACKER_DONE");
