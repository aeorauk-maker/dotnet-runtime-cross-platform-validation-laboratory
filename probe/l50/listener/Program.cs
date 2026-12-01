using System.Net;
using System.Net.Sockets;
using System.Text;

int port = args.Length > 0 ? int.Parse(args[0]) : 5591;
string logPath = args.Length > 1 ? args[1] : "C:\\Users\\Public\\l50-listener.log";
File.WriteAllText(logPath, "LISTENER_START\n");
void Log(string s) => File.AppendAllText(logPath, s + "\n");

// Minimal NTLM Type2 message (server challenge); used only to elicit a Type3 response from the client.
static string BuildNtlmType2()
{
    var b = new byte[52];
    Encoding.ASCII.GetBytes("NTLMSSP\0").CopyTo(b, 0);
    BitConverter.GetBytes(2).CopyTo(b, 8);       // type 2
    // TargetNameFields (empty)
    // flags: UNICODE | NTLM | ALWAYS_SIGN | TARGET_INFO
    BitConverter.GetBytes(0x00808201u).CopyTo(b, 20);
    BitConverter.GetBytes(0x11223344u).CopyTo(b, 24); // challenge part 1
    BitConverter.GetBytes(0x55667788u).CopyTo(b, 28); // challenge part 2
    // reserved 32..39 = 0
    BitConverter.GetBytes((ushort)4).CopyTo(b, 40);   // target info len
    BitConverter.GetBytes((ushort)4).CopyTo(b, 42);   // max
    BitConverter.GetBytes(48).CopyTo(b, 44);          // offset
    // AV_EOL at 48 (4 zero bytes)
    return Convert.ToBase64String(b);
}

var listener = new TcpListener(IPAddress.Loopback, port);
listener.Start();
Log($"LISTENING 127.0.0.1:{port}");
// Known-good NTLM Type2 challenge (NegotiateFlags incl. EXTENDED_SESSIONSECURITY/128/56/TARGET_INFO); elicits a Type3 response.
var type2 = "TlRMTVNTUAACAAAAAgACADAAAAAGgoEAc51AYVDgyNcAAAAAAAAAAG4AbgAyAAAA";
while (true)
{
    try
    {
        using var client = listener.AcceptTcpClient();
        using var stream = client.GetStream();
        client.ReceiveTimeout = 8000;
        var buf = new byte[65536];
        int n = stream.Read(buf, 0, buf.Length);
        if (n <= 0) { Log("EMPTY_CONN"); continue; }
        var req = Encoding.ASCII.GetString(buf, 0, n);
        var lines = req.Split("\r\n");
        var requestLine = lines.Length > 0 ? lines[0] : "";
        string? auth = lines.FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase));
        int connCount = 1;
        Log($"REQ{connCount} {requestLine}");
        if (auth is null)
        {
            Log("REQ_AUTH=none -> 401 WWW-Authenticate: NTLM");
            var r = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
            var bytes = Encoding.ASCII.GetBytes(r);
            stream.Write(bytes);
            // read next request on same connection
            n = stream.Read(buf, 0, buf.Length);
            if (n > 0)
            {
                var req2 = Encoding.ASCII.GetString(buf, 0, n);
                var lines2 = req2.Split("\r\n");
                var auth2 = lines2.FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase));
                var type1 = auth2 != null ? auth2["Authorization: NTLM ".Length..].Trim() : "(none)";
                Log($"REQ2 {lines2.FirstOrDefault()} AUTH_PRESENT={auth2 != null} TYPE1_LEN={(auth2 != null ? type1.Length : 0)}");
                var r2 = $"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {type2}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                stream.Write(Encoding.ASCII.GetBytes(r2));
                n = stream.Read(buf, 0, buf.Length);
                if (n > 0)
                {
                    var req3 = Encoding.ASCII.GetString(buf, 0, n);
                    var auth3 = req3.Split("\r\n").FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase));
                    var b64 = auth3 != null ? auth3["Authorization: NTLM ".Length..].Trim() : "";
                    byte[] msg = new byte[0];
                    try { msg = Convert.FromBase64String(b64); } catch { }
                    var type = msg.Length >= 12 ? BitConverter.ToInt32(msg, 8) : -1;
                    Log($"REQ3 AUTH_PRESENT={auth3 != null} NTLM_MESSAGE_TYPE={type} MSG_LEN={msg.Length} (type 3 = credential response captured; contents NOT logged)");
                    var ok = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nLISTENER!";
                    stream.Write(Encoding.ASCII.GetBytes(ok));
                }
                else Log("REQ3 none");
            }
            else Log("REQ2 none");
        }
        else
        {
            Log("FIRST_REQ_HAS_AUTH (unexpected)");
            var ok = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nLISTENER!";
            stream.Write(Encoding.ASCII.GetBytes(ok));
        }
        Log("CONN_DONE");
    }
    catch (Exception e) { Log("CONN_EX " + e.GetType().Name + " :: " + e.Message); }
}
