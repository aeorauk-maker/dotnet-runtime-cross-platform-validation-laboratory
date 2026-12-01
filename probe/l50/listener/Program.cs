using System.Net;
using System.Net.Sockets;
using System.Text;

int port = args.Length > 0 ? int.Parse(args[0]) : 5591;
string logPath = args.Length > 1 ? args[1] : "C:\\Users\\Public\\l50-listener.log";
File.WriteAllText(logPath, "LISTENER_START\n");
void Log(string s) => File.AppendAllText(logPath, s + "\n");

static string BuildNtlmType2Proper()
{
    var nb = Encoding.Unicode.GetBytes("LAB");
    var nbDom = Encoding.Unicode.GetBytes("L50LAB");
    var dns = Encoding.Unicode.GetBytes("lab.local");
    var dnsDom = Encoding.Unicode.GetBytes("l50lab.local");
    var ts = BitConverter.GetBytes(DateTime.UtcNow.ToFileTime());
    var ti = new List<byte>();
    void Av(ushort id, byte[] v) { ti.AddRange(BitConverter.GetBytes(id)); ti.AddRange(BitConverter.GetBytes((ushort)v.Length)); ti.AddRange(v); }
    Av(1, nb); Av(2, nbDom); Av(3, dns); Av(4, dnsDom); Av(7, ts);
    ti.AddRange(new byte[4]);
    var targetInfo = ti.ToArray();
    const int headerLen = 56;
    var b = new byte[headerLen + targetInfo.Length];
    Encoding.ASCII.GetBytes("NTLMSSP\0").CopyTo(b, 0);
    BitConverter.GetBytes(2).CopyTo(b, 8);
    const uint flags = 0xA2888205; // includes NEGOTIATE_VERSION (0x02000000) to match the 56-byte header with Version field
    BitConverter.GetBytes(flags).CopyTo(b, 20);
    BitConverter.GetBytes(0x11223344u).CopyTo(b, 24);
    BitConverter.GetBytes(0x55667788u).CopyTo(b, 28);
    BitConverter.GetBytes((ushort)targetInfo.Length).CopyTo(b, 40);
    BitConverter.GetBytes((ushort)targetInfo.Length).CopyTo(b, 42);
    BitConverter.GetBytes(headerLen).CopyTo(b, 44);
    b[48] = 10; b[49] = 0; b[50] = 0; b[51] = 0;
    BitConverter.GetBytes((ushort)19045).CopyTo(b, 52);
    targetInfo.CopyTo(b, headerLen);
    return Convert.ToBase64String(b);
}

static int NtlmMessageType(string? authHeader)
{
    if (authHeader is null) return -1;
    var idx = authHeader.IndexOf("NTLM ", StringComparison.OrdinalIgnoreCase);
    if (idx < 0) return -2;
    var b64 = authHeader[(idx + 5)..].Trim();
    try
    {
        var bytes = Convert.FromBase64String(b64);
        if (bytes.Length >= 12 && Encoding.ASCII.GetString(bytes, 0, 8) == "NTLMSSP\0") return BitConverter.ToInt32(bytes, 8);
        return -3;
    }
    catch { return -4; }
}

var listener = new TcpListener(IPAddress.Loopback, port);
listener.Start();
Log($"LISTENING 127.0.0.1:{port}");
var type2 = BuildNtlmType2Proper();
while (true)
{
    try
    {
        using var client = listener.AcceptTcpClient();
        using var stream = client.GetStream();
        client.ReceiveTimeout = 8000;
        var buf = new byte[65536];
        int reqNo = 0;
        int type3Count = 0;
        while (reqNo < 6)
        {
            int n;
            try { n = stream.Read(buf, 0, buf.Length); } catch { break; }
            if (n <= 0) break;
            reqNo++;
            var req = Encoding.ASCII.GetString(buf, 0, n);
            var lines = req.Split("\r\n");
            var auth = lines.FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase));
            var msgType = NtlmMessageType(auth);
            Log($"REQ{reqNo} {(lines.Length > 0 ? lines[0] : "")} AUTH={auth != null} NTLM_TYPE={msgType}");
            if (auth is null)
            {
                var r = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                stream.Write(Encoding.ASCII.GetBytes(r));
                continue;
            }
            if (msgType == 1)
            {
                var r = $"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM {type2}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                stream.Write(Encoding.ASCII.GetBytes(r));
                continue;
            }
            if (msgType == 3)
            {
                type3Count++;
                Log($"TYPE3_CAPTURED len={auth!.Length} (credential response received; contents NOT logged)");
                var ok = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nLISTENER!";
                stream.Write(Encoding.ASCII.GetBytes(ok));
                break;
            }
            var rb = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            stream.Write(Encoding.ASCII.GetBytes(rb));
            break;
        }
        Log($"CONN_DONE type3={type3Count}");
    }
    catch (Exception e) { Log("CONN_EX " + e.GetType().Name + " :: " + e.Message); }
}
