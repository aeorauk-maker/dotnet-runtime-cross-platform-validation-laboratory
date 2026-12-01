using System.Net;
using System.Net.Sockets;
using System.Text;

int port = args.Length > 0 ? int.Parse(args[0]) : 5591;
string logPath = args.Length > 1 ? args[1] : "C:\\Users\\Public\\l50-listener.log";
string mode = args.Length > 2 ? args[2] : "raw";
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


static byte[] DerLen(int len) => len < 128 ? new[] { (byte)len }
    : len < 256 ? new[] { (byte)0x81, (byte)len }
    : new[] { (byte)0x82, (byte)(len >> 8), (byte)(len & 0xff) };

static byte[] SpnegoNegTokenResp(byte[] ntlmType2)
{
    // NegTokenResp ::= SEQUENCE { negState [0] ENUMERATED OPTIONAL,
    //   supportedMech [1] MechType OPTIONAL, responseToken [2] OCTET STRING OPTIONAL,
    //   mechListMIC [3] OCTET STRING OPTIONAL }
    // We send negState=accept-incomplete and responseToken (implicit OCTET STRING) carrying NTLM Type2.
    var negState = new byte[] { 0xA0, 0x03, 0x0A, 0x01, 0x01 };
    // supportedMech [1] MechType = 1.3.6.1.4.1.311.2.2.10 (NTLMSSP)
    var oid = new byte[] { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A };
    var mech = new byte[] { 0xA1 }.Concat(DerLen(oid.Length)).Concat(oid).ToArray();
    var resp = new byte[] { 0xA2 }.Concat(DerLen(ntlmType2.Length)).Concat(ntlmType2).ToArray();
    var body = negState.Concat(mech).Concat(resp).ToArray();
    return new byte[] { 0x30 }.Concat(DerLen(body.Length)).Concat(body).ToArray();
}

static bool ContainsNtlmType3(byte[] blob)
{
    for (int i = 0; i + 12 <= blob.Length; i++)
    {
        if (blob[i] == (byte)'N' && blob[i + 1] == (byte)'T' && blob[i + 2] == (byte)'L' && blob[i + 3] == (byte)'M' &&
            blob[i + 4] == (byte)'S' && blob[i + 5] == (byte)'S' && blob[i + 6] == (byte)'P' && blob[i + 7] == 0)
        {
            return BitConverter.ToInt32(blob, i + 8) == 3;
        }
    }
    return false;
}

var listener = new TcpListener(IPAddress.Any, port);
listener.Start();
Log($"LISTENING {listener.LocalEndpoint}");
var type2 = BuildNtlmType2Proper();

if (mode == "spnego")
{
    var spnegoType2 = Convert.ToBase64String(SpnegoNegTokenResp(Convert.FromBase64String(type2)));
    Log("SPNEGO_MODE listening");
    while (true)
    {
        try
        {
            using var client = listener.AcceptTcpClient();
            string localAddr = "?"; try { localAddr = ((IPEndPoint)client.Client.LocalEndPoint!).Address.ToString(); } catch { }
            Log($"ACCEPT local={localAddr} remote={client.Client.RemoteEndPoint}");
            using var stream = client.GetStream();
            client.ReceiveTimeout = 10000;
            var buf = new byte[65536];
            int reqNo = 0; bool gotType3 = false;
            while (reqNo < 6)
            {
                int n; try { n = stream.Read(buf, 0, buf.Length); } catch { break; }
                if (n <= 0) break;
                reqNo++;
                var req = Encoding.ASCII.GetString(buf, 0, n);
                var lines = req.Split("\r\n");
                var auth = lines.FirstOrDefault(l => l.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase));
                string scheme = "none"; int b64len = 0; bool type3 = false;
                if (auth != null)
                {
                    var parts = auth.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
                    scheme = parts.Length > 1 ? parts[1] : "?";
                    if (parts.Length > 2)
                    {
                        try { var blob = Convert.FromBase64String(parts[2].Trim()); b64len = blob.Length; type3 = ContainsNtlmType3(blob); } catch { }
                    }
                }
                Log($"REQ{reqNo} {(lines.Length > 0 ? lines[0] : "")} SCHEME={scheme} BLOB_LEN={b64len} HAS_NTLM_TYPE3={type3}");
                if (auth is null)
                {
                    var r = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                    stream.Write(Encoding.ASCII.GetBytes(r)); continue;
                }
                if (type3)
                {
                    gotType3 = true;
                    Log("SPNEGO_TYPE3_CAPTURED (credential response received; contents NOT logged)");
                    var ok = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nLISTENER!";
                    stream.Write(Encoding.ASCII.GetBytes(ok)); break;
                }
                var r2 = $"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate {spnegoType2}\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";
                stream.Write(Encoding.ASCII.GetBytes(r2));
            }
            Log($"CONN_DONE spnego_type3={gotType3}");
        }
        catch (Exception e) { Log("CONN_EX " + e.GetType().Name + " :: " + e.Message); }
    }
}

while (true)
{
    try
    {
        using var client = listener.AcceptTcpClient();
            string localAddr = "?"; try { localAddr = ((IPEndPoint)client.Client.LocalEndPoint!).Address.ToString(); } catch { }
            Log($"ACCEPT local={localAddr} remote={client.Client.RemoteEndPoint}");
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
            Log($"REQ{reqNo} local={localAddr} {(lines.Length > 0 ? lines[0] : "")} AUTH={auth != null} NTLM_TYPE={msgType}");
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
