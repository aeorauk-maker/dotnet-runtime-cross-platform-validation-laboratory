using System.Net;
using System.Net.Sockets;
using System.Text;

int port = args.Length > 0 ? int.Parse(args[0]) : 53;
string logPath = args.Length > 1 ? args[1] : "C:\\Users\\Public\\l50-dns.log";
string name = args.Length > 2 ? args[2] : "rebind2.example.test";
string firstIp = args.Length > 3 ? args[3] : "127.0.0.1";
string nextIp = args.Length > 4 ? args[4] : "203.0.113.10";
File.WriteAllText(logPath, "DNS_START\n");
void Log(string s) { try { File.AppendAllText(logPath, s + "\n"); } catch { } }

var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, port));
Log($"DNS_LISTENING 127.0.0.1:{port} name={name} first={firstIp} next={nextIp}");
int aQueries = 0;
while (true)
{
    IPEndPoint remote = new IPEndPoint(IPAddress.Any, 0);
    byte[] req;
    try { req = udp.Receive(ref remote); } catch (Exception e) { Log("RECV_EX " + e.Message); continue; }
    if (req.Length < 12) continue;
    int qEnd = 12;
    var labels = new List<string>();
    while (qEnd < req.Length && req[qEnd] != 0)
    {
        int len = req[qEnd++];
        if (qEnd + len > req.Length) break;
        labels.Add(Encoding.ASCII.GetString(req, qEnd, len));
        qEnd += len;
    }
    qEnd++; // zero
    if (qEnd + 4 > req.Length) continue;
    int qtype = (req[qEnd] << 8) | req[qEnd + 1];
    string qname = string.Join(".", labels);
    bool match = string.Equals(qname, name, StringComparison.OrdinalIgnoreCase);
    Log($"QUERY name={qname} type={qtype} match={match}");
    var resp = new List<byte>();
    resp.AddRange(req.Take(12));
    resp[2] = 0x81; resp[3] = 0x80; // response, RD+RA
    int ancount = 0;
    byte[] answer = Array.Empty<byte>();
    if (match && qtype == 1)
    {
        aQueries++;
        var ip = aQueries == 1 ? IPAddress.Parse(firstIp) : IPAddress.Parse(nextIp);
        var r = new List<byte>();
        r.AddRange(new byte[] { 0xC0, 0x0C });           // name pointer
        r.AddRange(new byte[] { 0x00, 0x01, 0x00, 0x01 }); // A, IN
        r.AddRange(new byte[] { 0x00, 0x00, 0x00, 0x00 }); // TTL 0
        var ipb = ip.GetAddressBytes();
        r.AddRange(new byte[] { 0x00, 0x04 });
        r.AddRange(ipb);
        answer = r.ToArray();
        ancount = 1;
        Log($"ANSWER_A {ip} ttl=0 (query #{aQueries})");
    }
    else
    {
        Log("NOERROR_EMPTY");
    }
    // copy question
    resp.AddRange(req.Skip(12).Take(qEnd + 4 - 12));
    resp[6] = (byte)(ancount >> 8); resp[7] = (byte)(ancount & 0xff);
    resp[8] = 0; resp[9] = 0; resp[10] = 0; resp[11] = 0;
    resp.AddRange(answer);
    try { udp.Send(resp.ToArray(), resp.Count, remote); } catch { }
}
