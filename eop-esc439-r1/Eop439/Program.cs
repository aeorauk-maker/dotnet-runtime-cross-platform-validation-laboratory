using System.DirectoryServices.Protocols;
using System.Net;
using System.Text.Json;

namespace Eop439;

public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: service <cfg> | directory <cfg> | client <main|fixed|verify> <rounds> <cfg> <log> [tag] | selftest <host> <port> <user> <password>");
            return 2;
        }
        string mode = args[0];
        try
        {
            switch (mode)
            {
                case "service":
                {
                    var cfg = JsonSerializer.Deserialize<BrokerConfig>(File.ReadAllText(args[1]))!;
                    new Broker(cfg, args[1]).Run();
                    return 0;
                }
                case "directory":
                {
                    var cfg = JsonSerializer.Deserialize<DirectoryConfig>(File.ReadAllText(args[1]))!;
                    new LdapServer(cfg).Run();
                    return 0;
                }
                case "client":
                {
                    string sub = args[1];
                    int rounds = int.Parse(args[2]);
                    var cfg = JsonSerializer.Deserialize<ClientConfig>(File.ReadAllText(args[3]))!;
                    string log = args[4];
                    string tag = args.Length > 5 ? args[5] : "t";
                    var runner = new ClientRunner(cfg, log);
                    return sub switch
                    {
                        "main" => runner.RunMain(rounds, tag),
                        "fixed" => runner.RunFixed(rounds),
                        "verify" => runner.RunVerify(rounds),
                        _ => 2
                    };
                }
                case "selftest":
                {
                    string host = args[1]; int port = int.Parse(args[2]); string user = args[3]; string pw = args[4];
                    var ident = new LdapDirectoryIdentifier(host, port, false, false);
                    using var conn = new LdapConnection(ident);
                    conn.AuthType = AuthType.Basic;
                    conn.SessionOptions.ProtocolVersion = 3;
                    conn.Bind(new NetworkCredential(user, pw));
                    var resp = (SearchResponse)conn.SendRequest(new SearchRequest("CN=DirectorySecrets,DC=corp,DC=example", "(objectClass=*)", SearchScope.Base, "secret"));
                    Console.WriteLine($"SELFTEST bind=ok entries={resp.Entries.Count} secretLen={(resp.Entries.Count > 0 && resp.Entries[0].Attributes["secret"].Count > 0 ? resp.Entries[0].Attributes["secret"][0]?.ToString()?.Length ?? 0 : 0)}");
                    return resp.Entries.Count == 1 ? 0 : 1;
                }
                default:
                    Console.Error.WriteLine("unknown mode");
                    return 2;
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FATAL {ex.GetType().FullName}: {ex.Message}");
            Console.Error.WriteLine(ex.StackTrace);
            return 1;
        }
    }
}
