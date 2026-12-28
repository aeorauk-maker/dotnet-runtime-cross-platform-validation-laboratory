using System.ServiceProcess;
using System.Text.Json;

namespace Eop439R3;

public static class Program
{
    public static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.Error.WriteLine("usage: service <name> <cfg> | directory <cfg> | client <main|mainport|fixed|capture|safeguard|secure|machine|verify|verifyremediation|adldsmain|adldsverify|adldsverifyrem|bits> <rounds> <cfg> <log> [tag] | adlds-seed <cfg> | adlds-remediate <cfg>");
            return 2;
        }
        string mode = args[0];
        try
        {
            switch (mode)
            {
                case "service":
                {
                    if (args.Length < 3) { Console.Error.WriteLine("usage: service <name> <cfg>"); return 2; }
                    var cfg = JsonSerializer.Deserialize<BrokerConfig>(File.ReadAllText(args[2]))!;
                    ServiceBase.Run(new BrokerService(args[1], cfg));
                    return 0;
                }
                case "adlds-seed":
                {
                    var cfg = JsonSerializer.Deserialize<AdldsSeedConfig>(File.ReadAllText(args[1]))!;
                    return new AdldsSeedRunner(cfg).Run();
                }
                case "adlds-remediate":
                {
                    var cfg = JsonSerializer.Deserialize<AdldsSeedConfig>(File.ReadAllText(args[1]))!;
                    return new AdldsRemediateRunner(cfg).Run();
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
                    var adlds = new AdldsClientRunner(cfg, log);
                    return sub switch
                    {
                        "main" => runner.RunMain(rounds, tag),
                        "mainport" => runner.RunMain(rounds, tag, true),
                        "safeguard" => runner.RunSafeGuard(rounds),
                        "fixed" => runner.RunFixed(rounds),
                        "capture" => runner.RunCapture(rounds, tag),
                        "secure" => runner.RunSecure(rounds, tag),
                        "machine" => runner.RunMachine(rounds, tag),
                        "verify" => runner.RunVerify(rounds),
                        "verifyremediation" => runner.RunVerify(rounds, true),
                        "bits" => runner.RunBits(),
                        "adldsmain" => adlds.RunMain(rounds, tag),
                        "adldsverify" => adlds.RunVerify(rounds, false),
                        "adldsverifyrem" => adlds.RunVerify(rounds, true),
                        _ => 2
                    };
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
