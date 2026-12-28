using System.ServiceProcess;

namespace Eop416R3;

internal static class Program
{
    private static async Task<int> Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : string.Empty;
        switch (mode)
        {
            case "service":
                if (args.Length < 3)
                {
                    Console.Error.WriteLine("usage: service <serviceName> <configPath>");
                    return 2;
                }
                ServiceBase.Run(new BrokerService(args[1], args[2]));
                return 0;
            case "target":
                ServiceBase.Run(new TargetService());
                return 0;
            case "client":
                return await Client.RunAsync(args);
            default:
                Console.Error.WriteLine("usage: service <name> <config> | target | client <mode> <rounds> <pipe> <root> <outPath> <train> <machineAdminSid> <otherSid> [label]");
                return 2;
        }
    }
}
