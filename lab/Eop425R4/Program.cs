using System.ServiceProcess;

namespace Eop425R4;

internal static class Program
{
    private static int Main(string[] args)
    {
        if (args.Length == 0)
        {
            Console.WriteLine("usage: eop425r4 service <svc> <tag> <guid> <port> <guard> | client <tag> <guid> <root> <mode> ... | run <tag> <guid> <root> <user> <pass> <basePort> <doFwk> | cleanup <tag> <guid> <root> | manual-setup <tag> <guid> <root> <port> | manual-check <tag> <guid> <root> <group> <index> <label>");
            return 2;
        }
        switch (args[0])
        {
            case "service":
                ServiceBase.Run(new LabService(args));
                return 0;
            case "client":
                return Client.Run(args);
            case "run":
                return Harness.Run(args);
            case "cleanup":
                return Harness.Cleanup(args);
            case "verify":
                return Verifier.Run(args);
            case "manual-setup":
                return Harness.ManualSetup(args);
            case "manual-check":
                return Client.ManualCheck(args);
            default:
                Console.WriteLine("unknown mode: " + args[0]);
                return 2;
        }
    }
}
