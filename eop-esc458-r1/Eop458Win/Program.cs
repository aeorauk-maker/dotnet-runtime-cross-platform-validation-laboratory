using System.Security.Principal;
using System.ServiceProcess;

namespace Eop458;

internal static class Program
{
    private static int Main(string[] args)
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
            case "client":
                return ClientMain(args);
            case "worker":
                return Worker.Run(args);
            default:
                Console.Error.WriteLine("usage: service <name> <config> | client <mode> <rounds> <outFile> <hookPath> <hookLog> <selfLog> <dotnetPath> <selfDll> <pipe> | worker <tag>");
                return 2;
        }
    }

    private static int ClientMain(string[] args)
    {
        // client <mode> <rounds> <outFile> <hookPath> <hookLog> <selfLog> <dotnetPath> <selfDll> <pipe>
        if (args.Length < 10)
        {
            Console.Error.WriteLine("usage: client <mode> <rounds> <outFile> <hookPath> <hookLog> <selfLog> <dotnetPath> <selfDll> <pipe>");
            return 2;
        }
        string arm = args[1];
        int rounds = int.Parse(args[2]);
        string outFile = args[3];
        string hookPath = args[4];
        string hookLog = args[5];
        string selfLog = args[6];
        string dotnetPath = args[7];
        string selfDll = args[8];
        string pipe = args[9];

        using var me = WindowsIdentity.GetCurrent();
        bool isAdmin = new WindowsPrincipal(me).IsInRole(WindowsBuiltInRole.Administrator);
        Console.WriteLine($"CLIENT arm={arm} rounds={rounds} identity={me.Name} isAdmin={isAdmin} isSystem={me.IsSystem} runtime={Environment.Version}");

        return ClientCases.Run(arm, rounds, outFile, hookPath, hookLog, selfLog, dotnetPath, selfDll,
            r => WinTransport.Send(pipe, r));
    }
}
