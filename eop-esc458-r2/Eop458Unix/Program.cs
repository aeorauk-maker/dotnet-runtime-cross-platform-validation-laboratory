using System.Runtime.InteropServices;

namespace Eop458;

internal static class Program
{
    [DllImport("libc")] private static extern uint geteuid();

    private static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : string.Empty;
        switch (mode)
        {
            case "broker":
                if (args.Length < 2)
                {
                    Console.Error.WriteLine("usage: broker <configPath>");
                    return 2;
                }
                UnixBroker.Run(args[1]);
                return 0;
            case "client":
                return ClientMain(args);
            case "worker":
                return Worker.Run(args);
            default:
                Console.Error.WriteLine("usage: broker <config> | client <mode> <rounds> <outFile> <hookPath> <hookLog> <selfLog> <dotnetPath> <selfDll> <socket> | worker <tag>");
                return 2;
        }
    }

    private static int ClientMain(string[] args)
    {
        if (args.Length < 10)
        {
            Console.Error.WriteLine("usage: client <mode> <rounds> <outFile> <hookPath> <hookLog> <selfLog> <dotnetPath> <selfDll> <socket>");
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
        string socket = args[9];

        Console.WriteLine($"CLIENT arm={arm} rounds={rounds} identity={Environment.UserName} euid={geteuid()} runtime={Environment.Version}");

        return ClientCases.Run(arm, rounds, outFile, hookPath, hookLog, selfLog, dotnetPath, selfDll,
            r => UnixTransport.Send(socket, r));
    }
}
