using System.Resources;

internal static class Program
{
    private static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "object";
        string marker = Environment.GetEnvironmentVariable("E019_MARKER") ?? "/tmp/e019-marker.txt";

        Console.WriteLine($"RUNTIME={Environment.Version}");
        Console.WriteLine($"OS={System.Runtime.InteropServices.RuntimeInformation.OSDescription}");
        PrintSwitch("System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization");
        PrintSwitch("System.Resources.ResourceManager.AllowCustomResourceTypes");
        PrintSwitch("System.Resources.Extensions.UseBinaryFormatter");

        Type extType = Type.GetType("System.Resources.Extensions.DeserializingResourceReader, System.Resources.Extensions");
        Console.WriteLine($"EXTENSIONS_ASSEMBLY={extType?.Assembly.FullName ?? "<null>"} FILE={extType?.Assembly.Location ?? "<null>"}");
        Type coreType = Type.GetType("System.Resources.ResourceReader, System.Private.CoreLib");
        Console.WriteLine($"CORELIB_READER={coreType?.Assembly.FullName ?? "<null>"}");
        Console.WriteLine($"MARKER_BEFORE={File.Exists(marker)}");

        string baseName = mode == "core" ? "Consumer.EvilCore" : "Consumer.Evil";
        try
        {
            var rm = new ResourceManager(baseName, typeof(Program).Assembly);
            switch (mode)
            {
                case "benign":
                    Console.WriteLine($"GETSTRING_Greeting={rm.GetString("Greeting")}");
                    break;
                case "getstring_evil":
                    Console.WriteLine($"GETSTRING_Evil={rm.GetString("Evil")}");
                    break;
                default:
                    object value = rm.GetObject("Evil");
                    Console.WriteLine($"GETOBJECT_TYPE={value?.GetType().FullName ?? "<null>"}");
                    break;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"EXCEPTION={ex.GetType().FullName}: {ex.Message}");
        }

        Console.WriteLine($"MARKER_AFTER={File.Exists(marker)} CONTENT={(File.Exists(marker) ? File.ReadAllText(marker) : "<none>")}");
        return 0;
    }

    private static void PrintSwitch(string name)
    {
        Console.WriteLine($"SWITCH[{name}]={(AppContext.TryGetSwitch(name, out bool v) ? v.ToString() : "<unset>")}");
    }
}
