using System.Collections;
using System.Globalization;
using System.Resources;

internal static class Program
{
    private static int Main(string[] args)
    {
        string cultureName = args.Length > 0 ? args[0] : "fr";
        string marker = Environment.GetEnvironmentVariable("E019_MARKER") ?? "/tmp/e019-marker.txt";

        Console.WriteLine($"RUNTIME={Environment.Version}");
        PrintSwitch("System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization");
        PrintSwitch("System.Resources.ResourceManager.AllowCustomResourceTypes");
        PrintSwitch("System.Resources.Extensions.UseBinaryFormatter");

        var culture = new CultureInfo(cultureName);
        CultureInfo.CurrentUICulture = culture;
        CultureInfo.CurrentCulture = culture;

        var rm = new ResourceManager("PkgConsumer.Resources", typeof(Program).Assembly);
        Console.WriteLine($"NEUTRAL_LOGO={rm.GetString("Logo", CultureInfo.InvariantCulture)}");
        Console.WriteLine($"MARKER_BEFORE={File.Exists(marker)}");
        try
        {
            object value = rm.GetObject("Logo", culture);
            Console.WriteLine($"GETOBJECT_TYPE={value?.GetType().FullName ?? "<null>"}");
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
