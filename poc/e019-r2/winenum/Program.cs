using System.Globalization;

namespace WinEnum;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        string cultureName = args.Length > 0 ? args[0] : "en-US";
        string marker = Environment.GetEnvironmentVariable("E019_MARKER") ?? Path.Combine(Path.GetTempPath(), "e019-marker.txt");

        Console.WriteLine($"RUNTIME={Environment.Version}");
        Console.WriteLine($"OS={System.Runtime.InteropServices.RuntimeInformation.OSDescription}");
        PrintSwitch("System.Runtime.Serialization.EnableUnsafeBinaryFormatterSerialization");
        PrintSwitch("System.Resources.ResourceManager.AllowCustomResourceTypes");
        PrintSwitch("System.Resources.Extensions.UseBinaryFormatter");
        Type ext = Type.GetType("System.Resources.Extensions.DeserializingResourceReader, System.Resources.Extensions");
        Console.WriteLine($"EXTENSIONS_ASSEMBLY={ext?.Assembly.FullName ?? "<null>"} FILE={ext?.Assembly.Location ?? "<null>"}");
        Console.WriteLine($"WINFORMS_ASSEMBLY={typeof(Form).Assembly.Location}");

        var culture = new CultureInfo(cultureName);
        CultureInfo.CurrentUICulture = culture;
        CultureInfo.CurrentCulture = culture;
        Console.WriteLine($"CULTURE={culture.Name}");
        Console.WriteLine($"MARKER_BEFORE={File.Exists(marker)}");
        try
        {
            var form = new Form1();
            Console.WriteLine($"FORM_TEXT={form.Text}");
            Console.WriteLine("FORM_CONSTRUCTED");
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
