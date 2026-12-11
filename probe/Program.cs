// H43-G1 — shipped-assembly provenance probe for System.Net.ServerSentEvents.SseParser<T>.
// Inert: reflection over an in-box type; Stream.Null; no network, no file IO, no payloads.
using System;
using System.IO;
using System.Linq;
using System.Net.ServerSentEvents;
using System.Reflection;
using System.Runtime.InteropServices;

internal static class Program
{
    private static void Main()
    {
        Assembly asm = typeof(SseParser<string>).Assembly;
        Console.WriteLine($"RUNTIME={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"OS={RuntimeInformation.OSDescription}");
        Console.WriteLine($"ARCH={RuntimeInformation.ProcessArchitecture}");
        Console.WriteLine($"ENV_VERSION={Environment.Version}");
        Console.WriteLine($"ASM_NAME={asm.GetName().Name}");
        Console.WriteLine($"ASM_VERSION={asm.GetName().Version}");
        Console.WriteLine($"ASM_INFO={asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion}");
        Console.WriteLine($"ASM_LOCATION={asm.Location}");

        // Non-generic factory: public in-box API since .NET 9. Reading private fields is inert.
        SseParser<string> parser = SseParser.Create(Stream.Null);
        Type t = parser.GetType();
        Console.WriteLine($"PARSER_TYPE={t.FullName}");
        Console.WriteLine($"PARSER_VISIBLE={t.IsVisible}");

        FieldInfo[] fields = t
            .GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            .OrderBy(f => f.Name, StringComparer.Ordinal)
            .ToArray();
        Console.WriteLine($"FIELD_COUNT={fields.Length}");
        foreach (FieldInfo f in fields)
        {
            string value;
            try
            {
                object? v = f.GetValue(parser);
                value = v is null ? "<null>" : v.ToString() ?? "<nullstring>";
            }
            catch (Exception e)
            {
                value = "<err:" + e.GetType().Name + ">";
            }
            Console.WriteLine($"FIELD {f.Name} TYPE={f.FieldType.Name} VALUE={value}");
        }

        FieldInfo? cap = t.GetField("_maxBufferSize", BindingFlags.Instance | BindingFlags.NonPublic);
        Console.WriteLine($"HAS_MAXBUFFER={(cap is null ? "NO" : "YES")}");
        Console.WriteLine($"MAXBUFFER_VALUE={(cap is null ? "n/a" : cap.GetValue(parser)?.ToString() ?? "<null>")}");

        // Control: a field that exists in both tag trees proves the reflection path is live.
        FieldInfo? line = t.GetField("_lineBuffer", BindingFlags.Instance | BindingFlags.NonPublic);
        Console.WriteLine($"HAS_LINEBUFFER_CONTROL={(line is null ? "NO" : "YES")}");
        FieldInfo? data = t.GetField("_dataBuffer", BindingFlags.Instance | BindingFlags.NonPublic);
        Console.WriteLine($"HAS_DATABUFFER_CONTROL={(data is null ? "NO" : "YES")}");

        Console.WriteLine("PROBE_DONE");
    }
}
