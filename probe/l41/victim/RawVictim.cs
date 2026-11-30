using System.Runtime.InteropServices;
using System.Text;

internal static class RawVictim
{
    private const uint HTTP_INITIALIZE_SERVER = 1;

    [StructLayout(LayoutKind.Sequential)]
    private struct HTTPAPI_VERSION { public ushort Major; public ushort Minor; }

    [DllImport("httpapi.dll", ExactSpelling = true)]
    private static extern uint HttpInitialize(HTTPAPI_VERSION version, uint flags, IntPtr reserved);
    [DllImport("httpapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint HttpCreateRequestQueue(HTTPAPI_VERSION version, string? name, IntPtr securityAttributes, uint flags, out IntPtr handle);
    [DllImport("httpapi.dll", ExactSpelling = true)]
    private static extern uint HttpCreateServerSession(HTTPAPI_VERSION version, out ulong sessionId, uint reserved);
    [DllImport("httpapi.dll", ExactSpelling = true)]
    private static extern uint HttpCreateUrlGroup(ulong sessionId, out IntPtr urlGroup, uint reserved);
    [DllImport("httpapi.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    private static extern uint HttpAddUrlToUrlGroup(IntPtr urlGroup, string url, ulong urlContext, uint reserved);

    internal static void Run()
    {
        var ver = new HTTPAPI_VERSION { Major = 2, Minor = 0 };
        Console.WriteLine($"RAW_VICTIM init={HttpInitialize(ver, HTTP_INITIALIZE_SERVER, IntPtr.Zero)}");
        var q = HttpCreateRequestQueue(ver, "l41victim2", IntPtr.Zero, 0, out var queue);
        var err = Marshal.GetLastWin32Error();
        Console.WriteLine($"RAW_VICTIM createqueue rc={q} err={err} handle={queue}");
        var ss = HttpCreateServerSession(ver, out var sessionId, 0);
        Console.WriteLine($"RAW_VICTIM serversession rc={ss} sid={sessionId}");
        var ug = HttpCreateUrlGroup(sessionId, out var urlGroup, 0);
        Console.WriteLine($"RAW_VICTIM urlgroup rc={ug} handle={urlGroup}");
        var add = HttpAddUrlToUrlGroup(urlGroup, "http://localhost:5142/", 0, 0);
        Console.WriteLine($"RAW_VICTIM addurl rc={add} err={Marshal.GetLastWin32Error()}");
        Console.WriteLine("RAW_VICTIM_READY (not consuming requests)");
        Thread.Sleep(TimeSpan.FromSeconds(120));
        Console.WriteLine("RAW_VICTIM_DONE (never consumed)");
    }
}
