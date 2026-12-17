using System.Runtime.InteropServices;
using System.Security.Cryptography;

internal static class Program
{
    [DllImport("q18probe", EntryPoint = "probe_ver")]
    private static extern IntPtr ProbeVer();

    private static string HostSha256()
    {
        using FileStream s = File.OpenRead(Environment.ProcessPath!);
        return Convert.ToHexString(SHA256.HashData(s));
    }

    private static void Main()
    {
        string? lib = Marshal.PtrToStringAnsi(ProbeVer());
        Console.WriteLine($"Q18_PROBE={lib}");
        Console.WriteLine($"Q18_SELF={Environment.ProcessPath}");
        Console.WriteLine($"Q18_HOST_SHA256={HostSha256()}");
        Console.WriteLine($"Q18_FRAMEWORK={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"Q18_OS={RuntimeInformation.OSDescription}");
        Console.WriteLine($"Q18_BASE_DIR={AppContext.BaseDirectory}");
    }
}
