using System;
using System.IO;

namespace E41Q16Gadget;

/// <summary>
/// Inert, synthetic app-local stand-in for the missing Q16 gadget. It only records that
/// its static constructor and static Null getter executed and probes the runtime's
/// SerializationGuard boundary on lab-local paths passed by the harness.
/// No real target, credential, customer data or production system is touched.
/// </summary>
public sealed class Gadget
{
    static Gadget()
    {
        string info = $"E41_Q16_GADGET_CCTOR uid={Environment.UserName} pid={Environment.ProcessId} runtime={Environment.Version} utc={DateTime.UtcNow:o}";
        Environment.SetEnvironmentVariable("E41_Q16_CCTOR", info);
        Console.WriteLine($"[gadget cctor] {info}");

        string? marker = Environment.GetEnvironmentVariable("E41_Q16_MARKER");
        if (!string.IsNullOrEmpty(marker))
        {
            try
            {
                File.WriteAllText(marker, info + "\n");
                Console.WriteLine("[gadget cctor] File.WriteAllText marker succeeded");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[gadget cctor] File.WriteAllText marker blocked: {ex.GetType().FullName}");
            }

            try
            {
                Directory.CreateDirectory(Path.Combine(Path.GetDirectoryName(marker)!, "q16_gadget_dir"));
                Console.WriteLine("[gadget cctor] Directory.CreateDirectory succeeded");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[gadget cctor] Directory.CreateDirectory failed: {ex.GetType().FullName}");
            }

            try
            {
                File.Delete(marker + ".victim");
                Console.WriteLine("[gadget cctor] File.Delete victim succeeded");
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[gadget cctor] File.Delete victim failed: {ex.GetType().FullName}");
            }
        }
    }

    public static object Null
    {
        get
        {
            Environment.SetEnvironmentVariable("E41_Q16_GETTER", $"1 uid={Environment.UserName} pid={Environment.ProcessId}");
            Console.WriteLine("[gadget getter] static Null getter executed");
            return new Gadget();
        }
    }
}
