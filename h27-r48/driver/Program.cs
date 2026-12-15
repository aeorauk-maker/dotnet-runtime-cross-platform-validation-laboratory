// H27 R48 - inert reflection arm driver. Loads ONE assembled IL fixture and invokes ONE static
// arm in a fresh process, so a JIT crash kills only this arm's process. Synthetic only.
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;

static string Fmt(object? r) => r switch
{
    long l => $"0x{l:X16}",
    int i => $"0x{i:X8}",
    null => "null",
    _ => $"<{r.GetType().FullName}>",
};

if (args.Length < 2)
{
    Console.WriteLine("USAGE: armdriver <assembly> <method> [typeArg|-] [int64arg|-]");
    return 3;
}

string asmPath = Path.GetFullPath(args[0]);
string methodName = args[1];
string typeArgName = args.Length > 2 && args[2] != "-" ? args[2] : "-";
string valueArg = args.Length > 3 && args[3] != "-" ? args[3] : "-";

Console.WriteLine($"DRIVER_FRAMEWORK={RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"DRIVER_ASSEMBLY={asmPath}");
Assembly asm = Assembly.LoadFrom(asmPath);
Type? t = asm.GetType("H27R48.GenericCtxProbe");
if (t is null)
{
    Console.WriteLine("ARM_RESULT=NO_TYPE");
    return 3;
}

MethodInfo? m = t.GetMethod(methodName, BindingFlags.Public | BindingFlags.Static);
if (m is null)
{
    Console.WriteLine("ARM_RESULT=NO_METHOD");
    return 3;
}

if (typeArgName != "-")
{
    Type? typeArg = typeArgName switch
    {
        "string" => typeof(string),
        "object" => typeof(object),
        "int" => typeof(int),
        "long" => typeof(long),
        _ => Type.GetType(typeArgName),
    };
    if (typeArg is null)
    {
        Console.WriteLine("ARM_RESULT=BAD_TYPEARG");
        return 3;
    }
    m = m.MakeGenericMethod(typeArg);
}

object?[] invokeArgs = Array.Empty<object?>();
if (valueArg != "-")
{
    string raw = valueArg.StartsWith("0x", StringComparison.OrdinalIgnoreCase) ? valueArg[2..] : valueArg;
    if (!long.TryParse(raw, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long parsed))
    {
        Console.WriteLine($"ARM_RESULT=BAD_VALUEARG({valueArg})");
        return 3;
    }
    invokeArgs = new object?[] { parsed };
}

string label = $"{methodName}<{(typeArgName == "-" ? "" : typeArgName)}>";
Console.WriteLine($"ARM_INVOKE={label}");
try
{
    object? r = m.Invoke(null, invokeArgs);
    if (m.ReturnType == typeof(object))
    {
        // Deliberately do not touch a reference-returned value on the type-confusion arm.
        Console.WriteLine($"ARM_RESULT={label} OK OBJECTRETURNED");
        return 100;
    }
    Console.WriteLine($"ARM_RESULT={label} OK VALUE={Fmt(r)}");
    return 100;
}
catch (TargetInvocationException tie) when (tie.InnerException is not null)
{
    Console.WriteLine($"ARM_RESULT={label} EXCEPTION={tie.InnerException.GetType().FullName}");
    return tie.InnerException is InvalidProgramException ? 0 : 2;
}
catch (Exception ex)
{
    Console.WriteLine($"ARM_RESULT={label} EXCEPTION={ex.GetType().FullName}");
    return 2;
}
