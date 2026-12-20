using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;

Console.WriteLine($"Framework={RuntimeInformation.FrameworkDescription}");
Console.WriteLine($"Runtime={Environment.Version} OS={RuntimeInformation.RuntimeIdentifier}");
Console.WriteLine($"Culture={CultureInfo.CurrentCulture.Name} InvariantMode={AppContext.TryGetSwitch("System.Globalization.Invariant", out var inv) && inv}");
Console.WriteLine($"SqlClient={typeof(Microsoft.Data.SqlClient.SqlConnection).Assembly.GetName().Version}");
Console.WriteLine();

(string Name, string Base, string Variant)[] cases =
{
    ("kelvin-host", "https://mykeys.vault.example/keys/key1", "https://my\u212Aeys.vault.example/keys/key1"),
    ("longs-host", "https://mykeys.vault.example/keys/key1", "https://mykey\u017F.vault.example/keys/key1"),
    ("sharp-s-host", "https://mydbss.vault.example/keys/key1", "https://mydb\u00DF.vault.example/keys/key1"),
    ("fullwidth-host", "https://mykeys.vault.example/keys/key1", "https://\uFF4D\uFF59\uFF4B\uFF45\uFF59\uFF53.vault.example/keys/key1"),
    ("fi-ligature-host", "https://myfiles.vault.example/keys/key1", "https://my\uFB01les.vault.example/keys/key1"),
    ("kelvin-path", "https://mykeys.vault.example/keys/key1", "https://mykeys.vault.example/keys/\u212Aey1"),
    ("nfd-path", "https://mykeys.vault.example/keys/caf\u00E9", "https://mykeys.vault.example/keys/cafe\u0301"),
    ("negative-otherhost", "https://mykeys.vault.example/keys/key1", "https://other.vault.example/keys/key1"),
};

var asm = typeof(Microsoft.Data.SqlClient.SqlConnection).Assembly;
var util = asm.GetType("Microsoft.Data.SqlClient.SqlSecurityUtility");
var guard = util?.GetMethod("ThrowIfKeyPathIsNotTrustedForServer",
    BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public, null,
    new[] { typeof(string), typeof(string) }, null);
Console.WriteLine($"GuardMethodFound={guard is not null} Type={util?.FullName}");
Console.WriteLine();

foreach (var (name, basePath, variant) in cases)
{
    bool invEq = string.Equals(variant, basePath, StringComparison.InvariantCultureIgnoreCase);
    bool ordEq = string.Equals(variant, basePath, StringComparison.OrdinalIgnoreCase);
    bool ordExact = string.Equals(variant, basePath, StringComparison.Ordinal);
    string uriText;
    try
    {
        var b = new Uri(basePath);
        var v = new Uri(variant);
        uriText = $"UriOk=True HostDiff={!string.Equals(v.Host, b.Host, StringComparison.Ordinal)} IdnDiff={!string.Equals(v.IdnHost, b.IdnHost, StringComparison.Ordinal)} Host={v.Host} IdnHost={v.IdnHost} AbsoluteUri={v.AbsoluteUri}";
    }
    catch (Exception ex)
    {
        uriText = $"UriOk=False {ex.GetType().Name}";
    }
    bool accepted = false;
    string guardText = "not-run";
    if (guard is not null)
    {
        Microsoft.Data.SqlClient.SqlConnection.ColumnEncryptionTrustedMasterKeyPaths["srv1"] = new List<string> { basePath };
        try
        {
            guard.Invoke(null, new object[] { "srv1", variant });
            accepted = true;
            guardText = "GUARD-ACCEPTED";
        }
        catch (TargetInvocationException tie)
        {
            guardText = $"GUARD-REJECTED {tie.InnerException?.GetType().Name}";
        }
        finally
        {
            Microsoft.Data.SqlClient.SqlConnection.ColumnEncryptionTrustedMasterKeyPaths.Remove("srv1");
        }
    }
    Console.WriteLine($"CASE={name} InvariantIgnoreCaseEq={invEq} OrdinalIgnoreCaseEq={ordEq} OrdinalEq={ordExact} {guardText} {uriText}");
}
Console.WriteLine();
Console.WriteLine("RepairControl=OrdinalIgnoreCase equality would reject every Unicode variant whose OrdinalIgnoreCaseEq is False.");
