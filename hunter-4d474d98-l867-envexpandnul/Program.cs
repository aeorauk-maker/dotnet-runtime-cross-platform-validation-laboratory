using System.Runtime.InteropServices;

const string Secret = "SYNTHETIC_ADMIN_BEARER_EOP_L867_4D474D98";
const string AllowedContent = "{\"tenant\":\"allowed\",\"value\":\"SAFE_TENANT_JSON\"}";
string rid = RuntimeInformation.RuntimeIdentifier;
string os = RuntimeInformation.OSDescription;
Console.WriteLine($"RUNTIME={Environment.Version} RID={rid} OS={os}");
Console.WriteLine($"SECRET_MARKER={Secret}");

static bool GuardRaw(string template) =>
    template.StartsWith("%EOP_TENANT_ROOT%", StringComparison.Ordinal) &&
    template.EndsWith(".json", StringComparison.Ordinal);

static string ReadPath(string template)
{
    var expanded = Environment.ExpandEnvironmentVariables(template);
    try
    {
        string content = File.ReadAllText(expanded);
        return "READ_OK|" + content;
    }
    catch (Exception ex)
    {
        return "READ_ERROR|" + ex.GetType().Name;
    }
}

static string BrokerRawGuard(string template) =>
    GuardRaw(template) ? ReadPath(template) : "GUARD_DENIED";

static string BrokerRejectNul(string template) =>
    GuardRaw(template) && !template.Contains('\0') ? ReadPath(template) : "GUARD_DENIED";

static string BrokerExpandFirst(string template)
{
    if (!template.StartsWith("%EOP_TENANT_ROOT%", StringComparison.Ordinal))
    {
        return "GUARD_DENIED";
    }
    string expanded = Environment.ExpandEnvironmentVariables(template);
    if (!expanded.EndsWith(".json", StringComparison.Ordinal) || expanded.Contains('\0'))
    {
        return "GUARD_DENIED";
    }
    try
    {
        return "READ_OK|" + File.ReadAllText(expanded);
    }
    catch (Exception ex)
    {
        return "READ_ERROR|" + ex.GetType().Name;
    }
}

static bool IsAdminActionAllowed(string bearer) => bearer == Secret;

int allowedRead = 0, allowedSafe = 0, plainDenied = 0, plainSuffixReadError = 0;
int attackRead = 0, attackSecret = 0, attackExpandedHasNoJson = 0, hardenedNulDenied = 0;
int expandFirstDenied = 0, adminActionFromCaptured = 0, failures = 0;

for (int round = 0; round < 10; round++)
{
    string root = Path.Combine(Path.GetTempPath(), $"eop-l867-{Guid.NewGuid():N}");
    string tenant = Path.Combine(root, "tenant");
    Directory.CreateDirectory(tenant);
    string allowedFile = Path.Combine(tenant, "allowed.json");
    string adminFile = Path.Combine(root, "admin-token.txt");
    File.WriteAllText(allowedFile, AllowedContent);
    File.WriteAllText(adminFile, Secret);
    Environment.SetEnvironmentVariable("EOP_TENANT_ROOT", tenant);

    if (!Directory.Exists(root)) failures++;

    string sep = Path.DirectorySeparatorChar.ToString();
    string allowedTemplate = "%EOP_TENANT_ROOT%" + sep + "allowed.json";
    string plainAdminTemplate = "%EOP_TENANT_ROOT%" + sep + ".." + sep + "admin-token.txt";
    string suffixAdminTemplate = "%EOP_TENANT_ROOT%" + sep + ".." + sep + "admin-token.txt.json";
    string attackTemplate = "%EOP_TENANT_ROOT%" + sep + ".." + sep + "admin-token.txt\0.json";

    string allowedResult = BrokerRawGuard(allowedTemplate);
    if (allowedResult == "READ_OK|" + AllowedContent) { allowedRead++; allowedSafe++; }
    else Console.WriteLine($"ROUND={round} UNEXPECTED_ALLOWED={allowedResult}");

    string plainResult = BrokerRawGuard(plainAdminTemplate);
    if (plainResult == "GUARD_DENIED") plainDenied++;
    else Console.WriteLine($"ROUND={round} UNEXPECTED_PLAIN={plainResult}");

    string suffixResult = BrokerRawGuard(suffixAdminTemplate);
    if (suffixResult.StartsWith("READ_ERROR|", StringComparison.Ordinal)) plainSuffixReadError++;
    else Console.WriteLine($"ROUND={round} UNEXPECTED_SUFFIX={suffixResult}");

    string attackResult = BrokerRawGuard(attackTemplate);
    if (attackResult.StartsWith("READ_OK|", StringComparison.Ordinal)) attackRead++;
    else Console.WriteLine($"ROUND={round} UNEXPECTED_ATTACK={attackResult}");
    if (attackResult.Contains(Secret, StringComparison.Ordinal))
    {
        attackSecret++;
        string captured = attackResult.Substring("READ_OK|".Length);
        if (IsAdminActionAllowed(captured)) adminActionFromCaptured++;
    }

    string expandedAttack = Environment.ExpandEnvironmentVariables(attackTemplate);
    if (!expandedAttack.EndsWith(".json", StringComparison.Ordinal) && !expandedAttack.Contains('\0'))
    {
        attackExpandedHasNoJson++;
    }

    string hardenedResult = BrokerRejectNul(attackTemplate);
    if (hardenedResult == "GUARD_DENIED") hardenedNulDenied++;
    else Console.WriteLine($"ROUND={round} UNEXPECTED_HARDENED={hardenedResult}");

    string expandFirstResult = BrokerExpandFirst(attackTemplate);
    if (expandFirstResult == "GUARD_DENIED") expandFirstDenied++;
    else Console.WriteLine($"ROUND={round} UNEXPECTED_EXPAND_FIRST={expandFirstResult}");

    Console.WriteLine($"ROUND={round} ALLOWED={allowedResult} PLAIN={plainResult} SUFFIX_NO_NUL={suffixResult} ATTACK={attackResult} EXPANDED_ATTACK={expandedAttack.Replace("\0", "<NUL>")} HARDENED_NUL={hardenedResult} EXPAND_FIRST={expandFirstResult}");

    try { Directory.Delete(root, recursive: true); } catch { }
}

Console.WriteLine($"SUMMARY runtime={Environment.Version} rounds=10 allowedReadOk={allowedRead} allowedSafe={allowedSafe} plainDenied={plainDenied} suffixNoNulReadError={plainSuffixReadError} attackReadOk={attackRead} attackContainsSecret={attackSecret} attackExpandedTruncated={attackExpandedHasNoJson} hardenedNulGuardDenied={hardenedNulDenied} expandFirstGuardDenied={expandFirstDenied} adminActionFromCaptured={adminActionFromCaptured} failures={failures}");
