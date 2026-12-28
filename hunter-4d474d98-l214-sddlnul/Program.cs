using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;

static bool Guard(string s) => s.StartsWith("D:", StringComparison.Ordinal) && s.EndsWith("(D;;GA;;;BA)", StringComparison.Ordinal);

static (int count, bool allowAu, bool denyBa, string sids) Inspect(string sddl)
{
    var sd = new RawSecurityDescriptor(sddl);
    var acl = sd.DiscretionaryAcl!;
    var sids = new List<string>();
    bool allowAu = false, denyBa = false;
    for (int i = 0; i < acl.Count; i++)
    {
        if (acl[i] is CommonAce ace)
        {
            string sid = ace.SecurityIdentifier.Value;
            sids.Add(sid + ":" + ace.AceType);
            if (sid == "S-1-5-11" && ace.AceType == AceType.AccessAllowed) allowAu = true;
            if (sid == "S-1-5-32-544" && ace.AceType == AceType.AccessDenied) denyBa = true;
        }
    }
    return (acl.Count, allowAu, denyBa, string.Join(",", sids));
}

string allowAu = "D:(A;;GA;;;AU)";
string denyAdmin = "(D;;GA;;;BA)";
string malicious = allowAu + "\0" + denyAdmin;
string noNul = allowAu + denyAdmin;
string safeOnly = "D:" + denyAdmin;

int rounds = 10;
int malGuard = 0, malTruncated = 0, noNulGuard = 0, noNulKeepsDeny = 0, safeGuard = 0, safeDeny = 0, fileApplied = 0, fileAllowAu = 0, fileDenyBa = 0;
for (int i = 0; i < rounds; i++)
{
    if (Guard(malicious)) malGuard++;
    var m = Inspect(malicious);
    if (m.count == 1 && m.allowAu && !m.denyBa) malTruncated++;
    if (Guard(noNul)) noNulGuard++;
    var n = Inspect(noNul);
    if (n.count == 2 && n.allowAu && n.denyBa) noNulKeepsDeny++;
    if (Guard(safeOnly)) safeGuard++;
    var s = Inspect(safeOnly);
    if (s.count == 1 && !s.allowAu && s.denyBa) safeDeny++;

    string tmp = Path.GetTempFileName();
    try
    {
        var fs = new FileSecurity();
        fs.SetSecurityDescriptorSddlForm(malicious);
        new FileInfo(tmp).SetAccessControl(fs);
        var readBack = new FileSecurity(tmp, AccessControlSections.Access);
        var rules = readBack.GetAccessRules(true, true, typeof(SecurityIdentifier));
        bool allowAuRule = false, denyBaRule = false;
        foreach (FileSystemAccessRule rule in rules)
        {
            string sid = ((SecurityIdentifier)rule.IdentityReference).Value;
            if (sid == "S-1-5-11" && rule.AccessControlType == AccessControlType.Allow) allowAuRule = true;
            if (sid == "S-1-5-32-544" && rule.AccessControlType == AccessControlType.Deny) denyBaRule = true;
        }
        fileApplied++;
        if (allowAuRule) fileAllowAu++;
        if (denyBaRule) fileDenyBa++;
    }
    finally { File.Delete(tmp); }
}
Console.WriteLine($"RUNTIME={Environment.Version} RID={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}");
Console.WriteLine($"malicious guardPass={malGuard} parsedPrefixOnly={malTruncated}");
Console.WriteLine($"controls: noNulGuardPass={noNulGuard} noNulKeepsDeny={noNulKeepsDeny} safeOnlyGuardPass={safeGuard} safeOnlyDeny={safeDeny}");
Console.WriteLine($"fileApply count={fileApplied} allowAuthenticatedUsers={fileAllowAu} denyAdmins={fileDenyBa}");
var mm = Inspect(malicious);
Console.WriteLine($"maliciousDacl count={mm.count} allowAu={mm.allowAu} denyBa={mm.denyBa} aces={mm.sids}");
var nn = Inspect(noNul);
Console.WriteLine($"noNulDacl count={nn.count} allowAu={nn.allowAu} denyBa={nn.denyBa} aces={nn.sids}");
