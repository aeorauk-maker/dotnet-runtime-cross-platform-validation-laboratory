using System.Security.Principal;

static bool DenylistRejects(string s) => s.Equals("S-1-5-32-544", StringComparison.OrdinalIgnoreCase);
static bool AllowlistPasses(string s) => s.EndsWith("-1001", StringComparison.Ordinal);

string admin = "S-1-5-32-544";
string users = "S-1-5-32-545";
string maliciousAdmin = admin + "\0-1001";
string maliciousUsers = users + "\0-1001";
string invalidSuffix = admin + "-1001";

int rounds = 10;
int denylistBypass = 0, allowlistPass = 0, resolvedAdmin = 0, yesWellKnown = 0;
int plainAdminDenied = 0, usersResolvedNotAdmin = 0, noNulSuffixDifferentNotAdmin = 0, controlAdminWellKnown = 0;
for (int i = 0; i < rounds; i++)
{
    if (!DenylistRejects(maliciousAdmin)) denylistBypass++;
    if (AllowlistPasses(maliciousAdmin)) allowlistPass++;
    var sid = new SecurityIdentifier(maliciousAdmin);
    if (sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) resolvedAdmin++;
    if (sid.Equals(new SecurityIdentifier(admin))) yesWellKnown++;
    if (DenylistRejects(admin)) plainAdminDenied++;
    var usid = new SecurityIdentifier(maliciousUsers);
    if (!usid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && usid.IsWellKnown(WellKnownSidType.BuiltinUsersSid)) usersResolvedNotAdmin++;
    var noNulSid = new SecurityIdentifier(invalidSuffix);
    if (!noNulSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && noNulSid.Value == invalidSuffix) noNulSuffixDifferentNotAdmin++;
    if (new SecurityIdentifier(admin).IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) controlAdminWellKnown++;
}
Console.WriteLine($"RUNTIME={Environment.Version} RID={System.Runtime.InteropServices.RuntimeInformation.RuntimeIdentifier}");
Console.WriteLine($"rounds={rounds} denylistBypass={denylistBypass} allowlistPass={allowlistPass} resolvedAdmin={resolvedAdmin} equalsAdminSid={yesWellKnown}");
Console.WriteLine($"controls: plainAdminDenied={plainAdminDenied} usersNulResolvesUsersNotAdmin={usersResolvedNotAdmin} noNulSuffixResolvesDifferentNotAdmin={noNulSuffixDifferentNotAdmin} controlAdminWellKnown={controlAdminWellKnown}");
Console.WriteLine($"maliciousValue={new SecurityIdentifier(maliciousAdmin).Value} adminValue={new SecurityIdentifier(admin).Value} usersNulValue={new SecurityIdentifier(maliciousUsers).Value} noNulSuffixValue={new SecurityIdentifier(invalidSuffix).Value}");
