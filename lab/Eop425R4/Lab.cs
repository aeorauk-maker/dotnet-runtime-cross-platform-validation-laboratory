using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace Eop425R4;

internal static class Lab
{
    public const int KeyCount = 20;
    public const int DaclInfo = 4;
    public const int OwnerInfo = 1;
    public const int CustomOption = 0x40000000;
    public const int PersistOption = unchecked((int)0x80000000);
    public const string BrokerMarker = "AllowedMeta";
    public const string RootDir = @"C:\eop425r4";
    public const string EkuServerAuth = "1.3.6.1.5.5.7.3.1";
    public const string EkuClientAuth = "1.3.6.1.5.5.7.3.2";
    public const string EkuCodeSigning = "1.3.6.1.5.5.7.3.3";
    public static readonly CngProvider Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;
    public static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public static string KeyName(string tag, string guid, char kind, int index = 0)
    {
        return kind == 'I'
            ? $"EOP425R4{tag}I{guid}"
            : $"EOP425R4{tag}{kind}{guid}_{index}";
    }

    public static string SySid => new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;
    public static string BaSid => new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null).Value;
    public static string BuSid => new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null).Value;

    public static string InitialSddl => $"O:SYG:SYD:P(A;;GA;;;{SySid})(A;;GA;;;{BaSid})";
    public static string UserAttackSddl(string userSid) => InitialSddl + $"(A;;GA;;;{userSid})";
    public static string GroupAttackSddl => InitialSddl + $"(A;;GA;;;{BuSid})";
    public static string OwnerUserSddl(string userSid) =>
        $"O:{userSid}G:SYD:P(A;;GA;;;{SySid})(A;;GA;;;{BaSid})(A;;GA;;;{userSid})";
    public static string OwnerAdminSddl(string adminSid) =>
        $"O:{adminSid}G:SYD:P(A;;GA;;;{SySid})(A;;GA;;;{BaSid})";

    public static byte[] Sd(string sddl)
    {
        var sd = new RawSecurityDescriptor(sddl);
        var bytes = new byte[sd.BinaryLength];
        sd.GetBinaryForm(bytes, 0);
        return bytes;
    }

    public static string B64(byte[] bytes) => Convert.ToBase64String(bytes);

    public static string SignMsg(string tag, string guid, string kind, int i) => $"EOP425-R4-SIGN:{kind}:{tag}:{guid}:{i}";
    public static string PostRestartMsg(string tag, string guid, int i) => $"EOP425-R4-POST-KEYISO:{tag}:{guid}:{i}";
    public static string OwnerSignMsg(string tag, string guid, int i) => $"EOP425-R4-OWNER:{tag}:{guid}:{i}";
    public static string OwnerAfterResetMsg(string tag, string guid, int i) => $"EOP425-R4-OWNER-AFTER-DACL-RESET:{tag}:{guid}:{i}";
    public static string DecryptSecret(string tag, string guid, int i) => $"EOP425-R4-RSA-ADMIN-SECRET:{tag}:{guid}:{i}";
    public static string TlsCanary(string tag, string guid, int i) => $"EOP425-R4-TLS-CANARY:{tag}:{guid}:{i}";
    public static string FwkMsg(string tag, string guid, int i) => $"EOP425-R4-NET48:{tag}:{guid}:{i}";
}
