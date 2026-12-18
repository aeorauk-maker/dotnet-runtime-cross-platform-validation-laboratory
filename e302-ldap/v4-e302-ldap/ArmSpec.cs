// V4-E302 inert synthetic lab arm parser. Synthetic only.
namespace V4E302LdapUltra;

internal enum AuthKind
{
    Basic,
    Negotiate,
    Ntlm,
    Anonymous,
    DefaultAuthExplicit,
}

internal sealed class ArmSpec
{
    public string Arm = "";
    public bool TlsPrimary;
    public bool RefLdaps = true;
    public string ReferralHost = "127.0.0.1";
    public bool NoReferral;
    public bool None;
    public bool WrongCert;
    public bool Replay;
    public bool ReferralResult10;
    public bool Relay;
    public string CallbackMode = "none";
    public AuthKind Auth = AuthKind.Basic;
    public bool CurrentUser;
    public string NtlmUser = "v4e302-synthetic-svc";

    public static ArmSpec Parse(string arm)
    {
        var s = new ArmSpec { Arm = arm };
        foreach (string raw in arm.Split('-', StringSplitOptions.RemoveEmptyEntries))
        {
            string t = raw.ToLowerInvariant();
            switch (t)
            {
                case "basic": s.Auth = AuthKind.Basic; break;
                case "neg": s.Auth = AuthKind.Negotiate; break;
                case "negcur": s.Auth = AuthKind.Negotiate; s.CurrentUser = true; break;
                case "ntlm": s.Auth = AuthKind.Ntlm; break;
                case "anon": s.Auth = AuthKind.Anonymous; break;
                case "authdefault": s.Auth = AuthKind.DefaultAuthExplicit; break;
                case "tls": s.TlsPrimary = true; break;
                case "plain": s.TlsPrimary = false; break;
                case "host": s.ReferralHost = "ref-target.test"; break;
                case "ip": s.ReferralHost = "127.0.0.2"; break;
                case "refldaps": s.RefLdaps = true; break;
                case "refldap": s.RefLdaps = false; break;
                case "noref": s.NoReferral = true; break;
                case "none": s.None = true; break;
                case "wrongcert": s.WrongCert = true; break;
                case "replay": s.Replay = true; break;
                case "relay": s.Relay = true; break;
                case "callbackdeny": s.CallbackMode = "deny"; break;
                case "callbackanon": s.CallbackMode = "anon"; break;
                case "callbackallow": s.CallbackMode = "allow"; break;
                case "repair": s.CallbackMode = "repairanon"; break;
                case "repairability": s.CallbackMode = "repairability"; break;
                case "ref10": s.ReferralResult10 = true; break;
                case "default": break;
                default: break;
            }
        }
        return s;
    }
}
