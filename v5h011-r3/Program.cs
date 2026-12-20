using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace V5H011R3;

internal static class Program
{
    private const string Endpoint = "vault.example";
    private const string BaseUrl = "https://mykeys.vault.example/keys/key1";

    private static readonly CompareInfo InvCmp = CultureInfo.InvariantCulture.CompareInfo;

    private static MethodInfo? s_guard;
    private static MethodInfo? s_validate;
    private static MethodInfo? s_parse;
    private static SqlColumnEncryptionAzureKeyVaultProvider? s_custom;
    private static SqlColumnEncryptionAzureKeyVaultProvider? s_default;
    private static string s_defaultSuffix = string.Empty;

    private static int s_assigned;
    private static int s_syntaxCount;
    private static int s_guardAccepted;
    private static int s_defaultGuardAccepted;
    private static int s_idnChanged;
    private static int s_idnChangedProviderAccepted;
    private static int s_idnChangedFixedAccepted;
    private static int s_idnChangedOrdinalIgnoreAccepted;
    private static int s_idnChangedNonPunycode;
    private static int s_idnChangedValidVaultName;
    private static int s_idnChangedDefault;
    private static int s_idnChangedDefaultAccepted;
    private static int s_sameHostAccepted;
    private static int s_sameHostProviderAccepted;
    private static int s_sameHostKeyNameChanged;
    private static int s_acceptedOrdinalIgnore;
    private static int s_acceptedOrdinal;
    private static int s_syntaxGuardAccepted;
    private static int s_syntaxIdnChanged;
    private static int s_syntaxProviderAccepted;

    private static readonly List<Equiv> s_equivs = new();
    private static readonly HashSet<(int Cp, string Target)> s_seen = new();
    private static readonly HashSet<(int Cp, string Variant)> s_seenSyntax = new();
    private static readonly List<SyntaxVariant> s_syntax = new();
    private static readonly List<string> s_hostChangeRows = new();
    private static readonly List<string> s_defaultHostChangeRows = new();
    private static readonly List<string> s_sameHostExamples = new();

    private enum Kind
    {
        Sub,
        Multi,
        Nfkc,
        Insert,
    }

    private sealed record Equiv(int Cp, string Target, Kind Kind, string CpStr);

    private sealed record SyntaxVariant(int Cp, string Kind, string Trusted, string Variant, string CpStr);

    private sealed class MockCredential : TokenCredential
    {
        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken = default)
            => new("synthetic-token", DateTimeOffset.UtcNow.AddHours(1));

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken = default)
            => new(GetToken(requestContext, cancellationToken));
    }

    public static int Main()
    {
        Console.WriteLine($"Framework={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"Runtime={Environment.Version} OS={RuntimeInformation.RuntimeIdentifier}");
        Console.WriteLine($"Culture={CultureInfo.CurrentCulture.Name} InvariantMode={AppContext.TryGetSwitch("System.Globalization.Invariant", out bool inv) && inv}");
        Console.WriteLine($"Unicode={typeof(CharUnicodeInfo).Assembly.GetName().Version}");

        var sqlAsm = typeof(SqlConnection).Assembly;
        var akvAsm = typeof(SqlColumnEncryptionAzureKeyVaultProvider).Assembly;
        Console.WriteLine($"SqlClient={sqlAsm.GetName().Version} AKV={akvAsm.GetName().Version}");

        s_guard = sqlAsm.GetType("Microsoft.Data.SqlClient.SqlSecurityUtility")
            ?.GetMethod("ThrowIfKeyPathIsNotTrustedForServer",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public,
                binder: null,
                types: new[] { typeof(string), typeof(string) },
                modifiers: null);
        s_validate = typeof(SqlColumnEncryptionAzureKeyVaultProvider)
            .GetMethod("ValidateNonEmptyAKVPath", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
        var crypt = akvAsm.GetType("Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider.AzureSqlKeyCryptographer");
        s_parse = crypt?.GetMethod("ParseAKVPath", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);
        Console.WriteLine($"GuardFound={s_guard is not null} ValidateFound={s_validate is not null} ParseFound={s_parse is not null}");
        if (s_guard is null || s_validate is null || s_parse is null)
        {
            Console.WriteLine("PROBE_INCOMPLETE");
            return 2;
        }

        s_custom = new SqlColumnEncryptionAzureKeyVaultProvider(new MockCredential(), Endpoint);
        s_default = new SqlColumnEncryptionAzureKeyVaultProvider(new MockCredential());
        s_defaultSuffix = s_default.TrustedEndPoints[0];
        Console.WriteLine($"CustomEndpointCount={s_custom.TrustedEndPoints.Length} DefaultEndpointCount={s_default.TrustedEndPoints.Length}");

        Console.WriteLine();
        Console.WriteLine("== CONTROLS ==");
        Control("exact", BaseUrl, BaseUrl);
        Control("other-host", BaseUrl, "https://other.vault.example/keys/key1");
        Control("suffix-boundary", BaseUrl, "https://evilvault.example/keys/key1");
        Control("ascii-case", BaseUrl, "https://MYKEYS.VAULT.EXAMPLE/keys/KEY1");
        Console.WriteLine($"CONTROL unconfigured-allowlist accepts={UnconfiguredGuard(BaseUrl)} (documented opt-in prerequisite)");
        Console.WriteLine($"CONTROL suffix-boundary providerOld={Prov(s_custom, "https://evilvault.example/keys/key1")} providerFixed={FixedAllows(new Uri("https://evilvault.example/keys/key1"), Endpoint)}");
        Console.WriteLine($"CONTROL default-host providerOld={Prov(s_default, "https://mykeys." + s_defaultSuffix + "/keys/key1")}");

        Console.WriteLine();
        Console.WriteLine("== PATH CASES ==");
        PathCase("kelvin-path", "https://mykeys.vault.example/keys/key1", "https://mykeys.vault.example/keys/\u212Aey1");
        PathCase("nfd-path", "https://mykeys.vault.example/keys/caf\u00E9", "https://mykeys.vault.example/keys/cafe\u0301");
        PathCase("ascii-case-key", "https://mykeys.vault.example/keys/key1", "https://mykeys.vault.example/keys/KEY1");
        PathCase("negative-otherhost", "https://mykeys.vault.example/keys/key1", "https://other.vault.example/keys/key1");
        PathCase("negative-otherkey", "https://mykeys.vault.example/keys/key1", "https://mykeys.vault.example/keys/key2");
        Console.WriteLine($"PATHCASE default kelvin providerOld={Prov(s_default, "https://mykeys." + s_defaultSuffix + "/keys/\u212Aey1")}");
        Console.WriteLine($"PATHCASE default nfd providerOld={Prov(s_default, "https://mykeys." + s_defaultSuffix + "/keys/cafe\u0301")}");

        Console.WriteLine();
        Console.WriteLine("== DISCOVERY ==");
        Discover();
        Console.WriteLine($"AssignedCodePoints={s_assigned} EquivalencePairs={s_equivs.Count} SyntaxVariants={s_syntax.Count}");

        Console.WriteLine();
        Console.WriteLine("== KNOWN CODEPOINT COVERAGE ==");
        int[] known =
        {
            0x212A, // Kelvin sign
            0xFB01, // fi ligature
            0xFB02, // fl ligature
            0x00DF, // sharp s
            0x1E9E, // capital sharp s
            0x017F, // long s
            0x0130, // dotted capital I
            0x0131, // dotless i
            0x200B, // zero width space
            0x00AD, // soft hyphen
            0xFF4B, // fullwidth k
            0x2010, // hyphen
            0x2024, // one dot leader
            0x3002, // ideographic full stop
            0xFF0E, // fullwidth full stop
        };
        foreach (int cp in known)
        {
            string s = char.ConvertFromUtf32(cp);
            int matches = s_equivs.Count(e => e.Cp == cp);
            string shapes = string.Join(",", s_equivs.Where(e => e.Cp == cp).Select(e => $"{e.Kind}:{Escape(e.Target)}").Take(6));
            bool eqAny = false;
            foreach (string t in new[] { "a", "k", "s", "i", "f", "fi", "ss", "ae", ".", "/", ":" })
            {
                if (string.Equals(s, t, StringComparison.InvariantCultureIgnoreCase)) { eqAny = true; break; }
            }
            Console.WriteLine($"KNOWNCP=U+{cp:X4} EquivPairs={matches} InlineEquiv={eqAny} Shapes={shapes}");
        }

        Console.WriteLine();
        Console.WriteLine("== EVALUATION ==");
        Evaluate();

        Console.WriteLine();
        Console.WriteLine("== HOST CHANGE ROWS (CUSTOM ENDPOINT) ==");
        int show = Math.Min(s_hostChangeRows.Count, 80);
        for (int i = 0; i < show; i++) Console.WriteLine(s_hostChangeRows[i]);
        Console.WriteLine($"HOST_CHANGE_ROWS_TOTAL={s_hostChangeRows.Count} SHOWN={show}");

        Console.WriteLine();
        Console.WriteLine("== SAME-HOST ACCEPTED EXAMPLES ==");
        foreach (string row in s_sameHostExamples) Console.WriteLine(row);

        Console.WriteLine();
        Console.WriteLine("== DEFAULT ENDPOINT HOST CHANGE ROWS ==");
        int showDefault = Math.Min(s_defaultHostChangeRows.Count, 40);
        for (int i = 0; i < showDefault; i++) Console.WriteLine(s_defaultHostChangeRows[i]);
        Console.WriteLine($"DEFAULT_HOST_CHANGE_ROWS_TOTAL={s_defaultHostChangeRows.Count} SHOWN={showDefault}");

        Console.WriteLine();
        Console.WriteLine("== SUMMARY ==");
        Console.WriteLine($"SCANNED_ASSIGNED_CODEPOINTS={s_assigned}");
        Console.WriteLine($"EQUIV_PAIRS={s_equivs.Count} SYNTAX_VARIANTS={s_syntax.Count}");
        Console.WriteLine($"GUARD_ACCEPTED_CUSTOM={s_guardAccepted} GUARD_ACCEPTED_DEFAULT={s_defaultGuardAccepted}");
        Console.WriteLine($"SYNTAX_GUARD_ACCEPTED={s_syntaxGuardAccepted} SYNTAX_IDN_CHANGED={s_syntaxIdnChanged} SYNTAX_PROVIDER_ACCEPTED={s_syntaxProviderAccepted}");
        Console.WriteLine($"HOST_CHANGED_CUSTOM={s_idnChanged} HOST_CHANGED_DEFAULT={s_idnChangedDefault}");
        Console.WriteLine($"HOST_CHANGED_PROVIDER_ACCEPTED_CUSTOM={s_idnChangedProviderAccepted}");
        Console.WriteLine($"HOST_CHANGED_PROVIDER_ACCEPTED_DEFAULT={s_idnChangedDefaultAccepted}");
        Console.WriteLine($"HOST_CHANGED_FIXED_ENDPOINT_POLICY_ACCEPTED_CUSTOM={s_idnChangedFixedAccepted}");
        Console.WriteLine($"HOST_CHANGED_ORDINALIGNORE_EQ_CUSTOM={s_idnChangedOrdinalIgnoreAccepted}");
        Console.WriteLine($"HOST_CHANGED_NON_PUNYCODE={s_idnChangedNonPunycode} HOST_CHANGED_VALID_VAULT_NAME={s_idnChangedValidVaultName}");
        Console.WriteLine($"SAME_HOST_ACCEPTED_CUSTOM={s_sameHostAccepted} SAME_HOST_PROVIDER_ACCEPTED={s_sameHostProviderAccepted} SAME_HOST_KEYNAME_CHANGED={s_sameHostKeyNameChanged}");
        Console.WriteLine($"REPAIR_ORDINALIGNORE_ACCEPTED={s_acceptedOrdinalIgnore} OF_GUARD_ACCEPTED={s_guardAccepted}");
        Console.WriteLine($"REPAIR_ORDINAL_EXACT_ACCEPTED={s_acceptedOrdinal}");
        Console.WriteLine($"RESULT={(s_idnChangedProviderAccepted == 0 && s_syntaxProviderAccepted == 0 && s_idnChangedDefaultAccepted == 0 ? "NO_CREDENTIAL_DESTINATION_HOST_CHANGE_MEASURED" : "HOST_DESTINATION_CHANGE_MEASURED")}");
        Console.WriteLine($"PROBE_COMPLETE");
        return 0;
    }

    private static void Control(string label, string trusted, string variant)
    {
        bool guard = Guard(trusted, variant);
        bool uriOk = Uri.TryCreate(variant, UriKind.Absolute, out Uri? u);
        bool prov = Prov(s_custom!, variant);
        bool fixedOk = uriOk && FixedAllows(u!, Endpoint);
        bool provDefault = Prov(s_default!, variant);
        Console.WriteLine($"CONTROL name={label} guard={(guard ? "ACCEPT" : "REJECT")} uriOk={uriOk} providerOldCustom={(prov ? "ACCEPT" : "REJECT")} providerFixedCustom={(fixedOk ? "ACCEPT" : "REJECT")} providerOldDefault={(provDefault ? "ACCEPT" : "REJECT")}");
    }

    private static void PathCase(string label, string trusted, string variant)
    {
        bool guard = Guard(trusted, variant);
        bool inv = string.Equals(variant, trusted, StringComparison.InvariantCultureIgnoreCase);
        bool ordIgnore = string.Equals(variant, trusted, StringComparison.OrdinalIgnoreCase);
        bool prov = Prov(s_custom!, variant);
        var bp = Parse(trusted);
        var vp = Parse(variant);
        bool hostSame = bp is not null && vp is not null && string.Equals(bp.Value.VaultIdnHost, vp.Value.VaultIdnHost, StringComparison.OrdinalIgnoreCase);
        bool keySame = bp is not null && vp is not null && string.Equals(bp.Value.KeyName, vp.Value.KeyName, StringComparison.Ordinal);
        Console.WriteLine($"PATHCASE name={label} invEq={inv} guard={(guard ? "ACCEPT" : "REJECT")} ordIgnoreEq={ordIgnore} providerOld={(prov ? "ACCEPT" : "REJECT")} vaultHostSame={hostSame} keyNameSame={keySame} keyNameHex={Hex(vp?.KeyName ?? string.Empty)} vaultHostHex={Hex(vp?.VaultIdnHost ?? string.Empty)}");
    }

    private static void Discover()
    {
        var single = new List<string>();
        for (char c = 'a'; c <= 'z'; c++) single.Add(c.ToString());
        for (char c = '0'; c <= '9'; c++) single.Add(c.ToString());
        single.Add("-");
        single.Add(".");

        var multi = new List<string>
        {
            "fi", "ff", "fl", "ffi", "ffl", "ss", "st", "ae", "oe", "ue",
            "ij", "am", "pm", "tel", "fax", "a.m.", "p.m."
        };

        for (int cp = 0x80; cp <= 0x10FFFF; cp++)
        {
            if (cp >= 0xD800 && cp <= 0xDFFF) continue;
            UnicodeCategory category;
            try { category = CharUnicodeInfo.GetUnicodeCategory(cp); }
            catch { continue; }
            if (category == UnicodeCategory.OtherNotAssigned) continue;

            string s = char.ConvertFromUtf32(cp);
            s_assigned++;

            foreach (string t in single)
            {
                if (!string.Equals(s, t, StringComparison.InvariantCultureIgnoreCase)) continue;
                TryAdd(cp, t, Kind.Sub, s);
            }

            foreach (string t in multi)
            {
                if (!string.Equals(s, t, StringComparison.InvariantCultureIgnoreCase)) continue;
                TryAdd(cp, t, Kind.Multi, s);
            }

            string nfkc = s.Normalize(NormalizationForm.FormKC);
            if (!string.Equals(nfkc, s, StringComparison.Ordinal)
                && nfkc.Length is > 0 and <= 10
                && IsHostSafe(nfkc)
                && string.Equals(s, nfkc, StringComparison.InvariantCultureIgnoreCase))
            {
                TryAdd(cp, nfkc.ToLowerInvariant(), Kind.Nfkc, s);
            }

            string upper = s.ToUpperInvariant();
            if (!string.Equals(upper, s, StringComparison.Ordinal)
                && upper.Length is > 0 and <= 4
                && IsHostSafe(upper)
                && string.Equals(s, upper, StringComparison.InvariantCultureIgnoreCase))
            {
                TryAdd(cp, upper.ToLowerInvariant(), Kind.Nfkc, s);
            }

            if (InvCmp.Compare(s, string.Empty, CompareOptions.IgnoreCase) == 0)
            {
                string variant = "https://my" + s + "keys." + Endpoint + "/keys/key1";
                if (string.Equals(variant, BaseUrl, StringComparison.InvariantCultureIgnoreCase))
                {
                    TryAddInsert(cp, s);
                }
            }

            if (string.Equals(s, "/", StringComparison.InvariantCultureIgnoreCase))
            {
                for (int i = 0; i < BaseUrl.Length; i++)
                {
                    if (BaseUrl[i] != '/') continue;
                    string variant = BaseUrl[..i] + s + BaseUrl[(i + 1)..];
                    if (string.Equals(variant, BaseUrl, StringComparison.InvariantCultureIgnoreCase))
                    {
                        AddSyntax(new SyntaxVariant(cp, $"slash-{i}", BaseUrl, variant, s));
                    }
                }
            }

            if (string.Equals(s, ":", StringComparison.InvariantCultureIgnoreCase))
            {
                int i = BaseUrl.IndexOf(':');
                if (i >= 0)
                {
                    string variant = BaseUrl[..i] + s + BaseUrl[(i + 1)..];
                    if (string.Equals(variant, BaseUrl, StringComparison.InvariantCultureIgnoreCase))
                    {
                        AddSyntax(new SyntaxVariant(cp, "colon", BaseUrl, variant, s));
                    }
                }
            }
        }
    }

    private static void TryAdd(int cp, string target, Kind kind, string cpStr)
    {
        if (!s_seen.Add((cp, target))) return;
        string baseHost = "my" + target + "keys." + Endpoint;
        string variantHost = "my" + cpStr + "keys." + Endpoint;
        string trusted = "https://" + baseHost + "/keys/key1";
        string variant = "https://" + variantHost + "/keys/key1";
        if (!string.Equals(variant, trusted, StringComparison.InvariantCultureIgnoreCase)) return;
        s_equivs.Add(new Equiv(cp, target, kind, cpStr));
    }

    private static void TryAddInsert(int cp, string cpStr)
    {
        if (!s_seen.Add((cp, string.Empty))) return;
        s_equivs.Add(new Equiv(cp, string.Empty, Kind.Insert, cpStr));
    }

    private static void AddSyntax(SyntaxVariant v)
    {
        if (!s_seenSyntax.Add((v.Cp, v.Variant))) return;
        s_syntax.Add(v);
        s_syntaxCount++;
    }

    private static void Evaluate()
    {
        foreach (Equiv e in s_equivs)
        {
            EvaluateEquiv(e, isDefault: false);
            EvaluateEquiv(e, isDefault: true);
        }

        foreach (SyntaxVariant v in s_syntax)
        {
            EvaluateSyntax(v);
        }
    }

    private static void EvaluateEquiv(Equiv e, bool isDefault)
    {
        string endpoint = isDefault ? s_defaultSuffix : Endpoint;
        string trusted;
        string variant;
        if (e.Kind == Kind.Insert)
        {
            trusted = "https://mykeys." + endpoint + "/keys/key1";
            variant = "https://my" + e.CpStr + "keys." + endpoint + "/keys/key1";
        }
        else
        {
            trusted = "https://my" + e.Target + "keys." + endpoint + "/keys/key1";
            variant = "https://my" + e.CpStr + "keys." + endpoint + "/keys/key1";
        }

        if (!string.Equals(variant, trusted, StringComparison.InvariantCultureIgnoreCase)) return;
        if (!Guard(trusted, variant)) return;

        if (isDefault) s_defaultGuardAccepted++;
        else s_guardAccepted++;

        bool ordIgnore = string.Equals(variant, trusted, StringComparison.OrdinalIgnoreCase);
        bool ordExact = string.Equals(variant, trusted, StringComparison.Ordinal);
        if (!isDefault)
        {
            if (ordIgnore) s_acceptedOrdinalIgnore++;
            if (ordExact) s_acceptedOrdinal++;
        }

        if (!Uri.TryCreate(variant, UriKind.Absolute, out Uri? u)) return;
        Uri b = new Uri(trusted);

        string idn, rawHost, baseIdn, baseRawHost;
        try
        {
            idn = u.IdnHost;
            rawHost = u.Host;
            baseIdn = b.IdnHost;
            baseRawHost = b.Host;
        }
        catch
        {
            return;
        }

        bool idnChanged = !string.Equals(idn, baseIdn, StringComparison.Ordinal);
        bool rawHostChanged = !string.Equals(rawHost, baseRawHost, StringComparison.Ordinal);
        SqlColumnEncryptionAzureKeyVaultProvider provider = isDefault ? s_default! : s_custom!;
        bool providerAccepted = Prov(provider, variant);
        bool fixedAccepted = FixedAllows(u, endpoint);

        var baseParsed = Parse(trusted);
        var variantParsed = Parse(variant);
        bool keySame = baseParsed is not null && variantParsed is not null
            && string.Equals(baseParsed.Value.KeyName, variantParsed.Value.KeyName, StringComparison.Ordinal);
        bool parsedHostChanged = baseParsed is not null && variantParsed is not null
            && !string.Equals(baseParsed.Value.VaultIdnHost, variantParsed.Value.VaultIdnHost, StringComparison.OrdinalIgnoreCase);

        if (idnChanged)
        {
            if (isDefault)
            {
                s_idnChangedDefault++;
                if (providerAccepted) s_idnChangedDefaultAccepted++;
                if (providerAccepted)
                {
                    s_defaultHostChangeRows.Add($"DEFAULT_HC kind={e.Kind} cp=U+{e.Cp:X4} target={Escape(e.Target)} ordIgnoreEq={ordIgnore} providerOld=ACCEPT providerFixed={(fixedAccepted ? "ACCEPT" : "REJECT")} parsedHostChanged={parsedHostChanged}");
                }
            }
            else
            {
                s_idnChanged++;
                if (providerAccepted) s_idnChangedProviderAccepted++;
                if (fixedAccepted) s_idnChangedFixedAccepted++;
                if (ordIgnore) s_idnChangedOrdinalIgnoreAccepted++;
                if (!idn.Contains("xn--", StringComparison.OrdinalIgnoreCase)) s_idnChangedNonPunycode++;
                if (IsValidAzureVaultName(idn.Split('.')[0])) s_idnChangedValidVaultName++;
                s_hostChangeRows.Add($"HOSTCHANGE kind={e.Kind} cp=U+{e.Cp:X4} target={Escape(e.Target)} ordIgnoreEq={ordIgnore} rawHostChanged={rawHostChanged} providerOld={(providerAccepted ? "ACCEPT" : "REJECT")} providerFixed={(fixedAccepted ? "ACCEPT" : "REJECT")} parsedHostChanged={parsedHostChanged} idnHost={EscapeHost(idn)} rawHost={EscapeHost(rawHost)}");
            }
        }
        else if (!isDefault)
        {
            s_sameHostAccepted++;
            if (providerAccepted) s_sameHostProviderAccepted++;
            if (!keySame) s_sameHostKeyNameChanged++;
            if (s_sameHostExamples.Count < 12 && providerAccepted && e.Kind != Kind.Insert)
            {
                s_sameHostExamples.Add($"SAMEHOST kind={e.Kind} cp=U+{e.Cp:X4} target={Escape(e.Target)} guard=ACCEPT providerOld=ACCEPT idnHostSame=True keyNameSame={keySame} idnHost={EscapeHost(idn)}");
            }
        }
    }

    private static void EvaluateSyntax(SyntaxVariant v)
    {
        if (!string.Equals(v.Variant, v.Trusted, StringComparison.InvariantCultureIgnoreCase)) return;
        if (!Guard(v.Trusted, v.Variant)) return;
        s_syntaxGuardAccepted++;

        if (!Uri.TryCreate(v.Variant, UriKind.Absolute, out Uri? u)) return;
        Uri b = new Uri(v.Trusted);
        string idn, baseIdn;
        try
        {
            idn = u.IdnHost;
            baseIdn = b.IdnHost;
        }
        catch
        {
            return;
        }
        bool idnChanged = !string.Equals(idn, baseIdn, StringComparison.Ordinal);
        bool providerAccepted = Prov(s_custom!, v.Variant);
        if (idnChanged) s_syntaxIdnChanged++;
        if (providerAccepted) s_syntaxProviderAccepted++;
        Console.WriteLine($"SYNTAX kind={v.Kind} cp=U+{v.Cp:X4} guard=ACCEPT uriHost={EscapeHost(u.Host)} idnHost={EscapeHost(idn)} idnChanged={idnChanged} providerOld={(providerAccepted ? "ACCEPT" : "REJECT")} fixed={(FixedAllows(u, Endpoint) ? "ACCEPT" : "REJECT")}");
    }

    private static bool Guard(string trusted, string variant)
    {
        SqlConnection.ColumnEncryptionTrustedMasterKeyPaths["srv1"] = new List<string> { trusted };
        try
        {
            s_guard!.Invoke(null, new object[] { "srv1", variant });
            return true;
        }
        catch (TargetInvocationException)
        {
            return false;
        }
        catch
        {
            return false;
        }
        finally
        {
            SqlConnection.ColumnEncryptionTrustedMasterKeyPaths.Remove("srv1");
        }
    }

    private static bool UnconfiguredGuard(string variant)
    {
        SqlConnection.ColumnEncryptionTrustedMasterKeyPaths.Remove("srv1");
        try
        {
            s_guard!.Invoke(null, new object[] { "srv1", variant });
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool Prov(SqlColumnEncryptionAzureKeyVaultProvider provider, string path)
    {
        try
        {
            s_validate!.Invoke(provider, new object[] { path, true });
            return true;
        }
        catch (TargetInvocationException)
        {
            return false;
        }
        catch
        {
            return false;
        }
    }

    private static (string VaultIdnHost, string VaultHost, string KeyName, string? KeyVersion)? Parse(string path)
    {
        try
        {
            object?[] args = { path, null, null, null };
            s_parse!.Invoke(null, args);
            Uri vault = (Uri)args[1]!;
            return (vault.IdnHost, vault.Host, (string)args[2]!, args[3] as string);
        }
        catch
        {
            return null;
        }
    }

    private static bool FixedAllows(Uri uri, string trustedEndpoint)
    {
        if (uri.Scheme != Uri.UriSchemeHttps) return false;
        string host = uri.HostNameType == UriHostNameType.IPv6 ? uri.DnsSafeHost : uri.Host;
        string? ascii = NormalizeHost(host);
        if (ascii is null) return false;
        string rule = trustedEndpoint.ToLowerInvariant();
        string candidate = ascii.ToLowerInvariant();
        return candidate == rule || candidate.EndsWith("." + rule, StringComparison.Ordinal);
    }

    private static string? NormalizeHost(string host)
    {
        try
        {
            int length = host.Length;
            if (length > 0 && host[length - 1] is '.' or '\u3002' or '\uFF0E' or '\uFF61') length--;
            if (length == 0) return null;
            var idn = new IdnMapping { UseStd3AsciiRules = true };
            string ascii = idn.GetAscii(host, 0, length);
            if (ascii.Length == 0 || ascii.Length > 253 || ascii.EndsWith(".", StringComparison.Ordinal)) return null;
            if (ascii.IndexOf("xn--", StringComparison.OrdinalIgnoreCase) >= 0)
            {
                idn.GetUnicode(ascii);
            }
            return ascii;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    private static bool IsValidAzureVaultName(string name)
    {
        if (name.Length < 3 || name.Length > 24) return false;
        if (!char.IsAsciiLetter(name[0])) return false;
        if (!char.IsAsciiLetterOrDigit(name[^1])) return false;
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            if (!char.IsAsciiLetterOrDigit(c) && c != '-') return false;
            if (c == '-' && i > 0 && name[i - 1] == '-') return false;
        }
        return true;
    }

    private static bool IsHostSafe(string text)
    {
        if (text.Length == 0) return false;
        bool hasAlphaNum = false;
        foreach (char c in text)
        {
            if (c is >= 'a' and <= 'z' or >= '0' and <= '9') { hasAlphaNum = true; continue; }
            if (c is '-' or '.') continue;
            return false;
        }
        return hasAlphaNum;
    }

    private static string Escape(string? text)
    {
        if (text is null) return "<null>";
        if (text.Length == 0) return "<empty>";
        var sb = new StringBuilder();
        foreach (char c in text)
        {
            if (c is >= '!' and <= '~') sb.Append(c);
            else sb.Append("\\u").Append(((int)c).ToString("X4"));
        }
        return sb.ToString();
    }

    private static string EscapeHost(string text)
    {
        return Escape(text);
    }

    private static string Hex(string text) => Convert.ToHexString(Encoding.UTF8.GetBytes(text));
}
