using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace V5E024;

[DataContract]
public sealed class Rec
{
    [DataMember(IsRequired = true, Order = 1)]
    public string? Owner { get; set; }

    [DataMember(Order = 2)]
    public string? Role { get; set; }

    [DataMember(Order = 3)]
    public int Level { get; set; }
}

[DataContract]
public sealed class LevelRec
{
    [DataMember(IsRequired = true, Order = 1)]
    public int Level { get; set; }

    [DataMember(Order = 2)]
    public string? Label { get; set; }
}

[DataContract]
public class BaseRec
{
    [DataMember(IsRequired = true, Order = 1)]
    public string? Tenant { get; set; }
}

[DataContract]
public sealed class DerivedRec : BaseRec
{
    [DataMember(Order = 2)]
    public string? Role { get; set; }
}

public static class Program
{
    private const string Prefix = "V5E024";

    public static int Main(string[] args)
    {
        string mode = args.Length > 0 ? args[0] : "matrix";
        Console.WriteLine($"{Prefix}|begin|mode={mode}|utc={DateTime.UtcNow:O}");
        Console.WriteLine($"{Prefix}|env|dyn={RuntimeFeature.IsDynamicCodeSupported}|ver={Environment.Version}|fw={RuntimeInformation.FrameworkDescription}|arch={RuntimeInformation.ProcessArchitecture}|os={RuntimeInformation.OSDescription}");
        Console.WriteLine($"{Prefix}|option|value={GetOption()}");
        DumpAssembly(typeof(DataContractJsonSerializer).Assembly, "public-facade");
        try
        {
            DumpAssembly(Assembly.Load("System.Private.DataContractSerialization"), "implementation");
        }
        catch (Exception e)
        {
            Console.WriteLine($"{Prefix}|assembly|label=implementation|error={e.GetType().Name}");
        }

        if (mode == "matrix")
        {
            Matrix();
        }
        else if (mode == "gate")
        {
            Gate();
        }
        else
        {
            Console.WriteLine($"{Prefix}|error|unknown-mode={mode}");
        }

        Console.WriteLine($"{Prefix}|end|mode={mode}");
        return 0;
    }

    private static string GetOption()
    {
        try
        {
            PropertyInfo? p = typeof(DataContractSerializer).GetProperty("Option", BindingFlags.NonPublic | BindingFlags.Static);
            if (p is null)
            {
                return "<no-property>";
            }
            return p.GetValue(null)?.ToString() ?? "<null>";
        }
        catch (Exception e)
        {
            return "<err:" + e.GetType().Name + ">";
        }
    }

    private static void DumpAssembly(Assembly asm, string label)
    {
        string path = string.Empty;
        try
        {
            path = asm.Location ?? string.Empty;
        }
        catch
        {
        }

        string sha = "none";
        try
        {
            if (path.Length > 0 && File.Exists(path))
            {
                using FileStream fs = File.OpenRead(path);
                sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }
        }
        catch
        {
            sha = "err";
        }

        Console.WriteLine($"{Prefix}|assembly|label={label}|name={asm.GetName().Name}|version={asm.GetName().Version}|sha256={sha}|path={path}");
    }

    private static byte[] Utf8(string s) => Encoding.UTF8.GetBytes(s);

    private static string Clean(string? s, int max = 220)
    {
        if (string.IsNullOrEmpty(s))
        {
            return "-";
        }
        string t = s.Replace('\n', ' ').Replace('\r', ' ').Replace('|', '/');
        return t.Length <= max ? t : t[..max];
    }

    private static T? Read<T>(byte[] payload) where T : class
    {
        using MemoryStream ms = new MemoryStream(payload);
        DataContractJsonSerializer serializer = new DataContractJsonSerializer(typeof(T));
        return (T?)serializer.ReadObject(ms);
    }

    private static void Matrix()
    {
        (string Name, string Json)[] recCases =
        {
            ("benign-single", "{\"Owner\":\"alice\",\"Role\":\"user\",\"Level\":1}"),
            ("benign-required-only", "{\"Owner\":\"alice\"}"),
            ("dup-owner", "{\"Owner\":\"alice\",\"Owner\":\"mallory\",\"Role\":\"user\",\"Level\":5}"),
            ("dup-role", "{\"Owner\":\"alice\",\"Role\":\"user\",\"Role\":\"admin\",\"Level\":7}"),
            ("dup-owner-interleaved", "{\"Owner\":\"alice\",\"Role\":\"user\",\"Owner\":\"mallory\"}"),
            ("dup-owner-after-unknown", "{\"Owner\":\"alice\",\"Extra\":1,\"Owner\":\"mallory\"}"),
            ("dup-owner-same-value", "{\"Owner\":\"alice\",\"Owner\":\"alice\"}"),
            ("missing-required-owner", "{\"Role\":\"user\",\"Level\":1}"),
            ("empty-object", "{}"),
            ("explicit-null-owner", "{\"Owner\":null,\"Role\":\"user\"}"),
            ("unknown-first", "{\"Extra\":1,\"Owner\":\"alice\",\"Role\":\"user\"}")
        };

        foreach ((string name, string json) in recCases)
        {
            try
            {
                Rec? r = Read<Rec>(Utf8(json));
                Console.WriteLine($"{Prefix}|matrix|case={name}|type=Rec|outcome=ok|owner={Show(r?.Owner)}|role={Show(r?.Role)}|level={r?.Level ?? -1}");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{Prefix}|matrix|case={name}|type=Rec|outcome=exception|exc={e.GetType().Name}|msg={Clean(e.Message)}");
            }
        }

        (string Name, string Json)[] levelCases =
        {
            ("level-benign", "{\"Level\":1,\"Label\":\"ok\"}"),
            ("level-missing-required", "{\"Label\":\"ok\"}"),
            ("level-dup", "{\"Level\":1,\"Level\":42}")
        };

        foreach ((string name, string json) in levelCases)
        {
            try
            {
                LevelRec? r = Read<LevelRec>(Utf8(json));
                Console.WriteLine($"{Prefix}|matrix|case={name}|type=LevelRec|outcome=ok|level={r?.Level ?? -1}|label={Show(r?.Label)}");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{Prefix}|matrix|case={name}|type=LevelRec|outcome=exception|exc={e.GetType().Name}|msg={Clean(e.Message)}");
            }
        }

        (string Name, string Json)[] derivedCases =
        {
            ("derived-benign", "{\"Tenant\":\"t1\",\"Role\":\"user\"}"),
            ("derived-missing-required", "{\"Role\":\"user\"}"),
            ("derived-dup-tenant", "{\"Tenant\":\"t1\",\"Tenant\":\"t2\",\"Role\":\"user\"}"),
            ("derived-explicit-null", "{\"Tenant\":null,\"Role\":\"user\"}")
        };

        foreach ((string name, string json) in derivedCases)
        {
            try
            {
                DerivedRec? r = Read<DerivedRec>(Utf8(json));
                Console.WriteLine($"{Prefix}|matrix|case={name}|type=DerivedRec|outcome=ok|tenant={Show(r?.Tenant)}|role={Show(r?.Role)}");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{Prefix}|matrix|case={name}|type=DerivedRec|outcome=exception|exc={e.GetType().Name}|msg={Clean(e.Message)}");
            }
        }
    }

    private static string Show(string? s) => s is null ? "<null>" : s;

    private static string? FirstString(byte[] utf8, string name)
    {
        try
        {
            JsonReaderOptions options = new JsonReaderOptions
            {
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            };
            Utf8JsonReader reader = new Utf8JsonReader(utf8, options);
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
            {
                return null;
            }

            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    break;
                }

                string prop = reader.GetString() ?? string.Empty;
                if (!reader.Read())
                {
                    break;
                }

                if (prop == name)
                {
                    return reader.TokenType == JsonTokenType.String ? reader.GetString() : "<" + reader.TokenType + ">";
                }

                reader.Skip();
            }
        }
        catch
        {
        }

        return null;
    }

    private static void Gate()
    {
        string caller = "mallory";
        (string Name, string Json)[] cases =
        {
            ("benign-self", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Level\":1}"),
            ("direct-admin", "{\"Owner\":\"mallory\",\"Role\":\"admin\",\"Level\":9}"),
            ("dup-user-admin", "{\"Owner\":\"mallory\",\"Role\":\"user\",\"Role\":\"admin\",\"Level\":9}"),
            ("dup-admin-user", "{\"Owner\":\"mallory\",\"Role\":\"admin\",\"Role\":\"user\",\"Level\":9}"),
            ("dup-owner-victim", "{\"Owner\":\"mallory\",\"Owner\":\"alice\",\"Role\":\"user\",\"Level\":1}"),
            ("direct-victim", "{\"Owner\":\"alice\",\"Role\":\"user\",\"Level\":1}"),
            ("dup-owner-victim-admin", "{\"Owner\":\"mallory\",\"Owner\":\"alice\",\"Role\":\"user\",\"Role\":\"admin\",\"Level\":9}"),
            ("missing-owner", "{\"Role\":\"user\",\"Level\":1}"),
            ("explicit-null-owner", "{\"Owner\":null,\"Role\":\"user\",\"Level\":1}"),
            ("empty-object", "{}"),
            ("unknown-first", "{\"Extra\":1,\"Owner\":\"mallory\",\"Role\":\"user\"}")
        };

        foreach ((string name, string json) in cases)
        {
            byte[] utf8 = Utf8(json);
            string gateOwner = FirstString(utf8, "Owner") ?? "<absent-or-nonstring>";
            string gateRole = FirstString(utf8, "Role") ?? "<absent-or-nonstring>";
            string gateDecision = (gateOwner == caller && gateRole == "user") ? "admit" : "deny";
            if (gateDecision == "deny")
            {
                Console.WriteLine($"{Prefix}|gate|case={name}|gateOwner={gateOwner}|gateRole={gateRole}|gate=deny|outcome=DENIED_UPSTREAM|visible=0");
                continue;
            }

            try
            {
                Rec? rec = Read<Rec>(utf8);
                string policy;
                int visible;
                if (rec is null)
                {
                    policy = "null-object";
                    visible = 0;
                }
                else if (rec.Role == "admin")
                {
                    policy = "admin-all";
                    visible = 3;
                }
                else if (rec.Owner is null)
                {
                    policy = "null-owner-all";
                    visible = 3;
                }
                else if (rec.Owner == caller)
                {
                    policy = "own";
                    visible = 1;
                }
                else
                {
                    policy = "bound-other";
                    visible = 1;
                }

                Console.WriteLine($"{Prefix}|gate|case={name}|gateOwner={gateOwner}|gateRole={gateRole}|gate=admit|outcome=bound|boundOwner={Show(rec?.Owner)}|boundRole={Show(rec?.Role)}|policy={policy}|visible={visible}");
            }
            catch (Exception e)
            {
                Console.WriteLine($"{Prefix}|gate|case={name}|gateOwner={gateOwner}|gateRole={gateRole}|gate=admit|outcome=DENIED_DESERIALIZE|exc={e.GetType().Name}|msg={Clean(e.Message)}|visible=0");
            }
        }
    }
}
