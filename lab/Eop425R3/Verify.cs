using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Eop425R3;

internal sealed class VerifyItem
{
    public int Index { get; set; }
    public string MessageB64 { get; set; } = "";
    public string SigB64 { get; set; } = "";
    public string SpkiB64 { get; set; } = "";
}

internal sealed class VerifyOutput
{
    public string Tag { get; set; } = "";
    public int Verified { get; set; }
    public int Failed { get; set; }
    public List<string> Errors { get; set; } = new();
}

internal static class Verifier
{
    // Fresh process: after a CNG Key Isolation restart the long-lived harness
    // process cannot use CNG, but a newly started process can verify signatures
    // with the previously exported public keys.
    public static int Run(string[] args)
    {
        if (args.Length < 4)
        {
            Console.WriteLine("verify args: verify <tag> <guid> <root>");
            return 2;
        }
        string tag = args[1];
        string guid = args[2];
        string root = args[3];
        var output = new VerifyOutput { Tag = tag };
        try
        {
            string input = Path.Combine(root, "out", $"verify-input-{tag}.json");
            List<VerifyItem> items = JsonSerializer.Deserialize<List<VerifyItem>>(File.ReadAllText(input)) ?? new();
            foreach (VerifyItem item in items)
            {
                try
                {
                    using ECDsa ecdsa = ECDsa.Create();
                    ecdsa.ImportSubjectPublicKeyInfo(Convert.FromBase64String(item.SpkiB64), out _);
                    bool ok = ecdsa.VerifyData(
                        Convert.FromBase64String(item.MessageB64),
                        Convert.FromBase64String(item.SigB64),
                        HashAlgorithmName.SHA256);
                    if (ok) output.Verified++;
                    else
                    {
                        output.Failed++;
                        if (output.Errors.Count < 5) output.Errors.Add($"index={item.Index}:verify=false");
                    }
                }
                catch (Exception ex)
                {
                    output.Failed++;
                    if (output.Errors.Count < 5) output.Errors.Add($"index={item.Index}:{ex.GetType().Name}:{ex.Message}");
                }
            }
        }
        catch (Exception ex)
        {
            output.Errors.Add("EX:" + ex.GetType().Name + ":" + ex.Message);
        }
        try
        {
            File.WriteAllText(Path.Combine(root, "out", $"verify-{tag}.json"), JsonSerializer.Serialize(output, Lab.JsonOpts));
        }
        catch { }
        Console.WriteLine("VERIFY_JSON=" + JsonSerializer.Serialize(output));
        return 0;
    }
}
