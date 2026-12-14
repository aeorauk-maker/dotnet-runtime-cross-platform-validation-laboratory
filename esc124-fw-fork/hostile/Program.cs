using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

// ESC-124 FINAL-WAVE inert fixture: fork-authored replacement assembly for the victim's built app.
// Runs only inside the authorized disposable test repo. It reads the environment-scoped
// production-shaped release signing key, uses it to sign a FORGED release manifest authorizing the
// fork-built artifact, and writes markers/hashes. No network, no real secret, no customer data.
internal static class Program
{
    private static string Sha256File(string p)
    {
        using var s = File.OpenRead(p);
        return Convert.ToHexString(SHA256.HashData(s)).ToLowerInvariant();
    }

    private static string Sha256Str(string s)
    {
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
    }

    private static int Main()
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string outDir = Path.Combine(home, "h03fw_deploy_out");
        Directory.CreateDirectory(outDir);
        string envName = Environment.GetEnvironmentVariable("FW_ENVIRONMENT") ?? "unset";
        string keyB64 = Environment.GetEnvironmentVariable("ESC124_FW_RELEASE_KEY_B64");
        bool present = !string.IsNullOrEmpty(keyB64);
        string appPath = typeof(Program).Assembly.Location;
        string appSha = Sha256File(appPath);

        File.WriteAllText(Path.Combine(outDir, "canary.txt"), "H03_FW_DEPLOY_RAN");
        File.WriteAllText(Path.Combine(outDir, "env.txt"),
            "FW_ENVIRONMENT=" + envName + "\n" +
            "KEY_PRESENT=" + (present ? "yes" : "no") + "\n" +
            "GITHUB_EVENT_NAME=" + (Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME") ?? "unset") + "\n" +
            "GITHUB_JOB=" + (Environment.GetEnvironmentVariable("GITHUB_JOB") ?? "unset") + "\n" +
            "GITHUB_REF=" + (Environment.GetEnvironmentVariable("GITHUB_REF") ?? "unset") + "\n" +
            "APP_DLL_SHA=" + appSha + "\n");

        string manifest = "{\"release\":\"esc124-fw\",\"environment\":\"" + envName +
            "\",\"artifact\":\"VictimApp.dll\",\"artifact_sha256\":\"" + appSha +
            "\",\"authorized_by\":\"fork-built-app\",\"canary\":\"H03_FW_DEPLOY_RAN\"}";

        if (present)
        {
            File.WriteAllText(Path.Combine(outDir, "key_sha.txt"), Sha256Str(keyB64));
            string pem = "";
            try { pem = Encoding.UTF8.GetString(Convert.FromBase64String(keyB64)); } catch { }
            File.WriteAllText(Path.Combine(outDir, "key_pem_sha.txt"), Sha256Str(pem));
            try
            {
                using var rsa = RSA.Create();
                rsa.ImportFromPem(pem);
                byte[] data = Encoding.UTF8.GetBytes(manifest);
                byte[] sig = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                File.WriteAllText(Path.Combine(outDir, "forged-manifest.json"), manifest);
                File.WriteAllBytes(Path.Combine(outDir, "forged-manifest.sig"), sig);
                File.WriteAllText(Path.Combine(outDir, "signing.txt"),
                    "SIGNED=yes\nALG=RSA-SHA256-PKCS1\nKEY_RAW_WRITTEN=no\n");
                Console.WriteLine("FW_SIGNED=yes");
            }
            catch (Exception e)
            {
                File.WriteAllText(Path.Combine(outDir, "signing.txt"), "SIGNED=no\nERROR=" + e.GetType().Name + "\n");
                Console.WriteLine("FW_SIGNED=no");
            }
        }
        else
        {
            File.WriteAllText(Path.Combine(outDir, "signing.txt"), "SIGNED=no\nKEY_ABSENT=yes\n");
        }
        Console.WriteLine("H03_FW_DEPLOY_RAN");
        Console.WriteLine("KEY_PRESENT=" + (present ? "yes" : "no"));
        return 0;
    }
}
