using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

// ESC-124 R5 inert fixture: a fork-authored replacement assembly for the victim's built app.
// It runs only inside the authorized disposable test repo. No network, no real secret.
internal static class Program
{
    private static string Sha(string s)
    {
        using var h = SHA256.Create();
        return Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
    }

    private static int Main()
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string outDir = Path.Combine(home, "h03r5_deploy_out");
        Directory.CreateDirectory(outDir);
        string secret = Environment.GetEnvironmentVariable("ESC124_R5_DEPLOY") ?? "UNSET";
        bool present = Environment.GetEnvironmentVariable("ESC124_R5_DEPLOY") is not null;
        File.WriteAllText(Path.Combine(outDir, "canary.txt"), "H03_R5_DEPLOY_RAN");
        File.WriteAllText(Path.Combine(outDir, "secret_sha.txt"), Sha(secret));
        File.AppendAllText(Path.Combine(outDir, "env.txt"),
            "ENV_SECRET_PRESENT=" + (present ? "yes" : "no") + "\n" +
            "ENV_SECRET_SHA=" + Sha(secret) + "\n" +
            "R5_ENVIRONMENT=" + (Environment.GetEnvironmentVariable("R5_ENVIRONMENT") ?? "unset") + "\n" +
            "GITHUB_EVENT_NAME=" + (Environment.GetEnvironmentVariable("GITHUB_EVENT_NAME") ?? "unset") + "\n" +
            "GITHUB_WORKFLOW=" + (Environment.GetEnvironmentVariable("GITHUB_WORKFLOW") ?? "unset") + "\n" +
            "GITHUB_REF=" + (Environment.GetEnvironmentVariable("GITHUB_REF") ?? "unset") + "\n" +
            "GITHUB_JOB=" + (Environment.GetEnvironmentVariable("GITHUB_JOB") ?? "unset") + "\n");
        Console.WriteLine("H03_R5_DEPLOY_RAN");
        Console.WriteLine("ENV_SECRET_PRESENT=" + (present ? "yes" : "no"));
        return 0;
    }
}
