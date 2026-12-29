using System;
using System.Globalization;
using System.IO;
using System.ServiceProcess;
using System.Text;

namespace Eop976R2.ProofSvc
{
    internal sealed class ProofService : ServiceBase
    {
        private readonly string _proof;
        private readonly string _token;

        public ProofService(string name, string proof, string token)
        {
            ServiceName = name;
            _proof = proof;
            _token = token;
            CanStop = true;
            CanShutdown = true;
            AutoLog = false;
        }

        protected override void OnStart(string[] args)
        {
            try
            {
                string identity = "";
                try { identity = System.Security.Principal.WindowsIdentity.GetCurrent().Name; } catch { }
                string env = "";
                try { env = Environment.GetEnvironmentVariable("EOP976_ENV", EnvironmentVariableTarget.Machine) ?? ""; } catch { }
                string hook = "";
                try { hook = Environment.GetEnvironmentVariable("DOTNET_STARTUP_HOOKS", EnvironmentVariableTarget.Machine) ?? ""; } catch { }
                string line = "EOP976_PROOF utc=" + DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)
                    + " name=" + ServiceName
                    + " identity=" + identity
                    + " env=" + env
                    + " hook=" + hook
                    + " token=" + _token
                    + "\n";
                File.AppendAllText(_proof, line, new UTF8Encoding(false));
            }
            catch { }
        }

        protected override void OnStop() { }
        protected override void OnShutdown() { }
    }

    internal static class Program
    {
        private static int Main(string[] argv)
        {
            string name = "Eop976ProofSvc";
            string proof = "";
            string token = "";
            for (int i = 0; i < argv.Length; i++)
            {
                if (string.Equals(argv[i], "--name", StringComparison.OrdinalIgnoreCase) && i + 1 < argv.Length) name = argv[++i];
                else if (string.Equals(argv[i], "--proof", StringComparison.OrdinalIgnoreCase) && i + 1 < argv.Length) proof = argv[++i];
                else if (string.Equals(argv[i], "--token", StringComparison.OrdinalIgnoreCase) && i + 1 < argv.Length) token = argv[++i];
            }
            if (string.IsNullOrEmpty(proof)) proof = Path.Combine(Path.GetTempPath(), "eop976-proof.txt");
            try { File.AppendAllText(proof, "EOP976_LAUNCH utc=" + DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture) + " name=" + name + " token=" + token + "\n", new UTF8Encoding(false)); } catch { }
            ServiceBase.Run(new ProofService(name, proof, token));
            return 0;
        }
    }
}
