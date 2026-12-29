using System;
using System.Globalization;
using System.IO;
using System.Security.Principal;
using System.Text;
using System.Threading;

namespace Eop976R2.Marker
{
    internal static class Program
    {
        private static int Main(string[] args)
        {
            string token = "";
            string proof = "";
            string name = "marker";
            int seconds = 0;
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--token" && i + 1 < args.Length) token = args[++i];
                else if (args[i] == "--proof" && i + 1 < args.Length) proof = args[++i];
                else if (args[i] == "--name" && i + 1 < args.Length) name = args[++i];
                else if (args[i] == "--seconds" && i + 1 < args.Length) int.TryParse(args[++i], NumberStyles.Integer, CultureInfo.InvariantCulture, out seconds);
            }
            string identity = "";
            bool isAdmin = false;
            try
            {
                identity = WindowsIdentity.GetCurrent().Name;
                isAdmin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch { }
            if (!string.IsNullOrEmpty(proof))
            {
                try
                {
                    string line = "EOP976_MARKER utc=" + DateTime.UtcNow.ToString("o", CultureInfo.InvariantCulture)
                        + " name=" + name
                        + " identity=" + identity
                        + " isAdmin=" + isAdmin
                        + " token=" + token
                        + " pid=" + Environment.ProcessId
                        + "\n";
                    File.AppendAllText(proof, line, new UTF8Encoding(false));
                }
                catch { }
            }
            if (seconds > 0) Thread.Sleep(seconds * 1000);
            else Thread.Sleep(Timeout.Infinite);
            return 0;
        }
    }
}
