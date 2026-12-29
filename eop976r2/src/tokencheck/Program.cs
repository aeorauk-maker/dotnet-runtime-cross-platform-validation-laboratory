using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Eop976R2.TokenCheck
{
    internal static class Program
    {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool LogonUser(string lpszUsername, string lpszDomain, string lpszPassword,
            int dwLogonType, int dwLogonProvider, out IntPtr phToken);

        private static int Main(string[] args)
        {
            string user = "";
            string password = "";
            string canary = "";
            string outPath = "";
            for (int i = 0; i < args.Length; i++)
            {
                if (args[i] == "--user" && i + 1 < args.Length) user = args[++i];
                else if (args[i] == "--password" && i + 1 < args.Length) password = args[++i];
                else if (args[i] == "--canary" && i + 1 < args.Length) canary = args[++i];
                else if (args[i] == "--out" && i + 1 < args.Length) outPath = args[++i];
            }
            var result = new Dictionary<string, object>();
            result["harnessIdentity"] = "";
            try { result["harnessIdentity"] = WindowsIdentity.GetCurrent().Name; } catch { }
            result["user"] = user;
            result["canaryPath"] = canary;
            int[] types = new[] { 4, 2 }; // batch, then interactive
            foreach (int logonType in types)
            {
                IntPtr token = IntPtr.Zero;
                bool ok = false;
                int err = 0;
                try
                {
                    ok = LogonUser(user, ".", password, logonType, 0, out token);
                    err = Marshal.GetLastWin32Error();
                }
                catch (Exception e)
                {
                    result["logonError" + logonType] = e.GetType().Name + ": " + e.Message;
                }
                result["logonType" + logonType + "Ok"] = ok;
                result["logonType" + logonType + "Win32Error"] = err;
                if (!ok || token == IntPtr.Zero) continue;
                try
                {
                    using (var safe = new SafeAccessTokenHandle(token))
                    {
                        bool isAdmin = false;
                        bool canaryRead = false;
                        string canaryValue = "";
                        string identity = "";
                        WindowsIdentity.RunImpersonated(safe, () =>
                        {
                            try
                            {
                                WindowsIdentity id = WindowsIdentity.GetCurrent();
                                identity = id.Name;
                                isAdmin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                            }
                            catch { }
                            try
                            {
                                canaryValue = File.ReadAllText(canary);
                                canaryRead = true;
                            }
                            catch { }
                        });
                        result["identity"] = identity;
                        result["isAdmin"] = isAdmin;
                        result["canaryRead"] = canaryRead;
                        result["canaryValue"] = canaryValue;
                        result["succeededLogonType"] = logonType;
                        break;
                    }
                }
                catch (Exception e)
                {
                    result["impersonationError" + logonType] = e.GetType().Name + ": " + e.Message;
                }
            }
            string json = JsonSerializer.Serialize(result, new JsonSerializerOptions { WriteIndented = true });
            if (!string.IsNullOrEmpty(outPath))
            {
                try { Directory.CreateDirectory(Path.GetDirectoryName(outPath)); File.WriteAllText(outPath, json, new UTF8Encoding(false)); } catch { }
            }
            Console.WriteLine(json);
            return 0;
        }
    }
}
