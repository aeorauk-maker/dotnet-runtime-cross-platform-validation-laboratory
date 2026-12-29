using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace Eop976R2.Broker48
{
    internal sealed class Options
    {
        public string Name = "Eop976BrokerF";
        public int Port = 9773;
        public string LogPath = "";
        public bool ConsoleMode;
        public int SvcPid = 0;
        public int AdminPid = 0;
        public int SysPid = 0;
        public int TaskAdminPid = 0;
        public string FixedGuard = "";
        public string FixedTarget = "";

        public static Options FromArgs(string[] argv)
        {
            Options o = new Options();
            for (int i = 0; i < argv.Length; i++)
            {
                string a = argv[i];
                if (string.Equals(a, "--console", StringComparison.OrdinalIgnoreCase)) { o.ConsoleMode = true; continue; }
                if (i + 1 >= argv.Length) continue;
                if (string.Equals(a, "--name", StringComparison.OrdinalIgnoreCase)) { o.Name = argv[++i]; }
                else if (string.Equals(a, "--port", StringComparison.OrdinalIgnoreCase)) { o.Port = int.Parse(argv[++i], CultureInfo.InvariantCulture); }
                else if (string.Equals(a, "--log", StringComparison.OrdinalIgnoreCase)) { o.LogPath = argv[++i]; }
                else if (string.Equals(a, "--svcpid", StringComparison.OrdinalIgnoreCase)) { o.SvcPid = int.Parse(argv[++i], CultureInfo.InvariantCulture); }
                else if (string.Equals(a, "--adminpid", StringComparison.OrdinalIgnoreCase)) { o.AdminPid = int.Parse(argv[++i], CultureInfo.InvariantCulture); }
                else if (string.Equals(a, "--syspid", StringComparison.OrdinalIgnoreCase)) { o.SysPid = int.Parse(argv[++i], CultureInfo.InvariantCulture); }
                else if (string.Equals(a, "--taskadminpid", StringComparison.OrdinalIgnoreCase)) { o.TaskAdminPid = int.Parse(argv[++i], CultureInfo.InvariantCulture); }
                else if (string.Equals(a, "--guard", StringComparison.OrdinalIgnoreCase)) { o.FixedGuard = argv[++i]; }
                else if (string.Equals(a, "--fixed-target", StringComparison.OrdinalIgnoreCase)) { o.FixedTarget = argv[++i]; }
            }
            return o;
        }
    }

    internal static class Logging
    {
        private static readonly object Gate = new object();
        public static string Path = "";

        public static void Write(string message)
        {
            string line = DateTime.UtcNow.ToString("o") + " " + message;
            try { Console.WriteLine(line); } catch { }
            if (!string.IsNullOrEmpty(Path))
            {
                try
                {
                    lock (Gate) { File.AppendAllText(Path, line + "\n", Encoding.UTF8); }
                }
                catch { }
            }
        }
    }

    internal static class Program
    {
        public static Options Opt;

        private static string GetString(Dictionary<string, object> d, string name, string fallback)
        {
            object v;
            if (d != null && d.TryGetValue(name, out v) && v != null) return Convert.ToString(v, CultureInfo.InvariantCulture);
            return fallback;
        }

        private static bool EvaluateGuard(string guard, string prop)
        {
            switch (guard)
            {
                case "suffix":
                    return prop.EndsWith("Name", StringComparison.Ordinal);
                case "allowlist":
                    return prop.EndsWith("Name", StringComparison.Ordinal) || prop.EndsWith("DisplayName", StringComparison.Ordinal);
                case "regex":
                    return Regex.IsMatch(prop, "Name$");
                case "caseinsensitive":
                    return prop.EndsWith("name", StringComparison.OrdinalIgnoreCase);
                case "trim":
                    return prop.Trim().EndsWith("Name", StringComparison.Ordinal);
                case "split":
                    {
                        string[] segments = prop.Split('.');
                        return segments[segments.Length - 1] == "Name";
                    }
                case "suffixDisplayName":
                    return prop.EndsWith("DisplayName", StringComparison.Ordinal);
                case "denylist":
                    return !(string.Equals(prop, "CommandLine", StringComparison.Ordinal)
                        || string.Equals(prop, "CommandLineTemplate", StringComparison.Ordinal)
                        || string.Equals(prop, "PathName", StringComparison.Ordinal)
                        || string.Equals(prop, "StartName", StringComparison.Ordinal)
                        || string.Equals(prop, "VariableValue", StringComparison.Ordinal)
                        || string.Equals(prop, "Description", StringComparison.Ordinal)
                        || string.Equals(prop, "DisplayName", StringComparison.Ordinal)
                        || string.Equals(prop, "Path", StringComparison.Ordinal)
                        || string.Equals(prop, "ExecutablePath", StringComparison.Ordinal)
                        || string.Equals(prop, "Model", StringComparison.Ordinal)
                        || string.Equals(prop, "SerialNumber", StringComparison.Ordinal));
                case "contains":
                    return prop.IndexOf("Name", StringComparison.Ordinal) >= 0;
                case "charset":
                    {
                        if (prop.Length == 0) return false;
                        foreach (char c in prop) { if (!(char.IsLetterOrDigit(c) || c == '_')) return false; }
                        return true;
                    }
                case "prefixdeny":
                    return !(prop.StartsWith("CommandLine", StringComparison.Ordinal)
                        || prop.StartsWith("PathName", StringComparison.Ordinal)
                        || prop.StartsWith("VariableValue", StringComparison.Ordinal)
                        || prop.StartsWith("StartName", StringComparison.Ordinal)
                        || prop.StartsWith("Description", StringComparison.Ordinal)
                        || prop.StartsWith("DisplayName", StringComparison.Ordinal));
                case "fixed":
                    return prop.IndexOf('\0') < 0 && prop.EndsWith("Name", StringComparison.Ordinal);
                case "exact":
                    return string.Equals(prop, "Name", StringComparison.Ordinal);
                case "none":
                    return true;
                default:
                    return false;
            }
        }

        private static ManagementObject Resolve(Options opt, string target)
        {
            switch (target)
            {
                case "svcproc":
                    {
                        ManagementObject mo = new ManagementObject(new ManagementPath("Win32_Process.Handle=\"" + opt.SvcPid.ToString(CultureInfo.InvariantCulture) + "\""));
                        mo.Get();
                        return mo;
                    }
                case "adminproc":
                    {
                        ManagementObject mo = new ManagementObject(new ManagementPath("Win32_Process.Handle=\"" + opt.AdminPid.ToString(CultureInfo.InvariantCulture) + "\""));
                        mo.Get();
                        return mo;
                    }
                case "sysproc":
                    {
                        ManagementObject mo = new ManagementObject(new ManagementPath("Win32_Process.Handle=\"" + opt.SysPid.ToString(CultureInfo.InvariantCulture) + "\""));
                        mo.Get();
                        return mo;
                    }
                case "taskproc":
                    {
                        ManagementObject mo = new ManagementObject(new ManagementPath("Win32_Process.Handle=\"" + opt.TaskAdminPid.ToString(CultureInfo.InvariantCulture) + "\""));
                        mo.Get();
                        return mo;
                    }
                case "service":
                    {
                        ManagementObject mo = new ManagementObject(new ManagementPath("Win32_Service.Name=\"Eop976Svc\""));
                        mo.Get();
                        return mo;
                    }
                case "share":
                    {
                        ManagementObject mo = new ManagementObject(new ManagementPath("Win32_Share.Name=\"Eop976Share\""));
                        mo.Get();
                        return mo;
                    }
                case "env":
                    {
                        using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT * FROM Win32_Environment WHERE Name='EOP976_ENV'"))
                        {
                            foreach (ManagementObject o in s.Get()) return o;
                        }
                        throw new Exception("env_not_found");
                    }
                case "envhook":
                    {
                        using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT * FROM Win32_Environment WHERE Name='DOTNET_STARTUP_HOOKS'"))
                        {
                            foreach (ManagementObject o in s.Get()) return o;
                        }
                        throw new Exception("envhook_not_found");
                    }
                case "envsecret":
                    {
                        using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT * FROM Win32_Environment WHERE Name='EOP976_USERSECRET'"))
                        {
                            foreach (ManagementObject o in s.Get()) return o;
                        }
                        throw new Exception("envsecret_not_found");
                    }
                case "consumer":
                    {
                        ManagementScope scope = new ManagementScope(@"\\.\root\subscription");
                        scope.Connect();
                        ManagementObject mo = new ManagementObject(scope, new ManagementPath("CommandLineEventConsumer.Name=\"Eop976Consumer\""), null);
                        mo.Get();
                        return mo;
                    }
                case "systemdriver":
                    {
                        ManagementObject mo = new ManagementObject(new ManagementPath("Win32_SystemDriver.Name=\"Null\""));
                        mo.Get();
                        return mo;
                    }
                case "networkadapter":
                    {
                        using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT * FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=True"))
                        {
                            foreach (ManagementObject o in s.Get()) return o;
                        }
                        throw new Exception("networkadapter_not_found");
                    }
                case "computer":
                    {
                        using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT * FROM Win32_ComputerSystem"))
                        {
                            foreach (ManagementObject o in s.Get()) return o;
                        }
                        throw new Exception("computer_not_found");
                    }
                case "operatingsystem":
                    {
                        using (ManagementObjectSearcher s = new ManagementObjectSearcher("SELECT * FROM Win32_OperatingSystem"))
                        {
                            foreach (ManagementObject o in s.Get()) return o;
                        }
                        throw new Exception("os_not_found");
                    }
                default:
                    throw new Exception("unknown_target");
            }
        }

        private static object ReadValue(ManagementObject obj, string api, string prop)
        {
            switch (api)
            {
                case "indexer":
                    return obj.Properties[prop].Value;
                case "objectindexer":
                    return obj[prop];
                default:
                    return obj.GetPropertyValue(prop);
            }
        }

        private static string AsString(object v)
        {
            if (v == null) return "";
            string s = v as string;
            if (s != null) return s;
            IEnumerable en = v as IEnumerable;
            if (en != null)
            {
                StringBuilder sb = new StringBuilder();
                bool first = true;
                foreach (object o in en)
                {
                    if (!first) sb.Append(",");
                    first = false;
                    sb.Append(Convert.ToString(o, CultureInfo.InvariantCulture));
                }
                return sb.ToString();
            }
            return Convert.ToString(v, CultureInfo.InvariantCulture);
        }

        private static string Sha256(string text)
        {
            using (System.Security.Cryptography.SHA256 sha = System.Security.Cryptography.SHA256.Create())
            {
                byte[] h = sha.ComputeHash(Encoding.UTF8.GetBytes(text ?? ""));
                StringBuilder sb = new StringBuilder();
                foreach (byte b in h) sb.Append(b.ToString("x2", CultureInfo.InvariantCulture));
                return sb.ToString();
            }
        }

        private static string HealthJson(Options opt)
        {
            Dictionary<string, object> d = new Dictionary<string, object>();
            d["ok"] = true;
            d["name"] = opt.Name;
            d["port"] = opt.Port;
            d["runtimeVersion"] = Environment.Version.ToString();
            d["framework"] = ".NET Framework " + Environment.Version.ToString();
            d["os"] = Environment.OSVersion.VersionString;
            d["arch"] = Environment.Is64BitProcess ? "x64" : "x86";
            d["svcpid"] = opt.SvcPid;
            d["adminpid"] = opt.AdminPid;
            d["syspid"] = opt.SysPid;
            d["taskadminpid"] = opt.TaskAdminPid;
            d["fixedGuard"] = opt.FixedGuard;
            d["fixedTarget"] = opt.FixedTarget;
            string identity = "";
            bool isAdmin = false;
            try
            {
                identity = System.Security.Principal.WindowsIdentity.GetCurrent().Name;
                System.Security.Principal.WindowsPrincipal p = new System.Security.Principal.WindowsPrincipal(System.Security.Principal.WindowsIdentity.GetCurrent());
                isAdmin = p.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
            catch { }
            d["identity"] = identity;
            d["isAdmin"] = isAdmin;
            d["isSystem"] = string.Equals(identity, "nt authority\\system", StringComparison.OrdinalIgnoreCase);
            d["managementVersion"] = typeof(ManagementClass).Assembly.GetName().Version.ToString();
            return new JavaScriptSerializer().Serialize(d);
        }

        private static List<object> AppendEntry(Dictionary<string, object> result, Dictionary<string, object> entry)
        {
            object existing;
            List<object> list;
            if (result.TryGetValue("results", out existing) && existing is List<object>) list = (List<object>)existing;
            else { list = new List<object>(); result["results"] = list; }
            list.Add(entry);
            return list;
        }

        private static string HandleRead(Options opt, string body)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            string guard = "suffix";
            string target = "";
            string api = "getpropertyvalue";
            List<string> props = new List<string>();
            try
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                js.MaxJsonLength = int.MaxValue;
                Dictionary<string, object> root = js.Deserialize<Dictionary<string, object>>(body);
                guard = GetString(root, "guard", "suffix");
                target = GetString(root, "target", "");
                api = GetString(root, "api", "getpropertyvalue");
                object pv;
                if (root.TryGetValue("property", out pv) && pv is string) props.Add((string)pv);
                object lv;
                if (root.TryGetValue("properties", out lv) && lv != null)
                {
                    IEnumerable en = lv as IEnumerable;
                    if (en != null)
                    {
                        foreach (object e in en)
                        {
                            if (e is string) props.Add((string)e);
                        }
                    }
                }
                result["ok"] = true;
                result["guardMode"] = guard;
                result["target"] = target;
                result["api"] = api;
            }
            catch (Exception e)
            {
                result["ok"] = false;
                result["error"] = "bad_json: " + e.Message;
                return new JavaScriptSerializer().Serialize(result);
            }

            if (!string.IsNullOrEmpty(opt.FixedGuard)) { guard = opt.FixedGuard; result["guardMode"] = guard; }
            if (!string.IsNullOrEmpty(opt.FixedTarget)) { target = opt.FixedTarget; result["target"] = target; }

            if (props.Count == 0)
            {
                result["ok"] = false;
                result["error"] = "no_property";
                return new JavaScriptSerializer().Serialize(result);
            }

            foreach (string prop in props)
            {
                Dictionary<string, object> entry = new Dictionary<string, object>();
                entry["property"] = prop;
                entry["propertyLength"] = prop == null ? 0 : prop.Length;
                entry["propertyHasNul"] = prop != null && prop.IndexOf('\0') >= 0;
                bool passed = EvaluateGuard(guard, prop ?? "");
                entry["guardPassed"] = passed;
                if (!passed)
                {
                    entry["ok"] = false;
                    entry["error"] = "guard_denied";
                    result["results"] = AppendEntry(result, entry);
                    continue;
                }
                ManagementObject obj = null;
                try
                {
                    obj = Resolve(opt, target);
                    object v = ReadValue(obj, api, prop);
                    string s = AsString(v);
                    entry["ok"] = true;
                    entry["valueLength"] = s.Length;
                    entry["valueSha256"] = Sha256(s);
                    entry["value"] = s.Length > 2048 ? s.Substring(0, 2048) : s;
                    Logging.Write("READ ok guard=" + guard + " target=" + target + " api=" + api + " propLen=" + prop.Length + " hasNul=" + entry["propertyHasNul"] + " valueLen=" + s.Length);
                }
                catch (Exception e)
                {
                    entry["ok"] = false;
                    entry["error"] = e.GetType().Name + ": " + e.Message;
                    Logging.Write("READ fail guard=" + guard + " target=" + target + " propLen=" + prop.Length + " hasNul=" + entry["propertyHasNul"] + " err=" + e.GetType().Name + ": " + e.Message);
                }
                finally
                {
                    try { if (obj != null) obj.Dispose(); } catch { }
                }
                result["results"] = AppendEntry(result, entry);
            }
            return new JavaScriptSerializer().Serialize(result);
        }

        private static string HandleWrite(Options opt, string body)
        {
            Dictionary<string, object> result = new Dictionary<string, object>();
            string guard = "suffix";
            string target = "";
            string api = "setpropertyvalue";
            string prop = "";
            string value = "";
            try
            {
                JavaScriptSerializer js = new JavaScriptSerializer();
                js.MaxJsonLength = int.MaxValue;
                Dictionary<string, object> root = js.Deserialize<Dictionary<string, object>>(body);
                guard = GetString(root, "guard", "suffix");
                target = GetString(root, "target", "");
                api = GetString(root, "api", "setpropertyvalue");
                prop = GetString(root, "property", "");
                value = GetString(root, "value", "");
                result["ok"] = true;
                result["guardMode"] = guard;
                result["target"] = target;
                result["api"] = api;
                result["property"] = prop;
                result["propertyLength"] = prop.Length;
                result["propertyHasNul"] = prop.IndexOf('\0') >= 0;
            }
            catch (Exception e)
            {
                result["ok"] = false;
                result["error"] = "bad_json: " + e.Message;
                return new JavaScriptSerializer().Serialize(result);
            }

            if (!string.IsNullOrEmpty(opt.FixedGuard)) { guard = opt.FixedGuard; result["guardMode"] = guard; }
            if (!string.IsNullOrEmpty(opt.FixedTarget)) { target = opt.FixedTarget; result["target"] = target; }

            bool passed = EvaluateGuard(guard, prop);
            result["guardPassed"] = passed;
            if (!passed)
            {
                result["set"] = false;
                result["put"] = false;
                result["error"] = "guard_denied";
                return new JavaScriptSerializer().Serialize(result);
            }

            ManagementObject obj = null;
            try
            {
                obj = Resolve(opt, target);
                if (api == "indexerset") obj.Properties[prop].Value = value;
                else obj.SetPropertyValue(prop, value);
                result["set"] = true;
                obj.Put();
                result["put"] = true;
                string prefix = prop.Split('\0')[0];
                try
                {
                    object rb = obj.GetPropertyValue(prefix);
                    result["readBack"] = AsString(rb);
                }
                catch (Exception e2)
                {
                    result["readBackError"] = e2.GetType().Name + ": " + e2.Message;
                }
                Logging.Write("WRITE ok guard=" + guard + " target=" + target + " api=" + api + " propLen=" + prop.Length + " hasNul=" + result["propertyHasNul"] + " valueLen=" + value.Length);
            }
            catch (Exception e)
            {
                result["ok"] = false;
                result["set"] = result.ContainsKey("set") && (bool)result["set"];
                result["put"] = result.ContainsKey("put") && (bool)result["put"];
                result["error"] = e.GetType().Name + ": " + e.Message;
                Logging.Write("WRITE fail guard=" + guard + " target=" + target + " propLen=" + prop.Length + " hasNul=" + result["propertyHasNul"] + " err=" + e.GetType().Name + ": " + e.Message);
            }
            finally
            {
                try { if (obj != null) obj.Dispose(); } catch { }
            }
            return new JavaScriptSerializer().Serialize(result);
        }

        private sealed class Loop
        {
            private readonly Options _opt;
            private TcpListener _listener;
            private Thread _thread;
            private volatile bool _stop;

            public Loop(Options opt) { _opt = opt; }

            public void Start()
            {
                if (_thread != null) return;
                _thread = new Thread(Serve);
                _thread.IsBackground = true;
                _thread.Name = "eop976-loop";
                _thread.Start();
            }

            public void Stop()
            {
                _stop = true;
                try { if (_listener != null) _listener.Stop(); } catch { }
            }

            private void Serve()
            {
                try
                {
                    _listener = new TcpListener(IPAddress.Loopback, _opt.Port);
                    _listener.Start();
                    Logging.Write("LISTEN_OK name=" + _opt.Name + " port=" + _opt.Port);
                }
                catch (Exception e)
                {
                    Logging.Write("LISTEN_FAIL " + e.GetType().Name + ": " + e.Message);
                    return;
                }
                while (!_stop)
                {
                    try
                    {
                        TcpClient client = _listener.AcceptTcpClient();
                        ThreadPool.QueueUserWorkItem(delegate { Handle(client); });
                    }
                    catch
                    {
                        if (_stop) return;
                    }
                }
            }

            private void Handle(object state)
            {
                TcpClient client = (TcpClient)state;
                try
                {
                    using (client)
                    using (NetworkStream stream = client.GetStream())
                    {
                        StreamReader reader = new StreamReader(stream, Encoding.ASCII, false, 4096, true);
                        string requestLine = reader.ReadLine();
                        if (string.IsNullOrEmpty(requestLine)) return;
                        string[] parts = requestLine.Split(' ');
                        string path = parts.Length > 1 ? parts[1] : "/";
                        int contentLength = 0;
                        string line;
                        while (!string.IsNullOrEmpty(line = reader.ReadLine()))
                        {
                            if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))
                            {
                                int.TryParse(line.Substring("Content-Length:".Length).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out contentLength);
                            }
                        }
                        string body = "";
                        if (contentLength > 0)
                        {
                            char[] buf = new char[contentLength];
                            int read = 0;
                            while (read < contentLength)
                            {
                                int n = reader.Read(buf, read, contentLength - read);
                                if (n <= 0) break;
                                read += n;
                            }
                            body = new string(buf, 0, read);
                        }
                        string json;
                        if (path.StartsWith("/health", StringComparison.OrdinalIgnoreCase)) json = HealthJson(_opt);
                        else if (path.StartsWith("/read", StringComparison.OrdinalIgnoreCase)) json = HandleRead(_opt, body);
                        else if (path.StartsWith("/write", StringComparison.OrdinalIgnoreCase)) json = HandleWrite(_opt, body);
                        else json = "{\"ok\":false,\"error\":\"notfound\"}";
                        byte[] bytes = Encoding.UTF8.GetBytes(json);
                        string header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + bytes.Length + "\r\nConnection: close\r\n\r\n";
                        byte[] head = Encoding.ASCII.GetBytes(header);
                        stream.Write(head, 0, head.Length);
                        stream.Write(bytes, 0, bytes.Length);
                        stream.Flush();
                    }
                }
                catch (Exception e)
                {
                    Logging.Write("HANDLE_FAIL " + e.GetType().Name + ": " + e.Message);
                }
            }
        }

        private sealed class BrokerService : ServiceBase
        {
            private readonly Options _opt;
            private readonly Loop _loop;

            public BrokerService(Options opt)
            {
                _opt = opt;
                ServiceName = opt.Name;
                CanStop = true;
                CanShutdown = true;
                AutoLog = false;
                _loop = new Loop(opt);
            }

            protected override void OnStart(string[] args)
            {
                Logging.Write("SERVICE_START name=" + _opt.Name + " port=" + _opt.Port);
                _loop.Start();
            }

            protected override void OnStop()
            {
                Logging.Write("SERVICE_STOP name=" + _opt.Name);
                _loop.Stop();
            }

            protected override void OnShutdown()
            {
                _loop.Stop();
            }
        }

        private static int Main(string[] argv)
        {
            Options opt = Options.FromArgs(Environment.GetCommandLineArgs());
            Opt = opt;
            Logging.Path = opt.LogPath;
            Logging.Write("BROKER_BOOT name=" + opt.Name + " port=" + opt.Port + " console=" + opt.ConsoleMode + " runtime=" + Environment.Version + " fw=.NETFramework arch=" + (Environment.Is64BitProcess ? "x64" : "x86") + " svcpid=" + opt.SvcPid + " adminpid=" + opt.AdminPid);
            if (opt.ConsoleMode)
            {
                Loop loop = new Loop(opt);
                loop.Start();
                Thread.Sleep(Timeout.Infinite);
                return 0;
            }
            ServiceBase.Run(new BrokerService(opt));
            return 0;
        }
    }
}
