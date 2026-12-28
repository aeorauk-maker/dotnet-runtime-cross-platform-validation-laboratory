using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

// Synthetic/inert .NET Framework 4.8 SYSTEM-side metadata broker model.
// Built with the in-box C# 5 compiler and run by Task Scheduler as SYSTEM.
class FwBroker
{
    static int Main(string[] args)
    {
        if (args.Length < 3) return 2;
        string tag = args[0];
        string guid = args[1];
        int port = int.Parse(args[2]);
        string outDir = @"C:\eop425r3\out";
        string info = "FWK_READY\r\n"
            + "version=" + Environment.Version + "\r\n"
            + "username=" + Environment.UserName + "\r\n"
            + "domain=" + Environment.UserDomainName + "\r\n"
            + "clr=" + Environment.Version + "\r\n";
        File.WriteAllText(Path.Combine(outDir, "fwkinfo.txt"), info);

        TcpListener listener = new TcpListener(IPAddress.Loopback, port);
        listener.Start();
        while (true)
        {
            TcpClient client = listener.AcceptTcpClient();
            try
            {
                using (client)
                {
                    NetworkStream ns = client.GetStream();
                    StreamReader reader = new StreamReader(ns, Encoding.UTF8, false, 4096, true);
                    StreamWriter writer = new StreamWriter(ns, new UTF8Encoding(false));
                    writer.AutoFlush = true;
                    string line = reader.ReadLine();
                    string response = "ERR:EMPTY";
                    try
                    {
                        string[] p = line.Split('|');
                        if (p.Length < 5)
                        {
                            response = "ERR:BADREQ";
                        }
                        else
                        {
                            string type = p[0];
                            int index = int.Parse(p[1]);
                            string name = Encoding.UTF8.GetString(Convert.FromBase64String(p[2]));
                            byte[] value = Convert.FromBase64String(p[3]);
                            int options = int.Parse(p[4]);
                            if (!name.Contains("AllowedMeta"))
                            {
                                response = "ERR:DENIED_NAME";
                            }
                            else
                            {
                                string keyName = "EOP425R3" + tag + type + guid + "_" + index;
                                using (CngKey key = CngKey.Open(keyName, CngProvider.MicrosoftSoftwareKeyStorageProvider, CngKeyOpenOptions.MachineKey))
                                {
                                    key.SetProperty(new CngProperty(name, value, (CngPropertyOptions)options));
                                }
                                response = "OK";
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        response = "ERR:" + ex.GetType().Name + ":" + ex.Message;
                    }
                    try
                    {
                        writer.WriteLine(response);
                        writer.Flush();
                    }
                    catch (Exception)
                    {
                    }
                }
            }
            catch (Exception)
            {
            }
        }
    }
}
