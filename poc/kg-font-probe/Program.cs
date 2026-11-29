// Generic XAML render probe: loads a caller-supplied XAML fragment from an environment
// variable, forces layout, and records whether the process opened a loopback TCP connection
// on port 445 while doing so. The fragment is supplied at run time (not stored here).
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Markup;
using System.Xml;

internal static class Program
{
    [STAThread]
    private static int Main()
    {
        string text = Environment.GetEnvironmentVariable("KG_XAML") ?? string.Empty;
        string restrictiveRaw = Environment.GetEnvironmentVariable("KG_RESTRICTIVE") ?? "1";
        bool restrictive = restrictiveRaw != "0";

        var listener = new TcpListener(IPAddress.Loopback, 445);
        try { listener.Start(); }
        catch (Exception ex)
        {
            Console.WriteLine("LISTENER_FAIL " + ex.GetType().Name + ": " + ex.Message);
            return 3;
        }

        string peer = "none";
        var accept = Task.Run(() =>
        {
            try
            {
                using var client = listener.AcceptTcpClient();
                client.ReceiveTimeout = 3000;
                var stream = client.GetStream();
                var buffer = new byte[64];
                int n = stream.Read(buffer, 0, buffer.Length);
                var hex = new StringBuilder();
                for (int i = 0; i < n; i++) hex.Append(buffer[i].ToString("x2"));
                return client.Client.RemoteEndPoint + " bytes=" + n + " hex=" + hex;
            }
            catch (Exception ex) { return "accept-error " + ex.GetType().Name; }
        });

        Thread.Sleep(300);

        string outcome;
        try
        {
            object obj;
            using (var sr = new StringReader(text))
            using (var xr = XmlReader.Create(sr, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit }))
            {
                obj = restrictive ? XamlReader.Load(xr, useRestrictiveXamlReader: true) : XamlReader.Load(xr);
            }
            if (obj is FrameworkElement fe)
            {
                fe.Measure(new Size(320, 120));
                fe.Arrange(new Rect(0, 0, 320, 120));
                fe.UpdateLayout();
            }
            outcome = "LOADED " + (obj == null ? "null" : obj.GetType().FullName);
        }
        catch (Exception ex)
        {
            outcome = "EXCEPTION " + ex.GetType().Name + ": " + ex.Message;
        }

        if (accept.Wait(6000)) peer = accept.Result;
        else peer = "none";

        Console.WriteLine("RESTRICTIVE=" + (restrictive ? "1" : "0"));
        Console.WriteLine("OUTCOME=" + outcome);
        Console.WriteLine("NET445=" + peer);
        try { listener.Stop(); } catch { }
        return 0;
    }
}
