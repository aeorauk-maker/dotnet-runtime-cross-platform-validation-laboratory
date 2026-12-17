// V4-H018 synthetic lab: MailAddress IDN compatibility-character domain vs SMTP envelope reader.
// Synthetic/inert only. Loopback listener, .example domains, no external network, no real target/credential.
using System.Globalization;
using System.Net;
using System.Net.Mail;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

internal static class Program
{
    private const string AllowedSuffix = ".allowed.example";
    private const string HostileDomain = "evil.example\uFF1E\u3000NOTIFY\uFF1DSUCCESS\u3000ORCPT\uFF1Drfc822\uFF1Btarget\uFF20x.allowed.example";
    private const string HostileAddress = "user@" + HostileDomain;
    private const string AsciiDelimiterAddress = "user@evil.example> NOTIFY=SUCCESS ORCPT=rfc822;target@x.allowed.example";
    private const string BenignAddress = "user@x.allowed.example";
    private const string BenignIdnAddress = "user@b\u00FCcher.allowed.example";

    private static int Main()
    {
        Console.WriteLine($"runtime_framework={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"runtime_version={Environment.Version}");
        Console.WriteLine($"os={RuntimeInformation.OSDescription}");
        Console.WriteLine($"mail_assembly={typeof(MailAddress).Assembly.Location}");
        try
        {
            string mailSha = Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(typeof(MailAddress).Assembly.Location)));
            Console.WriteLine($"mail_assembly_sha256={mailSha}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"mail_assembly_sha256=unavailable:{ex.GetType().Name}");
        }

        Console.WriteLine("=== reader A: managed MailAddress parsing / application allowlist ===");
        bool hostileParse = MailAddress.TryCreate(HostileAddress, out MailAddress? hostile);
        Console.WriteLine($"hostile_trycreate={hostileParse}");
        if (hostileParse)
        {
            Console.WriteLine($"hostile_host_escaped={Escape(hostile!.Host)}");
            Console.WriteLine($"hostile_app_allowlist_allowed={hostile.Host.EndsWith(AllowedSuffix, StringComparison.OrdinalIgnoreCase)}");
            string ascii = new IdnMapping().GetAscii(hostile.Host);
            Console.WriteLine($"hostile_idn_ascii_escaped={Escape(ascii)}");
            Console.WriteLine($"hostile_ascii_domain_dotatom_valid={IsValidAsciiDotAtom(ascii)}");
            Console.WriteLine($"hostile_address_escaped={Escape(hostile.Address)}");
        }

        bool asciiDelimiterParse = MailAddress.TryCreate(AsciiDelimiterAddress, out MailAddress? asciiDelimiter);
        Console.WriteLine($"negative_control_ascii_delimiter_trycreate={asciiDelimiterParse}");
        if (asciiDelimiterParse)
        {
            Console.WriteLine($"negative_control_ascii_delimiter_host_escaped={Escape(asciiDelimiter!.Host)}");
        }

        bool benignIdnParse = MailAddress.TryCreate(BenignIdnAddress, out MailAddress? benignIdn);
        Console.WriteLine($"benign_idn_trycreate={benignIdnParse}");
        if (benignIdnParse)
        {
            string ascii = new IdnMapping().GetAscii(benignIdn!.Host);
            Console.WriteLine($"benign_idn_host_escaped={Escape(benignIdn.Host)}");
            Console.WriteLine($"benign_idn_ascii_escaped={Escape(ascii)}");
            Console.WriteLine($"benign_idn_ascii_domain_dotatom_valid={IsValidAsciiDotAtom(ascii)}");
        }

        if (!hostileParse || hostile is null)
        {
            Console.WriteLine("RESULT=NO_HOSTILE_PARSE_ON_THIS_BUILD");
            return 0;
        }

        Console.WriteLine("=== reader B: SmtpClient envelope to synthetic loopback SMTP listener ===");
        RunSend("benign_ascii_sevenbit", BenignAddress, SmtpDeliveryFormat.SevenBit);
        RunSend("hostile_sevenbit", HostileAddress, SmtpDeliveryFormat.SevenBit);
        RunSend("hostile_international_no_smtputf8", HostileAddress, SmtpDeliveryFormat.International);
        RunSend("benign_idn_sevenbit", BenignIdnAddress, SmtpDeliveryFormat.SevenBit);
        return 0;
    }

    private static void RunSend(string arm, string toAddress, SmtpDeliveryFormat format)
    {
        Console.WriteLine($"--- arm={arm} format={format} ---");
        var captured = new List<string>();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        Task serverTask = Task.Run(async () =>
        {
            using TcpClient client = await listener.AcceptTcpClientAsync();
            using NetworkStream stream = client.GetStream();
            using var reader = new StreamReader(stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false);
            using var writer = new StreamWriter(stream, Encoding.ASCII, bufferSize: 1024, leaveOpen: true) { NewLine = "\r\n", AutoFlush = true };
            await writer.WriteLineAsync("220 lab.example ESMTP V4H018");
            bool inData = false;
            string? line;
            while ((line = await reader.ReadLineAsync()) != null)
            {
                captured.Add(line);
                if (inData)
                {
                    if (line == ".")
                    {
                        inData = false;
                        await writer.WriteLineAsync("250 2.0.0 queued");
                    }
                    continue;
                }
                if (line.StartsWith("EHLO", StringComparison.OrdinalIgnoreCase) || line.StartsWith("HELO", StringComparison.OrdinalIgnoreCase))
                {
                    await writer.WriteLineAsync("250-lab.example");
                    await writer.WriteLineAsync("250 SIZE 1000000");
                }
                else if (line.StartsWith("MAIL FROM", StringComparison.OrdinalIgnoreCase) || line.StartsWith("RCPT TO", StringComparison.OrdinalIgnoreCase))
                {
                    await writer.WriteLineAsync("250 2.1.0 OK");
                }
                else if (line.StartsWith("DATA", StringComparison.OrdinalIgnoreCase))
                {
                    await writer.WriteLineAsync("354 End data with <CR><LF>.<CR><LF>");
                    inData = true;
                }
                else if (line.StartsWith("QUIT", StringComparison.OrdinalIgnoreCase))
                {
                    await writer.WriteLineAsync("221 2.0.0 Bye");
                    break;
                }
                else
                {
                    await writer.WriteLineAsync("250 2.1.0 OK");
                }
            }
        });

        string sendResult;
        try
        {
            using var client = new SmtpClient("127.0.0.1", port)
            {
                DeliveryMethod = SmtpDeliveryMethod.Network,
                UseDefaultCredentials = false,
                DeliveryFormat = format,
            };
            using var message = new MailMessage
            {
                From = new MailAddress("sender@x.allowed.example"),
                Subject = "V4-H018 synthetic lab",
                Body = "synthetic inert lab body",
            };
            message.To.Add(toAddress);
            client.Send(message);
            sendResult = "ok";
        }
        catch (Exception ex)
        {
            sendResult = $"threw:{ex.GetType().Name}:{ex.Message}";
        }

        try { serverTask.Wait(TimeSpan.FromSeconds(5)); } catch { /* server may be waiting for QUIT; captured lines are enough */ }
        Console.WriteLine($"send_result={sendResult}");
        foreach (string line in captured)
        {
            if (line.StartsWith("MAIL FROM", StringComparison.OrdinalIgnoreCase) || line.StartsWith("RCPT TO", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("envelope|" + line + "|" + Escape(line));
            }
        }

        foreach (string line in captured)
        {
            if (line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase))
            {
                string rest = line.Substring("RCPT TO:".Length);
                ParseSmtpPath(rest, out string path, out string parameters);
                Console.WriteLine($"wire_rcpt_path_escaped={Escape(path)}");
                Console.WriteLine($"wire_rcpt_parameters_escaped={Escape(parameters)}");
                int at = path.LastIndexOf('@');
                string domain = at >= 0 ? path[(at + 1)..] : path;
                Console.WriteLine($"wire_rcpt_domain_escaped={Escape(domain)}");
                Console.WriteLine($"wire_rcpt_domain_allowed_suffix={domain.EndsWith(AllowedSuffix, StringComparison.OrdinalIgnoreCase)}");
                break;
            }
        }
    }

    // Independent SMTP-path reader: F<path> is between the first '<' and the first '>' after it;
    // everything after that is ESMTP parameters. (The receiving server's reading of the same bytes.)
    private static void ParseSmtpPath(string text, out string path, out string parameters)
    {
        int start = text.IndexOf('<');
        int end = start >= 0 ? text.IndexOf('>', start + 1) : -1;
        if (start < 0 || end < 0)
        {
            path = text.Trim();
            parameters = string.Empty;
            return;
        }
        path = text.Substring(start + 1, end - start - 1);
        parameters = text.Substring(end + 1).Trim();
    }

    // Repair simulation: the ASCII dot-atom grammar that MailAddress already applies to ASCII domains at parse time.
    // ASCII atext: A-Z a-z 0-9 ! # $ % & ' * + - / = ? ^ _ ` { | } ~, plus '.' as label separator.
    private static bool IsValidAsciiDotAtom(string domain)
    {
        if (domain.Length == 0 || domain.Length > 253)
        {
            return false;
        }
        if (domain[0] == '.' || domain[^1] == '.')
        {
            return false;
        }
        bool previousDot = false;
        foreach (char c in domain)
        {
            if (c == '.')
            {
                if (previousDot) return false;
                previousDot = true;
                continue;
            }
            previousDot = false;
            bool atext = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
                || "!#$%&'*+-/=?^_`{|}~".IndexOf(c) >= 0;
            if (!atext)
            {
                return false;
            }
        }
        return true;
    }

    private static string Escape(string value)
    {
        var sb = new StringBuilder();
        foreach (char c in value)
        {
            if (c == '\r') sb.Append("\\r");
            else if (c == '\n') sb.Append("\\n");
            else if (c == '\t') sb.Append("\\t");
            else if (c < 0x20 || c > 0x7E) sb.Append($"\\u{(int)c:X4}");
            else sb.Append(c);
        }
        return sb.ToString();
    }
}
