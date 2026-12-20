using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using NuGet.Configuration;
using NuGet.Protocol;

namespace V5H079R2
{
    internal static class Program
    {
        private static volatile bool tokenAtOriginA;
        private static volatile bool tokenAtRedirectTarget;
        private static volatile bool authAtRedirectTarget;
        private static volatile string hostAtRedirectTarget = "";
        private static int portB;
        private static int tokenRequests;

        private static int Main()
        {
            // Redirect target (different host name, same machine).
            var listenerB = new TcpListener(IPAddress.IPv6Any, 0);
            listenerB.Server.DualMode = true;
            listenerB.Start();
            portB = ((IPEndPoint)listenerB.LocalEndpoint).Port;
            var threadB = new Thread(() => ServeRedirectTarget(listenerB)) { IsBackground = true };
            threadB.Start();

            // Configured source.
            var listenerA = new TcpListener(IPAddress.Loopback, 0);
            listenerA.Start();
            int portA = ((IPEndPoint)listenerA.LocalEndpoint).Port;
            var threadA = new Thread(() => ServeSource(listenerA, portA)) { IsBackground = true };
            threadA.Start();

            var source = new PackageSource("http://127.0.0.1:" + portA + "/");
            var store = new TokenStore();
            var handler = new StsAuthenticationHandler(source, store, (endpoint, realm) => "V5H079-R2-SENTINEL")
            {
                InnerHandler = new HttpClientHandler { AllowAutoRedirect = true, UseCookies = false }
            };

            using (var client = new HttpClient(handler))
            {
                try
                {
                    using (var request = new HttpRequestMessage(HttpMethod.Get, "http://127.0.0.1:" + portA + "/index.json"))
                    {
                        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", "V5H079-R2-CONTROL-AUTH");
                        var response = client.SendAsync(request).GetAwaiter().GetResult();
                        Console.WriteLine("PROBE|FINAL_STATUS=" + (int)response.StatusCode);
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine("PROBE|EX=" + ex.GetType().Name);
                }
            }

            Thread.Sleep(300);
            Console.WriteLine("PROBE|HEADER_ADDED_AT_SOURCE=" + tokenAtOriginA);
            Console.WriteLine("PROBE|HEADER_RECEIVED_AT_REDIRECT_TARGET=" + tokenAtRedirectTarget);
            Console.WriteLine("PROBE|CONTROL_AUTHORIZATION_RECEIVED_AT_REDIRECT_TARGET=" + authAtRedirectTarget);
            Console.WriteLine("PROBE|REDIRECT_TARGET_HOST=" + hostAtRedirectTarget);
            Console.WriteLine("PROBE|TOKEN_REQUEST_COUNT=" + tokenRequests);
            return 0;
        }

        private static void ServeSource(TcpListener listener, int portA)
        {
            while (true)
            {
                using (var client = listener.AcceptTcpClient())
                using (var stream = client.GetStream())
                {
                    string request = ReadHeaders(stream);
                    bool hasHeader = HasHeader(request);
                    if (!hasHeader)
                    {
                        Write(stream, "HTTP/1.1 401 Unauthorized\r\n" +
                                      "X-NuGet-STS-EndPoint: http://127.0.0.1:" + portA + "/sts\r\n" +
                                      "X-NuGet-STS-Realm: urn:v5h079-r2\r\n" +
                                      "Content-Length: 0\r\nConnection: close\r\n\r\n");
                    }
                    else
                    {
                        tokenRequests++;
                        tokenAtOriginA = true;
                        Write(stream, "HTTP/1.1 302 Found\r\n" +
                                      "Location: http://localhost:" + portB + "/redirected\r\n" +
                                      "Content-Length: 0\r\nConnection: close\r\n\r\n");
                        return;
                    }
                }
            }
        }

        private static void ServeRedirectTarget(TcpListener listener)
        {
            using (var client = listener.AcceptTcpClient())
            using (var stream = client.GetStream())
            {
                string request = ReadHeaders(stream);
                tokenAtRedirectTarget = HasHeader(request);
                authAtRedirectTarget = request.IndexOf("Authorization:", StringComparison.OrdinalIgnoreCase) >= 0;
                foreach (string line in request.Split(new[] { "\r\n" }, StringSplitOptions.None))
                {
                    if (line.StartsWith("Host:", StringComparison.OrdinalIgnoreCase))
                    {
                        hostAtRedirectTarget = line.Substring(5).Trim();
                    }
                }
                Write(stream, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            }
        }

        private static bool HasHeader(string request)
        {
            return request.IndexOf("X-NuGet-STS-Token:", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static string ReadHeaders(NetworkStream stream)
        {
            var memory = new MemoryStream();
            var buffer = new byte[4096];
            while (memory.Length < 65536)
            {
                int read = stream.Read(buffer, 0, buffer.Length);
                if (read <= 0)
                {
                    break;
                }
                memory.Write(buffer, 0, read);
                byte[] bytes = memory.GetBuffer();
                int length = (int)memory.Length;
                for (int i = 3; i < length; i++)
                {
                    if (bytes[i - 3] == 13 && bytes[i - 2] == 10 && bytes[i - 1] == 13 && bytes[i] == 10)
                    {
                        return Encoding.ASCII.GetString(bytes, 0, i + 1);
                    }
                }
            }
            return Encoding.ASCII.GetString(memory.ToArray());
        }

        private static void Write(NetworkStream stream, string text)
        {
            byte[] bytes = Encoding.ASCII.GetBytes(text);
            stream.Write(bytes, 0, bytes.Length);
            stream.Flush();
        }
    }
}
