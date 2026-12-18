// V4-H072 round 3 lab (inert, synthetic).
// Question: on served .NET 11.0.1 (Linux/OpenSSL), does the public low-level
// TlsSocketSession post-handshake client-certificate request hang when a fast
// peer has already answered, while the idle-peer control completes?
#pragma warning disable SYSLIB5007
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

internal static class Program
{
    private const int PhaTimeoutMs = 6000;

    private static async Task<int> Main()
    {
        Console.WriteLine($"OS={RuntimeInformation.OSDescription}");
        Console.WriteLine($"RUNTIME={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"RID={RuntimeInformation.RuntimeIdentifier}");
        Console.WriteLine($"SYSLIB5007=TlsSocketSession experimental API present");

        using X509Certificate2 serverCert = MakeCert("CN=localhost");
        using X509Certificate2 clientCert = MakeCert("CN=client");

        foreach (SslProtocols protocol in new[] { SslProtocols.Tls12, SslProtocols.Tls13 })
        {
            // fast-peer: the client is already reading when the server stages the PHA request.
            for (int i = 1; i <= 4; i++)
            {
                ArmResult r = await RunArm(protocol, fastPeer: true, serverCert, clientCert);
                Console.WriteLine($"ARM=fast-peer PROTO={protocol} RUN={i} RESULT={r.Result} ELAPSED_MS={r.ElapsedMs} LOOPS={r.Loops} LAST_STATUS={r.LastStatus} FIRST_PHA_STATUS={r.FirstPhaStatus} ERROR={r.Error}");
            }

            // idle-peer control: the client starts reading only after the server's first Handshake() staged the request.
            for (int i = 1; i <= 2; i++)
            {
                ArmResult r = await RunArm(protocol, fastPeer: false, serverCert, clientCert);
                Console.WriteLine($"ARM=idle-peer PROTO={protocol} RUN={i} RESULT={r.Result} ELAPSED_MS={r.ElapsedMs} LOOPS={r.Loops} LAST_STATUS={r.LastStatus} FIRST_PHA_STATUS={r.FirstPhaStatus} ERROR={r.Error}");
            }
        }

        return 0;
    }

    private static X509Certificate2 MakeCert(string subject)
    {
        using RSA key = RSA.Create(2048);
        CertificateRequest request = new(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 cert = request.CreateSelfSigned(
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null);
    }

    private static async Task<ArmResult> RunArm(SslProtocols protocol, bool fastPeer, X509Certificate2 serverCert, X509Certificate2 clientCert)
    {
        var sw = Stopwatch.StartNew();
        var result = new ArmResult();
        try
        {
            using Socket listener = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            listener.Listen(1);
            int port = ((IPEndPoint)listener.LocalEndPoint!).Port;

            using Socket clientUnderlying = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            Task connect = clientUnderlying.ConnectAsync(IPAddress.Loopback, port);
            using Socket serverSocket = await listener.AcceptAsync();
            await connect;

            serverSocket.Blocking = false;

            using TlsContext context = TlsContext.CreateServer(new SslServerAuthenticationOptions
            {
                ServerCertificate = serverCert,
                EnabledSslProtocols = protocol,
                ClientCertificateRequired = false,
                AllowRenegotiation = true,
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
            });
            using TlsSocketSession session = new(serverSocket.SafeHandle);
            session.SetContext(context);

            using SslStream clientSsl = new(
                new NetworkStream(clientUnderlying, ownsSocket: false),
                leaveInnerStreamOpen: false,
                static (_, _, _, _) => true);

            Task clientAuth = clientSsl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = protocol,
                AllowRenegotiation = true,
                ClientCertificates = new X509CertificateCollection { clientCert },
                RemoteCertificateValidationCallback = static (_, _, _, _) => true,
            });

            // Drive the initial handshake on the socket-bound low-level session.
            Task serverInit = Task.Run(async () =>
            {
                while (true)
                {
                    TlsOperationStatus s = session.Handshake();
                    if (s == TlsOperationStatus.Complete)
                    {
                        return;
                    }

                    if (s == TlsOperationStatus.NeedsCertificateValidation)
                    {
                        session.AcceptWithDefaultValidation();
                        continue;
                    }

                    if (s is TlsOperationStatus.NeedMoreData or TlsOperationStatus.DestinationTooSmall)
                    {
                        await Task.Delay(5);
                        continue;
                    }

                    throw new InvalidOperationException($"Unexpected initial handshake status: {s}");
                }
            });

            await Task.WhenAll(clientAuth, serverInit).WaitAsync(TimeSpan.FromSeconds(20));
            if (!session.IsHandshakeComplete)
            {
                throw new InvalidOperationException("Initial handshake did not complete.");
            }

            byte[] appBuf = new byte[4];
            Task<int>? clientRead = null;

            if (fastPeer)
            {
                // The peer is already reading for application data; it answers the staged
                // CertificateRequest as soon as the server writes it.
                clientRead = clientSsl.ReadAsync(appBuf).AsTask();
            }

            TlsOperationStatus stage = session.RequestClientCertificate();
            if (stage is not (TlsOperationStatus.Complete or TlsOperationStatus.DestinationTooSmall))
            {
                throw new InvalidOperationException($"Unexpected RequestClientCertificate status: {stage}");
            }

            if (!fastPeer)
            {
                // Stage/flush the request once without the peer reading yet.
                TlsOperationStatus first = session.Handshake();
                result.FirstPhaStatus = first.ToString();
                if (first != TlsOperationStatus.NeedMoreData)
                {
                    throw new InvalidOperationException($"Idle-peer first Handshake expected NeedMoreData, got {first}");
                }

                clientRead = clientSsl.ReadAsync(appBuf).AsTask();
            }

            // Drive the post-handshake client-certificate exchange.
            var pha = Stopwatch.StartNew();
            TlsOperationStatus last = default;
            int loops = 0;
            while (true)
            {
                loops++;
                last = session.Handshake();
                if (last == TlsOperationStatus.Complete)
                {
                    result.Result = "COMPLETE";
                    break;
                }

                if (last == TlsOperationStatus.NeedsCertificateValidation)
                {
                    session.AcceptWithDefaultValidation();
                    continue;
                }

                if (last is TlsOperationStatus.NeedMoreData or TlsOperationStatus.DestinationTooSmall)
                {
                    if (pha.ElapsedMilliseconds >= PhaTimeoutMs)
                    {
                        result.Result = "HANG";
                        break;
                    }

                    await Task.Delay(5);
                    continue;
                }

                result.Result = $"STATUS_{last}";
                break;
            }

            result.Loops = loops;
            result.LastStatus = last.ToString();
            result.ElapsedMs = sw.ElapsedMilliseconds;
            result.HandshakeCompleteAfter = session.IsHandshakeComplete;

            // Release the client's pending read; the hang arm intentionally leaves it pending.
            try
            {
                if (!fastPeer)
                {
                    // Idle-peer: after completion the session is usable for application data.
                    session.Write("ping"u8, out _);
                }
            }
            catch
            {
                // The hang arm may fault on dispose.
            }

            _ = clientRead;
            return result;
        }
        catch (Exception ex)
        {
            result.Result = "ERROR";
            result.Error = $"{ex.GetType().Name}: {ex.Message}";
            result.ElapsedMs = sw.ElapsedMilliseconds;
            return result;
        }
    }

    private sealed class ArmResult
    {
        public string Result { get; set; } = "";
        public long ElapsedMs { get; set; }
        public int Loops { get; set; }
        public string LastStatus { get; set; } = "";
        public string FirstPhaStatus { get; set; } = "";
        public bool HandshakeCompleteAfter { get; set; }
        public string Error { get; set; } = "";
    }
}
