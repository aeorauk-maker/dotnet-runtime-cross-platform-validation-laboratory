using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using NuGet.Common;
using NuGet.Configuration;
using NuGet.Protocol;
using NuGet.Protocol.Core.Types;

namespace V5E010E1
{
    internal static class Program
    {
        private const string SourceHost = "localhost";
        private const string TargetHost = "127.0.0.1";
        private const string RawToken = "V5E010-E1-SENTINEL";
        private const string ControlAuth = "V5E010-E1-CONTROL-AUTH";
        private const int MaxRedirects = 50;

        private static readonly string EncodedToken =
            Convert.ToBase64String(Encoding.UTF8.GetBytes(RawToken));

        private static X509Certificate2 _certificate;

        private static int Main()
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;

                PrintEnvironment();

                string certPath = Environment.GetEnvironmentVariable("V5E010_CERT_PATH");
                string certKey = Environment.GetEnvironmentVariable("V5E010_CERT_KEY");
                if (string.IsNullOrEmpty(certPath) || string.IsNullOrEmpty(certKey))
                {
                    Console.WriteLine("ERROR|missing V5E010_CERT_PATH / V5E010_CERT_KEY");
                    return 2;
                }

                _certificate = new X509Certificate2(
                    certPath,
                    certKey,
                    X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);

                Console.WriteLine("PROBE|CERT_SUBJECT=" + _certificate.Subject);
                Console.WriteLine("PROBE|CERT_THUMBPRINT=" + _certificate.Thumbprint);
                ServicePointManager.ServerCertificateValidationCallback = ValidateServicePointCertificate;

                RunDirectHostile();
                RunStockProvider();
                RunRepair();
                RunPlainRedirectControl();
                RunStockExecutable();

                Console.WriteLine("PROBE|DONE=1");
                return 0;
            }
            catch (Exception ex)
            {
                Console.WriteLine("ERROR|" + ex.GetType().FullName + "|" + Flatten(ex));
                return 1;
            }
        }

        private static void PrintEnvironment()
        {
            var protocolAssembly = typeof(StsAuthenticationHandler).Assembly;
            var info = protocolAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
            var fvi = FileVersionInfo.GetVersionInfo(protocolAssembly.Location);
            var entry = Assembly.GetEntryAssembly();
            var tfm = entry?.GetCustomAttribute<TargetFrameworkAttribute>()?.FrameworkName;

            Console.WriteLine("PROBE|NETFX=" + Environment.Version);
            Console.WriteLine("PROBE|OS=" + Environment.OSVersion.VersionString);
            Console.WriteLine("PROBE|PROCESSOR_COUNT=" + Environment.ProcessorCount);
            Console.WriteLine("PROBE|ENTRY_TFM=" + (tfm ?? "unknown"));
            Console.WriteLine("PROBE|NUGET_PROTOCOL_ASSEMBLY_VERSION=" + protocolAssembly.GetName().Version);
            Console.WriteLine("PROBE|NUGET_PROTOCOL_INFORMATIONAL_VERSION=" + (info ?? "unknown"));
            Console.WriteLine("PROBE|NUGET_PROTOCOL_FILE_VERSION=" + (fvi?.FileVersion ?? "unknown"));
            Console.WriteLine("PROBE|NUGET_PROTOCOL_SHA256=" + ComputeSha256(protocolAssembly.Location));
            Console.WriteLine("PROBE|NUGET_PROTOCOL_PATH=" + protocolAssembly.Location);
        }

        private static bool ValidateLoopbackCertificate(
            HttpRequestMessage request,
            X509Certificate2 certificate,
            X509Chain chain,
            SslPolicyErrors errors)
        {
            return certificate != null &&
                string.Equals(certificate.Thumbprint, _certificate.Thumbprint, StringComparison.OrdinalIgnoreCase);
        }

        private static bool ValidateServicePointCertificate(
            object sender,
            X509Certificate certificate,
            X509Chain chain,
            SslPolicyErrors errors)
        {
            var certificate2 = certificate as X509Certificate2;
            return certificate2 != null &&
                string.Equals(certificate2.Thumbprint, _certificate.Thumbprint, StringComparison.OrdinalIgnoreCase);
        }

        private static void RunDirectHostile()
        {
            Console.WriteLine("SCENARIO|DIRECT_HOSTILE|START=1");

            var sync = new object();
            bool targetTokenPresent = false;
            bool targetAuthPresent = false;
            bool targetTokenIsSentinel = false;
            string targetHost = "";
            string targetToken = null;

            HttpsServer targetServer = null;
            targetServer = new HttpsServer(_certificate, request =>
            {
                lock (sync)
                {
                    targetTokenPresent = HasHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    targetToken = GetHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    targetTokenIsSentinel = string.Equals(targetToken, EncodedToken, StringComparison.Ordinal);
                    targetAuthPresent = HasHeader(request, "Authorization");
                    targetHost = GetHeader(request, "Host") ?? "";
                }

                return OkResponse();
            });

            int challengeCount = 0;
            int tokenRequestCount = 0;
            bool headerAtSource = false;
            bool authAtSource = false;
            int sameOriginFinalCount = 0;
            bool headerAtSameOriginFinal = false;

            HttpsServer sourceServer = null;
            sourceServer = new HttpsServer(_certificate, request =>
            {
                if (request.Path == "/protected")
                {
                    return string.Equals(
                        GetHeader(request, StsAuthenticationHandler.STSTokenHeader),
                        EncodedToken,
                        StringComparison.Ordinal)
                        ? OkResponse("PROTECTED-RESOURCE-V5E010")
                        : new ResponseInfo { Status = 401 };
                }

                if (request.Path == "/same-origin-final")
                {
                    lock (sync)
                    {
                        sameOriginFinalCount++;
                        headerAtSameOriginFinal = HasHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    }

                    return OkResponse();
                }

                if (request.Path == "/same-origin")
                {
                    if (!HasHeader(request, StsAuthenticationHandler.STSTokenHeader))
                    {
                        Interlocked.Increment(ref challengeCount);
                        return ChallengeResponse(sourceServer.Port);
                    }

                    return RedirectResponse(
                        "https://" + SourceHost + ":" + sourceServer.Port + "/same-origin-final");
                }

                if (request.Path == "/source")
                {
                    if (!HasHeader(request, StsAuthenticationHandler.STSTokenHeader))
                    {
                        Interlocked.Increment(ref challengeCount);
                        return ChallengeResponse(sourceServer.Port);
                    }

                    Interlocked.Increment(ref tokenRequestCount);
                    lock (sync)
                    {
                        headerAtSource = true;
                        authAtSource = HasHeader(request, "Authorization");
                    }

                    return RedirectResponse(
                        "https://" + TargetHost + ":" + targetServer.Port + "/target");
                }

                return new ResponseInfo { Status = 404 };
            });

            var packageSource = new PackageSource(
                "https://" + SourceHost + ":" + sourceServer.Port + "/");
            var tokenStore = new TokenStore();
            var clientHandler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = ValidateLoopbackCertificate
            };
            bool defaultAllowAutoRedirect = clientHandler.AllowAutoRedirect;

            var stsHandler = new StsAuthenticationHandler(
                packageSource,
                tokenStore,
                (endpoint, realm) => RawToken)
            {
                InnerHandler = clientHandler
            };

            var authHandler = new HttpSourceAuthenticationHandler(
                packageSource,
                clientHandler,
                credentialService: null)
            {
                InnerHandler = stsHandler
            };

            int finalStatus = 0;
            string requestException = "";
            int sameOriginStatus = 0;
            int replayStatus = 0;
            string replayBody = "";
            int noTokenStatus = 0;
            int wrongTokenStatus = 0;

            using (var client = new HttpClient(authHandler))
            {
                client.Timeout = TimeSpan.FromSeconds(30);

                try
                {
                    using (var request = new HttpRequestMessage(
                        HttpMethod.Get,
                        "https://" + SourceHost + ":" + sourceServer.Port + "/source"))
                    {
                        request.Headers.Authorization =
                            new AuthenticationHeaderValue("Bearer", ControlAuth);

                        using (var response = client.SendAsync(request).GetAwaiter().GetResult())
                        {
                            finalStatus = (int)response.StatusCode;
                        }
                    }
                }
                catch (Exception ex)
                {
                    requestException = Flatten(ex);
                }

                Thread.Sleep(250);

                if (requestException.Length == 0)
                {
                    try
                    {
                        using (var request = new HttpRequestMessage(
                            HttpMethod.Get,
                            "https://" + SourceHost + ":" + sourceServer.Port + "/same-origin"))
                        {
                            request.Headers.Authorization =
                                new AuthenticationHeaderValue("Bearer", ControlAuth);

                            using (var response = client.SendAsync(request).GetAwaiter().GetResult())
                            {
                                sameOriginStatus = (int)response.StatusCode;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        requestException = Flatten(ex);
                    }
                }

                Thread.Sleep(250);

                var replayHandler = new HttpClientHandler
                {
                    ServerCertificateCustomValidationCallback = ValidateLoopbackCertificate
                };
                using (var plainClient = new HttpClient(replayHandler))
                {
                    plainClient.Timeout = TimeSpan.FromSeconds(30);

                    try
                    {
                        string capturedToken;
                        lock (sync)
                        {
                            capturedToken = targetToken;
                        }

                        if (!string.IsNullOrEmpty(capturedToken))
                        {
                            using (var replayRequest = new HttpRequestMessage(
                                HttpMethod.Get,
                                "https://" + SourceHost + ":" + sourceServer.Port + "/protected"))
                            {
                                replayRequest.Headers.TryAddWithoutValidation(
                                    StsAuthenticationHandler.STSTokenHeader,
                                    capturedToken);

                                using (var response = plainClient.SendAsync(replayRequest).GetAwaiter().GetResult())
                                {
                                    replayStatus = (int)response.StatusCode;
                                    replayBody = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
                                }
                            }
                        }

                        using (var noTokenRequest = new HttpRequestMessage(
                            HttpMethod.Get,
                            "https://" + SourceHost + ":" + sourceServer.Port + "/protected"))
                        {
                            using (var response = plainClient.SendAsync(noTokenRequest).GetAwaiter().GetResult())
                            {
                                noTokenStatus = (int)response.StatusCode;
                            }
                        }

                        using (var wrongTokenRequest = new HttpRequestMessage(
                            HttpMethod.Get,
                            "https://" + SourceHost + ":" + sourceServer.Port + "/protected"))
                        {
                            wrongTokenRequest.Headers.TryAddWithoutValidation(
                                StsAuthenticationHandler.STSTokenHeader,
                                Convert.ToBase64String(Encoding.UTF8.GetBytes("V5E010-E1-WRONG")));

                            using (var response = plainClient.SendAsync(wrongTokenRequest).GetAwaiter().GetResult())
                            {
                                wrongTokenStatus = (int)response.StatusCode;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        requestException += " replay:" + Flatten(ex);
                    }
                }
            }

            Console.WriteLine(
                "SCENARIO|DIRECT_HOSTILE" +
                "|FINAL_STATUS=" + finalStatus +
                "|SAME_ORIGIN_STATUS=" + sameOriginStatus +
                "|EXCEPTION=" + Sanitize(requestException) +
                "|CHALLENGE_COUNT=" + challengeCount +
                "|TOKEN_REQUEST_COUNT=" + tokenRequestCount +
                "|HEADER_AT_SOURCE=" + headerAtSource +
                "|AUTH_AT_SOURCE=" + authAtSource +
                "|TARGET_HEADER=" + targetTokenPresent +
                "|TARGET_TOKEN_IS_SENTINEL=" + targetTokenIsSentinel +
                "|TARGET_AUTH=" + targetAuthPresent +
                "|TARGET_HOST=" + targetHost +
                "|DEFAULT_ALLOW_AUTO_REDIRECT=" + defaultAllowAutoRedirect +
                "|SAME_ORIGIN_FINAL_COUNT=" + sameOriginFinalCount +
                "|SAME_ORIGIN_FINAL_HEADER=" + headerAtSameOriginFinal);

            Console.WriteLine(
                "SCENARIO|DIRECT_REPLAY" +
                "|REPLAY_STATUS=" + replayStatus +
                "|REPLAY_BODY=" + Sanitize(replayBody) +
                "|NO_TOKEN_STATUS=" + noTokenStatus +
                "|WRONG_TOKEN_STATUS=" + wrongTokenStatus +
                "|SERVER_ERRORS=" + sourceServer.GetErrors().Length + "/" + targetServer.GetErrors().Length);
        }

        private static void RunStockProvider()
        {
            Console.WriteLine("SCENARIO|STOCK_PROVIDER|START=1");

            var sync = new object();
            bool targetTokenPresent = false;
            bool targetAuthPresent = false;
            bool targetTokenIsSentinel = false;
            string targetHost = "";
            string targetToken = null;

            HttpsServer targetServer = null;
            targetServer = new HttpsServer(_certificate, request =>
            {
                lock (sync)
                {
                    targetTokenPresent = HasHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    targetToken = GetHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    targetTokenIsSentinel = string.Equals(targetToken, EncodedToken, StringComparison.Ordinal);
                    targetAuthPresent = HasHeader(request, "Authorization");
                    targetHost = GetHeader(request, "Host") ?? "";
                }

                return OkResponse();
            });

            int challengeCount = 0;
            int tokenRequestCount = 0;
            bool headerAtSource = false;
            bool authAtSource = false;

            HttpsServer sourceServer = null;
            sourceServer = new HttpsServer(_certificate, request =>
            {
                if (request.Path != "/source")
                {
                    return new ResponseInfo { Status = 404 };
                }

                if (!HasHeader(request, StsAuthenticationHandler.STSTokenHeader))
                {
                    Interlocked.Increment(ref challengeCount);
                    return new ResponseInfo { Status = 401 };
                }

                Interlocked.Increment(ref tokenRequestCount);
                lock (sync)
                {
                    headerAtSource = true;
                    authAtSource = HasHeader(request, "Authorization");
                }

                return RedirectResponse(
                    "https://" + TargetHost + ":" + targetServer.Port + "/target");
            });

            var packageSource = new PackageSource(
                "https://" + SourceHost + ":" + sourceServer.Port + "/");

            // Seed the process-wide token store used by the stock provider chain.
            TokenStore.Instance.AddToken(packageSource.SourceUri, EncodedToken);

            var repository = new SourceRepository(
                packageSource,
                Array.Empty<INuGetResourceProvider>());

            int finalStatus = 0;
            string exceptionText = "";
            bool chainHasSts = false;
            bool chainHasHttpSourceAuth = false;
            bool chainHasServerWarning = false;
            bool allowAutoRedirect = true;

            try
            {
                var provider = new HttpHandlerResourceV3Provider();
                var providerResult = provider
                    .TryCreate(repository, CancellationToken.None)
                    .GetAwaiter()
                    .GetResult();
                var handlerResource = (HttpHandlerResourceV3)providerResult.Item2;

                allowAutoRedirect = handlerResource.ClientHandler.AllowAutoRedirect;
                handlerResource.ClientHandler.ServerCertificateCustomValidationCallback = ValidateLoopbackCertificate;

                HttpMessageHandler messageHandler = handlerResource.MessageHandler;
                while (messageHandler is DelegatingHandler delegatingHandler)
                {
                    if (delegatingHandler is StsAuthenticationHandler)
                    {
                        chainHasSts = true;
                    }
                    else if (delegatingHandler is HttpSourceAuthenticationHandler)
                    {
                        chainHasHttpSourceAuth = true;
                    }
                    else if (delegatingHandler is ServerWarningLogHandler)
                    {
                        chainHasServerWarning = true;
                    }

                    messageHandler = delegatingHandler.InnerHandler;
                }

                var httpSource = new HttpSource(
                    packageSource,
                    () => Task.FromResult<HttpHandlerResource>(handlerResource),
                    NullThrottle.Instance);

                var httpSourceRequest = new HttpSourceRequest(() =>
                {
                    var request = new HttpRequestMessage(
                        HttpMethod.Get,
                        "https://" + SourceHost + ":" + sourceServer.Port + "/source");
                    request.Headers.Authorization =
                        new AuthenticationHeaderValue("Bearer", ControlAuth);
                    return request;
                });

                httpSource.ProcessResponseAsync(
                    httpSourceRequest,
                    response =>
                    {
                        finalStatus = (int)response.StatusCode;
                        return Task.FromResult(0);
                    },
                    NullLogger.Instance,
                    CancellationToken.None).GetAwaiter().GetResult();
            }
            catch (Exception ex)
            {
                exceptionText = Flatten(ex);
            }

            Thread.Sleep(250);

            Console.WriteLine(
                "SCENARIO|STOCK_PROVIDER" +
                "|FINAL_STATUS=" + finalStatus +
                "|EXCEPTION=" + Sanitize(exceptionText) +
                "|CHAIN_HAS_STS=" + chainHasSts +
                "|CHAIN_HAS_HTTP_SOURCE_AUTH=" + chainHasHttpSourceAuth +
                "|CHAIN_HAS_SERVER_WARNING=" + chainHasServerWarning +
                "|DEFAULT_ALLOW_AUTO_REDIRECT=" + allowAutoRedirect +
                "|CHALLENGE_COUNT=" + challengeCount +
                "|TOKEN_REQUEST_COUNT=" + tokenRequestCount +
                "|HEADER_AT_SOURCE=" + headerAtSource +
                "|AUTH_AT_SOURCE=" + authAtSource +
                "|TARGET_HEADER=" + targetTokenPresent +
                "|TARGET_TOKEN_IS_SENTINEL=" + targetTokenIsSentinel +
                "|TARGET_AUTH=" + targetAuthPresent +
                "|TARGET_HOST=" + targetHost +
                "|SERVER_ERRORS=" + sourceServer.GetErrors().Length + "/" + targetServer.GetErrors().Length);
        }

        private static void RunRepair()
        {
            Console.WriteLine("SCENARIO|REPAIR|START=1");

            var sync = new object();
            bool targetTokenPresent = false;
            bool targetAuthPresent = false;
            string targetHost = "";

            HttpsServer targetServer = null;
            targetServer = new HttpsServer(_certificate, request =>
            {
                lock (sync)
                {
                    targetTokenPresent = HasHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    targetAuthPresent = HasHeader(request, "Authorization");
                    targetHost = GetHeader(request, "Host") ?? "";
                }

                return OkResponse();
            });

            int challengeCount = 0;
            int crossTokenRequests = 0;
            bool headerAtSource = false;
            int sameOriginFinalCount = 0;
            bool headerAtSameOriginFinal = false;

            HttpsServer sourceServer = null;
            sourceServer = new HttpsServer(_certificate, request =>
            {
                if (request.Path == "/same-origin-final")
                {
                    lock (sync)
                    {
                        sameOriginFinalCount++;
                        headerAtSameOriginFinal = HasHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    }

                    return OkResponse();
                }

                if (request.Path == "/same-origin")
                {
                    if (!HasHeader(request, StsAuthenticationHandler.STSTokenHeader))
                    {
                        Interlocked.Increment(ref challengeCount);
                        return ChallengeResponse(sourceServer.Port);
                    }

                    return RedirectResponse(
                        "https://" + SourceHost + ":" + sourceServer.Port + "/same-origin-final");
                }

                if (request.Path == "/source")
                {
                    if (!HasHeader(request, StsAuthenticationHandler.STSTokenHeader))
                    {
                        Interlocked.Increment(ref challengeCount);
                        return ChallengeResponse(sourceServer.Port);
                    }

                    Interlocked.Increment(ref crossTokenRequests);
                    lock (sync)
                    {
                        headerAtSource = true;
                    }

                    return RedirectResponse(
                        "https://" + TargetHost + ":" + targetServer.Port + "/target");
                }

                return new ResponseInfo { Status = 404 };
            });

            var packageSource = new PackageSource(
                "https://" + SourceHost + ":" + sourceServer.Port + "/");
            var tokenStore = new TokenStore();
            var clientHandler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = ValidateLoopbackCertificate
            };

            var repairHandler = new RepairRedirectHandler
            {
                InnerHandler = clientHandler
            };

            var stsHandler = new StsAuthenticationHandler(
                packageSource,
                tokenStore,
                (endpoint, realm) => RawToken)
            {
                InnerHandler = repairHandler
            };

            var authHandler = new HttpSourceAuthenticationHandler(
                packageSource,
                clientHandler,
                credentialService: null)
            {
                InnerHandler = stsHandler
            };

            int crossStatus = 0;
            int sameOriginStatus = 0;
            string exceptionText = "";

            using (var client = new HttpClient(authHandler))
            {
                client.Timeout = TimeSpan.FromSeconds(30);

                try
                {
                    using (var request = new HttpRequestMessage(
                        HttpMethod.Get,
                        "https://" + SourceHost + ":" + sourceServer.Port + "/source"))
                    {
                        request.Headers.Authorization =
                            new AuthenticationHeaderValue("Bearer", ControlAuth);

                        using (var response = client.SendAsync(request).GetAwaiter().GetResult())
                        {
                            crossStatus = (int)response.StatusCode;
                        }
                    }
                }
                catch (Exception ex)
                {
                    exceptionText = Flatten(ex);
                }

                if (exceptionText.Length == 0)
                {
                    try
                    {
                        using (var request = new HttpRequestMessage(
                            HttpMethod.Get,
                            "https://" + SourceHost + ":" + sourceServer.Port + "/same-origin"))
                        {
                            request.Headers.Authorization =
                                new AuthenticationHeaderValue("Bearer", ControlAuth);

                            using (var response = client.SendAsync(request).GetAwaiter().GetResult())
                            {
                                sameOriginStatus = (int)response.StatusCode;
                            }
                        }
                    }
                    catch (Exception ex)
                    {
                        exceptionText = Flatten(ex);
                    }
                }
            }

            Thread.Sleep(250);

            Console.WriteLine(
                "SCENARIO|REPAIR" +
                "|CROSS_STATUS=" + crossStatus +
                "|SAME_ORIGIN_STATUS=" + sameOriginStatus +
                "|EXCEPTION=" + Sanitize(exceptionText) +
                "|CHALLENGE_COUNT=" + challengeCount +
                "|CROSS_TOKEN_REQUESTS=" + crossTokenRequests +
                "|HEADER_AT_SOURCE=" + headerAtSource +
                "|CROSS_TARGET_HEADER=" + targetTokenPresent +
                "|CROSS_TARGET_AUTH=" + targetAuthPresent +
                "|CROSS_TARGET_HOST=" + targetHost +
                "|SAME_ORIGIN_FINAL_COUNT=" + sameOriginFinalCount +
                "|SAME_ORIGIN_FINAL_HEADER=" + headerAtSameOriginFinal +
                "|SERVER_ERRORS=" + sourceServer.GetErrors().Length + "/" + targetServer.GetErrors().Length);
        }

        private static void RunPlainRedirectControl()
        {
            Console.WriteLine("SCENARIO|PLAIN_REDIRECT_CONTROL|START=1");

            var sync = new object();
            bool targetTokenPresent = false;
            bool targetAuthPresent = false;
            string targetHost = "";

            HttpsServer targetServer = null;
            targetServer = new HttpsServer(_certificate, request =>
            {
                lock (sync)
                {
                    targetTokenPresent = HasHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    targetAuthPresent = HasHeader(request, "Authorization");
                    targetHost = GetHeader(request, "Host") ?? "";
                }

                return OkResponse();
            });

            HttpsServer sourceServer = null;
            sourceServer = new HttpsServer(_certificate, request =>
            {
                if (request.Path != "/plain")
                {
                    return new ResponseInfo { Status = 404 };
                }

                return RedirectResponse(
                    "https://" + TargetHost + ":" + targetServer.Port + "/target");
            });

            var packageSource = new PackageSource(
                "https://" + SourceHost + ":" + sourceServer.Port + "/");
            var tokenStore = new TokenStore();
            var clientHandler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = ValidateLoopbackCertificate
            };
            var stsHandler = new StsAuthenticationHandler(
                packageSource,
                tokenStore,
                (endpoint, realm) => RawToken)
            {
                InnerHandler = clientHandler
            };
            var authHandler = new HttpSourceAuthenticationHandler(
                packageSource,
                clientHandler,
                credentialService: null)
            {
                InnerHandler = stsHandler
            };

            int finalStatus = 0;
            string exceptionText = "";

            using (var client = new HttpClient(authHandler))
            {
                client.Timeout = TimeSpan.FromSeconds(30);

                try
                {
                    using (var request = new HttpRequestMessage(
                        HttpMethod.Get,
                        "https://" + SourceHost + ":" + sourceServer.Port + "/plain"))
                    {
                        request.Headers.Authorization =
                            new AuthenticationHeaderValue("Bearer", ControlAuth);

                        using (var response = client.SendAsync(request).GetAwaiter().GetResult())
                        {
                            finalStatus = (int)response.StatusCode;
                        }
                    }
                }
                catch (Exception ex)
                {
                    exceptionText = Flatten(ex);
                }
            }

            Thread.Sleep(250);

            Console.WriteLine(
                "SCENARIO|PLAIN_REDIRECT_CONTROL" +
                "|FINAL_STATUS=" + finalStatus +
                "|EXCEPTION=" + Sanitize(exceptionText) +
                "|TARGET_HEADER=" + targetTokenPresent +
                "|TARGET_AUTH=" + targetAuthPresent +
                "|TARGET_HOST=" + targetHost +
                "|SERVER_ERRORS=" + sourceServer.GetErrors().Length + "/" + targetServer.GetErrors().Length);
        }

        private static void RunStockExecutable()
        {
            Console.WriteLine("SCENARIO|STOCK_NUGET_EXE|START=1");

            string exePath = Environment.GetEnvironmentVariable("V5E010_NUGET_EXE");
            if (string.IsNullOrEmpty(exePath) || !File.Exists(exePath))
            {
                Console.WriteLine("SCENARIO|STOCK_NUGET_EXE|SKIPPED=missing_exe");
                return;
            }

            var sync = new object();
            bool targetTokenPresent = false;
            bool targetAuthPresent = false;
            string targetHost = "";

            HttpsServer targetServer = null;
            targetServer = new HttpsServer(_certificate, request =>
            {
                lock (sync)
                {
                    targetTokenPresent = HasHeader(request, StsAuthenticationHandler.STSTokenHeader);
                    targetAuthPresent = HasHeader(request, "Authorization");
                    targetHost = GetHeader(request, "Host") ?? "";
                }

                return OkResponse("{\"version\":\"3.0.0\",\"resources\":[]}");
            });

            int challengeCount = 0;
            int tokenRequestCount = 0;
            bool headerAtSource = false;

            HttpsServer sourceServer = null;
            sourceServer = new HttpsServer(_certificate, request =>
            {
                if (!HasHeader(request, StsAuthenticationHandler.STSTokenHeader))
                {
                    Interlocked.Increment(ref challengeCount);
                    return new ResponseInfo { Status = 401 };
                }

                Interlocked.Increment(ref tokenRequestCount);
                lock (sync)
                {
                    headerAtSource = true;
                }

                return RedirectResponse(
                    "https://" + TargetHost + ":" + targetServer.Port + "/index.json");
            });

            string sourceUrl = "https://" + SourceHost + ":" + sourceServer.Port + "/index.json";
            int resultCode = -999;
            string exceptionText = "";
            long elapsedMs = 0;
            string assemblyVersion = "";

            try
            {
                var exeAssembly = Assembly.LoadFrom(exePath);
                assemblyVersion = exeAssembly.GetName().Version + "/" +
                    (exeAssembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "?");

                var tokenStoreType = exeAssembly.GetType("NuGet.Protocol.TokenStore", throwOnError: true);
                var tokenStoreInstance = tokenStoreType
                    .GetProperty("Instance", BindingFlags.Public | BindingFlags.Static)
                    .GetValue(null);
                var addToken = tokenStoreType.GetMethod(
                    "AddToken",
                    new[] { typeof(Uri), typeof(string) });
                addToken.Invoke(tokenStoreInstance, new object[] { new Uri(sourceUrl), EncodedToken });

                var programType = exeAssembly.GetType("NuGet.CommandLine.Program", throwOnError: true);
                var environmentType = exeAssembly.GetType("NuGet.Common.EnvironmentVariableWrapper", throwOnError: true);
                var environmentInstance = environmentType
                    .GetProperty("Instance", BindingFlags.Public | BindingFlags.Static)
                    .GetValue(null);
                var mainCore = programType.GetMethods(BindingFlags.Public | BindingFlags.Static)
                    .First(method => method.Name == "MainCore" && method.GetParameters().Length == 3);

                string workingDirectory = Path.Combine(
                    Path.GetTempPath(),
                    "v5e010-e1-nugetexe-" + Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(workingDirectory);

                var args = new[]
                {
                    "install",
                    "V5E010.Dummy",
                    "-Source",
                    sourceUrl,
                    "-OutputDirectory",
                    Path.Combine(workingDirectory, "packages"),
                    "-NonInteractive"
                };

                var stopwatch = Stopwatch.StartNew();
                object result = mainCore.Invoke(null, new object[] { workingDirectory, args, environmentInstance });
                stopwatch.Stop();
                elapsedMs = stopwatch.ElapsedMilliseconds;
                resultCode = result == null ? -1 : Convert.ToInt32(result);
            }
            catch (Exception ex)
            {
                exceptionText = Flatten(ex);
            }

            Thread.Sleep(500);

            Console.WriteLine(
                "SCENARIO|STOCK_NUGET_EXE" +
                "|ASSEMBLY_VERSION=" + Sanitize(assemblyVersion) +
                "|RESULT_CODE=" + resultCode +
                "|ELAPSED_MS=" + elapsedMs +
                "|EXCEPTION=" + Sanitize(exceptionText) +
                "|CHALLENGE_COUNT=" + challengeCount +
                "|TOKEN_REQUEST_COUNT=" + tokenRequestCount +
                "|HEADER_AT_SOURCE=" + headerAtSource +
                "|TARGET_HEADER=" + targetTokenPresent +
                "|TARGET_AUTH=" + targetAuthPresent +
                "|TARGET_HOST=" + targetHost +
                "|SERVER_ERRORS=" + sourceServer.GetErrors().Length + "/" + targetServer.GetErrors().Length);
        }

        private static ResponseInfo ChallengeResponse(int sourcePort)
        {
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { StsAuthenticationHandler.STSEndPointHeader, "https://" + SourceHost + ":" + sourcePort + "/sts" },
                { StsAuthenticationHandler.STSRealmHeader, "urn:v5e010:e1" }
            };

            return new ResponseInfo { Status = 401, Headers = headers };
        }

        private static ResponseInfo RedirectResponse(string location)
        {
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "Location", location }
            };

            return new ResponseInfo { Status = 302, Headers = headers };
        }

        private static ResponseInfo OkResponse(string body = "")
        {
            return new ResponseInfo { Status = 200, Body = body ?? "" };
        }

        private static bool HasHeader(RequestInfo request, string name)
        {
            return request.Headers.ContainsKey(name);
        }

        private static string GetHeader(RequestInfo request, string name)
        {
            return request.Headers.TryGetValue(name, out string value) ? value : null;
        }

        private static string Sanitize(string value)
        {
            if (string.IsNullOrEmpty(value))
            {
                return "";
            }

            return value.Replace("\r", " ").Replace("\n", " ").Replace("|", "/");
        }

        private static string Flatten(Exception exception)
        {
            var builder = new StringBuilder();
            var current = exception;
            while (current != null)
            {
                if (builder.Length > 0)
                {
                    builder.Append(" <- ");
                }

                builder.Append(current.GetType().Name).Append(": ").Append(current.Message);
                current = current.InnerException;
            }

            return builder.ToString();
        }

        private static string ComputeSha256(string path)
        {
            using (var sha = SHA256.Create())
            using (var stream = File.OpenRead(path))
            {
                return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", "").ToLowerInvariant();
            }
        }

        private static bool IsRedirect(HttpStatusCode statusCode)
        {
            switch ((int)statusCode)
            {
                case 301:
                case 302:
                case 303:
                case 307:
                case 308:
                    return true;
                default:
                    return false;
            }
        }

        private sealed class RequestInfo
        {
            public string Method { get; set; }
            public string Path { get; set; }
            public Dictionary<string, string> Headers { get; } =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class ResponseInfo
        {
            public int Status { get; set; }
            public string Body { get; set; } = "";
            public Dictionary<string, string> Headers { get; set; } =
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }

        private sealed class HttpsServer : IDisposable
        {
            private readonly TcpListener _listener;
            private readonly X509Certificate2 _certificate;
            private readonly Func<RequestInfo, ResponseInfo> _handler;
            private readonly Thread _acceptThread;
            private readonly List<string> _errors = new List<string>();
            private volatile bool _disposed;

            public int Port { get; private set; }

            public HttpsServer(X509Certificate2 certificate, Func<RequestInfo, ResponseInfo> handler)
            {
                _certificate = certificate;
                _handler = handler;
                _listener = new TcpListener(IPAddress.Loopback, 0);
                _listener.Start();
                Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
                _acceptThread = new Thread(AcceptLoop) { IsBackground = true };
                _acceptThread.Start();
            }

            public string[] GetErrors()
            {
                lock (_errors)
                {
                    return _errors.ToArray();
                }
            }

            private void AcceptLoop()
            {
                while (!_disposed)
                {
                    TcpClient client;
                    try
                    {
                        client = _listener.AcceptTcpClient();
                    }
                    catch (SocketException)
                    {
                        break;
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                    catch (InvalidOperationException)
                    {
                        break;
                    }

                    ThreadPool.QueueUserWorkItem(_ => HandleConnection(client));
                }
            }

            private void HandleConnection(TcpClient client)
            {
                try
                {
                    using (client)
                    using (var ssl = new SslStream(client.GetStream(), false))
                    {
                        ssl.AuthenticateAsServer(
                            _certificate,
                            clientCertificateRequired: false,
                            enabledSslProtocols: SslProtocols.Tls12,
                            checkCertificateRevocation: false);

                        RequestInfo request = ReadRequest(ssl);
                        if (request == null)
                        {
                            return;
                        }

                        ResponseInfo response = _handler(request);
                        WriteResponse(ssl, response);
                    }
                }
                catch (Exception ex)
                {
                    lock (_errors)
                    {
                        _errors.Add(ex.GetType().Name + ": " + ex.Message);
                    }
                }
            }

            private static RequestInfo ReadRequest(Stream stream)
            {
                var bytes = new List<byte>();
                var buffer = new byte[2048];
                string text = null;

                while (bytes.Count < 65536)
                {
                    int read = stream.Read(buffer, 0, buffer.Length);
                    if (read <= 0)
                    {
                        break;
                    }

                    for (int i = 0; i < read; i++)
                    {
                        bytes.Add(buffer[i]);
                    }

                    text = Encoding.ASCII.GetString(bytes.ToArray());
                    if (text.IndexOf("\r\n\r\n", StringComparison.Ordinal) >= 0)
                    {
                        break;
                    }
                }

                if (string.IsNullOrEmpty(text))
                {
                    return null;
                }

                int headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
                if (headerEnd < 0)
                {
                    return null;
                }

                string[] lines = text.Substring(0, headerEnd)
                    .Split(new[] { "\r\n" }, StringSplitOptions.None);

                if (lines.Length == 0)
                {
                    return null;
                }

                string[] requestLine = lines[0].Split(' ');
                if (requestLine.Length < 2)
                {
                    return null;
                }

                var request = new RequestInfo
                {
                    Method = requestLine[0],
                    Path = requestLine[1]
                };

                int queryIndex = request.Path.IndexOf('?');
                if (queryIndex >= 0)
                {
                    request.Path = request.Path.Substring(0, queryIndex);
                }

                for (int i = 1; i < lines.Length; i++)
                {
                    int colon = lines[i].IndexOf(':');
                    if (colon <= 0)
                    {
                        continue;
                    }

                    string name = lines[i].Substring(0, colon).Trim();
                    string value = lines[i].Substring(colon + 1).Trim();
                    request.Headers[name] = value;
                }

                return request;
            }

            private static void WriteResponse(Stream stream, ResponseInfo response)
            {
                string reason;
                switch (response.Status)
                {
                    case 200:
                        reason = "OK";
                        break;
                    case 302:
                        reason = "Found";
                        break;
                    case 401:
                        reason = "Unauthorized";
                        break;
                    case 404:
                        reason = "Not Found";
                        break;
                    default:
                        reason = "Status";
                        break;
                }

                byte[] body = Encoding.UTF8.GetBytes(response.Body ?? "");
                var builder = new StringBuilder();
                builder.Append("HTTP/1.1 ").Append(response.Status).Append(' ').Append(reason).Append("\r\n");

                if (!response.Headers.ContainsKey("Content-Length"))
                {
                    builder.Append("Content-Length: ").Append(body.Length).Append("\r\n");
                }

                foreach (var header in response.Headers)
                {
                    builder.Append(header.Key).Append(": ").Append(header.Value).Append("\r\n");
                }

                builder.Append("Connection: close\r\n\r\n");
                byte[] headers = Encoding.ASCII.GetBytes(builder.ToString());
                stream.Write(headers, 0, headers.Length);
                if (body.Length > 0)
                {
                    stream.Write(body, 0, body.Length);
                }

                stream.Flush();
            }

            public void Dispose()
            {
                _disposed = true;
                try
                {
                    _listener.Stop();
                }
                catch
                {
                    // Synthetic loopback server teardown; nothing to report.
                }
            }
        }

        // Mirrors the proposed product fix: follow redirects in managed code and drop
        // authentication headers when the redirect target has a different origin.
        private sealed class RepairRedirectHandler : DelegatingHandler
        {
            private static readonly string[] SensitiveHeaders =
            {
                "Authorization",
                "Proxy-Authorization",
                StsAuthenticationHandler.STSTokenHeader,
                ProtocolConstants.ApiKeyHeader
            };

            protected override async Task<HttpResponseMessage> SendAsync(
                HttpRequestMessage request,
                CancellationToken cancellationToken)
            {
                HttpResponseMessage response = await base
                    .SendAsync(request, cancellationToken)
                    .ConfigureAwait(false);
                int redirectCount = 0;

                while (IsRedirect(response.StatusCode) && redirectCount < MaxRedirects)
                {
                    Uri location = response.Headers.Location;
                    if (location == null)
                    {
                        break;
                    }

                    Uri currentUri = request.RequestUri;
                    Uri nextUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                    if (nextUri.Scheme != Uri.UriSchemeHttp && nextUri.Scheme != Uri.UriSchemeHttps)
                    {
                        break;
                    }

                    HttpRequestMessage nextRequest = CloneRequest(request);
                    nextRequest.RequestUri = nextUri;

                    if (response.StatusCode == HttpStatusCode.SeeOther ||
                        ((response.StatusCode == HttpStatusCode.MovedPermanently ||
                          response.StatusCode == HttpStatusCode.Found) &&
                         request.Method == HttpMethod.Post))
                    {
                        nextRequest.Method = HttpMethod.Get;
                        nextRequest.Content = null;
                    }

                    if (Uri.Compare(
                        currentUri,
                        nextUri,
                        UriComponents.SchemeAndServer,
                        UriFormat.SafeUnescaped,
                        StringComparison.OrdinalIgnoreCase) != 0)
                    {
                        foreach (string headerName in SensitiveHeaders)
                        {
                            nextRequest.Headers.Remove(headerName);
                        }
                    }

                    response.Dispose();
                    request = nextRequest;
                    response = await base
                        .SendAsync(request, cancellationToken)
                        .ConfigureAwait(false);
                    redirectCount++;
                }

                return response;
            }

            private static HttpRequestMessage CloneRequest(HttpRequestMessage request)
            {
                var clone = new HttpRequestMessage(request.Method, request.RequestUri)
                {
                    Version = request.Version
                };

                if (request.Content != null)
                {
                    clone.Content = request.Content;
                }

                foreach (var header in request.Headers)
                {
                    clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
                }

                foreach (var property in request.Properties)
                {
                    clone.Properties.Add(property);
                }

                return clone;
            }
        }
    }
}
