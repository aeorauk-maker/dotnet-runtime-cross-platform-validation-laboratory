using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Azure.Core;
using Microsoft.Data.SqlClient;
using Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider;

namespace V5H011R3E2E;

internal static class Program
{
    private const string CustomEndpoint = "vault.example";
    private const string TrustedHost = "mykeys.vault.example";
    private const int Port = 8443;
    private const string TrustedPath = "https://mykeys.vault.example:8443/keys/key1";
    private const string TokenValue = "synthetic-token-v5h011-r3";

    private static readonly ConcurrentQueue<CapturedRequest> s_requests = new();
    private static readonly byte[] s_expectedToken = Encoding.UTF8.GetBytes(TokenValue);

    private static MethodInfo? s_guard;
    private static MethodInfo? s_verify;
    private static MethodInfo? s_validate;
    private static MethodInfo? s_parse;
    private static TcpListener? s_listener;
    private static X509Certificate2? s_serverCert;
    private static CancellationTokenSource? s_cts;
    private static volatile bool s_stopServer;
    private static string s_hostileHost = string.Empty;
    private static string s_hostileIdnHost = string.Empty;
    private static string s_hostilePath = string.Empty;

    private sealed record CapturedRequest(string RequestLine, string HostHeader, bool AuthPresent, bool TokenMatch);

    private sealed class MockCredential : TokenCredential
    {
        public int TokenCalls;

        public override AccessToken GetToken(TokenRequestContext requestContext, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref TokenCalls);
            return new AccessToken(TokenValue, DateTimeOffset.UtcNow.AddHours(1));
        }

        public override ValueTask<AccessToken> GetTokenAsync(TokenRequestContext requestContext, CancellationToken cancellationToken = default)
            => new(GetToken(requestContext, cancellationToken));
    }

    public static int Main()
    {
        Console.WriteLine($"Framework={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"Runtime={Environment.Version} OS={RuntimeInformation.RuntimeIdentifier}");
        Console.WriteLine($"InvariantMode={AppContext.TryGetSwitch("System.Globalization.Invariant", out bool inv) && inv}");

        var sqlAsm = typeof(SqlConnection).Assembly;
        var akvAsm = typeof(SqlColumnEncryptionAzureKeyVaultProvider).Assembly;
        Console.WriteLine($"SqlClient={sqlAsm.GetName().Version} AKV={akvAsm.GetName().Version}");

        s_guard = sqlAsm.GetType("Microsoft.Data.SqlClient.SqlSecurityUtility")
            ?.GetMethod("ThrowIfKeyPathIsNotTrustedForServer",
                BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public,
                binder: null,
                types: new[] { typeof(string), typeof(string) },
                modifiers: null);
        MethodInfo[] verifyMethods = sqlAsm.GetType("Microsoft.Data.SqlClient.SqlSecurityUtility")
            ?.GetMethods(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public)
            .Where(m => m.Name == "VerifyColumnMasterKeySignature")
            .ToArray() ?? Array.Empty<MethodInfo>();
        s_verify = verifyMethods.FirstOrDefault(m => m.GetParameters().Length == 6)
            ?? verifyMethods.FirstOrDefault(m => m.GetParameters().Length == 8)
            ?? verifyMethods.FirstOrDefault();
        s_validate = typeof(SqlColumnEncryptionAzureKeyVaultProvider)
            .GetMethod("ValidateNonEmptyAKVPath", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
        s_parse = akvAsm.GetType("Microsoft.Data.SqlClient.AlwaysEncrypted.AzureKeyVaultProvider.AzureSqlKeyCryptographer")
            ?.GetMethod("ParseAKVPath", BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public);

        Console.WriteLine($"GuardFound={s_guard is not null} VerifyFound={s_verify is not null} VerifyParamCount={s_verify?.GetParameters().Length ?? -1} ValidateFound={s_validate is not null} ParseFound={s_parse is not null}");
        if (s_guard is null || s_validate is null || s_parse is null)
        {
            Console.WriteLine("PROBE_INCOMPLETE");
            return 2;
        }

        string hostileHost = FindHostileHost();
        if (hostileHost.Length == 0)
        {
            Console.WriteLine("HOSTILE_VARIANT_NOT_FOUND");
            return 3;
        }
        s_hostileHost = hostileHost;
        s_hostilePath = $"https://{hostileHost}:{Port}/keys/key1";
        s_hostileIdnHost = new Uri(s_hostilePath).IdnHost;
        Console.WriteLine($"TRUSTED_PATH={TrustedPath}");
        Console.WriteLine($"HOSTILE_PATH={s_hostilePath}");
        Console.WriteLine($"HOSTILE_IDN_HOST={s_hostileIdnHost}");
        Console.WriteLine($"INVARIANT_EQUAL={string.Equals(s_hostilePath, TrustedPath, StringComparison.InvariantCultureIgnoreCase)}");
        Console.WriteLine($"ORDINAL_IGNORE_EQUAL={string.Equals(s_hostilePath, TrustedPath, StringComparison.OrdinalIgnoreCase)}");
        Console.WriteLine($"ORDINAL_EQUAL={string.Equals(s_hostilePath, TrustedPath, StringComparison.Ordinal)}");

        // Guard-only controls before starting the server or making any request.
        Console.WriteLine($"GUARD_TRUSTED={Guard(TrustedPath, TrustedPath)}");
        Console.WriteLine($"GUARD_HOSTILE={Guard(TrustedPath, s_hostilePath)}");
        Console.WriteLine($"GUARD_NEGATIVE={Guard(TrustedPath, "https://other.vault.example:8443/keys/key1")}");

        Console.WriteLine();
        Console.WriteLine("== DEFAULT ENDPOINT (no network) ==");
        var defaultProvider = new SqlColumnEncryptionAzureKeyVaultProvider(new MockCredential());
        string defaultSuffix = defaultProvider.TrustedEndPoints[0];
        string defaultTrusted = $"https://mykeys.{defaultSuffix}/keys/key1";
        string defaultHostile = $"https://my\u0488keys.{defaultSuffix}/keys/key1";
        string defaultIdn = new Uri(defaultHostile).IdnHost;
        string firstLabel = defaultIdn.Split('.')[0];
        bool defaultGuard = Guard(defaultTrusted, defaultHostile);
        bool defaultProviderAccept = Prov(defaultProvider, defaultHostile);
        Console.WriteLine($"DEFAULT_ENDPOINT guard={(defaultGuard ? "ACCEPT" : "REJECT")} providerOld={(defaultProviderAccept ? "ACCEPT" : "REJECT")} idnLabelHasAcePrefix={firstLabel.Contains("xn--", StringComparison.OrdinalIgnoreCase)} vaultNameRuleValid={IsValidAzureVaultName(firstLabel)} idnLabelLength={firstLabel.Length}");
        Console.WriteLine($"DEFAULT_ENDPOINT_EXACT_GUARD={Guard(defaultTrusted, defaultTrusted)}");

        Console.WriteLine();
        Console.WriteLine("== TLS SERVER SETUP ==");
        string? certPath = Environment.GetEnvironmentVariable("V5H011R3_CERT_PEM");
        string? keyPath = Environment.GetEnvironmentVariable("V5H011R3_KEY_PEM");
        if (string.IsNullOrEmpty(certPath) || string.IsNullOrEmpty(keyPath) || !File.Exists(certPath) || !File.Exists(keyPath))
        {
            Console.WriteLine("CERT_FILES_MISSING");
            return 4;
        }
        EnsureHosts(TrustedHost, s_hostileIdnHost);
        if (!StartServer(certPath, keyPath))
        {
            Console.WriteLine("SERVER_START_FAILED");
            return 5;
        }

        Console.WriteLine();
        Console.WriteLine("== E2E ARMS ==");
        RunArm("trusted", TrustedPath, expectRequest: true);
        RunArm("hostile", s_hostilePath, expectRequest: true);
        RunArm("negative", "https://other.vault.example:8443/keys/key1", expectRequest: false);

        Console.WriteLine();
        Console.WriteLine("== REPAIR CONTROL ==");
        Console.WriteLine($"REPAIR_ORDINALIGNORE trusted={string.Equals(TrustedPath, TrustedPath, StringComparison.OrdinalIgnoreCase)} hostile={string.Equals(s_hostilePath, TrustedPath, StringComparison.OrdinalIgnoreCase)}");
        Console.WriteLine($"REPAIR_ORDINAL_EXACT hostile={string.Equals(s_hostilePath, TrustedPath, StringComparison.Ordinal)}");

        s_stopServer = true;
        s_cts?.Cancel();
        s_listener?.Stop();
        Console.WriteLine("PROBE_COMPLETE");
        return 0;
    }

    private static string FindHostileHost()
    {
        // Candidate culture-equal variants that keep the trusted endpoint and change the IDN host.
        // U+0488 is a combining Cyrillic mark that InvariantCultureIgnoreCase ignores.
        string[] candidates =
        {
            "my\u0488keys.vault.example",
            "my\u0489keys.vault.example",
            "myk\u0364ys.vault.example",
            "my\u0591keys.vault.example",
            "my\u200Bkeys.vault.example",
            "my\u00ADkeys.vault.example",
        };
        foreach (string host in candidates)
        {
            string path = $"https://{host}:{Port}/keys/key1";
            if (!string.Equals(path, TrustedPath, StringComparison.InvariantCultureIgnoreCase)) continue;
            Uri u;
            try { u = new Uri(path); }
            catch { continue; }
            if (u.IdnHost.Length == 0) continue;
            if (string.Equals(u.IdnHost, TrustedHost, StringComparison.OrdinalIgnoreCase)) continue;
            return host;
        }
        return string.Empty;
    }

    private static void RunArm(string arm, string path, bool expectRequest)
    {
        int before = s_requests.Count;
        var credential = new MockCredential();
        var provider = new SqlColumnEncryptionAzureKeyVaultProvider(credential, CustomEndpoint);
        using var connection = new SqlConnection("Data Source=srv1;Column Encryption Setting=Enabled");
        var providers = new Dictionary<string, SqlColumnEncryptionKeyStoreProvider>
        {
            [SqlColumnEncryptionAzureKeyVaultProvider.ProviderName] = provider,
        };
        connection.RegisterColumnEncryptionKeyStoreProvidersOnConnection(providers);
        SqlConnection.ColumnEncryptionTrustedMasterKeyPaths["srv1"] = new[] { TrustedPath };

        bool guardAccepted = GuardConfigured(path);
        string exceptionType = "none";
        string exceptionDetail = string.Empty;
        bool verifyCalled = false;
        try
        {
            if (s_verify is not null)
            {
                verifyCalled = true;
                int parameterCount = s_verify.GetParameters().Length;
                object?[] args = parameterCount switch
                {
                    6 => new object?[]
                    {
                        SqlColumnEncryptionAzureKeyVaultProvider.ProviderName,
                        path,
                        false,
                        new byte[] { 1, 2, 3 },
                        connection,
                        null,
                    },
                    8 => new object?[]
                    {
                        SqlColumnEncryptionAzureKeyVaultProvider.ProviderName,
                        path,
                        false,
                        new byte[] { 1, 2, 3 },
                        connection,
                        null,
                        false,
                        CancellationToken.None,
                    },
                    _ => throw new InvalidOperationException($"Unexpected VerifyColumnMasterKeySignature parameter count {parameterCount}"),
                };
                object? result = s_verify.Invoke(null, args);
                if (result is ValueTask vt)
                {
                    vt.GetAwaiter().GetResult();
                }
                else if (result is Task task)
                {
                    task.GetAwaiter().GetResult();
                }
            }
            else
            {
                provider.SignColumnMasterKeyMetadata(path, false);
            }
        }
        catch (TargetInvocationException tie)
        {
            Exception inner = tie.InnerException ?? tie;
            exceptionType = inner.GetType().Name;
            exceptionDetail = Truncate(inner.GetBaseException().Message, 160);
        }
        catch (Exception ex)
        {
            exceptionType = ex.GetType().Name;
            exceptionDetail = Truncate(ex.GetBaseException().Message, 160);
        }
        finally
        {
            SqlConnection.ColumnEncryptionTrustedMasterKeyPaths.Remove("srv1");
        }

        // Wait for the challenge-based authenticated retry to arrive.
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (!s_requests.Skip(before).Any(r => r.AuthPresent) && DateTime.UtcNow < deadline)
        {
            Thread.Sleep(50);
        }

        int after = s_requests.Count;
        var captured = s_requests.Skip(before).ToArray();
        CapturedRequest? authenticated = captured.FirstOrDefault(r => r.AuthPresent);
        CapturedRequest? first = authenticated ?? captured.FirstOrDefault();
        bool hostMatches = first is not null && first.HostHeader.StartsWith(
            arm == "hostile" ? s_hostileIdnHost : TrustedHost,
            StringComparison.OrdinalIgnoreCase);
        Console.WriteLine(
            $"ARM={arm} guard={(guardAccepted ? "ACCEPT" : "REJECT")} verifyCalled={verifyCalled} providerException={exceptionType} detail={exceptionDetail} requests={after - before} challengeRequests={captured.Count(r => !r.AuthPresent)} authRequests={captured.Count(r => r.AuthPresent)} expectedRequest={expectRequest} " +
            $"host={first?.HostHeader ?? "<none>"} path={first?.RequestLine ?? "<none>"} authPresent={first?.AuthPresent ?? false} tokenMatch={first?.TokenMatch ?? false} hostMatches={hostMatches} tokenCalls={credential.TokenCalls}");
    }

    private static bool Guard(string trusted, string variant)
    {
        SqlConnection.ColumnEncryptionTrustedMasterKeyPaths["srv1"] = new List<string> { trusted };
        try
        {
            s_guard!.Invoke(null, new object[] { "srv1", variant });
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            SqlConnection.ColumnEncryptionTrustedMasterKeyPaths.Remove("srv1");
        }
    }

    private static bool GuardConfigured(string variant)
    {
        try
        {
            s_guard!.Invoke(null, new object[] { "srv1", variant });
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool Prov(SqlColumnEncryptionAzureKeyVaultProvider provider, string path)
    {
        try
        {
            s_validate!.Invoke(provider, new object[] { path, true });
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void EnsureHosts(params string[] hosts)
    {
        try
        {
            string text = File.ReadAllText("/etc/hosts");
            var present = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string line in text.Split('\n'))
            {
                string[] parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                for (int i = 1; i < parts.Length; i++) present.Add(parts[i]);
            }
            string[] missing = hosts.Where(h => !present.Contains(h)).ToArray();
            if (missing.Length == 0)
            {
                Console.WriteLine("HOSTS_MAPPING=ALREADY");
                return;
            }
            var psi = new ProcessStartInfo("sudo", "-n tee -a /etc/hosts")
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using var process = Process.Start(psi);
            if (process is null)
            {
                Console.WriteLine("HOSTS_MAPPING=NO_SUDO");
                return;
            }
            process.StandardInput.WriteLine("127.0.0.1 " + string.Join(" ", missing));
            process.StandardInput.Close();
            string stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();
            Console.WriteLine($"HOSTS_MAPPING={(process.ExitCode == 0 ? "OK" : "FAIL")} added={missing.Length} stderr={stderr.Trim()}");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"HOSTS_MAPPING=EXCEPTION {ex.GetType().Name}");
        }
    }

    private static bool StartServer(string certPath, string keyPath)
    {
        try
        {
            var cert = X509Certificate2.CreateFromPemFile(certPath, keyPath);
            s_serverCert = new X509Certificate2(cert.Export(X509ContentType.Pkcs12));
            s_listener = new TcpListener(IPAddress.Loopback, Port);
            s_listener.Start();
            s_cts = new CancellationTokenSource();
            Task.Run(async () =>
            {
                while (!s_stopServer)
                {
                    TcpClient client;
                    try
                    {
                        client = await s_listener.AcceptTcpClientAsync(s_cts.Token);
                    }
                    catch (OperationCanceledException)
                    {
                        break;
                    }
                    catch (ObjectDisposedException)
                    {
                        break;
                    }
                    _ = Task.Run(() => HandleClient(client));
                }
            });
            Console.WriteLine($"SERVER_STARTED=True port={Port}");
            return true;
        }
        catch (Exception ex)
        {
            Console.WriteLine($"SERVER_START_FAILED={ex.GetType().Name}");
            return false;
        }
    }

    private static async Task HandleClient(TcpClient client)
    {
        try
        {
            using var ssl = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
            var options = new SslServerAuthenticationOptions
            {
                ServerCertificate = s_serverCert,
                ClientCertificateRequired = false,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 },
            };
            await ssl.AuthenticateAsServerAsync(options);
            using var reader = new StreamReader(ssl, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, bufferSize: 1024, leaveOpen: true);
            string? requestLine = await reader.ReadLineAsync();
            if (string.IsNullOrEmpty(requestLine)) return;
            var headers = new List<string>();
            string? line;
            while (!string.IsNullOrEmpty(line = await reader.ReadLineAsync())) headers.Add(line);
            string host = Header(headers, "Host:") ?? string.Empty;
            string auth = Header(headers, "Authorization:") ?? string.Empty;
            bool authPresent = auth.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase);
            bool tokenMatch = false;
            if (authPresent)
            {
                string token = auth.Substring("Bearer ".Length).Trim();
                byte[] tokenBytes = Encoding.UTF8.GetBytes(token);
                tokenMatch = tokenBytes.AsSpan().SequenceEqual(s_expectedToken);
            }
            s_requests.Enqueue(new CapturedRequest(requestLine, host, authPresent, tokenMatch));
            byte[] response = authPresent
                ? Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                : Encoding.ASCII.GetBytes(
                    "HTTP/1.1 401 Unauthorized\r\n" +
                    "WWW-Authenticate: Bearer authorization=\"https://login.example/tenant\", resource=\"https://vault.example\"\r\n" +
                    "Content-Length: 0\r\nConnection: close\r\n\r\n");
            await ssl.WriteAsync(response);
            await ssl.FlushAsync();
        }
        catch
        {
            // The probe records the failure at the arm level; TLS errors do not need to crash the server.
        }
        finally
        {
            client.Dispose();
        }
    }

    private static string Truncate(string text, int max)
    {
        string oneLine = text.Replace('\r', ' ').Replace('\n', ' ');
        return oneLine.Length <= max ? oneLine : oneLine.Substring(0, max) + "...";
    }

    private static string? Header(List<string> headers, string prefix)
    {
        foreach (string header in headers)
        {
            if (header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return header.Substring(prefix.Length).Trim();
            }
        }
        return null;
    }

    private static bool IsValidAzureVaultName(string name)
    {
        if (name.Length < 3 || name.Length > 24) return false;
        if (!char.IsAsciiLetter(name[0])) return false;
        if (!char.IsAsciiLetterOrDigit(name[^1])) return false;
        for (int i = 0; i < name.Length; i++)
        {
            char c = name[i];
            if (!char.IsAsciiLetterOrDigit(c) && c != '-') return false;
            if (c == '-' && i > 0 && name[i - 1] == '-') return false;
        }
        return true;
    }
}
