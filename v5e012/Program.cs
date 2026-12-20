using System.Diagnostics;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

internal static class Probe
{
    // Inert synthetic credential: admin:V5E012-inert-synthetic
    private const string BasicAdmin = "Basic YWRtaW46VjVFMDEyLWluZXJ0LXN5bnRoZXRpYw==";
    private static int _port = 18812;

    private static async Task<int> Main()
    {
        Console.WriteLine($"PROBE_OS={RuntimeInformation.OSDescription}");
        Console.WriteLine($"PROBE_FRAMEWORK={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"PROBE_RUNTIME={Environment.Version}");
        Console.WriteLine($"PROBE_IS_WINDOWS={OperatingSystem.IsWindows()}");
        PrintHttpListenerBits();

        var arms = new (string Name, AuthenticationSchemes Schemes, string? Auth, bool CheckUser, string Label)[]
        {
            ("gate_Basic_Negotiate_noauth", AuthenticationSchemes.Basic | AuthenticationSchemes.Negotiate, null, false, "gate-leg"),
            ("gate_Basic_Negotiate_forged_basic", AuthenticationSchemes.Basic | AuthenticationSchemes.Negotiate, BasicAdmin, false, "gate-leg+forged-identity"),
            ("gate_Basic_Negotiate_malformed_basic", AuthenticationSchemes.Basic | AuthenticationSchemes.Negotiate, "Basic !!!", false, "gate-leg-malformed"),
            ("gate_Basic_Negotiate_checkuser", AuthenticationSchemes.Basic | AuthenticationSchemes.Negotiate, null, true, "app-check-control"),
            ("control_Basic_noauth", AuthenticationSchemes.Basic, null, false, "negative"),
            ("control_Negotiate_noauth", AuthenticationSchemes.Negotiate, null, false, "negative"),
            ("control_Anonymous_noauth", AuthenticationSchemes.Anonymous, null, false, "allow"),
            ("control_Basic_Anonymous_noauth", AuthenticationSchemes.Basic | AuthenticationSchemes.Anonymous, null, false, "allow"),
            ("replicate_Basic_Ntlm_noauth", AuthenticationSchemes.Basic | AuthenticationSchemes.Ntlm, null, false, "gate-leg"),
            ("replicate_Basic_Digest_noauth", AuthenticationSchemes.Basic | AuthenticationSchemes.Digest, null, false, "gate-leg"),
            ("prior_Anonymous_Negotiate_forged_basic", AuthenticationSchemes.Anonymous | AuthenticationSchemes.Negotiate, BasicAdmin, false, "prior-parse-leg"),
            ("prior_None_forged_basic", AuthenticationSchemes.None, BasicAdmin, false, "prior-parse-leg"),
        };

        foreach (var arm in arms)
        {
            await RunArmAsync(arm);
        }

        Console.WriteLine("PROBE_DONE");
        return 0;
    }

    private static void PrintHttpListenerBits()
    {
        var asm = typeof(HttpListener).Assembly;
        string loc = asm.Location;
        string sha = "(unreadable)";
        try
        {
            using FileStream fs = File.OpenRead(loc);
            sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
        }
        catch
        {
        }

        FileVersionInfo fvi = FileVersionInfo.GetVersionInfo(loc);
        string info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "";
        Console.WriteLine($"HTTPLISTENER_ASSEMBLY={loc}");
        Console.WriteLine($"HTTPLISTENER_SHA256={sha}");
        Console.WriteLine($"HTTPLISTENER_FILEVERSION={fvi.FileVersion}");
        Console.WriteLine($"HTTPLISTENER_PRODUCTVERSION={fvi.ProductVersion}");
        Console.WriteLine($"HTTPLISTENER_INFORMATIONAL={info}");
    }

    private static async Task RunArmAsync((string Name, AuthenticationSchemes Schemes, string? Auth, bool CheckUser, string Label) arm)
    {
        int port = _port++;
        bool isWindows = OperatingSystem.IsWindows();
        string host = isWindows ? "localhost" : "127.0.0.1";
        string prefix = $"http://{host}:{port}/";
        string authName = arm.Auth == null ? "none" : (arm.Auth.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase) ? "Basic" : "other");
        Console.WriteLine($"ARM_BEGIN arm={arm.Name} schemes={arm.Schemes} value={(int)arm.Schemes} label={arm.Label} auth={authName} consumer={(arm.CheckUser ? "check-user" : "trust-listener")} prefix={prefix}");

        HttpListener? listener = null;
        try
        {
            listener = new HttpListener();
            listener.Prefixes.Add(prefix);
            listener.AuthenticationSchemes = arm.Schemes;
            listener.Start();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ARM_RESULT arm={arm.Name} LISTENER_START_ERROR={ex.GetType().Name}: {ex.Message}");
            try { listener?.Close(); } catch { }
            return;
        }

        try
        {
            var ctxTask = listener.GetContextAsync();
            using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(12) };
            using var req = new HttpRequestMessage(HttpMethod.Get, prefix);
            if (arm.Auth != null)
            {
                req.Headers.TryAddWithoutValidation("Authorization", arm.Auth);
            }

            Task<HttpResponseMessage> reqTask = client.SendAsync(req);
            var delay = Task.Delay(TimeSpan.FromSeconds(8));
            var first = await Task.WhenAny(ctxTask, reqTask, delay);

            if (ReferenceEquals(first, ctxTask))
            {
                var ctx = await ctxTask;
                string userState = ctx.User == null
                    ? "null"
                    : $"authenticated={ctx.User.Identity?.IsAuthenticated} name='{ctx.User.Identity?.Name}' type='{ctx.User.Identity?.AuthenticationType}'";
                bool authenticated = ctx.User?.Identity?.IsAuthenticated == true;
                int status = 200;
                string app = "PROTECTED_ACTION_RAN";
                if (arm.CheckUser && !authenticated)
                {
                    status = 401;
                    app = "APP_DENIED_NO_USER";
                }

                byte[] payload = Encoding.UTF8.GetBytes($"HANDLER_RAN arm={arm.Name} user={userState} app={app} marker=V5E012\n");
                try
                {
                    ctx.Response.StatusCode = status;
                    ctx.Response.ContentType = "text/plain";
                    ctx.Response.ContentLength64 = payload.Length;
                    await ctx.Response.OutputStream.WriteAsync(payload);
                    ctx.Response.Close();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"ARM_HANDLER_WRITE_ERROR arm={arm.Name} {ex.GetType().Name}: {ex.Message}");
                }

                await Task.WhenAny(reqTask, Task.Delay(TimeSpan.FromSeconds(8)));
                string clientStatus = "NONE";
                string clientBody = "";
                if (reqTask.IsCompleted && !reqTask.IsFaulted && !reqTask.IsCanceled)
                {
                    using var resp = reqTask.Result;
                    clientStatus = ((int)resp.StatusCode).ToString();
                    try { clientBody = (await resp.Content.ReadAsStringAsync()).Trim().Replace("\n", " "); } catch { }
                }
                else if (reqTask.IsFaulted)
                {
                    clientStatus = "ERR:" + reqTask.Exception?.GetBaseException().GetType().Name;
                }

                Console.WriteLine($"ARM_RESULT arm={arm.Name} CONTEXT_RECEIVED=yes USER={userState.Replace(" ", "_")} APP={app} CLIENT_STATUS={clientStatus} BODY={clientBody}");
            }
            else if (ReferenceEquals(first, reqTask))
            {
                if (!reqTask.IsFaulted && !reqTask.IsCanceled)
                {
                    using var resp = reqTask.Result;
                    string status = ((int)resp.StatusCode).ToString();
                    string wwwAuth = string.Join(";", resp.Headers.WwwAuthenticate.Select(h => h.ToString()));
                    Console.WriteLine($"ARM_RESULT arm={arm.Name} CONTEXT_RECEIVED=no CLIENT_STATUS={status} WWW_AUTH='{wwwAuth}'");
                }
                else
                {
                    Console.WriteLine($"ARM_RESULT arm={arm.Name} CONTEXT_RECEIVED=no CLIENT_ERROR={reqTask.Exception?.GetBaseException().Message}");
                }

                await Task.WhenAny(ctxTask, Task.Delay(TimeSpan.FromSeconds(2)));
                if (ctxTask.IsCompleted)
                {
                    Console.WriteLine($"ARM_LATE_CONTEXT arm={arm.Name} CONTEXT_RECEIVED=yes");
                }
            }
            else
            {
                Console.WriteLine($"ARM_RESULT arm={arm.Name} TIMEOUT contextDone={ctxTask.IsCompleted} reqDone={reqTask.IsCompleted}");
                try { client.CancelPendingRequests(); } catch { }
            }
        }
        finally
        {
            try { listener.Stop(); } catch { }
            try { listener.Close(); } catch { }
        }
    }
}
