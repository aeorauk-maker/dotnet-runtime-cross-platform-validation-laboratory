using System.Net;
using System.Runtime.InteropServices;
using System.Text;

internal static class Probe
{
    private static int _port = 18731;

    private static async Task<int> Main()
    {
        Console.WriteLine($"PROBE_OS={RuntimeInformation.OSDescription}");
        Console.WriteLine($"PROBE_FRAMEWORK={RuntimeInformation.FrameworkDescription}");
        Console.WriteLine($"PROBE_RUNTIME={Environment.Version}");
        Console.WriteLine($"PROBE_IS_WINDOWS={OperatingSystem.IsWindows()}");

        var arms = new (string Name, AuthenticationSchemes Schemes)[]
        {
            ("Basic|Negotiate", AuthenticationSchemes.Basic | AuthenticationSchemes.Negotiate),
            ("Basic", AuthenticationSchemes.Basic),
            ("Negotiate", AuthenticationSchemes.Negotiate),
            ("Anonymous", AuthenticationSchemes.Anonymous),
            ("Basic|Ntlm", AuthenticationSchemes.Basic | AuthenticationSchemes.Ntlm),
            ("Basic|Digest", AuthenticationSchemes.Basic | AuthenticationSchemes.Digest),
        };

        foreach (var arm in arms)
        {
            await RunArmAsync(arm.Name, arm.Schemes, _port++);
        }

        Console.WriteLine("PROBE_DONE");
        return 0;
    }

    private static async Task RunArmAsync(string name, AuthenticationSchemes schemes, int port)
    {
        bool isWindows = OperatingSystem.IsWindows();
        string host = isWindows ? "localhost" : "127.0.0.1";
        string prefix = $"http://{host}:{port}/";
        Console.WriteLine($"ARM_BEGIN scheme={name} value={(int)schemes} prefix={prefix}");

        HttpListener? listener = null;
        try
        {
            listener = new HttpListener();
            listener.Prefixes.Add(prefix);
            listener.AuthenticationSchemes = schemes;
            listener.Start();
        }
        catch (Exception ex)
        {
            Console.WriteLine($"ARM_LISTENER_START_ERROR scheme={name} ex={ex.GetType().FullName}: {ex.Message}");
            try { listener?.Close(); } catch { }
            return;
        }

        try
        {
            var ctxTask = listener.GetContextAsync();
            using var client = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(15) };
            var reqTask = client.GetAsync(prefix);
            var delay = Task.Delay(TimeSpan.FromSeconds(8));
            var first = await Task.WhenAny(ctxTask, reqTask, delay);

            if (ReferenceEquals(first, ctxTask))
            {
                var ctx = await ctxTask;
                string userState = ctx.User == null
                    ? "null"
                    : $"isAuthenticated={ctx.User.Identity?.IsAuthenticated} name='{ctx.User.Identity?.Name}'";
                byte[] payload = Encoding.UTF8.GetBytes($"HANDLER_RAN scheme={name} user={userState} marker=V5H097\n");
                try
                {
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "text/plain";
                    ctx.Response.ContentLength64 = payload.Length;
                    await ctx.Response.OutputStream.WriteAsync(payload);
                    ctx.Response.Close();
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"ARM_HANDLER_WRITE_ERROR scheme={name} ex={ex.GetType().Name}: {ex.Message}");
                }

                if (!reqTask.IsCompleted)
                {
                    try { await Task.WhenAny(reqTask, Task.Delay(TimeSpan.FromSeconds(8))); } catch { }
                }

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

                Console.WriteLine($"ARM_RESULT scheme={name} CONTEXT_RECEIVED=yes NO_AUTH_DELIVERED=yes USER={userState.Replace(" ", "_")} CLIENT_STATUS={clientStatus} BODY={clientBody}");
            }
            else if (ReferenceEquals(first, reqTask))
            {
                if (!reqTask.IsFaulted && !reqTask.IsCanceled)
                {
                    using var resp = reqTask.Result;
                    string status = ((int)resp.StatusCode).ToString();
                    string wwwAuth = string.Join(";", resp.Headers.WwwAuthenticate.Select(h => h.ToString()));
                    Console.WriteLine($"ARM_RESULT scheme={name} CONTEXT_RECEIVED=no CHALLENGE=yes CLIENT_STATUS={status} WWW_AUTH='{wwwAuth}'");
                }
                else
                {
                    Console.WriteLine($"ARM_RESULT scheme={name} CONTEXT_RECEIVED=no CLIENT_ERROR={reqTask.Exception?.GetBaseException().Message}");
                }

                await Task.WhenAny(ctxTask, Task.Delay(TimeSpan.FromSeconds(2)));
                if (ctxTask.IsCompleted)
                {
                    Console.WriteLine($"ARM_LATE_CONTEXT scheme={name} CONTEXT_RECEIVED=yes");
                }
            }
            else
            {
                Console.WriteLine($"ARM_RESULT scheme={name} TIMEOUT contextDone={ctxTask.IsCompleted} reqDone={reqTask.IsCompleted}");
                try { client.CancelPendingRequests(); } catch { }
            }
        }
        finally
        {
            try { listener?.Stop(); } catch { }
            try { listener?.Close(); } catch { }
        }
    }
}
