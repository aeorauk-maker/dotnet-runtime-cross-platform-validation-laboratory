// H17-G F# consumer arm: an F# (non-C#) compilation cannot run the C# ValidationsGenerator,
// so AddValidation() must still install a runtime resolver (as the 10.0.16 sibling does).
module H17GFSharp

open System
open System.ComponentModel.DataAnnotations
open System.Net.Http
open System.Runtime.InteropServices
open Microsoft.AspNetCore.Builder
open Microsoft.AspNetCore.Http
open Microsoft.Extensions.DependencyInjection

type Handlers =
    static member RangeHandler([<Range(1, 10)>] id: int) : string = "HANDLER_RAN:range"
    static member RequiredHandler([<Required>] name: string) : string = "HANDLER_RAN:req"

[<EntryPoint>]
let main _ =
    let port = 5200
    let builder = WebApplication.CreateSlimBuilder()
    builder.Services.AddValidation() |> ignore
    builder.WebHost.UseUrls(sprintf "http://127.0.0.1:%d" port) |> ignore
    let app = builder.Build()

    let rangeDel =
        Delegate.CreateDelegate(
            typeof<Func<int, string>>,
            typeof<Handlers>.GetMethod("RangeHandler"))
    let reqDel =
        Delegate.CreateDelegate(
            typeof<Func<string, string>>,
            typeof<Handlers>.GetMethod("RequiredHandler"))

    app.MapGet("/range/{id:int}", rangeDel) |> ignore
    app.MapGet("/req", reqDel) |> ignore
    app.MapGet("/plain", Func<string>(fun () -> "HANDLER_RAN:plain")) |> ignore

    app.StartAsync().GetAwaiter().GetResult()

    printfn "MODE=fsharp"
    printfn "FRAMEWORK=%s" (RuntimeInformation.FrameworkDescription)

    use http = new HttpClient(BaseAddress = Uri(sprintf "http://127.0.0.1:%d" port))
    http.Timeout <- TimeSpan.FromSeconds(20)

    let arm (name: string) (path: string) =
        try
            use req = new HttpRequestMessage(HttpMethod.Get, path)
            use resp = http.SendAsync(req).GetAwaiter().GetResult()
            let body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            let handler = if body.Contains("HANDLER_RAN") then "YES" else "NO"
            let b = if body.Length > 80 then body.Substring(0, 80) else body
            printfn "RESULT|%s|%d|handler=%s|body=%s" name (int resp.StatusCode) handler (b.Replace('\n', ' ').Replace('\r', ' '))

        with ex ->
            printfn "RESULT|%s|EXC|handler=NO|body=%s" name (ex.GetType().Name)

    arm "fs-plain" "/plain"
    arm "fs-range-benign" "/range/5"
    arm "fs-range-hostile" "/range/0"
    arm "fs-req-benign" "/req?name=x"
    arm "fs-req-hostile" "/req"

    printfn "PROBE_DONE"
    app.StopAsync().GetAwaiter().GetResult()
    0
