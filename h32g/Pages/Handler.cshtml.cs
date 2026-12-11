using Microsoft.AspNetCore.Mvc.RazorPages;

// Page-level opt-out (suppresses the automatic POST antiforgery filter).
[IgnoreAntiforgeryToken]
public class HandlerModel : PageModel
{
    // Handler-level opt-in; controllers honour the same placement at action scope.
    [RequireAntiforgeryToken]
    public void OnPost()
    {
        Response.Headers["X-Canary"] = "PAGE-HANDLER-REQUIRE";
    }
}
