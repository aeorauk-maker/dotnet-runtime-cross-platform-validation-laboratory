using Microsoft.AspNetCore.Mvc.RazorPages;

// Base page model opts out of the automatic antiforgery filter.
[IgnoreAntiforgeryToken]
public abstract class IgnoreBaseModel : PageModel
{
}

// Derived page explicitly opts back in with the documented metadata attribute.
[RequireAntiforgeryToken]
public class InheritModel : IgnoreBaseModel
{
    public void OnPost()
    {
        Response.Headers["X-Canary"] = "PAGE-INHERIT-REQUIRE";
    }
}
