using Microsoft.AspNetCore.Mvc.RazorPages;

// Control: documented opt-out only, no re-opt-in anywhere.
[IgnoreAntiforgeryToken]
public class IgnorePlainModel : PageModel
{
    public void OnPost()
    {
        Response.Headers["X-Canary"] = "PAGE-IGNORE-PLAIN";
    }
}
