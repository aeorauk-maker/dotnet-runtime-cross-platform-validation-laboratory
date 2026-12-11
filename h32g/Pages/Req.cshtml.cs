using Microsoft.AspNetCore.Mvc.RazorPages;

// Class-level opt-in on a page model (documented placement for page attributes).
[RequireAntiforgeryToken]
public class ReqModel : PageModel
{
    public void OnPost()
    {
        Response.Headers["X-Canary"] = "PAGE-REQ";
    }
}
