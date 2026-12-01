using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Rendering;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

var services = new ServiceCollection();
services.AddLogging(b => b.SetMinimumLevel(LogLevel.Warning));
services.AddAuthorization();
services.AddSingleton<IAuthorizationPolicyProvider, DefaultAuthorizationPolicyProvider>();
await using var renderer = new HtmlRenderer(services.BuildServiceProvider(), services.BuildServiceProvider().GetRequiredService<ILoggerFactory>());

var lowPriv = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.Name, "lowpriv")], "test"));

async Task<string> Render(ClaimsPrincipal principal)
{
    TestWrapper.Principal = principal;
    return await renderer.Dispatcher.InvokeAsync(async () =>
    {
        var component = await renderer.RenderComponentAsync<TestWrapper>(ParameterView.Empty);
        return component.ToHtmlString();
    });
}

// Control 1: AuthorizeView with Roles=Admin and a non-admin principal -> expect NotAuthorized content.
Console.WriteLine("C1_PLAIN_ROLES: " + await Render(lowPriv));

// Test: subclass of AuthorizeView carrying a deny-all IAuthorizationRequirementData attribute.
Console.WriteLine("C2_DENY_ATTR_SUBCLASS: " + await Render(lowPriv));

Console.WriteLine("L57AV_DONE");

[AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
public sealed class DenyRequirementAttribute : Attribute, IAuthorizationRequirementData
{
    public IEnumerable<IAuthorizationRequirement> GetRequirements() { yield return new AlwaysFailRequirement(); }
}

public sealed class AlwaysFailRequirement : IAuthorizationRequirement { }

[DenyRequirement]
public sealed class DenyView : AuthorizeView { }

public static class Frag
{
    public static RenderFragment<AuthenticationState> Auth(string text) => _ => b => b.AddContent(0, text);
    public static RenderFragment<AuthenticationState> NotAuth(string text) => _ => b => b.AddContent(0, text);
}

public sealed class TestWrapper : ComponentBase
{
    public static ClaimsPrincipal? Principal;
    protected override void BuildRenderTree(RenderTreeBuilder b)
    {
        var state = Task.FromResult(new AuthenticationState(Principal!));
        b.OpenComponent<CascadingValue<Task<AuthenticationState>>>(0);
        b.AddComponentParameter(1, nameof(CascadingValue<Task<AuthenticationState>>.Value), state);
        b.AddComponentParameter(2, nameof(CascadingValue<Task<AuthenticationState>>.ChildContent), (RenderFragment)(cb =>
        {
            // Control: plain AuthorizeView Roles=Admin
            cb.OpenComponent<AuthorizeView>(0);
            cb.AddComponentParameter(1, nameof(AuthorizeView.Roles), "Admin");
            cb.AddComponentParameter(2, nameof(AuthorizeView.Authorized), Frag.Auth("AUTHORIZED_PLAIN"));
            cb.AddComponentParameter(3, nameof(AuthorizeView.NotAuthorized), Frag.NotAuth("NOTAUTHORIZED_PLAIN"));
            cb.CloseComponent();

            // Test: subclass with deny requirement-data attribute
            cb.OpenComponent<DenyView>(1);
            cb.AddComponentParameter(1, nameof(AuthorizeView.Authorized), Frag.Auth("AUTHORIZED_DENYATTR"));
            cb.AddComponentParameter(2, nameof(AuthorizeView.NotAuthorized), Frag.NotAuth("NOTAUTHORIZED_DENYATTR"));
            cb.CloseComponent();
        }));
        b.CloseComponent();
    }
}
