using System.Formats.Cbor;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using H018;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;

const string BaseUrl = "http://127.0.0.1:5087";
const string Origin = BaseUrl;

var builder = WebApplication.CreateBuilder(args);
builder.Logging.SetMinimumLevel(LogLevel.Warning);
builder.WebHost.UseUrls(BaseUrl);

builder.Services.AddDataProtection().UseEphemeralDataProtectionProvider();
builder.Services.Configure<IdentityPasskeyOptions>(_ => { });
builder.Services
    .AddAuthentication(options =>
    {
        options.DefaultScheme = IdentityConstants.ApplicationScheme;
        options.DefaultSignInScheme = IdentityConstants.ExternalScheme;
    })
    .AddIdentityCookies();
builder.Services.AddIdentityCore<ProbeUser>().AddSignInManager();

var store = new ProbeStore();
builder.Services.AddSingleton(store);
builder.Services.AddSingleton<IUserStore<ProbeUser>>(store);
builder.Services.AddSingleton<IUserPasskeyStore<ProbeUser>>(store);

await using var app = builder.Build();
app.UseAuthentication();

app.MapPost("/options", async (UserManager<ProbeUser> userManager, SignInManager<ProbeUser> signInManager) =>
{
    ProbeUser? user = await userManager.FindByNameAsync("victim@example.com");
    if (user is null)
    {
        return Results.NotFound();
    }

    string optionsJson = await signInManager.MakePasskeyRequestOptionsAsync(user);
    return Results.Content(optionsJson, "application/json");
});

app.MapPost("/signin", async (HttpContext httpContext, SignInManager<ProbeUser> signInManager) =>
{
    string body = await new StreamReader(httpContext.Request.Body).ReadToEndAsync();
    JsonElement root = JsonDocument.Parse(body).RootElement;
    string credentialJson = root.GetProperty("credentialJson").GetString()!;

    try
    {
        SignInResult result = await signInManager.PasskeySignInAsync(credentialJson);
        return Results.Json(new
        {
            succeeded = result.Succeeded,
            requiresTwoFactor = result.RequiresTwoFactor,
            isLockedOut = result.IsLockedOut,
            isNotAllowed = result.IsNotAllowed,
        });
    }
    catch (Exception ex)
    {
        return Results.Json(new
        {
            succeeded = false,
            errorType = ex.GetType().FullName,
            error = ex.Message,
        });
    }
});

using var credential = new ProbeCredential();

using (IServiceScope seedScope = app.Services.CreateScope())
{
    UserManager<ProbeUser> userManager = seedScope.ServiceProvider.GetRequiredService<UserManager<ProbeUser>>();
    var user = new ProbeUser
    {
        Id = "victim-id",
        UserName = "victim@example.com",
    };
    IdentityResult createResult = await userManager.CreateAsync(user);
    IdentityResult passkeyResult = await userManager.AddOrUpdatePasskeyAsync(user, credential.ToPasskey());
    Console.WriteLine("SEED=" + JsonSerializer.Serialize(new
    {
        create = createResult.Succeeded,
        createErrors = createResult.Errors.Select(e => e.Code + ":" + e.Description),
        passkey = passkeyResult.Succeeded,
        passkeyErrors = passkeyResult.Errors.Select(e => e.Code + ":" + e.Description),
    }));
}

await app.StartAsync();

try
{
    using var handler = new HttpClientHandler { UseCookies = false, AllowAutoRedirect = false };
    using var client = new HttpClient(handler) { BaseAddress = new Uri(BaseUrl) };

    (int status, JsonElement optionsJson, string? challengeCookie, string[] optionSetCookies) = await GetOptionsAsync(client);
    Console.WriteLine("OPTIONS=" + JsonSerializer.Serialize(new
    {
        status,
        challengeCookiePresent = challengeCookie is not null,
        setCookieCount = optionSetCookies.Length,
        optionSetCookieNames = optionSetCookies.Select(c => c.Split('=', 2)[0]).ToArray(),
    }));

    if (status != 200 || challengeCookie is null)
    {
        return;
    }

    string challenge = optionsJson.GetProperty("challenge").GetString()!;
    string rpId = optionsJson.GetProperty("rpId").GetString()!;
    string assertion = credential.CreateAssertion(challenge, rpId, Origin);

    (int firstStatus, string firstBody, string[] firstSetCookies) = await SendSignInAsync(client, challengeCookie, assertion);
    (int replayStatus, string replayBody, string[] replaySetCookies) = await SendSignInAsync(client, challengeCookie, assertion);
    (int noCookieStatus, string noCookieBody, _) = await SendSignInAsync(client, cookie: null, assertion);

    (int secondOptionsStatus, JsonElement secondOptions, string? secondCookie, _) = await GetOptionsAsync(client);
    int badSignatureStatus = 0;
    string badSignatureBody = "";
    if (secondOptionsStatus == 200 && secondCookie is not null)
    {
        string secondChallenge = secondOptions.GetProperty("challenge").GetString()!;
        string secondRpId = secondOptions.GetProperty("rpId").GetString()!;
        string badAssertion = credential.CreateAssertion(secondChallenge, secondRpId, Origin, signatureMutator: [0x01]);
        (badSignatureStatus, badSignatureBody, _) = await SendSignInAsync(client, secondCookie, badAssertion);
    }

    (int freshOptionsStatus, _, string? freshCookie, _) = await GetOptionsAsync(client);
    int freshCookieOldAssertionStatus = 0;
    string freshCookieOldAssertionBody = "";
    if (freshOptionsStatus == 200 && freshCookie is not null)
    {
        (freshCookieOldAssertionStatus, freshCookieOldAssertionBody, _) = await SendSignInAsync(client, freshCookie, assertion);
    }

    Console.WriteLine("RESULT=" + JsonSerializer.Serialize(new
    {
        first = new
        {
            status = firstStatus,
            body = firstBody,
            setCookieNames = firstSetCookies.Select(c => c.Split('=', 2)[0]).ToArray(),
            deletesChallengeCookie = firstSetCookies.Any(c =>
                c.StartsWith("Identity.TwoFactorUserId=;", StringComparison.OrdinalIgnoreCase)),
        },
        replay = new
        {
            status = replayStatus,
            body = replayBody,
            setCookieNames = replaySetCookies.Select(c => c.Split('=', 2)[0]).ToArray(),
        },
        noCookie = new
        {
            status = noCookieStatus,
            body = noCookieBody,
        },
        badSignature = new
        {
            status = badSignatureStatus,
            body = badSignatureBody,
        },
        freshCookieWithOldAssertion = new
        {
            status = freshCookieOldAssertionStatus,
            body = freshCookieOldAssertionBody,
        },
    }));
}
finally
{
    await app.StopAsync();
}

static async Task<(int Status, JsonElement Body, string? ChallengeCookie, string[] SetCookies)> GetOptionsAsync(HttpClient client)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, "/options");
    using HttpResponseMessage response = await client.SendAsync(request);
    string body = await response.Content.ReadAsStringAsync();
    string[] setCookies = response.Headers.TryGetValues("Set-Cookie", out IEnumerable<string>? values)
        ? values.ToArray()
        : [];
    string? challengeCookie = setCookies
        .Select(c => c.Split(';', 2)[0])
        .FirstOrDefault(c => c.StartsWith("Identity.TwoFactorUserId=", StringComparison.OrdinalIgnoreCase));
    JsonElement json = default;
    if (response.IsSuccessStatusCode)
    {
        json = JsonDocument.Parse(body).RootElement.Clone();
    }

    return ((int)response.StatusCode, json, challengeCookie, setCookies);
}

static async Task<(int Status, string Body, string[] SetCookies)> SendSignInAsync(HttpClient client, string? cookie, string credentialJson)
{
    using var request = new HttpRequestMessage(HttpMethod.Post, "/signin");
    request.Headers.TryAddWithoutValidation("Origin", Origin);
    if (cookie is not null)
    {
        request.Headers.TryAddWithoutValidation("Cookie", cookie);
    }

    string payload = JsonSerializer.Serialize(new { credentialJson });
    request.Content = new StringContent(payload, Encoding.UTF8, "application/json");
    using HttpResponseMessage response = await client.SendAsync(request);
    string body = await response.Content.ReadAsStringAsync();
    string[] setCookies = response.Headers.TryGetValues("Set-Cookie", out IEnumerable<string>? values)
        ? values.ToArray()
        : [];
    return ((int)response.StatusCode, body, setCookies);
}
