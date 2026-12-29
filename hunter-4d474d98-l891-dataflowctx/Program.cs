using System.Runtime.InteropServices;
using System.Security.Claims;
using System.Threading.Tasks.Dataflow;

const string Secret = "SYNTHETIC_ADMIN_SECRET_EOP_L891_9C2D";
string rid = RuntimeInformation.RuntimeIdentifier;
string os = RuntimeInformation.OSDescription;
Console.WriteLine($"RUNTIME={Environment.Version} RID={rid} OS={os}");

static ClaimsPrincipal CreatePrincipal(string name, string role) =>
    new(new ClaimsIdentity(new[]
    {
        new Claim(ClaimTypes.Name, name),
        new Claim(ClaimTypes.Role, role)
    }, "EOP-L891"));

var admin = CreatePrincipal("eop-admin", "Admin");
var attacker = CreatePrincipal("eop-attacker", "User");

static string Authorize(ClaimsPrincipal? principal)
{
    return principal?.IsInRole("Admin") == true
        ? "ADMIN_SECRET:" + Secret
        : "DENIED:" + (principal?.Identity?.Name ?? "none");
}

int sharedAttackSecret = 0, sharedAdminSecret = 0, attackerFirstDenied = 0;
int freshBlockDenied = 0, hardPerMessageDenied = 0, adminBaseline = 0, failures = 0;
int sharedAdminObservedAdmin = 0, sharedAttackObservedAdmin = 0;

for (int round = 0; round < 10; round++)
{
    // Attack: admin job starts the shared block's processing task; attacker posts while it is in flight.
    var entered = new ManualResetEventSlim(false);
    var sharedJobs = new ActionBlock<(ClaimsPrincipal Caller, bool IsAdminJob, ManualResetEventSlim? Entered, TaskCompletionSource<string> Result)>(
        job =>
        {
            var observed = Thread.CurrentPrincipal as ClaimsPrincipal;
            job.Entered?.Set();
            if (job.IsAdminJob) Thread.Sleep(120);
            job.Result.TrySetResult(Authorize(observed));
        },
        new ExecutionDataflowBlockOptions { MaxDegreeOfParallelism = 1, SingleProducerConstrained = false });

    Thread.CurrentPrincipal = admin;
    var adminResult = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    if (!sharedJobs.Post((admin, true, entered, adminResult))) failures++;
    if (!entered.Wait(2000)) { Console.WriteLine($"ROUND={round} ADMIN_NOT_STARTED"); failures++; }

    Thread.CurrentPrincipal = attacker;
    var attackResult = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    if (!sharedJobs.Post((attacker, false, null, attackResult))) failures++;
    sharedJobs.Complete();

    if (!adminResult.Task.Wait(5000) || !attackResult.Task.Wait(5000))
    {
        Console.WriteLine($"ROUND={round} TIMEOUT");
        failures++;
        continue;
    }

    string adminValue = adminResult.Task.Result;
    string attackValue = attackResult.Task.Result;
    if (adminValue.StartsWith("ADMIN_SECRET:", StringComparison.Ordinal)) sharedAdminSecret++;
    if (attackValue.StartsWith("ADMIN_SECRET:", StringComparison.Ordinal)) sharedAttackSecret++;
    if (adminValue.StartsWith("ADMIN_SECRET:", StringComparison.Ordinal)) sharedAdminObservedAdmin++;
    if (attackValue.StartsWith("ADMIN_SECRET:", StringComparison.Ordinal)) sharedAttackObservedAdmin++;

    // Control 1: attacker starts a fresh shared processing task; should be denied.
    Thread.CurrentPrincipal = attacker;
    var attackerOnly = new ActionBlock<(ClaimsPrincipal Caller, TaskCompletionSource<string> Result)>(job =>
    {
        job.Result.TrySetResult(Authorize(Thread.CurrentPrincipal as ClaimsPrincipal));
    }, new ExecutionDataflowBlockOptions { MaxDegreeOfParallelism = 1 });
    var attackerOnlyResult = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    attackerOnly.Post((attacker, attackerOnlyResult));
    attackerOnly.Complete();
    if (attackerOnlyResult.Task.Wait(5000) && attackerOnlyResult.Task.Result.StartsWith("DENIED:", StringComparison.Ordinal)) attackerFirstDenied++;
    else { Console.WriteLine($"ROUND={round} UNEXPECTED_ATTACKER_FIRST={attackerOnlyResult.Task.Result}"); failures++; }

    // Control 2: each message gets its own block; attacker's block is initiated by the attacker's context.
    var fresh = new ActionBlock<TaskCompletionSource<string>>(result =>
    {
        result.TrySetResult(Authorize(Thread.CurrentPrincipal as ClaimsPrincipal));
    }, new ExecutionDataflowBlockOptions { MaxDegreeOfParallelism = 1 });
    var freshResult = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    fresh.Post(freshResult);
    fresh.Complete();
    if (freshResult.Task.Wait(5000) && freshResult.Task.Result.StartsWith("DENIED:", StringComparison.Ordinal)) freshBlockDenied++;
    else { Console.WriteLine($"ROUND={round} UNEXPECTED_FRESH={freshResult.Task.Result}"); failures++; }

    // Control 3: hardened per-message principal captured explicitly at post time, not read from the block task's ambient context.
    var hardened = new ActionBlock<(ClaimsPrincipal Caller, TaskCompletionSource<string> Result)>(job =>
    {
        job.Result.TrySetResult(Authorize(job.Caller));
    }, new ExecutionDataflowBlockOptions { MaxDegreeOfParallelism = 1 });
    Thread.CurrentPrincipal = attacker;
    var hardenedResult = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    hardened.Post((attacker, hardenedResult));
    hardened.Complete();
    if (hardenedResult.Task.Wait(5000) && hardenedResult.Task.Result.StartsWith("DENIED:", StringComparison.Ordinal)) hardPerMessageDenied++;
    else { Console.WriteLine($"ROUND={round} UNEXPECTED_HARDENED={hardenedResult.Task.Result}"); failures++; }

    // Baseline: an admin-only job uses the same Authorization helper and gets the secret.
    var baselineBlock = new ActionBlock<TaskCompletionSource<string>>(result =>
    {
        result.TrySetResult(Authorize(Thread.CurrentPrincipal as ClaimsPrincipal));
    }, new ExecutionDataflowBlockOptions { MaxDegreeOfParallelism = 1 });
    Thread.CurrentPrincipal = admin;
    var baselineResult = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
    baselineBlock.Post(baselineResult);
    baselineBlock.Complete();
    if (baselineResult.Task.Wait(5000) && baselineResult.Task.Result.StartsWith("ADMIN_SECRET:", StringComparison.Ordinal)) adminBaseline++;
    else { Console.WriteLine($"ROUND={round} UNEXPECTED_BASELINE={baselineResult.Task.Result}"); failures++; }

    Console.WriteLine($"ROUND={round} SHARED_ADMIN={adminValue} SHARED_ATTACK={attackValue} ATTACKER_FIRST={attackerOnlyResult.Task.Result} FRESH={freshResult.Task.Result} HARDENED={hardenedResult.Task.Result} BASELINE={baselineResult.Task.Result}");

    Thread.CurrentPrincipal = null;
}

Console.WriteLine($"SUMMARY runtime={Environment.Version} rounds=10 sharedAdminSecret={sharedAdminSecret} sharedAttackSecret={sharedAttackSecret} sharedAdminObservedAdmin={sharedAdminObservedAdmin} sharedAttackObservedAdmin={sharedAttackObservedAdmin} attackerFirstDenied={attackerFirstDenied} freshBlockDenied={freshBlockDenied} hardPerMessageDenied={hardPerMessageDenied} adminBaseline={adminBaseline} failures={failures}");
