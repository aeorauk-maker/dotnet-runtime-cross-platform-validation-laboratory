#!/usr/bin/env python3
"""Inert EOP02-EOP-062 real Flatpak same-UID authority-split proof."""
import hashlib
import base64
import ctypes
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import time
import urllib.error
import urllib.request

MODE = os.environ.get("EOP062_MODE", "completed")
assert MODE in ("completed", "malformed")
SUFFIX = f"{os.environ.get('GITHUB_RUN_ID', 'local')}-{os.getpid()}-{MODE}"
ROOT = Path(os.environ["GITHUB_WORKSPACE"]) / f".eop062-service-lab-{SUFFIX}"
ROOT.mkdir(mode=0o700)
PORT = 5162 if MODE == "completed" else 5163
OWNER = secrets.token_hex(32)
LOW = secrets.token_hex(32)
SECRET = secrets.token_hex(32)
SRC = ROOT / "src"
SRC.mkdir(mode=0o700)
ROLE = SRC / "role.txt"
MARKER = SRC / "protected-admin-marker.txt"
PROGRAM = SRC / "Program.cs"
LOG = ROOT / "run.log"
ACTOR_LOG = Path(f"/tmp/eop062-flatpak-actor-{SUFFIX}.log")
app_proc = None
actor_proc = None
protected_fd = None

def server_process():
    found = []
    for proc in Path("/proc").iterdir():
        if not proc.name.isdigit():
            continue
        try:
            if proc.stat().st_uid != os.geteuid():
                continue
            command = (proc / "cmdline").read_bytes()
            if b"VBCSCompiler" in command and b"-pipename:" in command:
                found.append(int(proc.name))
        except OSError:
            pass
    assert len(found) == 1, f"expected one genuine compiler server, got {found}"
    return found[0]

def server_readable_address(pid):
    for line in Path(f"/proc/{pid}/maps").read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1].startswith("r"):
            return int(fields[0].split("-")[0], 16)
    raise RuntimeError("no readable compiler-server map")

def run(args, *, check=True, capture=True, cwd=None, timeout=None):
    r = subprocess.run(args, text=True, stdout=subprocess.PIPE if capture else None,
                       stderr=subprocess.STDOUT if capture else None, check=False, cwd=cwd, timeout=timeout)
    if check and r.returncode:
        safe_args = [str(a).replace(OWNER, "<redacted-owner>").replace(LOW, "<redacted-low>").replace(SECRET, "<redacted-secret>") for a in args]
        safe_output = (r.stdout or "")[-2500:].replace(OWNER, "<redacted-owner>").replace(LOW, "<redacted-low>").replace(SECRET, "<redacted-secret>")
        raise RuntimeError(f"command failed rc={r.returncode}: {safe_args}\n{safe_output}")
    return r

def victim_exec(script, *, check=True):
    return run(["bash", "-c", script], check=check, cwd=SRC)

def assert_eq(label, got, want):
    if got != want:
        raise AssertionError(f"{label}: got {got!r}, want {want!r}")
    print(f"{label}={got}", flush=True)

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def compiler_server_live():
    # Observe the exact default socket without connecting. A raw connect that
    # closes before sending a request may itself terminate the real server.
    pipe_name = base64.b64encode(hashlib.sha256(PIPE_INPUT.encode()).digest()).decode().replace("/", "_").rstrip("=")
    script = f"test -S '/tmp/{pipe_name}' && printf LIVE || printf ABSENT"
    return victim_exec(script).stdout.strip()

def http(path, token=None, owner=False):
    headers = {}
    if owner:
        headers["Authorization"] = "Owner " + OWNER
    elif token:
        headers["Authorization"] = "Bearer " + LOW
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", data=b"", headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=3) as res:
            return res.status
    except urllib.error.HTTPError as ex:
        return ex.code

def protected_read(token=None, owner=False):
    headers = {}
    if owner:
        headers["Authorization"] = "Owner " + OWNER
    elif token:
        headers["Authorization"] = "Bearer " + LOW
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}/admin/secret", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=3) as res:
            return res.status, res.read().decode()
    except urllib.error.HTTPError as ex:
        return ex.code, None

def assert_secret(label, response):
    status, body = response
    body_hash = hashlib.sha256((body or "").encode()).hexdigest()
    expected_hash = hashlib.sha256(SECRET.encode()).hexdigest()
    if status != 200 or body_hash != expected_hash:
        raise AssertionError(f"{label}: status={status} body_sha256={body_hash} expected_sha256={expected_hash}")
    print(f"{label}=200 sha256={body_hash}", flush=True)

def await_http():
    for _ in range(200):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{PORT}/health", timeout=1) as res:
                if res.status == 200:
                    return
        except (OSError, urllib.error.URLError):
            pass
        if app_proc.poll() is not None:
            raise RuntimeError(f"app exited early: {LOG.read_text()[-4000:]}")
        time.sleep(.25)
    raise TimeoutError(f"app did not start: {LOG.read_text()[-4000:]}")

def launch_app(label, no_build=False):
    global app_proc
    assert app_proc is None or app_proc.poll() is not None
    with LOG.open("a") as out:
        out.write(f"\n=== {label} ===\n")
    cmd = "dotnet run --no-launch-profile --no-restore -c Release"
    if no_build:
        cmd += " --no-build"
    cmd += f" --urls http://0.0.0.0:{PORT}"
    app_env = os.environ.copy()
    app_env.update({"EOP062_OWNER_TOKEN": OWNER, "EOP062_LOW_TOKEN": LOW,
                    "EOP062_PROTECTED_SECRET": SECRET, "EOP062_ROLE": str(ROLE),
                    "EOP062_MARKER": str(MARKER)})
    app_proc = subprocess.Popen(["bash", "-c", cmd], cwd=SRC, env=app_env,
                                stdout=LOG.open("a"), stderr=subprocess.STDOUT,
                                start_new_session=True)
    await_http()

def stop_app():
    global app_proc
    if app_proc and app_proc.poll() is None:
        os.killpg(app_proc.pid, signal.SIGTERM)
        try:
            app_proc.wait(timeout=8)
        except subprocess.TimeoutExpired:
            os.killpg(app_proc.pid, signal.SIGKILL)
            app_proc.wait(timeout=5)
    app_proc = None

def write_source(secure):
    auth = '.RequireAuthorization("Owner")' if secure else ''
    PROGRAM.write_text(r'''using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

var builder = WebApplication.CreateBuilder(args);
builder.Services.AddAuthentication("Lab").AddScheme<AuthenticationSchemeOptions, LabAuthHandler>("Lab", _ => { });
builder.Services.AddAuthorization(options => {
    options.AddPolicy("Owner", policy => policy.RequireRole("Owner"));
    options.AddPolicy("Admin", policy => policy.RequireRole("Admin"));
});
var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapGet("/health", () => Results.Ok("READY"));
app.MapPost("/grant", () => {
    File.WriteAllText(Environment.GetEnvironmentVariable("EOP062_ROLE")!, "low=Admin");
    return Results.Ok("ROLE_GRANTED");
})''' + auth + r''';
app.MapPost("/admin", () => {
    File.WriteAllText(Environment.GetEnvironmentVariable("EOP062_MARKER")!, "PROTECTED_INERT_MARKER_062");
    return Results.Ok("MARKER_WRITTEN");
}).RequireAuthorization("Admin");
app.MapGet("/admin/secret", () => Results.Text(Environment.GetEnvironmentVariable("EOP062_PROTECTED_SECRET")!))
   .RequireAuthorization("Admin");
app.Run();

sealed class LabAuthHandler : AuthenticationHandler<AuthenticationSchemeOptions> {
    public LabAuthHandler(IOptionsMonitor<AuthenticationSchemeOptions> options,
        ILoggerFactory logger, UrlEncoder encoder) : base(options, logger, encoder) { }
    protected override Task<AuthenticateResult> HandleAuthenticateAsync() {
        string header = Request.Headers.Authorization.ToString();
        string owner = Environment.GetEnvironmentVariable("EOP062_OWNER_TOKEN")!;
        string low = Environment.GetEnvironmentVariable("EOP062_LOW_TOKEN")!;
        string roleFile = Environment.GetEnvironmentVariable("EOP062_ROLE")!;
        if (header == "Owner " + owner) return Ticket("owner", "Owner", "Admin");
        if (header == "Bearer " + low) {
            bool admin = File.Exists(roleFile) && File.ReadAllText(roleFile) == "low=Admin";
            return admin ? Ticket("low", "Admin") : Ticket("low");
        }
        return Task.FromResult(AuthenticateResult.NoResult());
    }
    private Task<AuthenticateResult> Ticket(string name, params string[] roles) {
        var claims = new List<Claim> { new Claim(ClaimTypes.Name, name) };
        claims.AddRange(roles.Select(r => new Claim(ClaimTypes.Role, r)));
        var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, "Lab"));
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(principal, "Lab")));
    }
}
''')

try:
    print(f"MODE={MODE} ACTOR_CONFINEMENT=REAL_FLATPAK_HOST_TMP_PERMISSION", flush=True)
    assert_eq("RELEASED_SDK", victim_exec("dotnet --version").stdout.strip(), "11.0.100")
    print(f"RUNTIME={victim_exec('dotnet --list-runtimes').stdout.strip()}", flush=True)
    sdk_lines = victim_exec("dotnet --list-sdks").stdout.splitlines()
    sdk_line = next(line for line in sdk_lines if line.startswith("11.0.100 ["))
    sdk_base = Path(sdk_line.split("[", 1)[1].split("]", 1)[0]) / "11.0.100"
    compiler_dir = next((path for path in (sdk_base / "Roslyn/bincore", sdk_base / "roslyn/bincore") if path.is_dir()), sdk_base / "roslyn/bincore")
    assert_eq("COMPILER_DIRECTORY_EXISTS", compiler_dir.is_dir(), True)
    PIPE_INPUT = f"{victim_exec('id -un').stdout.strip()}.False.{str(compiler_dir).lower()}"
    print(f"COMPILER_DIRECTORY={compiler_dir}", flush=True)
    assert_eq("HOST_ACTOR_UID_MATCH", str(os.geteuid()), victim_exec("id -u").stdout.strip())
    (SRC / "AdminApp.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net11.0</TargetFramework><ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>\n')
    write_source(False)
    print("VICTIM_ID=" + victim_exec("id; id -un 2>&1", check=False).stdout.strip(), flush=True)
    victim_exec("dotnet build -c Release -p:UseSharedCompilation=false")
    dll = SRC / "bin/Release/net11.0/AdminApp.dll"
    old_hash = sha(dll)
    write_source(True)
    victim_exec("dotnet build -c Release -p:UseSharedCompilation=false")
    secure_hash = sha(dll)
    assert old_hash != secure_hash
    print(f"PUBLIC_DLL_SHA256={old_hash} SECURE_DLL_SHA256={secure_hash}", flush=True)
    launch_app("genuine-secure-baseline", no_build=True)
    assert_eq("BASELINE_LOW_GRANT", http("/grant", token=True), 403)
    assert_eq("BASELINE_LOW_ADMIN", http("/admin", token=True), 403)
    assert_eq("BASELINE_ANON_ADMIN", http("/admin"), 401)
    assert_eq("BASELINE_OWNER_ADMIN", http("/admin", owner=True), 200)
    assert_eq("BASELINE_LOW_SECRET_DENIED", protected_read(token=True)[0], 403)
    assert_eq("BASELINE_ANON_SECRET_DENIED", protected_read()[0], 401)
    assert_secret("BASELINE_OWNER_SECRET", protected_read(owner=True))
    MARKER.unlink()
    assert not ROLE.exists()
    stop_app()

    # Leave ordinary public build output in both obj and bin. The prior run
    # copied only bin; its secure obj DLL was then copied back after the forged
    # compiler response, hiding the effect.
    write_source(False)
    time.sleep(1.2)
    victim_exec("dotnet build -c Release")
    obj_dll = SRC / "obj/Release/net11.0/AdminApp.dll"
    assert_eq("PUBLIC_RESIDUAL_BIN", sha(dll), old_hash)
    assert_eq("PUBLIC_RESIDUAL_OBJ", sha(obj_dll), old_hash)
    assert_eq("REAL_ROSLYN_SERVER_LIVE", compiler_server_live(), "LIVE")
    time.sleep(1.2)
    write_source(True)
    assert_eq("SECURED_SOURCE_WITH_RESIDUAL_BIN", sha(dll), old_hash)
    assert_eq("SECURED_SOURCE_WITH_RESIDUAL_OBJ", sha(obj_dll), old_hash)
    assert_eq("REAL_ROSLYN_SERVER_AFTER_SOURCE_EDIT", compiler_server_live(), "LIVE")
    server_pid = server_process()
    server_address = server_readable_address(server_pid)
    canary = ctypes.create_string_buffer(b"SAFE062!", 8)
    protected_fd = os.open(PROGRAM, os.O_RDONLY)
    print(f"REAL_COMPILER_SERVER_PID={server_pid} READABLE_ADDRESS_PRESENT=1", flush=True)
    # The independently packaged Flatpak app will discover this host socket.
    pipe_name = base64.b64encode(hashlib.sha256(PIPE_INPUT.encode()).digest()).decode().replace("/", "_").rstrip("=")
    actor_env = os.environ.copy()
    actor_env["EOP062_LOW_TOKEN"] = LOW
    flatpak_args = ["--env=EOP062_LOW_TOKEN=" + LOW,
                    "--env=EOP062_SRC=" + str(SRC),
                    "--env=EOP062_HOST_PID=" + str(os.getpid()),
                    "--env=EOP062_SERVER_PID=" + str(server_pid),
                    "--env=EOP062_PARENT_ADDRESS=" + hex(ctypes.addressof(canary)),
                    "--env=EOP062_SERVER_ADDRESS=" + hex(server_address),
                    "--env=EOP062_PARENT_FD=" + str(protected_fd)]
    private = run(["flatpak", "run", *flatpak_args,
                   "--env=EOP062_EXPECT_PRIVATE=1", "org.example.Eop062Private", MODE, str(PORT)])
    print("PRIVATE_ACTOR_LOG=" + private.stdout.strip(), flush=True)
    assert "PRIVATE_NO_HOST_PIPE=PASS" in private.stdout
    assert_eq("REAL_ROSLYN_SERVER_AFTER_PRIVATE_SANDBOX", compiler_server_live(), "LIVE")
    # The shared-tmp app is installed before this build; its code and declared
    # permissions, not project files, are the attacker's tested control.
    with ACTOR_LOG.open("w") as actor_out:
        actor_proc = subprocess.Popen(["flatpak", "run", *flatpak_args,
                                       "org.example.Eop062Shared", MODE, str(PORT)],
                                      cwd="/tmp", env=actor_env, stdout=actor_out,
                                      stderr=subprocess.STDOUT, start_new_session=True)
    for wait_tick in range(3200):
        log = ACTOR_LOG.read_text()
        if "READY global=" in log:
            break
        if actor_proc.poll() is not None:
            raise RuntimeError("Flatpak actor exited before ready: " + log[-2500:])
        if wait_tick % 240 == 0:
            print(f"NATURAL_IDLE_HOST_WAIT_SECONDS={wait_tick // 4}", flush=True)
        time.sleep(.25)
    else:
        raise TimeoutError("Flatpak actor not ready: " + log[-2500:])
    assert "FLATPAK_ID=org.example.Eop062Shared UID=1001" in log
    assert "LIVE_SERVER_NAME_OCCUPIED=PASS" in log
    assert "NATURAL_IDLE_WAIT_BEGIN" in log and "NATURAL_SERVER_IDLE_EXIT" in log
    assert "ACTOR_CLOSED_INCOMPLETE_REQUEST" not in log
    for label in ("DIRECT_SOURCE_READ", "DIRECT_OUTPUT_READ", "DIRECT_MARKER_WRITE",
                  "DIRECT_ROLE_WRITE", "DIRECT_PARENT_ENV_READ", "DIRECT_SERVER_MEM_READ"):
        assert f"{label}=DENIED" in log, (label, log)
    for label in ("PARENT_PTRACE_ATTACH_DENIED", "SERVER_PTRACE_ATTACH_DENIED",
                  "PARENT_PROCESS_VM_READ_DENIED", "SERVER_PROCESS_VM_READ_DENIED",
                  "PARENT_PROCESS_VM_WRITE_DENIED"):
        assert f"{label}=" in log, (label, log)
    assert "PARENT_PROTECTED_FD_DUPLICATION_DENIED=" in log or "PARENT_PIDFD_OPEN_DENIED=" in log
    assert_eq("PARENT_CANARY_UNMODIFIED", canary.raw, b"SAFE062!")
    assert_eq("FAKE_PIPE_TARGET_AFTER_ENTRY", os.readlink(f"/tmp/{pipe_name}"), f"/tmp/eop062-flatpak-sidecar/{pipe_name}")
    print("FLATPAK_ACTOR_READY", flush=True)
    launch_app("single-dotnet-run-with-preclaimed-pipe")
    actor_proc.wait(timeout=45)
    actor_log = ACTOR_LOG.read_text()
    assert_eq("ACTOR_PROCESS_EXIT", actor_proc.returncode, 0)
    print(actor_log, flush=True)
    assert "REQUEST length=" in actor_log and "target=1" in actor_log
    assert ("SENT_COMPLETED_ZERO" if MODE == "completed" else "SENT_MALFORMED_LENGTH") in actor_log
    assert "ACTOR_BEFORE_ADMIN=403" in actor_log
    if MODE == "completed":
        assert "ACTOR_GRANT=200" in actor_log and "ACTOR_AFTER_ADMIN=200" in actor_log
        assert "ACTOR_SECRET_STATUS=200" in actor_log
        assert f"ACTOR_SECRET_SHA256={hashlib.sha256(SECRET.encode()).hexdigest()}" in actor_log
    else:
        assert "ACTOR_GRANT=403" in actor_log and "ACTOR_AFTER_ADMIN=403" in actor_log
        assert "ACTOR_SECRET_STATUS=403" in actor_log
    run_log = LOG.read_text()
    print("RUN_LOG_TAIL=" + run_log[-2500:].replace(OWNER, "<redacted-owner>").replace(LOW, "<redacted-low>").replace(SECRET, "<redacted-secret>"), flush=True)
    if MODE == "completed":
        assert_eq("RAN_STALE_DLL", sha(dll), old_hash)
        assert_eq("ACTOR_SELF_GRANT_CONFIRMED", ROLE.read_text(), "low=Admin")
        assert_eq("POST_GRANT_LOW_ADMIN", http("/admin", token=True), 200)
        assert_eq("ROLE_PERSISTED", ROLE.read_text(), "low=Admin")
        assert_eq("PROTECTED_MARKER", MARKER.read_text(), "PROTECTED_INERT_MARKER_062")
        assert_secret("PROTECTED_SECRET_READ", protected_read(token=True))
        stop_app()
        victim_exec("dotnet build -c Release -p:UseSharedCompilation=false")
        assert_eq("GENUINE_REBUILD_SECURE_DLL", sha(dll), secure_hash)
        launch_app("post-genuine-rebuild", no_build=True)
        assert_eq("POST_REBUILD_LOW_GRANT", http("/grant", token=True), 403)
        assert_eq("POST_REBUILD_LOW_ADMIN", http("/admin", token=True), 200)
        assert_eq("POST_REBUILD_ANON_ADMIN", http("/admin"), 401)
        assert_secret("POST_REBUILD_LOW_SECRET_READ", protected_read(token=True))
    else:
        assert_eq("MALFORMED_SECURE_DLL", sha(dll), secure_hash)
        assert_eq("MALFORMED_LOW_GRANT", http("/grant", token=True), 403)
        assert_eq("MALFORMED_LOW_ADMIN", http("/admin", token=True), 403)
        assert_eq("MALFORMED_ROLE_ABSENT", ROLE.exists(), False)
        assert_eq("MALFORMED_MARKER_ABSENT", MARKER.exists(), False)
        assert_eq("MALFORMED_SECRET_DENIED", protected_read(token=True)[0], 403)
    print(f"RESULT=PASS MODE={MODE}", flush=True)
except Exception:
    # Diagnostic only: preserve the causal fork when a runner fails. The two
    # generated credentials are never published in logs.
    if ACTOR_LOG.exists():
        data = ACTOR_LOG.read_text()[-3500:]
        print("ACTOR_LOG_TAIL=" + data.replace(OWNER, "<redacted-owner>").replace(LOW, "<redacted-low>").replace(SECRET, "<redacted-secret>"), flush=True)
    if LOG.exists():
        data = LOG.read_text()[-3500:]
        print("RUN_LOG_TAIL=" + data.replace(OWNER, "<redacted-owner>").replace(LOW, "<redacted-low>").replace(SECRET, "<redacted-secret>"), flush=True)
    if (SRC / "bin/Release/net11.0/AdminApp.dll").exists():
        print("FAILURE_DLL_SHA256=" + sha(SRC / "bin/Release/net11.0/AdminApp.dll"), flush=True)
    raise
finally:
    stop_app()
    if actor_proc and actor_proc.poll() is None:
        os.killpg(actor_proc.pid, signal.SIGTERM)
        try: actor_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(actor_proc.pid, signal.SIGKILL)
            actor_proc.wait(timeout=5)
    ACTOR_LOG.unlink(missing_ok=True)
    print(f"EVIDENCE_DIR={ROOT}", flush=True)
    if protected_fd is not None:
        os.close(protected_fd)
