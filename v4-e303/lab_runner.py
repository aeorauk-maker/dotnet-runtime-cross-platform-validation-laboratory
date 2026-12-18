#!/usr/bin/env python3
"""Launch the inert V4-E204 lab on loopback, run the HTTP matrix and record hashes."""

import argparse
import hashlib
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from matrix import run_class_scope, run_matrix


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch(base, path):
    try:
        with urllib.request.urlopen(base + path, timeout=2) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError):
        return None, None


def excerpt(text, needle, lines_after):
    text_lines = text.splitlines()
    for index, line in enumerate(text_lines):
        if needle in line:
            return "\n".join(text_lines[index:index + lines_after])
    return f"<not found: {needle}>"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dotnet", default="auto")
    parser.add_argument("--dotnet-root", required=True)
    parser.add_argument("--dll", required=True)
    parser.add_argument("--tfm", required=True)
    parser.add_argument("--project-root", required=True)
    parser.add_argument("--port", type=int, default=5321)
    parser.add_argument("--mode", choices=["norepair", "repair"], required=True)
    parser.add_argument("--suite", choices=["main", "class"], default="main")
    parser.add_argument("--log", required=True)
    args = parser.parse_args()

    dotnet_root = Path(args.dotnet_root)
    if args.dotnet == "auto":
        exe_name = "dotnet.exe" if os.name == "nt" else "dotnet"
        candidate = dotnet_root / exe_name
        dotnet = str(candidate) if candidate.exists() else shutil.which("dotnet")
        if not dotnet:
            print("DOTNET_NOT_FOUND")
            return 2
    else:
        dotnet = args.dotnet

    base = f"http://127.0.0.1:{args.port}"
    command = [dotnet, args.dll]
    if args.mode == "repair":
        command.append("--repair")

    env = os.environ.copy()
    env["PROBE_PORT"] = str(args.port)
    env["DOTNET_ROOT"] = args.dotnet_root
    env["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    env["DOTNET_NOLOGO"] = "1"
    env["ASPNETCORE_ENVIRONMENT"] = "Production"

    print(f"UTC={datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}")
    print(f"TFM={args.tfm} MODE={args.mode} PORT={args.port}")
    print(f"COMMAND={' '.join(command)}")
    print(f"SERVER_LOG={args.log}")
    print("== DOTNET INFO ==")
    for info_args in (["--list-sdks"], ["--list-runtimes"]):
        info = subprocess.run([dotnet] + info_args, capture_output=True, text=True, env=env)
        print(f"$ dotnet {' '.join(info_args)} rc={info.returncode}")
        print(info.stdout.strip())

    log_handle = open(args.log, "w", encoding="utf-8")
    process = subprocess.Popen(
        command,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        env=env,
    )
    ready = False
    try:
        for _ in range(120):
            if process.poll() is not None:
                break
            status, _ = fetch(base, "/version")
            if status == 200:
                ready = True
                break
            time.sleep(0.25)

        if not ready:
            print("SERVER_NOT_READY")
            print(f"APP_RC={process.poll()}")
            print("== SERVER LOG ==")
            print(Path(args.log).read_text(encoding="utf-8", errors="replace"))
            return 2

        status, version = fetch(base, "/version")
        print(f"== /version status={status} ==")
        print(version)
        status, reflect = fetch(base, "/reflect")
        print(f"== /reflect status={status} ==")
        print(reflect)

        runtime_version = version.splitlines()[1].strip() if len(version.splitlines()) > 1 else "unknown"
        print(f"RUNTIME_VERSION={runtime_version}")

        if args.suite == "class":
            passed, failed = run_class_scope(base, repair=(args.mode == "repair"))
        else:
            passed, failed = run_matrix(base, repair=(args.mode == "repair"))
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        log_handle.close()

    print("== SERVED HASHES ==")
    dotnet_root = Path(args.dotnet_root)
    major = args.tfm.removeprefix("net").split(".")[0]
    validation_glob = f"shared/Microsoft.AspNetCore.App/{major}.0.*/Microsoft.Extensions.Validation.dll"
    for path in sorted(dotnet_root.glob(validation_glob)):
        print(f"{sha256(path)}  {path}")
    generator_glob = (
        f"packs/Microsoft.AspNetCore.App.Ref/{major}.0.*/analyzers/dotnet/cs/"
        "Microsoft.Extensions.Validation.ValidationsGenerator.dll"
    )
    for path in sorted(dotnet_root.glob(generator_glob)):
        print(f"{sha256(path)}  {path}")

    project_root = Path(args.project_root).resolve()
    generated = sorted(project_root.glob(f"obj/**/generated-{args.tfm}/**/ValidatableInfoResolver.g.cs"))
    for path in generated:
        generated_text = path.read_text(encoding="utf-8", errors="replace")
        print(f"GENERATED_RESOLVER {sha256(path)}  {path}")
        for label, marker, lines in [
            ("ExplicitAllowed", "if (type == typeof(global::ExplicitAllowed))", 24),
            ("PrivateOnlyJsonAllowed", "if (type == typeof(global::PrivateOnlyJsonAllowed))", 24),
            ("BoundaryJsonAttr", "if (type == typeof(global::BoundaryJsonAttr))", 32),
            ("BoundaryPrimaryAttr", "if (type == typeof(global::BoundaryPrimaryAttr))", 32),
            ("AnonymousSignup", "if (type == typeof(global::AnonymousSignup))", 32),
            ("RecordStructExplicitAllowed", "if (type == typeof(global::RecordStructExplicitAllowed))", 30),
            ("ClassJsonPropertyAttr", "if (type == typeof(global::ClassJsonPropertyAttr))", 24),
            ("ClassExplicitAllowed", "if (type == typeof(global::ClassExplicitAllowed))", 24),
            ("AccountUpdateMultiCtor", "if (type == typeof(global::AccountUpdateMultiCtor))", 40),
        ]:
            print(f"===== GENERATED EXCERPT: {label} =====")
            print(excerpt(generated_text, marker, lines))
        print("===== GENERATED EXCERPT: ValidationAttributeCache =====")
        print(excerpt(generated_text, "public static global::System.ComponentModel.DataAnnotations.ValidationAttribute[]", 55))

    print("== LAB SOURCE HASHES ==")
    for path in [
        Path(args.project_root).resolve() / "Program.cs",
        Path(args.project_root).resolve() / "Probe.csproj",
        Path(__file__).resolve().parent / "matrix.py",
        Path(__file__).resolve(),
    ]:
        if path.exists():
            print(f"{sha256(path)}  {path}")

    print(f"SUMMARY suite={args.suite} mode={args.mode} passed={passed} failed={failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
