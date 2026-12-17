#!/usr/bin/env python3
"""Inert MSBuild XslTransformation external-stylesheet resolution probe.

All endpoints are loopback (HTTP) or a synthetic local SMB capture share. No real
target, credential, customer data or production system is used. Only synthetic
canary strings are involved. The raw NTLMv2 material, if captured, is reduced in
memory to lengths and SHA-256 digests by smb_capture.py and is never written raw.
"""

import argparse
import hashlib
import http.server
import json
import os
import pathlib
import platform
import re
import shutil
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import xml.sax.saxutils as saxutils

REMOTE_CANARY = "Q57-REMOTE-INVALID-CANARY-7f3c2a"
LOCAL_CANARY = "Q57-LOCAL-SECRET-CANARY-9b31d7"
SCRIPT_MARKER = "Q57-SCRIPT-MARKER"

HTTP_LOG = []
HTTP_LOCK = threading.Lock()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # noqa: A003 - silence default stderr logging
        return

    def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler API
        with HTTP_LOCK:
            HTTP_LOG.append({
                "utc": utc_now(),
                "method": "GET",
                "path": self.path,
            })
        parsed = urllib.parse.urlparse(self.path).path
        if parsed.endswith("/redir"):
            self.send_response(302)
            self.send_header(
                "Location",
                "http://127.0.0.1:%d/arm-redirect/mod.xsl" % self.server.server_address[1],
            )
            self.end_headers()
            return
        if parsed.endswith("/invalid.xsl"):
            body = ("<not-a-stylesheet>%s</not-a-stylesheet>\n" % REMOTE_CANARY).encode()
        else:
            body = valid_module().encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def read_capture(path):
    cap = pathlib.Path(path)
    if not cap.exists():
        return None
    try:
        return json.loads(cap.read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        return {"parse_error": str(exc)}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def valid_module():
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">\n'
        '  <xsl:template name="q57-mod"><out>included</out></xsl:template>\n'
        '</xsl:stylesheet>\n'
    )


def include_xsl(href, tag="include"):
    return (
        '<?xml version="1.0"?>\n'
        '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">\n'
        '  <xsl:%s href=%s/>\n'
        '  <xsl:template match="/"><xsl:call-template name="q57-mod"/></xsl:template>\n'
        '</xsl:stylesheet>\n' % (tag, saxutils.quoteattr(href))
    )


def project(xsl_path=None, inline_xsl=None, trusted=None):
    if inline_xsl is not None:
        src = "XslContent=" + saxutils.quoteattr(inline_xsl)
    else:
        src = "XslInputPath=" + saxutils.quoteattr(xsl_path)
    extra = ""
    if trusted is not None:
        extra = " UseTrustedSettings=" + saxutils.quoteattr(trusted)
    return (
        "<Project>\n"
        "  <Target Name=\"Run\">\n"
        "    <XslTransformation %s XmlInputPaths=\"in.xml\" OutputPaths=\"out.xml\"%s />\n"
        "  </Target>\n"
        "</Project>\n" % (src, extra)
    )


class Probe:
    def __init__(self, args, port):
        self.args = args
        self.port = port
        self.work = pathlib.Path(args.workdir).resolve()
        self.results = pathlib.Path(args.results).resolve()
        self.arms_dir = self.results / "arms"
        self.work.mkdir(parents=True, exist_ok=True)
        self.arms_dir.mkdir(parents=True, exist_ok=True)
        self.arms = []
        self.records = {}
        self.repair_build = None
        self.repair_dll = self.work / "repair_bin" / "RepairProbe.dll"
        self.dotnet = str(pathlib.Path(args.dotnet).resolve())
        self.env = os.environ.copy()
        self.env.update({
            "DOTNET_ROOT": str(pathlib.Path(args.dotnet).resolve().parent),
            "DOTNET_CLI_HOME": str(self.work / "dotnet-home"),
            "NUGET_PACKAGES": str(self.work / "nuget"),
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
            "DOTNET_NOLOGO": "1",
            "DOTNET_SKIP_FIRST_TIME_EXPERIENCE": "1",
        })
        (self.work / "dotnet-home").mkdir(parents=True, exist_ok=True)
        self.server = None

    def run_cmd(self, argv, cwd=None, timeout=600):
        try:
            p = subprocess.run(
                argv,
                cwd=str(cwd) if cwd else None,
                env=self.env,
                text=True,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
            return p.returncode, p.stdout or ""
        except Exception as exc:  # noqa: BLE001 - record harness failures as evidence
            return 127, "Q57_HARNESS_EXCEPTION %s: %s\n" % (type(exc).__name__, exc)

    def start_http(self):
        self.server = ThreadedHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        t = threading.Thread(target=self.server.serve_forever, daemon=True)
        t.start()
        print("Q57_HTTP_READY 127.0.0.1:%d" % self.port, flush=True)

    def stop_http(self):
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()

    def hits_since(self, start):
        with HTTP_LOCK:
            return list(HTTP_LOG[start:])

    def mark(self):
        with HTTP_LOCK:
            return len(HTTP_LOG)

    def run_arm(self, name, xsl_text=None, inline_xsl=None, trusted=None, prepare=None, extra=None):
        arm = self.work / name
        shutil.rmtree(arm, ignore_errors=True)
        arm.mkdir(parents=True, exist_ok=True)
        (arm / "in.xml").write_text("<root/>\n", encoding="utf-8")
        if prepare:
            prepare(arm)
        if inline_xsl is None:
            (arm / "main.xsl").write_text(xsl_text, encoding="utf-8")
            proj = project(xsl_path=str(arm / "main.xsl"), trusted=trusted)
        else:
            proj = project(inline_xsl=inline_xsl, trusted=trusted)
        (arm / "probe.proj").write_text(proj, encoding="utf-8")
        start = self.mark()
        rc, out = self.run_cmd([self.dotnet, "msbuild", "probe.proj", "-t:Run", "-nologo", "-v:m"], cwd=arm)
        hits = self.hits_since(start)
        out_file = arm / "out.xml"
        out_xml = out_file.read_text(encoding="utf-8-sig", errors="replace") if out_file.exists() else ""
        rec = {
            "kind": "msbuild-xsltransformation",
            "arm": name,
            "rc": rc,
            "server_hits": hits,
            "server_hit_count": len(hits),
            "out_exists": out_file.exists(),
            "out_text": out_xml.strip()[:300],
            "remote_canary_in_output": REMOTE_CANARY in out,
            "local_canary_in_output": LOCAL_CANARY in out,
            "script_marker_in_output": SCRIPT_MARKER in out,
        }
        if extra:
            rec.update(extra(arm, out, out_xml))
        (self.arms_dir / (name + ".out")).write_text(out, encoding="utf-8", errors="replace")
        self.arms.append(rec)
        self.records[name] = rec
        print(
            "Q57_ARM name=%s rc=%s hits=%d out=%r"
            % (name, rc, len(hits), rec["out_text"]),
            flush=True,
        )
        return rec

    def build_repair(self):
        src = pathlib.Path(self.args.repair_project).resolve().parent
        dst = self.work / "repair_probe_src"
        shutil.rmtree(dst, ignore_errors=True)
        dst.mkdir(parents=True, exist_ok=True)
        for name in ("RepairProbe.csproj", "Program.cs"):
            (dst / name).write_text((src / name).read_text(encoding="utf-8"), encoding="utf-8")
        csproj = dst / "RepairProbe.csproj"
        text = csproj.read_text(encoding="utf-8")
        text = re.sub(r"<TargetFramework>[^<]+</TargetFramework>",
                      "<TargetFramework>%s</TargetFramework>" % self.args.tfm, text, count=1)
        csproj.write_text(text, encoding="utf-8")
        bin_dir = self.work / "repair_bin"
        rc, out = self.run_cmd(
            [self.dotnet, "build", str(csproj), "-c", "Release", "-o", str(bin_dir), "-nologo"],
            cwd=self.work,
            timeout=900,
        )
        self.repair_build = {"rc": rc, "tfm": self.args.tfm, "output_tail": out[-4000:]}
        (self.results / "repair-build.txt").write_text(out, encoding="utf-8", errors="replace")
        print("Q57_REPAIR_BUILD rc=%s dll=%s" % (rc, self.repair_dll.exists()), flush=True)
        return rc

    def run_repair(self, name, mode, xsl_path, allowed_dir, repair_project):
        start = self.mark()
        if not self.repair_dll.exists():
            rec = {
                "kind": "repair-emulation",
                "arm": name,
                "mode": mode,
                "rc": 127,
                "server_hits": [],
                "server_hit_count": 0,
                "repair_dll_missing": True,
            }
            self.arms.append(rec)
            self.records[name] = rec
            return rec
        argv = [
            self.dotnet, str(self.repair_dll), mode, str(xsl_path), str(allowed_dir),
        ]
        rc, out = self.run_cmd(argv, cwd=self.work, timeout=900)
        hits = self.hits_since(start)
        rec = {
            "kind": "repair-emulation",
            "arm": name,
            "mode": mode,
            "rc": rc,
            "server_hits": hits,
            "server_hit_count": len(hits),
        }
        (self.arms_dir / (name + ".out")).write_text(out, encoding="utf-8", errors="replace")
        self.arms.append(rec)
        self.records[name] = rec
        print("Q57_REPAIR arm=%s mode=%s rc=%s hits=%d" % (name, mode, rc, len(hits)), flush=True)
        return rec

    def run_uriprobe(self, name, uri_text):
        start = self.mark()
        rc, out = self.run_cmd(
            [self.dotnet, str(self.repair_dll), "uriprobe", uri_text, str(self.work)],
            cwd=self.work,
            timeout=300,
        )
        hits = self.hits_since(start)
        rec = {
            "kind": "uri-probe",
            "arm": name,
            "uri": uri_text,
            "rc": rc,
            "server_hits": hits,
            "server_hit_count": len(hits),
            "output_tail": out[-6000:],
        }
        (self.arms_dir / (name + ".out")).write_text(out, encoding="utf-8", errors="replace")
        self.arms.append(rec)
        self.records[name] = rec
        print("Q57_URIPROBE arm=%s rc=%s" % (name, rc), flush=True)
        return rec

    def write_results(self):
        summary = {
            "utc": utc_now(),
            "os": platform.platform(),
            "python": sys.version.split()[0],
            "sdk": self.args.sdk_version,
            "tfm": self.args.tfm,
            "dotnet": self.dotnet,
            "http_port": self.port,
            "repair_build": self.repair_build,
            "records": self.records,
            "arms": self.arms,
        }
        (self.results / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
        with open(self.results / "arms.txt", "w", encoding="utf-8") as f:
            for rec in self.arms:
                f.write("ARM %s kind=%s rc=%s hits=%s\n" % (
                    rec["arm"], rec["kind"], rec["rc"], rec["server_hit_count"]))
                for hit in rec["server_hits"]:
                    f.write("  HIT %s %s\n" % (hit.get("utc"), hit.get("path")))
                for key in (
                    "out_text", "out_exists", "remote_canary_in_output",
                    "local_canary_in_output", "script_marker_in_output",
                ):
                    if key in rec:
                        f.write("  %s=%r\n" % (key, rec[key]))
        return summary


def served_bits(args, env):
    info = {}
    dotnet = str(pathlib.Path(args.dotnet).resolve())
    sdk_dir = pathlib.Path(dotnet).parent
    for label, argv in (
        ("dotnet_version", [dotnet, "--version"]),
        ("dotnet_list_sdks", [dotnet, "--list-sdks"]),
        ("dotnet_list_runtimes", [dotnet, "--list-runtimes"]),
        ("msbuild_version", [dotnet, "msbuild", "-version"]),
    ):
        p = subprocess.run(argv, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        info[label] = {"rc": p.returncode, "text": (p.stdout or "").strip()}
    assemblies = []
    for pattern in ("sdk/*/Microsoft.Build.Tasks.Core.dll", "sdk/*/Microsoft.Build.dll"):
        for p in sorted(sdk_dir.glob(pattern)):
            assemblies.append({
                "path": str(p.relative_to(sdk_dir)),
                "size": p.stat().st_size,
                "sha256": sha256_file(p),
            })
    info["assemblies"] = assemblies
    info["sdk_dir"] = str(sdk_dir)
    (pathlib.Path(args.results) / "served-bits.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    print("Q57_SERVED_BITS " + json.dumps(info, sort_keys=True), flush=True)
    return info


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--os", required=True)
    ap.add_argument("--sdk-version", required=True)
    ap.add_argument("--tfm", required=True)
    ap.add_argument("--dotnet", required=True)
    ap.add_argument("--repair-project", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--unc-host", default="")
    ap.add_argument("--smb-capture", default="")
    args = ap.parse_args()

    os.makedirs(args.results, exist_ok=True)
    probe = Probe(args, 0)
    probe.start_http()
    bits = served_bits(args, probe.env)
    port = probe.port
    base = "http://127.0.0.1:%d" % port
    print("Q57_ENV os=%s sdk=%s tfm=%s" % (args.os, args.sdk_version, args.tfm), flush=True)

    try:
        # Baseline: no include at all. Must succeed and make no HTTP request.
        probe.run_arm(
            "baseline_noinclude",
            xsl_text=(
                '<?xml version="1.0"?>\n'
                '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">\n'
                '  <xsl:template match="/"><out>baseline</out></xsl:template>\n'
                '</xsl:stylesheet>\n'
            ),
        )

        # The core arm: task default (UseTrustedSettings omitted, hence false) and
        # an absolute HTTP xsl:include. Same project shape as a normal consumer.
        probe.run_arm(
            "include_http_default",
            xsl_text=include_xsl(base + "/arm-include-default/mod.xsl"),
        )
        probe.run_arm(
            "include_http_explicit_false",
            xsl_text=include_xsl(base + "/arm-include-false/mod.xsl"),
            trusted="false",
        )
        probe.run_arm(
            "include_http_explicit_true",
            xsl_text=include_xsl(base + "/arm-include-true/mod.xsl"),
            trusted="true",
        )
        probe.run_arm(
            "import_http_default",
            xsl_text=include_xsl(base + "/arm-import/mod.xsl", tag="import"),
        )
        probe.run_arm(
            "include_http_inline_content",
            inline_xsl=include_xsl(base + "/arm-inline/mod.xsl"),
        )

        # Negative controls: these must fail closed and must not hit the server.
        probe.run_arm(
            "document_http_default",
            xsl_text=(
                '<?xml version="1.0"?>\n'
                '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">\n'
                '  <xsl:template match="/"><out><xsl:value-of select="document(\'%s/arm-document/docdata.xml\')/root"/></out></xsl:template>\n'
                '</xsl:stylesheet>\n' % base
            ),
        )
        script_marker_path = probe.work / "script_should_not_exist.marker"
        if script_marker_path.exists():
            script_marker_path.unlink()
        marker_posix = str(script_marker_path).replace("\\", "/")
        probe.run_arm(
            "script_msxsl_default",
            xsl_text=(
                '<?xml version="1.0"?>\n'
                '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform" '
                'xmlns:msxsl="urn:schemas-microsoft-com:xslt">\n'
                '  <msxsl:script language="C#" implements-prefix="msxsl"><![CDATA[\n'
                '    public string q57run() {\n'
                '      System.IO.File.WriteAllText("%s", "%s");\n'
                '      return "script";\n'
                '    }\n'
                '  ]]></msxsl:script>\n'
                '  <xsl:template match="/"><out><xsl:value-of select="msxsl:q57run()"/></out></xsl:template>\n'
                '</xsl:stylesheet>\n' % (marker_posix, SCRIPT_MARKER)
            ),
            extra=lambda arm, out, out_xml: {
                "script_marker_file_exists": script_marker_path.exists(),
            },
        )
        probe.run_arm(
            "roottd_http_default",
            xsl_text=(
                '<!DOCTYPE xsl:stylesheet [ <!ENTITY q57 SYSTEM "%s/arm-roottd/dtd-probe"> ]>\n'
                '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">\n'
                '  <xsl:template match="/"><out>&q57;</out></xsl:template>\n'
                '</xsl:stylesheet>\n' % base
            ),
        )

        # Remote stylesheet that is not XSLT: prove the bytes were fetched but
        # never reflected into the build output.
        probe.run_arm(
            "remote_invalid_content",
            xsl_text=include_xsl(base + "/arm-invalid/invalid.xsl"),
            extra=lambda arm, out, out_xml: {
                "remote_canary_seen_in_build_output": REMOTE_CANARY in out,
            },
        )

        # Redirect following.
        probe.run_arm(
            "remote_redirect_include",
            xsl_text=include_xsl(base + "/arm-redirect/redir"),
        )

        # Legitimate local relative include, absolute file include, missing file and
        # an existing local non-stylesheet file (existence/parse oracle check).
        probe.run_arm(
            "local_relative_include",
            xsl_text=include_xsl("localmod.xsl"),
            prepare=lambda arm: (arm / "localmod.xsl").write_text(valid_module(), encoding="utf-8"),
        )
        shared = probe.work / "shared"
        shared.mkdir(parents=True, exist_ok=True)
        absmod = shared / "absmod.xsl"
        absmod.write_text(valid_module(), encoding="utf-8")
        probe.run_arm(
            "local_absolute_file_include",
            xsl_text=include_xsl(absmod.as_uri()),
        )
        probe.run_arm(
            "local_missing_include",
            xsl_text=include_xsl("missing.xsl"),
        )
        probe.run_arm(
            "local_existing_nonstylesheet_include",
            xsl_text=include_xsl("secret.txt"),
            prepare=lambda arm: (arm / "secret.txt").write_text(LOCAL_CANARY + "\n", encoding="utf-8"),
            extra=lambda arm, out, out_xml: {
                "local_canary_seen_in_build_output": LOCAL_CANARY in out,
            },
        )

        # Repair emulation: the task's actual LoadXslt call shape with (a) the
        # shipped unconditional XmlUrlResolver and (b) a resolver restricted to the
        # stylesheet directory. Local includes must still work under the repair.
        repair_xsl = probe.work / "repair_http.xsl"
        repair_xsl.write_text(include_xsl(base + "/arm-repair/mod.xsl"), encoding="utf-8")
        repair_local = probe.work / "repair_local.xsl"
        repair_local.write_text(include_xsl("localmod.xsl"), encoding="utf-8")
        (probe.work / "localmod.xsl").write_text(valid_module(), encoding="utf-8")
        probe.build_repair()
        probe.run_repair(
            "repair_original_http", "original", repair_xsl, probe.work, args.repair_project)
        probe.run_repair(
            "repair_restricted_http", "repair", repair_xsl, probe.work, args.repair_project)
        probe.run_repair(
            "repair_original_local", "original", repair_local, probe.work, args.repair_project)
        probe.run_repair(
            "repair_restricted_local", "repair", repair_local, probe.work, args.repair_project)

        # Windows-only: UNC include over a synthetic WSL SMB capture share.
        if args.os == "windows" and args.unc_host:
            host = args.unc_host
            unc_arms = [
                ("unc_smb_include_fileuri", "file://%s/E53SHARE/mod.xsl" % host),
                ("unc_smb_include_raw", "\\\\%s\\E53SHARE\\mod.xsl" % host),
            ]
            for arm_name, href in unc_arms:
                probe.run_arm(arm_name, xsl_text=include_xsl(href))
            time.sleep(2)
            cap = pathlib.Path(args.smb_capture)
            capture = read_capture(cap)
            for arm_name, _href in unc_arms:
                rec = probe.records.get(arm_name)
                if rec is not None:
                    rec["smb_capture_present"] = cap.exists()
                    rec["smb_capture_records"] = capture
                    rec["smb_ntlm_record_count"] = len(capture) if isinstance(capture, list) else 0
                    rec["smb_ntlmv2_captured"] = bool(
                        isinstance(capture, list) and any(x.get("looks_like_ntlmv2") for x in capture)
                    )
            # Diagnostics only, after the task arms: resolve the exact URI forms and
            # attempt the resolver/file APIs directly. Any NTLM records captured here
            # are counted after the task arms so they cannot be attributed to the task.
            for arm_name, href in unc_arms:
                probe.run_uriprobe(arm_name + "_uriprobe", href)
                capture_after = read_capture(cap)
                rec = probe.records.get(arm_name + "_uriprobe")
                if rec is not None:
                    rec["smb_capture_present"] = cap.exists()
                    rec["smb_ntlm_record_count_after"] = (
                        len(capture_after) if isinstance(capture_after, list) else 0)
                    rec["smb_ntlmv2_captured_after"] = bool(
                        isinstance(capture_after, list)
                        and any(x.get("looks_like_ntlmv2") for x in capture_after)
                    )
        elif args.os == "windows":
            print("Q57_UNC_SKIP no unc_host supplied", flush=True)

    finally:
        probe.stop_http()
        probe.write_results()

    # Compact assertion summary for quick reading in the run log and JSON.
    r = probe.records
    summary_path = pathlib.Path(args.results) / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8"))

    def ok(name):
        return name in r
    assertions = {
        "baseline_noinclude_success_no_fetch": (
            ok("baseline_noinclude") and r["baseline_noinclude"]["rc"] == 0
            and r["baseline_noinclude"]["server_hit_count"] == 0
        ),
        "default_include_http_success_and_fetch": (
            ok("include_http_default") and r["include_http_default"]["rc"] == 0
            and "included" in r["include_http_default"]["out_text"]
            and r["include_http_default"]["server_hit_count"] > 0
        ),
        "explicit_false_include_http_success_and_fetch": (
            ok("include_http_explicit_false")
            and r["include_http_explicit_false"]["rc"] == 0
            and r["include_http_explicit_false"]["server_hit_count"] > 0
        ),
        "document_blocked_without_fetch": (
            ok("document_http_default") and r["document_http_default"]["rc"] != 0
            and r["document_http_default"]["server_hit_count"] == 0
        ),
        "script_blocked_no_marker": (
            ok("script_msxsl_default") and r["script_msxsl_default"]["rc"] != 0
            and not r["script_msxsl_default"].get("script_marker_file_exists")
        ),
        "roottd_blocked_without_fetch": (
            ok("roottd_http_default") and r["roottd_http_default"]["rc"] != 0
            and r["roottd_http_default"]["server_hit_count"] == 0
        ),
        "remote_invalid_fetched_no_canary_reflection": (
            ok("remote_invalid_content")
            and r["remote_invalid_content"]["server_hit_count"] > 0
            and not r["remote_invalid_content"].get("remote_canary_seen_in_build_output")
        ),
        "local_relative_include_still_works": (
            ok("local_relative_include") and r["local_relative_include"]["rc"] == 0
            and "included" in r["local_relative_include"]["out_text"]
        ),
        "local_nonstylesheet_no_content_reflection": (
            ok("local_existing_nonstylesheet_include")
            and r["local_existing_nonstylesheet_include"]["rc"] != 0
            and not r["local_existing_nonstylesheet_include"].get("local_canary_seen_in_build_output")
        ),
        "repair_probe_built": bool(
            summary.get("repair_build") and summary["repair_build"].get("rc") == 0
        ),
        "repair_original_http_fetches": (
            ok("repair_original_http") and r["repair_original_http"]["server_hit_count"] > 0
        ),
        "repair_restricted_blocks_http": (
            ok("repair_restricted_http") and r["repair_restricted_http"]["server_hit_count"] == 0
            and r["repair_restricted_http"]["rc"] != 0
        ),
        "repair_preserves_local_include": (
            ok("repair_restricted_local") and r["repair_restricted_local"]["rc"] == 0
        ),
    }
    if args.os == "windows" and args.unc_host:
        unc_names = ("unc_smb_include_fileuri", "unc_smb_include_raw")
        assertions["unc_include_any_success"] = any(
            ok(n) and r[n]["rc"] == 0 and "included" in r[n]["out_text"] for n in unc_names
        )
        assertions["unc_ntlmv2_captured"] = any(
            r.get(n, {}).get("smb_ntlmv2_captured") for n in unc_names
        )
    summary["assertions"] = assertions
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    for k, v in assertions.items():
        print("Q57_ASSERTION %s=%s" % (k, "true" if v else "false"), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
