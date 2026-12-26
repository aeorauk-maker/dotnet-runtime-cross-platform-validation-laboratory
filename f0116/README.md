# F-0116 round-2 lab (Kestrel HTTP/2 cut DATA frame)

Public-runner version of the F-0116 escalation harness. All .NET binaries are built from the
unmodified stock sources at `srv/`, the stock `Microsoft.AspNetCore.Server.Kestrel` runtimes
10.0.16 / 11.0.1 are used, and the gateways are unmodified stock releases (Envoy 1.40.2,
YARP 2.3.0, Traefik 3.5).

Entry points:

* `.github/workflows/f0116-r2-20261226.yml` — `workflow_dispatch` with `suite = x64 | controls | gwonly | gateways`.
* `ci/bootstrap.sh` — builds the lab image, the two runtime binaries, YARP, extracts Envoy/Traefik, assembles `/w` and records hashes.
* `jobs/` — per-run job lines.
* `runners/` — `runlocal.sh` (two-port set-up B), `run_gwonly.sh` (all traffic through Envoy).
* `gwonly/gwonly.py` — anonymous final-app client: unfinished `/prices` uploads + 360 KB `/catalogue` downloads, verifies leaked bearer tokens via `/me`.
* `yarp/` — stock YARP 2.3.0 front (port 9000) forwarding to stock Kestrel HTTPS h2 (8443).
* `src/` — the final harness (same target code as the finding pack; measurement-only env flags).

Suites are labelled on the results (`A*` = attack, `G*` = abort-on-event-63 guard, `NP*` = no-pressure,
`B*` = second independent run with the live chain, `GWF*` = gateway-only, `YARP*/TRAEFIK*` = gateway reruns).
