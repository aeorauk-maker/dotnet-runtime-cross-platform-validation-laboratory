# esc2-009 R2 synthetic/inert Base64Url lab

Owner-only synthetic reproduction lab for the EOP-009 escalation. It uses only stock installed
.NET 11.0.1 / 10.0.16 `System.Buffers.Text.Base64Url` and a synthetic in-process application model.
No real Microsoft service, credential, customer data or production system is contacted.
The macOS arm is a root-deployment lab run inside the ephemeral GitHub-hosted runner and cleans up
its synthetic `/private/var/root/esc2009` files and LaunchDaemon. The Ubuntu arm checks the x64
AVX2 store and the deterministic zero overrun byte on hardware.
