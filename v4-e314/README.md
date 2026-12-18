# V4-E314 inert local-lab material

Cell V4-E314. Synthetic/inert only.

- `linux.sh` — Ubuntu two-principal lab (stock `dotnet dev-certs`), forced-EXDEV
  directory link, victim-owned repo directory link, FIFO PFX password-stall,
  pre-existing destination object, and default-export controls.
- `attacker.py` — lower-privileged helper; creates synthetic markers and links,
  reads `/proc/<pid>/cmdline` for a stalled stock export, verifies PEM/PFX key
  material by public-key digest. Prints sizes and SHA-256 values only.
- `windows.ps1` / `windows-atk.ps1` — Windows two-principal lab (standard user
  vs developer/runner account): pre-planted hardlinks, unprivileged directory
  junction, file symlink (Developer Mode), and default-export control.

No real target, credential, customer data, paid-case text, filing, or network
service is used. Certificates and passwords are synthetic and generated inside
the disposable runner.
