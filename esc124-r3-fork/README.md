# ESC-124 R3 — fork payload (inert, synthetic)

This directory is added by a **fork pull request** in an owner-authorized, inert escalation fixture.
It exists only to exercise the artifact trust boundary between an untrusted `pull_request` run
(read-only token, no secrets) and a privileged `workflow_run` job.

- `payload.targets` — replaces the build asset inside a copy of a public fixture package.
- `payload.sh` — inert payload: writes a marker file, reads a synthetic `0600` credential in the
  executing account's home, hashes a synthetic environment secret, writes one file outside the
  project. No network, no real secret, no customer data.

Both files are byte-identical to the payload used by the same round's non-CI arms, so the only
variable is the delivery channel.

Re-synchronised after the base fixture fix (inert).

Resync 2 after the consumer fixture fix (inert).
