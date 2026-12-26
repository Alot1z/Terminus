# Brief — Terminus unsigned iOS IPA

## Six-field spec (Trueline style)

- **Objective**: produce an unsigned IPA built from the real
  `Revealer-team/Terminus` Xcode project and a verification report, in fork
  `Alot1z/Terminus`, plus this BMad v7 document set.
- **Evidence**: upstream commit `b5756377e387df3cd8c91cf848fa032ff838de3f`,
  archive file inventory, `LICENSE.txt`, vendored licences, source review,
  `tests/audit_static.py` output, workflow run logs, IPA SHA-256, IPA audit
  output.
- **Constraints**: never modify kernel exploit logic or offsets; never add
  permissions; never send device data; no certificate or provisioning profile;
  no GitHub Release without owner approval; keep GPL-3.0 notices and
  attribution; never describe the app as virus-free.
- **Format**: Markdown docs under `docs/bmad/`; Actions artifacts for the IPA,
  `VERIFICATION.md` and `sha256`.
- **Scope**: fork build, diagnostics, CI, verification, docs. Out of scope:
  device-side install, exploit development, new device support, signing.
- **Failure rule**: if a value cannot be read or a check cannot run, label it
  "unavailable", "NOT TESTED" or "BLOCKED" and say why. Do not invent results.

## Person and device

- Person: SADNESS. Has iPhone 15 Pro (`iPhone16,1`) on iOS 27.0.1 and no Mac.
- Goal: sideload the real app and see the real result.

## Tools available in this cloud chat

- The PC is offline. No PC tools are available: no agent-tools MCP,
  mcp-gateway, hooks, Wolfram, hardground-botkeep, or `.agent-tools` skills.
- GitHub integration tools are available and were used for reads, archive
  download, fork creation, file commits and workflow inspection.
- Skills requested by name: `hill-climb` and `trueline` exist in the account
  skill list and were read. `memory-palace`, `plan-check` and the BMad v7
  skills were not found in the cloud skill list, so this doc set was written
  directly under `docs/bmad/`. The Trueline CLI (`bin/trueline.mjs`) and the
  Hill-climb script (`scripts/climb.py`) are not present in this workspace, so
  their tooling was not executed.

## First-deliverable gate

The intake, licence audit, security review, buildability verdict and plan are
in `intake.md`, `licence-audit.md`, `security-review.md`, `architecture.md`
and `stories.md`.
