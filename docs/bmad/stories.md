# Stories

Status legend: DONE = done and checked here. BLOCKED = needs a resource not
available here. NOT TESTED = not run.

## S1 Intake and provenance — DONE

- Record upstream URL, branch, commit SHA, file inventory, profile table.
- Evidence: `intake.md`, GitHub repository metadata, archive download.

## S2 Licence audit — DONE

- Read GPL-3.0 text, vendored MIT licences, readme licence and credits.
- Evidence: `licence-audit.md`.

## S3 Security review — DONE (static)

- Inspect project file, sources, network use, permissions, build phases.
- Evidence: `security-review.md`.

## S4 Fork — DONE

- Fork `Revealer-team/Terminus` to `Alot1z/Terminus` with the GitHub tool.

## S5 Diagnostic screen — DONE in source; device result NOT TESTED

- Show model, iOS version, OS build (or unavailable), target table match,
  initialization status.
- No new permission, no new network use.
- Evidence: `src/main.m`, CI static audit, IPA string check.

## S6 CI build of unsigned IPA — see review record

- Build on free macOS runner with signing disabled.
- Evidence: workflow run, `toolchain.txt`, `xcodebuild.log`.

## S7 Verification and artifacts — see review record

- IPA audit, SHA-256, report, artifact upload, no Release.

## S8 Device install and RUN TESTS on iPhone16,1 — NOT TESTED

- Needs SADNESS's phone and a sideload tool. Expected result from code: FAIL,
  status -4, `unsupported exact target iPhone16,1/<build>`, no kernel
  initialization and no network download.
