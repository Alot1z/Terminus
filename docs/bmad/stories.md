# Stories

Status legend: DONE = done and checked. BLOCKED = needs a resource not
available here. NOT TESTED = not run.

## S1 Intake and provenance — DONE

- Recorded upstream URL, branch, commit SHA, file inventory, profile table.
- Evidence: `intake.md`, GitHub repository metadata, archive download.

## S2 Licence audit — DONE

- Read GPL-3.0 text, vendored MIT licences, readme licence and credits.
- Evidence: `licence-audit.md`.

## S3 Security review — DONE (static)

- Inspected project file, sources, network use, permissions, build phases.
- Evidence: `security-review.md`.

## S4 Fork — DONE

- Forked `Revealer-team/Terminus` to `Alot1z/Terminus` with the GitHub tool.

## S5 Diagnostic screen — DONE in source; device result NOT TESTED

- Shows model, iOS version, OS build (or unavailable), target table match,
  initialization status.
- No new permission, no new network use.
- Evidence: `src/main.m`, CI static audits, workflow run 51968309643 logs.
- Compile success of `main.m` under iOS 27 SDK: NOT TESTED (no runner got
  that far).

## S6 CI build of unsigned IPA — BLOCKED

- First attempt on `macos-15-intel` reached `xcodebuild` and failed at
  upstream static assertions because that runner has Xcode 16.4 / iOS 18.5.
- Switched to `xcode-27`. Twelve subsequent attempts were cancelled before
  any step ran (`runner_id: 0`) because GitHub did not assign an arm64
  macOS runner. One run was still queued at hand-off.
- Evidence: `review-record.md`, runs 51968309643 to 51979113278.

## S7 Verification and artifacts — NOT TESTED

- IPA audit and SHA-256 cannot run until the build succeeds. The verifier
  script compiles and is wired into the workflow.

## S8 Device install and RUN TESTS on iPhone16,1 — NOT TESTED

- Needs an IPA, SADNESS's phone and a sideload tool.
- Expected from code inspection only: profile lookup fails before exploit,
  network or template work. Screen shows FAIL, status -4,
  `unsupported exact target iPhone16,1/<build>`.
