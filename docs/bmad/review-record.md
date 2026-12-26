# Review record

## 2026-12-26 — intake, licence, security (pre-build)

- Upstream SHA `b5756377e387df3cd8c91cf848fa032ff838de3f` confirmed from GitHub.
- Fork created: `Alot1z/Terminus`.
- Licence: GPL-3.0 plus readme-stated exception, MIT vendored libraries; kept.
- Security: no telemetry, no credential collection; runtime HTTPS only to
  `api.appledb.dev` and Apple firmware CDN inside the KASLR kernelcache path;
  not reached on an unsupported target. Static review only.
- Toolchain limit: Xcode 27 / iOS 27 SDK is required because deployment
  target is 27.0. Availability on the free runner was the main build risk.
- Build plan written. No phase marked complete before its check ran.

## Build attempts

| Run | Runner | Result | Evidence |
| --- | --- | --- | --- |
| [51968309643](https://github.com/Alot1z/Terminus/actions/runs/51968309643) | `macos-15-intel` | FAILED in compile | Runner had Xcode 16.4 (16F6), iOS 18.5 SDK. `krw.m:117` and `krw.m:119` static assertions failed: `sizeof(struct vm_statistics64)` is not 416 and count is not 104 on that SDK. Artifact has `toolchain.txt`, `xcodebuild.log`, audit PASS logs. |
| [51970060398](https://github.com/Alot1z/Terminus/actions/runs/51970060398) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`, no runner assigned. |
| [51972024299](https://github.com/Alot1z/Terminus/actions/runs/51972024299) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51973130388](https://github.com/Alot1z/Terminus/actions/runs/51973130388) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51974099867](https://github.com/Alot1z/Terminus/actions/runs/51974099867) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51974529561](https://github.com/Alot1z/Terminus/actions/runs/51974529561) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51975015756](https://github.com/Alot1z/Terminus/actions/runs/51975015756) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51975502854](https://github.com/Alot1z/Terminus/actions/runs/51975502854) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51976043585](https://github.com/Alot1z/Terminus/actions/runs/51976043585) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51977601832](https://github.com/Alot1z/Terminus/actions/runs/51977601832) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51978092689](https://github.com/Alot1z/Terminus/actions/runs/51978092689) | `xcode-27` | CANCELLED, 0 steps | `runner_id: 0`. |
| [51976987988](https://github.com/Alot1z/Terminus/actions/runs/51976987988) | `macos-26` (probe branch) | CANCELLED, 0 steps | `runner_id: 0`. |

All zero-step cancellations waited about 15 minutes, had `runner_id: 0`, empty
steps and no logs. This matches the documented GitHub-hosted macOS capacity
shortage in late December 2026, not a workflow or project error. The last
dispatched run [51979113278](https://github.com/Alot1z/Terminus/actions/runs/51979113278)
was still queued when this record was written.

## Gate results

- Build gate: BLOCKED by hosted runner capacity on `xcode-27`.
- Package/verify gate: NOT TESTED (no IPA was produced).
- Device gate: NOT TESTED.
- No GitHub Release was created.

## What is ready for the owner

The fork `Alot1z/Terminus` at commit
`4667e70657cbd45780dfa62d2efcde424a1149dc` contains the verified workflow,
scripts, diagnostic screen and docs. Dispatch `.github/workflows/build-unsigned-ipa.yml`
(or re-run a cancelled attempt) when an `xcode-27` runner is assigned. Expected
artifacts: `Terminus-unsigned.ipa`, `VERIFICATION.md`, `.sha256`, licence
copies, logs.
