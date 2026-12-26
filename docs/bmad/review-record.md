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

## Build and verification record

Filled after the workflow run; see the final verification summary in the chat
report and the Actions artifact `VERIFICATION.md` for the authoritative log,
toolchain, SHA-256 and run URL.
