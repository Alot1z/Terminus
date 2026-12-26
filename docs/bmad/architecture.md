# Architecture

## Components

```
Terminus.xcodeproj (target Terminus, arm64e, iOS 27.0)
  src/main.m            UI: diagnostic header, RUN TESTS, status label
  sources/krw/          KRW API, target profiles, HWX templates, transport
  sources/kaslr/        freed-page KASLR slide resolver
  third_party/          libgrabkernel2 + partial (MIT, vendored)
  resources/*.hwx       7 ANE templates (hashed)
.github/workflows/build-unsigned-ipa.yml   CI build + package + verify
scripts/verify_ipa.py   IPA audit and report writer
```

## Build flow (CI)

1. `actions/checkout@v4` (depth 0) on `macos-15-intel`.
2. Record source provenance (fork commit, upstream commit, run URL).
3. List installed Xcode bundles; if one has iOS 27+ SDK, select it.
4. Run `tests/audit_static.py`, `demo/tests/audit_static.py`, a profile-table
   check and `py_compile` on the verify script.
5. `xcodebuild` with `-target Terminus -configuration Release -sdk iphoneos
   ARCHS=arm64e CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO
   CODE_SIGN_IDENTITY="" DEVELOPMENT_TEAM=""`.
6. Copy `Terminus.app` to `Payload/` and zip to `Terminus-unsigned.ipa`.
7. `verify_ipa.py` checks structure, hashes, Info.plist, architecture,
   signature state, embedded URLs and diagnostic markers; writes
   `VERIFICATION.md` and `.sha256`.
8. Upload IPA, report, hashes, licence copies, modifications note and logs
   as one artifact.

## Diagnostic screen

`src/main.m` reads `hw.machine` and `kern.osversion` with `sysctlbyname`, and
`UIDevice.systemVersion`. Values are checked as short printable identifiers;
otherwise they show `unavailable`. A display-only copy of the 8 exact pairs
from `target_profile.m` decides the "Target table" line. The
"Initialization:" label shows `not run`, `running`, `ready`, or
`failed (status N): message`. Upstream run logic is unchanged apart from
setting that label.

## Compatibility behaviour on unsupported devices

`KRWTargetProfileFind` compares `hw.machine` and `kern.osversion` exactly.
On `iPhone16,1` (any build) it returns NULL. `initializeWithError` fails with
`unsupported exact target <model>/<build>` before loading templates, before
KASLR and before any network download. `krw_init` maps this to
`KRWStatusPrimitiveFailed` (-4). The screen shows `== FAIL ==`, the line
`KRW_API FAIL status=-4 unsupported exact target iPhone16,1/<build>` and
`Initialization: failed (status -4): ...`.
