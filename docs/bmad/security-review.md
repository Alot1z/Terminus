# Security review

Scope: static review of the upstream tree at
`b5756377e387df3cd8c91cf848fa032ff838de3f` and the fork changes. No dynamic
analysis and no on-device test were possible here.

## Build system

- Single Xcode project, manual `project.pbxproj`, one target `Terminus`, no
  shell script build phases, no run scripts, no package managers, no
  submodules, no binary frameworks.
- Build settings: `IPHONEOS_DEPLOYMENT_TARGET = 27.0`, `SDKROOT = iphoneos`,
  `PRODUCT_BUNDLE_IDENTIFIER = com.0xjohnny.Terminus`, header search paths
  inside the repo, `OTHER_LDFLAGS = -lcompression -lz`.
- No `DEVELOPMENT_TEAM`, no entitlements file, no provisioning profile
  settings, no `/Users/` paths.
- Build-time network dependencies: GitHub Actions `actions/checkout@v4` and
  `actions/upload-artifact@v4` (pinned by tag, not SHA), plus the
  GitHub-hosted runner image and the preinstalled Xcode/iOS SDK. No other
  download happens during the build. Third-party source is vendored and pinned
  by commit in `third_party/README.md`.

## App permissions and entitlements

- `src/info.plist` has no `NS*UsageDescription` keys, no background modes, no
  URL schemes, no ATS exceptions. It sets `UIFileSharingEnabled` and
  `LSSupportsOpeningDocumentsInPlace` (upstream, unchanged).
- Upstream has no entitlements file. The unsigned build has no signature and
  no entitlements. Sideload tools add their own signature and entitlements at
  install time.

## Network behaviour (runtime, upstream code)

- `third_party/libgrabkernel2/src/appledb.m` fetches
  `https://api.appledb.dev/ios/<os>;<build>.json` (or `main.json.xz`) over an
  ephemeral `NSURLSession` with a timeout, validates HTTP 200-299, and reads a
  firmware URL from the JSON. It then fetches the IPSW from Apple's firmware
  CDN (hosts `updates.cdn-apple.com`, `adcdownload.apple.com`,
  `download.developer.apple.com`, `developer.apple.com`) through
  `partial.m`, which downloads ZIP byte ranges over HTTPS.
- `sources/krw/krw.m` calls `grab_kernelcache_for` for the current OS/build
  and model only when no cached or bundled kernelcache is usable.
- Uploaded data: only the device model identifier, OS name and build number
  in the `api.appledb.dev` path, and standard HTTPS requests to Apple's CDN.
  The download is saved to the app's `Caches/Kernelcaches` directory. No
  telemetry, analytics, crash reporting or credential collection was found.
- Important for `iPhone16,1`: `KRWContext initializeWithError` looks up the
  exact device/build profile first and fails with `unsupported exact target`
  before any template load, KASLR work, kernelcache download or network call.
  So on an unsupported device the app makes no network request from this
  path. The diagnostic screen itself makes no network call.
- The `demo/` app opens local `AF_INET` loopback sockets for RemoteCall. It is
  not part of the `Terminus` target and is not built into the IPA.

## File access and data writing

- App writes logs/report files under its `Documents` directory and caches
  KASLR data and kernelcache under `Caches` (upstream `krw.m`, `transport.m`).
- No access outside the app container was found.
- The exploit path reads and writes kernel memory by design. This review does
  not change it.

## Malicious-code review

- No obfuscated code, no embedded executables, no remote code loading, no
  hardcoded credentials, no exfiltration endpoints other than the documented
  appledb/Apple requests.
- The `.hwx` templates are validated against 7 pinned SHA-256 hashes by
  `tests/audit_static.py` and again in IPA verification.
- This statement covers only the files and checks listed here. The app is not
  described as virus-free.
