# Security audit TERMINUS-AUDIT-002

Date: 2026-12-26. Repo: `Alot1z/Terminus`, branch `main`, HEAD
`0bffe4db8a287a636f47b901674f30036d887d16`. Upstream base:
`Revealer-team/Terminus` at `b5756377e387df3cd8c91cf848fa032ff838de3f`.

Result: no stealer, backdoor, keylogger, persistence daemon or data upload
found in the Terminus app target. The risks are listed per file group below.

## Audit method

- Read every file in `src/`, `sources/`, `third_party/libgrabkernel2/`,
  `third_party/partial/`, `demo/app/`, the 7 `.hwx` templates, both Xcode
  projects, the workflow, `scripts/verify_ipa.py` and the test scripts.
- Ran a full-tree API scan for keychain, photos, contacts, SMS, clipboard,
  location, vendor/ad IDs, pasteboard, launchd, `NSTask`/`system`/`popen`/
  `posix_spawn`, keylogging, screen capture, base64 decoding, shell pipes,
  sockets, `NSURLSession`, and URL/IP literals.
- Decoded the only base64 string in app code (`KRWCloneMLIRBase64`).
- Compared the fork tree against the upstream archive with `diff -rq`.
- `hill-climb` and `trueline` were applied by name: change only what a check
  can confirm, and keep claims tied to observed evidence.

Tools that were not reachable: agent-tools MCP, mcp-gateway, live hooks,
context-mode, on-disk `.agent-tools` skills, and the PC side (offline). The
`hill-climb` and `trueline` skill CLIs are not installed. In this session the
`wolfram` and `hardground-botkeep` MCP servers did answer; they were not needed
for the audit.

## Fork diff against upstream

`diff -rq` shows only these differences:

| Path | Kind | Reason |
| --- | --- | --- |
| `src/main.m` | modified | Diagnostic header (model, iOS version, OS build, target-table match, initialization state) and GPL/no-warranty/source notice. |
| `.github/workflows/build-unsigned-ipa.yml` | added | Unsigned device build, toolchain check, audits, IPA verify, artifact upload. |
| `scripts/verify_ipa.py` | added | IPA structure, template hash, Info.plist, arch, signature and marker checks. |
| `MODIFICATIONS.md` | added | GPL-3.0 section 5a modification notice. |
| `docs/bmad/*.md` | added | BMad v7 documents and this audit. |

No change to `Terminus.xcodeproj/project.pbxproj`, `src/info.plist`,
`sources/`, `third_party/`, `demo/`, `resources/`, `tools/`,
`device_profiles/`, `readme.md`, `LICENSE.txt` or the tests.

## Verdict per file group

| File group | Verdict | Evidence |
| --- | --- | --- |
| `src/main.m` | PASS | Reads only `hw.machine`, `kern.osversion`, `UIDevice.systemVersion` (`SystemValue`, header). Shows them on screen only. No network, no file writes, no permissions, no third-party calls, no encoded payload. |
| `src/info.plist` | PASS | No `NS*UsageDescription` keys, no background modes, no ATS/network keys, no URL schemes. `UIFileSharingEnabled` and `LSSupportsOpeningDocumentsInPlace` are `true` from upstream. |
| `sources/krw/krw.m` | PASS (RISK by design) | Kernel read/write primitive only. Imports `CommonDigest.h` and calls `CC_SHA256` (line 352) for a local hash. Files: `Documents/krw-probe.txt`, `Documents/krw-slide-cache.plist`, `Caches/Kernelcaches/kernelcache.*.im4p`. No socket client/server, no HTTP, no identifiers, no other path writes. |
| `sources/krw/transport.m` | PASS (RISK by design) | `KRWCloneMLIRBase64` (line 32) decodes to a 1917-byte MLIR 22.0.0g envelope with only ANE/MPS metadata and `h14g` to `h12g` retarget; no URLs, no executable payload. `dlopen` loads the system `AppleNeuralEngine` framework (line 531). Writes its own ANE packages under `Application Support/krw-models` and removes them after unload. Load journal goes to `Documents/krw-load-journal.txt`. |
| `sources/krw/krw_api.m`, `hwx_layout.m`, `libkrw_conformance.m`, `target_profile.m`, headers | PASS | Layout math, profiling, conformance only. No network, no identifiers, no data reads. |
| `sources/kaslr/kaslr_slide.c`, `leak.c` | PASS | `leak.c` creates one temp file in the app Documents directory (passed from `krw.m`), sets `com.apple.decmpfs`/`UF_COMPRESSED`, reads freed pages, and unlinks it in teardown. `kaslr_slide.c` maps the kernelcache path it is given and sets `KSLIDE_KC`. No network, no outside-container writes. |
| `third_party/libgrabkernel2/src/appledb.m` | RISK | HTTPS to `https://api.appledb.dev/ios/...` (lines 16, 22), with the OS name and build number in the URL path. The firmware URL comes from the API JSON and is not restricted to Apple hosts (only auth-required hosts are skipped, line 19). No upload of files, contacts or device secrets. |
| `third_party/libgrabkernel2/src/grabkernel.m`, `utils.m` | PASS (RISK only via appledb) | Reads `hw.product`, `kern.osversion`, `hw.target`; downloads the kernelcache and writes it to the path given (`Caches/Kernelcaches`). No other network or file writes. |
| `third_party/partial/src/partial.m` | PASS | Byte-range HTTPS requests to the firmware URL only (HEAD and `Range: bytes=...`). No uploads, no other hosts. |
| `resources/*.hwx` (7 files) | PASS | SHA-256 matches `tests/audit_static.py`. Binary MLIR envelopes, low entropy, no URLs, no shellcode strings. |
| `demo/app/**` | RISK (not in IPA) | Not compiled into the Terminus target (`Terminus.xcodeproj` source list has no `demo/` files). It does remote calls into SpringBoard through the kernel primitive and installs an overlay that stays after exit (`readme.md` Demo section; `content_view.swift:76-83` calls `exit(0)`). No keychain/photos/contacts/pasteboard/location/identifier or network API found. |
| `tools/**` | NOT SHIPPED | Developer-only Python/C++ helpers. `inspect_desc_extended.cpp` and `inspect_value.cpp` `dlopen` system ANEServices on a Mac. Not in any app target. |
| `.github/workflows/build-unsigned-ipa.yml` | PASS after fix | See below. `permissions: contents: read`, both Actions pinned to commit SHAs, no `curl`/`wget`, no base64, no secrets, no Release step. |
| `scripts/verify_ipa.py`, tests | PASS | Offline checks only. Runs `lipo`, `otool`, `codesign` locally; no network. |
| `docs/bmad/**`, `MODIFICATIONS.md` | PASS | Text only. |

### Network and identifier summary for the app target

- Only network path: supported device with no bundled kernelcache ->
  `api.appledb.dev` lookup -> kernelcache download from the returned URL
  (normally an Apple firmware CDN host). On `iPhone16,1` the target profile
  check fails first, so this path is not reached.
- No keychain, photos, contacts, SMS, clipboard, location, microphone, camera,
  IDFV/IDFA, or contact data access anywhere in app code.
- No uploads. No writes outside the app container. No launchd jobs, no
  background execution, no keylogging, no screen capture.
- The app is a kernel read/write tool by design. On a supported device,
  `krw_kreadbuf`/`krw_kwritebuf` can read or change kernel memory. That is
  the intended function, not a hidden feature.

## Workflow security review

- `permissions: contents: read` at workflow level. No write permission.
- `actions/checkout` pinned to `11bd71901bbe5b1630ceea73d27597364c9af683`
  (v4.2.2).
- `actions/upload-artifact` pinned to
  `ea165f8d65b6e75b540449e92b4886f43607fa02` (v4.6.2).
- Every `run:` step is inline shell that calls `sw_vers`, `xcodebuild`,
  `git`, `python3`, `zip`, `sha256sum`, `cp`. No `curl`/`wget` to shell, no
  base64 payload, no secret use, no exfiltration.
- No GitHub Release job or step.

## Runner labels and build inputs

- Labels that carry Xcode 27 / iOS 27 SDK: `xcode-27` (default) and
  `xcode-27-xlarge`, arm64 only. `xcode-27-beta` is not a current GitHub
  label. `macos-26` has Xcode 26.0.1-26.6 and iOS 26.x SDKs only.
- The workflow keeps `runs-on: xcode-27` as default and adds a
  `workflow_dispatch` choice for `xcode-27-xlarge` as manual fallback. It now
  fails with an explicit error if no installed Xcode has an iOS 27 SDK, so
  the `IPHONEOS_DEPLOYMENT_TARGET = 27.0` requirement is never lowered.
- The Terminus target uses 12 Objective-C/C source files and no Swift, no
  SPM/CocoaPods/Carthage packages. It needs only the iOS 27 SDK, UIKit,
  IOKit, `libcompression` and `libz`. The job downloads no tool or package;
  Xcode comes preinstalled in the runner image.
