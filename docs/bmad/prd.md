# PRD — Terminus unsigned IPA for iOS 27 device diagnostics

## Problem

SADNESS has an iPhone 15 Pro (`iPhone16,1`) on iOS 27.0.1 and no Mac. He wants
an unsigned IPA built from real upstream source and an honest report of what
the app can do on his device.

## Users

- SADNESS: installs the IPA with a sideload tool and reads the screen.

## Requirements

1. Build the real `Terminus.xcodeproj` for device with signing disabled, on a
   free GitHub-hosted macOS runner.
2. Keep upstream app behaviour, frameworks, resources, extensions, bundle id
   and entitlements. Upstream has no extensions and no entitlements file.
3. Add a minimal diagnostic screen: device model identifier, iOS version, OS
   build when it can be read reliably, exact target table match, and
   initialization status. Label unreadable values "unavailable".
4. Add no permissions and send no device data anywhere new.
5. Run available tests and inspect build logs.
6. Audit IPA structure and entitlements, compute SHA-256, record source SHA,
   toolchain, dependency versions and workflow run.
7. Upload the IPA and verification report as Actions artifacts.
8. Do not create a GitHub Release without owner approval.
9. Preserve GPL-3.0 notices, exceptions and third-party attribution.
10. Report honestly on compatibility.

## Acceptance criteria

- Workflow run succeeds on a macOS runner and produces an `.ipa`.
- IPA contains `Payload/Terminus.app/Terminus`, `Info.plist`, all 7 `.hwx`
  templates with matching hashes, and no `_CodeSignature` or
  `embedded.mobileprovision`.
- Binary contains arm64e and the diagnostic strings.
- SHA-256 is recorded in the report and artifact list.
- Report states that `iPhone16,1` is not in the 8-row exact profile table and
  that the expected result of RUN TESTS is status -4 with
  `unsupported exact target`.
- No GitHub Release is created.

## Compatibility boundary

Supported device/build pairs are fixed by `sources/krw/target_profile.m`:
`ipad16,1-24B156`, `iphone12,1-24B156`, `iphone12,3-24B156`,
`iphone12,8-24B156`, `iphone12,8-24A446`, `iphone19,2-24A446`,
`iphone19,4-24C65`, `iphone19,4-24A94425`. `iPhone16,1` is not supported by
the upstream code at this commit.
