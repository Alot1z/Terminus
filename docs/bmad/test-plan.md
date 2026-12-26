# Test plan

## Local (cloud VM, this session)

| Check | Command | Result |
| --- | --- | --- |
| Upstream static audit | `python3 tests/audit_static.py` | PASS |
| Demo static audit | `python3 demo/tests/audit_static.py` | PASS |
| Profile table count and `iPhone16,1` absence | regex over `target_profile.m` | 8 pairs; `iPhone16,1` absent |
| Template SHA-256 | `sha256sum resources/*.hwx` | match `tests/audit_static.py` |
| Fork static audits after edits | both scripts | PASS |

## CI (GitHub-hosted `xcode-27` runner)

1. Record macOS, Xcode, iOS SDK, runner image.
2. Both upstream static audits.
3. Profile-table check (8 exact pairs, `iphone16,1_present=False`).
4. `py_compile scripts/verify_ipa.py`.
5. `xcodebuild` Release, `-sdk iphoneos ARCHS=arm64e`, signing disabled.
   Fail on any compiler error.
6. Package `Terminus-unsigned.ipa`.
7. `verify_ipa.py`:
   - IPA SHA-256.
   - Entries only under `Payload/`; required files present; no
     `_CodeSignature`; no `embedded.mobileprovision`.
   - `Info.plist`: bundle id `com.0xjohnny.Terminus`, no `NS*UsageDescription`.
   - 7 template hashes match.
   - `lipo -info` includes arm64e; `codesign -d` shows no signature.
   - Diagnostic strings and 8 target pairs present in the binary.
   - List embedded `http(s)://` URL strings.
8. Upload artifact `Terminus-unsigned-ipa-and-verification`.

## Not testable here

- On-device launch, RUN TESTS, sideload re-signing, iOS 27 behaviour.
- Full runtime audit of network calls on device.
- `xcodebuild test`: upstream has no Xcode test target; audits are the tests.

## Expected device result on iPhone16,1 / iOS 27.0.1

From code inspection only: profile lookup fails before any exploit step,
network request or template work. Screen shows FAIL and status -4 with
`unsupported exact target iPhone16,1/<build>`. Not tested on hardware.
