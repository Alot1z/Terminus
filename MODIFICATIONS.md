# Modifications to Terminus

This repository is a fork of
[Revealer-team/Terminus](https://github.com/Revealer-team/Terminus) at commit
`b5756377e387df3cd8c91cf848fa032ff838de3f` (branch `main`).

Terminus is licensed under GNU GPL-3.0. The upstream readme also states
exceptions for Dopamine and any open-source MIT-licensed forks derived from
Dopamine. This fork does not relicense Terminus and keeps `LICENSE.txt`,
`third_party/libgrabkernel2/LICENSE` and `third_party/partial/LICENSE`.

## Changed on 2026-12-26 (GPL-3.0 section 5a notice)

- `src/main.m`: added a diagnostic header (device model identifier, iOS
  version, OS build when readable, exact target table match) and an
  initialization status label. Unreadable values show "unavailable".
  Added a GPL-3.0 / no-warranty / source notice to the screen.
- `Terminus.xcodeproj/project.pbxproj`: not changed. The workflow bundles
  `LICENSE.txt`, the two third-party licence texts and `MODIFICATIONS.md`
  next to the IPA in the Actions artifact.
- `.github/workflows/build-unsigned-ipa.yml`: new workflow that builds the
  app for device with code signing disabled and uploads an unsigned IPA plus
  verification report and licence copies as Actions artifacts. Actions are
  pinned to commit SHAs, the token is read-only, `xcode-27` is the default
  runner with `xcode-27-xlarge` as a manual fallback, and a missing iOS 27
  SDK is a hard error.
- `scripts/verify_ipa.py`: new script that audits the IPA structure, hashes,
  Info.plist, signature state and embedded diagnostic markers.
- `docs/bmad/`: project documents, including `security-audit-002.md`.

## Not changed

- Kernel read/write exploit logic, ANE templates, offsets, target profile
  table (`sources/krw/target_profile.m`), KASLR resolver, vendored
  `libgrabkernel2` and `partial`, and the `demo/` project.
- Bundle identifier `com.0xjohnny.Terminus`, deployment target iOS 27.0,
  frameworks (UIKit, IOKit), and app icon.
- No entitlement file was added. No permission or usage-description key was
  added to `src/info.plist`.

## Build

The build uses a free GitHub-hosted macOS runner. See
`.github/workflows/build-unsigned-ipa.yml`. No certificate or provisioning
profile is used.
