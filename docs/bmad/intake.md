# Intake record

## Upstream

- URL: https://github.com/Revealer-team/Terminus (public, not archived)
- Default branch: `main` (only branch; unprotected)
- Exact commit SHA: `b5756377e387df3cd8c91cf848fa032ff838de3f`
  - Message: "Document tested Terminus devices" (2026-12-26T03:50:42Z)
- Fork used for build: https://github.com/Alot1z/Terminus
  - Created through the GitHub integration tool on 2026-12-26.
- Archive used: `codeload.github.com/Revealer-team/Terminus/legacy.zip/b5756377...`
- The README-only copy `tec-ali/Terminus-ipa` was not used.

## File inventory (100 files, about 3.7 MB uncompressed)

- Root: `.gitignore`, `LICENSE.txt`, `readme.md`
- `Terminus.xcodeproj/project.pbxproj` (single app target `Terminus`)
- `src/`: `info.plist`, `main.m`, `assets.xcassets/appicon.appiconset/terminus-1024.png`
- `sources/krw/`: `krw.h`, `krw_internal.h`, `krw.m` (300 KB), `krw_api.m`,
  `hwx_layout.h/.m`, `libkrw_conformance.h/.m`, `target_profile.h/.m`,
  `transport.h/.m`
- `sources/kaslr/`: `kaslr_slide.c/.h`, `kaslr_log.h`, `leak.c/.h`
- `resources/`: 7 `.hwx` ANE templates
- `third_party/`: `README.md`, `libgrabkernel2/` (MIT, 3 sources + 3 headers +
  LICENSE), `partial/` (MIT, 1 source + 2 headers + LICENSE)
- `device_profiles/`: 7 JSON files and `readme.md`
- `demo/`: separate `Demo.xcodeproj` and sources (not part of `Terminus` target)
- `tools/`: profile derivation and model-building helpers (not compiled in)
- `tests/audit_static.py`, `demo/tests/audit_static.py`

## Profile table (sources/krw/target_profile.m, 8 exact pairs)

`ipad16,1-24B156`, `iphone12,1-24B156`, `iphone12,3-24B156`,
`iphone12,8-24B156`, `iphone12,8-24A446`, `iphone19,2-24A446`,
`iphone19,4-24C65`, `iphone19,4-24A94425`.

`iPhone16,1` is not in the table.

## Note on the brief's README quote

At this commit, `readme.md` and the whole repository contain no string
`iPhone16,1` and no example error text. The brief attributes
"KRW_API FAIL status=-4 unsupported exact target" for `iPhone16,1-24A446` to
the upstream README. The code does produce that message for any unsupported
device/build: `initializeWithError` returns `unsupported exact target
<model>/<build>`, and `krw_init` maps it to `KRWStatusPrimitiveFailed` (-4).
The quote is consistent with the code, but it is not present in the README at
this SHA.
