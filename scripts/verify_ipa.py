#!/usr/bin/env python3
"""Audit an unsigned Terminus IPA and write a verification report.

Usage: verify_ipa.py <ipa> <report.md> <sha256.txt>
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import subprocess
import sys
import zipfile
from pathlib import Path

EXPECTED_HWX = {
    "read_template.hwx": "40105d616b233d7cc629b5ab58f213d419ae00c2840d3d5771ce337b08cb1e24",
    "read_h12_template.hwx": "d877368e572f5f2fb95f4a4597ad199b2cae84e4f7d574418e3272fc045bd20b",
    "write_max_template.hwx": "e42142a4703dc6f575eda8ce3b3044a77a4b35b51b22a731455c3585d188e280",
    "write_exact6_template.hwx": "8c176a4379c7c7ad30558ba5452c3f1f573f7b3bb430ddff48ae14a08cc8b636",
    "zero_template.hwx": "2b75edc7f48c90260ede274c2934d835d4e3f9b918fd11e82a9aca9c5af44d63",
    "zero_h12_template.hwx": "f2bd0dbb4838a10763c8ba381cbedc551528b7c7dc40f285e0e1fd6e2fad16dc",
    "zero_h18_template.hwx": "c12e9328a4a7a0c16a402ad9a9706ba77c3a480853ebaab8f4db116c8747b83d",
}
EXPECTED_TARGETS = [
    "iPad16,1/24B156",
    "iPhone12,1/24B156",
    "iPhone12,3/24B156",
    "iPhone12,8/24B156",
    "iPhone12,8/24A446",
    "iPhone19,2/24A446",
    "iPhone19,4/24A94425",
    "iPhone19,4/24C65",
]


def run(cmd: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except Exception as exc:  # noqa: BLE001
        return 1, f"error: {exc}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_encodings(blob: bytes, needle: str) -> list[tuple[str, int]]:
    """Return (encoding, byte offset) for every stored form of needle."""
    hits = []
    for label, encoding in (("UTF-8", "utf-8"), ("UTF-16LE", "utf-16-le")):
        offset = blob.find(needle.encode(encoding))
        if offset >= 0:
            hits.append((label, offset))
    return hits


def main() -> int:
    ipa = Path(sys.argv[1])
    report_path = Path(sys.argv[2])
    sha_path = Path(sys.argv[3])

    failures: list[str] = []
    notes: list[str] = []
    lines: list[str] = []
    add = lines.append

    data = ipa.read_bytes()
    ipa_sha = sha256_bytes(data)
    sha_path.write_text(f"{ipa_sha}  {ipa.name}\n")

    add("# Terminus unsigned IPA verification report")
    add("")
    add(f"- IPA file: `{ipa.name}`")
    add(f"- IPA size: {len(data)} bytes")
    add(f"- IPA SHA-256: `{ipa_sha}`")
    add("")

    # Toolchain and source provenance.
    add("## Source and toolchain")
    add("")
    for label, cmd in (
        ("Source HEAD (fork)", ["git", "rev-parse", "HEAD"]),
        ("Source describe", ["git", "log", "-1", "--format=%H %cI %s"]),
        ("macOS", ["sw_vers"]),
        ("Xcode", ["xcodebuild", "-version"]),
        ("iOS SDK", ["xcrun", "--sdk", "iphoneos", "--show-sdk-version"]),
        ("iOS SDK path", ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"]),
        ("Python", ["python3", "--version"]),
    ):
        code, out = run(cmd)
        out = out.replace("\n", " / ")
        add(f"- {label}: {out if code == 0 else 'unavailable (' + out + ')'}")
    for env_name in ("ImageOS", "ImageVersion", "RUNNER_OS", "RUNNER_ARCH",
                     "GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_RUN_ID",
                     "GITHUB_RUN_ATTEMPT", "GITHUB_SHA"):
        value = os.environ.get(env_name)
        if value:
            add(f"- {env_name}: `{value}`")
    run_url = os.environ.get("RUN_URL")
    if run_url:
        add(f"- Workflow run: {run_url}")
    add("")

    with zipfile.ZipFile(ipa) as zf:
        names = zf.namelist()
        add("## IPA structure")
        add("")
        bad = [n for n in names if not n.startswith("Payload/") and n != "Payload/"]
        if bad:
            failures.append(f"entries outside Payload/: {bad[:5]}")
        for name in sorted(names):
            if "/" in name and not name.endswith("/"):
                info = zf.getinfo(name)
                add(f"- `{name}` ({info.file_size} bytes)")
        add("")

        app_prefix = "Payload/Terminus.app/"
        required = [
            app_prefix + "Terminus",
            app_prefix + "Info.plist",
        ] + [app_prefix + f"Assets.car"] + [
            app_prefix + h for h in EXPECTED_HWX
        ]
        for path in required:
            if path not in names:
                failures.append(f"missing required entry: {path}")

        if app_prefix + "embedded.mobileprovision" in names:
            failures.append("embedded.mobileprovision is present (expected unsigned)")
        code_sig = [n for n in names if n.startswith(app_prefix + "_CodeSignature/")]
        if code_sig:
            failures.append(f"_CodeSignature present: {code_sig[:3]}")
        else:
            notes.append("No _CodeSignature directory (unsigned as expected).")

        # Info.plist audit.
        plist = plistlib.loads(zf.read(app_prefix + "Info.plist"))
        add("## Info.plist")
        add("")
        for key in ("CFBundleIdentifier", "CFBundleDisplayName", "CFBundleName",
                    "CFBundleShortVersionString", "CFBundleVersion",
                    "MinimumOSVersion", "UIDeviceFamily", "CFBundleSupportedPlatforms",
                    "DTPlatformName", "DTSDKName", "LSRequiresIPhoneOS"):
            add(f"- {key}: `{plist.get(key)}`")
        permission_keys = [k for k in plist if re.match(r"^NS.*UsageDescription$", k)]
        add(f"- Permission usage strings: `{permission_keys or 'none'}`")
        add(f"- UIFileSharingEnabled: `{plist.get('UIFileSharingEnabled')}`")
        add(f"- LSSupportsOpeningDocumentsInPlace: `{plist.get('LSSupportsOpeningDocumentsInPlace')}`")
        if permission_keys:
            failures.append(f"unexpected permission usage strings: {permission_keys}")
        if plist.get("CFBundleIdentifier") != "com.0xjohnny.Terminus":
            failures.append("unexpected CFBundleIdentifier")
        add("")

        # Resource template hashes.
        add("## ANE template hashes")
        add("")
        for name, digest in EXPECTED_HWX.items():
            blob = zf.read(app_prefix + name)
            actual = sha256_bytes(blob)
            ok = actual == digest
            add(f"- `{name}`: {'match' if ok else 'MISMATCH'} `{actual}`")
            if not ok:
                failures.append(f"template hash mismatch: {name}")
        add("")

        # Binary inspection needs extraction.
        extract_dir = ipa.parent / "_verify_extract"
        zf.extractall(extract_dir)
    binary = extract_dir / app_prefix / "Terminus"

    add("## Binary and signature")
    add("")
    code, out = run(["lipo", "-info", str(binary)])
    add(f"- lipo -info: `{out}`")
    if "arm64e" not in out:
        failures.append(f"binary arch does not include arm64e: {out}")
    code, out = run(["otool", "-L", str(binary)])
    add("- Linked libraries:")
    for lib in out.splitlines()[1:]:
        add(f"  - `{lib.strip()}`")
    code, out = run(["codesign", "-d", "--entitlements", ":-", str(binary)])
    add(f"- codesign -d result (exit {code}): `{out.replace(chr(10), ' | ')}`")
    if code == 0 and out.strip():
        failures.append("binary appears to carry a code signature")
    code, out = run(["otool", "-hv", str(binary)])
    add(f"- Mach-O header: `{out.replace(chr(10), ' | ')}`")
    add("")

    blob = binary.read_bytes()
    binary_name = app_prefix + "Terminus"
    text = blob.decode("latin-1")
    urls = sorted(set(re.findall(r"https?://[A-Za-z0-9./_%:;@?&=+~-]+", text)))
    add("## Embedded URL strings in binary")
    add("")
    if urls:
        for url in urls:
            add(f"- `{url}`")
    else:
        add("- none found")
    add("")
    diag_markers = [
        "Device model:",
        "iOS version:",
        "OS build:",
        "Target table:",
        "Initialization:",
        "8 supported pairs",
    ]
    add(f"## Diagnostic screen markers in `{binary_name}`")
    add("")
    add("- Search covers UTF-8 and UTF-16LE bytes in this executable.")
    for marker in diag_markers:
        found = find_encodings(blob, marker)
        if found:
            where = ", ".join(f"{enc} at byte {off}" for enc, off in found)
            add(f"- `{marker}`: present in `{binary_name}` ({where})")
        else:
            add(f"- `{marker}`: MISSING from `{binary_name}`")
            failures.append(
                f"diagnostic marker missing from {binary_name}: {marker}")
    for pair in EXPECTED_TARGETS:
        found = find_encodings(blob, pair)
        if found:
            where = ", ".join(f"{enc} at byte {off}" for enc, off in found)
            add(f"- `{pair}`: present in `{binary_name}` ({where})")
        else:
            add(f"- `{pair}`: MISSING from `{binary_name}`")
            failures.append(f"target pair missing from {binary_name}: {pair}")
    add(f"- All {len(EXPECTED_TARGETS)} exact target pairs present: "
        f"{'yes' if all(find_encodings(blob, p) for p in EXPECTED_TARGETS) else 'no'}")
    add("")

    add("## Notes")
    add("")
    for note in notes:
        add(f"- {note}")
    add("- This IPA is unsigned. It has no code signature and no entitlements.")
    add("- Sideload tools re-sign the app and may add their own entitlements.")
    add("")

    add("## Result")
    add("")
    if failures:
        add("FAIL")
        add("")
        for failure in failures:
            add(f"- {failure}")
    else:
        add("PASS — structure, hashes, diagnostics markers and signature checks passed.")
    add("")
    report_path.write_text("\n".join(lines))
    print("\n".join(lines[-25:]))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
