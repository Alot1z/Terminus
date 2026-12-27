#!/usr/bin/env python3
"""Audit an unsigned Terminus IPA and write a verification report.

Usage: verify_ipa.py <ipa> <report.md> <sha256.txt>

All checks read the IPA archive itself. Structure, Info.plist and template
hashes come from the zip entries. The executable and its markers come from
the Payload extracted from the IPA, never from the build products directory.
"""

from __future__ import annotations

import hashlib
import os
import plistlib
import re
import shutil
import struct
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
FORBIDDEN_TARGET_MACHINE = "iPhone16,1"
REQUIRED_BUNDLE_ID = "com.0xjohnny.Terminus"
REQUIRED_MINIMUM_OS = "27.0"
ALLOWED_RUNNER_LABELS = ("xcode-27", "xcode-27-xlarge")
MACHO_MAGIC_64_LE = b"\xcf\xfa\xed\xfe"
MACHO_CPU_TYPE_ARM64 = 0x0100000C
MACHO_FILE_TYPE_EXECUTE = 2
MACHO_ARM64E_SUBTYPE = 2
LC_CODE_SIGNATURE = 0x1D
LC_LOAD_DYLIB_COMMANDS = {
    0x0C: "LC_LOAD_DYLIB",
    0x20: "LC_LAZY_LOAD_DYLIB",
    0x8000001F: "LC_REEXPORT_DYLIB",
    0x80000018: "LC_LOAD_WEAK_DYLIB",
    0x80000023: "LC_LOAD_UPWARD_DYLIB",
}


def parse_macho(blob: bytes) -> dict[str, object]:
    """Parse a thin 64-bit little-endian Mach-O executable without Apple tools."""
    if len(blob) < 32 or blob[:4] != MACHO_MAGIC_64_LE:
        raise ValueError("not a 64-bit little-endian Mach-O file")
    (magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds,
     flags, reserved) = struct.unpack_from("<IIIIIIII", blob, 0)
    offset = 32
    libraries: list[str] = []
    has_code_signature = False
    for _ in range(ncmds):
        if offset + 8 > len(blob):
            raise ValueError("truncated Mach-O load command header")
        cmd, cmdsize = struct.unpack_from("<II", blob, offset)
        if cmdsize < 8 or offset + cmdsize > len(blob):
            raise ValueError(f"invalid Mach-O load command size {cmdsize}")
        if cmd in LC_LOAD_DYLIB_COMMANDS:
            if cmdsize < 24:
                raise ValueError("truncated Mach-O dylib load command")
            name_offset = struct.unpack_from("<I", blob, offset + 8)[0]
            if name_offset < 24 or name_offset >= cmdsize:
                raise ValueError("invalid Mach-O dylib name offset")
            end = blob.find(b"\x00", offset + name_offset, offset + cmdsize)
            if end < 0:
                raise ValueError("unterminated Mach-O dylib name")
            libraries.append(
                blob[offset + name_offset:end].decode("utf-8", errors="replace"))
        if cmd == LC_CODE_SIGNATURE:
            has_code_signature = True
        offset += cmdsize
    if offset != 32 + sizeofcmds:
        raise ValueError(
            f"Mach-O load command region mismatch: {offset} != {32 + sizeofcmds}")
    subtype = cpusubtype & 0x00FFFFFF
    if cputype == MACHO_CPU_TYPE_ARM64 and subtype == MACHO_ARM64E_SUBTYPE:
        arch = "arm64e"
    elif cputype == MACHO_CPU_TYPE_ARM64 and subtype == 0:
        arch = "arm64"
    else:
        arch = f"cputype-{cputype}-subtype-{subtype}"
    return {
        "magic": magic,
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "subtype": subtype,
        "filetype": filetype,
        "flags": flags,
        "arch": arch,
        "libraries": libraries,
        "has_code_signature": has_code_signature,
    }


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


def squash(value: str) -> str:
    return " ".join(value.replace("/", " ").split())


def parse_kv(text: str) -> dict[str, str]:
    values = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            values[key.strip()] = value.strip()
    return values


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
    recorded_sha = None
    if sha_path.is_file() and sha_path.stat().st_size > 0:
        hashes = [line.split()[0] for line in sha_path.read_text().splitlines()
                  if line.split()]
        recorded_sha = hashes[0] if hashes else ""
        if not hashes or any(value != ipa_sha for value in hashes):
            failures.append(
                f"IPA SHA-256 mismatch: sidecar has {recorded_sha}, actual is {ipa_sha}")
    else:
        sha_path.write_text(f"{ipa_sha}  {ipa.name}\n")

    add("# Terminus unsigned IPA verification report")
    add("")
    add(f"- IPA file: `{ipa.name}`")
    add(f"- IPA size: {len(data)} bytes")
    add(f"- IPA SHA-256: `{ipa_sha}`")
    if recorded_sha is not None:
        add(f"- IPA SHA-256 sidecar: {'match' if recorded_sha == ipa_sha else 'MISMATCH'}")
    add("- All checks read this IPA archive. The executable is extracted from "
        "`Payload/Terminus.app/Terminus` inside the IPA, not from build products.")
    add("")

    # Toolchain and source provenance.
    add("## Source and toolchain")
    add("")
    live: dict[str, str | None] = {}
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
        live[label] = out if code == 0 else None
        shown = out.replace("\n", " / ")
        add(f"- {label}: {shown if code == 0 else 'unavailable (' + shown + ')'}")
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

    # Provenance record files written by the workflow next to the IPA.
    add("## Provenance record")
    add("")
    provenance_path = ipa.parent / "source-provenance.txt"
    toolchain_path = ipa.parent / "toolchain.txt"
    provenance = (parse_kv(provenance_path.read_text())
                  if provenance_path.is_file() else None)
    toolchain = (parse_kv(toolchain_path.read_text())
                 if toolchain_path.is_file() else None)
    repository = ""
    source_commit = ""
    workflow_run_id = ""
    runner_image = ""
    runner_label = ""
    xcode_value = ""
    sdk_value = ""
    if provenance is None:
        failures.append("missing provenance record: source-provenance.txt")
        add("- `source-provenance.txt`: MISSING")
    else:
        commit = provenance.get("checkout_commit", "")
        source_commit = commit
        add(f"- checkout_commit: `{commit}`")
        add(f"- upstream_commit: `{provenance.get('upstream_commit', '')}`")
        add(f"- workflow_run: `{provenance.get('workflow_run', '')}`")
        source_repo = provenance.get("source_repo", "")
        repo_from_url = re.sub(r"^https?://github\.com/", "", source_repo).strip("/")
        repository = os.environ.get("GITHUB_REPOSITORY") or repo_from_url
        if repository and repo_from_url and repository != repo_from_url:
            failures.append(
                f"repository {repository!r} does not match provenance source_repo {repo_from_url!r}")
        run_match = re.search(r"/actions/runs/(\d+)", provenance.get("workflow_run", ""))
        workflow_run_id = run_match.group(1) if run_match else ""
        if not workflow_run_id:
            failures.append("provenance workflow_run has no run id")
        if not re.fullmatch(r"[0-9a-f]{40}", commit):
            failures.append(f"invalid checkout_commit in provenance record: {commit!r}")
        expected_source = os.environ.get("VERIFY_SOURCE_COMMIT")
        if expected_source and commit != expected_source:
            failures.append(
                f"provenance checkout_commit {commit} does not match VERIFY_SOURCE_COMMIT {expected_source}")
        live_head = live.get("Source HEAD (fork)")
        if live_head and commit != live_head:
            failures.append(
                f"provenance checkout_commit {commit} does not match source HEAD {live_head}")
        env_sha = os.environ.get("GITHUB_SHA")
        if not expected_source and env_sha and commit != env_sha:
            failures.append(
                f"provenance checkout_commit {commit} does not match GITHUB_SHA {env_sha}")
        expected_run = (os.environ.get("VERIFY_WORKFLOW_RUN_ID") or
                        os.environ.get("GITHUB_RUN_ID"))
        if workflow_run_id and expected_run and workflow_run_id != expected_run:
            failures.append(
                f"provenance workflow_run_id {workflow_run_id} does not match {expected_run}")
        for key in ("source_repo", "upstream_repo", "upstream_commit", "workflow_run"):
            if not provenance.get(key):
                failures.append(f"provenance record is missing {key}")
    if toolchain is None:
        failures.append("missing toolchain record: toolchain.txt")
        add("- `toolchain.txt`: MISSING")
    else:
        runner_image = toolchain.get("runner_image", "")
        runner_label = toolchain.get("runner_label", "")
        xcode_value = toolchain.get("xcode_version", "")
        sdk_value = toolchain.get("iphoneos_sdk", "")
        add(f"- runner_image: `{runner_image}`")
        add(f"- runner_label: `{runner_label}`")
        add(f"- xcode_version: `{xcode_value}`")
        add(f"- iphoneos_sdk: `{sdk_value}`")
        if not runner_image:
            failures.append("provenance record is missing runner_image")
        if runner_label not in ALLOWED_RUNNER_LABELS:
            failures.append(f"unexpected runner_label in provenance record: {runner_label!r}")
        if not xcode_value.startswith("Xcode 27."):
            failures.append(f"unexpected Xcode version in provenance record: {xcode_value!r}")
        live_xcode = live.get("Xcode")
        if live_xcode and squash(xcode_value) != squash(live_xcode):
            failures.append(
                f"provenance Xcode {xcode_value!r} does not match live {live_xcode!r}")
        if not sdk_value.startswith("27."):
            failures.append(f"unexpected iOS SDK in provenance record: {sdk_value!r}")
        live_sdk = live.get("iOS SDK")
        if live_sdk and sdk_value != live_sdk:
            failures.append(
                f"provenance iOS SDK {sdk_value!r} does not match live {live_sdk!r}")
    add("")

    provenance_tuple = {
        "repository": repository,
        "source_commit": source_commit,
        "workflow_run_id": workflow_run_id,
        "runner_image": runner_image,
        "runner_label": runner_label,
        "xcode_version": xcode_value,
        "iphoneos_sdk": sdk_value,
        "ipa_sha256": ipa_sha,
    }
    for key, value in provenance_tuple.items():
        if not value:
            failures.append(f"provenance tuple is missing {key}")
    add("## Provenance tuple")
    add("")
    add("```text")
    for key in ("repository", "source_commit", "workflow_run_id", "runner_image",
                "runner_label", "xcode_version", "iphoneos_sdk", "ipa_sha256"):
        add(f"{key}={provenance_tuple[key]}")
    add("```")
    if os.environ.get("VERIFY_SOURCE_COMMIT"):
        add("")
        add("- Archived artifact re-verification: checks ran on the IPA from the "
            "recorded run; no rebuild was performed.")
    add("")

    with zipfile.ZipFile(ipa) as zf:
        names = zf.namelist()
        add("## IPA structure")
        add("")
        bad = [n for n in names if not n.startswith("Payload/") and n != "Payload/"]
        if bad:
            failures.append(f"entries outside Payload/: {bad[:5]}")
        app_bundles = sorted({
            n.split("/")[1] for n in names
            if n.startswith("Payload/") and len(n.split("/")) >= 3
        })
        add(f"- App bundles under Payload/: `{app_bundles}`")
        if app_bundles != ["Terminus.app"]:
            failures.append(f"expected only Payload/Terminus.app, found: {app_bundles}")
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
        if plist.get("CFBundleIdentifier") != REQUIRED_BUNDLE_ID:
            failures.append(f"unexpected CFBundleIdentifier: {plist.get('CFBundleIdentifier')!r}")
        if plist.get("MinimumOSVersion") != REQUIRED_MINIMUM_OS:
            failures.append(
                f"unexpected MinimumOSVersion: {plist.get('MinimumOSVersion')!r} "
                f"(expected {REQUIRED_MINIMUM_OS})")
        if not str(plist.get("DTSDKName", "")).startswith("iphoneos27."):
            failures.append(f"unexpected DTSDKName: {plist.get('DTSDKName')!r}")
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

        # Binary inspection needs extraction from the IPA.
        extract_dir = ipa.parent / "_verify_extract"
        zf.extractall(extract_dir)
    binary = extract_dir / app_prefix / "Terminus"
    blob = binary.read_bytes()
    macho = None
    macho_error = None
    try:
        macho = parse_macho(blob)
    except ValueError as exc:
        macho_error = str(exc)

    add("## Binary and signature")
    add("")
    if shutil.which("lipo"):
        code, out = run(["lipo", "-info", str(binary)])
        add(f"- lipo -info: `{out}`")
        if code != 0 or "arm64e" not in out:
            failures.append(f"binary arch does not include arm64e: {out}")
    elif macho is not None:
        add(f"- Mach-O architecture (pure Python): `{macho['arch']}` "
            f"(cputype={macho['cputype']}, cpusubtype={macho['cpusubtype']})")
        if (macho["arch"] != "arm64e" or
                macho["filetype"] != MACHO_FILE_TYPE_EXECUTE):
            failures.append(
                f"binary is not an arm64e executable Mach-O: {macho}")
    else:
        add(f"- Mach-O architecture (pure Python): FAIL `{macho_error}`")
        failures.append(f"cannot parse Mach-O: {macho_error}")

    if shutil.which("otool"):
        code, out = run(["otool", "-L", str(binary)])
        add("- Linked libraries:")
        for lib in out.splitlines()[1:]:
            add(f"  - `{lib.strip()}`")
    elif macho is not None:
        add("- Linked libraries (pure Python):")
        for lib in macho["libraries"]:
            add(f"  - `{lib}`")
    else:
        add("- Linked libraries (pure Python): unavailable (Mach-O parse failed)")

    if shutil.which("codesign"):
        code, out = run(["codesign", "-d", "--entitlements", ":-", str(binary)])
        add(f"- codesign -d result (exit {code}): `{out.replace(chr(10), ' | ')}`")
        if code == 0 and out.strip():
            failures.append("binary appears to carry a code signature")
    elif macho is not None:
        signed = bool(macho["has_code_signature"])
        add(f"- Code signature (pure Python): `LC_CODE_SIGNATURE {'present' if signed else 'absent'}`")
        if signed:
            failures.append("binary has an LC_CODE_SIGNATURE load command")
    else:
        add("- Code signature (pure Python): unavailable (Mach-O parse failed)")

    if shutil.which("otool"):
        code, out = run(["otool", "-hv", str(binary)])
        add(f"- Mach-O header: `{out.replace(chr(10), ' | ')}`")
        if code != 0 or "ARM64" not in out:
            failures.append(f"Mach-O header is not an ARM64 executable: {out}")
    elif macho is not None:
        header = (f"MH_MAGIC_64 ARM64 {macho['arch']} filetype={macho['filetype']} "
                  f"ncmds_ok=1 flags=0x{macho['flags']:x}")
        add(f"- Mach-O header (pure Python): `{header}`")
        if macho["arch"] != "arm64e":
            failures.append(f"Mach-O header is not an ARM64 arm64e executable: {header}")
    else:
        add("- Mach-O header (pure Python): unavailable (Mach-O parse failed)")
    add("")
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

    add("## Unsupported target path markers")
    add("")
    for marker in ("unsupported exact target", "is NOT in the exact target table"):
        found = find_encodings(blob, marker)
        if found:
            where = ", ".join(f"{enc} at byte {off}" for enc, off in found)
            add(f"- `{marker}`: present in `{binary_name}` ({where})")
        else:
            add(f"- `{marker}`: MISSING from `{binary_name}`")
            failures.append(
                f"unsupported-target marker missing from {binary_name}: {marker}")
    add("")

    add(f"## Target profile table and {FORBIDDEN_TARGET_MACHINE} guard")
    add("")
    if any(p.lower().startswith(FORBIDDEN_TARGET_MACHINE.lower() + "/")
           for p in EXPECTED_TARGETS):
        failures.append(
            f"{FORBIDDEN_TARGET_MACHINE} is present in the expected pair list")
    repo_root = Path(__file__).resolve().parents[1]
    profile_src = repo_root / "sources" / "krw" / "target_profile.m"
    app_src = repo_root / "src" / "main.m"
    forbidden = FORBIDDEN_TARGET_MACHINE.lower()
    for label, path in (("target_profile.m", profile_src), ("main.m", app_src)):
        if not path.is_file():
            failures.append(f"missing source file for guard: {label}")
            add(f"- `{label}`: MISSING")
            continue
        source_text = path.read_text()
        if forbidden in source_text.lower():
            failures.append(f"{FORBIDDEN_TARGET_MACHINE} appears in source file {label}")
            add(f"- `{label}` contains `{FORBIDDEN_TARGET_MACHINE}`: FAIL")
        else:
            add(f"- `{label}` has no `{FORBIDDEN_TARGET_MACHINE}`: pass")
    if profile_src.is_file():
        source_text = profile_src.read_text()
        machines = re.findall(r'\.machine = "([^"]+)"', source_text)
        builds = re.findall(r'\.build = "([^"]+)"', source_text)
        pairs = [f"{machine}/{build}" for machine, build in zip(machines, builds)]
        add(f"- Source profile pairs ({len(pairs)}): "
            + ", ".join(f"`{pair}`" for pair in pairs))
        if len(machines) != len(builds) or len(pairs) != 8:
            failures.append(
                f"source profile table must have exactly 8 machine/build pairs: "
                f"{len(machines)} machines, {len(builds)} builds")
        if sorted(pairs) != sorted(EXPECTED_TARGETS):
            failures.append(
                f"source profile table differs from expected 8 pairs: {pairs}")
        bad_pairs = [pair for pair in pairs
                     if pair.lower().startswith(forbidden + "/")]
        if bad_pairs:
            failures.append(
                f"{FORBIDDEN_TARGET_MACHINE} appears in supported pairs: {bad_pairs}")
    if app_src.is_file():
        app_text = app_src.read_text()
        block = app_text.split("static NSString *const kSupportedTargets[] = {", 1)
        if len(block) != 2:
            failures.append("display target table kSupportedTargets was not found in main.m")
        else:
            body = block[1].split("};", 1)[0]
            app_pairs = re.findall(r'@"([^"]+)"', body)
            add(f"- Display target pairs ({len(app_pairs)}): "
                + ", ".join(f"`{pair}`" for pair in app_pairs))
            if sorted(app_pairs) != sorted(EXPECTED_TARGETS) or len(app_pairs) != 8:
                failures.append(
                    f"display target table must match the 8 expected pairs: {app_pairs}")
            bad_display = [pair for pair in app_pairs
                           if pair.lower().startswith(forbidden + "/")]
            if bad_display:
                failures.append(
                    f"{FORBIDDEN_TARGET_MACHINE} appears in display pairs: {bad_display}")
    guard_hits = []
    for label, encoding in (("UTF-8", "utf-8"), ("UTF-16LE", "utf-16-le")):
        offset = blob.lower().find(forbidden.encode(encoding))
        if offset >= 0:
            guard_hits.append(f"{label} at byte {offset}")
    if guard_hits:
        failures.append(
            f"{FORBIDDEN_TARGET_MACHINE} appears in executable: {', '.join(guard_hits)}")
        add(f"- `{binary_name}` contains `{FORBIDDEN_TARGET_MACHINE}`: "
            f"FAIL ({', '.join(guard_hits)})")
    else:
        add(f"- `{binary_name}` does not contain `{FORBIDDEN_TARGET_MACHINE}` "
            "in UTF-8 or UTF-16LE: pass")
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
        add("PASS — structure, hashes, diagnostics markers, provenance and "
            "signature checks passed.")
    add("")
    report_path.write_text("\n".join(lines))
    print("\n".join(lines[-25:]))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
