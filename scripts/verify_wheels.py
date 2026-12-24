#!/usr/bin/env python3
"""Discover and run end-to-end verification for all wheels in `wheels/*`."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

from bootstrap_compiler import ROOT, BootstrappedToolchain, bootstrap_fermix1

FORBIDDEN_PURE_FERMIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("raw(FFI)", re.compile(r"\braw\s*\(\s*FFI\s*\)")),
    ("using(FFI)", re.compile(r"\busing\s*\(\s*FFI\s*\)")),
    ('extern "C"', re.compile(r'\bextern\s+"C"')),
    ("as *void", re.compile(r"\bas\s+\*void\b")),
)
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")
DEFAULT_C_STDS: tuple[str, ...] = ("c89", "c99", "c23")
CANARY_MANIFEST_PATH = ROOT / "scripts" / "canary_wheels.toml"
VALID_TIERS: tuple[str, ...] = ("canary", "full")
MIN_RUSTC_VERSION: tuple[int, int, int] = (1, 82, 0)
RUSTC_VERSION_RE = re.compile(r"rustc\s+(\d+)\.(\d+)(?:\.(\d+))?")


@dataclass(frozen=True)
class WheelManifest:
    name: str
    category: str
    entry: Path
    verifier: Path
    forbid_raw_ffi: bool
    directory: Path
    c_stds: tuple[str, ...] = DEFAULT_C_STDS
    abi_header: str = "export-h"
    bindgen_rust: bool = False


def discover_wheels(root: Path = ROOT) -> list[WheelManifest]:
    wheels_dir = root / "wheels"
    if not wheels_dir.is_dir():
        return []
    manifests: list[WheelManifest] = []
    for manifest_path in sorted(wheels_dir.glob("*/wheel.toml")):
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        wheel = data.get("wheel")
        if not isinstance(wheel, dict):
            raise ValueError(f"{manifest_path}: missing [wheel] table")
        directory = manifest_path.parent
        name = str(wheel.get("name", directory.name)).strip()
        category = str(wheel.get("category", "systems")).strip()
        entry_rel = str(wheel.get("entry", "")).strip()
        verifier_rel = str(wheel.get("verifier", "verify.py")).strip()
        forbid_raw_ffi = bool(wheel.get("forbid_raw_ffi", True))
        raw_stds = wheel.get("c_stds", list(DEFAULT_C_STDS))
        if not isinstance(raw_stds, list) or not raw_stds:
            raise ValueError(f"{manifest_path}: wheel.c_stds must be a non-empty list")
        c_stds = tuple(str(s).strip() for s in raw_stds)
        abi_header = str(wheel.get("abi_header", "export-h")).strip()
        if abi_header not in ("export-h", "lib"):
            raise ValueError(
                f"{manifest_path}: wheel.abi_header must be 'export-h' or 'lib', got {abi_header!r}"
            )
        if not entry_rel:
            raise ValueError(f"{manifest_path}: missing wheel.entry")
        verifier_path = directory / verifier_rel
        bindgen_raw = wheel.get("bindgen_rust")
        if isinstance(bindgen_raw, bool):
            bindgen_rust = bindgen_raw
        else:
            bindgen_rust = (
                verifier_path.is_file()
                and "bindgen-rust" in verifier_path.read_text(encoding="utf-8")
            )
        manifests.append(
            WheelManifest(
                name=name,
                category=category,
                entry=directory / entry_rel,
                verifier=verifier_path,
                forbid_raw_ffi=forbid_raw_ffi,
                directory=directory,
                c_stds=c_stds,
                abi_header=abi_header,
                bindgen_rust=bindgen_rust,
            )
        )
    return manifests


def discover_userspace_packages(root: Path = ROOT) -> list[WheelManifest]:
    """Discover fermix-os userspace packages under `userspace/*/fmxpkg.toml`."""
    userspace_dir = root / "userspace"
    if not userspace_dir.is_dir():
        return []
    packages: list[WheelManifest] = []
    for manifest_path in sorted(userspace_dir.glob("*/fmxpkg.toml")):
        data = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
        pkg = data.get("package")
        entrypoints = data.get("entrypoints")
        capabilities = data.get("capabilities", {})
        if not isinstance(pkg, dict) or not isinstance(entrypoints, dict):
            raise ValueError(f"{manifest_path}: missing [package] or [entrypoints] table")
        if not isinstance(capabilities, dict):
            raise ValueError(f"{manifest_path}: [capabilities] must be a table")
        directory = manifest_path.parent
        name = str(pkg.get("name", directory.name)).strip()
        if str(pkg.get("kind", "")).strip() != "userspace":
            raise ValueError(f"{manifest_path}: package.kind must be 'userspace'")
        os_meta = data.get("os")
        if (
            isinstance(os_meta, dict)
            and str(os_meta.get("component", "")).strip() != "userspace"
        ):
            raise ValueError(f"{manifest_path}: os.component must be 'userspace'")
        if not bool(capabilities.get("freestanding", True)):
            raise ValueError(f"{manifest_path}: userspace package must set freestanding = true")
        raw_stds = capabilities.get("c_stds", list(DEFAULT_C_STDS))
        if not isinstance(raw_stds, list) or not raw_stds:
            raise ValueError(f"{manifest_path}: capabilities.c_stds must be a non-empty list")
        c_stds = tuple(str(s).strip() for s in raw_stds)
        entry_rel = str(entrypoints.get("source", "")).strip()
        verifier_rel = str(entrypoints.get("verifier", "verify.py")).strip()
        if not entry_rel:
            raise ValueError(f"{manifest_path}: missing entrypoints.source")
        abi_header = str(entrypoints.get("abi_header", "export-h")).strip()
        if abi_header not in ("export-h", "lib"):
            raise ValueError(
                f"{manifest_path}: entrypoints.abi_header must be 'export-h' or 'lib', "
                f"got {abi_header!r}"
            )
        packages.append(
            WheelManifest(
                name=name,
                category=str(pkg.get("category", "userspace")).strip(),
                entry=directory / entry_rel,
                verifier=directory / verifier_rel,
                forbid_raw_ffi=bool(capabilities.get("forbid_raw_ffi", True)),
                directory=directory,
                c_stds=c_stds,
                abi_header=abi_header,
                bindgen_rust=False,
            )
        )
    return packages


def load_canary_wheel_names(path: Path = CANARY_MANIFEST_PATH) -> tuple[str, ...]:
    """Load the ordered canary wheel names from `scripts/canary_wheels.toml`."""
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    entries = data.get("wheel")
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"{path}: missing or empty [[wheel]] list")
    names: list[str] = []
    seen: set[str] = set()
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ValueError(f"{path}: wheel[{idx}] must be a table")
        name = str(entry.get("name", "")).strip()
        if not name:
            raise ValueError(f"{path}: wheel[{idx}] missing non-empty name")
        if name in seen:
            raise ValueError(f"{path}: duplicate canary wheel name {name!r}")
        seen.add(name)
        names.append(name)
    return tuple(names)


def select_packages_by_tier(
    wheels: list[WheelManifest],
    userspace_packages: list[WheelManifest],
    tier: str = "full",
    canary_path: Path = CANARY_MANIFEST_PATH,
) -> tuple[list[WheelManifest], list[WheelManifest]]:
    """Select wheels and userspace packages for the requested verification tier."""
    if tier not in VALID_TIERS:
        raise ValueError(f"Unsupported tier {tier!r}; expected one of {VALID_TIERS}")
    if tier == "full":
        return list(wheels), list(userspace_packages)

    canary_names = load_canary_wheel_names(canary_path)
    by_name = {w.name: w for w in wheels}
    by_dir = {w.directory.name: w for w in wheels}
    selected: list[WheelManifest] = []
    missing: list[str] = []
    for name in canary_names:
        wheel = by_name.get(name) or by_dir.get(name)
        if wheel is None:
            missing.append(name)
        else:
            selected.append(wheel)
    if missing:
        raise ValueError(f"Canary manifest references unknown wheel(s): {', '.join(missing)}")
    return selected, []


def check_pure_fermix_hygiene(fmx_path: Path) -> list[str]:
    errors: list[str] = []
    lines = fmx_path.read_text(encoding="utf-8").splitlines()
    for lineno, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        if stripped.startswith("//"):
            continue
        for label, pattern in FORBIDDEN_PURE_FERMIX_PATTERNS:
            if pattern.search(line):
                errors.append(
                    f"{fmx_path.name}:{lineno}: pure-Fermix wheel must not contain `{label}`"
                )
    return errors


def detect_rustc_version(rustc: str = "rustc") -> tuple[int, int, int] | None:
    """Return the host `rustc` version triple, or None when unavailable."""
    try:
        res = subprocess.run(
            [rustc, "--version"], capture_output=True, text=True, check=False
        )
    except OSError:
        return None
    if res.returncode != 0:
        return None
    match = RUSTC_VERSION_RE.search(res.stdout)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def uses_bindgen_rust(wheel: WheelManifest) -> bool:
    if wheel.bindgen_rust:
        return True
    if not wheel.verifier.is_file():
        return False
    try:
        return "bindgen-rust" in wheel.verifier.read_text(encoding="utf-8")
    except OSError:
        return False


def verify_bindgen_rust_metadata(
    wheel: WheelManifest,
    tc: BootstrappedToolchain,
    rustc: str = "rustc",
) -> str:
    """Compile EACH `bindgen-rust` wheel output as zero-Cargo `#![no_std]` metadata."""
    if not uses_bindgen_rust(wheel):
        return "not-applicable"
    version = detect_rustc_version(rustc)
    if version is None:
        return "skipped (rustc unavailable)"
    if version < MIN_RUSTC_VERSION:
        got = ".".join(str(part) for part in version)
        return f"skipped (rustc {got} < 1.82)"
    with tempfile.TemporaryDirectory(prefix=f"fmx_rs_meta_{wheel.name}_") as tmp:
        td = Path(tmp)
        rs_path = td / f"{wheel.name}.rs"
        meta_path = td / f"lib{wheel.name}.rmeta"
        subprocess.run(
            [str(tc.fermix1), "bindgen-rust", str(wheel.entry), "-o", str(rs_path)],
            cwd=str(td),
            check=True,
        )
        source = rs_path.read_text(encoding="utf-8")
        if "#![no_std]" not in source:
            source = "#![no_std]\n" + source
        rs_path.write_text(source, encoding="utf-8")
        res = subprocess.run(
            [
                rustc,
                "--crate-type",
                "lib",
                "--edition",
                "2021",
                "--emit=metadata",
                str(rs_path),
                "-o",
                str(meta_path),
            ],
            cwd=str(td),
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"{wheel.name}: zero-Cargo #![no_std] rustc metadata check failed:\n"
                f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
            )
        if not meta_path.is_file() or meta_path.stat().st_size == 0:
            raise RuntimeError(f"{wheel.name}: rustc metadata output missing or empty")
    return "PASS"


def verify_freestanding_c_stds_and_abi(wheel: WheelManifest, tc: BootstrappedToolchain) -> str:
    """Compile wheel under freestanding C89/C99/C23 + LP64/ILP32 (-m32) ABI checks."""
    ilp32_status = "skipped"
    with tempfile.TemporaryDirectory(prefix=f"fmx_abi_{wheel.name}_") as tmp:
        td = Path(tmp)
        for std in wheel.c_stds:
            stem = f"{wheel.name}_{std}"
            emit_cmd = [
                str(tc.fermix1),
                "emit",
                "--lib",
                "--profile=freestanding",
                f"--c-std={std}",
                str(wheel.entry),
                str(td / stem),
            ]
            subprocess.run(emit_cmd, cwd=str(td), check=True)
            c_path = td / f"{stem}.c"
            c_text = c_path.read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(
                    f"{wheel.name} ({std}): freestanding C output leaked hosted headers/symbols"
                )
            subprocess.run(
                [
                    *tc.cc,
                    f"-std={std}",
                    "-O2",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(c_path),
                    "-o",
                    str(td / f"{stem}_lp64.o"),
                ],
                cwd=str(td),
                check=True,
            )

        # Emit ABI v1.0.1 RC export-h and run LP64 + ILP32 (-m32) _Static_assert width probe
        abi_h = td / f"{wheel.name}_abi.h"
        subprocess.run(
            [
                str(tc.fermix1),
                "export-h",
                "--profile=freestanding",
                "--c-std=c23",
                str(wheel.entry),
                "-o",
                str(abi_h),
            ],
            cwd=str(td),
            check=True,
        )
        probe_header = abi_h.name if wheel.abi_header == "export-h" else f"{wheel.name}_c23.h"
        probe_c = td / f"{wheel.name}_abi_probe.c"
        probe_c.write_text(
            f'#include "{probe_header}"\n'
            '_Static_assert(sizeof(uint8_t) == 1, "uint8_t width");\n'
            '_Static_assert(sizeof(uint16_t) == 2, "uint16_t width");\n'
            '_Static_assert(sizeof(uint32_t) == 4, "uint32_t width");\n'
            '_Static_assert(sizeof(uint64_t) == 8, "uint64_t width");\n'
            '_Static_assert(sizeof(int64_t) == 8, "int64_t width");\n'
            '_Static_assert(sizeof(size_t) == sizeof(void *), "size_t matches pointer width");\n'
            "#if defined(__i386__) || defined(__ILP32__)\n"
            '_Static_assert(sizeof(void *) == 4, "ILP32 pointer width must be 4");\n'
            "#else\n"
            '_Static_assert(sizeof(void *) == 8, "LP64 pointer width must be 8");\n'
            "#endif\n"
            "int fmx_abi_probe_anchor(void) { return 0; }\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                *tc.cc,
                "-std=c23",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{td}",
                "-c",
                str(probe_c),
                "-o",
                str(td / "probe_lp64.o"),
            ],
            cwd=str(td),
            check=True,
        )
        c23_path = td / f"{wheel.name}_c23.c"
        m32_probe = subprocess.run(
            [
                *tc.cc,
                "-m32",
                "-std=c23",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{td}",
                "-c",
                str(probe_c),
                "-o",
                str(td / "probe_ilp32.o"),
            ],
            cwd=str(td),
            check=False,
            capture_output=True,
            text=True,
        )
        if m32_probe.returncode == 0:
            subprocess.run(
                [
                    *tc.cc,
                    "-m32",
                    "-std=c23",
                    "-O2",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    f"-I{td}",
                    "-c",
                    str(c23_path),
                    "-o",
                    str(td / f"{wheel.name}_ilp32.o"),
                ],
                cwd=str(td),
                check=True,
            )
            ilp32_status = "PASS (-m32)"
        elif (
            "unrecognized command-line option" not in m32_probe.stderr
            and "gnu/stubs-32.h" not in m32_probe.stderr
            and "cannot find" not in m32_probe.stderr
        ):
            raise RuntimeError(
                f"{wheel.name}: ILP32 (-m32) ABI probe failed:\n{m32_probe.stderr}"
            )
    return ilp32_status


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify all Fermix wheels end-to-end.")
    parser.add_argument("--fermix-dir", type=Path, default=None, help="Local fermix checkout dir.")
    parser.add_argument("--cc", type=str, default=None, help="Override C23 compiler.")
    parser.add_argument(
        "--rustc",
        type=str,
        default="rustc",
        help="Override rustc executable for zero-Cargo #![no_std] bindgen metadata checks.",
    )
    parser.add_argument(
        "--tier",
        choices=VALID_TIERS,
        default="full",
        help="Verification tier: 'full' (default, all 62 wheels + 7 userspace) or 'canary'.",
    )
    parser.add_argument(
        "--wheel",
        type=str,
        default=None,
        help="Verify only a single wheel by directory/manifest name.",
    )
    args = parser.parse_args()

    wheels, userspace_packages = select_packages_by_tier(
        discover_wheels(ROOT),
        discover_userspace_packages(ROOT),
        tier=args.tier,
    )
    if args.wheel:
        wheels = [w for w in wheels if w.name == args.wheel or w.directory.name == args.wheel]
        userspace_packages = [
            p
            for p in userspace_packages
            if p.name == args.wheel or p.directory.name == args.wheel
        ]
    if not wheels and not userspace_packages:
        print("No wheels matched.", file=sys.stderr)
        return 1

    tc = bootstrap_fermix1(root=ROOT, fermix_dir=args.fermix_dir, requested_cc=args.cc)
    print(
        f"[wheels] tier={args.tier} verifying {len(wheels)} wheel(s) and "
        f"{len(userspace_packages)} userspace package(s) with {tc.source_label}"
    )

    for wheel in wheels:
        if not wheel.entry.is_file():
            print(f"[wheels] FAIL {wheel.name}: missing entry {wheel.entry}", file=sys.stderr)
            return 1
        if not wheel.verifier.is_file():
            print(f"[wheels] FAIL {wheel.name}: missing verifier {wheel.verifier}", file=sys.stderr)
            return 1

        if wheel.forbid_raw_ffi:
            hygiene_errors = check_pure_fermix_hygiene(wheel.entry)
            if hygiene_errors:
                for err in hygiene_errors:
                    print(f"[wheels] FAIL {wheel.name}: {err}", file=sys.stderr)
                return 1

        print(f"[wheels] running {wheel.name} ({wheel.category})...")
        ilp32 = verify_freestanding_c_stds_and_abi(wheel, tc)
        stds_str = "/".join(wheel.c_stds)
        print(f"[wheels]   freestanding {stds_str} LP64 + ILP32={ilp32} OK")
        rust_status = verify_bindgen_rust_metadata(wheel, tc, rustc=args.rustc)
        if rust_status != "not-applicable":
            print(f"[wheels]   bindgen-rust zero-Cargo #![no_std] metadata: {rust_status}")
        cmd = [
            sys.executable,
            str(wheel.verifier),
            "--fermix1",
            str(tc.fermix1),
            "--runtime-dir",
            str(tc.runtime_dir),
            "--cc",
            " ".join(tc.cc),
        ]
        res = subprocess.run(cmd, cwd=str(wheel.directory), check=False)
        if res.returncode != 0:
            print(f"[wheels] FAIL {wheel.name} (exit {res.returncode})", file=sys.stderr)
            return res.returncode

    for pkg in userspace_packages:
        if not pkg.entry.is_file():
            print(f"[userspace] FAIL {pkg.name}: missing entry {pkg.entry}", file=sys.stderr)
            return 1
        if not pkg.verifier.is_file():
            print(
                f"[userspace] FAIL {pkg.name}: missing verifier {pkg.verifier}",
                file=sys.stderr,
            )
            return 1
        if pkg.forbid_raw_ffi:
            for fmx_file in sorted(pkg.directory.glob("*.fmx")):
                hygiene_errors = check_pure_fermix_hygiene(fmx_file)
                if hygiene_errors:
                    for err in hygiene_errors:
                        print(f"[userspace] FAIL {pkg.name}: {err}", file=sys.stderr)
                    return 1

        print(f"[userspace] running {pkg.name} ({pkg.category})...")
        ilp32 = verify_freestanding_c_stds_and_abi(pkg, tc)
        stds_str = "/".join(pkg.c_stds)
        print(f"[userspace]   freestanding {stds_str} LP64 + ILP32={ilp32} OK")
        res = subprocess.run(
            [sys.executable, str(pkg.verifier)],
            cwd=str(pkg.directory),
            check=False,
        )
        if res.returncode != 0:
            print(f"[userspace] FAIL {pkg.name} (exit {res.returncode})", file=sys.stderr)
            return res.returncode

    print(
        f"[wheels] ALL {len(wheels)} wheel(s) and "
        f"{len(userspace_packages)} userspace package(s) PASSED."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
