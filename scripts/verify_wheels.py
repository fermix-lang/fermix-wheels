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
        manifests.append(
            WheelManifest(
                name=name,
                category=category,
                entry=directory / entry_rel,
                verifier=directory / verifier_rel,
                forbid_raw_ffi=forbid_raw_ffi,
                directory=directory,
                c_stds=c_stds,
                abi_header=abi_header,
            )
        )
    return manifests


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
        "--wheel",
        type=str,
        default=None,
        help="Verify only a single wheel by directory/manifest name.",
    )
    args = parser.parse_args()

    wheels = discover_wheels(ROOT)
    if args.wheel:
        wheels = [w for w in wheels if w.name == args.wheel or w.directory.name == args.wheel]
    if not wheels:
        print("No wheels matched.", file=sys.stderr)
        return 1

    tc = bootstrap_fermix1(root=ROOT, fermix_dir=args.fermix_dir, requested_cc=args.cc)
    print(f"[wheels] verifying {len(wheels)} wheel(s) with {tc.source_label}")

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

    print(f"[wheels] ALL {len(wheels)} wheel(s) PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
