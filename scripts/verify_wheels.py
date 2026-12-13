#!/usr/bin/env python3
"""Discover and run end-to-end verification for all wheels in `wheels/*`."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path

from bootstrap_compiler import ROOT, bootstrap_fermix1

FORBIDDEN_PURE_FERMIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("raw(FFI)", re.compile(r"\braw\s*\(\s*FFI\s*\)")),
    ("using(FFI)", re.compile(r"\busing\s*\(\s*FFI\s*\)")),
    ('extern "C"', re.compile(r'\bextern\s+"C"')),
    ("as *void", re.compile(r"\bas\s+\*void\b")),
)


@dataclass(frozen=True)
class WheelManifest:
    name: str
    category: str
    entry: Path
    verifier: Path
    forbid_raw_ffi: bool
    directory: Path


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
        res = subprocess.run(cmd, cwd=str(wheel.directory))
        if res.returncode != 0:
            print(f"[wheels] FAIL {wheel.name} (exit {res.returncode})", file=sys.stderr)
            return res.returncode

    print(f"[wheels] ALL {len(wheels)} wheel(s) PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
