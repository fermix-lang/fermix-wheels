#!/usr/bin/env python3
"""Zero-dependency FMXPKG manifest, dependency graph, and integrity validator."""

from __future__ import annotations

import argparse
import os
import secrets
import sys
import tempfile
from pathlib import Path

import pack_registry as pr
from bootstrap_compiler import ROOT
from verify_wheels import check_pure_fermix_hygiene

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".cache",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "dist",
    }
)
FORBIDDEN_RUST_FILES: frozenset[str] = frozenset(
    {"Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml"}
)


def check_no_rust_cargo(root: Path = ROOT) -> list[str]:
    """Ensure the repository remains pure C runtime + Python stdlib (no Rust/Cargo)."""
    errors: list[str] = []
    for path in sorted(root.rglob("*")):
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if path.is_file() and path.name in FORBIDDEN_RUST_FILES:
            errors.append(
                f"Rust/Cargo file `{path.relative_to(root).as_posix()}` is forbidden; "
                "FMXPKG tooling must stay zero-Rust and compatible with runtime/fermix_std.{c,h}"
            )
    return errors


def check_pure_fermix_packages(packages: list[pr.FmxPkgManifest]) -> list[str]:
    errors: list[str] = []
    for pkg in packages:
        if not pkg.forbid_raw_ffi:
            continue
        for fmx_file in sorted(pkg.directory.glob("*.fmx")):
            errors.extend(check_pure_fermix_hygiene(fmx_file))
    return errors


def validate_repository(root: Path = ROOT, *, check_pack: bool = False) -> list[str]:
    """Validate manifest schema, dependency closure/cycles, and package hygiene."""
    errors: list[str] = []
    try:
        packages = pr.discover_fmxpkgs(root)
    except (OSError, ValueError) as exc:
        return [str(exc)]
    if not packages:
        return ["No FMXPKG packages found under wheels/, userspace/, or assets/."]

    errors.extend(pr.validate_dependency_graph(packages))
    errors.extend(check_pure_fermix_packages(packages))
    errors.extend(check_no_rust_cargo(root))
    if not errors and check_pack:
        errors.extend(validate_pack_roundtrip(root))
    return errors


def validate_pack_roundtrip(root: Path = ROOT) -> list[str]:
    """Pack twice with a fresh CSPRNG seed, assert determinism, and verify FMXSIG1."""
    errors: list[str] = []
    seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
    expected_pubkey_hex = pr.ed25519_public_key(seed).hex()
    with tempfile.TemporaryDirectory(prefix="fmx_pkg_validate_") as td:
        dist_a = Path(td) / "a"
        dist_b = Path(td) / "b"
        try:
            manifest_a = pr.pack_registry(root=root, out_dir=dist_a, signing_seed=seed)
            manifest_b = pr.pack_registry(root=root, out_dir=dist_b, signing_seed=seed)
        except (OSError, ValueError) as exc:
            return [f"Deterministic packing failed: {exc}"]
        if manifest_a != manifest_b:
            errors.append("Deterministic packing mismatch: manifest object differs between runs")
        for rel in ("manifest.json", "SHA256SUMS"):
            path_a = dist_a / rel
            path_b = dist_b / rel
            if path_a.read_bytes() != path_b.read_bytes():
                errors.append(f"Deterministic packing mismatch: `{rel}` bytes differ between runs")
        artifacts_a = sorted((dist_a / "packages").glob("*.fmxpkg"))
        artifacts_b = sorted((dist_b / "packages").glob("*.fmxpkg"))
        if [p.name for p in artifacts_a] != [p.name for p in artifacts_b]:
            errors.append("Deterministic packing mismatch: package artifact sets differ")
        for path_a, path_b in zip(artifacts_a, artifacts_b, strict=False):
            if path_a.read_bytes() != path_b.read_bytes():
                errors.append(f"Deterministic packing mismatch: `{path_a.name}` bytes differ")
        errors.extend(pr.verify_dist(dist_a, expected_pubkey_hex=expected_pubkey_hex))
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Validate FMXPKG manifests, SemVer dependency constraints/cycles, "
            "target/ABI metadata, SHA-256 integrity, and deterministic packing."
        )
    )
    parser.add_argument("--root", type=Path, default=ROOT, help="Repository root (default: .)")
    parser.add_argument(
        "--dist",
        type=Path,
        default=None,
        help="Verify an existing dist/ directory instead of a temporary pack roundtrip.",
    )
    parser.add_argument(
        "--pubkey-hex",
        type=str,
        default=None,
        help=(
            "Pin expected 64-hex Ed25519 public key when verifying --dist "
            f"(or set {pr.VERIFY_PUBKEY_ENV})."
        ),
    )
    parser.add_argument(
        "--no-pack-check",
        action="store_true",
        help="Skip deterministic pack/digest roundtrip validation.",
    )
    parser.add_argument(
        "--check-pack",
        action="store_true",
        help="Explicitly run the deterministic pack/digest roundtrip (default).",
    )
    args = parser.parse_args(argv)

    errors = validate_repository(args.root, check_pack=False)
    if args.dist is not None:
        pinned_pub = (
            args.pubkey_hex
            if args.pubkey_hex is not None
            else (os.environ.get(pr.VERIFY_PUBKEY_ENV, "").strip() or None)
        )
        errors.extend(pr.verify_dist(args.dist, expected_pubkey_hex=pinned_pub))
    elif args.check_pack or not args.no_pack_check:
        errors.extend(validate_pack_roundtrip(args.root))

    if errors:
        print("[fmxpkg] validation FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1
    target = str(args.dist) if args.dist is not None else "deterministic pack roundtrip"
    print(
        f"[fmxpkg] validation PASSED: schemas, dependency closure/acyclicity, "
        f"target/ABI metadata, SHA-256 hashes, and {target}."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
