#!/usr/bin/env python3
"""Deterministic FMXPKG1 binary packer and registry indexer for fermix-wheels.

Builds reproducible, 8-byte-aligned `FMXPKG1` binary containers under `dist/packages/`
compatible with `fermix` and `fermix-os` (fermix-os#27), and emits a deterministic
`dist/manifest.json` registry index alongside `dist/SHA256SUMS`.

Binary container layout (`FMXPKG1`, all fields little-endian):
  - Header (32 bytes, offset 0):
      [0..8)   magic        : 8B  b"FMXPKG1\\x00"
      [8..12)  version      : u32 (1)
      [12..16) flags        : u32 (0)
      [16..24) total_size   : u64 (total image size in bytes, 8-byte aligned)
      [24..28) entry_count  : u32 (number of TOC entries)
      [28..32) crc32        : u32 (IEEE 802.3 CRC-32 over entire image with crc32 field zeroed)
  - Pre-sorted TOC (entry_count * 32 bytes, offset 32, sorted lexicographically by UTF-8 path):
      [0..4)   name_offset  : u32 (absolute offset in string table)
      [4..8)   name_len     : u32 (byte length of UTF-8 relative path)
      [8..16)  data_offset  : u64 (absolute offset of payload, strictly 8-byte aligned)
      [16..24) data_size    : u64 (exact byte length of payload)
      [24..28) data_crc32   : u32 (IEEE 802.3 CRC-32 of payload bytes)
      [28..32) entry_flags  : u32 (reserved, 0)
  - UTF-8 NUL-terminated string table, zero-padded to 8-byte alignment
  - Payload region: each entry payload starts at an 8-byte aligned offset and is zero-padded
    to 8-byte alignment for zero-copy access on x86_64/aarch64/riscv64.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import subprocess
import sys
import tomllib
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from bootstrap_compiler import ROOT, load_toolchain_contract

FMXPKG_MAGIC = b"FMXPKG1\x00"
FMXPKG_FORMAT_VERSION = 1
FMXPKG_PAYLOAD_ALIGNMENT = 8
FMXPKG_HEADER_STRUCT = struct.Struct("<8sIIQII")
FMXPKG_TOC_STRUCT = struct.Struct("<IIQQII")

SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
VALID_CAPABILITIES: frozenset[str] = frozenset(
    {"Asm", "Clock", "FFI", "FS", "IO", "Mem", "Net", "Proc", "Rand", "Sync"}
)
VALID_KINDS: frozenset[str] = frozenset({"library", "bare-metal", "asset", "tool"})
EXCLUDED_PACK_NAMES: frozenset[str] = frozenset({"__pycache__", ".DS_Store"})


@dataclass(frozen=True)
class FmxPkgManifest:
    format: str
    name: str
    version: str
    kind: str
    category: str
    license: str
    description: str
    source: str
    verifier: str
    abi_header: str
    using: tuple[str, ...]
    forbid_raw_ffi: bool
    freestanding: bool
    c_stds: tuple[str, ...]
    directory: Path


@dataclass(frozen=True)
class FmxPkgTocEntry:
    path: str
    data_offset: int
    data_size: int
    data_crc32: int
    entry_flags: int


@dataclass(frozen=True)
class FmxPkgHeader:
    version: int
    flags: int
    total_size: int
    entry_count: int
    crc32: int


def _align_up(value: int, alignment: int = FMXPKG_PAYLOAD_ALIGNMENT) -> int:
    rem = value % alignment
    return value if rem == 0 else value + (alignment - rem)


def ieee_crc32(data: bytes) -> int:
    """Compute standard IEEE 802.3 CRC-32 compatible with `fmx_crc32`."""
    return zlib.crc32(data) & 0xFFFFFFFF


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def load_fmxpkg_manifest(path: Path) -> FmxPkgManifest:
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    pkg = data.get("package")
    ep = data.get("entrypoints")
    caps = data.get("capabilities")
    if not isinstance(pkg, dict):
        raise ValueError(f"{path}: missing [package] table")
    if not isinstance(ep, dict):
        raise ValueError(f"{path}: missing [entrypoints] table")
    if not isinstance(caps, dict):
        raise ValueError(f"{path}: missing [capabilities] table")

    fmt = str(pkg.get("format", "")).strip()
    if fmt != "FMXPKG/1":
        raise ValueError(f"{path}: package.format must be 'FMXPKG/1', got {fmt!r}")

    directory = path.parent
    name = str(pkg.get("name", "")).strip()
    if not name or name != directory.name:
        raise ValueError(
            f"{path}: package.name ({name!r}) must match directory name ({directory.name!r})"
        )

    version = str(pkg.get("version", "")).strip()
    if not SEMVER_RE.match(version):
        raise ValueError(f"{path}: package.version must be valid SemVer, got {version!r}")

    kind = str(pkg.get("kind", "")).strip()
    if kind not in VALID_KINDS:
        raise ValueError(f"{path}: unsupported package.kind {kind!r}")

    category = str(pkg.get("category", "")).strip()
    if not category:
        raise ValueError(f"{path}: missing package.category")

    pkg_license = str(pkg.get("license", "")).strip()
    if not pkg_license:
        raise ValueError(f"{path}: missing package.license")

    description = str(pkg.get("description", "")).strip()
    if not description:
        raise ValueError(f"{path}: missing package.description")

    source = str(ep.get("source", "")).strip()
    verifier = str(ep.get("verifier", "")).strip()
    abi_header = str(ep.get("abi_header", "export-h")).strip()
    if not source or not (directory / source).is_file():
        raise ValueError(f"{path}: entrypoints.source missing or not found: {source!r}")
    if not verifier or not (directory / verifier).is_file():
        raise ValueError(f"{path}: entrypoints.verifier missing or not found: {verifier!r}")
    if abi_header not in ("export-h", "lib"):
        raise ValueError(f"{path}: entrypoints.abi_header must be 'export-h' or 'lib'")

    raw_using = caps.get("using")
    if not isinstance(raw_using, list) or not all(isinstance(c, str) for c in raw_using):
        raise ValueError(f"{path}: capabilities.using must be a list of capability strings")
    using = tuple(c.strip() for c in raw_using)
    if list(using) != sorted(set(using)):
        raise ValueError(
            f"{path}: capabilities.using must be sorted and deduplicated, got {list(using)!r}"
        )
    unknown_caps = [c for c in using if c not in VALID_CAPABILITIES]
    if unknown_caps:
        raise ValueError(f"{path}: unknown capability name(s): {unknown_caps!r}")

    forbid_raw_ffi = bool(caps.get("forbid_raw_ffi", True))
    if forbid_raw_ffi and "FFI" in using:
        raise ValueError(f"{path}: forbid_raw_ffi=true cannot declare 'FFI' in capabilities.using")

    freestanding = bool(caps.get("freestanding", True))
    raw_stds = caps.get("c_stds")
    if not isinstance(raw_stds, list) or not raw_stds:
        raise ValueError(f"{path}: capabilities.c_stds must be a non-empty list")
    c_stds = tuple(str(s).strip() for s in raw_stds)

    return FmxPkgManifest(
        format=fmt,
        name=name,
        version=version,
        kind=kind,
        category=category,
        license=pkg_license,
        description=description,
        source=source,
        verifier=verifier,
        abi_header=abi_header,
        using=using,
        forbid_raw_ffi=forbid_raw_ffi,
        freestanding=freestanding,
        c_stds=c_stds,
        directory=directory,
    )


def discover_fmxpkgs(root: Path = ROOT) -> list[FmxPkgManifest]:
    wheels_dir = root / "wheels"
    if not wheels_dir.is_dir():
        return []
    return [load_fmxpkg_manifest(p) for p in sorted(wheels_dir.glob("*/fmxpkg.toml"))]


def collect_package_files(pkg_dir: Path) -> list[tuple[str, bytes]]:
    """Collect package files in deterministic UTF-8 lexicographical order."""
    entries: list[tuple[str, bytes]] = []
    for path in sorted(pkg_dir.rglob("*")):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(pkg_dir).parts
        if any(part in EXCLUDED_PACK_NAMES or part.endswith(".pyc") for part in rel_parts):
            continue
        rel_posix = path.relative_to(pkg_dir).as_posix()
        entries.append((rel_posix, path.read_bytes()))
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    return entries


def build_fmxpkg_bytes(files: list[tuple[str, bytes]], flags: int = 0) -> bytes:
    """Build a deterministic, 8-byte-aligned FMXPKG1 binary container."""
    sorted_files = sorted(files, key=lambda item: item[0].encode("utf-8"))
    seen_paths: set[str] = set()
    for rel_path, _ in sorted_files:
        if rel_path in seen_paths:
            raise ValueError(f"Duplicate package entry path: {rel_path!r}")
        seen_paths.add(rel_path)

    entry_count = len(sorted_files)
    toc_start = FMXPKG_HEADER_STRUCT.size
    strtab_start = toc_start + entry_count * FMXPKG_TOC_STRUCT.size

    strtab = bytearray()
    name_spans: list[tuple[int, int]] = []
    for rel_path, _ in sorted_files:
        encoded = rel_path.encode("utf-8")
        name_spans.append((strtab_start + len(strtab), len(encoded)))
        strtab.extend(encoded)
        strtab.append(0)

    payload_region_start = _align_up(strtab_start + len(strtab))
    strtab_pad = payload_region_start - (strtab_start + len(strtab))

    toc_bytes = bytearray()
    payload_bytes = bytearray()
    cursor = payload_region_start
    for (rel_path, content), (name_off, name_len) in zip(sorted_files, name_spans, strict=True):
        assert cursor % FMXPKG_PAYLOAD_ALIGNMENT == 0, f"Unaligned payload offset for {rel_path}"
        data_off = cursor
        data_size = len(content)
        data_crc = ieee_crc32(content)
        toc_bytes.extend(
            FMXPKG_TOC_STRUCT.pack(name_off, name_len, data_off, data_size, data_crc, 0)
        )
        payload_bytes.extend(content)
        next_cursor = _align_up(cursor + data_size)
        pad_len = next_cursor - (cursor + data_size)
        if pad_len:
            payload_bytes.extend(b"\x00" * pad_len)
        cursor = next_cursor

    total_size = cursor
    header_zero_crc = FMXPKG_HEADER_STRUCT.pack(
        FMXPKG_MAGIC,
        FMXPKG_FORMAT_VERSION,
        flags,
        total_size,
        entry_count,
        0,
    )
    image = bytearray()
    image.extend(header_zero_crc)
    image.extend(toc_bytes)
    image.extend(strtab)
    if strtab_pad:
        image.extend(b"\x00" * strtab_pad)
    image.extend(payload_bytes)

    if len(image) != total_size:
        raise AssertionError(f"FMXPKG1 size mismatch: {len(image)} != {total_size}")

    archive_crc = ieee_crc32(bytes(image))
    struct.pack_into("<I", image, 28, archive_crc)
    return bytes(image)


def parse_fmxpkg_bytes(data: bytes) -> tuple[FmxPkgHeader, list[FmxPkgTocEntry]]:
    """Validate and parse an FMXPKG1 binary container."""
    if len(data) < FMXPKG_HEADER_STRUCT.size:
        raise ValueError("FMXPKG1 image shorter than 32-byte header")

    magic, version, flags, total_size, entry_count, stored_crc = FMXPKG_HEADER_STRUCT.unpack_from(
        data, 0
    )
    if magic != FMXPKG_MAGIC:
        raise ValueError(f"Invalid FMXPKG magic: {magic!r}")
    if version != FMXPKG_FORMAT_VERSION:
        raise ValueError(f"Unsupported FMXPKG version: {version}")
    if total_size != len(data):
        raise ValueError(f"FMXPKG total_size mismatch: header={total_size}, actual={len(data)}")
    if total_size % FMXPKG_PAYLOAD_ALIGNMENT != 0:
        raise ValueError(f"FMXPKG total_size is not 8-byte aligned: {total_size}")

    zeroed = data[:28] + b"\x00\x00\x00\x00" + data[32:]
    computed_crc = ieee_crc32(zeroed)
    if computed_crc != stored_crc:
        raise ValueError(
            f"FMXPKG CRC-32 mismatch: header=0x{stored_crc:08x}, computed=0x{computed_crc:08x}"
        )

    toc_end = FMXPKG_HEADER_STRUCT.size + entry_count * FMXPKG_TOC_STRUCT.size
    if toc_end > total_size:
        raise ValueError("FMXPKG TOC extends past end of image")

    entries: list[FmxPkgTocEntry] = []
    prev_path_bytes: bytes | None = None
    for idx in range(entry_count):
        off = FMXPKG_HEADER_STRUCT.size + idx * FMXPKG_TOC_STRUCT.size
        name_off, name_len, data_off, data_size, data_crc, entry_flags = (
            FMXPKG_TOC_STRUCT.unpack_from(data, off)
        )
        if name_off < toc_end or name_off + name_len > total_size:
            raise ValueError(f"TOC entry {idx}: name span out of bounds")
        if data_off % FMXPKG_PAYLOAD_ALIGNMENT != 0:
            raise ValueError(f"TOC entry {idx}: payload offset {data_off} is not 8-byte aligned")
        if data_off + data_size > total_size:
            raise ValueError(f"TOC entry {idx}: payload span out of bounds")

        raw_name = data[name_off : name_off + name_len]
        if prev_path_bytes is not None and raw_name <= prev_path_bytes:
            raise ValueError("FMXPKG TOC entries are not strictly sorted in ascending order")
        prev_path_bytes = raw_name

        payload = data[data_off : data_off + data_size]
        if ieee_crc32(payload) != data_crc:
            raise ValueError(f"TOC entry {idx}: payload CRC-32 mismatch")

        entries.append(
            FmxPkgTocEntry(
                path=raw_name.decode("utf-8"),
                data_offset=data_off,
                data_size=data_size,
                data_crc32=data_crc,
                entry_flags=entry_flags,
            )
        )

    return (
        FmxPkgHeader(
            version=version,
            flags=flags,
            total_size=total_size,
            entry_count=entry_count,
            crc32=stored_crc,
        ),
        entries,
    )


def lookup_fmxpkg_entry(data: bytes, target_path: str) -> bytes | None:
    """O(log N) binary-search lookup inside a validated FMXPKG1 binary container."""
    header, _ = parse_fmxpkg_bytes(data)
    target = target_path.encode("utf-8")
    lo = 0
    hi = header.entry_count - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        off = FMXPKG_HEADER_STRUCT.size + mid * FMXPKG_TOC_STRUCT.size
        name_off, name_len, data_off, data_size, _, _ = FMXPKG_TOC_STRUCT.unpack_from(data, off)
        mid_name = data[name_off : name_off + name_len]
        if mid_name == target:
            return data[data_off : data_off + data_size]
        if mid_name < target:
            lo = mid + 1
        else:
            hi = mid - 1
    return None


def pack_registry(
    root: Path = ROOT,
    out_dir: Path | None = None,
    wheel_filter: str | None = None,
) -> dict[str, Any]:
    """Pack wheels into `out_dir/packages/*.fmxpkg` and emit `manifest.json` + `SHA256SUMS`."""
    dest = out_dir if out_dir is not None else (root / "dist")
    packages_dir = dest / "packages"
    packages_dir.mkdir(parents=True, exist_ok=True)

    contract = load_toolchain_contract(root / "TOOLCHAIN.toml")
    manifests = discover_fmxpkgs(root)
    if wheel_filter:
        manifests = [m for m in manifests if m.name == wheel_filter]
    if not manifests:
        raise ValueError("No FMXPKG manifests found to pack.")

    # Remove stale artifacts when doing a full pack so dist/ stays strictly deterministic
    if wheel_filter is None:
        for existing in packages_dir.glob("*.fmxpkg"):
            existing.unlink()

    package_records: list[dict[str, Any]] = []
    checksum_entries: list[tuple[str, str]] = []

    for pkg in sorted(manifests, key=lambda m: m.name):
        pkg_files = collect_package_files(pkg.directory)
        archive_bytes = build_fmxpkg_bytes(pkg_files)
        header, _ = parse_fmxpkg_bytes(archive_bytes)

        artifact_rel = f"packages/{pkg.name}-{pkg.version}.fmxpkg"
        artifact_path = dest / artifact_rel
        artifact_path.write_bytes(archive_bytes)

        artifact_sha = sha256_bytes(archive_bytes)
        checksum_entries.append((artifact_rel, artifact_sha))

        file_records = [
            {
                "crc32": f"{ieee_crc32(content):08x}",
                "path": rel_path,
                "sha256": sha256_bytes(content),
                "size_bytes": len(content),
            }
            for rel_path, content in pkg_files
        ]

        package_records.append(
            {
                "artifact": {
                    "crc32": f"{header.crc32:08x}",
                    "entry_count": header.entry_count,
                    "filename": artifact_rel,
                    "sha256": artifact_sha,
                    "size_bytes": header.total_size,
                },
                "capabilities": {
                    "c_stds": list(pkg.c_stds),
                    "forbid_raw_ffi": pkg.forbid_raw_ffi,
                    "freestanding": pkg.freestanding,
                    "using": list(pkg.using),
                },
                "category": pkg.category,
                "description": pkg.description,
                "entrypoints": {
                    "abi_header": pkg.abi_header,
                    "source": pkg.source,
                    "verifier": pkg.verifier,
                },
                "files": file_records,
                "format": pkg.format,
                "kind": pkg.kind,
                "license": pkg.license,
                "name": pkg.name,
                "version": pkg.version,
            }
        )

    manifest_obj: dict[str, Any] = {
        "container": {
            "checksum": "crc32-ieee",
            "endianness": "little",
            "format": "FMXPKG1",
            "header_bytes": FMXPKG_HEADER_STRUCT.size,
            "magic": "FMXPKG1\\0",
            "payload_alignment": FMXPKG_PAYLOAD_ALIGNMENT,
            "toc_entry_bytes": FMXPKG_TOC_STRUCT.size,
            "toc_sorted": True,
            "version": FMXPKG_FORMAT_VERSION,
        },
        "format": "FMXPKG/1",
        "package_count": len(package_records),
        "packages": package_records,
        "repository": "fermix-lang/fermix-wheels",
        "schema_version": 1,
        "toolchain": {
            "bootstrap": contract.bootstrap,
            "ref": contract.ref,
            "repo": contract.repo,
        },
    }

    manifest_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    manifest_path = dest / "manifest.json"
    manifest_path.write_bytes(manifest_bytes)
    checksum_entries.append(("manifest.json", sha256_bytes(manifest_bytes)))

    checksum_entries.sort(key=lambda item: item[0])
    sha_lines = [f"{digest}  {rel_path}\n" for rel_path, digest in checksum_entries]
    (dest / "SHA256SUMS").write_bytes("".join(sha_lines).encode("utf-8"))

    return manifest_obj


def verify_dist(dist_dir: Path) -> list[str]:
    """Verify SHA256SUMS, manifest.json, and all FMXPKG1 containers under `dist_dir`."""
    errors: list[str] = []
    sha_path = dist_dir / "SHA256SUMS"
    manifest_path = dist_dir / "manifest.json"
    if not sha_path.is_file():
        return [f"Missing {sha_path}"]
    if not manifest_path.is_file():
        return [f"Missing {manifest_path}"]

    sha_map: dict[str, str] = {}
    for lineno, raw_line in enumerate(sha_path.read_text(encoding="utf-8").splitlines(), start=1):
        if "  " not in raw_line:
            errors.append(f"SHA256SUMS:{lineno}: malformed checksum line")
            continue
        expected_hash, rel_path = raw_line.split("  ", 1)
        if len(expected_hash) != 64:
            errors.append(f"SHA256SUMS:{lineno}: invalid SHA-256 hex digest")
            continue
        target = dist_dir / rel_path
        if not target.is_file():
            errors.append(f"SHA256SUMS:{lineno}: missing file `{rel_path}`")
            continue
        actual_hash = sha256_file(target)
        if actual_hash != expected_hash:
            errors.append(
                f"SHA256SUMS:{lineno}: digest mismatch for `{rel_path}` "
                f"(expected {expected_hash}, got {actual_hash})"
            )
        sha_map[rel_path] = expected_hash

    if "manifest.json" not in sha_map:
        errors.append("SHA256SUMS does not cover manifest.json")

    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [*errors, f"Invalid manifest.json: {exc}"]

    packages = manifest.get("packages")
    if not isinstance(packages, list):
        return [*errors, "manifest.json: missing packages list"]
    if manifest.get("package_count") != len(packages):
        errors.append("manifest.json: package_count mismatch")

    for pkg in packages:
        artifact = pkg.get("artifact", {})
        rel = str(artifact.get("filename", ""))
        if rel not in sha_map:
            errors.append(f"SHA256SUMS missing package artifact `{rel}`")
            continue
        if sha_map[rel] != artifact.get("sha256"):
            errors.append(f"manifest.json SHA-256 disagrees with SHA256SUMS for `{rel}`")
        artifact_path = dist_dir / rel
        try:
            header, entries = parse_fmxpkg_bytes(artifact_path.read_bytes())
        except ValueError as exc:
            errors.append(f"Invalid FMXPKG1 container `{rel}`: {exc}")
            continue
        if f"{header.crc32:08x}" != artifact.get("crc32"):
            errors.append(f"manifest.json CRC-32 mismatch for `{rel}`")
        if header.entry_count != len(pkg.get("files", [])):
            errors.append(f"manifest.json file count mismatch for `{rel}`")
        manifest_paths = [f["path"] for f in pkg.get("files", [])]
        if [e.path for e in entries] != manifest_paths:
            errors.append(f"manifest.json file list disagrees with FMXPKG1 TOC for `{rel}`")

    return errors


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Pack Fermix wheels into deterministic FMXPKG1 containers, "
            "manifest.json, and SHA256SUMS."
        )
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=ROOT / "dist",
        help="Output directory for packages/, manifest.json, and SHA256SUMS (default: dist).",
    )
    parser.add_argument(
        "--wheel",
        type=str,
        default=None,
        help="Pack only a single wheel by name.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Run scripts/verify_wheels.py before packing.",
    )
    parser.add_argument(
        "--verify-dist",
        action="store_true",
        help="Verify an existing dist directory instead of packing.",
    )
    args = parser.parse_args()

    if args.verify_dist:
        errors = verify_dist(args.out_dir)
        if errors:
            for err in errors:
                print(f"[pack] FAIL: {err}", file=sys.stderr)
            return 1
        print(f"[pack] dist verification PASSED: {args.out_dir}")
        return 0

    if args.verify:
        cmd = [sys.executable, str(ROOT / "scripts" / "verify_wheels.py")]
        if args.wheel:
            cmd.extend(["--wheel", args.wheel])
        subprocess.run(cmd, cwd=str(ROOT), check=True)

    manifest = pack_registry(root=ROOT, out_dir=args.out_dir, wheel_filter=args.wheel)
    errors = verify_dist(args.out_dir)
    if errors:
        for err in errors:
            print(f"[pack] FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"[pack] packed {manifest['package_count']} FMXPKG1 package(s) into {args.out_dir} "
        "(manifest.json + SHA256SUMS verified)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
