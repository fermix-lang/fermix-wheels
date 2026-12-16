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
PACKAGE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
HEX32_RE = re.compile(r"^[0-9a-f]{8}$")
VALID_CAPABILITIES: frozenset[str] = frozenset(
    {"Asm", "Clock", "FFI", "FS", "IO", "Mem", "Net", "Proc", "Rand", "Sync"}
)
VALID_C_STDS: frozenset[str] = frozenset({"c89", "c99", "c23"})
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


def validate_relative_posix_path(raw_path: str, context: str) -> str:
    """Reject absolute, backslash, empty-component, and traversal paths."""
    if not raw_path or "\x00" in raw_path or "\\" in raw_path or raw_path.startswith("/"):
        raise ValueError(f"{context}: invalid relative POSIX path {raw_path!r}")
    if ":" in raw_path:
        raise ValueError(f"{context}: path must not contain drive prefixes: {raw_path!r}")
    parts = raw_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{context}: path contains empty, '.' or '..' component: {raw_path!r}")
    return raw_path


def normalize_using(raw_using: object, context: str) -> tuple[str, ...]:
    if not isinstance(raw_using, list) or not all(isinstance(c, str) for c in raw_using):
        raise ValueError(f"{context}: capabilities.using must be a list of capability strings")
    using = tuple(c.strip() for c in raw_using)
    if list(using) != sorted(set(using)):
        raise ValueError(
            f"{context}: capabilities.using must be sorted and deduplicated, got {list(using)!r}"
        )
    unknown_caps = [c for c in using if c not in VALID_CAPABILITIES]
    if unknown_caps:
        raise ValueError(f"{context}: unknown capability name(s): {unknown_caps!r}")
    return using


def normalize_c_stds(raw_stds: object, context: str) -> tuple[str, ...]:
    if not isinstance(raw_stds, list) or not raw_stds:
        raise ValueError(f"{context}: capabilities.c_stds must be a non-empty list")
    if not all(isinstance(s, str) for s in raw_stds):
        raise ValueError(f"{context}: capabilities.c_stds entries must be strings")
    c_stds = tuple(s.strip() for s in raw_stds)
    unknown_std = [s for s in c_stds if s not in VALID_C_STDS]
    if unknown_std:
        raise ValueError(f"{context}: unsupported C standard(s): {unknown_std!r}")
    canonical = tuple(s for s in ("c89", "c99", "c23") if s in c_stds)
    if c_stds != canonical:
        raise ValueError(
            f"{context}: capabilities.c_stds must be deduplicated in canonical "
            f"c89/c99/c23 order, got {list(c_stds)!r}"
        )
    return c_stds


def validate_capability_flags(
    *,
    using: tuple[str, ...],
    forbid_raw_ffi: object,
    freestanding: object,
    c_stds: tuple[str, ...],
    context: str,
) -> tuple[bool, bool]:
    if not isinstance(forbid_raw_ffi, bool):
        raise ValueError(f"{context}: capabilities.forbid_raw_ffi must be a boolean")
    if not isinstance(freestanding, bool):
        raise ValueError(f"{context}: capabilities.freestanding must be a boolean")
    if forbid_raw_ffi and "FFI" in using:
        raise ValueError(
            f"{context}: forbid_raw_ffi=true cannot declare 'FFI' in capabilities.using"
        )
    if not c_stds:
        raise ValueError(f"{context}: capabilities.c_stds must be non-empty")
    return forbid_raw_ffi, freestanding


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
    if not PACKAGE_NAME_RE.match(name):
        raise ValueError(
            f"{path}: package.name must match {PACKAGE_NAME_RE.pattern}, got {name!r}"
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

    source = validate_relative_posix_path(str(ep.get("source", "")).strip(), f"{path} source")
    verifier = validate_relative_posix_path(
        str(ep.get("verifier", "")).strip(), f"{path} verifier"
    )
    abi_header = str(ep.get("abi_header", "export-h")).strip()
    resolved_dir = directory.resolve()
    source_path = (directory / source).resolve()
    verifier_path = (directory / verifier).resolve()
    if not source or not source_path.is_file() or not source_path.is_relative_to(resolved_dir):
        raise ValueError(f"{path}: entrypoints.source missing or not found: {source!r}")
    if (
        not verifier
        or not verifier_path.is_file()
        or not verifier_path.is_relative_to(resolved_dir)
    ):
        raise ValueError(f"{path}: entrypoints.verifier missing or not found: {verifier!r}")
    if abi_header not in ("export-h", "lib"):
        raise ValueError(f"{path}: entrypoints.abi_header must be 'export-h' or 'lib'")

    using = normalize_using(caps.get("using"), str(path))
    c_stds = normalize_c_stds(caps.get("c_stds"), str(path))
    forbid_raw_ffi, freestanding = validate_capability_flags(
        using=using,
        forbid_raw_ffi=caps.get("forbid_raw_ffi", True),
        freestanding=caps.get("freestanding", True),
        c_stds=c_stds,
        context=str(path),
    )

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
    if not isinstance(flags, int) or isinstance(flags, bool) or not (0 <= flags <= 0xFFFFFFFF):
        raise ValueError(f"FMXPKG1 flags must be an unsigned 32-bit integer, got {flags!r}")
    sorted_files = sorted(files, key=lambda item: item[0].encode("utf-8"))
    seen_paths: set[str] = set()
    for rel_path, _ in sorted_files:
        validate_relative_posix_path(rel_path, "FMXPKG entry")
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
    if flags != 0:
        raise ValueError(f"Unsupported non-zero FMXPKG flags: {flags}")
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
    name_spans_end = toc_end
    payload_spans: list[tuple[int, int, int]] = []
    for idx in range(entry_count):
        off = FMXPKG_HEADER_STRUCT.size + idx * FMXPKG_TOC_STRUCT.size
        name_off, name_len, data_off, data_size, data_crc, entry_flags = (
            FMXPKG_TOC_STRUCT.unpack_from(data, off)
        )
        if name_len == 0:
            raise ValueError(f"TOC entry {idx}: empty entry name")
        if name_off < toc_end or name_off + name_len >= total_size:
            raise ValueError(f"TOC entry {idx}: name span out of bounds")
        if data_off % FMXPKG_PAYLOAD_ALIGNMENT != 0:
            raise ValueError(f"TOC entry {idx}: payload offset {data_off} is not 8-byte aligned")
        if data_off < toc_end:
            raise ValueError(f"TOC entry {idx}: payload overlaps header/TOC")
        if data_off + data_size > total_size:
            raise ValueError(f"TOC entry {idx}: payload span out of bounds")
        if entry_flags != 0:
            raise ValueError(f"TOC entry {idx}: reserved entry_flags must be 0")

        raw_name = data[name_off : name_off + name_len]
        if data[name_off + name_len] != 0:
            raise ValueError(f"TOC entry {idx}: name is not NUL-terminated")
        if b"\x00" in raw_name:
            raise ValueError(f"TOC entry {idx}: name contains embedded NUL byte")
        if prev_path_bytes is not None and raw_name <= prev_path_bytes:
            raise ValueError("FMXPKG TOC entries are not strictly sorted in ascending order")
        prev_path_bytes = raw_name
        name_spans_end = max(name_spans_end, name_off + name_len + 1)

        try:
            decoded_path = raw_name.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"TOC entry {idx}: invalid UTF-8 name: {exc}") from exc
        validate_relative_posix_path(decoded_path, f"FMXPKG TOC entry {idx}")

        payload = data[data_off : data_off + data_size]
        if ieee_crc32(payload) != data_crc:
            raise ValueError(f"TOC entry {idx}: payload CRC-32 mismatch")

        payload_spans.append((data_off, data_off + data_size, idx))
        entries.append(
            FmxPkgTocEntry(
                path=decoded_path,
                data_offset=data_off,
                data_size=data_size,
                data_crc32=data_crc,
                entry_flags=entry_flags,
            )
        )

    for data_off, _data_end, idx in payload_spans:
        if data_off < name_spans_end:
            raise ValueError(f"TOC entry {idx}: payload overlaps string table region")
    sorted_spans = sorted(payload_spans, key=lambda item: (item[0], item[1]))
    for (_prev_off, prev_end, prev_idx), (cur_off, _cur_end, cur_idx) in zip(
        sorted_spans, sorted_spans[1:], strict=False
    ):
        if cur_off < prev_end:
            raise ValueError(
                f"TOC entries {prev_idx} and {cur_idx} have overlapping payload spans"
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

    dist_resolved = dist_dir.resolve()
    sha_map: dict[str, str] = {}
    prev_rel: str | None = None
    for lineno, raw_line in enumerate(sha_path.read_text(encoding="utf-8").splitlines(), start=1):
        if "  " not in raw_line:
            errors.append(f"SHA256SUMS:{lineno}: malformed checksum line")
            continue
        expected_hash, rel_path = raw_line.split("  ", 1)
        if not SHA256_HEX_RE.match(expected_hash):
            errors.append(f"SHA256SUMS:{lineno}: invalid SHA-256 hex digest")
            continue
        try:
            validate_relative_posix_path(rel_path, f"SHA256SUMS:{lineno}")
        except ValueError as exc:
            errors.append(str(exc))
            continue
        if rel_path in sha_map:
            errors.append(f"SHA256SUMS:{lineno}: duplicate checksum entry for `{rel_path}`")
            continue
        if prev_rel is not None and rel_path.encode("utf-8") <= prev_rel.encode("utf-8"):
            errors.append(f"SHA256SUMS:{lineno}: entries are not sorted deterministically")
        prev_rel = rel_path
        target = (dist_dir / rel_path).resolve()
        if not target.is_relative_to(dist_resolved):
            errors.append(f"SHA256SUMS:{lineno}: path escapes dist dir `{rel_path}`")
            continue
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

    if dist_dir.is_dir():
        for path in sorted(dist_dir.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(dist_dir).as_posix()
            if rel == "SHA256SUMS":
                continue
            if (rel == "manifest.json" or rel.startswith("packages/")) and rel not in sha_map:
                errors.append(f"SHA256SUMS does not cover file `{rel}`")

    manifest_raw = manifest_path.read_bytes()
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [*errors, f"Invalid manifest.json: {exc}"]
    if not isinstance(manifest, dict):
        return [*errors, "manifest.json: top-level value must be an object"]

    canonical_manifest = (
        json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    if manifest_raw != canonical_manifest:
        errors.append(
            "manifest.json: file is not canonical deterministic JSON "
            "(indent=2, sort_keys=True, trailing newline)"
        )

    if manifest.get("format") != "FMXPKG/1":
        errors.append("manifest.json: format must be 'FMXPKG/1'")
    if manifest.get("schema_version") != 1:
        errors.append("manifest.json: schema_version must be 1")
    if manifest.get("repository") != "fermix-lang/fermix-wheels":
        errors.append("manifest.json: repository must be 'fermix-lang/fermix-wheels'")

    container = manifest.get("container")
    expected_container: dict[str, Any] = {
        "checksum": "crc32-ieee",
        "endianness": "little",
        "format": "FMXPKG1",
        "header_bytes": FMXPKG_HEADER_STRUCT.size,
        "magic": "FMXPKG1\\0",
        "payload_alignment": FMXPKG_PAYLOAD_ALIGNMENT,
        "toc_entry_bytes": FMXPKG_TOC_STRUCT.size,
        "toc_sorted": True,
        "version": FMXPKG_FORMAT_VERSION,
    }
    if not isinstance(container, dict):
        errors.append("manifest.json: missing container metadata object")
    else:
        for key, expected_val in expected_container.items():
            if container.get(key) != expected_val:
                errors.append(
                    f"manifest.json: container.{key} must be {expected_val!r}, "
                    f"got {container.get(key)!r}"
                )

    toolchain = manifest.get("toolchain")
    if not isinstance(toolchain, dict):
        errors.append("manifest.json: missing toolchain metadata object")
    else:
        for key in ("repo", "ref", "bootstrap"):
            if not isinstance(toolchain.get(key), str) or not toolchain.get(key):
                errors.append(f"manifest.json: toolchain.{key} must be a non-empty string")
        if isinstance(toolchain.get("ref"), str) and not re.match(
            r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$", toolchain["ref"]
        ):
            errors.append("manifest.json: toolchain.ref must be a 40-char or 64-char commit SHA")

    packages = manifest.get("packages")
    if not isinstance(packages, list):
        return [*errors, "manifest.json: missing packages list"]
    if manifest.get("package_count") != len(packages):
        errors.append("manifest.json: package_count mismatch")

    seen_names: set[str] = set()
    seen_artifacts: set[str] = set()
    prev_pkg_name: str | None = None
    for pkg_idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            errors.append(f"manifest.json: package[{pkg_idx}] must be an object")
            continue
        raw_name = pkg.get("name")
        name: str = raw_name if isinstance(raw_name, str) else ""
        raw_version = pkg.get("version")
        version: str = raw_version if isinstance(raw_version, str) else ""
        pkg_label = f"manifest.json package[{pkg_idx}] ({name!r})"
        if not PACKAGE_NAME_RE.match(name):
            errors.append(f"{pkg_label}: invalid package name")
        elif name in seen_names:
            errors.append(f"{pkg_label}: duplicate package name")
        else:
            seen_names.add(name)
        if prev_pkg_name is not None and name <= prev_pkg_name:
            errors.append("manifest.json: packages are not sorted deterministically by name")
        prev_pkg_name = name

        if not SEMVER_RE.match(version):
            errors.append(f"{pkg_label}: invalid SemVer version {version!r}")
        if pkg.get("format") != "FMXPKG/1":
            errors.append(f"{pkg_label}: format must be 'FMXPKG/1'")
        if pkg.get("kind") not in VALID_KINDS:
            errors.append(f"{pkg_label}: unsupported package kind {pkg.get('kind')!r}")
        for field in ("category", "license", "description"):
            val = pkg.get(field)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{pkg_label}: missing or invalid {field}")

        entrypoints = pkg.get("entrypoints")
        if not isinstance(entrypoints, dict):
            errors.append(f"{pkg_label}: missing entrypoints object")
        else:
            for field in ("source", "verifier"):
                val = entrypoints.get(field)
                if not isinstance(val, str):
                    errors.append(f"{pkg_label}: entrypoints.{field} must be a string")
                else:
                    try:
                        validate_relative_posix_path(val, f"{pkg_label} entrypoints.{field}")
                    except ValueError as exc:
                        errors.append(str(exc))
            if entrypoints.get("abi_header") not in ("export-h", "lib"):
                errors.append(f"{pkg_label}: entrypoints.abi_header must be 'export-h' or 'lib'")

        caps = pkg.get("capabilities")
        if not isinstance(caps, dict):
            errors.append(f"{pkg_label}: missing capabilities object")
        else:
            try:
                using = normalize_using(caps.get("using"), pkg_label)
                c_stds = normalize_c_stds(caps.get("c_stds"), pkg_label)
                validate_capability_flags(
                    using=using,
                    forbid_raw_ffi=caps.get("forbid_raw_ffi"),
                    freestanding=caps.get("freestanding"),
                    c_stds=c_stds,
                    context=pkg_label,
                )
            except ValueError as exc:
                errors.append(str(exc))

        artifact = pkg.get("artifact")
        if not isinstance(artifact, dict):
            errors.append(f"{pkg_label}: missing artifact object")
            continue
        rel_raw = artifact.get("filename")
        rel = rel_raw if isinstance(rel_raw, str) else ""
        if rel != f"packages/{name}-{version}.fmxpkg":
            errors.append(
                f"{pkg_label}: artifact.filename must be "
                f"'packages/{name}-{version}.fmxpkg', got {rel!r}"
            )
        if rel in seen_artifacts:
            errors.append(f"{pkg_label}: duplicate artifact filename {rel!r}")
        else:
            seen_artifacts.add(rel)
        if rel not in sha_map:
            errors.append(f"SHA256SUMS missing package artifact `{rel}`")
        artifact_sha = artifact.get("sha256")
        if not isinstance(artifact_sha, str) or not SHA256_HEX_RE.match(artifact_sha):
            errors.append(f"{pkg_label}: artifact.sha256 must be a lowercase SHA-256 digest")
        elif rel in sha_map and sha_map[rel] != artifact_sha:
            errors.append(f"manifest.json SHA-256 disagrees with SHA256SUMS for `{rel}`")
        artifact_crc = artifact.get("crc32")
        if not isinstance(artifact_crc, str) or not HEX32_RE.match(artifact_crc):
            errors.append(f"{pkg_label}: artifact.crc32 must be lowercase 8-hex digits")
        artifact_size = artifact.get("size_bytes")
        if (
            not isinstance(artifact_size, int)
            or isinstance(artifact_size, bool)
            or artifact_size < 0
        ):
            errors.append(f"{pkg_label}: artifact.size_bytes must be a non-negative integer")
        artifact_entries = artifact.get("entry_count")
        if (
            not isinstance(artifact_entries, int)
            or isinstance(artifact_entries, bool)
            or artifact_entries < 0
        ):
            errors.append(f"{pkg_label}: artifact.entry_count must be a non-negative integer")

        files = pkg.get("files")
        file_records: list[dict[str, Any]] = []
        if not isinstance(files, list):
            errors.append(f"{pkg_label}: files must be a list")
            files = []
        else:
            prev_file_path: str | None = None
            seen_file_paths: set[str] = set()
            for f_idx, frec in enumerate(files):
                if not isinstance(frec, dict):
                    errors.append(f"{pkg_label}: files[{f_idx}] must be an object")
                    continue
                fpath = frec.get("path")
                if not isinstance(fpath, str):
                    errors.append(f"{pkg_label}: files[{f_idx}].path must be a string")
                    continue
                try:
                    validate_relative_posix_path(fpath, f"{pkg_label} files[{f_idx}]")
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                if fpath in seen_file_paths:
                    errors.append(f"{pkg_label}: duplicate file entry `{fpath}`")
                seen_file_paths.add(fpath)
                if prev_file_path is not None and fpath.encode("utf-8") <= prev_file_path.encode(
                    "utf-8"
                ):
                    errors.append(f"{pkg_label}: files are not sorted deterministically by path")
                prev_file_path = fpath
                sha_val = frec.get("sha256")
                if not isinstance(sha_val, str) or not SHA256_HEX_RE.match(sha_val):
                    errors.append(f"{pkg_label}: files[{f_idx}].sha256 invalid")
                crc_val = frec.get("crc32")
                if not isinstance(crc_val, str) or not HEX32_RE.match(crc_val):
                    errors.append(f"{pkg_label}: files[{f_idx}].crc32 invalid")
                size_val = frec.get("size_bytes")
                if (
                    not isinstance(size_val, int)
                    or isinstance(size_val, bool)
                    or size_val < 0
                ):
                    errors.append(f"{pkg_label}: files[{f_idx}].size_bytes invalid")
                file_records.append(frec)

        if rel not in sha_map:
            continue
        artifact_path = (dist_dir / rel).resolve()
        if not artifact_path.is_relative_to(dist_resolved) or not artifact_path.is_file():
            continue
        raw_artifact = artifact_path.read_bytes()
        try:
            header, entries = parse_fmxpkg_bytes(raw_artifact)
        except ValueError as exc:
            errors.append(f"Invalid FMXPKG1 container `{rel}`: {exc}")
            continue
        if (
            isinstance(artifact_size, int)
            and not isinstance(artifact_size, bool)
            and header.total_size != artifact_size
        ):
            errors.append(f"manifest.json size_bytes mismatch for `{rel}`")
        if (
            isinstance(artifact_entries, int)
            and not isinstance(artifact_entries, bool)
            and header.entry_count != artifact_entries
        ):
            errors.append(f"manifest.json entry_count mismatch for `{rel}`")
        if f"{header.crc32:08x}" != artifact_crc:
            errors.append(f"manifest.json CRC-32 mismatch for `{rel}`")
        if header.entry_count != len(file_records):
            errors.append(f"manifest.json file count mismatch for `{rel}`")
        manifest_paths = [f["path"] for f in file_records if isinstance(f.get("path"), str)]
        if [e.path for e in entries] != manifest_paths:
            errors.append(f"manifest.json file list disagrees with FMXPKG1 TOC for `{rel}`")
        for entry, frec in zip(entries, file_records, strict=False):
            payload = raw_artifact[entry.data_offset : entry.data_offset + entry.data_size]
            if entry.data_size != frec.get("size_bytes"):
                errors.append(
                    f"manifest.json size mismatch for `{rel}:{entry.path}`"
                )
            if f"{entry.data_crc32:08x}" != frec.get("crc32"):
                errors.append(
                    f"manifest.json CRC-32 mismatch for `{rel}:{entry.path}`"
                )
            if sha256_bytes(payload) != frec.get("sha256"):
                errors.append(
                    f"manifest.json SHA-256 mismatch for `{rel}:{entry.path}`"
                )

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
