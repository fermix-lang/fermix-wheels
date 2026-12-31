"""Canonical 40B/40B FMXPKG1 binary container codec matching `fermix-pkg`.

Format SSOT: `fermix/docs/specs/FMXLIB_AND_MANIFEST_RFC.md` and
`fermix/tools/fermix-pkg/{fmxlib.py,fermix_pkg_core.fmx}`.

All multi-byte integers are little-endian unsigned integers:
  - Header (40 bytes, offset 0, `<8sIIIIQII`):
      [0..8)   magic        : 8B  b"FMXPKG1\\x00"
      [8..12)  version      : u32 (1)
      [12..16) flags        : u32 (0)
      [16..20) entry_count  : u32 (0..=65536)
      [20..24) reserved     : u32 (0)
      [24..32) toc_offset   : u64 (40)
      [32..36) strtab_size  : u32 (unpadded NUL-terminated UTF-8 string table bytes)
      [36..40) header_crc32 : u32 (IEEE 802.3 CRC-32 over header bytes [0..36))
  - Pre-sorted TOC (entry_count * 40 bytes, offset 40, `<IIIIQQQ`):
      [0..4)   name_offset    : u32 (offset relative to start of string table)
      [4..8)   name_len       : u32 (UTF-8 byte length excluding trailing NUL)
      [8..12)  data_crc32     : u32 (IEEE 802.3 CRC-32 of unpadded payload bytes)
      [12..16) entry_flags    : u32 (0)
      [16..24) data_offset    : u64 (absolute payload offset, 8-byte aligned)
      [24..32) data_size      : u64 (exact unpadded payload length)
      [32..40) reserved       : u64 (0)
  - External UTF-8 NUL-terminated string table, zero-padded to 8-byte boundary
  - Contiguous 8-byte-aligned payload region, each payload zero-padded to 8-byte boundary
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

FMXPKG_MAGIC = b"FMXPKG1\x00"
FMXPKG_FORMAT_VERSION = 1
FMXPKG_PAYLOAD_ALIGNMENT = 8
FMXPKG_MAX_ENTRIES = 65536
FMXPKG_HEADER_STRUCT = struct.Struct("<8sIIIIQII")
FMXPKG_HEADER_SIZE = FMXPKG_HEADER_STRUCT.size  # 40 bytes
FMXPKG_TOC_STRUCT = struct.Struct("<IIIIQQQ")
FMXPKG_TOC_SIZE = FMXPKG_TOC_STRUCT.size  # 40 bytes

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
HEX32_RE = re.compile(r"^[0-9a-f]{8}$")
EXCLUDED_PACK_NAMES: frozenset[str] = frozenset({"__pycache__", ".DS_Store"})


@dataclass(frozen=True)
class FmxPkgTocEntry:
    path: str
    data_offset: int
    data_size: int
    data_crc32: int
    entry_flags: int
    name_offset: int = 0
    name_len: int = 0


@dataclass(frozen=True)
class FmxPkgHeader:
    version: int
    flags: int
    total_size: int
    entry_count: int
    crc32: int
    toc_offset: int = FMXPKG_HEADER_SIZE
    strtab_size: int = 0


def _align_up(value: int, alignment: int = FMXPKG_PAYLOAD_ALIGNMENT) -> int:
    rem = value % alignment
    return value if rem == 0 else value + (alignment - rem)


def _zero_pad(size: int, alignment: int = FMXPKG_PAYLOAD_ALIGNMENT) -> bytes:
    rem = size % alignment
    return b"" if rem == 0 else b"\x00" * (alignment - rem)


def ieee_crc32(data: bytes) -> int:
    """Compute standard IEEE 802.3 CRC-32 compatible with `fmx_crc32` and `fermix-pkg`."""
    return zlib.crc32(data) & 0xFFFFFFFF


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def validate_relative_posix_path(raw_path: str, context: str) -> str:
    """Reject absolute, control-char, backslash, colon, empty-component, and traversal paths."""
    if not raw_path or "\\" in raw_path or raw_path.startswith("/"):
        raise ValueError(f"{context}: invalid relative POSIX path {raw_path!r}")
    if any(ord(ch) < 0x20 or ch in "\x7f\x85\u2028\u2029" for ch in raw_path):
        raise ValueError(
            f"{context}: path must not contain control or line-break characters: {raw_path!r}"
        )
    if raw_path.endswith("/"):
        raise ValueError(f"{context}: path must not end with '/': {raw_path!r}")
    if ":" in raw_path:
        raise ValueError(f"{context}: path must not contain drive prefixes: {raw_path!r}")
    parts = raw_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"{context}: path contains empty, '.' or '..' component: {raw_path!r}")
    return raw_path


def compute_content_sha256(files: Sequence[tuple[str, bytes]]) -> str:
    sorted_files = sorted(files, key=lambda item: item[0].encode("utf-8"))
    canonical = "".join(
        f"{sha256_bytes(content)}  {rel_path}\n" for rel_path, content in sorted_files
    )
    return sha256_bytes(canonical.encode("utf-8"))


def collect_package_files(pkg_dir: Path) -> list[tuple[str, bytes]]:
    """Collect package files in deterministic UTF-8 lexicographical order."""
    root_resolved = pkg_dir.resolve()
    entries: list[tuple[str, bytes]] = []
    for dirpath, dirnames, filenames in os.walk(pkg_dir, followlinks=False):
        current_dir = Path(dirpath)
        if current_dir != pkg_dir and (
            current_dir.is_symlink() or not current_dir.resolve().is_relative_to(root_resolved)
        ):
            raise ValueError(
                f"Package directory must not contain symlink or escaping directory: {current_dir}"
            )
        dirnames.sort()
        filenames.sort()
        for name in dirnames:
            child_dir = current_dir / name
            if child_dir.is_symlink() or not child_dir.resolve().is_relative_to(root_resolved):
                raise ValueError(
                    f"Package directory must not contain symlink or escaping directory: {child_dir}"
                )
        for name in filenames:
            file_path = current_dir / name
            if file_path.is_symlink() or not file_path.resolve().is_relative_to(root_resolved):
                raise ValueError(
                    f"Package directory must not contain symlink or escaping file: {file_path}"
                )
            rel_parts = file_path.relative_to(pkg_dir).parts
            if any(part in EXCLUDED_PACK_NAMES or part.endswith(".pyc") for part in rel_parts):
                continue
            if not file_path.is_file():
                continue
            rel_posix = file_path.relative_to(pkg_dir).as_posix()
            entries.append((rel_posix, file_path.read_bytes()))
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    return entries


def build_fmxpkg_bytes(files: Sequence[tuple[str, bytes]], flags: int = 0) -> bytes:
    """Build a canonical deterministic 40B-header / 40B-TOC FMXPKG1 container."""
    if not isinstance(flags, int) or isinstance(flags, bool) or flags != 0:
        raise ValueError(f"FMXPKG1 v1 requires flags == 0, got {flags!r}")

    sorted_files = sorted(files, key=lambda item: item[0].encode("utf-8"))
    if len(sorted_files) > FMXPKG_MAX_ENTRIES:
        raise ValueError(f"FMXPKG1 entry count {len(sorted_files)} exceeds {FMXPKG_MAX_ENTRIES}")

    seen_paths: set[bytes] = set()
    encoded_items: list[tuple[bytes, bytes]] = []
    for rel_path, content in sorted_files:
        validate_relative_posix_path(rel_path, "FMXPKG entry")
        name_bytes = rel_path.encode("utf-8")
        if name_bytes in seen_paths:
            raise ValueError(f"Duplicate package entry path: {rel_path!r}")
        if not isinstance(content, (bytes, bytearray, memoryview)):
            raise ValueError(f"Payload for {rel_path!r} must be bytes-like")
        seen_paths.add(name_bytes)
        encoded_items.append((name_bytes, bytes(content)))

    entry_count = len(encoded_items)
    toc_offset = FMXPKG_HEADER_SIZE
    toc_size = entry_count * FMXPKG_TOC_SIZE

    strtab = bytearray()
    name_spans: list[tuple[int, int]] = []
    for name_bytes, _ in encoded_items:
        name_spans.append((len(strtab), len(name_bytes)))
        strtab.extend(name_bytes)
        strtab.append(0)

    strtab_size = len(strtab)
    strtab_pad = _zero_pad(toc_offset + toc_size + strtab_size)
    data_start = toc_offset + toc_size + strtab_size + len(strtab_pad)
    if data_start % FMXPKG_PAYLOAD_ALIGNMENT != 0:
        raise AssertionError("internal error: data_start must be 8-byte aligned")

    toc_bytes = bytearray()
    payload_bytes = bytearray()
    cursor = data_start
    for (_name_bytes, content), (name_off, name_len) in zip(encoded_items, name_spans, strict=True):
        data_size = len(content)
        data_crc = ieee_crc32(content)
        toc_bytes.extend(
            FMXPKG_TOC_STRUCT.pack(name_off, name_len, data_crc, 0, cursor, data_size, 0)
        )
        pad = _zero_pad(data_size)
        payload_bytes.extend(content)
        payload_bytes.extend(pad)
        cursor += data_size + len(pad)

    header_wo_crc = FMXPKG_HEADER_STRUCT.pack(
        FMXPKG_MAGIC,
        FMXPKG_FORMAT_VERSION,
        0,
        entry_count,
        0,
        toc_offset,
        strtab_size,
        0,
    )[:36]
    header_crc = ieee_crc32(header_wo_crc)
    header = header_wo_crc + struct.pack("<I", header_crc)
    return header + bytes(toc_bytes) + bytes(strtab) + strtab_pad + bytes(payload_bytes)


def _parse_header(data: bytes) -> FmxPkgHeader:
    if len(data) < FMXPKG_HEADER_SIZE:
        raise ValueError(
            f"FMXPKG1 image shorter than {FMXPKG_HEADER_SIZE}-byte canonical header: "
            f"{len(data)} bytes"
        )
    if len(data) % FMXPKG_PAYLOAD_ALIGNMENT != 0:
        raise ValueError(f"FMXPKG1 total_size is not 8-byte aligned: {len(data)}")

    (
        magic,
        version,
        flags,
        entry_count,
        reserved,
        toc_offset,
        strtab_size,
        header_crc,
    ) = FMXPKG_HEADER_STRUCT.unpack_from(data, 0)

    if magic != FMXPKG_MAGIC:
        raise ValueError(f"Invalid FMXPKG magic: expected {FMXPKG_MAGIC!r}, got {magic!r}")
    if version != FMXPKG_FORMAT_VERSION:
        raise ValueError(
            f"Unsupported FMXPKG version: {version} "
            "(legacy 32B/32B or bare-metal 32B/64B containers are rejected)"
        )
    if flags != 0:
        raise ValueError(f"Unsupported non-zero FMXPKG flags: 0x{flags:08x}")
    if reserved != 0:
        raise ValueError(f"Non-zero reserved FMXPKG header field: 0x{reserved:08x}")
    if toc_offset != FMXPKG_HEADER_SIZE:
        raise ValueError(
            f"Invalid FMXPKG toc_offset {toc_offset} (expected canonical {FMXPKG_HEADER_SIZE})"
        )
    if entry_count > FMXPKG_MAX_ENTRIES:
        raise ValueError(f"FMXPKG entry_count {entry_count} exceeds max {FMXPKG_MAX_ENTRIES}")

    computed_crc = ieee_crc32(data[:36])
    if computed_crc != header_crc:
        raise ValueError(
            f"FMXPKG header CRC-32 mismatch: expected 0x{computed_crc:08x}, "
            f"got 0x{header_crc:08x}"
        )

    return FmxPkgHeader(
        version=version,
        flags=flags,
        total_size=len(data),
        entry_count=entry_count,
        crc32=header_crc,
        toc_offset=toc_offset,
        strtab_size=strtab_size,
    )


def _parse_single_toc_entry(
    data: bytes,
    strtab: bytes,
    idx: int,
    *,
    toc_offset: int,
    strtab_size: int,
    expected_name_off: int,
    expected_payload_off: int,
    prev_name_bytes: bytes | None,
) -> tuple[FmxPkgTocEntry, bytes, int, int]:
    off = toc_offset + idx * FMXPKG_TOC_SIZE
    (
        name_off,
        name_len,
        data_crc,
        entry_flags,
        data_off,
        data_size,
        entry_reserved,
    ) = FMXPKG_TOC_STRUCT.unpack_from(data, off)

    if entry_flags != 0:
        raise ValueError(f"TOC entry {idx}: non-zero entry_flags 0x{entry_flags:08x}")
    if entry_reserved != 0:
        raise ValueError(f"TOC entry {idx}: non-zero reserved field 0x{entry_reserved:016x}")
    if name_len == 0:
        raise ValueError(f"TOC entry {idx}: empty entry name")
    if name_off != expected_name_off:
        raise ValueError(
            f"TOC entry {idx}: name_offset {name_off} != expected {expected_name_off} "
            "(strtab gaps or overlaps forbidden)"
        )
    if name_off + name_len + 1 > strtab_size:
        raise ValueError(f"TOC entry {idx}: name slice exceeds string table bounds")
    if strtab[name_off + name_len] != 0:
        raise ValueError(f"TOC entry {idx}: name is not NUL-terminated")

    name_bytes = strtab[name_off : name_off + name_len]
    try:
        decoded_path = name_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"TOC entry {idx}: invalid UTF-8 name: {exc}") from exc
    validate_relative_posix_path(decoded_path, f"FMXPKG TOC entry {idx}")

    if prev_name_bytes is not None and name_bytes <= prev_name_bytes:
        raise ValueError(f"FMXPKG TOC entries are not strictly sorted at entry {idx}")

    if data_off % FMXPKG_PAYLOAD_ALIGNMENT != 0:
        raise ValueError(f"TOC entry {idx}: payload offset {data_off} is not 8-byte aligned")
    if data_off != expected_payload_off:
        raise ValueError(
            f"TOC entry {idx}: payload offset {data_off} != expected {expected_payload_off}"
        )
    payload_end = data_off + data_size
    aligned_end = _align_up(payload_end)
    if aligned_end > len(data):
        raise ValueError(f"TOC entry {idx}: payload span exceeds archive bounds")
    if any(b != 0 for b in data[payload_end:aligned_end]):
        raise ValueError(f"TOC entry {idx}: non-zero alignment padding byte")

    payload = data[data_off:payload_end]
    actual_crc = ieee_crc32(payload)
    if actual_crc != data_crc:
        raise ValueError(
            f"TOC entry {idx} ({decoded_path!r}): payload CRC-32 mismatch "
            f"(expected 0x{data_crc:08x}, got 0x{actual_crc:08x})"
        )

    entry = FmxPkgTocEntry(
        path=decoded_path,
        data_offset=data_off,
        data_size=data_size,
        data_crc32=data_crc,
        entry_flags=entry_flags,
        name_offset=name_off,
        name_len=name_len,
    )
    return entry, name_bytes, name_off + name_len + 1, aligned_end


def parse_fmxpkg_bytes(data: bytes) -> tuple[FmxPkgHeader, list[FmxPkgTocEntry]]:
    """Strictly validate and parse a canonical 40B/40B FMXPKG1 container."""
    header = _parse_header(data)
    strtab_off = header.toc_offset + header.entry_count * FMXPKG_TOC_SIZE
    strtab_end = strtab_off + header.strtab_size
    data_start = _align_up(strtab_end)
    if data_start > len(data):
        raise ValueError("FMXPKG1 truncated inside TOC or string table")
    if any(b != 0 for b in data[strtab_end:data_start]):
        raise ValueError("FMXPKG1 non-zero padding byte after string table")

    strtab = data[strtab_off:strtab_end]
    entries: list[FmxPkgTocEntry] = []
    prev_name_bytes: bytes | None = None
    expected_name_off = 0
    expected_payload_off = data_start

    for idx in range(header.entry_count):
        entry, prev_name_bytes, expected_name_off, expected_payload_off = _parse_single_toc_entry(
            data,
            strtab,
            idx,
            toc_offset=header.toc_offset,
            strtab_size=header.strtab_size,
            expected_name_off=expected_name_off,
            expected_payload_off=expected_payload_off,
            prev_name_bytes=prev_name_bytes,
        )
        entries.append(entry)

    if expected_name_off != header.strtab_size:
        raise ValueError(
            f"FMXPKG1 string table has {header.strtab_size - expected_name_off} trailing bytes"
        )
    if expected_payload_off != len(data):
        raise ValueError(
            f"FMXPKG1 unexpected trailing bytes: expected EOF at {expected_payload_off}, "
            f"got {len(data)}"
        )
    return header, entries


def lookup_fmxpkg_entry(data: bytes, target_path: str) -> bytes | None:
    """O(log N) binary-search lookup inside a validated canonical FMXPKG1 container."""
    header, _ = parse_fmxpkg_bytes(data)
    strtab_off = header.toc_offset + header.entry_count * FMXPKG_TOC_SIZE
    target = target_path.encode("utf-8")
    lo = 0
    hi = header.entry_count - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        off = header.toc_offset + mid * FMXPKG_TOC_SIZE
        name_off, name_len, _crc, _flags, data_off, data_size, _res = FMXPKG_TOC_STRUCT.unpack_from(
            data, off
        )
        mid_name = data[strtab_off + name_off : strtab_off + name_off + name_len]
        if mid_name == target:
            return data[data_off : data_off + data_size]
        if mid_name < target:
            lo = mid + 1
        else:
            hi = mid - 1
    return None


def extract_fmxpkg_entries(data: bytes) -> list[tuple[str, bytes]]:
    """Return validated `(rel_path, payload_bytes)` pairs in canonical TOC order."""
    _header, entries = parse_fmxpkg_bytes(data)
    return [(e.path, data[e.data_offset : e.data_offset + e.data_size]) for e in entries]


__all__ = [
    "EXCLUDED_PACK_NAMES",
    "FMXPKG_FORMAT_VERSION",
    "FMXPKG_HEADER_SIZE",
    "FMXPKG_HEADER_STRUCT",
    "FMXPKG_MAGIC",
    "FMXPKG_MAX_ENTRIES",
    "FMXPKG_PAYLOAD_ALIGNMENT",
    "FMXPKG_TOC_SIZE",
    "FMXPKG_TOC_STRUCT",
    "HEX32_RE",
    "SHA256_HEX_RE",
    "FmxPkgHeader",
    "FmxPkgTocEntry",
    "_align_up",
    "build_fmxpkg_bytes",
    "collect_package_files",
    "compute_content_sha256",
    "extract_fmxpkg_entries",
    "ieee_crc32",
    "lookup_fmxpkg_entry",
    "parse_fmxpkg_bytes",
    "sha256_bytes",
    "sha256_file",
    "validate_relative_posix_path",
]
