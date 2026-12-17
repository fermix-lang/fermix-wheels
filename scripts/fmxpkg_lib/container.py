"""Byte-level FMXPKG1 binary container encoding, parsing, and hashing helpers."""

from __future__ import annotations

import hashlib
import re
import struct
import zlib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

FMXPKG_MAGIC = b"FMXPKG1\x00"
FMXPKG_FORMAT_VERSION = 1
FMXPKG_PAYLOAD_ALIGNMENT = 8
FMXPKG_HEADER_STRUCT = struct.Struct("<8sIIQII")
FMXPKG_TOC_STRUCT = struct.Struct("<IIQQII")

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


def compute_content_sha256(files: Sequence[tuple[str, bytes]]) -> str:
    sorted_files = sorted(files, key=lambda item: item[0].encode("utf-8"))
    canonical = "".join(
        f"{sha256_bytes(content)}  {rel_path}\n" for rel_path, content in sorted_files
    )
    return sha256_bytes(canonical.encode("utf-8"))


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


__all__ = [
    "EXCLUDED_PACK_NAMES",
    "FMXPKG_FORMAT_VERSION",
    "FMXPKG_HEADER_STRUCT",
    "FMXPKG_MAGIC",
    "FMXPKG_PAYLOAD_ALIGNMENT",
    "FMXPKG_TOC_STRUCT",
    "HEX32_RE",
    "SHA256_HEX_RE",
    "FmxPkgHeader",
    "FmxPkgTocEntry",
    "_align_up",
    "build_fmxpkg_bytes",
    "collect_package_files",
    "compute_content_sha256",
    "ieee_crc32",
    "lookup_fmxpkg_entry",
    "parse_fmxpkg_bytes",
    "sha256_bytes",
    "sha256_file",
    "validate_relative_posix_path",
]
