#!/usr/bin/env python3
"""Deterministic FMXPKG1 binary packer and registry indexer for fermix-wheels.

This module is the CLI and backward-compatible re-export facade over
``scripts/fmxpkg_lib/{semver,manifest,container,verify}.py``.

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

from fmxpkg_lib.container import (
    EXCLUDED_PACK_NAMES,
    FMXPKG_FORMAT_VERSION,
    FMXPKG_HEADER_STRUCT,
    FMXPKG_MAGIC,
    FMXPKG_PAYLOAD_ALIGNMENT,
    FMXPKG_TOC_STRUCT,
    HEX32_RE,
    SHA256_HEX_RE,
    FmxPkgHeader,
    FmxPkgTocEntry,
    _align_up,
    build_fmxpkg_bytes,
    collect_package_files,
    compute_content_sha256,
    ieee_crc32,
    lookup_fmxpkg_entry,
    parse_fmxpkg_bytes,
    sha256_bytes,
    sha256_file,
    validate_relative_posix_path,
)
from fmxpkg_lib.manifest import (
    DEFAULT_TARGETS,
    OS_GROUP_RE,
    PACKAGE_NAME_RE,
    PACKAGE_ROOTS,
    TARGET_TOKEN_RE,
    VALID_C_STDS,
    VALID_CAPABILITIES,
    VALID_KINDS,
    VALID_OS_COMPONENTS,
    VALID_RUNTIMES,
    DependencyResolution,
    FmxPkgDependency,
    FmxPkgManifest,
    FmxPkgTargets,
    detect_dependency_cycles,
    discover_fmxpkgs,
    load_dependencies,
    load_fmxpkg_manifest,
    load_os_metadata,
    load_targets,
    normalize_c_stds,
    normalize_using,
    resolve_dependency_graph,
    validate_capability_flags,
    validate_dependency_graph,
)
from fmxpkg_lib.semver import (
    SEMVER_RE,
    SemVer,
    compare_semver,
    normalize_version_constraint,
    parse_semver,
    parse_version_constraint,
    version_satisfies,
)
from fmxpkg_lib.verify import (
    _validate_dist_dependency_graph,
    main,
    pack_registry,
    verify_dist,
)

__all__ = [
    "DEFAULT_TARGETS",
    "EXCLUDED_PACK_NAMES",
    "FMXPKG_FORMAT_VERSION",
    "FMXPKG_HEADER_STRUCT",
    "FMXPKG_MAGIC",
    "FMXPKG_PAYLOAD_ALIGNMENT",
    "FMXPKG_TOC_STRUCT",
    "HEX32_RE",
    "OS_GROUP_RE",
    "PACKAGE_NAME_RE",
    "PACKAGE_ROOTS",
    "SEMVER_RE",
    "SHA256_HEX_RE",
    "TARGET_TOKEN_RE",
    "VALID_CAPABILITIES",
    "VALID_C_STDS",
    "VALID_KINDS",
    "VALID_OS_COMPONENTS",
    "VALID_RUNTIMES",
    "DependencyResolution",
    "FmxPkgDependency",
    "FmxPkgHeader",
    "FmxPkgManifest",
    "FmxPkgTargets",
    "FmxPkgTocEntry",
    "SemVer",
    "_align_up",
    "_validate_dist_dependency_graph",
    "build_fmxpkg_bytes",
    "collect_package_files",
    "compare_semver",
    "compute_content_sha256",
    "detect_dependency_cycles",
    "discover_fmxpkgs",
    "ieee_crc32",
    "load_dependencies",
    "load_fmxpkg_manifest",
    "load_os_metadata",
    "load_targets",
    "lookup_fmxpkg_entry",
    "main",
    "normalize_c_stds",
    "normalize_using",
    "normalize_version_constraint",
    "pack_registry",
    "parse_fmxpkg_bytes",
    "parse_semver",
    "parse_version_constraint",
    "resolve_dependency_graph",
    "sha256_bytes",
    "sha256_file",
    "validate_capability_flags",
    "validate_dependency_graph",
    "validate_relative_posix_path",
    "verify_dist",
    "version_satisfies",
]


if __name__ == "__main__":
    raise SystemExit(main())
