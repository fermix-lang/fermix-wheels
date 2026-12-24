#!/usr/bin/env python3
"""Deterministic canonical 40B/40B FMXPKG1 + FMXSIG1 packer and registry indexer.

This module is the CLI and backward-compatible re-export facade over
``scripts/fmxpkg_lib/{semver,manifest,container,signature,verify}.py``.

Canonical binary container layout (`FMXPKG1`, little-endian, matches `fermix-pkg`):
  - Header (40 bytes, offset 0, `<8sIIIIQII`):
      [0..8)   magic        : 8B  b"FMXPKG1\\x00"
      [8..12)  version      : u32 (1)
      [12..16) flags        : u32 (0)
      [16..20) entry_count  : u32 (number of TOC entries)
      [20..24) reserved     : u32 (0)
      [24..32) toc_offset   : u64 (40)
      [32..36) strtab_size  : u32 (unpadded NUL-terminated UTF-8 string table bytes)
      [36..40) header_crc32 : u32 (IEEE 802.3 CRC-32 over header bytes [0..36))
  - Pre-sorted TOC (entry_count * 40 bytes, offset 40, `<IIIIQQQ`):
      [0..4)   name_offset  : u32 (offset relative to start of string table)
      [4..8)   name_len     : u32 (byte length of UTF-8 relative path)
      [8..12)  data_crc32   : u32 (IEEE 802.3 CRC-32 of payload bytes)
      [12..16) entry_flags  : u32 (reserved, 0)
      [16..24) data_offset  : u64 (absolute payload offset, strictly 8-byte aligned)
      [24..32) data_size    : u64 (exact byte length of payload)
      [32..40) reserved     : u64 (0)
  - External UTF-8 NUL-terminated string table, zero-padded to 8-byte alignment
  - Payload region: 8-byte-aligned contiguous payloads, each zero-padded to 8-byte alignment
  - Signed packages embed `meta/signature.fmxenv` (16B `<HHBBH8s` + 64B Ed25519 over `FMXSIG1\\0`)
"""

from __future__ import annotations

from fmxpkg_lib.container import (
    EXCLUDED_PACK_NAMES,
    FMXPKG_FORMAT_VERSION,
    FMXPKG_HEADER_SIZE,
    FMXPKG_HEADER_STRUCT,
    FMXPKG_MAGIC,
    FMXPKG_MAX_ENTRIES,
    FMXPKG_PAYLOAD_ALIGNMENT,
    FMXPKG_TOC_SIZE,
    FMXPKG_TOC_STRUCT,
    HEX32_RE,
    SHA256_HEX_RE,
    FmxPkgHeader,
    FmxPkgTocEntry,
    _align_up,
    build_fmxpkg_bytes,
    collect_package_files,
    compute_content_sha256,
    extract_fmxpkg_entries,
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
from fmxpkg_lib.signature import (
    ALG_ID_EXT_ED25519_LOCAL,
    ED25519_PUBKEY_LEN,
    ED25519_SEED_LEN,
    ED25519_SIG_LEN,
    ENVELOPE_HEADER_SIZE,
    ENVELOPE_HEADER_STRUCT,
    FMXSIG_ENVELOPE_SIZE,
    FMXSIG_MAGIC,
    HASH_ID_SHA256,
    SIGNATURE_ENVELOPE_ENTRY,
    SignatureEnvelope,
    SignatureMetadata,
    check_signature_policy,
    compute_signing_transcript,
    default_abi_hash,
    derive_key_id,
    ed25519_public_key,
    ed25519_sign,
    ed25519_verify,
    pack_signature_envelope,
    parse_pubkey_hex,
    parse_seed_hex,
    parse_signature_envelope,
    sign_fmxpkg_entries,
    verify_fmxpkg_signature,
)
from fmxpkg_lib.verify import (
    SIGNING_SEED_ENV,
    VERIFY_PUBKEY_ENV,
    _validate_dist_dependency_graph,
    main,
    pack_registry,
    verify_dist,
)

__all__ = [
    "ALG_ID_EXT_ED25519_LOCAL",
    "DEFAULT_TARGETS",
    "ED25519_PUBKEY_LEN",
    "ED25519_SEED_LEN",
    "ED25519_SIG_LEN",
    "ENVELOPE_HEADER_SIZE",
    "ENVELOPE_HEADER_STRUCT",
    "EXCLUDED_PACK_NAMES",
    "FMXPKG_FORMAT_VERSION",
    "FMXPKG_HEADER_SIZE",
    "FMXPKG_HEADER_STRUCT",
    "FMXPKG_MAGIC",
    "FMXPKG_MAX_ENTRIES",
    "FMXPKG_PAYLOAD_ALIGNMENT",
    "FMXPKG_TOC_SIZE",
    "FMXPKG_TOC_STRUCT",
    "FMXSIG_ENVELOPE_SIZE",
    "FMXSIG_MAGIC",
    "HASH_ID_SHA256",
    "HEX32_RE",
    "OS_GROUP_RE",
    "PACKAGE_NAME_RE",
    "PACKAGE_ROOTS",
    "SEMVER_RE",
    "SHA256_HEX_RE",
    "SIGNATURE_ENVELOPE_ENTRY",
    "SIGNING_SEED_ENV",
    "TARGET_TOKEN_RE",
    "VALID_CAPABILITIES",
    "VALID_C_STDS",
    "VALID_KINDS",
    "VALID_OS_COMPONENTS",
    "VALID_RUNTIMES",
    "VERIFY_PUBKEY_ENV",
    "DependencyResolution",
    "FmxPkgDependency",
    "FmxPkgHeader",
    "FmxPkgManifest",
    "FmxPkgTargets",
    "FmxPkgTocEntry",
    "SemVer",
    "SignatureEnvelope",
    "SignatureMetadata",
    "_align_up",
    "_validate_dist_dependency_graph",
    "build_fmxpkg_bytes",
    "check_signature_policy",
    "collect_package_files",
    "compare_semver",
    "compute_content_sha256",
    "compute_signing_transcript",
    "default_abi_hash",
    "derive_key_id",
    "detect_dependency_cycles",
    "discover_fmxpkgs",
    "ed25519_public_key",
    "ed25519_sign",
    "ed25519_verify",
    "extract_fmxpkg_entries",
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
    "pack_signature_envelope",
    "parse_fmxpkg_bytes",
    "parse_pubkey_hex",
    "parse_seed_hex",
    "parse_signature_envelope",
    "parse_semver",
    "parse_version_constraint",
    "resolve_dependency_graph",
    "sha256_bytes",
    "sha256_file",
    "sign_fmxpkg_entries",
    "validate_capability_flags",
    "validate_dependency_graph",
    "validate_relative_posix_path",
    "verify_dist",
    "verify_fmxpkg_signature",
    "version_satisfies",
]


if __name__ == "__main__":
    raise SystemExit(main())
