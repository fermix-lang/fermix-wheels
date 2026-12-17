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
from collections.abc import Sequence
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
TARGET_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
OS_GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
VALID_CAPABILITIES: frozenset[str] = frozenset(
    {"Asm", "Clock", "FFI", "FS", "IO", "Mem", "Net", "Proc", "Rand", "Sync"}
)
VALID_C_STDS: frozenset[str] = frozenset({"c89", "c99", "c23"})
VALID_KINDS: frozenset[str] = frozenset({"library", "bare-metal", "asset", "tool", "userspace"})
VALID_RUNTIMES: frozenset[str] = frozenset({"fermix_std", "none"})
VALID_OS_COMPONENTS: frozenset[str] = frozenset({"asset", "userspace"})
PACKAGE_ROOTS: tuple[str, ...] = ("wheels", "userspace", "assets")
EXCLUDED_PACK_NAMES: frozenset[str] = frozenset({"__pycache__", ".DS_Store"})
_COMPARATOR_RE = re.compile(r"(>=|<=|==|!=|=|>|<|\^|~)?\s*([^\s,]+)")
_PARTIAL_VERSION_RE = re.compile(
    r"^(?:v)?([0-9]+|x|X|\*)(?:\.([0-9]+|x|X|\*))?(?:\.([0-9]+|x|X|\*))?"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?$"
)


@dataclass(frozen=True)
class FmxPkgDependency:
    name: str
    constraint: str
    optional: bool = False


@dataclass(frozen=True)
class FmxPkgTargets:
    platforms: tuple[str, ...] = ("fermix-os", "freestanding")
    arches: tuple[str, ...] = ("any",)
    abis: tuple[str, ...] = ("fmx-abi-1",)
    runtime: str = "fermix_std"


DEFAULT_TARGETS = FmxPkgTargets()


@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()
    build: str = ""

    @classmethod
    def parse(cls, raw: str, context: str = "version") -> SemVer:
        text = raw.strip()
        if not SEMVER_RE.match(text):
            raise ValueError(f"{context}: invalid SemVer {raw!r}")
        core, _, build = text.partition("+")
        core, _, pre = core.partition("-")
        major_s, minor_s, patch_s = core.split(".")
        prerelease = tuple(part for part in pre.split(".") if part) if pre else ()
        return cls(
            major=int(major_s),
            minor=int(minor_s),
            patch=int(patch_s),
            prerelease=prerelease,
            build=build,
        )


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
    dependencies: tuple[FmxPkgDependency, ...] = ()
    targets: FmxPkgTargets = DEFAULT_TARGETS
    os_component: str | None = None
    os_group: str | None = None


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


def parse_semver(raw: str, context: str = "version") -> SemVer:
    return SemVer.parse(raw, context)


def compare_semver(a: SemVer, b: SemVer) -> int:
    for left, right in ((a.major, b.major), (a.minor, b.minor), (a.patch, b.patch)):
        if left != right:
            return -1 if left < right else 1
    if not a.prerelease and not b.prerelease:
        return 0
    if not a.prerelease:
        return 1
    if not b.prerelease:
        return -1
    for left_id, right_id in zip(a.prerelease, b.prerelease, strict=False):
        if left_id == right_id:
            continue
        left_num = left_id.isdigit()
        right_num = right_id.isdigit()
        if left_num and right_num:
            return -1 if int(left_id) < int(right_id) else 1
        if left_num != right_num:
            return -1 if left_num else 1
        return -1 if left_id < right_id else 1
    if len(a.prerelease) == len(b.prerelease):
        return 0
    return -1 if len(a.prerelease) < len(b.prerelease) else 1


@dataclass(frozen=True)
class _PartialVersion:
    major: int | None
    minor: int | None
    patch: int | None
    prerelease: tuple[str, ...]
    build: str


@dataclass(frozen=True)
class _Comparator:
    op: str
    version: _PartialVersion


def _parse_partial_version(raw: str, context: str) -> _PartialVersion:
    match = _PARTIAL_VERSION_RE.match(raw.strip())
    if match is None:
        raise ValueError(f"{context}: invalid version spec {raw!r}")
    parts = match.groups()
    major_s, minor_s, patch_s, pre_s, build_s = parts

    def _part_to_int(part: str | None) -> int | None:
        if part is None or part in ("x", "X", "*"):
            return None
        return int(part)

    major = _part_to_int(major_s)
    minor = _part_to_int(minor_s)
    patch = _part_to_int(patch_s)
    if major is None and (minor is not None or patch is not None or pre_s):
        raise ValueError(f"{context}: invalid wildcard version {raw!r}")
    if patch is None and pre_s:
        raise ValueError(f"{context}: prerelease requires full SemVer, got {raw!r}")
    prerelease = tuple(part for part in pre_s.split(".") if part) if pre_s else ()
    return _PartialVersion(
        major=major,
        minor=minor,
        patch=patch,
        prerelease=prerelease,
        build=build_s or "",
    )


def _full_semver(part: _PartialVersion) -> SemVer:
    return SemVer(
        major=part.major or 0,
        minor=part.minor or 0,
        patch=part.patch or 0,
        prerelease=part.prerelease,
        build=part.build,
    )


def _lower_bound(part: _PartialVersion, major: int, minor: int, patch: int) -> SemVer:
    return SemVer(
        major=major,
        minor=minor,
        patch=patch,
        prerelease=part.prerelease,
        build=part.build,
    )


def _validate_comparator(comp: _Comparator, context: str) -> None:
    part = comp.version
    if part.major is None and comp.op not in ("", "^", "~", "=", "=="):
        raise ValueError(f"{context}: wildcard cannot be combined with operator {comp.op!r}")
    if comp.op == "!=" and part.major is None:
        raise ValueError(f"{context}: wildcard cannot be combined with operator '!='")


def _comparator_matches(version: SemVer, comp: _Comparator, context: str) -> bool:
    op = comp.op
    part = comp.version
    if part.major is None:
        return True

    major = part.major
    minor = part.minor
    patch = part.patch
    if op in ("", "^", "~", "=", "==", "!=") and (minor is None or patch is None):
        low_minor = minor or 0
        low_patch = patch or 0
        low = SemVer(major, low_minor, low_patch, part.prerelease, part.build)
        if minor is None:
            high = SemVer(major + 1, 0, 0)
        elif op in ("", "^"):
            if major > 0:
                high = SemVer(major + 1, 0, 0)
            elif low_minor > 0:
                high = SemVer(0, low_minor + 1, 0)
            else:
                high = SemVer(0, 0, low_patch + 1)
        else:
            high = SemVer(major, low_minor + 1, 0)
        in_range = compare_semver(version, low) >= 0 and compare_semver(version, high) < 0
        return not in_range if op == "!=" else in_range

    full = _full_semver(part)
    if op == "=" or op == "==":
        return compare_semver(version, full) == 0
    if op == "!=":
        return compare_semver(version, full) != 0
    if op == ">":
        return compare_semver(version, full) > 0
    if op == ">=":
        return compare_semver(version, full) >= 0
    if op == "<":
        return compare_semver(version, full) < 0
    if op == "<=":
        return compare_semver(version, full) <= 0
    if op == "~":
        high = SemVer(full.major, full.minor + 1, 0)
        return compare_semver(version, full) >= 0 and compare_semver(version, high) < 0
    # Bare version and caret both use SemVer caret compatibility.
    if full.major > 0:
        high = SemVer(full.major + 1, 0, 0)
    elif full.minor > 0:
        high = SemVer(0, full.minor + 1, 0)
    else:
        high = SemVer(0, 0, full.patch + 1)
    return compare_semver(version, full) >= 0 and compare_semver(version, high) < 0


def parse_version_constraint(
    raw: str, context: str = "version constraint"
) -> tuple[tuple[_Comparator, ...], ...]:
    text = raw.strip()
    if not text:
        raise ValueError(f"{context}: empty version constraint")
    groups: list[tuple[_Comparator, ...]] = []
    for group_raw in text.split("||"):
        group_text = group_raw.strip()
        if not group_text:
            raise ValueError(f"{context}: empty alternation in constraint {raw!r}")
        if group_text.startswith(",") or group_text.endswith(",") or ",," in group_text:
            raise ValueError(f"{context}: malformed comma in constraint {raw!r}")
        comparators: list[_Comparator] = []
        pos = 0
        while pos < len(group_text):
            while pos < len(group_text) and (
                group_text[pos].isspace() or group_text[pos] == ","
            ):
                pos += 1
            if pos >= len(group_text):
                break
            match = _COMPARATOR_RE.match(group_text, pos)
            if match is None:
                raise ValueError(
                    f"{context}: malformed version constraint {raw!r} near {group_text[pos:]!r}"
                )
            op = match.group(1) or ""
            part = _parse_partial_version(match.group(2), context)
            comp = _Comparator(op=op, version=part)
            _validate_comparator(comp, context)
            comparators.append(comp)
            pos = match.end()
        if not comparators:
            raise ValueError(f"{context}: empty version constraint group in {raw!r}")
        groups.append(tuple(comparators))
    return tuple(groups)


def normalize_version_constraint(raw: object, context: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{context}: dependency version constraint must be a non-empty string")
    text = raw.strip()
    parse_version_constraint(text, context)
    return text


def version_satisfies(version: str | SemVer, constraint: str) -> bool:
    parsed_version = parse_semver(version) if isinstance(version, str) else version
    groups = parse_version_constraint(constraint)
    for comparators in groups:
        if parsed_version.prerelease:
            same_base = any(
                comp.version.prerelease
                and _full_semver(comp.version).major == parsed_version.major
                and _full_semver(comp.version).minor == parsed_version.minor
                and _full_semver(comp.version).patch == parsed_version.patch
                for comp in comparators
            )
            if not same_base:
                continue
        if all(_comparator_matches(parsed_version, comp, "constraint") for comp in comparators):
            return True
    return False


def _normalize_target_tokens(
    raw: object,
    *,
    field: str,
    default: tuple[str, ...],
    context: str,
) -> tuple[str, ...]:
    if raw is None:
        return default
    if not isinstance(raw, list) or not raw or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"{context}: targets.{field} must be a non-empty list of strings")
    tokens = [item.strip() for item in raw]
    if any(not TARGET_TOKEN_RE.match(token) for token in tokens):
        raise ValueError(f"{context}: targets.{field} contains an invalid token: {tokens!r}")
    if len(set(tokens)) != len(tokens):
        raise ValueError(f"{context}: targets.{field} must not contain duplicates")
    return tuple(sorted(tokens))


def load_dependencies(raw: object, context: str) -> tuple[FmxPkgDependency, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, dict):
        raise ValueError(f"{context}: [dependencies] must be a table")
    dependencies: list[FmxPkgDependency] = []
    for raw_name in sorted(raw):
        name = str(raw_name).strip()
        if not PACKAGE_NAME_RE.match(name):
            raise ValueError(f"{context}: invalid dependency package name {name!r}")
        value = raw[raw_name]
        optional = False
        if isinstance(value, str):
            constraint_raw: object = value
        elif isinstance(value, dict):
            unknown_keys = sorted(set(value) - {"version", "optional"})
            if unknown_keys:
                raise ValueError(
                    f"{context}: dependency `{name}` has unsupported key(s): {unknown_keys!r}"
                )
            constraint_raw = value.get("version")
            optional_raw = value.get("optional", False)
            if not isinstance(optional_raw, bool):
                raise ValueError(f"{context}: dependency `{name}` optional must be a boolean")
            optional = optional_raw
        else:
            raise ValueError(
                f"{context}: dependency `{name}` must be a version string or inline table"
            )
        constraint = normalize_version_constraint(constraint_raw, f"{context} dependency `{name}`")
        dependencies.append(FmxPkgDependency(name=name, constraint=constraint, optional=optional))
    return tuple(dependencies)


def load_targets(raw: object, context: str) -> FmxPkgTargets:
    if raw is None:
        return DEFAULT_TARGETS
    if not isinstance(raw, dict):
        raise ValueError(f"{context}: [targets] must be a table")
    aliases = {"platform": "platforms", "arch": "arches", "abi": "abis"}
    normalized: dict[str, object] = {}
    for key, value in raw.items():
        canonical_key = aliases.get(str(key), str(key))
        if canonical_key in normalized:
            raise ValueError(f"{context}: duplicate targets key {canonical_key!r}")
        normalized[canonical_key] = value
    unknown_keys = sorted(set(normalized) - {"platforms", "arches", "abis", "runtime"})
    if unknown_keys:
        raise ValueError(f"{context}: targets has unsupported key(s): {unknown_keys!r}")
    platforms = _normalize_target_tokens(
        normalized.get("platforms"),
        field="platforms",
        default=DEFAULT_TARGETS.platforms,
        context=context,
    )
    arches = _normalize_target_tokens(
        normalized.get("arches"),
        field="arches",
        default=DEFAULT_TARGETS.arches,
        context=context,
    )
    abis = _normalize_target_tokens(
        normalized.get("abis"),
        field="abis",
        default=DEFAULT_TARGETS.abis,
        context=context,
    )
    runtime_raw = normalized.get("runtime", DEFAULT_TARGETS.runtime)
    if not isinstance(runtime_raw, str) or runtime_raw.strip() not in VALID_RUNTIMES:
        raise ValueError(
            f"{context}: targets.runtime must be one of {sorted(VALID_RUNTIMES)!r}, "
            f"got {runtime_raw!r}"
        )
    return FmxPkgTargets(
        platforms=platforms,
        arches=arches,
        abis=abis,
        runtime=runtime_raw.strip(),
    )


def load_os_metadata(
    raw: object, *, kind: str, category: str, context: str
) -> tuple[str | None, str | None]:
    if raw is None:
        return None, None
    if not isinstance(raw, dict):
        raise ValueError(f"{context}: [os] must be a table")
    unknown_keys = sorted(set(raw) - {"component", "group"})
    if unknown_keys:
        raise ValueError(f"{context}: [os] has unsupported key(s): {unknown_keys!r}")
    component = str(raw.get("component", "")).strip()
    if component not in VALID_OS_COMPONENTS:
        raise ValueError(
            f"{context}: os.component must be one of {sorted(VALID_OS_COMPONENTS)!r}, "
            f"got {component!r}"
        )
    if kind in VALID_OS_COMPONENTS and component != kind:
        raise ValueError(
            f"{context}: os.component ({component!r}) must match package.kind ({kind!r})"
        )
    group_raw = raw.get("group", category)
    group = str(group_raw).strip()
    if not OS_GROUP_RE.match(group):
        raise ValueError(f"{context}: os.group must match {OS_GROUP_RE.pattern}, got {group!r}")
    return component, group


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
    if abi_header not in ("export-h", "lib", "none"):
        raise ValueError(
            f"{path}: entrypoints.abi_header must be 'export-h', 'lib', or 'none'"
        )
    if abi_header == "none" and kind != "asset":
        raise ValueError(f"{path}: entrypoints.abi_header 'none' is only valid for kind 'asset'")

    using = normalize_using(caps.get("using"), str(path))
    c_stds = normalize_c_stds(caps.get("c_stds"), str(path))
    forbid_raw_ffi, freestanding = validate_capability_flags(
        using=using,
        forbid_raw_ffi=caps.get("forbid_raw_ffi", True),
        freestanding=caps.get("freestanding", True),
        c_stds=c_stds,
        context=str(path),
    )
    dependencies = load_dependencies(data.get("dependencies"), str(path))
    if any(dep.name == name for dep in dependencies):
        raise ValueError(f"{path}: package `{name}` must not depend on itself")
    targets = load_targets(data.get("targets"), str(path))
    os_component, os_group = load_os_metadata(
        data.get("os"), kind=kind, category=category, context=str(path)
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
        dependencies=dependencies,
        targets=targets,
        os_component=os_component,
        os_group=os_group,
    )


def discover_fmxpkgs(root: Path = ROOT) -> list[FmxPkgManifest]:
    discovered: dict[str, FmxPkgManifest] = {}
    for group in PACKAGE_ROOTS:
        group_dir = root / group
        if not group_dir.is_dir():
            continue
        for manifest_path in sorted(group_dir.glob("*/fmxpkg.toml")):
            pkg = load_fmxpkg_manifest(manifest_path)
            if pkg.name in discovered:
                raise ValueError(
                    f"Duplicate FMXPKG package name `{pkg.name}`: "
                    f"{discovered[pkg.name].directory} and {pkg.directory}"
                )
            discovered[pkg.name] = pkg
    return [discovered[name] for name in sorted(discovered)]


@dataclass(frozen=True)
class DependencyResolution:
    topological_order: tuple[str, ...]
    closures: dict[str, tuple[str, ...]]


def resolve_dependency_graph(packages: Sequence[FmxPkgManifest]) -> DependencyResolution:
    """Validate dependency constraints, reject cycles, and compute closures/topological order."""
    by_name: dict[str, FmxPkgManifest] = {}
    for pkg in packages:
        if pkg.name in by_name:
            raise ValueError(f"Duplicate FMXPKG package name `{pkg.name}`")
        by_name[pkg.name] = pkg

    edges: dict[str, tuple[str, ...]] = {}
    for name in sorted(by_name):
        pkg = by_name[name]
        resolved_deps: list[str] = []
        for dep in pkg.dependencies:
            if dep.name == name:
                raise ValueError(f"Package `{name}` must not depend on itself")
            if dep.name not in by_name:
                if dep.optional:
                    continue
                raise ValueError(
                    f"Package `{name}` depends on missing package `{dep.name}` "
                    f"({dep.constraint})"
                )
            target = by_name[dep.name]
            if not version_satisfies(target.version, dep.constraint):
                raise ValueError(
                    f"Package `{name}` requires `{dep.name}` {dep.constraint}, "
                    f"but registry provides {target.version}"
                )
            if dep.name not in resolved_deps:
                resolved_deps.append(dep.name)
        edges[name] = tuple(sorted(resolved_deps))

    state: dict[str, int] = {}
    stack: list[str] = []
    order: list[str] = []

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for dep_name in edges[node]:
            dep_state = state.get(dep_name, 0)
            if dep_state == 0:
                visit(dep_name)
            elif dep_state == 1:
                cycle_start = stack.index(dep_name)
                cycle = [*stack[cycle_start:], dep_name]
                raise ValueError("Dependency cycle detected: " + " -> ".join(cycle))
        stack.pop()
        state[node] = 2
        order.append(node)

    for name in sorted(edges):
        if state.get(name, 0) == 0:
            visit(name)

    closures: dict[str, tuple[str, ...]] = {}
    for name in sorted(edges):
        seen: set[str] = set()
        pending = list(edges[name])
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            pending.extend(edges[current])
        closures[name] = tuple(sorted(seen))
    return DependencyResolution(topological_order=tuple(order), closures=closures)


def validate_dependency_graph(packages: Sequence[FmxPkgManifest]) -> list[str]:
    try:
        resolve_dependency_graph(packages)
    except ValueError as exc:
        return [str(exc)]
    return []


def detect_dependency_cycles(packages: Sequence[FmxPkgManifest]) -> list[list[str]]:
    """Return every dependency cycle (as node paths) without raising on cycles."""
    by_name = {pkg.name: pkg for pkg in packages}
    edges: dict[str, list[str]] = {
        name: sorted({dep.name for dep in pkg.dependencies if dep.name in by_name})
        for name, pkg in by_name.items()
    }
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()
    for start in sorted(by_name):
        stack: list[tuple[str, ...]] = [(start,)]
        while stack:
            path = stack.pop()
            node = path[-1]
            for nxt in edges.get(node, []):
                if nxt == start:
                    canonical = tuple(sorted(set(path)))
                    if canonical not in seen_cycles:
                        seen_cycles.add(canonical)
                        cycles.append([*path, start])
                elif nxt not in path:
                    stack.append((*path, nxt))
    return cycles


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


def pack_registry(
    root: Path = ROOT,
    out_dir: Path | None = None,
    wheel_filter: str | None = None,
) -> dict[str, Any]:
    """Pack packages into `out_dir/packages/*.fmxpkg` and emit `manifest.json` + `SHA256SUMS`."""
    dest = out_dir if out_dir is not None else (root / "dist")
    packages_dir = dest / "packages"
    packages_dir.mkdir(parents=True, exist_ok=True)

    contract = load_toolchain_contract(root / "TOOLCHAIN.toml")
    all_manifests = discover_fmxpkgs(root)
    resolution_all = resolve_dependency_graph(all_manifests)
    if wheel_filter:
        selected = {m.name for m in all_manifests if m.name == wheel_filter}
        if selected:
            selected.update(resolution_all.closures[wheel_filter])
        manifests = [m for m in all_manifests if m.name in selected]
    else:
        manifests = all_manifests
    if not manifests:
        raise ValueError("No FMXPKG manifests found to pack.")
    resolution = resolve_dependency_graph(manifests)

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
        content_sha = compute_content_sha256(pkg_files)

        record: dict[str, Any] = {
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
            "dependencies": [
                {
                    "constraint": dep.constraint,
                    "name": dep.name,
                    "optional": dep.optional,
                }
                for dep in pkg.dependencies
            ],
            "dependency_closure": list(resolution.closures[pkg.name]),
            "description": pkg.description,
            "entrypoints": {
                "abi_header": pkg.abi_header,
                "source": pkg.source,
                "verifier": pkg.verifier,
            },
            "files": file_records,
            "format": pkg.format,
            "integrity": {
                "algorithm": "sha256",
                "artifact_sha256": artifact_sha,
                "content_sha256": content_sha,
            },
            "kind": pkg.kind,
            "license": pkg.license,
            "name": pkg.name,
            "root": pkg.directory.parent.name,
            "targets": {
                "abis": list(pkg.targets.abis),
                "arches": list(pkg.targets.arches),
                "platforms": list(pkg.targets.platforms),
                "runtime": pkg.targets.runtime,
            },
            "version": pkg.version,
        }
        if pkg.os_component is not None:
            record["os"] = {
                "component": pkg.os_component,
                "group": pkg.os_group,
            }
        package_records.append(record)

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
        "dependency_closures": {
            name: list(closure) for name, closure in sorted(resolution.closures.items())
        },
        "dependency_order": list(resolution.topological_order),
        "format": "FMXPKG/1",
        "os": {
            "assets": sorted(
                pkg.name for pkg in manifests if pkg.os_component == "asset"
            ),
            "userspace": sorted(
                pkg.name for pkg in manifests if pkg.os_component == "userspace"
            ),
        },
        "package_count": len(package_records),
        "packages": package_records,
        "repository": "fermix-lang/fermix-wheels",
        "runtime": {
            "c_runtime": "fermix_std",
            "path_hint": "runtime/fermix_std.{c,h}",
            "requires_rust": False,
        },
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

    runtime_meta = manifest.get("runtime")
    expected_runtime: dict[str, Any] = {
        "c_runtime": "fermix_std",
        "path_hint": "runtime/fermix_std.{c,h}",
        "requires_rust": False,
    }
    if not isinstance(runtime_meta, dict):
        errors.append("manifest.json: missing runtime metadata object")
    else:
        for key, expected_val in expected_runtime.items():
            if runtime_meta.get(key) != expected_val:
                errors.append(
                    f"manifest.json: runtime.{key} must be {expected_val!r}, "
                    f"got {runtime_meta.get(key)!r}"
                )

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
    version_by_name: dict[str, str] = {}
    deps_by_name: dict[str, list[tuple[str, str, bool]]] = {}
    closures_by_name: dict[str, list[str]] = {}
    os_components: dict[str, str] = {}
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
        else:
            version_by_name[name] = version
        if pkg.get("format") != "FMXPKG/1":
            errors.append(f"{pkg_label}: format must be 'FMXPKG/1'")
        if pkg.get("kind") not in VALID_KINDS:
            errors.append(f"{pkg_label}: unsupported package kind {pkg.get('kind')!r}")
        for field in ("category", "license", "description"):
            val = pkg.get(field)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{pkg_label}: missing or invalid {field}")
        if pkg.get("root") not in PACKAGE_ROOTS:
            errors.append(f"{pkg_label}: root must be one of {list(PACKAGE_ROOTS)!r}")

        targets_raw = pkg.get("targets")
        if not isinstance(targets_raw, dict):
            errors.append(f"{pkg_label}: missing targets object")
        else:
            try:
                load_targets(targets_raw, pkg_label)
            except ValueError as exc:
                errors.append(str(exc))

        deps_raw = pkg.get("dependencies")
        parsed_deps: list[tuple[str, str, bool]] = []
        if not isinstance(deps_raw, list):
            errors.append(f"{pkg_label}: dependencies must be a list")
        else:
            prev_dep_name: str | None = None
            seen_dep_names: set[str] = set()
            for d_idx, dep_rec in enumerate(deps_raw):
                if not isinstance(dep_rec, dict):
                    errors.append(f"{pkg_label}: dependencies[{d_idx}] must be an object")
                    continue
                dep_name_raw = dep_rec.get("name")
                dep_name = dep_name_raw if isinstance(dep_name_raw, str) else ""
                if not PACKAGE_NAME_RE.match(dep_name):
                    errors.append(f"{pkg_label}: dependencies[{d_idx}].name invalid")
                    continue
                if dep_name in seen_dep_names:
                    errors.append(f"{pkg_label}: duplicate dependency `{dep_name}`")
                seen_dep_names.add(dep_name)
                if prev_dep_name is not None and dep_name <= prev_dep_name:
                    errors.append(f"{pkg_label}: dependencies are not sorted by name")
                prev_dep_name = dep_name
                if dep_name == name:
                    errors.append(f"{pkg_label}: package must not depend on itself")
                constraint_raw = dep_rec.get("constraint")
                try:
                    constraint = normalize_version_constraint(
                        constraint_raw, f"{pkg_label} dependency `{dep_name}`"
                    )
                except ValueError as exc:
                    errors.append(str(exc))
                    continue
                optional_raw = dep_rec.get("optional", False)
                if not isinstance(optional_raw, bool):
                    errors.append(
                        f"{pkg_label}: dependency `{dep_name}` optional must be a boolean"
                    )
                    continue
                parsed_deps.append((dep_name, constraint, optional_raw))
        deps_by_name[name] = parsed_deps

        closure_raw = pkg.get("dependency_closure")
        if not isinstance(closure_raw, list) or not all(
            isinstance(item, str) for item in closure_raw
        ):
            errors.append(f"{pkg_label}: dependency_closure must be a list of strings")
        else:
            if len(set(closure_raw)) != len(closure_raw):
                errors.append(f"{pkg_label}: dependency_closure contains duplicates")
            if closure_raw != sorted(closure_raw):
                errors.append(f"{pkg_label}: dependency_closure must be sorted by name")
            closures_by_name[name] = list(closure_raw)

        os_meta = pkg.get("os")
        if os_meta is not None:
            if not isinstance(os_meta, dict):
                errors.append(f"{pkg_label}: os must be an object")
            else:
                comp = os_meta.get("component")
                if comp not in VALID_OS_COMPONENTS:
                    errors.append(f"{pkg_label}: invalid os.component {comp!r}")
                else:
                    if pkg.get("kind") in VALID_OS_COMPONENTS and comp != pkg.get("kind"):
                        errors.append(f"{pkg_label}: os.component must match package kind")
                    os_components[name] = str(comp)
                group = os_meta.get("group")
                if not isinstance(group, str) or not OS_GROUP_RE.match(group):
                    errors.append(f"{pkg_label}: invalid os.group {group!r}")

        integrity = pkg.get("integrity")
        if not isinstance(integrity, dict):
            errors.append(f"{pkg_label}: missing integrity object")
        else:
            if integrity.get("algorithm") != "sha256":
                errors.append(f"{pkg_label}: integrity.algorithm must be 'sha256'")
            integrity_art = integrity.get("artifact_sha256")
            if not isinstance(integrity_art, str) or not SHA256_HEX_RE.match(integrity_art):
                errors.append(f"{pkg_label}: integrity.artifact_sha256 invalid")
            integrity_content = integrity.get("content_sha256")
            if not isinstance(integrity_content, str) or not SHA256_HEX_RE.match(
                integrity_content
            ):
                errors.append(f"{pkg_label}: integrity.content_sha256 invalid")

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
            if entrypoints.get("abi_header") not in ("export-h", "lib", "none"):
                errors.append(
                    f"{pkg_label}: entrypoints.abi_header must be 'export-h', 'lib', or 'none'"
                )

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
        payload_pairs: list[tuple[str, bytes]] = []
        for entry, frec in zip(entries, file_records, strict=False):
            payload = raw_artifact[entry.data_offset : entry.data_offset + entry.data_size]
            payload_pairs.append((entry.path, payload))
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
        if isinstance(integrity, dict):
            computed_content = compute_content_sha256(payload_pairs)
            if integrity.get("content_sha256") != computed_content:
                errors.append(
                    f"manifest.json integrity.content_sha256 mismatch for `{rel}`"
                )
            if integrity.get("artifact_sha256") != artifact_sha:
                errors.append(
                    f"manifest.json integrity.artifact_sha256 mismatch for `{rel}`"
                )

    _validate_dist_dependency_graph(
        errors=errors,
        version_by_name=version_by_name,
        deps_by_name=deps_by_name,
        closures_by_name=closures_by_name,
        manifest=manifest,
    )
    os_summary = manifest.get("os")
    expected_os = {
        "assets": sorted(name for name, comp in os_components.items() if comp == "asset"),
        "userspace": sorted(
            name for name, comp in os_components.items() if comp == "userspace"
        ),
    }
    if not isinstance(os_summary, dict):
        errors.append("manifest.json: missing os metadata object")
    else:
        for key, expected_names in expected_os.items():
            if os_summary.get(key) != expected_names:
                errors.append(
                    f"manifest.json: os.{key} must be {expected_names!r}, "
                    f"got {os_summary.get(key)!r}"
                )

    return errors


def _validate_dist_dependency_graph(
    *,
    errors: list[str],
    version_by_name: dict[str, str],
    deps_by_name: dict[str, list[tuple[str, str, bool]]],
    closures_by_name: dict[str, list[str]],
    manifest: dict[str, Any],
) -> None:
    edges: dict[str, tuple[str, ...]] = {}
    for name in sorted(deps_by_name):
        resolved: list[str] = []
        for dep_name, constraint, optional in deps_by_name[name]:
            if dep_name not in version_by_name:
                if optional:
                    continue
                errors.append(
                    f"manifest.json: package `{name}` depends on missing package `{dep_name}`"
                )
                continue
            try:
                ok = version_satisfies(version_by_name[dep_name], constraint)
            except ValueError as exc:
                errors.append(
                    f"manifest.json: invalid constraint for `{name}` -> `{dep_name}`: {exc}"
                )
                continue
            if not ok:
                errors.append(
                    f"manifest.json: package `{name}` requires `{dep_name}` {constraint}, "
                    f"got {version_by_name[dep_name]}"
                )
                continue
            if dep_name not in resolved:
                resolved.append(dep_name)
        edges[name] = tuple(sorted(resolved))

    state: dict[str, int] = {}
    stack: list[str] = []
    order: list[str] = []
    cycle_found = False

    def visit(node: str) -> None:
        nonlocal cycle_found
        state[node] = 1
        stack.append(node)
        for dep_name in edges[node]:
            dep_state = state.get(dep_name, 0)
            if dep_state == 0:
                visit(dep_name)
            elif dep_state == 1:
                cycle_found = True
                cycle_start = stack.index(dep_name)
                cycle = [*stack[cycle_start:], dep_name]
                errors.append("manifest.json: dependency cycle detected: " + " -> ".join(cycle))
        stack.pop()
        state[node] = 2
        order.append(node)

    for name in sorted(edges):
        if state.get(name, 0) == 0:
            visit(name)

    if not cycle_found:
        declared_order = manifest.get("dependency_order")
        if not isinstance(declared_order, list) or declared_order != order:
            errors.append("manifest.json: dependency_order must match computed topological order")

    computed_closures: dict[str, list[str]] = {}
    for name in sorted(edges):
        seen: set[str] = set()
        pending = list(edges[name])
        while pending:
            current = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            pending.extend(edges[current])
        computed_closures[name] = sorted(seen)

    declared_closures = manifest.get("dependency_closures")
    if not isinstance(declared_closures, dict) or declared_closures != computed_closures:
        errors.append("manifest.json: dependency_closures mismatch")
    for name, closure in closures_by_name.items():
        if computed_closures.get(name) != closure:
            errors.append(f"manifest.json: package `{name}` dependency_closure mismatch")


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
        "--package",
        dest="wheel",
        type=str,
        default=None,
        help="Pack a package (plus its dependency closure) by name.",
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
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Validate manifests, dependency closure/cycles, and hashes without packing.",
    )
    args = parser.parse_args()

    if args.validate:
        from validate_fmxpkg import validate_repository

        validation_errors = validate_repository(ROOT, check_pack=False)
        if validation_errors:
            for err in validation_errors:
                print(f"[pack] FAIL: {err}", file=sys.stderr)
            return 1
        print("[pack] FMXPKG manifest/dependency validation PASSED")
        return 0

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
