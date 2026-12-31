"""Registry packing, deterministic signed dist emission, and verification."""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from bootstrap_compiler import ROOT, load_toolchain_contract

from .container import (
    FMXPKG_FORMAT_VERSION,
    FMXPKG_HEADER_SIZE,
    FMXPKG_PAYLOAD_ALIGNMENT,
    FMXPKG_TOC_SIZE,
    HEX32_RE,
    SHA256_HEX_RE,
    collect_package_files,
    compute_content_sha256,
    ieee_crc32,
    parse_fmxpkg_bytes,
    sha256_bytes,
    sha256_file,
    validate_relative_posix_path,
)
from .manifest import (
    OS_GROUP_RE,
    PACKAGE_NAME_RE,
    PACKAGE_ROOTS,
    VALID_KINDS,
    VALID_OS_COMPONENTS,
    DependencyResolution,
    FmxPkgManifest,
    discover_fmxpkgs,
    load_targets,
    normalize_c_stds,
    normalize_using,
    resolve_dependency_graph,
    validate_capability_flags,
)
from .semver import SEMVER_RE, normalize_version_constraint, version_satisfies
from .signature import (
    ALG_ID_EXT_ED25519_LOCAL,
    ED25519_SEED_LEN,
    FMXSIG_ENVELOPE_SIZE,
    HASH_ID_SHA256,
    KEY_ID_HEX_RE,
    PUBKEY_HEX_RE,
    SIGNATURE_ENVELOPE_ENTRY,
    derive_key_id,
    ed25519_public_key,
    parse_pubkey_hex,
    parse_seed_hex,
    sign_fmxpkg_entries,
    verify_fmxpkg_signature,
)

SIGNING_SEED_ENV = "FMXPKG_SIGNING_SEED_HEX"
VERIFY_PUBKEY_ENV = "FMXPKG_VERIFY_PUBKEY_HEX"


def _resolve_signing_seed(
    signing_seed: bytes | None, *, ephemeral_key: bool
) -> tuple[bytes, str]:
    if signing_seed is not None:
        if len(signing_seed) != ED25519_SEED_LEN:
            raise ValueError(f"signing_seed must be {ED25519_SEED_LEN} bytes")
        return signing_seed, "configured"
    env_seed = os.environ.get(SIGNING_SEED_ENV, "").strip()
    if env_seed:
        return parse_seed_hex(env_seed), "configured"
    if ephemeral_key:
        return secrets.token_bytes(ED25519_SEED_LEN), "ephemeral"
    raise ValueError(
        "FMXPKG1 signing requires --signing-seed-hex, "
        f"{SIGNING_SEED_ENV}, or explicit --ephemeral-key (fail-closed)"
    )


def _select_manifests(
    root: Path, wheel_filter: str | None
) -> tuple[Any, list[FmxPkgManifest], DependencyResolution]:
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
    return contract, manifests, resolution


def _build_package_record(
    pkg: FmxPkgManifest,
    resolution: DependencyResolution,
    dest: Path,
    *,
    signing_seed: bytes,
) -> tuple[dict[str, Any], tuple[str, str]]:
    pkg_files = collect_package_files(pkg.directory)
    has_untrusted_asm = "Asm" in pkg.using
    archive_bytes, sig_meta = sign_fmxpkg_entries(
        pkg_files,
        signing_seed=signing_seed,
        has_untrusted_asm=has_untrusted_asm,
        declared_caps=pkg.using,
    )
    header, _ = parse_fmxpkg_bytes(archive_bytes)

    artifact_rel = f"packages/{pkg.name}-{pkg.version}.fmxpkg"
    artifact_path = dest / artifact_rel
    artifact_path.write_bytes(archive_bytes)

    artifact_sha = sha256_bytes(archive_bytes)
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
        "signature": {
            "alg_id": sig_meta.alg_id,
            "envelope_entry": SIGNATURE_ENVELOPE_ENTRY,
            "envelope_sha256": sig_meta.envelope_sha256,
            "envelope_size": sig_meta.envelope_size,
            "has_untrusted_asm": sig_meta.has_untrusted_asm,
            "hash_id": sig_meta.hash_id,
            "key_id": sig_meta.key_id_hex,
            "pubkey_hex": sig_meta.pubkey_hex,
        },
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
    return record, (artifact_rel, artifact_sha)


def _build_manifest_obj(
    contract: Any,
    manifests: list[FmxPkgManifest],
    resolution: DependencyResolution,
    package_records: list[dict[str, Any]],
    *,
    pubkey_hex: str,
    key_id_hex: str,
    signer_mode: str,
) -> dict[str, Any]:
    return {
        "container": {
            "checksum": "crc32-ieee",
            "endianness": "little",
            "format": "FMXPKG1",
            "header_bytes": FMXPKG_HEADER_SIZE,
            "magic": "FMXPKG1\\0",
            "payload_alignment": FMXPKG_PAYLOAD_ALIGNMENT,
            "signature_envelope": SIGNATURE_ENVELOPE_ENTRY,
            "signature_format": "FMXSIG1\\0",
            "signature_scheme": "ed25519+sha256",
            "strtab": "external-nul-terminated",
            "toc_entry_bytes": FMXPKG_TOC_SIZE,
            "toc_sorted": True,
            "version": FMXPKG_FORMAT_VERSION,
        },
        "dependency_closures": {
            name: list(closure) for name, closure in sorted(resolution.closures.items())
        },
        "dependency_order": list(resolution.topological_order),
        "format": "FMXPKG/1",
        "os": {
            "assets": sorted(pkg.name for pkg in manifests if pkg.os_component == "asset"),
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
        "signing": {
            "alg_id": ALG_ID_EXT_ED25519_LOCAL,
            "hash_id": HASH_ID_SHA256,
            "key_id": key_id_hex,
            "pubkey_hex": pubkey_hex,
            "scheme": "FMXSIG1",
            "signer_mode": signer_mode,
        },
        "toolchain": {
            "bootstrap": contract.bootstrap,
            "ref": contract.ref,
            "repo": contract.repo,
        },
    }


def pack_registry(
    root: Path = ROOT,
    out_dir: Path | None = None,
    wheel_filter: str | None = None,
    *,
    signing_seed: bytes | None = None,
    ephemeral_key: bool = False,
) -> dict[str, Any]:
    """Pack and FMXSIG1-sign packages into canonical 40B/40B FMXPKG1 artifacts."""
    seed, signer_mode = _resolve_signing_seed(signing_seed, ephemeral_key=ephemeral_key)
    pubkey = ed25519_public_key(seed)
    pubkey_hex = pubkey.hex()
    key_id_hex = derive_key_id(pubkey).hex()

    dest = out_dir if out_dir is not None else (root / "dist")
    packages_dir = dest / "packages"
    packages_dir.mkdir(parents=True, exist_ok=True)

    contract, manifests, resolution = _select_manifests(root, wheel_filter)

    if wheel_filter is None:
        for existing in packages_dir.glob("*.fmxpkg"):
            existing.unlink()

    package_records: list[dict[str, Any]] = []
    checksum_entries: list[tuple[str, str]] = []
    for pkg in sorted(manifests, key=lambda m: m.name):
        record, (artifact_rel, artifact_sha) = _build_package_record(
            pkg, resolution, dest, signing_seed=seed
        )
        checksum_entries.append((artifact_rel, artifact_sha))
        package_records.append(record)

    manifest_obj = _build_manifest_obj(
        contract,
        manifests,
        resolution,
        package_records,
        pubkey_hex=pubkey_hex,
        key_id_hex=key_id_hex,
        signer_mode=signer_mode,
    )
    manifest_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (dest / "manifest.json").write_bytes(manifest_bytes)
    checksum_entries.append(("manifest.json", sha256_bytes(manifest_bytes)))

    checksum_entries.sort(key=lambda item: item[0])
    sha_lines = [f"{digest}  {rel_path}\n" for rel_path, digest in checksum_entries]
    (dest / "SHA256SUMS").write_bytes("".join(sha_lines).encode("utf-8"))
    return manifest_obj


def _verify_sha256sums(dist_dir: Path, dist_resolved: Path) -> tuple[list[str], dict[str, str]]:
    errors: list[str] = []
    sha_path = dist_dir / "SHA256SUMS"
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
    return errors, sha_map


def _validate_manifest_signing(
    manifest: dict[str, Any],
    errors: list[str],
    *,
    expected_pubkey_hex: str | None,
) -> tuple[bytes | None, bytes | None]:
    signing = manifest.get("signing")
    if not isinstance(signing, dict):
        errors.append("manifest.json: missing signing metadata object")
        return None, None
    if signing.get("scheme") != "FMXSIG1":
        errors.append("manifest.json: signing.scheme must be 'FMXSIG1'")
    if signing.get("alg_id") != ALG_ID_EXT_ED25519_LOCAL:
        errors.append(f"manifest.json: signing.alg_id must be {ALG_ID_EXT_ED25519_LOCAL}")
    if signing.get("hash_id") != HASH_ID_SHA256:
        errors.append(f"manifest.json: signing.hash_id must be {HASH_ID_SHA256}")
    if signing.get("signer_mode") not in ("configured", "ephemeral"):
        errors.append("manifest.json: signing.signer_mode must be 'configured' or 'ephemeral'")
    pubkey_hex = signing.get("pubkey_hex")
    key_id_hex = signing.get("key_id")
    if not isinstance(pubkey_hex, str) or not PUBKEY_HEX_RE.match(pubkey_hex):
        errors.append("manifest.json: signing.pubkey_hex must be 64 lowercase hex chars")
        return None, None
    if not isinstance(key_id_hex, str) or not KEY_ID_HEX_RE.match(key_id_hex):
        errors.append("manifest.json: signing.key_id must be 16 lowercase hex chars")
        return None, None
    pubkey = bytes.fromhex(pubkey_hex)
    expected_kid = derive_key_id(pubkey).hex()
    if key_id_hex != expected_kid:
        errors.append(
            f"manifest.json: signing.key_id {key_id_hex!r} != derived {expected_kid!r}"
        )
        return None, None
    if expected_pubkey_hex is not None:
        try:
            norm_expected = parse_pubkey_hex(expected_pubkey_hex).hex()
        except ValueError as exc:
            errors.append(f"invalid expected_pubkey_hex: {exc}")
            return None, None
        if pubkey_hex != norm_expected:
            errors.append(
                f"manifest.json: signing.pubkey_hex {pubkey_hex!r} != pinned {norm_expected!r}"
            )
            return None, None
    return pubkey, bytes.fromhex(key_id_hex)


def _validate_manifest_metadata(manifest: dict[str, Any], errors: list[str]) -> None:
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
        "header_bytes": FMXPKG_HEADER_SIZE,
        "magic": "FMXPKG1\\0",
        "payload_alignment": FMXPKG_PAYLOAD_ALIGNMENT,
        "signature_envelope": SIGNATURE_ENVELOPE_ENTRY,
        "signature_format": "FMXSIG1\\0",
        "signature_scheme": "ed25519+sha256",
        "strtab": "external-nul-terminated",
        "toc_entry_bytes": FMXPKG_TOC_SIZE,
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
        if isinstance(toolchain.get("ref"), str) and not _is_commit_sha(toolchain["ref"]):
            errors.append("manifest.json: toolchain.ref must be a 40-char or 64-char commit SHA")


def _is_commit_sha(value: str) -> bool:
    return bool(re.match(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})\Z", value))


@dataclass
class _PackageValidationState:
    seen_names: set[str] = field(default_factory=set)
    seen_artifacts: set[str] = field(default_factory=set)
    prev_pkg_name: str | None = None
    version_by_name: dict[str, str] = field(default_factory=dict)
    deps_by_name: dict[str, list[tuple[str, str, bool]]] = field(default_factory=dict)
    closures_by_name: dict[str, list[str]] = field(default_factory=dict)
    os_components: dict[str, str] = field(default_factory=dict)


def _validate_package_identity(
    pkg: dict[str, Any],
    pkg_idx: int,
    errors: list[str],
    state: _PackageValidationState,
) -> tuple[str, str, str]:
    raw_name = pkg.get("name")
    name: str = raw_name if isinstance(raw_name, str) else ""
    raw_version = pkg.get("version")
    version: str = raw_version if isinstance(raw_version, str) else ""
    pkg_label = f"manifest.json package[{pkg_idx}] ({name!r})"
    if not PACKAGE_NAME_RE.match(name):
        errors.append(f"{pkg_label}: invalid package name")
    elif name in state.seen_names:
        errors.append(f"{pkg_label}: duplicate package name")
    else:
        state.seen_names.add(name)
    if state.prev_pkg_name is not None and name <= state.prev_pkg_name:
        errors.append("manifest.json: packages are not sorted deterministically by name")
    state.prev_pkg_name = name

    if not SEMVER_RE.match(version):
        errors.append(f"{pkg_label}: invalid SemVer version {version!r}")
    else:
        state.version_by_name[name] = version
    if pkg.get("format") != "FMXPKG/1":
        errors.append(f"{pkg_label}: format must be 'FMXPKG/1'")
    if pkg.get("kind") not in VALID_KINDS:
        errors.append(f"{pkg_label}: unsupported package kind {pkg.get('kind')!r}")
    for field_name in ("category", "license", "description"):
        val = pkg.get(field_name)
        if not isinstance(val, str) or not val.strip():
            errors.append(f"{pkg_label}: missing or invalid {field_name}")
    if pkg.get("root") not in PACKAGE_ROOTS:
        errors.append(f"{pkg_label}: root must be one of {list(PACKAGE_ROOTS)!r}")
    return name, version, pkg_label


def _validate_package_dependencies(
    pkg: dict[str, Any], pkg_label: str, name: str, errors: list[str]
) -> list[tuple[str, str, bool]]:
    deps_raw = pkg.get("dependencies")
    parsed_deps: list[tuple[str, str, bool]] = []
    if not isinstance(deps_raw, list):
        errors.append(f"{pkg_label}: dependencies must be a list")
        return parsed_deps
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
            errors.append(f"{pkg_label}: dependency `{dep_name}` optional must be a boolean")
            continue
        parsed_deps.append((dep_name, constraint, optional_raw))
    return parsed_deps


def _validate_package_targets_dependencies_closure(
    pkg: dict[str, Any],
    pkg_label: str,
    name: str,
    errors: list[str],
    state: _PackageValidationState,
) -> None:
    targets_raw = pkg.get("targets")
    if not isinstance(targets_raw, dict):
        errors.append(f"{pkg_label}: missing targets object")
    else:
        try:
            load_targets(targets_raw, pkg_label)
        except ValueError as exc:
            errors.append(str(exc))

    state.deps_by_name[name] = _validate_package_dependencies(pkg, pkg_label, name, errors)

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
        state.closures_by_name[name] = list(closure_raw)


def _validate_package_os(
    pkg: dict[str, Any],
    pkg_label: str,
    name: str,
    errors: list[str],
    state: _PackageValidationState,
) -> None:
    os_meta = pkg.get("os")
    if os_meta is None:
        return
    if not isinstance(os_meta, dict):
        errors.append(f"{pkg_label}: os must be an object")
        return
    comp = os_meta.get("component")
    if comp not in VALID_OS_COMPONENTS:
        errors.append(f"{pkg_label}: invalid os.component {comp!r}")
    else:
        if pkg.get("kind") in VALID_OS_COMPONENTS and comp != pkg.get("kind"):
            errors.append(f"{pkg_label}: os.component must match package kind")
        state.os_components[name] = str(comp)
    group = os_meta.get("group")
    if not isinstance(group, str) or not OS_GROUP_RE.match(group):
        errors.append(f"{pkg_label}: invalid os.group {group!r}")


def _validate_package_integrity(
    pkg: dict[str, Any], pkg_label: str, errors: list[str]
) -> dict[str, Any] | None:
    integrity = pkg.get("integrity")
    if not isinstance(integrity, dict):
        errors.append(f"{pkg_label}: missing integrity object")
        return None
    if integrity.get("algorithm") != "sha256":
        errors.append(f"{pkg_label}: integrity.algorithm must be 'sha256'")
    integrity_art = integrity.get("artifact_sha256")
    if not isinstance(integrity_art, str) or not SHA256_HEX_RE.match(integrity_art):
        errors.append(f"{pkg_label}: integrity.artifact_sha256 invalid")
    integrity_content = integrity.get("content_sha256")
    if not isinstance(integrity_content, str) or not SHA256_HEX_RE.match(integrity_content):
        errors.append(f"{pkg_label}: integrity.content_sha256 invalid")
    return integrity


def _validate_package_entrypoints(pkg: dict[str, Any], pkg_label: str, errors: list[str]) -> None:
    entrypoints = pkg.get("entrypoints")
    if not isinstance(entrypoints, dict):
        errors.append(f"{pkg_label}: missing entrypoints object")
        return
    for field_name in ("source", "verifier"):
        val = entrypoints.get(field_name)
        if not isinstance(val, str):
            errors.append(f"{pkg_label}: entrypoints.{field_name} must be a string")
        else:
            try:
                validate_relative_posix_path(val, f"{pkg_label} entrypoints.{field_name}")
            except ValueError as exc:
                errors.append(str(exc))
    if entrypoints.get("abi_header") not in ("export-h", "lib", "none"):
        errors.append(
            f"{pkg_label}: entrypoints.abi_header must be 'export-h', 'lib', or 'none'"
        )


def _validate_package_capabilities(
    pkg: dict[str, Any], pkg_label: str, errors: list[str]
) -> tuple[str, ...]:
    caps = pkg.get("capabilities")
    if not isinstance(caps, dict):
        errors.append(f"{pkg_label}: missing capabilities object")
        return ()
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
        return using
    except ValueError as exc:
        errors.append(str(exc))
        return ()


def _validate_package_signature_meta(
    pkg: dict[str, Any],
    pkg_label: str,
    errors: list[str],
    *,
    pubkey: bytes | None,
    key_id: bytes | None,
    using: tuple[str, ...],
) -> dict[str, Any] | None:
    sig_meta = pkg.get("signature")
    if not isinstance(sig_meta, dict):
        errors.append(f"{pkg_label}: missing signature metadata object")
        return None
    if sig_meta.get("alg_id") != ALG_ID_EXT_ED25519_LOCAL:
        errors.append(f"{pkg_label}: signature.alg_id must be {ALG_ID_EXT_ED25519_LOCAL}")
    if sig_meta.get("hash_id") != HASH_ID_SHA256:
        errors.append(f"{pkg_label}: signature.hash_id must be {HASH_ID_SHA256}")
    if sig_meta.get("envelope_entry") != SIGNATURE_ENVELOPE_ENTRY:
        errors.append(
            f"{pkg_label}: signature.envelope_entry must be {SIGNATURE_ENVELOPE_ENTRY!r}"
        )
    if sig_meta.get("envelope_size") != FMXSIG_ENVELOPE_SIZE:
        errors.append(f"{pkg_label}: signature.envelope_size must be {FMXSIG_ENVELOPE_SIZE}")
    env_sha = sig_meta.get("envelope_sha256")
    if not isinstance(env_sha, str) or not SHA256_HEX_RE.match(env_sha):
        errors.append(f"{pkg_label}: signature.envelope_sha256 invalid")
    if sig_meta.get("has_untrusted_asm") != ("Asm" in using):
        errors.append(f"{pkg_label}: signature.has_untrusted_asm disagrees with capabilities")
    if pubkey is not None and sig_meta.get("pubkey_hex") != pubkey.hex():
        errors.append(f"{pkg_label}: signature.pubkey_hex disagrees with manifest signing key")
    if key_id is not None and sig_meta.get("key_id") != key_id.hex():
        errors.append(f"{pkg_label}: signature.key_id disagrees with manifest signing key")
    return sig_meta


def _validate_package_artifact(
    pkg: dict[str, Any],
    pkg_label: str,
    name: str,
    version: str,
    errors: list[str],
    state: _PackageValidationState,
    sha_map: dict[str, str],
) -> tuple[str, Any, Any, Any, Any] | None:
    artifact = pkg.get("artifact")
    if not isinstance(artifact, dict):
        errors.append(f"{pkg_label}: missing artifact object")
        return None
    rel_raw = artifact.get("filename")
    rel = rel_raw if isinstance(rel_raw, str) else ""
    if rel != f"packages/{name}-{version}.fmxpkg":
        errors.append(
            f"{pkg_label}: artifact.filename must be "
            f"'packages/{name}-{version}.fmxpkg', got {rel!r}"
        )
    if rel in state.seen_artifacts:
        errors.append(f"{pkg_label}: duplicate artifact filename {rel!r}")
    else:
        state.seen_artifacts.add(rel)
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
    return rel, artifact_sha, artifact_crc, artifact_size, artifact_entries


def _validate_package_files(
    pkg: dict[str, Any], pkg_label: str, errors: list[str]
) -> list[dict[str, Any]]:
    files = pkg.get("files")
    file_records: list[dict[str, Any]] = []
    if not isinstance(files, list):
        errors.append(f"{pkg_label}: files must be a list")
        return file_records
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
        if fpath == SIGNATURE_ENVELOPE_ENTRY:
            errors.append(
                f"{pkg_label}: reserved entry `{SIGNATURE_ENVELOPE_ENTRY}` must not appear in files"
            )
            continue
        if fpath in seen_file_paths:
            errors.append(f"{pkg_label}: duplicate file entry `{fpath}`")
        seen_file_paths.add(fpath)
        if prev_file_path is not None and fpath.encode("utf-8") <= prev_file_path.encode("utf-8"):
            errors.append(f"{pkg_label}: files are not sorted deterministically by path")
        prev_file_path = fpath
        sha_val = frec.get("sha256")
        if not isinstance(sha_val, str) or not SHA256_HEX_RE.match(sha_val):
            errors.append(f"{pkg_label}: files[{f_idx}].sha256 invalid")
        crc_val = frec.get("crc32")
        if not isinstance(crc_val, str) or not HEX32_RE.match(crc_val):
            errors.append(f"{pkg_label}: files[{f_idx}].crc32 invalid")
        size_val = frec.get("size_bytes")
        if not isinstance(size_val, int) or isinstance(size_val, bool) or size_val < 0:
            errors.append(f"{pkg_label}: files[{f_idx}].size_bytes invalid")
        file_records.append(frec)
    return file_records


def _verify_artifact_against_manifest(
    *,
    rel: str,
    artifact_sha: Any,
    artifact_crc: Any,
    artifact_size: Any,
    artifact_entries: Any,
    integrity: dict[str, Any] | None,
    sig_meta: dict[str, Any] | None,
    pubkey: bytes | None,
    key_id: bytes | None,
    using: tuple[str, ...],
    file_records: list[dict[str, Any]],
    dist_dir: Path,
    dist_resolved: Path,
    errors: list[str],
) -> None:
    artifact_path = (dist_dir / rel).resolve()
    if not artifact_path.is_relative_to(dist_resolved) or not artifact_path.is_file():
        return
    raw_artifact = artifact_path.read_bytes()
    try:
        header, entries = parse_fmxpkg_bytes(raw_artifact)
    except ValueError as exc:
        errors.append(f"Invalid FMXPKG1 container `{rel}`: {exc}")
        return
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

    env_entry = next((e for e in entries if e.path == SIGNATURE_ENVELOPE_ENTRY), None)
    if env_entry is None:
        errors.append(f"Invalid FMXPKG1 container `{rel}`: missing {SIGNATURE_ENVELOPE_ENTRY}")
    else:
        env_bytes = raw_artifact[
            env_entry.data_offset : env_entry.data_offset + env_entry.data_size
        ]
        if sig_meta is not None and sha256_bytes(env_bytes) != sig_meta.get("envelope_sha256"):
            errors.append(f"manifest.json signature.envelope_sha256 mismatch for `{rel}`")
        if pubkey is not None:
            try:
                verify_fmxpkg_signature(
                    raw_artifact,
                    expected_pubkey=pubkey,
                    expected_key_id=key_id,
                    has_untrusted_asm=("Asm" in using),
                    declared_caps=using,
                )
            except ValueError as exc:
                errors.append(f"FMXSIG1 verification failed for `{rel}`: {exc}")

    non_sig_entries = [e for e in entries if e.path != SIGNATURE_ENVELOPE_ENTRY]
    if len(non_sig_entries) != len(file_records):
        errors.append(f"manifest.json file count mismatch for `{rel}`")
    manifest_paths = [f["path"] for f in file_records if isinstance(f.get("path"), str)]
    if [e.path for e in non_sig_entries] != manifest_paths:
        errors.append(f"manifest.json file list disagrees with FMXPKG1 TOC for `{rel}`")
    payload_pairs: list[tuple[str, bytes]] = []
    for entry, frec in zip(non_sig_entries, file_records, strict=False):
        payload = raw_artifact[entry.data_offset : entry.data_offset + entry.data_size]
        payload_pairs.append((entry.path, payload))
        if entry.data_size != frec.get("size_bytes"):
            errors.append(f"manifest.json size mismatch for `{rel}:{entry.path}`")
        if f"{entry.data_crc32:08x}" != frec.get("crc32"):
            errors.append(f"manifest.json CRC-32 mismatch for `{rel}:{entry.path}`")
        if sha256_bytes(payload) != frec.get("sha256"):
            errors.append(f"manifest.json SHA-256 mismatch for `{rel}:{entry.path}`")
    if integrity is not None:
        computed_content = compute_content_sha256(payload_pairs)
        if integrity.get("content_sha256") != computed_content:
            errors.append(f"manifest.json integrity.content_sha256 mismatch for `{rel}`")
        if integrity.get("artifact_sha256") != artifact_sha:
            errors.append(f"manifest.json integrity.artifact_sha256 mismatch for `{rel}`")


def verify_dist(dist_dir: Path, *, expected_pubkey_hex: str | None = None) -> list[str]:
    """Verify SHA256SUMS, manifest.json, canonical 40B/40B FMXPKG1, and FMXSIG1 signatures."""
    errors: list[str] = []
    sha_path = dist_dir / "SHA256SUMS"
    manifest_path = dist_dir / "manifest.json"
    if not sha_path.is_file():
        return [f"Missing {sha_path}"]
    if not manifest_path.is_file():
        return [f"Missing {manifest_path}"]

    dist_resolved = dist_dir.resolve()
    sum_errors, sha_map = _verify_sha256sums(dist_dir, dist_resolved)
    errors.extend(sum_errors)

    manifest_raw = manifest_path.read_bytes()
    try:
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return [*errors, f"Invalid manifest.json: {exc}"]
    if not isinstance(manifest, dict):
        return [*errors, "manifest.json: top-level value must be an object"]

    canonical_manifest = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if manifest_raw != canonical_manifest:
        errors.append(
            "manifest.json: file is not canonical deterministic JSON "
            "(indent=2, sort_keys=True, trailing newline)"
        )
    _validate_manifest_metadata(manifest, errors)
    pubkey, key_id = _validate_manifest_signing(
        manifest, errors, expected_pubkey_hex=expected_pubkey_hex
    )

    packages = manifest.get("packages")
    if not isinstance(packages, list):
        return [*errors, "manifest.json: missing packages list"]
    if manifest.get("package_count") != len(packages):
        errors.append("manifest.json: package_count mismatch")

    state = _PackageValidationState()
    for pkg_idx, pkg in enumerate(packages):
        if not isinstance(pkg, dict):
            errors.append(f"manifest.json: package[{pkg_idx}] must be an object")
            continue
        name, version, pkg_label = _validate_package_identity(pkg, pkg_idx, errors, state)
        _validate_package_targets_dependencies_closure(pkg, pkg_label, name, errors, state)
        _validate_package_os(pkg, pkg_label, name, errors, state)
        integrity = _validate_package_integrity(pkg, pkg_label, errors)
        _validate_package_entrypoints(pkg, pkg_label, errors)
        using = _validate_package_capabilities(pkg, pkg_label, errors)
        sig_meta = _validate_package_signature_meta(
            pkg, pkg_label, errors, pubkey=pubkey, key_id=key_id, using=using
        )
        artifact = _validate_package_artifact(
            pkg, pkg_label, name, version, errors, state, sha_map
        )
        if artifact is None:
            continue
        file_records = _validate_package_files(pkg, pkg_label, errors)
        rel, artifact_sha, artifact_crc, artifact_size, artifact_entries = artifact
        if rel not in sha_map:
            continue
        _verify_artifact_against_manifest(
            rel=rel,
            artifact_sha=artifact_sha,
            artifact_crc=artifact_crc,
            artifact_size=artifact_size,
            artifact_entries=artifact_entries,
            integrity=integrity,
            sig_meta=sig_meta,
            pubkey=pubkey,
            key_id=key_id,
            using=using,
            file_records=file_records,
            dist_dir=dist_dir,
            dist_resolved=dist_resolved,
            errors=errors,
        )

    _validate_dist_dependency_graph(
        errors=errors,
        version_by_name=state.version_by_name,
        deps_by_name=state.deps_by_name,
        closures_by_name=state.closures_by_name,
        manifest=manifest,
    )
    os_summary = manifest.get("os")
    expected_os = {
        "assets": sorted(name for name, comp in state.os_components.items() if comp == "asset"),
        "userspace": sorted(
            name for name, comp in state.os_components.items() if comp == "userspace"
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


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Pack Fermix wheels into canonical 40B/40B FMXPKG1 containers signed with "
            "FMXSIG1 (Ed25519 + SHA-256), manifest.json, and SHA256SUMS."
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
        "--signing-seed-hex",
        type=str,
        default=None,
        help=f"64-hex Ed25519 signing seed (or set {SIGNING_SEED_ENV}).",
    )
    parser.add_argument(
        "--ephemeral-key",
        action="store_true",
        help="Generate a fresh ephemeral CSPRNG Ed25519 key for local/nightly packing.",
    )
    parser.add_argument(
        "--pubkey-hex",
        type=str,
        default=None,
        help=f"Pin expected 64-hex Ed25519 public key for --verify-dist (or {VERIFY_PUBKEY_ENV}).",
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
    return parser


def main() -> int:
    args = _build_arg_parser().parse_args()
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
        pinned_pub = (
            args.pubkey_hex
            if args.pubkey_hex is not None
            else (os.environ.get(VERIFY_PUBKEY_ENV, "").strip() or None)
        )
        errors = verify_dist(args.out_dir, expected_pubkey_hex=pinned_pub)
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

    seed = parse_seed_hex(args.signing_seed_hex) if args.signing_seed_hex else None
    manifest = pack_registry(
        root=ROOT,
        out_dir=args.out_dir,
        wheel_filter=args.wheel,
        signing_seed=seed,
        ephemeral_key=args.ephemeral_key,
    )
    signing = manifest["signing"]
    errors = verify_dist(args.out_dir, expected_pubkey_hex=signing["pubkey_hex"])
    if errors:
        for err in errors:
            print(f"[pack] FAIL: {err}", file=sys.stderr)
        return 1

    print(
        f"[pack] packed {manifest['package_count']} signed FMXPKG1 package(s) into {args.out_dir} "
        f"(key_id={signing['key_id']}, pubkey={signing['pubkey_hex']}, "
        f"mode={signing['signer_mode']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
