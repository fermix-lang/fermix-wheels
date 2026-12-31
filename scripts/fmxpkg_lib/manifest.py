"""FMXPKG/1 manifest loading, validation, discovery, and dependency resolution."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from bootstrap_compiler import ROOT

from .container import validate_relative_posix_path
from .semver import SEMVER_RE, normalize_version_constraint, version_satisfies

PACKAGE_NAME_RE = re.compile(r"^[a-z][a-z0-9_]*\Z")
TARGET_TOKEN_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
OS_GROUP_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*\Z")
VALID_CAPABILITIES: frozenset[str] = frozenset(
    {"Asm", "Clock", "FFI", "FS", "IO", "Mem", "Net", "Proc", "Rand", "Sync"}
)
VALID_C_STDS: frozenset[str] = frozenset({"c89", "c99", "c23"})
VALID_KINDS: frozenset[str] = frozenset({"library", "bare-metal", "asset", "tool", "userspace"})
VALID_RUNTIMES: frozenset[str] = frozenset({"fermix_std", "none"})
VALID_OS_COMPONENTS: frozenset[str] = frozenset({"asset", "userspace"})
PACKAGE_ROOTS: tuple[str, ...] = ("wheels", "userspace", "assets")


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


__all__ = [
    "DEFAULT_TARGETS",
    "PACKAGE_NAME_RE",
    "PACKAGE_ROOTS",
    "OS_GROUP_RE",
    "TARGET_TOKEN_RE",
    "VALID_CAPABILITIES",
    "VALID_C_STDS",
    "VALID_KINDS",
    "VALID_OS_COMPONENTS",
    "VALID_RUNTIMES",
    "DependencyResolution",
    "FmxPkgDependency",
    "FmxPkgManifest",
    "FmxPkgTargets",
    "detect_dependency_cycles",
    "discover_fmxpkgs",
    "load_dependencies",
    "load_fmxpkg_manifest",
    "load_os_metadata",
    "load_targets",
    "normalize_c_stds",
    "normalize_using",
    "resolve_dependency_graph",
    "validate_capability_flags",
    "validate_dependency_graph",
]
