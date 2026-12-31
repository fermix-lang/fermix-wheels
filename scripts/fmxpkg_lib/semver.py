"""SemVer parsing, comparison, and dependency constraint evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass

SEMVER_RE = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z"
)
_COMPARATOR_RE = re.compile(r"(>=|<=|==|!=|=|>|<|\^|~)?\s*([^\s,]+)")
_PARTIAL_VERSION_RE = re.compile(
    r"^(?:v)?([0-9]+|x|X|\*)(?:\.([0-9]+|x|X|\*))?(?:\.([0-9]+|x|X|\*))?"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?\Z"
)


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
                # patch is None (e.g. ^0.0 or bare 0.0): match [0.0.0, 0.1.0).
                high = SemVer(0, 1, 0)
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


__all__ = [
    "SEMVER_RE",
    "SemVer",
    "compare_semver",
    "normalize_version_constraint",
    "parse_semver",
    "parse_version_constraint",
    "version_satisfies",
]
