#!/usr/bin/env python3
"""Mechanical governance gate for fermix-lang/fermix-wheels."""

from __future__ import annotations

import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from bootstrap_compiler import ROOT, load_toolchain_contract
from pack_registry import load_fmxpkg_manifest
from verify_wheels import check_pure_fermix_hygiene, discover_wheels

REQUIRED_FILES: tuple[str, ...] = (
    "LICENSE",
    "LICENSE-MULAN",
    "AGENTS.md",
    "README.md",
    "README.zh-CN.md",
    "TOOLCHAIN.toml",
    ".gitattributes",
    ".github/workflows/ci.yml",
    ".github/workflows/pr-governance.yml",
    ".github/dependabot.yml",
)

USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SHA_PIN_RE = re.compile(r"^[^@]+@(?:[0-9a-f]{40}|[0-9a-f]{64})$")
CONVENTIONAL_TITLE_RE = re.compile(
    r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9._/-]+\))?!?: .+"
)
LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
FENCED_CODE_RE = re.compile(r"```.*?```", re.DOTALL)
INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
WHEEL_DOC_REF_RE = re.compile(r"(?<![A-Za-z0-9_/-])wheels/([a-z0-9_]+)")
STALE_SHA40_EN_RE = re.compile(r"40-char(?![^\n]*64-char)", re.IGNORECASE)
STALE_SHA40_ZH_RE = re.compile(r"40\s*位(?![^\n]*64\s*位)")
TEST_FILE_RE = re.compile(r"^test_[a-z0-9_]+\.py$")
TEST_FUNC_RE = re.compile(r"^test_[a-z0-9_]+$")


def check_required_and_forbidden_files(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    for rel in REQUIRED_FILES:
        if not (root / rel).is_file():
            errors.append(f"Missing required governance file: {rel}")
    if (root / "TODO.md").exists():
        errors.append("Root TODO.md is forbidden (track work in GitHub Issues/Discussions).")
    return errors


def check_toolchain_contract(root: Path = ROOT) -> list[str]:
    try:
        load_toolchain_contract(root / "TOOLCHAIN.toml")
    except (OSError, ValueError) as exc:
        return [f"Invalid TOOLCHAIN.toml: {exc}"]
    return []


def check_wheels_catalog(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    try:
        wheels = discover_wheels(root)
    except (OSError, ValueError) as exc:
        return [f"Failed to parse wheel manifests: {exc}"]
    if not wheels:
        return ["No wheels found under wheels/*/wheel.toml."]
    for wheel in wheels:
        if not wheel.entry.is_file():
            errors.append(f"Wheel `{wheel.name}` missing entry file: {wheel.entry}")
            continue
        if not wheel.verifier.is_file():
            errors.append(f"Wheel `{wheel.name}` missing verifier: {wheel.verifier}")
        if wheel.forbid_raw_ffi:
            for fmx_file in sorted(wheel.directory.glob("*.fmx")):
                errors.extend(check_pure_fermix_hygiene(fmx_file))

        fmxpkg_path = wheel.directory / "fmxpkg.toml"
        if not fmxpkg_path.is_file():
            errors.append(f"Wheel `{wheel.name}` missing standardized manifest: fmxpkg.toml")
            continue
        try:
            pkg = load_fmxpkg_manifest(fmxpkg_path)
        except (OSError, ValueError) as exc:
            errors.append(f"Wheel `{wheel.name}` invalid fmxpkg.toml: {exc}")
            continue
        if pkg.name != wheel.name:
            errors.append(
                f"Wheel `{wheel.name}` fmxpkg.toml name mismatch: {pkg.name!r} != {wheel.name!r}"
            )
        if pkg.category != wheel.category:
            errors.append(
                f"Wheel `{wheel.name}` fmxpkg.toml category mismatch: "
                f"{pkg.category!r} != {wheel.category!r}"
            )
        if pkg.source != wheel.entry.name:
            errors.append(
                f"Wheel `{wheel.name}` fmxpkg.toml entrypoints.source mismatch: "
                f"{pkg.source!r} != {wheel.entry.name!r}"
            )
        if pkg.verifier != wheel.verifier.name:
            errors.append(
                f"Wheel `{wheel.name}` fmxpkg.toml entrypoints.verifier mismatch: "
                f"{pkg.verifier!r} != {wheel.verifier.name!r}"
            )
        if pkg.abi_header != wheel.abi_header:
            errors.append(
                f"Wheel `{wheel.name}` fmxpkg.toml entrypoints.abi_header mismatch: "
                f"{pkg.abi_header!r} != {wheel.abi_header!r}"
            )
        if pkg.forbid_raw_ffi != wheel.forbid_raw_ffi:
            errors.append(
                f"Wheel `{wheel.name}` fmxpkg.toml capabilities.forbid_raw_ffi mismatch"
            )
        if pkg.c_stds != wheel.c_stds:
            errors.append(
                f"Wheel `{wheel.name}` fmxpkg.toml capabilities.c_stds mismatch: "
                f"{pkg.c_stds!r} != {wheel.c_stds!r}"
            )
    return errors


def _top_level_permissions_block(lines: list[str]) -> list[str] | None:
    for idx, line in enumerate(lines):
        if line.strip() == "permissions:" and not line[:1].isspace():
            block: list[str] = []
            for follow in lines[idx + 1 :]:
                if not follow.strip() or follow.lstrip().startswith("#"):
                    continue
                if not follow[:1].isspace():
                    break
                block.append(follow.strip())
            return block
    return None


def check_actions_sha_pinning(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return ["Missing .github/workflows/ directory."]

    for yml in sorted(wf_dir.glob("*.yml")):
        rel = yml.relative_to(root).as_posix()
        text = yml.read_text(encoding="utf-8")
        lines = text.splitlines()
        top_perms = _top_level_permissions_block(lines)
        if top_perms is None:
            errors.append(f"{rel}: missing explicit top-level `permissions:` block")
        elif top_perms != ["contents: read"]:
            errors.append(
                f"{rel}: top-level `permissions:` must be exactly `contents: read` "
                "(scope write permissions to jobs)"
            )
        for lineno, line in enumerate(lines, start=1):
            match = USES_RE.match(line)
            if match is None:
                continue
            target = match.group(1)
            if target.startswith("./"):
                continue
            if not SHA_PIN_RE.match(target):
                errors.append(
                    f"{rel}:{lineno}: GitHub Action `{target}` must be pinned to a "
                    "40-char (SHA-1) or 64-char (SHA-256) commit SHA"
                )
    return errors


def check_test_naming_hygiene(root: Path = ROOT) -> list[str]:
    """Require snake_case `tests/test_*.py` files and `def test_*` functions."""
    errors: list[str] = []
    tests_dir = root / "tests"
    if not tests_dir.is_dir():
        return errors
    for path in sorted(tests_dir.rglob("*.py")):
        if "__pycache__" in path.relative_to(tests_dir).parts:
            continue
        rel = path.relative_to(root).as_posix()
        if not TEST_FILE_RE.match(path.name):
            errors.append(
                f"{rel}: test file name must match snake_case `test_<name>.py`"
            )
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            match = re.match(r"^(\s*)(?:async\s+)?def\s+(test_[A-Za-z0-9_]*)\s*\(", line)
            if match is None:
                continue
            name = match.group(2)
            if not TEST_FUNC_RE.match(name):
                errors.append(
                    f"{rel}:{lineno}: test function `{name}` must be snake_case"
                )
    return errors


def check_doc_ssot_invariants(root: Path = ROOT) -> list[str]:
    """Verify bidirectional wheel README inventory, SHA wording, and local markdown links."""
    errors: list[str] = []

    wheels_dir = root / "wheels"
    actual_wheels: set[str] = set()
    if wheels_dir.is_dir():
        actual_wheels = {p.name for p in wheels_dir.iterdir() if p.is_dir()}

    for rel in ("README.md", "README.zh-CN.md"):
        doc = root / rel
        if not doc.is_file():
            continue
        text = doc.read_text(encoding="utf-8")
        doc_wheels = set(WHEEL_DOC_REF_RE.findall(text))
        for missing in sorted(actual_wheels - doc_wheels):
            errors.append(f"{rel}: wheel directory `wheels/{missing}` is not documented")
        for ghost in sorted(doc_wheels - actual_wheels):
            errors.append(
                f"{rel}: documented wheel `wheels/{ghost}` does not exist under wheels/"
            )

    for rel in ("TOOLCHAIN.toml", "AGENTS.md", "README.md", "README.zh-CN.md"):
        doc = root / rel
        if not doc.is_file():
            continue
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), start=1):
            if STALE_SHA40_EN_RE.search(line) or STALE_SHA40_ZH_RE.search(line):
                errors.append(
                    f"{rel}:{lineno}: stale 40-char-only SHA wording "
                    "(must document both 40-char SHA-1 and 64-char SHA-256)"
                )

    for rel in ("README.md", "README.zh-CN.md", "AGENTS.md"):
        doc = root / rel
        if not doc.is_file():
            continue
        stripped = INLINE_CODE_RE.sub("", FENCED_CODE_RE.sub("", doc.read_text(encoding="utf-8")))
        for raw_target in LINK_RE.findall(stripped):
            target = raw_target.strip().strip("<>").split()[0] if raw_target.strip() else ""
            target = target.split("#", 1)[0]
            if not target or re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", target):
                continue
            candidate = Path(target.lstrip("/"))
            if not (root / candidate).exists() and not (doc.parent / candidate).exists():
                errors.append(f"{rel}: broken local markdown link `{target}`")

    return errors


def _parse_pr_labels(pr_labels: str | Sequence[str]) -> set[str]:
    if isinstance(pr_labels, str):
        return {part.strip() for part in re.split(r"[,\s]+", pr_labels) if part.strip()}
    return {str(part).strip() for part in pr_labels if str(part).strip()}


def _is_agent_pr(
    pr_author: str = "",
    pr_labels: str | Sequence[str] = "",
    pr_head_ref: str = "",
) -> bool:
    author = pr_author.strip()
    if author.endswith("[bot]") and author != "dependabot[bot]":
        return True
    head_ref = pr_head_ref.strip()
    if head_ref.startswith(("night/", "agent/")):
        return True
    labels = _parse_pr_labels(pr_labels)
    return any(label.startswith(("lane:agent-", "agent:")) for label in labels)


def check_pr_metadata(
    pr_title: str,
    pr_body: str,
    pr_author: str = "",
    pr_labels: str | Sequence[str] = "",
    pr_head_ref: str = "",
) -> list[str]:
    if pr_author.strip() == "dependabot[bot]":
        return []
    labels = _parse_pr_labels(pr_labels)
    is_agent = _is_agent_pr(pr_author=pr_author, pr_labels=labels, pr_head_ref=pr_head_ref)
    errors: list[str] = []
    advisories: list[str] = []

    title = pr_title.strip()
    if not title:
        errors.append("PR title must not be empty.")
    elif not CONVENTIONAL_TITLE_RE.match(title):
        msg = (
            f"PR title `{title}` must follow English Conventional Commits "
            "(e.g. `feat(wheel): add fmx_crc32`)."
        )
        if is_agent:
            errors.append(msg)
        else:
            advisories.append(msg)

    body = pr_body.strip()
    if "human:fast-track" not in labels:
        if not body:
            errors.append("PR body must not be empty.")
        else:
            target = errors if is_agent else advisories
            zh_details = re.search(
                r"(?ms)^\s*<details\b[^>]*>\s*<summary>\s*简体中文\s*</summary>.*?</details>",
                body,
            )
            if zh_details is None:
                target.append(
                    "PR body must include a `<details><summary>简体中文</summary>...</details>` "
                    "section before `## Summary`."
                )
            if "## Summary" not in body:
                target.append("PR body must include an English `## Summary` section.")
            elif zh_details is not None and zh_details.start() > body.index("## Summary"):
                target.append(
                    "PR body must place `<details><summary>简体中文</summary>` before `## Summary`."
                )
            if "## Verification" not in body or "- [" not in body:
                target.append("PR body must include a `## Verification` checklist with checkboxes.")

    if advisories:
        print("Human-lane PR governance advisory (non-blocking):", file=sys.stderr)
        for hint in advisories:
            print(f"  - {hint}", file=sys.stderr)
    return errors


def main() -> int:
    argv = sys.argv[1:]
    pr_only = "--pr-only" in argv
    check_pr = "--check-pr" in argv or pr_only
    all_errors: list[str] = []
    if not pr_only:
        all_errors.extend(check_required_and_forbidden_files())
        all_errors.extend(check_toolchain_contract())
        all_errors.extend(check_wheels_catalog())
        all_errors.extend(check_actions_sha_pinning())
        all_errors.extend(check_test_naming_hygiene())
        all_errors.extend(check_doc_ssot_invariants())
    if check_pr:
        all_errors.extend(
            check_pr_metadata(
                pr_title=os.environ.get("PR_TITLE", ""),
                pr_body=os.environ.get("PR_BODY", ""),
                pr_author=os.environ.get("PR_AUTHOR", ""),
                pr_labels=os.environ.get("PR_LABELS", ""),
                pr_head_ref=os.environ.get("PR_HEAD_REF", ""),
            )
        )

    if all_errors:
        print("Governance check FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if pr_only:
        print("PR governance check PASSED.")
    else:
        print(
            "Governance check PASSED: dual licenses, bilingual docs, pinned TOOLCHAIN.toml, "
            "pure-Fermix wheels, FMXPKG manifests, and SHA-pinned Actions."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
