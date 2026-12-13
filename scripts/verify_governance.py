#!/usr/bin/env python3
"""Mechanical governance gate for fermix-lang/fermix-wheels."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from bootstrap_compiler import ROOT, load_toolchain_contract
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
            errors.extend(check_pure_fermix_hygiene(wheel.entry))
    return errors


def check_actions_sha_pinning(root: Path = ROOT) -> list[str]:
    errors: list[str] = []
    wf_dir = root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return ["Missing .github/workflows/ directory."]

    for yml in sorted(wf_dir.glob("*.yml")):
        rel = yml.relative_to(root).as_posix()
        text = yml.read_text(encoding="utf-8")
        if "permissions:" not in text:
            errors.append(f"{rel}: missing explicit top-level `permissions:` block")
        for lineno, line in enumerate(text.splitlines(), start=1):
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


def check_pr_metadata(pr_title: str, pr_body: str, pr_author: str = "") -> list[str]:
    if pr_author.strip() == "dependabot[bot]":
        return []
    errors: list[str] = []
    title = pr_title.strip()
    if title and not CONVENTIONAL_TITLE_RE.match(title):
        errors.append(
            f"PR title `{title}` must follow English Conventional Commits "
            "(e.g. `feat(wheel): add fmx_crc32`)."
        )
    if pr_body:
        zh_match = re.search(r"(?m)^##\s+简体中文\s*$", pr_body)
        has_collapsed_zh = bool(
            re.search(r"(?m)^\s*<details\b[^>]*>\s*<summary>\s*简体中文\s*</summary>", pr_body)
        )
        if has_collapsed_zh:
            errors.append(
                "PR body must use a plain `## 简体中文` heading instead of "
                "`<details><summary>简体中文</summary>`."
            )
        elif zh_match is None:
            errors.append("PR body must include a top-level `## 简体中文` section.")
        if "## Summary" not in pr_body:
            errors.append("PR body must include an English `## Summary` section.")
        elif zh_match is not None:
            en_pos = pr_body.index("## Summary")
            if zh_match.start() > en_pos:
                errors.append("PR body must place `## 简体中文` before `## Summary`.")
        if "## Verification" not in pr_body or "- [" not in pr_body:
            errors.append("PR body must include a `## Verification` checklist with checkboxes.")
    return errors


def main() -> int:
    all_errors: list[str] = []
    all_errors.extend(check_required_and_forbidden_files())
    all_errors.extend(check_toolchain_contract())
    all_errors.extend(check_wheels_catalog())
    all_errors.extend(check_actions_sha_pinning())
    if "--check-pr" in sys.argv[1:]:
        all_errors.extend(
            check_pr_metadata(
                pr_title=os.environ.get("PR_TITLE", ""),
                pr_body=os.environ.get("PR_BODY", ""),
                pr_author=os.environ.get("PR_AUTHOR", ""),
            )
        )

    if all_errors:
        print("Governance check FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        "Governance check PASSED: dual licenses, bilingual docs, pinned TOOLCHAIN.toml, "
        "pure-Fermix wheels, and SHA-pinned Actions."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
