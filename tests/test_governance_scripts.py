"""Positive and negative unit tests for scripts/verify_governance.py."""

from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import verify_governance as gov  # noqa: E402

VALID_SHA1 = "41870056b7b09623e0d8e14316fe8c43a11f68f0"
VALID_SHA256 = "0123456789abcdef" * 4


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _write_valid_wheel(
    root: Path,
    name: str = "fmx_demo",
    *,
    category: str = "math",
    fmx_body: str = "fn add(a: i32, b: i32) -> i32 { return a + b; }\n",
    pkg_name: str | None = None,
    pkg_category: str | None = None,
    pkg_source: str | None = None,
    pkg_verifier: str | None = None,
    pkg_kind: str = "library",
    pkg_abi_header: str = "export-h",
    pkg_forbid_raw_ffi: bool = True,
    pkg_c_stds: tuple[str, ...] = ("c89", "c99", "c23"),
    write_fmxpkg: bool = True,
) -> Path:
    wheel_dir = root / "wheels" / name
    _write(
        wheel_dir / "wheel.toml",
        "[wheel]\n"
        f'name = "{name}"\n'
        f'category = "{category}"\n'
        f'entry = "{name}.fmx"\n'
        'verifier = "verify.py"\n'
        "forbid_raw_ffi = true\n"
        'description = "Demo wheel"\n',
    )
    _write(wheel_dir / f"{name}.fmx", fmx_body)
    _write(wheel_dir / "verify.py", "print('ok')\n")
    if write_fmxpkg:
        c_stds_toml = ", ".join(f'"{std}"' for std in pkg_c_stds)
        _write(
            wheel_dir / "fmxpkg.toml",
            "[package]\n"
            'format = "FMXPKG/1"\n'
            f'name = "{pkg_name or name}"\n'
            'version = "0.1.0"\n'
            f'kind = "{pkg_kind}"\n'
            f'category = "{pkg_category or category}"\n'
            'license = "Apache-2.0 WITH LLVM-exception OR MulanPSL-2.0"\n'
            'description = "Demo wheel"\n\n'
            "[entrypoints]\n"
            f'source = "{pkg_source or f"{name}.fmx"}"\n'
            f'verifier = "{pkg_verifier or "verify.py"}"\n'
            f'abi_header = "{pkg_abi_header}"\n\n'
            "[capabilities]\n"
            "using = []\n"
            f"forbid_raw_ffi = {'true' if pkg_forbid_raw_ffi else 'false'}\n"
            "freestanding = true\n"
            f"c_stds = [{c_stds_toml}]\n\n"
            "[targets]\n"
            'platforms = ["fermix-os", "freestanding"]\n'
            'arches = ["any"]\n'
            'abis = ["fmx-abi-1"]\n'
            'runtime = "fermix_std"\n',
        )
    return wheel_dir


def _build_valid_repo(tmp: Path) -> None:
    for rel in gov.REQUIRED_FILES:
        _write(tmp / rel, f"placeholder for {rel}\n")

    _write(
        tmp / "TOOLCHAIN.toml",
        "# Pin 40-char (SHA-1) or 64-char (SHA-256) commit SHA.\n"
        "[compiler]\n"
        'repo = "fermix-lang/fermix"\n'
        f'ref = "{VALID_SHA1}"\n'
        'bootstrap = "seed"\n',
    )
    _write_valid_wheel(tmp, "fmx_demo")
    _write(
        tmp / "README.md",
        "# fermix-wheels\n\n"
        "Pin 40-char (SHA-1) or 64-char (SHA-256) commit SHAs.\n"
        "- [fmx_demo](wheels/fmx_demo)\n"
        "- [External](https://example.com)\n"
        "```\n[ignored](nonexistent.md)\n```\n"
        "Inline `[also-ignored](missing.md)`.\n",
    )
    _write(
        tmp / "README.zh-CN.md",
        "# fermix-wheels\n\n"
        "锁定 40 位（SHA-1）或 64 位（SHA-256）提交 SHA。\n"
        "- [fmx_demo](wheels/fmx_demo)\n",
    )
    _write(
        tmp / "AGENTS.md",
        "Pin 40-char (SHA-1) or 64-char (SHA-256) commit SHAs.\n"
        "See [README](README.md).\n",
    )
    wf_content = (
        "name: CI\n"
        "permissions:\n"
        "  contents: read\n"
        "jobs:\n"
        "  test:\n"
        "    steps:\n"
        "      - uses: ./local-action\n"
        f"      - uses: actions/checkout@{VALID_SHA1}\n"
        f"      - uses: astral-sh/setup-uv@{VALID_SHA256}\n"
    )
    _write(tmp / ".github" / "workflows" / "ci.yml", wf_content)
    _write(tmp / ".github" / "workflows" / "pr-governance.yml", wf_content)
    _write(tmp / "tests" / "test_demo.py", "def test_ok() -> None:\n    assert True\n")


class TestVerifyGovernanceWheels(unittest.TestCase):
    def test_required_and_forbidden_files_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_required_and_forbidden_files(tmp), [])

            (tmp / "LICENSE-MULAN").unlink()
            _write(tmp / "TODO.md", "forbidden\n")
            errors = gov.check_required_and_forbidden_files(tmp)
            self.assertTrue(any("LICENSE-MULAN" in err for err in errors))
            self.assertTrue(any("TODO.md" in err for err in errors))

    def test_toolchain_contract_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_toolchain_contract(tmp), [])

            _write(
                tmp / "TOOLCHAIN.toml",
                "[compiler]\n"
                'repo = "fermix-lang/fermix"\n'
                f'ref = "{VALID_SHA256}"\n'
                'bootstrap = "seed"\n',
            )
            self.assertEqual(gov.check_toolchain_contract(tmp), [])

            _write(
                tmp / "TOOLCHAIN.toml",
                '[compiler]\nrepo = "fermix-lang/fermix"\nref = "main"\nbootstrap = "seed"\n',
            )
            errors = gov.check_toolchain_contract(tmp)
            self.assertTrue(errors)
            self.assertTrue(any("Invalid TOOLCHAIN.toml" in err for err in errors))

            (tmp / "TOOLCHAIN.toml").unlink()
            self.assertTrue(gov.check_toolchain_contract(tmp))

    def test_wheels_catalog_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_wheels_catalog(tmp), [])

            # Empty wheels directory
            empty_root = tmp / "empty_repo"
            (empty_root / "wheels").mkdir(parents=True)
            self.assertTrue(
                any("No wheels found" in err for err in gov.check_wheels_catalog(empty_root))
            )

            # Field mismatches + raw FFI violation
            bad_root = tmp / "bad_repo"
            wdir = _write_valid_wheel(
                bad_root,
                "fmx_bad",
                fmx_body="fn bad() using(FFI) { }\n",
                pkg_category="crypto",
                pkg_source="other.fmx",
                pkg_verifier="other.py",
                pkg_kind="asset",
                pkg_abi_header="none",
                pkg_forbid_raw_ffi=False,
                pkg_c_stds=("c99",),
            )
            _write(wdir / "other.fmx", "fn other() -> i32 { return 0; }\n")
            _write(wdir / "other.py", "print('ok')\n")
            errors = gov.check_wheels_catalog(bad_root)
            self.assertTrue(any("category mismatch" in err for err in errors))
            self.assertTrue(any("entrypoints.source mismatch" in err for err in errors))
            self.assertTrue(any("entrypoints.verifier mismatch" in err for err in errors))
            self.assertTrue(any("entrypoints.abi_header mismatch" in err for err in errors))
            self.assertTrue(any("forbid_raw_ffi mismatch" in err for err in errors))
            self.assertTrue(any("c_stds mismatch" in err for err in errors))
            self.assertTrue(any("FFI" in err for err in errors))

            # Invalid fmxpkg.toml (mismatched package.name vs directory)
            _write_valid_wheel(bad_root, "fmx_bad", pkg_name="fmx_wrong_name")
            self.assertTrue(
                any("invalid fmxpkg.toml" in err for err in gov.check_wheels_catalog(bad_root))
            )

            # Missing fmxpkg.toml and missing verifier
            (wdir / "fmxpkg.toml").unlink()
            (wdir / "verify.py").unlink()
            errors_missing = gov.check_wheels_catalog(bad_root)
            self.assertTrue(any("missing verifier" in err for err in errors_missing))
            self.assertTrue(any("missing standardized manifest" in err for err in errors_missing))

            # Missing entry file
            (wdir / "fmx_bad.fmx").unlink()
            self.assertTrue(
                any("missing entry file" in err for err in gov.check_wheels_catalog(bad_root))
            )

    def test_actions_sha_pinning_and_permissions_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_actions_sha_pinning(tmp), [])

            _write(
                tmp / ".github" / "workflows" / "ci.yml",
                "name: CI\njobs:\n  j:\n    steps:\n      - uses: actions/checkout@v6\n",
            )
            _write(
                tmp / ".github" / "workflows" / "pr-governance.yml",
                "name: PR\npermissions:\n  contents: write\njobs:\n  j:\n    steps: []\n",
            )
            errors = gov.check_actions_sha_pinning(tmp)
            self.assertTrue(any("missing explicit top-level `permissions:`" in e for e in errors))
            self.assertTrue(any("must be pinned" in e for e in errors))
            self.assertTrue(any("must be exactly `contents: read`" in e for e in errors))

            missing_wf_root = tmp / "no_wf"
            missing_wf_root.mkdir()
            missing_errs = gov.check_actions_sha_pinning(missing_wf_root)
            self.assertTrue(any("Missing .github/workflows/" in e for e in missing_errs))

    def test_test_naming_hygiene_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _write(
                tmp / "tests" / "test_good_name.py",
                "def test_good_func() -> None:\n    pass\n",
            )
            _write(
                tmp / "tests" / "__pycache__" / "BadCache.py",
                "def test_BadCache() -> None:\n    pass\n",
            )
            self.assertEqual(gov.check_test_naming_hygiene(tmp), [])

            _write(
                tmp / "tests" / "BadFile.py",
                "def test_CamelCase() -> None:\n    pass\n",
            )
            errors = gov.check_test_naming_hygiene(tmp)
            self.assertTrue(any("test file name must match snake_case" in e for e in errors))
            self.assertTrue(any("must be snake_case" in e for e in errors))

    def test_doc_ssot_invariants_positive_and_negative(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _build_valid_repo(tmp)
            self.assertEqual(gov.check_doc_ssot_invariants(tmp), [])

            _write_valid_wheel(tmp, "fmx_undocumented")
            _write(
                tmp / "README.md",
                "Pin 40-char SHA only.\n"
                "- [ghost](wheels/fmx_ghost)\n"
                "- [broken](docs/missing.md)\n",
            )
            _write(
                tmp / "README.zh-CN.md",
                "锁定 40 位 SHA。\n- [fmx_demo](wheels/fmx_demo)\n",
            )
            errors = gov.check_doc_ssot_invariants(tmp)
            self.assertTrue(any("fmx_undocumented` is not documented" in e for e in errors))
            self.assertTrue(any("fmx_ghost` does not exist" in e for e in errors))
            self.assertTrue(any("stale 40-char-only SHA wording" in e for e in errors))
            self.assertTrue(any("broken local markdown link" in e for e in errors))

    def test_pr_metadata_positive_and_negative(self) -> None:
        valid_body = (
            "<details><summary>简体中文</summary>\n\n测试说明。\n\n</details>\n\n"
            "## Summary\n\nAdd governance tests.\n\n"
            "## Verification\n\n- [x] Ran unit tests\n"
        )
        self.assertEqual(
            gov.check_pr_metadata(
                "test(governance): add unit tests",
                valid_body,
                pr_head_ref="agent/test-gov",
            ),
            [],
        )

        # Agent lane triggers: lane:agent- label, agent: label, night/ branch, [bot] author
        for kwargs in (
            {"pr_labels": "lane:agent-1"},
            {"pr_labels": ["agent:nightly"]},
            {"pr_head_ref": "night/2026-12-29"},
            {"pr_head_ref": "agent/fix-wheel"},
            {"pr_author": "fermix-factory[bot]"},
        ):
            errs = gov.check_pr_metadata("Update things", "Plain text body only.", **kwargs)
            self.assertTrue(any("Conventional Commits" in e for e in errs), kwargs)
            self.assertTrue(any("简体中文" in e for e in errs), kwargs)
            self.assertTrue(any("## Summary" in e for e in errs), kwargs)
            self.assertTrue(any("## Verification" in e for e in errs), kwargs)

        # Human lane (default): non-empty title and body pass with non-blocking advisories
        advisory_out = io.StringIO()
        with contextlib.redirect_stderr(advisory_out):
            self.assertEqual(
                gov.check_pr_metadata(
                    "Update things",
                    "Plain text body only.",
                    pr_author="human-dev",
                ),
                [],
            )
        self.assertIn("Human-lane PR governance advisory", advisory_out.getvalue())
        self.assertIn("Conventional Commits", advisory_out.getvalue())

        # Legacy ## 简体中文 fails in agent lane
        legacy_zh_body = (
            "## 简体中文\n\n说明。\n\n"
            "## Summary\n\nDone.\n\n"
            "## Verification\n\n- [x] OK\n"
        )
        legacy_errors = gov.check_pr_metadata(
            "fix: handle edge case",
            legacy_zh_body,
            pr_head_ref="agent/legacy-zh",
        )
        self.assertTrue(any("<details>" in err for err in legacy_errors))

        # Dependabot bypasses checks
        self.assertEqual(
            gov.check_pr_metadata(
                "Bump foo from 1 to 2",
                "No sections",
                pr_author="dependabot[bot]",
            ),
            [],
        )

        # human:fast-track skips body checks; agent lane still enforces Conventional Commits title
        self.assertEqual(
            gov.check_pr_metadata(
                "chore: quick fix",
                "short body",
                pr_labels="human:fast-track, ci",
            ),
            [],
        )
        self.assertTrue(
            gov.check_pr_metadata(
                "Bad title",
                "short body",
                pr_labels=["human:fast-track", "agent:fast"],
            )
        )

        # Negative cases in agent lane: bad title, missing sections, wrong order, unclosed tag
        bad_title_errs = gov.check_pr_metadata(
            "Update things", valid_body, pr_head_ref="agent/bad-title"
        )
        self.assertTrue(any("Conventional Commits" in e for e in bad_title_errs))

        wrong_order_body = (
            "## Summary\n\nEnglish first.\n\n"
            "<details><summary>简体中文</summary>\n\n中文在后。\n\n</details>\n\n"
            "## Verification\n\n- [x] Done\n"
        )
        wrong_order_errs = gov.check_pr_metadata(
            "docs: update", wrong_order_body, pr_labels="agent:doc"
        )
        self.assertTrue(any("before `## Summary`" in e for e in wrong_order_errs))

        unclosed_details_body = (
            "<details><summary>简体中文</summary>\n\n未闭合。\n\n"
            "## Summary\n\nDone.\n\n"
            "## Verification\n\n- [x] OK\n"
        )
        unclosed_errs = gov.check_pr_metadata(
            "docs: update", unclosed_details_body, pr_labels="lane:agent-doc"
        )
        self.assertTrue(any("<details>" in e for e in unclosed_errs))

    def test_pr_metadata_fail_closed_on_empty_title_and_body(self) -> None:
        valid_body = (
            "<details><summary>简体中文</summary>\n\n测试说明。\n\n</details>\n\n"
            "## Summary\n\nFail closed on empty metadata.\n\n"
            "## Verification\n\n- [x] Ran unit tests\n"
        )

        # Missing metadata (env vars absent under --pr-only) must fail closed even in human lane.
        out = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py", "--pr-only"]),
            mock.patch.dict(os.environ, {"PR_AUTHOR": "contributor"}, clear=True),
            contextlib.redirect_stderr(out),
        ):
            self.assertEqual(gov.main(), 1)
        self.assertIn("PR title must not be empty.", out.getvalue())
        self.assertIn("PR body must not be empty.", out.getvalue())

        # Empty strings must fail closed for both title and body.
        empty_errors = gov.check_pr_metadata("", "")
        self.assertIn("PR title must not be empty.", empty_errors)
        self.assertIn("PR body must not be empty.", empty_errors)

        # Whitespace-only strings must fail closed as well.
        whitespace_errors = gov.check_pr_metadata(" \t\n ", " \n\t ")
        self.assertIn("PR title must not be empty.", whitespace_errors)
        self.assertIn("PR body must not be empty.", whitespace_errors)
        self.assertIn(
            "PR body must not be empty.",
            gov.check_pr_metadata("test(governance): add unit tests", " \t\n "),
        )
        self.assertIn(
            "PR title must not be empty.",
            gov.check_pr_metadata("  ", valid_body),
        )

        # Valid metadata still passes, and existing exemptions remain intact.
        self.assertEqual(
            gov.check_pr_metadata("test(governance): add unit tests", valid_body),
            [],
        )
        self.assertEqual(
            gov.check_pr_metadata(
                "chore: fast track",
                "",
                pr_labels="human:fast-track",
            ),
            [],
        )

    def test_main_pr_only_and_workspace_gates(self) -> None:
        out = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py"]),
            contextlib.redirect_stdout(out),
        ):
            rc = gov.main()
        self.assertEqual(rc, 0)
        self.assertIn("Governance check PASSED", out.getvalue())

        valid_env = {
            "PR_TITLE": "test(governance): add unit tests",
            "PR_BODY": (
                "<details><summary>简体中文</summary>\n\n测试。\n</details>\n\n"
                "## Summary\n\nTests.\n\n## Verification\n\n- [x] Pass\n"
            ),
            "PR_AUTHOR": "contributor",
            "PR_LABELS": "",
            "PR_HEAD_REF": "agent/test-gov",
        }
        out_pr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py", "--pr-only"]),
            mock.patch.dict(os.environ, valid_env, clear=False),
            contextlib.redirect_stdout(out_pr),
        ):
            self.assertEqual(gov.main(), 0)
        self.assertIn("PR governance check PASSED", out_pr.getvalue())

        bad_agent_env = {
            "PR_TITLE": "bad title",
            "PR_BODY": "missing sections",
            "PR_AUTHOR": "contributor",
            "PR_LABELS": "lane:agent-1",
            "PR_HEAD_REF": "agent/bad",
        }
        err_pr = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py", "--pr-only"]),
            mock.patch.dict(os.environ, bad_agent_env, clear=False),
            contextlib.redirect_stderr(err_pr),
        ):
            self.assertEqual(gov.main(), 1)
        self.assertIn("Governance check FAILED", err_pr.getvalue())

        human_env = {
            "PR_TITLE": "Fix typo in docs",
            "PR_BODY": "Simple human explanation without bilingual sections.",
            "PR_AUTHOR": "contributor",
            "PR_LABELS": "",
            "PR_HEAD_REF": "docs/typo",
        }
        human_out = io.StringIO()
        human_err = io.StringIO()
        with (
            mock.patch.object(sys, "argv", ["verify_governance.py", "--pr-only"]),
            mock.patch.dict(os.environ, human_env, clear=False),
            contextlib.redirect_stdout(human_out),
            contextlib.redirect_stderr(human_err),
        ):
            self.assertEqual(gov.main(), 0)
        self.assertIn("PR governance check PASSED", human_out.getvalue())
        self.assertIn("Human-lane PR governance advisory", human_err.getvalue())


if __name__ == "__main__":
    unittest.main()
