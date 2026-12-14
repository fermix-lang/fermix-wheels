"""Unit tests for fermix-wheels toolchain contract, hygiene checks, and governance."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import bootstrap_compiler as bc  # noqa: E402
import verify_governance as gov  # noqa: E402
import verify_wheels as vw  # noqa: E402


class WheelsHarnessTests(unittest.TestCase):
    def test_toolchain_contract_pins_40_char_sha(self) -> None:
        contract = bc.load_toolchain_contract(ROOT / "TOOLCHAIN.toml")
        self.assertEqual(contract.repo, "fermix-lang/fermix")
        self.assertIn(len(contract.ref), (40, 64))
        self.assertEqual(contract.bootstrap, "seed")

    def test_discover_wheels_finds_all_registered_wheels(self) -> None:
        wheels = vw.discover_wheels(ROOT)
        names = {w.name for w in wheels}
        expected = {
            "fmx_crc32",
            "fmx_spsc",
            "fmx_elf64",
            "fmx_utf8",
            "fmx_base64",
            "fmx_sha256",
            "fmx_lz4",
            "fmx_resp",
            "fmx_http1",
            "fmx_varint_ring",
            "fmx_can",
            "fmx_chacha20_poly1305",
            "fmx_kv_handle",
        }
        self.assertTrue(expected.issubset(names), f"Missing wheels: {expected - names}")

    def test_pure_fermix_hygiene_rejects_raw_ffi(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.fmx"
            bad.write_text(
                "module bad;\n"
                "// raw(FFI) in comment is ignored\n"
                "fn f() using(FFI) { raw(FFI) {} }\n",
                encoding="utf-8",
            )
            errors = vw.check_pure_fermix_hygiene(bad)
            self.assertEqual(len(errors), 2)

    def test_governance_gates_pass_on_repo(self) -> None:
        self.assertEqual(gov.check_required_and_forbidden_files(ROOT), [])
        self.assertEqual(gov.check_toolchain_contract(ROOT), [])
        self.assertEqual(gov.check_wheels_catalog(ROOT), [])
        self.assertEqual(gov.check_actions_sha_pinning(ROOT), [])
        self.assertEqual(gov.check_doc_ssot_invariants(ROOT), [])

    def test_pr_metadata_enforces_plain_zh_heading(self) -> None:
        ok_body = (
            "## 简体中文\n\n新增轮子\n\n## Summary\n\nAdd wheel.\n\n"
            "## Verification\n\n- [x] ok\n"
        )
        self.assertEqual(gov.check_pr_metadata("feat(wheel): add fmx_crc32", ok_body), [])

        bad_body = (
            "<details open>\n<summary>简体中文</summary>\n\n摘要\n</details>\n\n"
            "## Summary\n\nAdd wheel.\n\n## Verification\n\n- [x] ok\n"
        )
        errors = gov.check_pr_metadata("feat(wheel): add fmx_crc32", bad_body)
        self.assertTrue(any("<details>" in err for err in errors))

    def test_toolchain_contract_accepts_sha1_and_sha256_and_rejects_invalid(self) -> None:
        sha1 = "a" * 40
        sha256 = "0123456789abcdef" * 4
        self.assertIs(bc.SHA40_RE, bc.COMMIT_SHA_RE)
        with tempfile.TemporaryDirectory() as td:
            for valid_ref in (sha1, sha256):
                toml_path = Path(td) / "TOOLCHAIN.toml"
                toml_path.write_text(
                    f'[compiler]\nrepo = "fermix-lang/fermix"\nref = "{valid_ref}"\n'
                    'bootstrap = "seed"\n',
                    encoding="utf-8",
                )
                contract = bc.load_toolchain_contract(toml_path)
                self.assertEqual(contract.ref, valid_ref)

            for bad_ref in (
                "a" * 7,
                "a" * 39,
                "a" * 41,
                "a" * 63,
                "a" * 65,
                "A" * 40,
                "A" * 64,
                "g" * 40,
                "g" * 64,
                "main",
            ):
                toml_path = Path(td) / "TOOLCHAIN.toml"
                toml_path.write_text(
                    f'[compiler]\nrepo = "fermix-lang/fermix"\nref = "{bad_ref}"\n'
                    'bootstrap = "seed"\n',
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError, msg=f"expected rejection for {bad_ref}"):
                    bc.load_toolchain_contract(toml_path)

    def test_actions_sha_pinning_accepts_sha1_and_sha256_and_rejects_invalid(self) -> None:
        sha1 = "a" * 40
        sha256 = "0123456789abcdef" * 4
        self.assertIsNotNone(gov.SHA_PIN_RE.match(f"actions/checkout@{sha1}"))
        self.assertIsNotNone(gov.SHA_PIN_RE.match(f"actions/checkout@{sha256}"))
        for bad in (
            "actions/checkout@v7",
            f"actions/checkout@{'a' * 7}",
            f"actions/checkout@{'a' * 39}",
            f"actions/checkout@{'a' * 41}",
            f"actions/checkout@{'a' * 63}",
            f"actions/checkout@{'a' * 65}",
            f"actions/checkout@{'g' * 64}",
        ):
            self.assertIsNone(gov.SHA_PIN_RE.match(bad), f"expected rejection for {bad}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            wf_dir = root / ".github" / "workflows"
            wf_dir.mkdir(parents=True)
            (wf_dir / "ci.yml").write_text(
                "permissions:\n"
                "  contents: read\n"
                "jobs:\n"
                "  t:\n"
                "    steps:\n"
                f"      - uses: actions/checkout@{sha1}\n"
                f"      - uses: astral-sh/setup-uv@{sha256}\n",
                encoding="utf-8",
            )
            self.assertEqual(gov.check_actions_sha_pinning(root), [])


    def test_doc_ssot_invariants_catches_wheel_and_link_drift(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "wheels" / "fmx_demo").mkdir(parents=True)
            (root / "TOOLCHAIN.toml").write_text(
                "# pin a 40-char commit SHA\n", encoding="utf-8"
            )
            (root / "README.md").write_text(
                "[ghost](wheels/fmx_ghost/)\n[broken](missing.md)\n", encoding="utf-8"
            )
            (root / "README.zh-CN.md").write_text("锁定 40 位 SHA\n", encoding="utf-8")
            (root / "AGENTS.md").write_text("40-char SHA\n", encoding="utf-8")

            errors = gov.check_doc_ssot_invariants(root)
            self.assertTrue(any("wheels/fmx_demo" in e and "README.md" in e for e in errors))
            self.assertTrue(any("wheels/fmx_ghost" in e and "README.md" in e for e in errors))
            self.assertTrue(any("TOOLCHAIN.toml" in e for e in errors))
            self.assertTrue(any("README.zh-CN.md" in e for e in errors))
            self.assertTrue(any("AGENTS.md" in e for e in errors))
            self.assertTrue(any("broken local markdown link" in e for e in errors))


if __name__ == "__main__":
    unittest.main()
