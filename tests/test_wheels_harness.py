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
        self.assertEqual(len(contract.ref), 40)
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


if __name__ == "__main__":
    unittest.main()
