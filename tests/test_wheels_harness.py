"""Unit tests for fermix-wheels toolchain contract, hygiene checks, and governance."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import bootstrap_compiler as bc  # noqa: E402
import verify_governance as gov  # noqa: E402
import verify_wheels as vw  # noqa: E402


def _write_fake_executable(path: Path, python_body: str) -> Path:
    """Create a cross-platform fake CLI executable backed by the active Python."""
    if os.name == "nt":
        py_script = path.with_name(f"{path.name}.py")
        py_script.write_text(python_body, encoding="utf-8")
        shim = path.with_name(f"{path.name}.cmd")
        exe = sys.executable.replace("%", "%%")
        lines = ["@echo off"]
        if not exe.isascii():
            lines.append("chcp 65001 >nul")
        lines.append(f'"{exe}" "%~dp0{py_script.name}" %*')
        shim.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-8"))
        return shim
    path.write_text(f"#!/usr/bin/env python3\n{python_body}", encoding="utf-8")
    path.chmod(0o755)
    return path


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
            "fmx_biguint",
            "fmx_dag_arena",
        }
        self.assertTrue(expected.issubset(names), f"Missing wheels: {expected - names}")

    def test_discover_userspace_packages_finds_all_seven(self) -> None:
        packages = vw.discover_userspace_packages(ROOT)
        self.assertEqual(
            {p.name for p in packages},
            {
                "fmx_os_base64",
                "fmx_os_crc32",
                "fmx_os_grep",
                "fmx_os_hexdump",
                "fmx_os_sha256sum",
                "fmx_os_tar",
                "fmx_os_wc",
            },
        )
        for pkg in packages:
            self.assertEqual(pkg.c_stds, ("c89", "c99", "c23"))
            self.assertTrue(pkg.forbid_raw_ffi)
            self.assertTrue(pkg.entry.is_file())

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_dir = root / "userspace" / "fmx_os_bad"
            bad_dir.mkdir(parents=True)
            (bad_dir / "fmxpkg.toml").write_text(
                '[package]\nname = "fmx_os_bad"\nkind = "library"\n'
                '[entrypoints]\nsource = "bad.fmx"\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                vw.discover_userspace_packages(root)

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

    def test_pr_metadata_requires_collapsed_zh_details_block(self) -> None:
        plain_body = (
            "## 简体中文\n\n新增轮子\n\n## Summary\n\nAdd wheel.\n\n"
            "## Verification\n\n- [x] ok\n"
        )
        plain_errors = gov.check_pr_metadata("feat(wheel): add fmx_crc32", plain_body)
        self.assertTrue(any("<details>" in err for err in plain_errors))

        collapsed_body = (
            "<details>\n<summary>简体中文</summary>\n\n摘要\n</details>\n\n"
            "## Summary\n\nAdd wheel.\n\n## Verification\n\n- [x] ok\n"
        )
        self.assertEqual(
            gov.check_pr_metadata("feat(wheel): add fmx_crc32", collapsed_body), []
        )

        missing_zh = "## Summary\n\nAdd wheel.\n\n## Verification\n\n- [x] ok\n"
        errors = gov.check_pr_metadata("feat(wheel): add fmx_crc32", missing_zh)
        self.assertTrue(any("简体中文" in err for err in errors))

        fast_track = gov.check_pr_metadata(
            "feat(wheel): add fmx_crc32",
            missing_zh,
            pr_labels="agent:ready,human:fast-track",
        )
        self.assertEqual(fast_track, [])

    def test_test_naming_hygiene_rejects_bad_names(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            tests_dir = root / "tests"
            tests_dir.mkdir()
            (tests_dir / "test_good_name.py").write_text(
                "def test_good_case() -> None:\n    pass\n", encoding="utf-8"
            )
            self.assertEqual(gov.check_test_naming_hygiene(root), [])
            (tests_dir / "test-BadName.py").write_text(
                "def test_BadCase() -> None:\n    pass\n", encoding="utf-8"
            )
            errors = gov.check_test_naming_hygiene(root)
            self.assertTrue(any("test-BadName.py" in err for err in errors))
            self.assertTrue(any("test_BadCase" in err for err in errors))

    def test_rustc_version_detection_and_bindgen_gating(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_rustc = _write_fake_executable(
                root / "fake-rustc",
                "print('rustc 1.81.9 (deadbeef)')\n",
            )
            self.assertEqual(vw.detect_rustc_version(str(fake_rustc)), (1, 81, 9))

            wheel = vw.WheelManifest(
                name="fmx_demo",
                category="test",
                entry=root / "fmx_demo.fmx",
                verifier=root / "verify.py",
                forbid_raw_ffi=True,
                directory=root,
                bindgen_rust=True,
            )
            tc = bc.BootstrappedToolchain(
                fermix1=root / "fermix1",
                runtime_dir=root / "runtime",
                cc=["cc"],
                source_label="test",
            )
            self.assertEqual(
                vw.verify_bindgen_rust_metadata(wheel, tc, rustc=str(fake_rustc)),
                "skipped (rustc 1.81.9 < 1.82)",
            )

            fake_rustc = _write_fake_executable(
                root / "fake-rustc",
                "import sys\n"
                "from pathlib import Path\n"
                "if '--version' in sys.argv:\n"
                "    print('rustc 1.92.0 (test)')\n"
                "    raise SystemExit(0)\n"
                "out = sys.argv[sys.argv.index('-o') + 1]\n"
                "assert '--crate-type' in sys.argv and '--emit=metadata' in sys.argv\n"
                "Path(out).write_bytes(b'rmeta')\n",
            )
            fake_fermix = _write_fake_executable(
                root / "fermix1",
                "import sys\n"
                "from pathlib import Path\n"
                "out = sys.argv[sys.argv.index('-o') + 1]\n"
                "Path(out).write_text('pub fn demo() {}\\n', encoding='utf-8')\n",
            )
            (wheel.entry).write_text("module fmx_demo;\n", encoding="utf-8")
            tc2 = bc.BootstrappedToolchain(
                fermix1=fake_fermix,
                runtime_dir=root / "runtime",
                cc=["cc"],
                source_label="test",
            )
            self.assertEqual(
                vw.verify_bindgen_rust_metadata(wheel, tc2, rustc=str(fake_rustc)),
                "PASS",
            )

    def test_bootstrap_download_is_atomic_and_rejects_empty(self) -> None:
        from unittest import mock

        class FakeResponse:
            def __init__(self, payload: bytes) -> None:
                self._payload = payload

            def read(self) -> bytes:
                return self._payload

            def __enter__(self) -> FakeResponse:
                return self

            def __exit__(self, *exc: object) -> None:
                return None

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "seed.c"
            with mock.patch(
                "bootstrap_compiler.urllib.request.urlopen",
                return_value=FakeResponse(b"int main(void){return 0;}\n"),
            ):
                bc._download_raw("o/r", "a" * 40, "seed.c", dest)
            self.assertEqual(dest.read_bytes(), b"int main(void){return 0;}\n")
            self.assertEqual(list(Path(td).glob("*.tmp")), [])
            self.assertEqual(list(Path(td).glob(".*.tmp")), [])

            dest2 = Path(td) / "empty.c"
            with (
                mock.patch(
                    "bootstrap_compiler.urllib.request.urlopen",
                    return_value=FakeResponse(b""),
                ),
                self.assertRaises(RuntimeError),
            ):
                bc._download_raw("o/r", "a" * 40, "empty.c", dest2)
            self.assertFalse(dest2.exists())
            self.assertEqual(list(Path(td).glob(".*.tmp")), [])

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



    def test_download_raw_retries_transient_503_and_succeeds(self) -> None:
        calls = 0

        class _FakeResp:
            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def read(self) -> bytes:
                return b"fermix-seed"

        def fake_urlopen(_req: object, timeout: int = 30) -> _FakeResp:
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise urllib.error.HTTPError(
                    "https://raw.githubusercontent.com/test",
                    503,
                    "Backend.max_conn reached",
                    hdrs=None,  # type: ignore[arg-type]
                    fp=None,
                )
            return _FakeResp()

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "fermix1.c"
            with (
                mock.patch("bootstrap_compiler.urllib.request.urlopen", side_effect=fake_urlopen),
                mock.patch("bootstrap_compiler.time.sleep") as mock_sleep,
            ):
                bc._download_raw("fermix-lang/fermix", "a" * 40, "bootstrap/seed/fermix1.c", dest)
            self.assertEqual(dest.read_bytes(), b"fermix-seed")
            self.assertEqual(calls, 3)
            self.assertEqual(
                [c.args[0] for c in mock_sleep.call_args_list],
                [1.0, 2.0],
            )

    def test_download_raw_does_not_retry_404(self) -> None:
        def fake_urlopen(_req: object, timeout: int = 30) -> object:
            raise urllib.error.HTTPError(
                "https://raw.githubusercontent.com/test",
                404,
                "Not Found",
                hdrs=None,  # type: ignore[arg-type]
                fp=None,
            )

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "missing.c"
            with (
                mock.patch("bootstrap_compiler.urllib.request.urlopen", side_effect=fake_urlopen),
                mock.patch("bootstrap_compiler.time.sleep") as mock_sleep,
                self.assertRaises(urllib.error.HTTPError) as ctx,
            ):
                bc._download_raw("fermix-lang/fermix", "a" * 40, "missing.c", dest)
            self.assertEqual(ctx.exception.code, 404)
            mock_sleep.assert_not_called()


if __name__ == "__main__":
    unittest.main()
