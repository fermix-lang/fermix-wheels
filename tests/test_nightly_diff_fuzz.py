"""Unit tests for nightly differential fuzzing harness, workflow, and canary tiers."""

from __future__ import annotations

import random
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import nightly_diff_fuzz as nfuzz  # noqa: E402
import verify_governance as gov  # noqa: E402
import verify_wheels as vw  # noqa: E402

WORKFLOW_PATH = ROOT / ".github" / "workflows" / "nightly-diff-fuzz.yml"


def _load_yaml(path: Path) -> Any:
    import yaml  # type: ignore[import-untyped]

    return yaml.safe_load(path.read_text(encoding="utf-8"))


class TestNightlyDiffFuzz(unittest.TestCase):
    def test_mutators_are_deterministic_and_handle_edge_inputs(self) -> None:
        seeds = [b"", b"\x00", b"olean\x04", bytes(range(128))]
        for seed in seeds:
            for kind in nfuzz.MUTATION_KINDS:
                r1 = random.Random(42)
                r2 = random.Random(42)
                out1 = nfuzz.mutate_bytes(seed, r1, kind=kind)
                out2 = nfuzz.mutate_bytes(seed, r2, kind=kind)
                self.assertEqual(out1, out2, f"non-deterministic {kind} on len={len(seed)}")
                self.assertEqual(out1[0], kind)
                self.assertIsInstance(out1[1], bytes)

        rng_a = random.Random(101)
        rng_b = random.Random(202)
        seq_a = [c.payload for c in nfuzz.generate_cases([bytes(range(64))], 16, rng_a)]
        seq_b = [c.payload for c in nfuzz.generate_cases([bytes(range(64))], 16, rng_b)]
        self.assertNotEqual(seq_a, seq_b)

    def test_batch_codec_round_trip_and_rejects_malformed(self) -> None:
        items = [b"", b"abc", bytes(range(256))]
        blob = nfuzz.encode_batch(items)
        self.assertEqual(nfuzz.decode_batch(blob), items)
        with self.assertRaises(ValueError):
            nfuzz.decode_batch(b"\x01\x00")
        with self.assertRaises(ValueError):
            nfuzz.decode_batch(blob[:-1])
        with self.assertRaises(ValueError):
            nfuzz.decode_batch(blob + b"\x00")

    def test_target_seeds_and_oracles_are_valid(self) -> None:
        for target in nfuzz.DEFAULT_TARGETS:
            seeds = nfuzz.build_target_seeds(target, ROOT)
            self.assertTrue(seeds, f"empty seeds for {target}")
            if target == "fmx_lean4_kernel":
                self.assertTrue(any(s.startswith(b"olean") for s in seeds))
            elif target == "fmx_deflate":
                for s in seeds:
                    ok, out = nfuzz.oracle_deflate_zlib(s)
                    self.assertTrue(ok)
                    self.assertIsNotNone(out)
            elif target == "fmx_png":
                for s in seeds:
                    ok, reason = nfuzz.oracle_png_container(s)
                    self.assertTrue(ok, reason)
            elif target == "fmx_wasm_interp":
                for s in seeds:
                    self.assertTrue(s.startswith(b"\x00asm\x01\x00\x00\x00"))
            elif target == "fmx_rv32i_vm":
                for s in seeds:
                    self.assertEqual(len(s) % 4, 0)
                    self.assertLessEqual(len(s), nfuzz.MAX_RV32_BYTES)

        bad_ok, bad_reason = nfuzz.oracle_png_container(b"not-a-png")
        self.assertFalse(bad_ok)
        self.assertEqual(bad_reason, "bad-sig")

    def test_classify_lean_diff_covers_bidirectional_outcomes(self) -> None:
        self.assertEqual(
            nfuzz.classify_lean_diff(is_seed=True, kernel_ok=True, lean_ok=True), "agree"
        )
        self.assertEqual(
            nfuzz.classify_lean_diff(is_seed=False, kernel_ok=False, lean_ok=False), "agree"
        )
        self.assertEqual(
            nfuzz.classify_lean_diff(is_seed=False, kernel_ok=True, lean_ok=False), "false_accept"
        )
        self.assertEqual(
            nfuzz.classify_lean_diff(is_seed=True, kernel_ok=False, lean_ok=True),
            "seed_false_reject",
        )
        self.assertEqual(
            nfuzz.classify_lean_diff(is_seed=False, kernel_ok=False, lean_ok=True),
            "stricter_reject",
        )

    def test_dry_run_corpus_succeeds(self) -> None:
        reports = nfuzz.run_dry_corpus(list(nfuzz.DEFAULT_TARGETS), seed=123, iters=10)
        self.assertEqual(len(reports), len(nfuzz.DEFAULT_TARGETS))
        for rep in reports:
            self.assertEqual(rep.crashes, 0)
            self.assertEqual(rep.mismatches, 0)
            self.assertGreater(rep.total_cases, rep.seeds_count)

    def test_canary_manifest_is_valid_and_selects_subsets(self) -> None:
        names = vw.load_canary_wheel_names()
        self.assertGreaterEqual(len(names), 8)
        self.assertLessEqual(len(names), 10)
        self.assertEqual(len(names), len(set(names)))

        all_wheels = vw.discover_wheels(ROOT)
        all_userspace = vw.discover_userspace_packages(ROOT)
        self.assertGreaterEqual(len(all_wheels), 62)
        self.assertGreaterEqual(len(all_userspace), 7)

        full_w, full_u = vw.select_packages_by_tier(all_wheels, all_userspace, tier="full")
        self.assertEqual(len(full_w), len(all_wheels))
        self.assertEqual(len(full_u), len(all_userspace))

        canary_w, canary_u = vw.select_packages_by_tier(all_wheels, all_userspace, tier="canary")
        self.assertEqual({w.name for w in canary_w}, set(names))
        self.assertEqual(canary_u, [])

        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "canary.toml"
            bad.write_text('[[wheel]]\nname = "fmx_does_not_exist"\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                vw.select_packages_by_tier(
                    all_wheels, all_userspace, tier="canary", canary_path=bad
                )
        with self.assertRaises(ValueError):
            vw.select_packages_by_tier(all_wheels, all_userspace, tier="bogus")

    def test_nightly_workflow_governance_and_yaml(self) -> None:
        self.assertTrue(WORKFLOW_PATH.is_file())
        self.assertEqual(gov.check_actions_sha_pinning(ROOT), [])
        try:
            doc = _load_yaml(WORKFLOW_PATH)
        except ModuleNotFoundError:
            self.skipTest("PyYAML not installed in current Python environment")

        triggers = doc.get(True, doc.get("on", {}))
        self.assertIn("schedule", triggers)
        self.assertIn("workflow_dispatch", triggers)
        self.assertEqual(doc["permissions"], {"contents": "read"})
        self.assertIn("differential-fuzz", doc["jobs"])


if __name__ == "__main__":
    unittest.main()
