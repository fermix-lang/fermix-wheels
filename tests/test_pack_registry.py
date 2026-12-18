"""Unit and integration tests for FMXPKG1 deterministic packing, manifest.json, and SHA256SUMS."""

from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import pack_registry as pr  # noqa: E402


class FmxPkgBinaryFormatTests(unittest.TestCase):
    def test_ieee_crc32_matches_fmx_crc32_standard_vector(self) -> None:
        self.assertEqual(pr.ieee_crc32(b""), 0x00000000)
        self.assertEqual(pr.ieee_crc32(b"123456789"), 0xCBF43926)
        self.assertEqual(
            pr.ieee_crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414FA339,
        )

    def test_fmxpkg1_header_alignment_sorted_toc_and_binary_search(self) -> None:
        files = [
            ("z_last.txt", b"hello"),
            ("a_first.bin", b"\x01\x02\x03"),
            ("m_mid/sub.fmx", b"module m_mid;\n"),
        ]
        image = pr.build_fmxpkg_bytes(files)

        # Header layout: 8B magic "FMXPKG1\0" + version + flags + total_size + entry_count + crc32
        magic, version, flags, total_size, entry_count, stored_crc = (
            pr.FMXPKG_HEADER_STRUCT.unpack_from(image, 0)
        )
        self.assertEqual(magic, b"FMXPKG1\x00")
        self.assertEqual(version, 1)
        self.assertEqual(flags, 0)
        self.assertEqual(total_size, len(image))
        self.assertEqual(total_size % 8, 0)
        self.assertEqual(entry_count, 3)

        header, entries = pr.parse_fmxpkg_bytes(image)
        self.assertEqual(header.crc32, stored_crc)
        self.assertEqual([e.path for e in entries], ["a_first.bin", "m_mid/sub.fmx", "z_last.txt"])
        for entry in entries:
            self.assertEqual(entry.data_offset % 8, 0)

        # O(log N) binary search lookup
        self.assertEqual(pr.lookup_fmxpkg_entry(image, "a_first.bin"), b"\x01\x02\x03")
        self.assertEqual(pr.lookup_fmxpkg_entry(image, "m_mid/sub.fmx"), b"module m_mid;\n")
        self.assertEqual(pr.lookup_fmxpkg_entry(image, "z_last.txt"), b"hello")
        self.assertIsNone(pr.lookup_fmxpkg_entry(image, "nonexistent.fmx"))

    def test_fmxpkg1_detects_single_bit_corruption(self) -> None:
        image = bytearray(pr.build_fmxpkg_bytes([("a.txt", b"payload")]))
        image[-1] ^= 0x01
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(image))

    def test_fmxpkg1_rejects_bad_magic_and_unaligned_offset(self) -> None:
        image = bytearray(pr.build_fmxpkg_bytes([("a.txt", b"payload")]))
        bad_magic = bytearray(image)
        bad_magic[0:4] = b"NOPE"
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(bad_magic))

        # Corrupt data_offset to be unaligned and recompute archive CRC to isolate alignment check
        unaligned = bytearray(image)
        name_off, name_len, data_off, data_size, data_crc, entry_flags = (
            pr.FMXPKG_TOC_STRUCT.unpack_from(unaligned, 32)
        )
        pr.FMXPKG_TOC_STRUCT.pack_into(
            unaligned, 32, name_off, name_len, data_off + 1, data_size - 1, data_crc, entry_flags
        )
        struct.pack_into("<I", unaligned, 28, 0)
        struct.pack_into("<I", unaligned, 28, pr.ieee_crc32(bytes(unaligned)))
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(unaligned))


    def test_fmxpkg1_rejects_nonzero_flags_and_reserved_entry_flags(self) -> None:
        image = pr.build_fmxpkg_bytes([("a.txt", b"payload")])
        header = bytearray(image)
        struct.pack_into("<I", header, 12, 1)
        struct.pack_into("<I", header, 28, 0)
        struct.pack_into("<I", header, 28, pr.ieee_crc32(bytes(header)))
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(header))

        entry_flags = bytearray(image)
        name_off, name_len, data_off, data_size, data_crc, _ = pr.FMXPKG_TOC_STRUCT.unpack_from(
            entry_flags, 32
        )
        pr.FMXPKG_TOC_STRUCT.pack_into(
            entry_flags, 32, name_off, name_len, data_off, data_size, data_crc, 1
        )
        struct.pack_into("<I", entry_flags, 28, 0)
        struct.pack_into("<I", entry_flags, 28, pr.ieee_crc32(bytes(entry_flags)))
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(entry_flags))

    def test_fmxpkg1_rejects_overlapping_payloads_and_path_traversal(self) -> None:
        with self.assertRaises(ValueError):
            pr.build_fmxpkg_bytes([("../escape.fmx", b"x")])
        with self.assertRaises(ValueError):
            pr.build_fmxpkg_bytes([("/abs.fmx", b"x")])
        with self.assertRaises(ValueError):
            pr.build_fmxpkg_bytes([("dir\\file.fmx", b"x")])
        with self.assertRaises(ValueError):
            pr.build_fmxpkg_bytes([("dup.fmx", b"x"), ("dup.fmx", b"y")])

        # Two identical payloads: repoint the second payload onto the first to isolate overlap check
        image = bytearray(pr.build_fmxpkg_bytes([("a.txt", b"same"), ("b.txt", b"same")]))
        a_fields = pr.FMXPKG_TOC_STRUCT.unpack_from(image, 32)
        a_data_off = a_fields[2]
        b_fields = list(pr.FMXPKG_TOC_STRUCT.unpack_from(image, 64))
        b_fields[2] = a_data_off
        pr.FMXPKG_TOC_STRUCT.pack_into(image, 64, *b_fields)
        struct.pack_into("<I", image, 28, 0)
        struct.pack_into("<I", image, 28, pr.ieee_crc32(bytes(image)))
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(image))


class FmxPkgManifestAndPackerTests(unittest.TestCase):
    def test_all_repo_wheels_have_valid_fmxpkg_manifests(self) -> None:
        pkgs = pr.discover_fmxpkgs(ROOT)
        names = {p.name for p in pkgs}
        self.assertIn("fmx_crc32", names)
        self.assertIn("fmx_baremetal_sync", names)
        self.assertIn("fmx_asset_codec", names)
        self.assertIn("fmx_str_fmt", names)
        self.assertIn("fmx_arena_pool", names)
        self.assertIn("fmx_hashmap", names)
        self.assertIn("fmx_dag_arena", names)
        self.assertIn("fmx_ini_toml", names)
        self.assertIn("fmx_net_pkt", names)
        self.assertIn("fmx_time", names)
        self.assertIn("fmx_cli_args", names)
        self.assertIn("fmx_sort", names)
        self.assertIn("fmx_path", names)
        self.assertIn("fmx_csv", names)
        self.assertIn("fmx_lz4_block", names)
        self.assertIn("fmx_xxhash", names)
        self.assertIn("fmx_bitset", names)
        self.assertIn("fmx_url", names)
        self.assertIn("fmx_dsp_filter", names)
        self.assertIn("fmx_axi_stream", names)
        self.assertIn("fmx_pid_fixed", names)
        self.assertIn("fmx_biguint", names)
        sync_pkg = next(p for p in pkgs if p.name == "fmx_baremetal_sync")
        self.assertEqual(sync_pkg.using, ("Asm", "Mem"))
        self.assertTrue(sync_pkg.forbid_raw_ffi)
        asset_pkg = next(p for p in pkgs if p.name == "fmx_asset_codec")
        self.assertEqual(asset_pkg.kind, "asset")
        self.assertEqual(asset_pkg.using, ())
        self.assertTrue(asset_pkg.forbid_raw_ffi)

    def test_manifest_validation_rejects_bad_capabilities_and_semver(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "fmx_demo"
            pkg_dir.mkdir()
            (pkg_dir / "fmx_demo.fmx").write_text("module fmx_demo;\n", encoding="utf-8")
            (pkg_dir / "verify.py").write_text("pass\n", encoding="utf-8")

            bad_ffi = pkg_dir / "fmxpkg.toml"
            bad_ffi.write_text(
                '[package]\nformat = "FMXPKG/1"\nname = "fmx_demo"\nversion = "0.1.0"\n'
                'kind = "library"\ncategory = "test"\nlicense = "Apache-2.0"\n'
                'description = "demo"\n[entrypoints]\nsource = "fmx_demo.fmx"\n'
                'verifier = "verify.py"\nabi_header = "export-h"\n'
                '[capabilities]\nusing = ["FFI"]\nforbid_raw_ffi = true\n'
                'freestanding = true\nc_stds = ["c23"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pr.load_fmxpkg_manifest(bad_ffi)

            bad_ver = pkg_dir / "fmxpkg.toml"
            bad_ver.write_text(
                '[package]\nformat = "FMXPKG/1"\nname = "fmx_demo"\nversion = "v1"\n'
                'kind = "library"\ncategory = "test"\nlicense = "Apache-2.0"\n'
                'description = "demo"\n[entrypoints]\nsource = "fmx_demo.fmx"\n'
                'verifier = "verify.py"\nabi_header = "export-h"\n'
                '[capabilities]\nusing = []\nforbid_raw_ffi = true\n'
                'freestanding = true\nc_stds = ["c23"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pr.load_fmxpkg_manifest(bad_ver)

    def test_manifest_validation_rejects_bad_c_stds_bools_and_paths(self) -> None:
        base = (
            '[package]\nformat = "FMXPKG/1"\nname = "fmx_demo"\nversion = "0.1.0"\n'
            'kind = "library"\ncategory = "test"\nlicense = "Apache-2.0"\n'
            'description = "demo"\n[entrypoints]\n'
        )
        caps_ok = (
            '[capabilities]\nusing = []\nforbid_raw_ffi = true\n'
            'freestanding = true\nc_stds = ["c89", "c99", "c23"]\n'
        )
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "fmx_demo"
            pkg_dir.mkdir()
            (pkg_dir / "fmx_demo.fmx").write_text("module fmx_demo;\n", encoding="utf-8")
            (pkg_dir / "verify.py").write_text("pass\n", encoding="utf-8")
            manifest = pkg_dir / "fmxpkg.toml"

            manifest.write_text(
                base
                + 'source = "../fmx_demo.fmx"\nverifier = "verify.py"\nabi_header = "export-h"\n'
                + caps_ok,
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pr.load_fmxpkg_manifest(manifest)

            manifest.write_text(
                base.replace('"fmx_demo"', '"Bad-Name"')
                + 'source = "fmx_demo.fmx"\nverifier = "verify.py"\nabi_header = "export-h"\n'
                + caps_ok,
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pr.load_fmxpkg_manifest(manifest)

            manifest.write_text(
                base
                + 'source = "fmx_demo.fmx"\nverifier = "verify.py"\nabi_header = "export-h"\n'
                + '[capabilities]\nusing = []\nforbid_raw_ffi = "yes"\nfreestanding = true\n'
                + 'c_stds = ["c23"]\n',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                pr.load_fmxpkg_manifest(manifest)

            for bad_caps in (
                '[capabilities]\nusing = ["Mem", "Asm"]\nforbid_raw_ffi = true\n'
                'freestanding = true\nc_stds = ["c89", "c99", "c23"]\n',
                '[capabilities]\nusing = []\nforbid_raw_ffi = true\n'
                'freestanding = true\nc_stds = ["c99", "c89"]\n',
                '[capabilities]\nusing = []\nforbid_raw_ffi = true\n'
                'freestanding = true\nc_stds = ["c89", "c89"]\n',
                '[capabilities]\nusing = []\nforbid_raw_ffi = true\n'
                'freestanding = true\nc_stds = ["c11"]\n',
                '[capabilities]\nusing = ["Bogus"]\nforbid_raw_ffi = true\n'
                'freestanding = true\nc_stds = ["c23"]\n',
            ):
                manifest.write_text(
                    base
                    + 'source = "fmx_demo.fmx"\nverifier = "verify.py"\n'
                    + 'abi_header = "export-h"\n'
                    + bad_caps,
                    encoding="utf-8",
                )
                with self.assertRaises(ValueError):
                    pr.load_fmxpkg_manifest(manifest)

    def test_verify_dist_rejects_checksum_index_and_digest_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td)
            pr.pack_registry(root=ROOT, out_dir=dist, wheel_filter="fmx_crc32")
            self.assertEqual(pr.verify_dist(dist), [])

            manifest_path = dist / "manifest.json"
            sums_path = dist / "SHA256SUMS"
            original_manifest = manifest_path.read_bytes()
            original_sums = sums_path.read_bytes()

            def reset() -> None:
                manifest_path.write_bytes(original_manifest)
                sums_path.write_bytes(original_sums)

            def update_manifest_sum(raw: bytes) -> None:
                lines = sums_path.read_text(encoding="utf-8").splitlines()
                out: list[str] = []
                for line in lines:
                    _digest, rel = line.split("  ", 1)
                    if rel == "manifest.json":
                        out.append(f"{pr.sha256_bytes(raw)}  manifest.json")
                    else:
                        out.append(line)
                sums_path.write_text("\n".join(out) + "\n", encoding="utf-8")

            lines = original_sums.decode("utf-8").splitlines(keepends=True)
            sums_path.write_text("".join([*lines, lines[-1]]), encoding="utf-8")
            self.assertTrue(any("duplicate checksum entry" in e for e in pr.verify_dist(dist)))
            reset()

            upper = lines[0]
            sums_path.write_text(
                "".join([upper[:64].upper() + upper[64:], *lines[1:]]), encoding="utf-8"
            )
            self.assertTrue(any("invalid SHA-256 hex digest" in e for e in pr.verify_dist(dist)))
            reset()

            sums_path.write_text("".join(reversed(lines)), encoding="utf-8")
            self.assertTrue(any("not sorted deterministically" in e for e in pr.verify_dist(dist)))
            reset()

            sums_path.write_text(
                original_sums.decode("utf-8") + f"{'0' * 64}  ../escape\n", encoding="utf-8"
            )
            self.assertTrue(any("'..' component" in e for e in pr.verify_dist(dist)))
            reset()

            extra = dist / "packages" / "extra.fmxpkg"
            extra.write_bytes(b"extra")
            self.assertTrue(any("does not cover file" in e for e in pr.verify_dist(dist)))
            extra.unlink()

            manifest_obj = json.loads(original_manifest.decode("utf-8"))
            compact = json.dumps(manifest_obj, separators=(",", ":")).encode("utf-8")
            manifest_path.write_bytes(compact)
            update_manifest_sum(compact)
            self.assertTrue(
                any("canonical deterministic JSON" in e for e in pr.verify_dist(dist))
            )
            reset()

            manifest_obj["packages"][0]["capabilities"]["using"] = ["Mem", "Asm"]
            bad_caps = (
                json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            manifest_path.write_bytes(bad_caps)
            update_manifest_sum(bad_caps)
            self.assertTrue(any("sorted and deduplicated" in e for e in pr.verify_dist(dist)))
            reset()

            manifest_obj = json.loads(original_manifest.decode("utf-8"))
            manifest_obj["packages"][0]["files"][0]["sha256"] = "0" * 64
            bad_file_sha = (
                json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n"
            ).encode("utf-8")
            manifest_path.write_bytes(bad_file_sha)
            update_manifest_sum(bad_file_sha)
            self.assertTrue(any("SHA-256 mismatch" in e for e in pr.verify_dist(dist)))
            reset()
            self.assertEqual(pr.verify_dist(dist), [])

    def test_pack_registry_is_byte_for_byte_deterministic_and_verifiable(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="fmx_dist_a_") as td_a,
            tempfile.TemporaryDirectory(prefix="fmx_dist_b_") as td_b,
        ):
            dist_a = Path(td_a)
            dist_b = Path(td_b)

            manifest_a = pr.pack_registry(root=ROOT, out_dir=dist_a)
            manifest_b = pr.pack_registry(root=ROOT, out_dir=dist_b)

            self.assertEqual(manifest_a, manifest_b)
            self.assertGreaterEqual(manifest_a["package_count"], 42)
            self.assertEqual(manifest_a["container"]["magic"], "FMXPKG1\\0")
            self.assertEqual(manifest_a["container"]["payload_alignment"], 8)
            self.assertEqual(manifest_a["container"]["checksum"], "crc32-ieee")

            self.assertEqual(
                (dist_a / "manifest.json").read_bytes(),
                (dist_b / "manifest.json").read_bytes(),
            )
            self.assertEqual(
                (dist_a / "SHA256SUMS").read_bytes(),
                (dist_b / "SHA256SUMS").read_bytes(),
            )

            pkgs_a = sorted((dist_a / "packages").glob("*.fmxpkg"))
            pkgs_b = sorted((dist_b / "packages").glob("*.fmxpkg"))
            self.assertEqual([p.name for p in pkgs_a], [p.name for p in pkgs_b])
            for pa, pb in zip(pkgs_a, pkgs_b, strict=True):
                self.assertEqual(pa.read_bytes(), pb.read_bytes())

            # Clean verification passes
            self.assertEqual(pr.verify_dist(dist_a), [])

            # Tampering with an artifact must be caught by verify_dist
            tampered = pkgs_a[0]
            raw = bytearray(tampered.read_bytes())
            raw[-1] ^= 0xFF
            tampered.write_bytes(bytes(raw))
            errs = pr.verify_dist(dist_a)
            self.assertTrue(any("digest mismatch" in e for e in errs))

            # Tampering with manifest.json must be caught by verify_dist
            manifest_json = json.loads((dist_b / "manifest.json").read_text(encoding="utf-8"))
            manifest_json["package_count"] = 999
            (dist_b / "manifest.json").write_text(json.dumps(manifest_json), encoding="utf-8")
            errs_b = pr.verify_dist(dist_b)
            self.assertTrue(any("manifest.json" in e for e in errs_b))


if __name__ == "__main__":
    unittest.main()
