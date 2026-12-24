"""Unit and integration tests for canonical 40B/40B FMXPKG1, FMXSIG1, and cross-wheel deps."""

from __future__ import annotations

import hashlib
import json
import secrets
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import pack_registry as pr  # noqa: E402
import validate_fmxpkg as vf  # noqa: E402

# RFC 8032 Section 7.1 official test vectors
RFC8032_VEC1_SEED = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
RFC8032_VEC1_PUB = bytes.fromhex(
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
)
RFC8032_VEC1_SIG = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)
RFC8032_VEC2_SEED = bytes.fromhex(
    "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
)
RFC8032_VEC2_PUB = bytes.fromhex(
    "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
)
RFC8032_VEC2_SIG = bytes.fromhex(
    "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
    "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
)
RFC8032_VEC3_SEED = bytes.fromhex(
    "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7"
)
RFC8032_VEC3_PUB = bytes.fromhex(
    "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
)
RFC8032_VEC3_MSG = bytes.fromhex("af82")
RFC8032_VEC3_SIG = bytes.fromhex(
    "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
    "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
)


def _legacy_32_32_fmxpkg(path: str, payload: bytes) -> bytes:
    """Build retired legacy unsigned 32B/32B FMXPKG1 container."""
    hdr = struct.Struct("<8sIIQII")
    toc = struct.Struct("<IIQQII")
    name = path.encode("utf-8") + b"\x00"
    strtab_start = hdr.size + toc.size
    data_start = (strtab_start + len(name) + 7) & ~7
    pad = b"\x00" * (data_start - strtab_start - len(name))
    pay_pad = b"\x00" * (((len(payload) + 7) & ~7) - len(payload))
    total = data_start + len(payload) + len(pay_pad)
    image = bytearray()
    image.extend(hdr.pack(b"FMXPKG1\x00", 1, 0, total, 1, 0))
    image.extend(
        toc.pack(strtab_start, len(path), data_start, len(payload), pr.ieee_crc32(payload), 0)
    )
    image.extend(name + pad + payload + pay_pad)
    struct.pack_into("<I", image, 28, pr.ieee_crc32(bytes(image)))
    return bytes(image)


def _baremetal_32_64_pkg(magic: bytes, path: str, payload: bytes) -> bytes:
    """Build bare-metal 32B/64B container (FMXPKG1 or FMXOSIM)."""
    toc = struct.Struct("<IIIHH48s")
    name = path.encode("utf-8")
    data_off = 32 + toc.size
    pay_pad = b"\x00" * (((len(payload) + 7) & ~7) - len(payload))
    total = data_off + len(payload) + len(pay_pad)
    prefix = struct.pack("<8sHHIIII", magic, 1, 0, 1, 32, data_off, total)
    body = toc.pack(
        data_off, len(payload), pr.ieee_crc32(payload), 0, len(name), name.ljust(48, b"\x00")
    )
    body += payload + pay_pad
    return prefix + struct.pack("<I", pr.ieee_crc32(prefix + body)) + body


class FmxPkgBinaryFormatTests(unittest.TestCase):
    def test_ieee_crc32_matches_fmx_crc32_standard_vector(self) -> None:
        self.assertEqual(pr.ieee_crc32(b""), 0x00000000)
        self.assertEqual(pr.ieee_crc32(b"123456789"), 0xCBF43926)
        self.assertEqual(
            pr.ieee_crc32(b"The quick brown fox jumps over the lazy dog"),
            0x414FA339,
        )

    def test_fmxpkg1_40b_header_40b_toc_strtab_and_binary_search(self) -> None:
        files = [
            ("z_last.txt", b"hello"),
            ("a_first.bin", b"\x01\x02\x03"),
            ("m_mid/sub.fmx", b"module m_mid;\n"),
        ]
        image = pr.build_fmxpkg_bytes(files)

        self.assertEqual(pr.FMXPKG_HEADER_STRUCT.size, 40)
        self.assertEqual(pr.FMXPKG_TOC_STRUCT.size, 40)
        magic, version, flags, entry_count, reserved, toc_offset, strtab_size, header_crc = (
            pr.FMXPKG_HEADER_STRUCT.unpack_from(image, 0)
        )
        self.assertEqual(magic, b"FMXPKG1\x00")
        self.assertEqual(version, 1)
        self.assertEqual(flags, 0)
        self.assertEqual(entry_count, 3)
        self.assertEqual(reserved, 0)
        self.assertEqual(toc_offset, 40)
        self.assertEqual(strtab_size, len(b"a_first.bin\x00m_mid/sub.fmx\x00z_last.txt\x00"))
        self.assertEqual(header_crc, pr.ieee_crc32(image[:36]))
        self.assertEqual(len(image) % 8, 0)

        header, entries = pr.parse_fmxpkg_bytes(image)
        self.assertEqual(header.crc32, header_crc)
        self.assertEqual(header.toc_offset, 40)
        self.assertEqual(header.strtab_size, strtab_size)
        self.assertEqual([e.path for e in entries], ["a_first.bin", "m_mid/sub.fmx", "z_last.txt"])
        self.assertEqual(entries[0].name_offset, 0)
        for entry in entries:
            self.assertEqual(entry.data_offset % 8, 0)

        self.assertEqual(pr.lookup_fmxpkg_entry(image, "a_first.bin"), b"\x01\x02\x03")
        self.assertEqual(pr.lookup_fmxpkg_entry(image, "m_mid/sub.fmx"), b"module m_mid;\n")
        self.assertEqual(pr.lookup_fmxpkg_entry(image, "z_last.txt"), b"hello")
        self.assertIsNone(pr.lookup_fmxpkg_entry(image, "nonexistent.fmx"))

    def test_fmxpkg1_rejects_cross_format_legacy_and_baremetal_containers(self) -> None:
        legacy_32_32 = _legacy_32_32_fmxpkg("a.txt", b"payload")
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(legacy_32_32)

        baremetal_fmxpkg = _baremetal_32_64_pkg(b"FMXPKG1\x00", "a.txt", b"payload")
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(baremetal_fmxpkg)

        baremetal_fmxosim = _baremetal_32_64_pkg(b"FMXOSIM\x00", "a.txt", b"payload")
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(baremetal_fmxosim)

        for truncated_len in (0, 8, 32, 39):
            with self.assertRaises(ValueError):
                pr.parse_fmxpkg_bytes(legacy_32_32[:truncated_len])

    def test_fmxpkg1_detects_single_bit_corruption_and_header_tampering(self) -> None:
        image = pr.build_fmxpkg_bytes([("a.txt", b"payload")])
        flipped = bytearray(image)
        flipped[-1] ^= 0x01
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(flipped))

        bad_magic = bytearray(image)
        bad_magic[0:4] = b"NOPE"
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(bad_magic))

        # Non-zero flags / reserved / wrong toc_offset with recomputed header CRC
        for off, val in ((12, 1), (20, 1)):
            buf = bytearray(image)
            struct.pack_into("<I", buf, off, val)
            struct.pack_into("<I", buf, 36, pr.ieee_crc32(bytes(buf[:36])))
            with self.assertRaises(ValueError):
                pr.parse_fmxpkg_bytes(bytes(buf))

        bad_toc_off = bytearray(image)
        struct.pack_into("<Q", bad_toc_off, 24, 32)
        struct.pack_into("<I", bad_toc_off, 36, pr.ieee_crc32(bytes(bad_toc_off[:36])))
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(bad_toc_off))

        # Non-zero entry_flags and entry reserved
        for field_off, fmt in ((12, "<I"), (32, "<Q")):
            buf = bytearray(image)
            struct.pack_into(fmt, buf, 40 + field_off, 1)
            with self.assertRaises(ValueError):
                pr.parse_fmxpkg_bytes(bytes(buf))

        # Unaligned payload_offset
        unaligned = bytearray(image)
        name_off, name_len, data_crc, e_flags, data_off, data_size, e_res = (
            pr.FMXPKG_TOC_STRUCT.unpack_from(unaligned, 40)
        )
        pr.FMXPKG_TOC_STRUCT.pack_into(
            unaligned, 40, name_off, name_len, data_crc, e_flags, data_off + 1, data_size - 1, e_res
        )
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(unaligned))

    def test_fmxpkg1_rejects_bad_paths_trailing_bytes_and_nonzero_padding(self) -> None:
        for bad_entries in (
            [("../escape.fmx", b"x")],
            [("/abs.fmx", b"x")],
            [("dir/", b"x")],
            [("dir\\file.fmx", b"x")],
            [("c:drive.fmx", b"x")],
            [("dup.fmx", b"x"), ("dup.fmx", b"y")],
        ):
            with self.assertRaises(ValueError):
                pr.build_fmxpkg_bytes(bad_entries)

        with self.assertRaises(ValueError):
            pr.build_fmxpkg_bytes([("a.txt", b"x")], flags=1)

        image = pr.build_fmxpkg_bytes([("a.txt", b"12345")])
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(image + b"\x00" * 8)

        bad_pad = bytearray(image)
        bad_pad[-1] = 0xAA
        with self.assertRaises(ValueError):
            pr.parse_fmxpkg_bytes(bytes(bad_pad))


class FmxSigEd25519Tests(unittest.TestCase):
    def test_ed25519_rfc8032_vectors_and_malleability_rejections(self) -> None:
        vectors = (
            (RFC8032_VEC1_SEED, RFC8032_VEC1_PUB, b"", RFC8032_VEC1_SIG),
            (RFC8032_VEC2_SEED, RFC8032_VEC2_PUB, b"\x72", RFC8032_VEC2_SIG),
            (RFC8032_VEC3_SEED, RFC8032_VEC3_PUB, RFC8032_VEC3_MSG, RFC8032_VEC3_SIG),
        )
        for seed, expected_pub, msg, expected_sig in vectors:
            pub = pr.ed25519_public_key(seed)
            self.assertEqual(pub, expected_pub)
            sig = pr.ed25519_sign(seed, msg)
            self.assertEqual(sig, expected_sig)
            pr.ed25519_verify(pub, msg, sig)

        # Flip signature bit
        bad_sig = bytearray(RFC8032_VEC1_SIG)
        bad_sig[10] ^= 0x01
        with self.assertRaises(ValueError):
            pr.ed25519_verify(RFC8032_VEC1_PUB, b"", bytes(bad_sig))

        # Non-canonical scalar S = L
        order_l = (1 << 252) + 27742317777372353535851937790883648493
        non_canon_s = RFC8032_VEC1_SIG[:32] + order_l.to_bytes(32, "little")
        with self.assertRaises(ValueError):
            pr.ed25519_verify(RFC8032_VEC1_PUB, b"", non_canon_s)

        # Low-order identity point (0, 1) as pubkey or R
        identity = b"\x01" + b"\x00" * 31
        with self.assertRaises(ValueError):
            pr.ed25519_verify(identity, b"", RFC8032_VEC1_SIG)
        with self.assertRaises(ValueError):
            pr.ed25519_verify(RFC8032_VEC1_PUB, b"", identity + RFC8032_VEC1_SIG[32:])

    def test_fmxsig1_policy_fail_closed_and_envelope_tamper_rejections(self) -> None:
        for bad_alg in (0x0000, 0x0002, 0x0003, 0x0009, 0x0101, 0x0102, 0x0103, 0x9999):
            with self.assertRaises(ValueError):
                pr.check_signature_policy(bad_alg, 0x01, 64)
        with self.assertRaises(ValueError):
            pr.check_signature_policy(0x8001, 0x02, 64)
        with self.assertRaises(ValueError):
            pr.check_signature_policy(0x8001, 0x01, 63)
        for priv_cap in ("RING0_EXEC", "BRIDGE_CTL"):
            with self.assertRaises(ValueError):
                pr.check_signature_policy(0x8001, 0x01, 64, declared_caps=[priv_cap])

        files = [("fmx_demo.fmx", b"module fmx_demo;\n"), ("fmxpkg.toml", b"[package]\n")]
        unsigned = pr.build_fmxpkg_bytes(files)
        with self.assertRaisesRegex(ValueError, "missing required"):
            pr.verify_fmxpkg_signature(unsigned, expected_pubkey=RFC8032_VEC1_PUB)

        signed, meta = pr.sign_fmxpkg_entries(files, signing_seed=RFC8032_VEC1_SEED)
        self.assertEqual(meta.envelope_size, 80)
        self.assertEqual(meta.alg_id, 0x8001)
        env = pr.verify_fmxpkg_signature(
            signed,
            expected_pubkey=RFC8032_VEC1_PUB,
            expected_key_id=bytes.fromhex(meta.key_id_hex),
        )
        self.assertEqual(env.alg_id, 0x8001)
        self.assertEqual(env.hash_id, 0x01)
        self.assertEqual(env.sig_len, 64)

        # Wrong pubkey, wrong key_id, flipped has_untrusted_asm, altered caps
        with self.assertRaises(ValueError):
            pr.verify_fmxpkg_signature(signed, expected_pubkey=RFC8032_VEC2_PUB)
        with self.assertRaises(ValueError):
            pr.verify_fmxpkg_signature(
                signed, expected_pubkey=RFC8032_VEC1_PUB, expected_key_id=b"\x00" * 8
            )
        with self.assertRaises(ValueError):
            pr.verify_fmxpkg_signature(
                signed, expected_pubkey=RFC8032_VEC1_PUB, has_untrusted_asm=True
            )
        with self.assertRaises(ValueError):
            pr.verify_fmxpkg_signature(
                signed, expected_pubkey=RFC8032_VEC1_PUB, declared_caps=["Mem"]
            )
        with self.assertRaises(ValueError):
            pr.verify_fmxpkg_signature(
                signed, expected_pubkey=RFC8032_VEC1_PUB, fmx1_abi_hash=b"\xaa" * 32
            )

        # Re-pack with tampered payload keeping old signature envelope (CRC valid, sig invalid)
        raw_env = pr.lookup_fmxpkg_entry(signed, pr.SIGNATURE_ENVELOPE_ENTRY)
        assert raw_env is not None
        tampered_payload = pr.build_fmxpkg_bytes(
            [
                ("fmx_demo.fmx", b"module fmx_evil;\n"),
                ("fmxpkg.toml", b"[package]\n"),
                (pr.SIGNATURE_ENVELOPE_ENTRY, raw_env),
            ]
        )
        with self.assertRaises(ValueError):
            pr.verify_fmxpkg_signature(tampered_payload, expected_pubkey=RFC8032_VEC1_PUB)

        # Truncated envelope and non-zero flags
        with self.assertRaises(ValueError):
            pr.parse_signature_envelope(raw_env[:15])
        bad_flags = bytearray(raw_env)
        bad_flags[5] = 1
        with self.assertRaises(ValueError):
            pr.parse_signature_envelope(bytes(bad_flags))

        # Verify transcript bytes match raw SHA-256 layout directly
        tx = pr.compute_signing_transcript(
            payload_digest=hashlib.sha256(unsigned).digest(),
            fmx1_abi_hash=hashlib.sha256(b"[package]\n").digest(),
            has_untrusted_asm=False,
            declared_caps=[],
            key_id=bytes.fromhex(meta.key_id_hex),
        )
        self.assertEqual(len(tx), 32)
        pr.ed25519_verify(RFC8032_VEC1_PUB, tx, env.sig_bytes)

    def test_verify_fmxpkg_signature_rejects_cross_format_and_truncated_containers(self) -> None:
        legacy_32_32 = _legacy_32_32_fmxpkg("a.txt", b"payload")
        baremetal_fmxpkg = _baremetal_32_64_pkg(b"FMXPKG1\x00", "a.txt", b"payload")
        baremetal_fmxosim = _baremetal_32_64_pkg(b"FMXOSIM\x00", "a.txt", b"payload")
        signed, _meta = pr.sign_fmxpkg_entries(
            [("a.txt", b"payload"), ("b.txt", b"more-data")],
            signing_seed=RFC8032_VEC1_SEED,
        )
        for bad_blob in (
            legacy_32_32,
            baremetal_fmxpkg,
            baremetal_fmxosim,
            signed[:0],
            signed[:8],
            signed[:32],
            signed[:39],
            signed[:40],
            signed[:80],
            signed[:-8],
        ):
            with self.assertRaises(ValueError):
                pr.verify_fmxpkg_signature(bad_blob, expected_pubkey=RFC8032_VEC1_PUB)


class FmxPkgManifestAndPackerTests(unittest.TestCase):
    def test_all_repo_wheels_have_valid_fmxpkg_manifests(self) -> None:
        pkgs = pr.discover_fmxpkgs(ROOT)
        names = {p.name for p in pkgs}
        for required in (
            "fmx_crc32",
            "fmx_baremetal_sync",
            "fmx_asset_codec",
            "fmx_str_fmt",
            "fmx_arena_pool",
            "fmx_hashmap",
            "fmx_dag_arena",
            "fmx_ini_toml",
            "fmx_net_pkt",
            "fmx_time",
            "fmx_cli_args",
            "fmx_sort",
            "fmx_path",
            "fmx_csv",
            "fmx_lz4_block",
            "fmx_xxhash",
            "fmx_bitset",
            "fmx_url",
            "fmx_dsp_filter",
            "fmx_axi_stream",
            "fmx_pid_fixed",
            "fmx_biguint",
        ):
            self.assertIn(required, names)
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

    def test_pack_registry_requires_signing_key_fail_closed(self) -> None:
        with (
            tempfile.TemporaryDirectory() as td,
            self.assertRaisesRegex(ValueError, "fail-closed"),
        ):
            pr.pack_registry(root=ROOT, out_dir=Path(td), wheel_filter="fmx_crc32")

    def test_verify_dist_rejects_checksum_index_signature_and_digest_tampering(self) -> None:
        seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
        pub_hex = pr.ed25519_public_key(seed).hex()
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td)
            pr.pack_registry(root=ROOT, out_dir=dist, wheel_filter="fmx_crc32", signing_seed=seed)
            self.assertEqual(pr.verify_dist(dist, expected_pubkey_hex=pub_hex), [])

            # Wrong pinned public key must fail closed
            other_pub_hex = RFC8032_VEC2_PUB.hex()
            errs_pin = pr.verify_dist(dist, expected_pubkey_hex=other_pub_hex)
            self.assertTrue(any("pinned" in e for e in errs_pin))

            manifest_path = dist / "manifest.json"
            sums_path = dist / "SHA256SUMS"
            original_manifest = manifest_path.read_bytes()
            original_sums = sums_path.read_bytes()

            def reset() -> None:
                manifest_path.write_bytes(original_manifest)
                sums_path.write_bytes(original_sums)

            def update_manifest_sum(raw: bytes) -> None:
                lines = sums_path.read_text(encoding="utf-8").splitlines()
                out = [
                    f"{pr.sha256_bytes(raw)}  manifest.json"
                    if line.split("  ", 1)[1] == "manifest.json"
                    else line
                    for line in lines
                ]
                sums_path.write_text("\n".join(out) + "\n", encoding="utf-8")

            lines = original_sums.decode("utf-8").splitlines(keepends=True)
            sums_path.write_text("".join([*lines, lines[-1]]), encoding="utf-8")
            self.assertTrue(any("duplicate checksum entry" in e for e in pr.verify_dist(dist)))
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

            manifest_obj = json.loads(original_manifest.decode("utf-8"))
            manifest_obj["packages"][0]["files"][0]["sha256"] = "0" * 64
            bad_file_sha = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode(
                "utf-8"
            )
            manifest_path.write_bytes(bad_file_sha)
            update_manifest_sum(bad_file_sha)
            self.assertTrue(any("SHA-256 mismatch" in e for e in pr.verify_dist(dist)))
            reset()
            self.assertEqual(pr.verify_dist(dist, expected_pubkey_hex=pub_hex), [])

    def test_pack_registry_is_byte_for_byte_deterministic_and_verifiable(self) -> None:
        seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
        pub_hex = pr.ed25519_public_key(seed).hex()
        with (
            tempfile.TemporaryDirectory(prefix="fmx_dist_a_") as td_a,
            tempfile.TemporaryDirectory(prefix="fmx_dist_b_") as td_b,
        ):
            dist_a = Path(td_a)
            dist_b = Path(td_b)

            manifest_a = pr.pack_registry(root=ROOT, out_dir=dist_a, signing_seed=seed)
            manifest_b = pr.pack_registry(root=ROOT, out_dir=dist_b, signing_seed=seed)

            self.assertEqual(manifest_a, manifest_b)
            self.assertGreaterEqual(manifest_a["package_count"], 42)
            self.assertEqual(manifest_a["container"]["magic"], "FMXPKG1\\0")
            self.assertEqual(manifest_a["container"]["header_bytes"], 40)
            self.assertEqual(manifest_a["container"]["toc_entry_bytes"], 40)
            self.assertEqual(manifest_a["container"]["signature_format"], "FMXSIG1\\0")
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

            self.assertEqual(pr.verify_dist(dist_a, expected_pubkey_hex=pub_hex), [])

            # Tampering with an artifact must be caught by verify_dist
            tampered = pkgs_a[0]
            raw = bytearray(tampered.read_bytes())
            raw[-1] ^= 0xFF
            tampered.write_bytes(bytes(raw))
            errs = pr.verify_dist(dist_a, expected_pubkey_hex=pub_hex)
            self.assertTrue(any("digest mismatch" in e for e in errs))

            # Tampering with manifest.json must be caught by verify_dist
            manifest_json = json.loads((dist_b / "manifest.json").read_text(encoding="utf-8"))
            manifest_json["package_count"] = 999
            (dist_b / "manifest.json").write_text(json.dumps(manifest_json), encoding="utf-8")
            errs_b = pr.verify_dist(dist_b, expected_pubkey_hex=pub_hex)
            self.assertTrue(any("manifest.json" in e for e in errs_b))

    def test_cross_wheel_dependency_closure_packs_and_verifies_fmxsig1(self) -> None:
        seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
        pub = pr.ed25519_public_key(seed)
        with tempfile.TemporaryDirectory(prefix="fmx_cross_dep_") as td:
            dist = Path(td)
            manifest = pr.pack_registry(
                root=ROOT,
                out_dir=dist,
                wheel_filter="fmx_asset_codec",
                signing_seed=seed,
            )
            self.assertEqual(pr.verify_dist(dist, expected_pubkey_hex=pub.hex()), [])
            order = manifest["dependency_order"]
            self.assertEqual(order, ["fmx_crc32", "fmx_asset_codec"])
            self.assertEqual(manifest["dependency_closures"]["fmx_asset_codec"], ["fmx_crc32"])

            crc_rec = next(p for p in manifest["packages"] if p["name"] == "fmx_crc32")
            crc_blob = (dist / crc_rec["artifact"]["filename"]).read_bytes()
            pr.verify_fmxpkg_signature(
                crc_blob, expected_pubkey=pub, declared_caps=crc_rec["capabilities"]["using"]
            )
            crc_src = pr.lookup_fmxpkg_entry(crc_blob, "fmx_crc32.fmx")
            self.assertIsNotNone(crc_src)
            assert crc_src is not None
            self.assertIn(b"crc32_init_ieee", crc_src)

            asset_rec = next(p for p in manifest["packages"] if p["name"] == "fmx_asset_codec")
            self.assertEqual(
                asset_rec["dependencies"],
                [{"constraint": "^0.1.0", "name": "fmx_crc32", "optional": False}],
            )
            self.assertEqual(asset_rec["dependency_closure"], ["fmx_crc32"])
            asset_blob = (dist / asset_rec["artifact"]["filename"]).read_bytes()
            pr.verify_fmxpkg_signature(
                asset_blob, expected_pubkey=pub, declared_caps=asset_rec["capabilities"]["using"]
            )

            # validate_fmxpkg.py --dist --pubkey-hex pins trusted key and fails closed on mismatch
            self.assertEqual(
                vf.main(["--no-pack-check", "--dist", str(dist), "--pubkey-hex", pub.hex()]),
                0,
            )
            self.assertEqual(
                vf.main(
                    [
                        "--no-pack-check",
                        "--dist",
                        str(dist),
                        "--pubkey-hex",
                        RFC8032_VEC2_PUB.hex(),
                    ]
                ),
                1,
            )
            self.assertEqual(
                vf.main(["--no-pack-check", "--dist", str(dist), "--pubkey-hex", ""]),
                1,
            )

    def test_verify_dist_rejects_unsigned_corrupted_sig_wrong_keyid_and_legacy_artifacts(
        self,
    ) -> None:
        seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
        pub_hex = pr.ed25519_public_key(seed).hex()
        with tempfile.TemporaryDirectory(prefix="fmx_dist_neg_") as td:
            dist = Path(td)
            pr.pack_registry(root=ROOT, out_dir=dist, wheel_filter="fmx_crc32", signing_seed=seed)

            # Malformed expected_pubkey_hex returns validation errors instead of crashing
            bad_pub_errs = pr.verify_dist(dist, expected_pubkey_hex="not-hex")
            self.assertTrue(any("invalid expected_pubkey_hex" in e for e in bad_pub_errs))
            empty_pub_errs = pr.verify_dist(dist, expected_pubkey_hex="")
            self.assertTrue(any("invalid expected_pubkey_hex" in e for e in empty_pub_errs))

            manifest_path = dist / "manifest.json"
            sums_path = dist / "SHA256SUMS"
            orig_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            pkg_rel: str = orig_manifest["packages"][0]["artifact"]["filename"]
            pkg_path = dist / pkg_rel
            orig_pkg = pkg_path.read_bytes()
            orig_entries = pr.extract_fmxpkg_entries(orig_pkg)
            unsigned_entries = [
                (p, b) for p, b in orig_entries if p != pr.SIGNATURE_ENVELOPE_ENTRY
            ]

            def rewrite_dist(new_artifact: bytes, *, env_sha: str | None = None) -> None:
                pkg_path.write_bytes(new_artifact)
                obj = json.loads(json.dumps(orig_manifest))
                rec = obj["packages"][0]
                art_sha = pr.sha256_bytes(new_artifact)
                rec["artifact"]["sha256"] = art_sha
                rec["artifact"]["size_bytes"] = len(new_artifact)
                rec["integrity"]["artifact_sha256"] = art_sha
                if len(new_artifact) >= 40:
                    try:
                        hdr, ents = pr.parse_fmxpkg_bytes(new_artifact)
                        rec["artifact"]["crc32"] = f"{hdr.crc32:08x}"
                        rec["artifact"]["entry_count"] = hdr.entry_count
                        env_ent = next(
                            (e for e in ents if e.path == pr.SIGNATURE_ENVELOPE_ENTRY), None
                        )
                        if env_ent is not None and env_sha is None:
                            eb = new_artifact[
                                env_ent.data_offset : env_ent.data_offset + env_ent.data_size
                            ]
                            rec["signature"]["envelope_sha256"] = pr.sha256_bytes(eb)
                    except ValueError:
                        pass
                if env_sha is not None:
                    rec["signature"]["envelope_sha256"] = env_sha
                mraw = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
                manifest_path.write_bytes(mraw)
                entries = sorted(
                    [(pkg_rel, art_sha), ("manifest.json", pr.sha256_bytes(mraw))],
                    key=lambda item: item[0],
                )
                sums_path.write_bytes(
                    "".join(f"{d}  {r}\n" for r, d in entries).encode("utf-8")
                )

            # 1. Missing meta/signature.fmxenv (unsigned canonical 40B/40B)
            rewrite_dist(pr.build_fmxpkg_bytes(unsigned_entries))
            errs_unsigned = pr.verify_dist(dist, expected_pubkey_hex=pub_hex)
            self.assertTrue(
                any(f"missing {pr.SIGNATURE_ENVELOPE_ENTRY}" in e for e in errs_unsigned)
            )

            # 2. Single-bit Ed25519 signature corruption (CRCs, envelope_sha256, SHA256SUMS updated)
            raw_env = pr.lookup_fmxpkg_entry(orig_pkg, pr.SIGNATURE_ENVELOPE_ENTRY)
            assert raw_env is not None
            bad_env = bytearray(raw_env)
            bad_env[-1] ^= 0x01
            corrupted_pkg = pr.build_fmxpkg_bytes(
                [*unsigned_entries, (pr.SIGNATURE_ENVELOPE_ENTRY, bytes(bad_env))]
            )
            rewrite_dist(corrupted_pkg)
            errs_sig = pr.verify_dist(dist, expected_pubkey_hex=pub_hex)
            self.assertTrue(any("FMXSIG1 verification failed" in e for e in errs_sig))

            # 3. Valid signature under mismatched key_id inside envelope
            wrong_kid_pkg, _ = pr.sign_fmxpkg_entries(
                unsigned_entries,
                signing_seed=seed,
                key_id=b"\xde\xad\xbe\xef\x01\x02\x03\x04",
            )
            rewrite_dist(wrong_kid_pkg)
            errs_kid = pr.verify_dist(dist, expected_pubkey_hex=pub_hex)
            self.assertTrue(any("key_id mismatch" in e for e in errs_kid))

            # 4. Cross-format containers swapped in with valid SHA256SUMS
            for bad_container in (
                _legacy_32_32_fmxpkg("fmx_crc32.fmx", b"payload"),
                _baremetal_32_64_pkg(b"FMXPKG1\x00", "fmx_crc32.fmx", b"payload"),
                _baremetal_32_64_pkg(b"FMXOSIM\x00", "fmx_crc32.fmx", b"payload"),
            ):
                rewrite_dist(bad_container)
                errs_fmt = pr.verify_dist(dist, expected_pubkey_hex=pub_hex)
                self.assertTrue(any("Invalid FMXPKG1 container" in e for e in errs_fmt))


if __name__ == "__main__":
    unittest.main()
