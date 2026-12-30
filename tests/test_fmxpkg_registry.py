"""Tests for versioned FMXPKG dependencies, targets, OS assets, and validation."""

from __future__ import annotations

import json
import secrets
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, cast

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import pack_registry as pr  # noqa: E402
import validate_fmxpkg as vf  # noqa: E402


def _write_package(
    root: Path,
    group: str,
    name: str,
    version: str = "0.1.0",
    *,
    kind: str = "library",
    dependencies: str = "",
    targets: str = "",
    os_section: str = "",
) -> Path:
    pkg_dir = root / group / name
    pkg_dir.mkdir(parents=True, exist_ok=True)
    if kind == "asset":
        (pkg_dir / "asset.txt").write_text("asset-payload\n", encoding="utf-8")
        source = "asset.txt"
        abi_header = "none"
    else:
        source = f"{name}.fmx"
        (pkg_dir / source).write_text(f"module {name};\n", encoding="utf-8")
        abi_header = "export-h"
    (pkg_dir / "verify.py").write_text("pass\n", encoding="utf-8")
    manifest = (
        "[package]\n"
        'format = "FMXPKG/1"\n'
        f'name = "{name}"\n'
        f'version = "{version}"\n'
        f'kind = "{kind}"\n'
        'category = "test"\n'
        'license = "Apache-2.0 OR MulanPSL-2.0"\n'
        'description = "test package"\n'
        "\n[entrypoints]\n"
        f'source = "{source}"\n'
        'verifier = "verify.py"\n'
        f'abi_header = "{abi_header}"\n'
        "\n[capabilities]\n"
        "using = []\n"
        "forbid_raw_ffi = true\n"
        "freestanding = true\n"
        'c_stds = ["c89", "c99", "c23"]\n'
    )
    if targets:
        manifest += "\n[targets]\n" + targets
    if dependencies:
        manifest += "\n[dependencies]\n" + dependencies
    if os_section:
        manifest += "\n[os]\n" + os_section
    (pkg_dir / "fmxpkg.toml").write_text(manifest, encoding="utf-8")
    return pkg_dir


class SemVerConstraintTests(unittest.TestCase):
    def test_version_satisfies_operators_wildcards_and_prerelease(self) -> None:
        cases = [
            ("1.2.3", "^1.2.0", True),
            ("2.0.0", "^1.2.0", False),
            ("0.1.9", "^0.1.0", True),
            ("0.2.0", "^0.1.0", False),
            ("0.1.9", "~0.1.0", True),
            ("0.2.0", "~0.1.0", False),
            ("0.1.5", ">=0.1.0, <0.2.0", True),
            ("0.2.0", ">=0.1.0, <0.2.0", False),
            ("1.5.0", "1.x", True),
            ("2.0.0", "1.x", False),
            ("1.2.9", "=1.2.3", False),
            ("1.2.3", "=1.2.3", True),
            ("1.0.0", ">=1.0.0 || <0.1.0", True),
            ("0.0.5", ">=1.0.0 || <0.1.0", True),
            ("1.0.0-alpha.1", "^1.0.0-alpha", True),
            ("1.0.0-alpha.1", "^1.0.0", False),
            ("1.2.3", "1.2.3", True),
        ]
        for version, constraint, expected in cases:
            with self.subTest(version=version, constraint=constraint):
                self.assertIs(pr.version_satisfies(version, constraint), expected)

    def test_invalid_constraint_rejected(self) -> None:
        for bad in ("", ">=", "foo", ">=1.2.3,", "1.2.3 ||"):
            with self.subTest(constraint=bad), self.assertRaises(ValueError):
                pr.parse_version_constraint(bad)

    def test_caret_and_bare_zero_zero_upper_bound(self) -> None:
        cases = [
            ("0.0.0", "^0.0", True),
            ("0.0.1", "^0.0", True),
            ("0.0.9", "^0.0", True),
            ("0.1.0", "^0.0", False),
            ("0.0.0", "0.0", True),
            ("0.0.1", "0.0", True),
            ("0.0.9", "0.0", True),
            ("0.1.0", "0.0", False),
            ("0.0.0", "^0.0.0", True),
            ("0.0.1", "^0.0.0", False),
        ]
        for version, constraint, expected in cases:
            with self.subTest(version=version, constraint=constraint):
                self.assertIs(pr.version_satisfies(version, constraint), expected)


class DependencyGraphTests(unittest.TestCase):
    def test_dependency_closure_and_topological_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_package(root, "wheels", "fmx_a", "0.1.0")
            _write_package(root, "wheels", "fmx_b", "0.2.0", dependencies='fmx_a = "^0.1.0"\n')
            _write_package(
                root,
                "userspace",
                "fmx_c",
                "0.1.0",
                kind="userspace",
                dependencies='fmx_a = ">=0.1.0, <0.2.0"\nfmx_b = "^0.2.0"\n',
                targets='platforms = ["fermix-os"]\nruntime = "fermix_std"\n',
                os_section='component = "userspace"\ngroup = "test"\n',
            )
            packages = pr.discover_fmxpkgs(root)
            resolution = pr.resolve_dependency_graph(packages)
            self.assertEqual(resolution.closures["fmx_c"], ("fmx_a", "fmx_b"))
            order = resolution.topological_order
            self.assertLess(order.index("fmx_a"), order.index("fmx_b"))
            self.assertLess(order.index("fmx_b"), order.index("fmx_c"))

    def test_detects_missing_unsatisfied_and_cycle(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_package(root, "wheels", "fmx_a", "0.1.0")
            _write_package(root, "wheels", "fmx_b", "0.1.0", dependencies='fmx_a = "^0.2.0"\n')
            with self.assertRaisesRegex(ValueError, "requires"):
                pr.resolve_dependency_graph(pr.discover_fmxpkgs(root))

            _write_package(
                root, "wheels", "fmx_b", "0.1.0", dependencies='fmx_missing = "^0.1.0"\n'
            )
            with self.assertRaisesRegex(ValueError, "missing package"):
                pr.resolve_dependency_graph(pr.discover_fmxpkgs(root))

            _write_package(root, "wheels", "fmx_a", "0.1.0", dependencies='fmx_b = "^0.1.0"\n')
            _write_package(root, "wheels", "fmx_b", "0.1.0", dependencies='fmx_a = "^0.1.0"\n')
            with self.assertRaisesRegex(ValueError, "cycle"):
                pr.resolve_dependency_graph(pr.discover_fmxpkgs(root))

    def test_optional_dependency_may_be_absent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _write_package(
                root,
                "wheels",
                "fmx_a",
                "0.1.0",
                dependencies='fmx_optional = { version = "^0.1.0", optional = true }\n',
            )
            resolution = pr.resolve_dependency_graph(pr.discover_fmxpkgs(root))
            self.assertEqual(resolution.closures["fmx_a"], ())


class ManifestSchemaTests(unittest.TestCase):
    def test_targets_aliases_normalize_and_os_metadata_validate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_dir = _write_package(
                root,
                "assets",
                "fmx_asset_demo",
                kind="asset",
                targets=(
                    'platform = ["fermix-os"]\n'
                    'arch = ["x86_64", "aarch64"]\n'
                    'abi = ["fmx-abi-1"]\n'
                    'runtime = "none"\n'
                ),
                os_section='component = "asset"\ngroup = "fonts"\n',
            )
            pkg = pr.load_fmxpkg_manifest(pkg_dir / "fmxpkg.toml")
            self.assertEqual(pkg.targets.platforms, ("fermix-os",))
            self.assertEqual(pkg.targets.arches, ("aarch64", "x86_64"))
            self.assertEqual(pkg.targets.runtime, "none")
            self.assertEqual(pkg.os_component, "asset")
            self.assertEqual(pkg.os_group, "fonts")

            manifest = pkg_dir / "fmxpkg.toml"
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace(
                    'runtime = "none"', 'runtime = "rust"'
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "targets.runtime"):
                pr.load_fmxpkg_manifest(manifest)

    def test_abi_header_none_requires_asset_kind_and_rejects_self_dependency(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            pkg_dir = _write_package(root, "wheels", "fmx_bad", "0.1.0")
            manifest = pkg_dir / "fmxpkg.toml"
            manifest.write_text(
                manifest.read_text(encoding="utf-8").replace(
                    'abi_header = "export-h"', 'abi_header = "none"'
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "only valid for kind 'asset'"):
                pr.load_fmxpkg_manifest(manifest)

            pkg_dir = _write_package(
                root, "wheels", "fmx_self", "0.1.0", dependencies='fmx_self = "^0.1.0"\n'
            )
            with self.assertRaisesRegex(ValueError, "must not depend on itself"):
                pr.load_fmxpkg_manifest(pkg_dir / "fmxpkg.toml")


class RepoRegistryIntegrationTests(unittest.TestCase):
    def test_repo_contains_os_userspace_asset_and_cross_wheel_packages(self) -> None:
        packages = {p.name: p for p in pr.discover_fmxpkgs(ROOT)}
        self.assertIn("fmx_os_wc", packages)
        self.assertIn("fmx_os_desktop", packages)
        self.assertEqual(packages["fmx_os_wc"].kind, "userspace")
        self.assertEqual(packages["fmx_os_wc"].targets.runtime, "fermix_std")
        self.assertEqual(packages["fmx_os_desktop"].kind, "asset")
        self.assertEqual(packages["fmx_os_desktop"].os_component, "asset")
        self.assertEqual(packages["fmx_os_desktop"].targets.runtime, "none")
        cross_wheel_deps = [
            (pkg.name, dep.name)
            for pkg in packages.values()
            if pkg.directory.parent.name == "wheels"
            for dep in pkg.dependencies
            if packages[dep.name].directory.parent.name == "wheels"
        ]
        self.assertIn(("fmx_asset_codec", "fmx_crc32"), cross_wheel_deps)
        self.assertEqual(vf.validate_repository(ROOT), [])

    def test_pack_emits_os_metadata_dependencies_and_integrity(self) -> None:
        seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
        pub_hex = pr.ed25519_public_key(seed).hex()
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td)
            manifest = pr.pack_registry(
                root=ROOT,
                out_dir=dist,
                wheel_filter="fmx_os_desktop",
                signing_seed=seed,
            )
            names = [pkg["name"] for pkg in manifest["packages"]]
            self.assertEqual(
                names,
                [
                    "fmx_asset_codec",
                    "fmx_crc32",
                    "fmx_os_desktop",
                    "fmx_os_encoding",
                    "fmx_os_fonts",
                    "fmx_os_locale",
                ],
            )
            self.assertEqual(pr.verify_dist(dist, expected_pubkey_hex=pub_hex), [])
            self.assertEqual(
                manifest["os"]["assets"],
                [
                    "fmx_os_desktop",
                    "fmx_os_encoding",
                    "fmx_os_fonts",
                    "fmx_os_locale",
                ],
            )
            self.assertEqual(manifest["runtime"]["requires_rust"], False)
            desktop = next(pkg for pkg in manifest["packages"] if pkg["name"] == "fmx_os_desktop")
            self.assertEqual(
                desktop["dependency_closure"],
                [
                    "fmx_asset_codec",
                    "fmx_crc32",
                    "fmx_os_encoding",
                    "fmx_os_fonts",
                    "fmx_os_locale",
                ],
            )
            self.assertEqual(desktop["integrity"]["algorithm"], "sha256")
            self.assertEqual(len(desktop["integrity"]["content_sha256"]), 64)
            self.assertEqual(desktop["targets"]["runtime"], "none")

    def test_verify_dist_rejects_dependency_target_and_integrity_tampering(self) -> None:
        seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
        pub_hex = pr.ed25519_public_key(seed).hex()
        with tempfile.TemporaryDirectory() as td:
            dist = Path(td)
            pr.pack_registry(
                root=ROOT,
                out_dir=dist,
                wheel_filter="fmx_os_desktop",
                signing_seed=seed,
            )
            manifest_path = dist / "manifest.json"
            sums_path = dist / "SHA256SUMS"
            original_manifest = manifest_path.read_bytes()
            original_sums = sums_path.read_bytes()

            def reset() -> None:
                manifest_path.write_bytes(original_manifest)
                sums_path.write_bytes(original_sums)

            def write_manifest(obj: dict[str, object]) -> None:
                raw = (json.dumps(obj, indent=2, sort_keys=True) + "\n").encode("utf-8")
                manifest_path.write_bytes(raw)
                lines = []
                for line in original_sums.decode("utf-8").splitlines():
                    digest, rel = line.split("  ", 1)
                    if rel == "manifest.json":
                        digest = pr.sha256_bytes(raw)
                    lines.append(f"{digest}  {rel}")
                sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

            def loaded() -> dict[str, Any]:
                return cast(dict[str, Any], json.loads(original_manifest.decode("utf-8")))

            tampered = loaded()
            packages = tampered["packages"]
            assert isinstance(packages, list)
            desktop = next(pkg for pkg in packages if pkg["name"] == "fmx_os_desktop")
            desktop["dependencies"][0]["constraint"] = "^9.0.0"
            write_manifest(tampered)
            errs = pr.verify_dist(dist)
            self.assertTrue(any("requires" in e for e in errs))
            reset()

            tampered = loaded()
            desktop = next(
                pkg for pkg in tampered["packages"] if pkg["name"] == "fmx_os_desktop"
            )
            desktop["targets"]["runtime"] = "rust"
            write_manifest(tampered)
            self.assertTrue(any("targets.runtime" in e for e in pr.verify_dist(dist)))
            reset()

            tampered = loaded()
            desktop = next(
                pkg for pkg in tampered["packages"] if pkg["name"] == "fmx_os_desktop"
            )
            desktop["integrity"]["content_sha256"] = "0" * 64
            write_manifest(tampered)
            self.assertTrue(
                any("integrity.content_sha256 mismatch" in e for e in pr.verify_dist(dist))
            )
            reset()

            tampered = loaded()
            tampered["dependency_closures"]["fmx_os_desktop"] = []
            write_manifest(tampered)
            self.assertTrue(any("dependency_closures mismatch" in e for e in pr.verify_dist(dist)))
            reset()

            tampered = loaded()
            tampered["os"]["userspace"] = ["fmx_os_desktop"]
            write_manifest(tampered)
            self.assertTrue(any("os.userspace" in e for e in pr.verify_dist(dist)))
            reset()
            self.assertEqual(pr.verify_dist(dist, expected_pubkey_hex=pub_hex), [])

    def test_validate_repository_rejects_rust_cargo_files(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.toml").write_text("[package]\nname = 'bad'\n", encoding="utf-8")
            errors = vf.check_no_rust_cargo(root)
            self.assertTrue(any("Rust/Cargo" in err for err in errors))
            _write_package(root, "wheels", "fmx_ok", "0.1.0")
            repo_errors = vf.validate_repository(root)
            self.assertTrue(any("Rust/Cargo" in err for err in repo_errors))


class CollectPackageFilesTests(unittest.TestCase):
    def test_rejects_symlink_file_pointing_outside_package(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            secret = base / "outside_secret.txt"
            secret.write_text("top-secret\n", encoding="utf-8")
            pkg_dir = base / "pkg"
            pkg_dir.mkdir()
            (pkg_dir / "ok.txt").write_text("ok\n", encoding="utf-8")
            (pkg_dir / "leak.txt").symlink_to(secret)
            with self.assertRaises(ValueError):
                pr.collect_package_files(pkg_dir)

    def test_rejects_symlink_file_pointing_inside_package(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "pkg"
            pkg_dir.mkdir()
            target = pkg_dir / "real.txt"
            target.write_text("real\n", encoding="utf-8")
            (pkg_dir / "alias.txt").symlink_to(target)
            with self.assertRaises(ValueError):
                pr.collect_package_files(pkg_dir)

    def test_rejects_symlink_directory_pointing_outside_package(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "nested.txt").write_text("secret\n", encoding="utf-8")
            pkg_dir = base / "pkg"
            pkg_dir.mkdir()
            (pkg_dir / "ok.txt").write_text("ok\n", encoding="utf-8")
            (pkg_dir / "sub").symlink_to(outside_dir)
            with self.assertRaises(ValueError):
                pr.collect_package_files(pkg_dir)

    def test_collects_regular_nested_files_in_sorted_posix_order(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            pkg_dir = Path(td) / "pkg"
            (pkg_dir / "b").mkdir(parents=True)
            (pkg_dir / "a" / "nested").mkdir(parents=True)
            (pkg_dir / "z.txt").write_bytes(b"z")
            (pkg_dir / "b" / "item.txt").write_bytes(b"b")
            (pkg_dir / "a" / "nested" / "file.txt").write_bytes(b"a")
            entries = pr.collect_package_files(pkg_dir)
            self.assertEqual(
                entries,
                [
                    ("a/nested/file.txt", b"a"),
                    ("b/item.txt", b"b"),
                    ("z.txt", b"z"),
                ],
            )


if __name__ == "__main__":
    unittest.main()
