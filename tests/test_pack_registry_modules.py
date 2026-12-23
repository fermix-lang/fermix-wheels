"""Structural and compatibility tests for the fmxpkg_lib modular split."""

from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import fmxpkg_lib.container as container  # noqa: E402
import fmxpkg_lib.manifest as manifest  # noqa: E402
import fmxpkg_lib.semver as semver  # noqa: E402
import fmxpkg_lib.signature as signature  # noqa: E402
import fmxpkg_lib.verify as verify  # noqa: E402
import pack_registry as facade  # noqa: E402

MAX_FACADE_LINES = 350
MAX_FUNCTION_LINES = 120


class PackRegistryModuleSplitTests(unittest.TestCase):
    def test_facade_and_library_function_size_limits(self) -> None:
        targets = [
            ROOT / "scripts" / "pack_registry.py",
            *sorted((ROOT / "scripts" / "fmxpkg_lib").glob("*.py")),
        ]
        for path in targets:
            source = path.read_text(encoding="utf-8")
            if path.name == "pack_registry.py":
                self.assertLessEqual(len(source.splitlines()), MAX_FACADE_LINES)
            self.assertLessEqual(len(source.splitlines()), 10000)
            tree = ast.parse(source)
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    length = node.end_lineno - node.lineno + 1 if node.end_lineno else 0
                    self.assertLessEqual(
                        length,
                        MAX_FUNCTION_LINES,
                        f"{path.name}:{node.lineno} `{node.name}` is {length} lines",
                    )

    def test_facade_re_exports_all_module_symbols(self) -> None:
        expected = [
            "SemVer",
            "parse_semver",
            "compare_semver",
            "parse_version_constraint",
            "normalize_version_constraint",
            "version_satisfies",
            "FmxPkgDependency",
            "FmxPkgTargets",
            "FmxPkgManifest",
            "load_dependencies",
            "load_targets",
            "load_os_metadata",
            "load_fmxpkg_manifest",
            "discover_fmxpkgs",
            "resolve_dependency_graph",
            "validate_dependency_graph",
            "detect_dependency_cycles",
            "FMXPKG_MAGIC",
            "FMXPKG_HEADER_STRUCT",
            "FMXPKG_TOC_STRUCT",
            "build_fmxpkg_bytes",
            "parse_fmxpkg_bytes",
            "lookup_fmxpkg_entry",
            "ieee_crc32",
            "sha256_bytes",
            "sha256_file",
            "collect_package_files",
            "compute_content_sha256",
            "extract_fmxpkg_entries",
            "FMXSIG_MAGIC",
            "SIGNATURE_ENVELOPE_ENTRY",
            "ed25519_public_key",
            "ed25519_sign",
            "ed25519_verify",
            "sign_fmxpkg_entries",
            "verify_fmxpkg_signature",
            "pack_registry",
            "verify_dist",
        ]
        for name in expected:
            self.assertTrue(hasattr(facade, name), f"facade missing re-export `{name}`")
        self.assertIs(facade.SemVer, semver.SemVer)
        self.assertIs(facade.build_fmxpkg_bytes, container.build_fmxpkg_bytes)
        self.assertIs(facade.load_fmxpkg_manifest, manifest.load_fmxpkg_manifest)
        self.assertIs(facade.verify_fmxpkg_signature, signature.verify_fmxpkg_signature)
        self.assertIs(facade.pack_registry, verify.pack_registry)
        self.assertIs(facade.verify_dist, verify.verify_dist)

    def test_semver_module_matches_facade_behavior(self) -> None:
        same = semver.parse_semver("1.2.3")
        self.assertEqual(semver.compare_semver(same, same), 0)
        self.assertLess(
            semver.compare_semver(
                semver.parse_semver("1.0.0-alpha"), semver.parse_semver("1.0.0")
            ),
            0,
        )
        for version, constraint, expected in (
            ("1.2.3", "^1.2.0", True),
            ("0.2.0", "~0.1.0", False),
            ("1.5.0", "1.x", True),
        ):
            self.assertIs(semver.version_satisfies(version, constraint), expected)
            self.assertIs(facade.version_satisfies(version, constraint), expected)


if __name__ == "__main__":
    unittest.main()
