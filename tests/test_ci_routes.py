"""Unit tests for .github/ci-routes.json and .github/workflows/ci.yml routing alignment."""

from __future__ import annotations

import fnmatch
import json
import re
import unittest
from functools import cache
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = ROOT / ".github" / "ci-routes.json"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "ci.yml"
PINNED_ACTION_RE = re.compile(
    r"uses:\s*fermix-lang/\.github/\.github/actions/ci-route@"
    r"(?:[0-9a-f]{40}|[0-9a-f]{64})\s*#\s*main"
)


def _load_yaml_no_duplicate_keys(path: Path) -> Any:
    import yaml  # type: ignore[import-untyped]

    class UniqueKeyLoader(yaml.SafeLoader):  # type: ignore[misc]
        pass

    def _construct_mapping(
        loader: Any,
        node: Any,
        deep: bool = False,
    ) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, value_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            if key in mapping:
                raise AssertionError(f"Duplicate YAML key {key!r} in {path}")
            mapping[key] = loader.construct_object(value_node, deep=deep)
        return mapping

    UniqueKeyLoader.add_constructor(
        yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
        _construct_mapping,
    )
    return yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeyLoader)


def _pattern_root(pattern: str) -> str:
    return pattern.split("/**", 1)[0].split("/*", 1)[0].rstrip("/")


def _normalize_repo_path(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _match_pattern(path: str, pattern: str) -> bool:
    p_parts = tuple(_normalize_repo_path(path).split("/"))
    g_parts = tuple(_normalize_repo_path(pattern).split("/"))

    @cache
    def _match(p_idx: int, g_idx: int) -> bool:
        if g_idx == len(g_parts):
            return p_idx == len(p_parts)
        token = g_parts[g_idx]
        if token == "**":
            return _match(p_idx, g_idx + 1) or (
                p_idx < len(p_parts) and _match(p_idx + 1, g_idx)
            )
        if p_idx == len(p_parts):
            return False
        return fnmatch.fnmatchcase(p_parts[p_idx], token) and _match(p_idx + 1, g_idx + 1)

    return _match(0, 0)


def _evaluate_org_ci_route_contract(
    manifest: dict[str, Any],
    *,
    event: str,
    files: list[str] | None = None,
) -> dict[str, Any]:
    """Mirror of `fermix-lang/.github/.github/actions/ci-route` fail-closed contract."""
    lanes_cfg: dict[str, dict[str, Any]] = manifest["lanes"]
    all_true = {lane: True for lane in lanes_cfg}
    always_full_events = set(manifest.get("always_full_events", []))
    always_full_paths = list(manifest.get("always_full_paths", []))
    known_top = set(manifest.get("known_top_level_paths", []))
    docs_events = set(manifest.get("docs_only_routable_events", []))
    docs_patterns = list(manifest.get("docs_only_patterns", []))
    is_docs_candidate = bool(event and event in docs_events and docs_patterns)

    if not event or (event in always_full_events and not is_docs_candidate):
        return {"mode": "full", "lanes": all_true}

    changed = [_normalize_repo_path(f) for f in (files or []) if _normalize_repo_path(f)]
    if not changed:
        return {"mode": "full", "lanes": all_true}

    for path in changed:
        if any(_match_pattern(path, pat) for pat in always_full_paths):
            return {"mode": "full", "lanes": all_true}

    if known_top:
        for path in changed:
            if path.split("/", 1)[0] not in known_top:
                return {"mode": "full", "lanes": all_true}

    if is_docs_candidate:
        non_doc = next(
            (p for p in changed if not any(_match_pattern(p, pat) for pat in docs_patterns)),
            None,
        )
        if non_doc is None:
            return {
                "mode": "merge-group-docs-only",
                "lanes": {
                    k: bool(cfg.get("always_run", False)) or bool(cfg.get("always", False))
                    for k, cfg in lanes_cfg.items()
                },
            }
        if event in always_full_events:
            return {"mode": "full", "lanes": all_true}

    return {
        "mode": "pr-routed",
        "lanes": {
            k: (
                True
                if bool(cfg.get("always_run", False)) or bool(cfg.get("always", False))
                else any(
                    _match_pattern(p, pat) for p in changed for pat in cfg.get("patterns", [])
                )
            )
            for k, cfg in lanes_cfg.items()
        },
    }


class TestCiRoutes(unittest.TestCase):
    def test_manifest_schema_and_required_fields(self) -> None:
        self.assertTrue(MANIFEST_PATH.is_file(), "Missing .github/ci-routes.json")
        data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        self.assertEqual(data["schema"], "fermix-ci-routes-v1")
        self.assertEqual(
            data["always_full_events"],
            ["push", "merge_group", "workflow_dispatch"],
        )
        self.assertEqual(
            data["docs_only_routable_events"],
            ["pull_request", "merge_group"],
        )
        self.assertTrue(data["docs_only_patterns"])
        self.assertIn(".github/ci-routes.json", data["always_full_paths"])
        self.assertIn(".github/workflows/ci.yml", data["always_full_paths"])
        self.assertIsInstance(data["known_top_level_paths"], list)
        self.assertTrue(data["known_top_level_paths"])
        self.assertIn("governance", data["lanes"])
        self.assertTrue(data["lanes"]["governance"].get("always_run"))
        self.assertIn("wheels_verify", data["lanes"])
        for lane_name, lane_cfg in data["lanes"].items():
            self.assertIn(lane_cfg.get("tier"), {"root", "leaf"}, lane_name)

    def test_docs_only_pr_fast_path_and_fail_closed_routing(self) -> None:
        data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
        docs_res = _evaluate_org_ci_route_contract(
            data,
            event="pull_request",
            files=["README.md", "docs/guide.md"],
        )
        self.assertEqual(docs_res["mode"], "merge-group-docs-only")
        self.assertEqual(
            docs_res["lanes"],
            {
                "governance": True,
                "wheels_verify": False,
                "wheels_baremetal": False,
                "userspace_freestanding": False,
            },
        )

        merge_docs_res = _evaluate_org_ci_route_contract(
            data,
            event="merge_group",
            files=["README.md", "docs/guide.md"],
        )
        self.assertEqual(merge_docs_res["mode"], "merge-group-docs-only")
        self.assertEqual(
            merge_docs_res["lanes"],
            {
                "governance": True,
                "wheels_verify": False,
                "wheels_baremetal": False,
                "userspace_freestanding": False,
            },
        )

        wheel_res = _evaluate_org_ci_route_contract(
            data,
            event="pull_request",
            files=["wheels/example/lib.fmx"],
        )
        self.assertEqual(wheel_res["mode"], "pr-routed")
        self.assertEqual(
            wheel_res["lanes"],
            {
                "governance": True,
                "wheels_verify": False,
                "wheels_baremetal": True,
                "userspace_freestanding": False,
            },
        )

        for full_path in (
            ".github/ci-routes.json",
            ".github/workflows/ci.yml",
        ):
            full_res = _evaluate_org_ci_route_contract(
                data,
                event="pull_request",
                files=[full_path],
            )
            self.assertEqual(full_res["mode"], "full", full_path)
            self.assertTrue(all(full_res["lanes"].values()), full_path)

    def test_refresh_workflow_has_failover_triggers_and_new_pin(self) -> None:
        refresh = ROOT / ".github" / "workflows" / "ci-refresh-open-prs.yml"
        text = refresh.read_text(encoding="utf-8")
        self.assertIn("types: [ready_for_review, unlabeled]", text)
        self.assertNotIn("schedule:", text)
        uses_match = re.search(
            r"uses:\s*fermix-lang/\.github/\.github/workflows/ci-refresh-open-prs\.yml@([0-9a-f]{40})\b",
            text,
        )
        self.assertIsNotNone(
            uses_match,
            "ci-refresh-open-prs.yml must pin fermix-lang/.github workflow to a 40-char SHA",
        )
        assert uses_match is not None
        pinned_sha = uses_match.group(1)
        ref_match = re.search(r"control_plane_ref:\s*([0-9a-f]{40})\b", text)
        self.assertIsNotNone(
            ref_match,
            "ci-refresh-open-prs.yml must pin control_plane_ref to a 40-char SHA",
        )
        assert ref_match is not None
        self.assertEqual(
            ref_match.group(1),
            pinned_sha,
            "control_plane_ref must match the pinned uses: SHA in ci-refresh-open-prs.yml",
        )
        ci_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        ci_match = re.search(
            r"uses:\s*fermix-lang/\.github/\.github/actions/ci-route@([0-9a-f]{40})\b",
            ci_text,
        )
        self.assertIsNotNone(
            ci_match,
            "ci.yml must pin fermix-lang/.github ci-route action to a 40-char SHA",
        )
        assert ci_match is not None
        self.assertEqual(
            ci_match.group(1),
            pinned_sha,
            "ci.yml ci-route SHA must match ci-refresh-open-prs.yml SHA",
        )
        self.assertNotIn("50cd3e2b979d23c0744b03ec3fae9bf66a337b6a", text)

    def test_manifest_referenced_paths_exist(self) -> None:
        data = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

        for entry in data["known_top_level_paths"]:
            if entry == ".trae":
                # Tracked in git HEAD even when sparse-checkout excludes it locally.
                continue
            self.assertTrue(
                (ROOT / entry).exists(),
                f"known_top_level_paths entry does not exist: {entry}",
            )

        for entry in data["always_full_paths"]:
            self.assertTrue(
                (ROOT / entry).exists(),
                f"always_full_paths entry does not exist: {entry}",
            )

        for lane_name, lane_cfg in data["lanes"].items():
            for pattern in lane_cfg.get("patterns", []):
                root_path = _pattern_root(pattern)
                self.assertTrue(
                    (ROOT / root_path).exists(),
                    f"lane {lane_name!r} pattern root does not exist: {pattern}",
                )

    def test_workflow_pin_triggers_and_job_names(self) -> None:
        text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertRegex(text, PINNED_ACTION_RE)

        try:
            import yaml  # noqa: F401

            doc = _load_yaml_no_duplicate_keys(WORKFLOW_PATH)
        except ModuleNotFoundError:
            self.skipTest("PyYAML not installed in current Python environment")

        # PyYAML 1.1 parses top-level `on:` as boolean True.
        triggers = doc.get(True, doc.get("on", {}))
        self.assertNotIn("merge_group", triggers)
        self.assertIn("pull_request", triggers)
        self.assertIn("push", triggers)

        jobs = doc["jobs"]
        self.assertEqual(jobs["route"]["name"], "CI Manifest Route")
        self.assertEqual(
            jobs["governance-and-harness"]["name"],
            "Governance, Lint & Harness Tests",
        )
        self.assertEqual(
            jobs["verify-wheels"]["name"],
            "Verify Wheels (Zero-Rust Stage-1 + C23 ASan/UBSan)",
        )
        for job_id in ("governance-and-harness", "verify-wheels"):
            self.assertNotIn("if", jobs[job_id], f"Job-level if forbidden on {job_id}")
        self.assertIn("route", jobs["verify-wheels"]["needs"])


if __name__ == "__main__":
    unittest.main()
