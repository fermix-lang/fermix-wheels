"""Unit tests for .trae/hooks.json schema and scripts/trae_hook_guard.py."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import trae_hook_guard as guard  # noqa: E402

EXPECTED_HOOKS_CONFIG: dict[str, Any] = {
    "version": 1,
    "hooks": {
        "SessionStart": [
            {
                "hooks": [
                    {
                        "type": "command",
                        "command": "python3 scripts/trae_hook_guard.py --event SessionStart",
                        "timeout": 10,
                    }
                ]
            }
        ],
        "PreToolUse": [
            {
                "matcher": ".*",
                "hooks": [
                    {
                        "type": "command",
                        "command": "python3 scripts/trae_hook_guard.py --event PreToolUse",
                        "timeout": 10,
                    }
                ],
            }
        ],
        "Stop": [
            {
                "loop_limit": 20,
                "hooks": [
                    {
                        "type": "command",
                        "command": "python3 scripts/trae_hook_guard.py --event Stop",
                        "timeout": 120,
                    }
                ],
            }
        ],
    },
}


class TraeHooksSchemaTests(unittest.TestCase):
    def _assert_valid_hooks_schema(self, data: dict[str, Any]) -> None:
        self.assertEqual(data.get("version"), 1)

        hooks = data.get("hooks")
        self.assertIsInstance(hooks, dict)
        assert isinstance(hooks, dict)

        for event in ("SessionStart", "PreToolUse", "Stop"):
            self.assertIn(event, hooks)
            entries = hooks[event]
            self.assertIsInstance(entries, list)
            self.assertGreaterEqual(len(entries), 1)
            entry = entries[0]
            cmd_hooks = entry["hooks"]
            self.assertEqual(cmd_hooks[0]["type"], "command")
            self.assertEqual(
                cmd_hooks[0]["command"],
                f"python3 scripts/trae_hook_guard.py --event {event}",
            )

        pre_entry = hooks["PreToolUse"][0]
        self.assertEqual(pre_entry["matcher"], ".*")
        self.assertEqual(pre_entry["hooks"][0]["timeout"], 10)

        stop_entry = hooks["Stop"][0]
        self.assertEqual(stop_entry["loop_limit"], 20)
        self.assertEqual(stop_entry["hooks"][0]["timeout"], 120)

    def test_hooks_json_conforms_to_trae_spec(self) -> None:
        hooks_path = ROOT / ".trae" / "hooks.json"
        if hooks_path.is_file():
            data: dict[str, Any] = json.loads(hooks_path.read_text(encoding="utf-8"))
        else:
            data = EXPECTED_HOOKS_CONFIG
        self._assert_valid_hooks_schema(data)


class SessionStartTests(unittest.TestCase):
    def test_session_start_injects_wheels_redlines(self) -> None:
        out = guard.format_session_start_output()
        specific = out["hookSpecificOutput"]
        self.assertEqual(specific["hookEventName"], "SessionStart")
        ctx = specific["additionalContext"]
        for needle in (
            "forbid_raw_ffi",
            "TOOLCHAIN.toml",
            "agent:ready",
            "lane:agent-N",
            "status:in-progress",
            "human:architecture",
        ):
            self.assertIn(needle, ctx)


class PreToolUseTests(unittest.TestCase):
    def test_blocks_dangerous_shell_commands(self) -> None:
        dangerous = [
            "rm -rf /",
            "rm -rf ~",
            "rm -rf $HOME/foo",
            "git push --force origin feat/x",
            "git push -f origin feat/x",
            "git push --force-with-lease origin feat/x",
            "git push origin main",
            "git push origin HEAD:master",
            "git push origin refs/heads/main",
            "git reset --hard HEAD~1",
            "gh pr merge 42 --squash",
        ]
        for cmd in dangerous:
            verdict = guard.evaluate_pre_tool_use({"tool_input": {"command": cmd}})
            self.assertEqual(verdict["decision"], "block", f"Expected block for: {cmd}")
            proto = guard.format_pre_tool_use_output(verdict)
            self.assertEqual(proto["hookSpecificOutput"]["hookEventName"], "PreToolUse")
            self.assertEqual(proto["hookSpecificOutput"]["permissionDecision"], "deny")
            self.assertTrue(proto["hookSpecificOutput"]["permissionDecisionReason"])

    def test_allows_safe_shell_commands(self) -> None:
        safe = [
            "git status",
            "git push -u origin feat/add-wheel",
            "python3 scripts/verify_governance.py",
            "python3 -m unittest discover -s tests -v",
        ]
        for cmd in safe:
            verdict = guard.evaluate_pre_tool_use({"tool_input": {"command": cmd}})
            self.assertEqual(verdict["decision"], "allow", f"Expected allow for: {cmd}")
            self.assertEqual(guard.format_pre_tool_use_output(verdict), {})

    def test_blocks_protected_paths(self) -> None:
        protected = [
            "TODO.md",
            "./todo.md",
            ".trae/hooks.json",
            ".trae/custom.json",
            ".github/workflows/ci.yml",
            "TOOLCHAIN.toml",
            "scripts/verify_governance.py",
            "scripts/verify_wheels.py",
            "scripts/trae_hook_guard.py",
        ]
        for path in protected:
            verdict = guard.evaluate_pre_tool_use({"tool_input": {"file_path": path}})
            self.assertEqual(verdict["decision"], "block", f"Expected block for: {path}")
            proto = guard.format_pre_tool_use_output(verdict)
            self.assertEqual(proto["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_allows_regular_paths(self) -> None:
        allowed = [
            "wheels/fmx_crc32/crc32.fmx",
            "tests/test_trae_hook_guard.py",
            "AGENTS.md",
            "docs/TODO.md",
        ]
        for path in allowed:
            verdict = guard.evaluate_pre_tool_use({"tool_input": {"file_path": path}})
            self.assertEqual(verdict["decision"], "allow", f"Expected allow for: {path}")
            self.assertEqual(guard.format_pre_tool_use_output(verdict), {})


class StopHookTests(unittest.TestCase):
    def test_schedule_windows_beijing_time(self) -> None:
        # Monday 2026-12-14 in UTC+8
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T09:30:00+08:00"))[
                "mode"
            ],
            "peak",
        )
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T15:00:00+08:00"))[
                "mode"
            ],
            "peak",
        )
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T08:45:00+08:00"))[
                "mode"
            ],
            "wrap_up",
        )
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T13:45:00+08:00"))[
                "mode"
            ],
            "wrap_up",
        )
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T12:30:00+08:00"))[
                "mode"
            ],
            "off_peak",
        )
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-14T22:00:00+08:00"))[
                "mode"
            ],
            "off_peak",
        )
        # Saturday 2026-12-19 in UTC+8 is always off_peak
        self.assertEqual(
            guard.get_trae_schedule_window(guard.resolve_hook_now("2026-12-19T10:00:00+08:00"))[
                "mode"
            ],
            "off_peak",
        )

    def test_peak_window_allows_immediately(self) -> None:
        verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] unfinished",
            now="2026-12-14T10:00:00+08:00",
            git_state={"dirty": True, "unpushed": True},
            gate_result={"ok": False, "summary": "failed"},
        )
        self.assertEqual(verdict["decision"], "allow")
        self.assertEqual(guard.format_stop_output(verdict), {})

    def test_wrap_up_blocks_only_when_dirty_or_unpushed(self) -> None:
        dirty_verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] unfinished",
            now="2026-12-14T08:45:00+08:00",
            git_state={"dirty": True, "unpushed": False},
        )
        self.assertEqual(dirty_verdict["decision"], "block")
        proto = guard.format_stop_output(dirty_verdict)
        self.assertEqual(proto["decision"], "block")
        self.assertIn("09:00", proto["reason"])

        clean_verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] unfinished",
            now="2026-12-14T13:45:00+08:00",
            git_state={"dirty": False, "unpushed": False},
        )
        self.assertEqual(clean_verdict["decision"], "allow")
        self.assertEqual(guard.format_stop_output(clean_verdict), {})

    def test_off_peak_enforces_tracker_gate_and_git_sync(self) -> None:
        off_peak = "2026-12-14T21:00:00+08:00"

        pending_verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [ ] implement wheel\n",
            now=off_peak,
            source="Issue #12",
            tracker_kind="issue",
        )
        self.assertEqual(pending_verdict["decision"], "block")
        self.assertIn("Issue #12", pending_verdict["reason"])

        gate_verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [x] done\n",
            now=off_peak,
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": False, "summary": "verify_governance 退出码 1"},
        )
        self.assertEqual(gate_verdict["decision"], "block")
        self.assertIn("verify_governance", gate_verdict["reason"])

        unpushed_verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [x] done\n",
            now=off_peak,
            git_state={"dirty": False, "unpushed": True},
            gate_result={"ok": True},
        )
        self.assertEqual(unpushed_verdict["decision"], "block")

        ok_verdict = guard.evaluate_stop_hook(
            "## Tasks\n- [x] done\n",
            now=off_peak,
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": True},
        )
        self.assertEqual(ok_verdict["decision"], "allow")
        self.assertEqual(guard.format_stop_output(ok_verdict), {})

    def test_github_rest_api_fallback_fetches_pr_and_issue(self) -> None:
        def fake_fetch(url: str, headers: dict[str, str], timeout: float) -> Any:
            self.assertIn("Accept", headers)
            self.assertGreater(timeout, 0)
            if "/pulls?" in url:
                return [{"number": 7, "body": "## Tasks\n- [ ] task A\n"}]
            if "/issues/99" in url:
                return {"number": 99, "body": "- [ ] issue item\n"}
            return None

        pr = guard.fetch_github_tracker_via_api(
            "fermix-lang", "fermix-wheels", branch="feat/test", fetch_json=fake_fetch
        )
        self.assertIsNotNone(pr)
        assert pr is not None
        self.assertEqual(pr["source"], "PR #7")
        self.assertEqual(pr["tracker_kind"], "pr")

        issue = guard.fetch_github_tracker_via_api(
            "fermix-lang", "fermix-wheels", branch="main", issue_num="99", fetch_json=fake_fetch
        )
        self.assertIsNotNone(issue)
        assert issue is not None
        self.assertEqual(issue["source"], "Issue #99")
        self.assertEqual(issue["tracker_kind"], "issue")

    def test_cli_protocol_roundtrip(self) -> None:
        script = str(ROOT / "scripts" / "trae_hook_guard.py")

        session_res = subprocess.run(
            [sys.executable, script, "--event", "SessionStart"],
            input="{}",
            capture_output=True,
            text=True,
            check=True,
            cwd=str(ROOT),
        )
        session_json = json.loads(session_res.stdout)
        self.assertEqual(session_json["hookSpecificOutput"]["hookEventName"], "SessionStart")

        deny_res = subprocess.run(
            [sys.executable, script, "--event", "PreToolUse"],
            input=json.dumps({"tool_input": {"file_path": "TOOLCHAIN.toml"}}),
            capture_output=True,
            text=True,
            check=True,
            cwd=str(ROOT),
        )
        deny_json = json.loads(deny_res.stdout)
        self.assertEqual(deny_json["hookSpecificOutput"]["permissionDecision"], "deny")

        env = dict(os.environ)
        env["TRAE_HOOK_NOW"] = "2026-12-14T10:30:00+08:00"
        env["TRAE_HOOK_SKIP_LOCAL_GATE"] = "1"
        stop_res = subprocess.run(
            [sys.executable, script, "--event", "Stop"],
            input="{}",
            capture_output=True,
            text=True,
            check=True,
            cwd=str(ROOT),
            env=env,
        )
        self.assertEqual(json.loads(stop_res.stdout), {})


    def test_ci_watchman_blocks_failing_ci_and_classifies_rollup(self) -> None:
        failed, pending = guard.classify_ci_rollup(
            [
                {"name": "CI Build", "status": "COMPLETED", "conclusion": "FAILURE"},
                {"name": "Lint", "status": "IN_PROGRESS", "conclusion": ""},
                {"name": "Docs", "status": "COMPLETED", "conclusion": "SUCCESS"},
            ]
        )
        self.assertEqual(failed, ["CI Build"])
        self.assertEqual(pending, ["Lint"])

        verdict = guard.evaluate_stop_hook(
            "- [x] done",
            now="2026-12-16T22:00:00+08:00",
            git_state={"dirty": False, "unpushed": False},
            gate_result={"ok": True},
            ci_state={"ok": False, "summary": "PR #1 有 1 项 CI 检查失败：CI Build"},
        )
        self.assertEqual(verdict["decision"], "block")
        self.assertIn("CI Build", verdict["reason"])

if __name__ == "__main__":
    unittest.main()
