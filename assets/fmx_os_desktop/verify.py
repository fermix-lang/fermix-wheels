#!/usr/bin/env python3
"""Standalone zero-dependency verifier for the fmx_os_desktop OS asset bundle."""

from __future__ import annotations

import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    manifest = tomllib.loads((HERE / "fmxpkg.toml").read_text(encoding="utf-8"))
    theme = tomllib.loads((HERE / "desktop" / "theme.toml").read_text(encoding="utf-8"))
    launcher = tomllib.loads((HERE / "desktop" / "launcher.toml").read_text(encoding="utf-8"))
    assert manifest["package"]["name"] == "fmx_os_desktop"
    assert manifest["package"]["kind"] == "asset"
    assert manifest["os"]["group"] == "desktop"
    deps = manifest["dependencies"]
    assert {"fmx_os_encoding", "fmx_os_fonts", "fmx_os_locale"}.issubset(deps)
    assert theme["font_package"] == "fmx_os_fonts"
    assert theme["launcher_index"] == "desktop/launcher.toml"
    assert [entry["command"] for entry in launcher["entries"]] == [
        "wc",
        "grep",
        "hexdump",
        "sha256sum",
    ]
    print("[fmx_os_desktop] asset verifier PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
