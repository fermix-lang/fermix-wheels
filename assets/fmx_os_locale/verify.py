#!/usr/bin/env python3
"""Standalone zero-dependency verifier for the fmx_os_locale OS asset bundle."""

from __future__ import annotations

import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    manifest = tomllib.loads((HERE / "fmxpkg.toml").read_text(encoding="utf-8"))
    registry = tomllib.loads((HERE / "locale" / "registry.toml").read_text(encoding="utf-8"))
    en = tomllib.loads((HERE / "locale" / "en_US.toml").read_text(encoding="utf-8"))
    zh = tomllib.loads((HERE / "locale" / "zh_CN.toml").read_text(encoding="utf-8"))
    assert manifest["package"]["name"] == "fmx_os_locale"
    assert manifest["package"]["kind"] == "asset"
    assert manifest["os"]["group"] == "locale"
    assert registry["default"] == "en_US"
    assert [item["name"] for item in registry["catalogs"]] == ["en_US", "zh_CN"]
    assert en["messages"]["shell_ready"] and zh["messages"]["shell_ready"]
    print("[fmx_os_locale] asset verifier PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
