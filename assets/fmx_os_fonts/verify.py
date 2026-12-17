#!/usr/bin/env python3
"""Standalone zero-dependency verifier for the fmx_os_fonts OS asset bundle."""

from __future__ import annotations

import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    manifest = tomllib.loads((HERE / "fmxpkg.toml").read_text(encoding="utf-8"))
    registry = tomllib.loads((HERE / "fonts" / "registry.toml").read_text(encoding="utf-8"))
    font = (HERE / "fonts" / "latin8x8.fmxfont").read_text(encoding="utf-8")
    assert manifest["package"]["name"] == "fmx_os_fonts"
    assert manifest["package"]["kind"] == "asset"
    assert manifest["targets"]["runtime"] == "none"
    assert manifest["os"]["component"] == "asset"
    assert registry["format"] == "FMXPKG-ASSET/1"
    assert registry["fallback"] == "latin8x8"
    assert font.startswith("FMXFONT1\n") and "glyph_count=5" in font
    print("[fmx_os_fonts] asset verifier PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
