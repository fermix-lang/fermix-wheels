#!/usr/bin/env python3
"""Standalone zero-dependency verifier for the fmx_os_encoding OS asset bundle."""

from __future__ import annotations

import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    manifest = tomllib.loads((HERE / "fmxpkg.toml").read_text(encoding="utf-8"))
    table = tomllib.loads((HERE / "encoding" / "unicode.toml").read_text(encoding="utf-8"))
    ascii_tbl = tomllib.loads((HERE / "encoding" / "ascii.toml").read_text(encoding="utf-8"))
    latin1_tbl = tomllib.loads((HERE / "encoding" / "latin1.toml").read_text(encoding="utf-8"))
    assert manifest["package"]["name"] == "fmx_os_encoding"
    assert manifest["package"]["kind"] == "asset"
    assert manifest["os"]["group"] == "encoding"
    assert table["format"] == "FMXPKG-ASSET/1"
    assert [entry["name"] for entry in table["tables"]] == ["ascii", "latin1"]
    assert ascii_tbl["format"] == "FMXENC1" and len(ascii_tbl["glyphs"]) == 4
    assert latin1_tbl["fallback_codepoint"] == 0xFFFD
    print("[fmx_os_encoding] asset verifier PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
