#!/usr/bin/env python3
"""Standalone zero-dependency verifier for the fmx_os_hexdump userspace package."""

from __future__ import annotations

import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    manifest = tomllib.loads((HERE / "fmxpkg.toml").read_text(encoding="utf-8"))
    assert manifest["package"]["name"] == "fmx_os_hexdump"
    assert manifest["package"]["kind"] == "userspace"
    assert manifest["os"]["component"] == "userspace"
    assert manifest["entrypoints"]["source"] == "fmx_os_hexdump.fmx"
    deps = manifest["dependencies"]
    assert deps["fmx_hexdump"] and deps["fmx_cli_args"]
    source = (HERE / "fmx_os_hexdump.fmx").read_text(encoding="utf-8")
    assert 'module fmx_os_hexdump;' in source and 'export "C"' in source
    print("[fmx_os_hexdump] package verifier PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
