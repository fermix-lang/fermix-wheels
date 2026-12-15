#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_bitset."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_bitset.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_bitset_lib.h"

int main(void) {
    uint64_t a[4] = {0, 0, 0, 0};
    uint64_t b[4] = {0, 0, 0, 0};

    // 1. Bulk @fill_slice set/clear & popcount
    assert(bitset_set_all(a, 4) == 0);
    assert(bitset_popcount(a, 4) == 256);
    assert(bitset_find_first_zero(a, 4, 256) == -1);
    assert(bitset_find_first_one(a, 4, 256) == 0);

    assert(bitset_clear_all(a, 4) == 0);
    assert(bitset_popcount(a, 4) == 0);
    assert(bitset_find_first_zero(a, 4, 256) == 0);
    assert(bitset_find_first_one(a, 4, 256) == -1);

    // 2. Single-bit set/test/clear & OOB bounds rejection
    assert(bitset_set(a, 4, 0) == 0);
    assert(bitset_set(a, 4, 63) == 0);
    assert(bitset_set(a, 4, 64) == 0);
    assert(bitset_set(a, 4, 255) == 0);
    assert(bitset_set(a, 4, 256) == -1);
    assert(bitset_clear(a, 4, 256) == -1);
    assert(bitset_test(a, 4, 256) == -1);

    assert(bitset_test(a, 4, 0) == 1);
    assert(bitset_test(a, 4, 1) == 0);
    assert(bitset_test(a, 4, 63) == 1);
    assert(bitset_test(a, 4, 64) == 1);
    assert(bitset_test(a, 4, 255) == 1);
    assert(bitset_popcount(a, 4) == 4);
    assert(bitset_find_first_zero(a, 4, 256) == 1);

    assert(bitset_clear(a, 4, 0) == 0);
    assert(bitset_find_first_one(a, 4, 256) == 63);
    assert(bitset_find_first_zero(a, 4, 256) == 0);

    // 3. Range allocation + max_bits cap
    assert(bitset_clear_all(a, 4) == 0);
    assert(bitset_set_range(a, 4, 0, 130) == 0);
    assert(bitset_popcount(a, 4) == 130);
    assert(bitset_find_first_zero(a, 4, 130) == -1);
    assert(bitset_find_first_zero(a, 4, 200) == 130);
    assert(bitset_set_range(a, 4, 250, 10) == -1);

    // 4. Bitwise AND/OR + mismatched-length rejection
    assert(bitset_clear_all(b, 4) == 0);
    assert(bitset_set_range(b, 4, 120, 30) == 0);
    assert(bitset_and_into(a, 4, b, 3) == -1);
    assert(bitset_or_into(a, 4, b, 3) == -1);
    assert(bitset_and_into(a, 4, b, 4) == 0);
    assert(bitset_popcount(a, 4) == 10);
    assert(bitset_find_first_one(a, 4, 256) == 120);

    assert(bitset_or_into(a, 4, b, 4) == 0);
    assert(bitset_popcount(a, 4) == 30);

    printf(
        "[fmx_bitset] PASS: @fill_slice bulk ops, popcount, "
        "find_first_zero/one, range & bitwise gates"
    );
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_bitset wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_bitset_") as td:
        work = Path(td)
        diag = work / "fmx_bitset.diag"
        emit_prefix = work / "fmx_bitset_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = work / "host_c"
        run(
            [
                *cc,
                "-std=c23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emit_prefix.with_suffix(".c")),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )
        print(run([str(host_bin)], cwd=work))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
