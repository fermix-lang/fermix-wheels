#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_sort."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_sort.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_sort_lib.h"

int main(void) {
    // 1. Edge cases: empty & single-element arrays
    int64_t single[1] = {42};
    assert(is_sorted_i64(single, 0) == 1);
    assert(is_sorted_i64(single, 1) == 1);
    assert(sort_i64_heap(single, 0) == 0);
    assert(sort_i64_heap(single, 1) == 0);
    assert(sort_i64_insertion(single, 1) == 0);
    assert(bsearch_i64(single, 0, 42) == -1);
    assert(bsearch_i64(single, 1, 42) == 0);

    // 2. Extremes + duplicates via heapsort and insertion sort
    int64_t a[10] = {9, -5, INT64_MAX, 3, INT64_MIN, 3, 0, -5, 100, -100};
    int64_t b[10];
    memcpy(b, a, sizeof(a));

    assert(is_sorted_i64(a, 10) == 0);
    assert(sort_i64_heap(a, 10) == 0);
    assert(sort_i64_insertion(b, 10) == 0);
    assert(is_sorted_i64(a, 10) == 1);
    assert(memcmp(a, b, sizeof(a)) == 0);
    assert(a[0] == INT64_MIN && a[9] == INT64_MAX);

    // 3. Binary search, lower_bound, upper_bound with duplicates
    assert(bsearch_i64(a, 10, INT64_MIN) == 0);
    assert(bsearch_i64(a, 10, INT64_MAX) == 9);
    assert(bsearch_i64(a, 10, 777) == -1);
    assert(lower_bound_i64(a, 10, 3) == 5);
    assert(upper_bound_i64(a, 10, 3) == 7);
    assert(lower_bound_i64(a, 10, -5) == 2);
    assert(upper_bound_i64(a, 10, -5) == 4);

    // 4. Deterministic pseudo-random 256-element stress test (heapsort vs insertion sort)
    int64_t hbuf[256];
    int64_t ibuf[256];
    uint64_t state = 0x9e3779b97f4a7c15ULL;
    for (size_t i = 0; i < 256; ++i) {
        state = state * 6364136223846793005ULL + 1442695040888963407ULL;
        hbuf[i] = (int64_t)(state >> 1) - (int64_t)(1ULL << 62);
        ibuf[i] = hbuf[i];
    }
    assert(sort_i64_heap(hbuf, 256) == 0);
    assert(sort_i64_insertion(ibuf, 256) == 0);
    assert(is_sorted_i64(hbuf, 256) == 1);
    assert(memcmp(hbuf, ibuf, sizeof(hbuf)) == 0);

    printf("[fmx_sort] PASS: iterative heapsort, insertion sort, bsearch/bounds (256-item stress)");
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
    parser = argparse.ArgumentParser(description="Verify fmx_sort wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_sort_") as td:
        work = Path(td)
        diag = work / "fmx_sort.diag"
        emit_prefix = work / "fmx_sort_lib"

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
