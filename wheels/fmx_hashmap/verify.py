#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_hashmap."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_hashmap.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_hashmap_lib.h"

int main(void) {
    // 1. Official FNV-1a 64-bit vectors
    assert(hmap_hash_bytes((const uint8_t *)"", 0) == 0xcbf29ce484222325ULL);
    assert(hmap_hash_bytes((const uint8_t *)"foobar", 6) == 0x85944171f73967e8ULL);

    // 2. Fill all 64 slots, verify lookup & full rejection
    HashMap64 m = {0};
    hmap_init(&m);
    assert(hmap_cap() == 64 && hmap_len(&m) == 0);

    for (uint64_t k = 1; k <= 64; k++) {
        assert(hmap_put(&m, k * 1000003ULL, (int64_t)(k * 10)) == 0);
    }
    assert(hmap_len(&m) == 64);
    assert(hmap_put(&m, 999999999ULL, 1) == -2);

    // Update existing key even when full
    assert(hmap_put(&m, 1000003ULL, 777) == 1);
    int64_t out = 0;
    assert(hmap_get(&m, 1000003ULL, &out) == 0 && out == 777);

    // 3. Heavy delete + tombstone reuse churn (200 cycles)
    for (uint64_t k = 1; k <= 32; k++) {
        assert(hmap_remove(&m, k * 1000003ULL) == 0);
        assert(hmap_contains(&m, k * 1000003ULL) == 0);
    }
    assert(hmap_len(&m) == 32);

    // Remaining keys still reachable across tombstones
    for (uint64_t k = 33; k <= 64; k++) {
        assert(hmap_get(&m, k * 1000003ULL, &out) == 0 && out == (int64_t)(k * 10));
    }

    // Re-insert 32 new keys into tombstoned slots
    for (uint64_t k = 100; k < 132; k++) {
        assert(hmap_put(&m, k, -(int64_t)k) == 0);
    }
    assert(hmap_len(&m) == 64);
    for (uint64_t k = 100; k < 132; k++) {
        assert(hmap_get(&m, k, &out) == 0 && out == -(int64_t)k);
    }

    assert(hmap_remove(&m, 0xdeadbeefULL) == -1);
    hmap_clear(&m);
    assert(hmap_len(&m) == 0);
    assert(hmap_get(&m, 100, &out) == -1);

    // 4. Corrupted C-ABI struct: count/tombstones must never underflow or wrap
    HashMap64 bad = {0};
    hmap_init(&bad);
    assert(hmap_put(&bad, 42, 4242) == 0);
    bad.count = 0;
    assert(hmap_remove(&bad, 42) == 0);
    assert(bad.count == 0);
    assert(bad.tombstones == 1);

    bad.tombstones = 0;
    assert(hmap_put(&bad, 77, 777) == 0);
    assert(bad.tombstones == 0);
    assert(hmap_get(&bad, 77, &out) == 0 && out == 777);

    bad = (HashMap64){0};
    hmap_init(&bad);
    assert(hmap_put(&bad, 9, 90) == 0);
    bad.tombstones = UINT32_MAX;
    assert(hmap_remove(&bad, 9) == 0);
    assert(bad.tombstones == UINT32_MAX);
    assert(bad.count == 0);

    printf("[fmx_hashmap] PASS: FNV-1a 64-bit + 64-slot full/update + tombstone reuse churn");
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
    parser = argparse.ArgumentParser(description="Verify fmx_hashmap wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_hashmap_") as td:
        work = Path(td)
        diag = work / "fmx_hashmap.diag"
        emit_prefix = work / "fmx_hashmap_lib"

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
