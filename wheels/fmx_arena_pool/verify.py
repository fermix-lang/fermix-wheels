#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_arena_pool."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_arena_pool.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_arena_pool_lib.h"

int main(void) {
    // 1. BumpArena alignment, scratch mark/restore, and OOM guards
    BumpArena a = {0};
    assert(arena_init(&a, 256) == 0);
    uint64_t off = 0;

    assert(arena_alloc(&a, 13, 1, &off) == 0 && off == 0);
    assert(arena_alloc(&a, 16, 16, &off) == 0 && off == 16);
    assert(arena_used(&a) == 32 && arena_remaining(&a) == 224);

    // Non-power-of-two alignment rejected
    assert(arena_alloc(&a, 8, 3, &off) == -1);
    assert(arena_alloc(&a, 8, 0, &off) == -1);

    // Scoped mark & restore
    uint64_t mark = arena_mark(&a);
    assert(arena_alloc(&a, 128, 64, &off) == 0 && off == 64);
    assert(arena_used(&a) == 192);
    assert(arena_restore(&a, 200) == -3);
    assert(arena_restore(&a, mark) == 0 && arena_used(&a) == 32);

    // Overflow / OOM rejected without mutating offset
    assert(arena_alloc(&a, 225, 1, &off) == -2);
    assert(arena_used(&a) == 32);
    arena_reset(&a);
    assert(arena_used(&a) == 0 && arena_remaining(&a) == 256);

    // 2. Generational SlabPool (64 slots + stale handle / double-free defense)
    SlabPool pool = {0};
    assert(slab_init(&pool) == 0);
    uint64_t handles[64];
    for (int i = 0; i < 64; i++) {
        assert(slab_alloc(&pool, &handles[i]) == 0);
        assert(slab_is_valid(&pool, handles[i]) == 1);
    }
    assert(slab_active_count(&pool) == 64);

    // Pool exhaustion
    uint64_t extra = 0;
    assert(slab_alloc(&pool, &extra) == -2);

    // Free slot 7, verify double-free rejection, realloc slot 7 with bumped generation
    uint64_t old_h7 = handles[7];
    assert(slab_free(&pool, old_h7) == 0);
    assert(slab_is_valid(&pool, old_h7) == 0);
    assert(slab_free(&pool, old_h7) == -4);

    uint64_t new_h7 = 0;
    assert(slab_alloc(&pool, &new_h7) == 0);
    assert((new_h7 & 0xFFFFFFFFULL) == 7ULL);
    assert((new_h7 >> 32) == ((old_h7 >> 32) + 1ULL));
    assert(slab_is_valid(&pool, old_h7) == 0);
    assert(slab_is_valid(&pool, new_h7) == 1);
    assert(slab_free(&pool, old_h7) == -4);
    assert(slab_free(&pool, 0x0000000100000099ULL) == -5);

    printf("[fmx_arena_pool] PASS: aligned bump arena + scratch marks + 64-slot generational slab");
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
    parser = argparse.ArgumentParser(description="Verify fmx_arena_pool wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_arena_pool_") as td:
        work = Path(td)
        diag = work / "fmx_arena_pool.diag"
        emit_prefix = work / "fmx_arena_pool_lib"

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
