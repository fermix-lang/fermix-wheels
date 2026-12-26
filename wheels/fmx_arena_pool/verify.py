#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan and freestanding C89/C99/C23 verifier for fmx_arena_pool."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_arena_pool.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(
    r"#\s*include\s*<(?:stdio|stdlib|string|pthread)\.h>|\b(?:malloc|calloc|realloc|free|printf)\s*\("
)

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_arena_pool_lib.h"

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void test_bump_arena_basics_and_boundaries(void) {
    BumpArena a = {0};
    uint64_t off = 0xDEADBEEFULL;

    // 1. Zero-capacity arena: zero-size alloc succeeds, non-zero fails without mutation
    assert(arena_init(&a, 0) == 0);
    assert(arena_used(&a) == 0 && arena_remaining(&a) == 0);
    assert(arena_alloc(&a, 0, 1, &off) == 0 && off == 0);
    off = 0xBEEFULL;
    assert(arena_alloc(&a, 1, 1, &off) == -2 && off == 0xBEEFULL);
    assert(arena_used(&a) == 0 && arena_remaining(&a) == 0);

    // 2. Standard alignment, mark/restore, and OOM guards
    assert(arena_init(&a, 256) == 0);
    assert(arena_alloc(&a, 13, 1, &off) == 0 && off == 0);
    assert(arena_alloc(&a, 16, 16, &off) == 0 && off == 16);
    assert(arena_used(&a) == 32 && arena_remaining(&a) == 224);

    // Zero-size aligned alloc advances offset to the requested boundary
    assert(arena_alloc(&a, 0, 64, &off) == 0 && off == 64);
    assert(arena_used(&a) == 64 && arena_remaining(&a) == 192);

    // Non-power-of-two alignments rejected without mutating offset or out_offset
    const uint64_t bad_aligns[] = {
        0ULL, 3ULL, 5ULL, 6ULL, 12ULL, 100ULL,
        UINT64_MAX, (1ULL << 63) | 1ULL,
    };
    for (size_t i = 0; i < sizeof(bad_aligns) / sizeof(bad_aligns[0]); i++) {
        off = 0xCAFEULL;
        assert(arena_alloc(&a, 8, bad_aligns[i], &off) == -1);
        assert(off == 0xCAFEULL);
        assert(arena_used(&a) == 64);
    }

    // Nested scratch marks & repeated/invalid restore
    uint64_t m0 = arena_mark(&a);
    assert(m0 == 64);
    assert(arena_alloc(&a, 32, 32, &off) == 0 && off == 64);
    uint64_t m1 = arena_mark(&a);
    assert(m1 == 96);
    assert(arena_alloc(&a, 64, 64, &off) == 0 && off == 128);
    assert(arena_used(&a) == 192);

    // Restore past current offset fails without mutating offset
    assert(arena_restore(&a, 193) == -3 && arena_used(&a) == 192);
    assert(arena_restore(&a, UINT64_MAX) == -3 && arena_used(&a) == 192);
    // Repeated restore to m1, then unwind to m0, then 0
    assert(arena_restore(&a, m1) == 0 && arena_used(&a) == 96);
    assert(arena_restore(&a, m1) == 0 && arena_used(&a) == 96);
    assert(arena_restore(&a, m0) == 0 && arena_used(&a) == 64);
    assert(arena_restore(&a, 0) == 0 && arena_used(&a) == 0);

    // Exact-fit boundary vs off-by-one OOM
    assert(arena_alloc(&a, 256, 1, &off) == 0 && off == 0);
    assert(arena_remaining(&a) == 0);
    assert(arena_alloc(&a, 1, 1, &off) == -2 && arena_used(&a) == 256);
    arena_reset(&a);
    assert(arena_used(&a) == 0 && arena_remaining(&a) == 256);

    assert(arena_alloc(&a, 255, 1, &off) == 0 && off == 0);
    assert(arena_alloc(&a, 2, 1, &off) == -2 && arena_used(&a) == 255);
    assert(arena_alloc(&a, 1, 1, &off) == 0 && off == 255);
    assert(arena_remaining(&a) == 0);

    // Overflow guard: offset + (align - 1) would wrap u64
    assert(arena_init(&a, UINT64_MAX) == 0);
    assert(arena_alloc(&a, 1, 1, &off) == 0 && off == 0);
    off = 0x1234ULL;
    assert(arena_alloc(&a, 1, 1ULL << 63, &off) == 0 && off == (1ULL << 63));
    assert(arena_alloc(&a, 1, 1ULL << 63, &off) == -2);
    assert(arena_used(&a) == (1ULL << 63) + 1ULL);
    assert(arena_alloc(&a, UINT64_MAX, 1, &off) == -2);
}

static void test_bump_arena_stress(void) {
    BumpArena a = {0};
    const uint64_t cap = 65536ULL;
    assert(arena_init(&a, cap) == 0);

    uint64_t rng = 0x9E3779B97F4A7C15ULL;
    uint64_t prev_end = 0;
    uint64_t successes = 0;
    for (int i = 0; i < 2000; i++) {
        uint64_t r = xorshift64(&rng);
        uint64_t align = 1ULL << (r & 7ULL); // 1..128
        uint64_t size = (r >> 8) & 127ULL;
        uint64_t off = 0;
        int64_t rc = arena_alloc(&a, size, align, &off);
        if (rc == 0) {
            assert((off & (align - 1ULL)) == 0);
            assert(off >= prev_end);
            assert(off <= cap && size <= cap - off);
            prev_end = off + size;
            assert(arena_used(&a) == prev_end);
            assert(arena_remaining(&a) == cap - prev_end);
            successes++;
        } else {
            assert(rc == -2);
            assert(arena_used(&a) == prev_end);
        }
        if (arena_remaining(&a) < 16ULL) {
            arena_reset(&a);
            prev_end = 0;
        }
    }
    assert(successes > 1000);
}

static void test_slab_pool_boundaries_and_stress(void) {
    SlabPool pool = {0};
    assert(slab_init(&pool) == 0);
    uint64_t handles[64];
    uint64_t seen_mask = 0;

    for (int i = 0; i < 64; i++) {
        assert(slab_alloc(&pool, &handles[i]) == 0);
        assert(slab_is_valid(&pool, handles[i]) == 1);
        uint64_t idx = handles[i] & 0xFFFFFFFFULL;
        assert(idx < 64ULL);
        assert((seen_mask & (1ULL << idx)) == 0);
        seen_mask |= (1ULL << idx);
    }
    assert(seen_mask == UINT64_MAX);
    assert(slab_active_count(&pool) == 64);

    // Exhaustion does not mutate out_handle
    uint64_t extra = 0x55AA55AAULL;
    assert(slab_alloc(&pool, &extra) == -2 && extra == 0x55AA55AAULL);

    // Double-free, stale generation, zero handle, and out-of-range defense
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

    assert(slab_is_valid(&pool, 0ULL) == 0);
    assert(slab_free(&pool, 0ULL) == -4);
    assert(slab_is_valid(&pool, 0x0000000100000040ULL) == 0);
    assert(slab_free(&pool, 0x0000000100000040ULL) == -5);
    assert(slab_is_valid(&pool, 0x00000001FFFFFFFFULL) == 0);
    assert(slab_free(&pool, 0x00000001FFFFFFFFULL) == -5);

    // Generation wraparound: UINT32_MAX -> 1 (never 0)
    assert(slab_init(&pool) == 0);
    pool.generations[0] = UINT32_MAX;
    uint64_t wrap_h0 = 0;
    assert(slab_alloc(&pool, &wrap_h0) == 0);
    assert((wrap_h0 >> 32) == UINT32_MAX);
    assert((wrap_h0 & 0xFFFFFFFFULL) == 0ULL);
    assert(slab_free(&pool, wrap_h0) == 0);
    uint64_t post_wrap = 0;
    assert(slab_alloc(&pool, &post_wrap) == 0);
    assert((post_wrap >> 32) == 1ULL);
    assert(slab_is_valid(&pool, wrap_h0) == 0);
    assert(slab_free(&pool, wrap_h0) == -4);

    // Re-init clears state and resets all generations to 1
    assert(slab_init(&pool) == 0);
    assert(slab_active_count(&pool) == 0);
    assert(slab_is_valid(&pool, post_wrap) == 0);

    // Deterministic 4,096-op churn stress test tracking every slot generation
    uint64_t live_handle[64];
    uint64_t stale_handle[64];
    uint8_t is_live[64];
    memset(live_handle, 0, sizeof(live_handle));
    memset(stale_handle, 0, sizeof(stale_handle));
    memset(is_live, 0, sizeof(is_live));
    uint32_t expected_active = 0;
    uint64_t rng = 0xD1B54A32D192ED03ULL;

    for (int step = 0; step < 4096; step++) {
        uint64_t r = xorshift64(&rng);
        if ((r & 1ULL) == 0 && expected_active < 64) {
            uint64_t h = 0;
            assert(slab_alloc(&pool, &h) == 0);
            uint64_t idx = h & 0xFFFFFFFFULL;
            assert(idx < 64ULL && is_live[idx] == 0);
            if (stale_handle[idx] != 0) {
                assert(stale_handle[idx] != h);
                assert(slab_is_valid(&pool, stale_handle[idx]) == 0);
                assert(slab_free(&pool, stale_handle[idx]) == -4);
            }
            live_handle[idx] = h;
            is_live[idx] = 1;
            expected_active++;
        } else if (expected_active > 0) {
            uint64_t pick = (r >> 8) & 63ULL;
            while (is_live[pick] == 0) {
                pick = (pick + 1ULL) & 63ULL;
            }
            uint64_t h = live_handle[pick];
            assert(slab_is_valid(&pool, h) == 1);
            assert(slab_free(&pool, h) == 0);
            assert(slab_is_valid(&pool, h) == 0);
            assert(slab_free(&pool, h) == -4);
            stale_handle[pick] = h;
            live_handle[pick] = 0;
            is_live[pick] = 0;
            expected_active--;
        }
        assert(slab_active_count(&pool) == expected_active);
    }
}

static void test_corrupted_c_abi_structs(void) {
    // 1. BumpArena with inconsistent offset > capacity must fail closed:
    //    no unsigned wrap in used/remaining/mark, alloc rejected, restore gated.
    BumpArena bad = {0};
    uint64_t off = 0;
    assert(arena_init(&bad, 64) == 0);
    bad.offset = UINT64_MAX;
    bad.alloc_count = 7;
    assert(arena_used(&bad) == 64);
    assert(arena_remaining(&bad) == 0);
    assert(arena_mark(&bad) == 64);
    off = 0xCAFEULL;
    assert(arena_alloc(&bad, 0, 1, &off) == -2);
    assert(off == 0xCAFEULL);
    assert(arena_alloc(&bad, 1, 16, &off) == -2);
    assert(off == 0xCAFEULL);
    assert(arena_used(&bad) == 64 && arena_remaining(&bad) == 0);
    assert(arena_restore(&bad, 65) == -3);
    assert(arena_restore(&bad, UINT64_MAX) == -3);
    assert(arena_used(&bad) == 64);

    // Restore must reject marks beyond capacity even below a tampered offset.
    bad.offset = 1000;
    bad.capacity = 64;
    assert(arena_restore(&bad, 500) == -3);
    assert(arena_used(&bad) == 64 && arena_remaining(&bad) == 0);
    assert(arena_mark(&bad) == 64);
    assert(arena_restore(&bad, 64) == 0);
    assert(arena_used(&bad) == 64 && arena_remaining(&bad) == 0);

    // Capacity tampered below a previously valid offset.
    assert(arena_init(&bad, 256) == 0);
    assert(arena_alloc(&bad, 64, 1, &off) == 0 && off == 0);
    bad.capacity = 32;
    assert(arena_used(&bad) == 32);
    assert(arena_remaining(&bad) == 0);
    assert(arena_mark(&bad) == 32);
    assert(arena_restore(&bad, 40) == -3);
    assert(arena_alloc(&bad, 0, 1, &off) == -2);
    assert(arena_restore(&bad, 16) == 0);
    assert(arena_used(&bad) == 16 && arena_remaining(&bad) == 16);

    // alloc_count saturation: no unsigned wrap to zero.
    assert(arena_init(&bad, 64) == 0);
    bad.alloc_count = UINT64_MAX;
    assert(arena_alloc(&bad, 8, 8, &off) == 0 && off == 0);
    assert(bad.alloc_count == UINT64_MAX);
    assert(arena_used(&bad) == 8 && arena_remaining(&bad) == 56);
    assert(arena_init(&bad, 64) == 0);
    bad.alloc_count = UINT64_MAX - 1ULL;
    assert(arena_alloc(&bad, 1, 1, &off) == 0);
    assert(bad.alloc_count == UINT64_MAX);
    assert(arena_alloc(&bad, 1, 1, &off) == 0);
    assert(bad.alloc_count == UINT64_MAX);

    // 2. SlabPool with tampered active_count must clamp instead of wrapping.
    SlabPool bp = {0};
    assert(slab_init(&bp) == 0);
    uint64_t h = 0;
    assert(slab_alloc(&bp, &h) == 0);
    assert((h & 0xFFFFFFFFULL) == 0ULL);
    assert(slab_active_count(&bp) == 1);
    bp.active_count = 0;
    assert(slab_free(&bp, h) == 0);
    assert(bp.active_count == 0);
    assert(slab_active_count(&bp) == 0);
    assert(slab_is_valid(&bp, h) == 0);
    assert((bp.occupied_mask & 1ULL) == 0ULL);

    assert(slab_init(&bp) == 0);
    uint64_t h0 = 0;
    assert(slab_alloc(&bp, &h0) == 0);
    bp.active_count = UINT32_MAX;
    uint64_t h1 = 0;
    assert(slab_alloc(&bp, &h1) == 0);
    assert((h1 & 0xFFFFFFFFULL) == 1ULL);
    assert(bp.active_count <= 64U);
    assert(slab_active_count(&bp) == bp.active_count);

    assert(slab_init(&bp) == 0);
    uint64_t hf = 0;
    assert(slab_alloc(&bp, &hf) == 0);
    bp.active_count = UINT32_MAX;
    assert(slab_free(&bp, hf) == 0);
    assert(bp.active_count == 63U);
    assert(slab_active_count(&bp) == 63U);

    bp.active_count = 100U;
    assert(slab_active_count(&bp) == 64U);
    bp.active_count = UINT32_MAX;
    assert(slab_active_count(&bp) == 64U);

    // Tampered zero generation rejected fail-closed and repaired on alloc.
    assert(slab_init(&bp) == 0);
    uint64_t hg = 0;
    assert(slab_alloc(&bp, &hg) == 0);
    assert((hg >> 32) == 1ULL);
    bp.generations[0] = 0;
    uint64_t forged_zero_gen = 0ULL;
    assert(slab_is_valid(&bp, forged_zero_gen) == 0);
    assert(slab_free(&bp, forged_zero_gen) == -4);
    assert(slab_is_valid(&bp, hg) == 0);
    assert(slab_free(&bp, hg) == -4);
    assert(slab_active_count(&bp) == 1U);

    assert(slab_init(&bp) == 0);
    bp.generations[0] = 0;
    uint64_t repaired = 0;
    assert(slab_alloc(&bp, &repaired) == 0);
    assert((repaired & 0xFFFFFFFFULL) == 0ULL);
    assert((repaired >> 32) == 1ULL);
    assert(bp.generations[0] == 1U);
    assert(slab_is_valid(&bp, repaired) == 1);

    // Out-of-range handle indices remain rejected for extreme bit patterns.
    assert(slab_is_valid(&bp, UINT64_MAX) == 0);
    assert(slab_free(&bp, UINT64_MAX) == -5);
}

int main(void) {
    test_bump_arena_basics_and_boundaries();
    test_bump_arena_stress();
    test_slab_pool_boundaries_and_stress();
    test_corrupted_c_abi_structs();
    printf(
        "[fmx_arena_pool] PASS: bump arena overflow/marks/stress + "
        "64-slot slab gen-wrap/churn + freestanding c89/c99/c23"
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


def verify_freestanding_stds(fermix1: Path, cc: list[str], work: Path) -> None:
    for std in ("c89", "c99", "c23"):
        stem = f"fmx_arena_pool_fs_{std}"
        run(
            [
                str(fermix1),
                "emit",
                "--lib",
                "--profile=freestanding",
                f"--c-std={std}",
                str(FMX_SRC),
                str(work / stem),
            ],
            cwd=work,
        )
        c_file = work / f"{stem}.c"
        c_text = c_file.read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c_text):
            raise RuntimeError(f"fmx_arena_pool ({std}) leaked hosted headers/symbols")
        run(
            [
                *cc,
                f"-std={std}",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(c_file),
                "-o",
                str(work / f"{stem}.o"),
            ],
            cwd=work,
        )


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
        verify_freestanding_stds(args.fermix1, cc, work)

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
