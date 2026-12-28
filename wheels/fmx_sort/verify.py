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
#include <stdlib.h>
#include <string.h>

#include "fmx_sort_lib.h"

static int cmp_i64_ref(const void *pa, const void *pb) {
    int64_t x = *(const int64_t *)pa;
    int64_t y = *(const int64_t *)pb;
    return (x > y) - (x < y);
}

static uint64_t sort_rng(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void fill_adversarial(int64_t *dst, size_t n, int kind, uint64_t *rng) {
    for (size_t i = 0; i < n; ++i) {
        if (kind == 0) {
            dst[i] = (int64_t)i;
        } else if (kind == 1) {
            dst[i] = (int64_t)(n - i) - 3;
        } else if (kind == 2) {
            dst[i] = -7;
        } else if (kind == 3) {
            dst[i] = (int64_t)(i % 13);
        } else if (kind == 4) {
            dst[i] = (int64_t)(i < n - i ? i : n - i);
        } else if (kind == 5) {
            if (i % 2 == 0) {
                dst[i] = INT64_MIN + (int64_t)(i / 2);
            } else {
                dst[i] = INT64_MAX - (int64_t)(i / 2);
            }
        } else if (kind == 6) {
            dst[i] = (int64_t)(sort_rng(rng) % 5ULL) - 2;
        } else {
            dst[i] = (int64_t)sort_rng(rng);
        }
    }
}

static void test_adversarial_sort_orders(void) {
    static const size_t lengths[] = {
        0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33,
        63, 64, 65, 100, 127, 128, 129, 255, 256, 257,
    };
    int64_t src[257];
    int64_t hbuf[257];
    int64_t ibuf[257];
    int64_t ref[257];
    uint64_t rng = 0x0123456789ABCDEFULL;
    size_t nlengths = sizeof(lengths) / sizeof(lengths[0]);

    for (size_t li = 0; li < nlengths; ++li) {
        size_t n = lengths[li];
        for (int kind = 0; kind < 8; ++kind) {
            fill_adversarial(src, n, kind, &rng);
            memcpy(hbuf, src, n * sizeof(int64_t));
            memcpy(ibuf, src, n * sizeof(int64_t));
            memcpy(ref, src, n * sizeof(int64_t));
            qsort(ref, n, sizeof(int64_t), cmp_i64_ref);
            assert(sort_i64_heap(hbuf, n) == 0);
            assert(sort_i64_insertion(ibuf, n) == 0);
            assert(is_sorted_i64(hbuf, n) == 1);
            assert(is_sorted_i64(ibuf, n) == 1);
            assert(memcmp(hbuf, ref, n * sizeof(int64_t)) == 0);
            assert(memcmp(ibuf, ref, n * sizeof(int64_t)) == 0);
            if (n >= 2 && ref[0] != ref[n - 1]) {
                int64_t probe[257];
                memcpy(probe, ref, n * sizeof(int64_t));
                int64_t tmp = probe[0];
                probe[0] = probe[n - 1];
                probe[n - 1] = tmp;
                assert(is_sorted_i64(probe, n) == 0);
            }
        }
    }
}

static void test_seeded_bounds_differential(void) {
    int64_t buf[129];
    uint64_t rng = 0xA5A5F00DFACE1234ULL;
    for (int trial = 0; trial < 600; ++trial) {
        uint64_t r = sort_rng(&rng);
        size_t n = (size_t)(r % 129ULL);
        for (size_t i = 0; i < n; ++i) {
            uint64_t rv = sort_rng(&rng);
            if (rv % 4ULL == 0ULL) {
                buf[i] = (int64_t)(rv % 9ULL) - 4;
            } else {
                buf[i] = (int64_t)(rv >> 1) - (int64_t)(1ULL << 62);
            }
        }
        assert(sort_i64_heap(buf, n) == 0);
        assert(is_sorted_i64(buf, n) == 1);

        int64_t targets[8];
        size_t nt = 0;
        targets[nt++] = INT64_MIN;
        targets[nt++] = INT64_MAX;
        targets[nt++] = 0;
        targets[nt++] = (int64_t)(r % 5ULL) - 2;
        if (n > 0) {
            int64_t t0 = buf[r % n];
            int64_t t1 = buf[(r >> 7) % n];
            targets[nt++] = t0;
            targets[nt++] = t0 == INT64_MAX ? INT64_MAX : t0 + 1;
            targets[nt++] = t1 == INT64_MIN ? INT64_MIN : t1 - 1;
        }
        targets[nt++] = (int64_t)(int32_t)(r >> 17);

        for (size_t ti = 0; ti < nt; ++ti) {
            int64_t target = targets[ti];
            size_t ref_lb = 0;
            while (ref_lb < n && buf[ref_lb] < target) {
                ref_lb++;
            }
            size_t ref_ub = ref_lb;
            while (ref_ub < n && buf[ref_ub] <= target) {
                ref_ub++;
            }
            assert(lower_bound_i64(buf, n, target) == (int64_t)ref_lb);
            assert(upper_bound_i64(buf, n, target) == (int64_t)ref_ub);
            int64_t expect_bs = (ref_lb < n && buf[ref_lb] == target)
                                    ? (int64_t)ref_lb
                                    : -1;
            assert(bsearch_i64(buf, n, target) == expect_bs);
        }
    }
}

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

    test_adversarial_sort_orders();
    test_seeded_bounds_differential();

    // 5. NULL / corrupted slice fail-closed boundary tests
    assert(is_sorted_i64(NULL, 4) == -2);
    assert(sort_i64_heap(NULL, 4) == -2);
    assert(sort_i64_insertion(NULL, 4) == -2);
    assert(lower_bound_i64(NULL, 4, 7) == -2);
    assert(upper_bound_i64(NULL, 4, 7) == -2);
    assert(bsearch_i64(NULL, 4, 7) == -2);
    assert(is_sorted_i64(NULL, 0) == 1);
    assert(sort_i64_heap(NULL, 0) == 0);
    assert(sort_i64_insertion(NULL, 0) == 0);
    assert(lower_bound_i64(NULL, 0, 1) == 0);
    assert(upper_bound_i64(NULL, 0, 1) == 0);
    assert(bsearch_i64(NULL, 0, 1) == -1);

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
