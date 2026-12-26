#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan and freestanding C89/C99/C23 verifier for fmx_bitset."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_bitset.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(
    r"#\s*include\s*<(?:stdio|stdlib|string|pthread)\.h>|\b(?:malloc|calloc|realloc|free|printf)\s*\("
)

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_bitset_lib.h"

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static int64_t ref_popcount(const uint64_t *w, size_t n) {
    int64_t total = 0;
    for (size_t i = 0; i < n; i++) {
        uint64_t v = w[i];
        while (v != 0) {
            total += (int64_t)(v & 1ULL);
            v >>= 1;
        }
    }
    return total;
}

static int64_t ref_ffz(const uint64_t *w, size_t n, size_t limit) {
    size_t cap = n * 64;
    if (limit > cap) {
        limit = cap;
    }
    for (size_t b = 0; b < limit; b++) {
        if (((w[b >> 6] >> (b & 63)) & 1ULL) == 0ULL) {
            return (int64_t)b;
        }
    }
    return -1;
}

static int64_t ref_ffo(const uint64_t *w, size_t n, size_t limit) {
    size_t cap = n * 64;
    if (limit > cap) {
        limit = cap;
    }
    for (size_t b = 0; b < limit; b++) {
        if (((w[b >> 6] >> (b & 63)) & 1ULL) != 0ULL) {
            return (int64_t)b;
        }
    }
    return -1;
}

static void test_empty_slice(void) {
    uint64_t dummy_a = 0;
    uint64_t dummy_b = 0;
    assert(bitset_clear_all(&dummy_a, 0) == 0);
    assert(bitset_set_all(&dummy_a, 0) == 0);
    assert(bitset_popcount(&dummy_a, 0) == 0);
    assert(bitset_find_first_zero(&dummy_a, 0, 64) == -1);
    assert(bitset_find_first_one(&dummy_a, 0, 64) == -1);
    assert(bitset_set(&dummy_a, 0, 0) == -1);
    assert(bitset_clear(&dummy_a, 0, 0) == -1);
    assert(bitset_test(&dummy_a, 0, 0) == -1);
    assert(bitset_set_range(&dummy_a, 0, 0, 0) == 0);
    assert(bitset_set_range(&dummy_a, 0, 0, 1) == -1);
    assert(bitset_and_into(&dummy_a, 0, &dummy_b, 0) == 0);
    assert(bitset_or_into(&dummy_a, 0, &dummy_b, 0) == 0);
}

static void test_exhaustive_bits_and_patterns(void) {
    uint64_t a[4] = {0, 0, 0, 0};

    // Bulk @fill_slice set/clear & popcount
    assert(bitset_set_all(a, 4) == 0);
    assert(bitset_popcount(a, 4) == 256);
    assert(bitset_find_first_zero(a, 4, 256) == -1);
    assert(bitset_find_first_one(a, 4, 256) == 0);
    assert(bitset_find_first_one(a, 4, 0) == -1);
    assert(bitset_find_first_one(a, 4, 999) == 0);

    assert(bitset_clear_all(a, 4) == 0);
    assert(bitset_popcount(a, 4) == 0);
    assert(bitset_find_first_zero(a, 4, 256) == 0);
    assert(bitset_find_first_zero(a, 4, 0) == -1);
    assert(bitset_find_first_zero(a, 4, 999) == 0);
    assert(bitset_find_first_one(a, 4, 256) == -1);

    // Exhaustive single-bit CTZ, test, popcount, limit clamping for every bit 0..255
    for (size_t b = 0; b < 256; b++) {
        assert(bitset_set(a, 4, b) == 0);
        assert(bitset_test(a, 4, b) == 1);
        assert(bitset_popcount(a, 4) == 1);
        assert(bitset_find_first_one(a, 4, 256) == (int64_t)b);
        assert(bitset_find_first_one(a, 4, b) == -1);
        assert(bitset_find_first_one(a, 4, b + 1) == (int64_t)b);
        assert(bitset_clear(a, 4, b) == 0);
        assert(bitset_test(a, 4, b) == 0);
        assert(bitset_popcount(a, 4) == 0);
    }

    // Alternating mask patterns
    const uint64_t patterns[] = {
        0x5555555555555555ULL,
        0xAAAAAAAAAAAAAAAAULL,
        0x0F0F0F0F0F0F0F0FULL,
        0xF0F0F0F0F0F0F0F0ULL,
        0x00FF00FF00FF00FFULL,
        0xFF00FF00FF00FF00ULL,
        0x8000000000000000ULL,
        0x0000000000000001ULL,
    };
    for (size_t i = 0; i < sizeof(patterns) / sizeof(patterns[0]); i++) {
        for (size_t w = 0; w < 4; w++) {
            a[w] = patterns[i];
        }
        assert(bitset_popcount(a, 4) == ref_popcount(a, 4));
        assert(bitset_find_first_zero(a, 4, 256) == ref_ffz(a, 4, 256));
        assert(bitset_find_first_one(a, 4, 256) == ref_ffo(a, 4, 256));
    }

    // OOB single-bit rejections
    assert(bitset_set(a, 4, 256) == -1);
    assert(bitset_clear(a, 4, 256) == -1);
    assert(bitset_test(a, 4, 256) == -1);
    assert(bitset_set(a, 4, SIZE_MAX) == -1);
}

static void test_ranges_and_bitwise_boundaries(void) {
    uint64_t a[4] = {0, 0, 0, 0};
    uint64_t b[4] = {0, 0, 0, 0};

    // Zero-count ranges at boundaries succeed cleanly
    assert(bitset_set_range(a, 4, 0, 0) == 0);
    assert(bitset_set_range(a, 4, 128, 0) == 0);
    assert(bitset_set_range(a, 4, 256, 0) == 0);
    assert(bitset_popcount(a, 4) == 0);

    // Overflow & OOB range rejection
    assert(bitset_set_range(a, 4, 257, 0) == -1);
    assert(bitset_set_range(a, 4, 256, 1) == -1);
    assert(bitset_set_range(a, 4, 250, 10) == -1);
    assert(bitset_set_range(a, 4, 1, SIZE_MAX) == -1);

    // Cross-word ranges
    assert(bitset_set_range(a, 4, 62, 4) == 0);
    assert(bitset_popcount(a, 4) == 4);
    assert(bitset_test(a, 4, 61) == 0);
    assert(bitset_test(a, 4, 62) == 1);
    assert(bitset_test(a, 4, 65) == 1);
    assert(bitset_test(a, 4, 66) == 0);

    assert(bitset_clear_all(a, 4) == 0);
    assert(bitset_set_range(a, 4, 0, 130) == 0);
    assert(bitset_popcount(a, 4) == 130);
    assert(bitset_find_first_zero(a, 4, 130) == -1);
    assert(bitset_find_first_zero(a, 4, 200) == 130);

    // Bitwise AND/OR + mismatched-length rejection
    assert(bitset_clear_all(b, 4) == 0);
    assert(bitset_set_range(b, 4, 120, 30) == 0);
    assert(bitset_and_into(a, 4, b, 3) == -1);
    assert(bitset_or_into(a, 4, b, 3) == -1);
    assert(bitset_and_into(a, 4, b, 4) == 0);
    assert(bitset_popcount(a, 4) == 10);
    assert(bitset_find_first_one(a, 4, 256) == 120);

    assert(bitset_or_into(a, 4, b, 4) == 0);
    assert(bitset_popcount(a, 4) == 30);
}

static void test_differential_stress_512bit(void) {
    uint64_t a[8] = {0};
    uint64_t b[8] = {0};
    uint64_t ref_a[8] = {0};
    uint64_t ref_b[8] = {0};
    uint64_t rng = 0x243F6A8885A308D3ULL;

    for (int step = 0; step < 1000; step++) {
        uint64_t r = xorshift64(&rng);
        uint64_t op = r & 7ULL;
        size_t bit = (size_t)((r >> 8) & 511ULL);
        if (op == 0) {
            assert(bitset_set(a, 8, bit) == 0);
            ref_a[bit >> 6] |= (1ULL << (bit & 63));
        } else if (op == 1) {
            assert(bitset_clear(a, 8, bit) == 0);
            ref_a[bit >> 6] &= ~(1ULL << (bit & 63));
        } else if (op == 2) {
            assert(bitset_set(b, 8, bit) == 0);
            ref_b[bit >> 6] |= (1ULL << (bit & 63));
        } else if (op == 3) {
            size_t cnt = (size_t)((r >> 20) & 63ULL);
            if (bit + cnt > 512) {
                cnt = 512 - bit;
            }
            assert(bitset_set_range(a, 8, bit, cnt) == 0);
            for (size_t k = 0; k < cnt; k++) {
                size_t idx = bit + k;
                ref_a[idx >> 6] |= (1ULL << (idx & 63));
            }
        } else if (op == 4) {
            assert(bitset_and_into(a, 8, b, 8) == 0);
            for (size_t i = 0; i < 8; i++) {
                ref_a[i] &= ref_b[i];
            }
        } else if (op == 5) {
            assert(bitset_or_into(a, 8, b, 8) == 0);
            for (size_t i = 0; i < 8; i++) {
                ref_a[i] |= ref_b[i];
            }
        } else if (op == 6) {
            assert(bitset_clear_all(b, 8) == 0);
            memset(ref_b, 0, sizeof(ref_b));
        } else {
            assert(bitset_set_all(b, 8) == 0);
            memset(ref_b, 0xFF, sizeof(ref_b));
        }

        assert(memcmp(a, ref_a, sizeof(a)) == 0);
        assert(memcmp(b, ref_b, sizeof(b)) == 0);
        size_t lim = (size_t)((r >> 32) % 520ULL);
        assert(bitset_popcount(a, 8) == ref_popcount(ref_a, 8));
        assert(bitset_find_first_zero(a, 8, lim) == ref_ffz(ref_a, 8, lim));
        assert(bitset_find_first_one(a, 8, lim) == ref_ffo(ref_a, 8, lim));
    }
}

static void test_limit_truncation_boundaries(void) {
    uint64_t a[2] = {~0ULL, ~0ULL};
    for (size_t lim = 0; lim <= 129; ++lim) {
        assert(bitset_find_first_zero(a, 2, lim) == -1);
        assert(bitset_find_first_one(a, 2, lim) == (lim == 0 ? -1 : 0));
    }
    a[1] &= ~(1ULL << 2); /* bit 66 is the unique zero */
    assert(bitset_find_first_zero(a, 2, 66) == -1);
    assert(bitset_find_first_zero(a, 2, 67) == 66);
    assert(bitset_find_first_zero(a, 2, 1000) == 66);
    a[1] |= (1ULL << 2);
    a[0] = 0; /* bits 0..63 zero, bit 64+ set */
    for (size_t lim = 0; lim <= 64; ++lim) {
        assert(bitset_find_first_one(a, 2, lim) == -1);
    }
    assert(bitset_find_first_one(a, 2, 65) == 64);
    assert(bitset_find_first_one(a, 2, 1000) == 64);
}

static void test_word_boundary_matrix(void) {
    static const size_t word_counts[] = {1, 2, 3, 5, 8, 17};
    uint64_t a[17];
    uint64_t b[17];
    uint64_t ref_a[17];
    uint64_t ref_b[17];
    uint64_t rng = 0xB7E151628AED2A6BULL;

    for (size_t wi = 0; wi < sizeof(word_counts) / sizeof(word_counts[0]); ++wi) {
        size_t nw = word_counts[wi];
        size_t cap = nw * 64;
        for (size_t i = 0; i < nw; ++i) {
            a[i] = xorshift64(&rng);
            b[i] = xorshift64(&rng);
        }
        memcpy(ref_a, a, nw * sizeof(uint64_t));
        memcpy(ref_b, b, nw * sizeof(uint64_t));
        assert(bitset_popcount(a, nw) == ref_popcount(ref_a, nw));

        /* Limits straddling every word boundary plus capacity clamp */
        for (size_t w = 0; w <= nw; ++w) {
            size_t base = w * 64;
            size_t lims[4];
            size_t nl = 0;
            lims[nl++] = base;
            if (base > 0) {
                lims[nl++] = base - 1;
            }
            if (base + 1 <= cap + 1) {
                lims[nl++] = base + 1;
            }
            lims[nl++] = cap + 5;
            for (size_t li = 0; li < nl; ++li) {
                size_t lim = lims[li];
                assert(bitset_find_first_zero(a, nw, lim) == ref_ffz(ref_a, nw, lim));
                assert(bitset_find_first_one(a, nw, lim) == ref_ffo(ref_a, nw, lim));
            }
        }

        /* Single-bit set/test/clear at word boundaries and OOB */
        size_t probes[8] = {0, 63, 64, 65, 127, cap - 1, cap, cap + 1};
        for (size_t pi = 0; pi < 8; ++pi) {
            size_t bit = probes[pi];
            if (bit >= cap) {
                assert(bitset_set(a, nw, bit) == -1);
                assert(bitset_clear(a, nw, bit) == -1);
                assert(bitset_test(a, nw, bit) == -1);
                continue;
            }
            assert(bitset_set(a, nw, bit) == 0);
            ref_a[bit >> 6] |= (1ULL << (bit & 63));
            assert(bitset_test(a, nw, bit) == 1);
            assert(memcmp(a, ref_a, nw * sizeof(uint64_t)) == 0);
            assert(bitset_popcount(a, nw) == ref_popcount(ref_a, nw));
        }
        for (size_t pi = 0; pi < 8; ++pi) {
            size_t bit = probes[pi];
            if (bit >= cap) {
                continue;
            }
            assert(bitset_clear(a, nw, bit) == 0);
            ref_a[bit >> 6] &= ~(1ULL << (bit & 63));
            assert(bitset_test(a, nw, bit) == 0);
            assert(bitset_popcount(a, nw) == ref_popcount(ref_a, nw));
        }

        /* Cross-word set_range and degenerate/OOB range rejections */
        assert(bitset_clear_all(a, nw) == 0);
        memset(ref_a, 0, nw * sizeof(uint64_t));
        if (nw >= 2) {
            assert(bitset_set_range(a, nw, 63, 2) == 0);
            ref_a[0] |= (1ULL << 63);
            ref_a[1] |= 1ULL;
            assert(memcmp(a, ref_a, nw * sizeof(uint64_t)) == 0);
            assert(bitset_popcount(a, nw) == 2);
            assert(bitset_set_range(a, nw, 62, 4) == 0);
            for (size_t k = 0; k < 4; ++k) {
                size_t idx = 62 + k;
                ref_a[idx >> 6] |= (1ULL << (idx & 63));
            }
            assert(memcmp(a, ref_a, nw * sizeof(uint64_t)) == 0);
            assert(bitset_popcount(a, nw) == 4);
        } else {
            assert(bitset_set_range(a, nw, 63, 1) == 0);
            ref_a[0] |= (1ULL << 63);
            assert(bitset_popcount(a, nw) == 1);
            assert(bitset_set_range(a, nw, 63, 2) == -1);
        }
        assert(bitset_set_range(a, nw, cap, 0) == 0);
        assert(bitset_set_range(a, nw, cap, 1) == -1);
        assert(bitset_set_range(a, nw, cap - 1, 2) == -1);
        assert(bitset_find_first_zero(a, nw, cap) == ref_ffz(ref_a, nw, cap));
        assert(bitset_find_first_one(a, nw, cap) == ref_ffo(ref_a, nw, cap));

        /* Mismatched lengths must be rejected fail-closed */
        assert(bitset_and_into(a, nw, b, nw - 1) == -1);
        assert(bitset_or_into(a, nw, b, nw - 1) == -1);
        assert(bitset_and_into(a, nw - 1, b, nw) == -1);
        assert(bitset_or_into(a, nw - 1, b, nw) == -1);

        /* Same-length AND/OR against independent reference words */
        assert(bitset_clear_all(a, nw) == 0);
        memset(ref_a, 0, nw * sizeof(uint64_t));
        assert(bitset_set_all(b, nw) == 0);
        memset(ref_b, 0xFF, nw * sizeof(uint64_t));
        assert(bitset_or_into(a, nw, b, nw) == 0);
        for (size_t i = 0; i < nw; ++i) {
            ref_a[i] |= ref_b[i];
        }
        assert(memcmp(a, ref_a, nw * sizeof(uint64_t)) == 0);
        assert(bitset_popcount(a, nw) == (int64_t)cap);
        assert(bitset_and_into(a, nw, b, nw) == 0);
        assert(bitset_popcount(a, nw) == (int64_t)cap);
        assert(bitset_find_first_zero(a, nw, cap) == -1);
        assert(bitset_find_first_zero(a, nw, cap + 64) == -1);
        assert(bitset_find_first_one(a, nw, cap) == 0);
    }
}

int main(void) {
    test_empty_slice();
    test_exhaustive_bits_and_patterns();
    test_ranges_and_bitwise_boundaries();
    test_differential_stress_512bit();
    test_limit_truncation_boundaries();
    test_word_boundary_matrix();
    printf(
        "[fmx_bitset] PASS: empty/exhaustive CTZ/overflow/512-bit "
        "differential stress + freestanding c89/c99/c23"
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
        stem = f"fmx_bitset_fs_{std}"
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
            raise RuntimeError(f"fmx_bitset ({std}) leaked hosted headers/symbols")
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
