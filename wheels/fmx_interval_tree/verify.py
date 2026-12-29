#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix augmented red-black interval tree."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_interval_tree.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_interval_tree_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static void check_tree(IntervalTree *t) {
    uint32_t err = it_validate(t);
    if (err != 0) {
        fprintf(stderr, "it_validate failed: %u\n", err);
        abort();
    }
    uint32_t h = it_height(t);
    uint32_t n = t->count;
    uint32_t maxh = 1;
    uint32_t p = 1;
    while (p < n + 1) {
        p <<= 1;
        maxh += 2;
    }
    assert(h <= maxh);
}

/* Independent simple sorted-array reference model */
typedef struct Model {
    int n;
    uint64_t s[128];
    uint64_t e[128];
} Model;

static void model_sort(Model *m) {
    for (int i = 1; i < m->n; ++i) {
        uint64_t cs = m->s[i], ce = m->e[i];
        int j = i - 1;
        while (j >= 0 && m->s[j] > cs) {
            m->s[j + 1] = m->s[j];
            m->e[j + 1] = m->e[j];
            j--;
        }
        m->s[j + 1] = cs;
        m->e[j + 1] = ce;
    }
}

static void model_add(Model *m, uint64_t s, uint64_t e) {
    uint64_t ns = s, ne = e;
    int k = 0;
    while (k < m->n) {
        if (m->s[k] <= ne && m->e[k] >= ns) {
            if (m->s[k] < ns) ns = m->s[k];
            if (m->e[k] > ne) ne = m->e[k];
            for (int j = k; j + 1 < m->n; ++j) {
                m->s[j] = m->s[j + 1];
                m->e[j] = m->e[j + 1];
            }
            m->n--;
            k = 0;
        } else {
            k++;
        }
    }
    assert(m->n < 128);
    m->s[m->n] = ns;
    m->e[m->n] = ne;
    m->n++;
    model_sort(m);
}

static void model_remove(Model *m, uint64_t s, uint64_t e) {
    uint64_t keep_s[128], keep_e[128];
    int kn = 0;
    for (int k = 0; k < m->n; ++k) {
        uint64_t os = m->s[k], oe = m->e[k];
        if (os < e && oe > s) {
            if (os < s) { keep_s[kn] = os; keep_e[kn] = s; kn++; }
            if (oe > e) { keep_s[kn] = e; keep_e[kn] = oe; kn++; }
        } else {
            keep_s[kn] = os; keep_e[kn] = oe; kn++;
        }
    }
    m->n = kn;
    for (int k = 0; k < kn; ++k) { m->s[k] = keep_s[k]; m->e[k] = keep_e[k]; }
    model_sort(m);
}

static uint32_t model_query_count(Model *m, uint64_t qs, uint64_t qe) {
    uint32_t c = 0;
    if (qs >= qe) return 0;
    for (int k = 0; k < m->n; ++k) {
        if (m->s[k] < qe && m->e[k] > qs) c++;
    }
    return c;
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;
static uint64_t rng_next(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1DULL;
}

static void model_rebuild(Model *m, const IntervalTree *t) {
    m->n = 0;
    for (int i = 0; i < 128; ++i) {
        if (t->used[i] != 0) {
            assert(m->n < 128);
            m->s[m->n] = t->start[i];
            m->e[m->n] = t->end[i];
            m->n++;
        }
    }
    assert((int)t->count == m->n);
    model_sort(m);
}

static void test_degenerate_and_extreme_intervals(void) {
    IntervalTree t;
    it_init(&t);
    check_tree(&t);

    /* Empty/inverted ranges are rejected and leave tree untouched */
    assert(it_add(&t, 0, 0) == -1);
    assert(it_add(&t, 5, 4) == -1);
    assert(it_add(&t, UINT64_MAX, UINT64_MAX) == -1);
    assert(it_remove(&t, 0, 0) == -1);
    assert(it_remove(&t, 9, 4) == -1);
    assert(it_remove(&t, UINT64_MAX, UINT64_MAX) == -1);
    check_tree(&t);
    assert(t.count == 0);

    /* Adjacent width-1 intervals coalesce across a chain */
    assert(it_add(&t, 10, 11) == 0);
    assert(it_add(&t, 11, 12) == 0);
    assert(it_add(&t, 9, 10) == 0);
    check_tree(&t);
    assert(t.count == 1);
    IntervalResult r = it_query(&t, 9, 12);
    assert(r.found == 1 && r.start == 9 && r.end == 12 && r.count == 1);

    /* Removing an interior single point splits into two width-1 pieces */
    assert(it_remove(&t, 10, 11) == 1);
    check_tree(&t);
    assert(t.count == 2);
    r = it_query(&t, 9, 12);
    assert(r.count == 2);
    r = it_query(&t, 9, 10);
    assert(r.found == 1 && r.start == 9 && r.end == 10);
    r = it_query(&t, 11, 12);
    assert(r.found == 1 && r.start == 11 && r.end == 12);
    assert(it_remove(&t, 0, 100) == 2);
    check_tree(&t);
    assert(t.count == 0);

    /* Removing a non-overlapping range returns 0 without mutation */
    assert(it_add(&t, 100, 110) == 0);
    assert(it_remove(&t, 0, 50) == 0);
    assert(it_remove(&t, 110, 120) == 0);
    assert(it_remove(&t, 105, 106) == 1);
    check_tree(&t);
    assert(t.count == 2);
    assert(it_remove(&t, 0, 200) == 2);
    check_tree(&t);
    assert(t.count == 0);

    /* Near-overflow and full uint64 range handling */
    assert(it_add(&t, UINT64_MAX - 10, UINT64_MAX) == 0);
    assert(it_add(&t, UINT64_MAX - 20, UINT64_MAX - 10) == 0);
    check_tree(&t);
    assert(t.count == 1);
    r = it_query(&t, UINT64_MAX - 20, UINT64_MAX - 10);
    assert(r.found == 1 && r.start == UINT64_MAX - 20 && r.end == UINT64_MAX);
    assert(it_remove(&t, UINT64_MAX - 1, UINT64_MAX) == 1);
    check_tree(&t);
    r = it_query(&t, UINT64_MAX - 2, UINT64_MAX - 1);
    assert(r.found == 1 && r.start == UINT64_MAX - 20 && r.end == UINT64_MAX - 1);
    assert(it_add(&t, 0, UINT64_MAX) == 0); /* merges into [0, UINT64_MAX) */
    check_tree(&t);
    assert(t.count == 1);
    r = it_query(&t, 0, 1);
    assert(r.found == 1 && r.start == 0 && r.end == UINT64_MAX);
    r = it_query(&t, UINT64_MAX - 1, UINT64_MAX);
    assert(r.found == 1 && r.count == 1);
    r = it_query(&t, 5, 5);
    assert(r.found == 0 && r.count == 0);
    r = it_query(&t, 9, 4);
    assert(r.found == 0 && r.count == 0);
    assert(it_remove(&t, 0, UINT64_MAX) == 1);
    check_tree(&t);
    assert(t.count == 0);
}

static void test_capacity_split_and_saturation(void) {
    IntervalTree t;
    it_init(&t);
    for (int i = 0; i < 128; ++i) {
        uint64_t s = (uint64_t)i * 8;
        assert(it_add(&t, s, s + 4) == 0);
        check_tree(&t);
    }
    assert(t.count == 128);

    /* Splitting at capacity needs one more node: rejected fail-closed */
    assert(it_remove(&t, 8 * 7 + 1, 8 * 7 + 2) == -2);
    check_tree(&t);
    assert(t.count == 128);
    IntervalResult r = it_query(&t, 56, 60);
    assert(r.found == 1 && r.start == 56 && r.end == 60 && r.count == 1);

    /* Full removal frees a node, then the interval can be re-added */
    assert(it_remove(&t, 56, 60) == 1);
    check_tree(&t);
    assert(t.count == 127);
    assert(it_remove(&t, 57, 58) == 0);
    assert(it_add(&t, 56, 60) == 0);
    check_tree(&t);
    assert(t.count == 128);

    /* Merge-before-insert still succeeds at capacity */
    assert(it_add(&t, 0, 20) == 0); /* merges [0,4), [8,12), [16,20) */
    check_tree(&t);
    assert(t.count == 126);
    r = it_query(&t, 0, 20);
    assert(r.found == 1 && r.start == 0 && r.end == 20 && r.count == 1);
    assert(it_add(&t, 20, 24) == 0); /* bridges [0,20) and [24,28) */
    check_tree(&t);
    assert(t.count == 125);
    r = it_query(&t, 0, 28);
    assert(r.found == 1 && r.start == 0 && r.end == 28 && r.count == 1);
}

static void test_high_range_seeded_model(void) {
    IntervalTree t;
    it_init(&t);
    Model m;
    memset(&m, 0, sizeof(m));
    for (int step = 0; step < 1200; ++step) {
        uint64_t r = rng_next();
        uint64_t a;
        if ((r & 1ULL) != 0) {
            a = (r & 0xFFFFFFFFFFFFF000ULL);
        } else {
            a = (r >> 4) % 600ULL;
        }
        uint64_t b = (rng_next() % 24ULL) + 1ULL;
        int op = (int)((r >> 9) % 100ULL);
        if (op < 60) {
            int64_t rc = it_add(&t, a, a + b);
            if (rc == 0) {
                model_add(&m, a, a + b);
            } else {
                assert(rc == -2);
            }
        } else if (op < 85) {
            uint64_t w = (rng_next() % b) + 1ULL;
            uint64_t lo = a + (rng_next() % (b - w + 1ULL));
            int64_t rc = it_remove(&t, lo, lo + w);
            if (rc >= 0) {
                model_remove(&m, lo, lo + w);
            } else {
                assert(rc == -2);
                model_rebuild(&m, &t);
            }
        } else {
            uint64_t qs = a + (rng_next() % 8ULL);
            uint64_t qe = qs + (rng_next() % 40ULL);
            IntervalResult q = it_query(&t, qs, qe);
            uint32_t expected = model_query_count(&m, qs, qe);
            assert(q.count == expected);
            if (q.found) {
                int ok = 0;
                for (int k = 0; k < m.n; ++k) {
                    if (m.s[k] == q.start && m.e[k] == q.end) {
                        ok = 1;
                    }
                }
                assert(ok && q.start < qe && q.end > qs);
            } else {
                assert(expected == 0);
            }
        }
        check_tree(&t);
        assert((int)t.count == m.n);
    }
}

int main(void) {
    IntervalTree t;
    it_init(&t);
    check_tree(&t);
    assert(t.count == 0);

    /* 1. Basic insert, overlap/adjacent coalescing */
    assert(it_add(&t, 0, 10) == 0);
    check_tree(&t);
    assert(it_add(&t, 5, 15) == 0);
    check_tree(&t);
    assert(t.count == 1);
    IntervalResult r = it_query(&t, 0, 1);
    assert(r.found == 1 && r.start == 0 && r.end == 15 && r.count == 1);
    assert(it_add(&t, 15, 20) == 0); /* adjacent coalesce */
    check_tree(&t);
    assert(t.count == 1);
    r = it_query(&t, 19, 21);
    assert(r.found == 1 && r.start == 0 && r.end == 20);
    r = it_query(&t, 20, 21);
    assert(r.found == 0 && r.count == 0);
    r = it_query(&t, 0, 20);
    assert(r.count == 1);
    r = it_query(&t, 10, 10);
    assert(r.found == 0);

    /* 2. Remove split and trim */
    assert(it_remove(&t, 5, 10) == 1);
    check_tree(&t);
    assert(t.count == 2);
    r = it_query(&t, 0, 20);
    assert(r.count == 2);
    r = it_query(&t, 7, 8);
    assert(r.count == 0);
    r = it_query(&t, 0, 5);
    assert(r.found == 1 && r.start == 0 && r.end == 5);
    r = it_query(&t, 10, 20);
    assert(r.found == 1 && r.start == 10 && r.end == 20);
    assert(it_remove(&t, 0, 3) == 1);
    check_tree(&t);
    r = it_query(&t, 0, 5);
    assert(r.found == 1 && r.start == 3 && r.end == 5);
    assert(it_remove(&t, 3, 20) == 2);
    check_tree(&t);
    assert(t.count == 0);

    /* 3. Adversarial ranges / boundaries */
    assert(it_add(&t, 5, 5) == -1);
    assert(it_add(&t, 9, 4) == -1);
    assert(it_remove(&t, 9, 4) == -1);
    assert(it_remove(&t, 0, 10) == 0);
    assert(it_add(&t, 0, 0xFFFFFFFFFFFFFFFFULL) == 0);
    check_tree(&t);
    r = it_query(&t, 0xFFFFFFFFFFFFFFFEULL, 0xFFFFFFFFFFFFFFFFULL);
    assert(r.found == 1 && r.start == 0 && r.end == 0xFFFFFFFFFFFFFFFFULL);
    assert(it_remove(&t, 0, 0xFFFFFFFFFFFFFFFFULL) == 1);
    check_tree(&t);

    /* 4. Capacity boundary: 128 disjoint intervals, 129th rejected */
    it_init(&t);
    for (int i = 0; i < 128; ++i) {
        assert(it_add(&t, (uint64_t)i * 2, (uint64_t)i * 2 + 1) == 0);
        check_tree(&t);
    }
    assert(t.count == 128);
    assert(it_add(&t, 1000, 1001) == -2);
    assert(it_remove(&t, 0, 1) == 1);
    check_tree(&t);
    assert(it_add(&t, 1000, 1001) == 0);
    check_tree(&t);

    /* 4b. Corrupted C-ABI struct bounds are rejected fail-closed */
    it_init(&t);
    assert(it_add(&t, 10, 20) == 0);
    int used_idx = -1;
    for (int i = 0; i < 128; ++i) {
        if (t.used[i] != 0) {
            used_idx = i;
            break;
        }
    }
    assert(used_idx >= 0);

    IntervalTree bad = t;
    bad.count = 129;
    assert(it_validate(&bad) == 7);
    bad = t;
    bad.count = UINT32_MAX;
    assert(it_validate(&bad) == 7);
    bad = t;
    bad.root = 128;
    assert(it_validate(&bad) == 1);
    bad = t;
    bad.root = -2;
    assert(it_validate(&bad) == 1);
    bad = t;
    bad.left[used_idx] = 128;
    assert(it_validate(&bad) == 1);
    bad = t;
    bad.right[used_idx] = -2;
    assert(it_validate(&bad) == 1);
    bad = t;
    bad.parent[used_idx] = 128;
    assert(it_validate(&bad) == 1);
    bad = t;
    bad.parent[used_idx] = -2;
    assert(it_validate(&bad) == 1);

    /* Read-only queries reject corrupted roots/links/cycles fail-closed */
    bad = t;
    bad.root = 128;
    IntervalResult bq = it_query(&bad, 0, 100);
    assert(bq.found == 0 && bq.count == 0);
    assert(it_height(&bad) == 0);
    bad = t;
    bad.left[used_idx] = 128;
    bad.right[used_idx] = 128;
    bq = it_query(&bad, 0, 100);
    assert(bq.found == 0 && bq.count == 0);
    assert(it_height(&bad) == 0);

    /* Corrupted 2-node cyclic IntervalTree terminates cleanly and returns empty/0 */
    IntervalTree cyc;
    it_init(&cyc);
    cyc.root = 0;
    cyc.count = 2;
    cyc.used[0] = 1;
    cyc.used[1] = 1;
    cyc.start[0] = 0;
    cyc.end[0] = 10;
    cyc.max_end[0] = 10;
    cyc.left[0] = 1;
    cyc.right[0] = -1;
    cyc.parent[0] = -1;
    cyc.color[0] = 1;
    cyc.start[1] = 0;
    cyc.end[1] = 10;
    cyc.max_end[1] = 10;
    cyc.left[1] = 0;
    cyc.right[1] = -1;
    cyc.parent[1] = 0;
    cyc.color[1] = 1;
    assert(it_validate(&cyc) != 0);
    bq = it_query(&cyc, 0, 10);
    assert(bq.found == 0 && bq.count == 0);
    assert(it_height(&cyc) == 0);

    /* Mutating entry points reject corrupted state fail-closed */
    bad = t;
    bad.root = 128;
    assert(it_add(&bad, 0, 5) == -3);
    assert(it_remove(&bad, 0, 5) == -3);
    bad = t;
    bad.left[used_idx] = 128;
    assert(it_add(&bad, 100, 105) == -3);
    assert(it_remove(&bad, 10, 20) == -3);
    bad = t;
    bad.right[used_idx] = -2;
    assert(it_add(&bad, 100, 105) == -3);
    assert(it_remove(&bad, 10, 20) == -3);
    bad = t;
    bad.parent[used_idx] = 128;
    assert(it_remove(&bad, 10, 20) == -3);
    bad = t;
    bad.count = 129;
    assert(it_add(&bad, 100, 105) == -3);
    assert(it_remove(&bad, 10, 20) == -3);

    /* NULL pointers fail closed under ASan/UBSan */
    assert(it_add(NULL, 0, 1) == -3);
    assert(it_remove(NULL, 0, 1) == -3);
    IntervalResult nr = it_query(NULL, 0, 1);
    assert(nr.found == 0 && nr.count == 0);
    assert(it_height(NULL) == 0);
    assert(it_validate(NULL) != 0);
    it_init(NULL);

    /* 5. Deterministic randomized model equivalence + per-step invariants */
    it_init(&t);
    Model m;
    memset(&m, 0, sizeof(m));
    for (int step = 0; step < 2500; ++step) {
        uint64_t a = rng_next() % 300;
        uint64_t b = rng_next() % 12 + 1;
        int op = (int)(rng_next() % 100);
        if (op < 60) {
            int64_t rc = it_add(&t, a, a + b);
            if (rc == 0) model_add(&m, a, a + b);
            else assert(rc == -2);
        } else if (op < 88) {
            int64_t rc = it_remove(&t, a, a + b / 2 + 1);
            if (rc >= 0) model_remove(&m, a, a + b / 2 + 1);
            else assert(rc == -2);
        } else {
            uint64_t qe = a + (rng_next() % 40);
            IntervalResult q = it_query(&t, a, qe);
            uint32_t expected = model_query_count(&m, a, qe);
            assert(q.count == expected);
            if (q.found) {
                int ok = 0;
                for (int k = 0; k < m.n; ++k) {
                    if (m.s[k] == q.start && m.e[k] == q.end) ok = 1;
                }
                assert(ok && q.start < qe && q.end > a);
            } else {
                assert(expected == 0);
            }
        }
        check_tree(&t);
        assert((int)t.count == m.n);
        /* Every model interval must be present and ordered exactly */
        int idx = 0;
        /* engine stores intervals non-overlapping; query each model range */
        for (int k = 0; k < m.n; ++k) {
            IntervalResult q = it_query(&t, m.s[k], m.s[k] + 1);
            assert(q.found == 1 && q.start == m.s[k] && q.end == m.e[k]);
            (void)idx;
        }
    }

    test_degenerate_and_extreme_intervals();
    test_capacity_split_and_saturation();
    test_high_range_seeded_model();

    printf(
        "[fmx_interval_tree] PASS: coalesce/split/overlap + 2500-step model equivalence + "
        "RB/max_end/height invariants"
    );
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_interval_tree wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_interval_tree_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_interval_tree_{std}"
            run(
                [
                    str(args.fermix1),
                    "emit",
                    "--lib",
                    "--profile=freestanding",
                    f"--c-std={std}",
                    str(FMX_SRC),
                    str(work / stem),
                ],
                cwd=work,
            )
            c_text = (work / f"{stem}.c").read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(f"fmx_interval_tree ({std}) leaked hosted headers/symbols")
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
                    str(work / f"{stem}.c"),
                    "-o",
                    str(work / f"{stem}.o"),
                ],
                cwd=work,
            )

        host_c = work / "host.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        exe = work / "host"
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
                str(host_c),
                str(work / "fmx_interval_tree_c99.c"),
                "-o",
                str(exe),
            ],
            cwd=work,
        )
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        res = subprocess.run([str(exe)], cwd=str(work), capture_output=True, text=True, env=env)
        print(res.stdout.strip())
        if res.returncode != 0:
            raise RuntimeError(f"host failed: {res.stderr}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
