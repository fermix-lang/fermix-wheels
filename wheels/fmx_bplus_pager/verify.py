#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix B+ tree pager engine."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_bplus_pager.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_bplus_pager_c99.h"

#define BPT_OK 0
#define BPT_NOT_FOUND (-1)
#define BPT_FULL (-2)
#define BPT_BUFFER (-3)
#define BPT_CORRUPT (-4)
#define PAGE_SIZE 256
#define PAGE_POOL 48

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static uint64_t rng_state = 0x9E3779B97F4A7C15ULL;

static uint64_t rng_next(void) {
    rng_state ^= rng_state >> 12;
    rng_state ^= rng_state << 25;
    rng_state ^= rng_state >> 27;
    return rng_state * 0x2545F4914F6CDD1DULL;
}

static void check_inv(Pager *p, const char *where) {
    int64_t rc = bpt_check_invariants(p);
    if (rc != 0) {
        fprintf(stderr, "invariant failed at %s: %lld\n", where, (long long)rc);
        abort();
    }
}

typedef struct Model {
    int present[512];
    uint64_t keys[512];
    uint64_t vals[512];
    int n;
} Model;

static void model_put(Model *m, uint64_t k, uint64_t v) {
    for (int i = 0; i < m->n; ++i) {
        if (m->keys[i] == k) {
            m->vals[i] = v;
            m->present[i] = 1;
            return;
        }
    }
    assert(m->n < 512);
    m->keys[m->n] = k;
    m->vals[m->n] = v;
    m->present[m->n] = 1;
    m->n++;
}

static int model_del(Model *m, uint64_t k) {
    for (int i = 0; i < m->n; ++i) {
        if (m->keys[i] == k && m->present[i]) {
            m->present[i] = 0;
            return 1;
        }
    }
    return 0;
}

static int model_get(Model *m, uint64_t k, uint64_t *v) {
    for (int i = 0; i < m->n; ++i) {
        if (m->keys[i] == k && m->present[i]) {
            *v = m->vals[i];
            return 1;
        }
    }
    return 0;
}

int main(void) {
    Pager p;
    bpt_init(&p);
    check_inv(&p, "init");
    assert(bpt_page_count(&p) == 0);
    assert(bpt_tree_height(&p) == 0);

    uint64_t val = 0;
    assert(bpt_get(&p, 42, &val) == BPT_NOT_FOUND);
    assert(bpt_delete(&p, 42) == BPT_NOT_FOUND);

    /* 1. Ascending inserts trigger multi-level splits */
    for (uint64_t i = 0; i < 200; ++i) {
        uint64_t k = i * 3 + 1;
        assert(bpt_insert(&p, k, k * 17 + 5) == BPT_OK);
        check_inv(&p, "ascending insert");
        assert(bpt_get(&p, k, &val) == BPT_OK);
        assert(val == k * 17 + 5);
    }
    assert(bpt_tree_height(&p) >= 2);
    assert(bpt_get(&p, 0, &val) == BPT_NOT_FOUND);
    assert(bpt_get(&p, 2, &val) == BPT_NOT_FOUND);

    /* Duplicate key updates in place */
    assert(bpt_insert(&p, 1, 999) == BPT_OK);
    check_inv(&p, "duplicate update");
    assert(bpt_get(&p, 1, &val) == BPT_OK && val == 999);
    assert(bpt_insert(&p, 1, 22) == BPT_OK);
    check_inv(&p, "duplicate restore");
    assert(bpt_get(&p, 1, &val) == BPT_OK && val == 22);

    /* 2. Range scans across many leaves */
    uint64_t keys[256];
    uint64_t vals[256];
    int64_t cnt = bpt_range_scan(&p, 10, 100, keys, 256, vals, 256);
    assert(cnt > 0);
    int64_t expect = 0;
    for (uint64_t i = 0; i < 200; ++i) {
        uint64_t k = i * 3 + 1;
        if (k >= 10 && k <= 100) expect++;
    }
    assert(cnt == expect);
    for (int64_t i = 1; i < cnt; ++i) assert(keys[i] > keys[i - 1]);
    for (int64_t i = 0; i < cnt; ++i) assert(vals[i] == keys[i] * 17 + 5);
    /* Output buffer too small must fail cleanly */
    assert(bpt_range_scan(&p, 0, 1000000, keys, 3, vals, 3) == BPT_BUFFER);
    assert(bpt_range_scan(&p, 0, 1000000, keys, 4, vals, 3) == BPT_BUFFER);
    /* full range returns all 200 */
    cnt = bpt_range_scan(&p, 0, 1000000, keys, 256, vals, 256);
    assert(cnt == 200);
    cnt = bpt_range_scan(&p, 5, 4, keys, 256, vals, 256);
    assert(cnt == 0);

    /* 3. Delete in patterned order, maintaining invariants every step */
    for (uint64_t i = 0; i < 200; ++i) {
        uint64_t k = i * 3 + 1;
        if (i % 2 == 0) {
            assert(bpt_delete(&p, k) == BPT_OK);
            check_inv(&p, "delete even");
            assert(bpt_get(&p, k, &val) == BPT_NOT_FOUND);
            assert(bpt_delete(&p, k) == BPT_NOT_FOUND);
        }
    }
    for (uint64_t i = 0; i < 200; ++i) {
        uint64_t k = i * 3 + 1;
        if (i % 2 == 1) {
            assert(bpt_get(&p, k, &val) == BPT_OK);
            assert(bpt_delete(&p, k) == BPT_OK);
            check_inv(&p, "delete odd");
        }
    }
    assert(bpt_page_count(&p) > 0);
    assert(bpt_range_scan(&p, 0, 1000000, keys, 256, vals, 256) == 0);

    /* 4. Randomized model equivalence with invariant check after every operation */
    bpt_init(&p);
    Model m;
    memset(&m, 0, sizeof(m));
    for (int step = 0; step < 600; ++step) {
        uint64_t k = rng_next() % 300;
        int op = (int)(rng_next() % 100);
        if (op < 55) {
            uint64_t v = rng_next();
            assert(bpt_insert(&p, k, v) == BPT_OK);
            model_put(&m, k, v);
            assert(bpt_get(&p, k, &val) == BPT_OK && val == v);
        } else if (op < 80) {
            int had = model_del(&m, k);
            int64_t rc = bpt_delete(&p, k);
            if (had) assert(rc == BPT_OK);
            else assert(rc == BPT_NOT_FOUND);
        } else {
            uint64_t mv = 0;
            int had = model_get(&m, k, &mv);
            int64_t rc = bpt_get(&p, k, &val);
            if (had) {
                assert(rc == BPT_OK && val == mv);
            } else {
                assert(rc == BPT_NOT_FOUND);
            }
        }
        check_inv(&p, "randomized step");
    }
    /* model range consistency */
    {
        uint64_t lo = 40, hi = 180;
        int exp = 0;
        for (int i = 0; i < m.n; ++i) {
            if (m.present[i] && m.keys[i] >= lo && m.keys[i] <= hi) exp++;
        }
        int64_t got = bpt_range_scan(&p, lo, hi, keys, 256, vals, 256);
        assert(got == exp);
        for (int64_t i = 0; i < got; ++i) {
            uint64_t mv = 0;
            assert(keys[i] >= lo && keys[i] <= hi);
            assert(model_get(&m, keys[i], &mv));
            assert(vals[i] == mv);
        }
    }

    /* 5. CRC-32 corruption detection */
    bpt_init(&p);
    assert(bpt_insert(&p, 100, 200) == BPT_OK);
    check_inv(&p, "corrupt pre");
    p.pages[0 * PAGE_SIZE + 20] ^= 0x5A;
    assert(bpt_check_invariants(&p) != 0);
    assert(bpt_get(&p, 100, &val) == BPT_CORRUPT);

    /* 5b. Valid-CRC leaf next pointing to internal node must return BPT_CORRUPT */
    bpt_init(&p);
    for (uint64_t i = 0; i < 40; ++i) {
        assert(bpt_insert(&p, i * 2 + 1, i) == BPT_OK);
    }
    assert(bpt_tree_height(&p) >= 2);
    {
        uint32_t lf = p.first_leaf;
        uint32_t root_id = (uint32_t)p.root;
        assert(p.pages[lf * PAGE_SIZE + 4] == 1 && p.pages[root_id * PAGE_SIZE + 4] == 2);
        p.pages[lf * PAGE_SIZE + 8] = (uint8_t)(root_id & 0xFFU);
        p.pages[lf * PAGE_SIZE + 9] = (uint8_t)((root_id >> 8) & 0xFFU);
        uint32_t crc = 0xFFFFFFFFU;
        for (size_t off = 4; off < PAGE_SIZE; ++off) {
            crc ^= p.pages[lf * PAGE_SIZE + off];
            for (int b = 0; b < 8; ++b) {
                crc = (crc & 1U) ? ((crc >> 1) ^ 0xEDB88320U) : (crc >> 1);
            }
        }
        crc ^= 0xFFFFFFFFU;
        for (size_t i = 0; i < 4; ++i) {
            p.pages[lf * PAGE_SIZE + i] = (uint8_t)((crc >> (8 * i)) & 0xFFU);
        }
        assert(bpt_range_scan(&p, 0, 1000, keys, 256, vals, 256) == BPT_CORRUPT);
    }

    /* 6. Pool exhaustion stays consistent */
    bpt_init(&p);
    int inserted = 0;
    for (uint64_t i = 0; i < 2000; ++i) {
        int64_t rc = bpt_insert(&p, i * 7 + 3, i);
        if (rc == BPT_FULL) break;
        assert(rc == BPT_OK);
        inserted++;
        if ((i & 15) == 0) check_inv(&p, "capacity");
    }
    check_inv(&p, "capacity final");
    assert(inserted > 100);
    assert(bpt_page_count(&p) <= PAGE_POOL);
    for (int64_t i = 0; i < inserted; ++i) {
        assert(bpt_get(&p, (uint64_t)i * 7 + 3, &val) == BPT_OK);
        assert(val == (uint64_t)i);
    }
    assert(bpt_insert(&p, 999999, 1) == BPT_FULL);

    /* 7. Tampered Pager metadata fields fail closed / clamp safely */
    Pager good;
    bpt_init(&good);
    for (uint64_t i = 0; i < 30; ++i) {
        assert(bpt_insert(&good, i * 5 + 1, i * 9 + 2) == BPT_OK);
    }
    assert(good.page_count > 1 && good.page_count < (uint32_t)PAGE_POOL);
    check_inv(&good, "tamper baseline");

    p = good;
    p.page_count = UINT32_MAX;
    assert(bpt_page_count(&p) <= (uint32_t)PAGE_POOL);
    assert(bpt_tree_height(&p) == -1);
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_insert(&p, 7777, 1) == BPT_CORRUPT);
    assert(bpt_delete(&p, 1) == BPT_CORRUPT);
    assert(bpt_range_scan(&p, 0, 100000, keys, 256, vals, 256) == BPT_CORRUPT);
    assert(bpt_check_invariants(&p) != 0);

    p = good;
    p.root = 100000;
    assert(bpt_tree_height(&p) == -1);
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_insert(&p, 7777, 1) == BPT_CORRUPT);
    assert(bpt_delete(&p, 1) == BPT_CORRUPT);
    assert(bpt_range_scan(&p, 0, 100000, keys, 256, vals, 256) == BPT_CORRUPT);
    assert(bpt_check_invariants(&p) != 0);

    p = good;
    p.root = -2;
    assert(bpt_tree_height(&p) == -1);
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_insert(&p, 7777, 1) == BPT_CORRUPT);
    assert(bpt_delete(&p, 1) == BPT_CORRUPT);
    assert(bpt_range_scan(&p, 0, 100000, keys, 256, vals, 256) == BPT_CORRUPT);
    assert(bpt_check_invariants(&p) != 0);

    p = good;
    p.root = (int32_t)p.page_count;
    assert(bpt_tree_height(&p) == -1);
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_insert(&p, 7777, 1) == BPT_CORRUPT);
    assert(bpt_delete(&p, 1) == BPT_CORRUPT);
    assert(bpt_range_scan(&p, 0, 100000, keys, 256, vals, 256) == BPT_CORRUPT);
    assert(bpt_check_invariants(&p) != 0);

    p = good;
    p.free_head = 9999;
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_insert(&p, 7777, 1) == BPT_CORRUPT);
    assert(bpt_delete(&p, 1) == BPT_CORRUPT);
    assert(bpt_check_invariants(&p) != 0);

    p = good;
    p.first_leaf = 1000;
    assert(bpt_range_scan(&p, 0, 100000, keys, 256, vals, 256) == BPT_CORRUPT);
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_check_invariants(&p) != 0);

    p = good;
    p.root = -1;
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_tree_height(&p) == -1);
    assert(bpt_check_invariants(&p) != 0);

    p = good;
    p.page_count = (uint32_t)PAGE_POOL + 1U;
    assert(bpt_page_count(&p) == (uint32_t)PAGE_POOL);
    assert(bpt_get(&p, 1, &val) == BPT_CORRUPT);
    assert(bpt_check_invariants(&p) != 0);

    printf("[fmx_bplus_pager] PASS: inserts/splits/range/delete/random-model + "
           "CRC-32 + capacity invariants");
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
    parser = argparse.ArgumentParser(description="Verify fmx_bplus_pager wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_bplus_pager_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_bplus_pager_{std}"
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
                raise RuntimeError(f"fmx_bplus_pager ({std}) leaked hosted headers/symbols")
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
                str(work / "fmx_bplus_pager_c99.c"),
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
