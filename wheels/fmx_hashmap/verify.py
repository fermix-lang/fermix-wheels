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

static uint64_t ref_fnv1a64(const uint8_t *data, size_t len) {
    uint64_t h = 0xCBF29CE484222325ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t splitmix_step(uint64_t *state) {
    uint64_t z = (*state += 0x9E3779B97F4A7C15ULL);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

static void check_hmap_struct_invariants(const HashMap64 *m) {
    assert(m->count <= 64);
    assert(m->tombstones <= 64);
    assert((uint64_t)m->count + (uint64_t)m->tombstones <= 64);
    uint32_t occupied = 0;
    uint32_t tombstones = 0;
    for (int i = 0; i < 64; ++i) {
        assert(m->states[i] <= 2);
        if (m->states[i] == 1) {
            occupied++;
        } else if (m->states[i] == 2) {
            tombstones++;
        }
    }
    assert(occupied == m->count);
    assert(tombstones == m->tombstones);
}

static void test_fnv1a_seeded_differential(void) {
    uint8_t buf[256];
    for (int i = 0; i < 256; ++i) {
        buf[i] = (uint8_t)i;
    }
    assert(hmap_hash_bytes(buf, 256) == ref_fnv1a64(buf, 256));
    uint64_t rng = 0x6C62272E07BB0142ULL;
    for (int trial = 0; trial < 500; ++trial) {
        uint64_t r = splitmix_step(&rng);
        size_t len = (size_t)(r % 96ULL);
        for (size_t i = 0; i < len; ++i) {
            buf[i] = (uint8_t)(splitmix_step(&rng) & 0xFFULL);
        }
        assert(hmap_hash_bytes(buf, len) == ref_fnv1a64(buf, len));
    }
}

static void test_seeded_churn_model(void) {
    uint64_t ref_keys[64];
    int64_t ref_vals[64];
    int ref_n = 0;
    memset(ref_keys, 0, sizeof(ref_keys));
    memset(ref_vals, 0, sizeof(ref_vals));

    HashMap64 m;
    hmap_init(&m);
    uint64_t rng = 0x0DDB1A5E5BADC0DEULL;
    int saw_full = 0;
    int saw_update = 0;
    int saw_remove = 0;
    int saw_miss = 0;
    int saw_clear = 0;

    /* Warm-up to capacity so churn exercises full rejection and tombstone reuse */
    for (uint64_t k = 0; k < 64; ++k) {
        assert(hmap_put(&m, k, (int64_t)k) == 0);
        ref_keys[ref_n] = k;
        ref_vals[ref_n] = (int64_t)k;
        ref_n++;
    }
    assert(hmap_put(&m, 64, 1) == -2);
    check_hmap_struct_invariants(&m);
    saw_full++;

    for (int step = 0; step < 2000; ++step) {
        uint64_t r = splitmix_step(&rng);
        uint64_t key = (r >> 8) % 96ULL;
        int64_t val = (int64_t)((r >> 20) % 100000ULL) - 50000;
        int op = (int)(r % 100ULL);

        int slot = -1;
        for (int i = 0; i < ref_n; ++i) {
            if (ref_keys[i] == key) {
                slot = i;
                break;
            }
        }

        if (op < 48) {
            int64_t rc = hmap_put(&m, key, val);
            if (slot >= 0) {
                assert(rc == 1);
                ref_vals[slot] = val;
                saw_update++;
            } else if (ref_n == 64) {
                assert(rc == -2);
                saw_full++;
            } else {
                assert(rc == 0);
                ref_keys[ref_n] = key;
                ref_vals[ref_n] = val;
                ref_n++;
            }
        } else if (op < 75) {
            int64_t rc = hmap_remove(&m, key);
            if (slot >= 0) {
                assert(rc == 0);
                ref_keys[slot] = ref_keys[ref_n - 1];
                ref_vals[slot] = ref_vals[ref_n - 1];
                ref_n--;
                saw_remove++;
            } else {
                assert(rc == -1);
                saw_miss++;
            }
        } else if (op < 99) {
            int64_t out = 0x5A5A5A5A5A5A5A5ALL;
            int64_t got = hmap_get(&m, key, &out);
            if (slot >= 0) {
                assert(got == 0 && out == ref_vals[slot]);
                assert(hmap_contains(&m, key) == 1);
            } else {
                assert(got == -1);
                assert(hmap_contains(&m, key) == 0);
            }
        } else {
            hmap_clear(&m);
            ref_n = 0;
            saw_clear++;
        }

        assert(hmap_len(&m) == (uint32_t)ref_n);
        check_hmap_struct_invariants(&m);

        if (step % 10 == 0) {
            for (int i = 0; i < ref_n; ++i) {
                int64_t out = 0;
                assert(hmap_get(&m, ref_keys[i], &out) == 0);
                assert(out == ref_vals[i]);
                assert(hmap_contains(&m, ref_keys[i]) == 1);
            }
        }
    }
    assert(saw_full > 0 && saw_update > 0 && saw_remove > 0);
    assert(saw_miss > 0 && saw_clear > 0);

    for (int i = 0; i < ref_n; ++i) {
        int64_t out = 0;
        assert(hmap_get(&m, ref_keys[i], &out) == 0 && out == ref_vals[i]);
    }
}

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

    // 4. Corrupted C-ABI struct: count/tombstones inconsistencies must fail closed (-3)
    HashMap64 bad = {0};
    hmap_init(&bad);
    assert(hmap_put(&bad, 42, 4242) == 0);
    // 4a. m.count mismatching actual SLOT_OCCUPIED count
    bad.count = 0;
    assert(hmap_put(&bad, 77, 777) == -3);
    assert(hmap_get(&bad, 42, &out) == -3);
    assert(hmap_remove(&bad, 42) == -3);
    assert(hmap_contains(&bad, 42) == -3);
    assert(hmap_len(&bad) == 0);
    assert(bad.count == 0);
    assert(bad.tombstones == 0);

    // 4b. SLOT_TOMBSTONE present with m.tombstones == 0 (must not underflow 0 -> 0xFFFFFFFF)
    bad = (HashMap64){0};
    hmap_init(&bad);
    assert(hmap_put(&bad, 42, 4242) == 0);
    assert(hmap_remove(&bad, 42) == 0);
    assert(bad.tombstones == 1);
    bad.tombstones = 0;
    assert(hmap_put(&bad, 77, 777) == -3);
    assert(hmap_get(&bad, 77, &out) == -3);
    assert(hmap_remove(&bad, 77) == -3);
    assert(hmap_contains(&bad, 77) == -3);
    assert(hmap_len(&bad) == 0);
    assert(bad.tombstones == 0);

    // 4c. m.tombstones > HMAP_CAP (65 and UINT32_MAX) and count + tombstones > HMAP_CAP
    bad = (HashMap64){0};
    hmap_init(&bad);
    assert(hmap_put(&bad, 9, 90) == 0);
    bad.tombstones = 65;
    assert(hmap_put(&bad, 10, 100) == -3);
    assert(hmap_get(&bad, 9, &out) == -3);
    assert(hmap_remove(&bad, 9) == -3);
    assert(hmap_contains(&bad, 9) == -3);
    assert(hmap_len(&bad) == 0);
    assert(bad.tombstones == 65);
    assert(bad.count == 1);

    bad.tombstones = UINT32_MAX;
    assert(hmap_put(&bad, 10, 100) == -3);
    assert(hmap_remove(&bad, 9) == -3);
    assert(bad.tombstones == UINT32_MAX);
    assert(bad.count == 1);

    bad.count = 40;
    bad.tombstones = 40;
    assert(hmap_put(&bad, 10, 100) == -3);
    assert(hmap_get(&bad, 9, &out) == -3);
    assert(hmap_len(&bad) == 0);

    // 5. NULL pointers and corrupted state bytes fail closed under ASan/UBSan
    HashMap64 bad2;
    hmap_init(&bad2);
    assert(hmap_put(&bad2, 5, 50) == 0);
    uint8_t saved_state = bad2.states[0];
    bad2.states[0] = 7;
    assert(hmap_put(&bad2, 6, 60) == -3);
    assert(hmap_get(&bad2, 5, &out) == -3);
    assert(hmap_remove(&bad2, 5) == -3);
    assert(hmap_contains(&bad2, 5) == -3);
    assert(hmap_len(&bad2) == 0);
    bad2.states[0] = saved_state;
    bad2.count = 65;
    assert(hmap_put(&bad2, 6, 60) == -3);
    assert(hmap_get(&bad2, 5, &out) == -3);
    assert(hmap_len(&bad2) == 0);

    assert(hmap_hash_bytes(NULL, 4) == 0);
    assert(hmap_hash_bytes(NULL, 0) == 0xcbf29ce484222325ULL);
    assert(hmap_put(NULL, 1, 2) == -3);
    assert(hmap_get(NULL, 1, &out) == -3);
    assert(hmap_get(&bad2, 5, NULL) == -3);
    assert(hmap_remove(NULL, 1) == -3);
    assert(hmap_contains(NULL, 1) == -3);
    assert(hmap_len(NULL) == 0);
    hmap_init(NULL);
    hmap_clear(NULL);

    test_fnv1a_seeded_differential();
    test_seeded_churn_model();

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
