#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_bloom_filter."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_bloom_filter.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_bloom_filter_lib.h"

void fermix_trap_code(uint32_t code) {
    (void)code;
    assert(0 && "unexpected fermix_trap_code");
}

int main(void) {
    uint8_t buf[18];
    for (int i = 0; i < 18; i++) buf[i] = 0xAA;

    // 1. Hash pair determinism, odd step, avalanche difference
    BloomHashes ha = bloom_hash_pair((const uint8_t *)"fermix", 6);
    BloomHashes hb = bloom_hash_pair((const uint8_t *)"fermix", 6);
    BloomHashes hc = bloom_hash_pair((const uint8_t *)"fermiy", 6);
    assert(ha.h1 == hb.h1 && ha.h2 == hb.h2);
    assert((ha.h2 & 1ULL) == 1ULL);
    assert(hc.h1 != ha.h1);

    // 2. Clear + canary safety (slice length 16, bytes 16..17 must stay 0xAA)
    assert(bloom_clear(buf, 16) == 0);
    assert(bloom_popcount(buf, 16) == 0);
    assert(buf[16] == 0xAA && buf[17] == 0xAA);

    // 3. Insert / duplicate insert (returns newly-set bit count) / query
    auto r1 = bloom_insert(buf, 16, (const uint8_t *)"apple", 5, 4);
    assert(r1.is_ok && r1.u.ok == 4);
    auto r1b = bloom_insert(buf, 16, (const uint8_t *)"apple", 5, 4);
    assert(r1b.is_ok && r1b.u.ok == 0);
    auto q1 = bloom_query(buf, 16, (const uint8_t *)"apple", 5, 4);
    assert(q1.is_ok && q1.u.ok == 1);
    assert(bloom_popcount(buf, 16) == 4);

    assert(bloom_insert(buf, 16, (const uint8_t *)"banana", 6, 4).is_ok);
    assert(bloom_insert(buf, 16, (const uint8_t *)"cherry", 6, 4).is_ok);
    assert(bloom_query(buf, 16, (const uint8_t *)"banana", 6, 4).u.ok == 1);
    assert(bloom_query(buf, 16, (const uint8_t *)"cherry", 6, 4).u.ok == 1);
    assert(bloom_popcount(buf, 16) <= 12);

    // 4. k boundary values: 1 and 8 accepted, 0 and 9 rejected
    assert(bloom_insert(buf, 16, (const uint8_t *)"k1", 2, 1).is_ok);
    assert(bloom_insert(buf, 16, (const uint8_t *)"k8", 2, 8).is_ok);
    auto badk0 = bloom_insert(buf, 16, (const uint8_t *)"x", 1, 0);
    assert(!badk0.is_ok && badk0.u.err == BloomErr_InvalidK);
    auto badk9 = bloom_query(buf, 16, (const uint8_t *)"x", 1, 9);
    assert(!badk9.is_ok && badk9.u.err == BloomErr_InvalidK);

    // 5. Empty bitset rejection
    auto empty_q = bloom_query(buf, 0, (const uint8_t *)"x", 1, 3);
    assert(!empty_q.is_ok && empty_q.u.err == BloomErr_EmptyBitset);
    auto empty_i = bloom_insert(buf, 0, (const uint8_t *)"x", 1, 3);
    assert(!empty_i.is_ok && empty_i.u.err == BloomErr_EmptyBitset);

    // 6. Clear resets all bits; query becomes 0
    assert(bloom_clear(buf, 16) == 0);
    assert(bloom_query(buf, 16, (const uint8_t *)"apple", 5, 4).u.ok == 0);
    assert(bloom_popcount(buf, 16) == 0);

    // 7. Union: merge two filters and verify combined membership
    uint8_t a[8], c[8];
    for (int i = 0; i < 8; i++) { a[i] = 0; c[i] = 0; }
    assert(bloom_insert(a, 8, (const uint8_t *)"left", 4, 3).is_ok);
    assert(bloom_insert(c, 8, (const uint8_t *)"right", 5, 3).is_ok);
    auto u = bloom_union_into(a, 8, c, 8);
    assert(u.is_ok && u.u.ok > 0);
    assert(bloom_query(a, 8, (const uint8_t *)"left", 4, 3).u.ok == 1);
    assert(bloom_query(a, 8, (const uint8_t *)"right", 5, 3).u.ok == 1);

    // Size mismatch and empty union rejection
    auto mism = bloom_union_into(a, 8, c, 7);
    assert(!mism.is_ok && mism.u.err == BloomErr_SizeMismatch);
    auto empty_u = bloom_union_into(a, 0, c, 8);
    assert(!empty_u.is_ok && empty_u.u.err == BloomErr_EmptyBitset);

    // Canary bytes still untouched
    assert(buf[16] == 0xAA && buf[17] == 0xAA);

    // 8. Tampered C-ABI slice lengths (corrupted len fields) fail closed
    //    without FMX_TRAP_OOB, unsigned wrap-around, or UB.
    const uint64_t bloom_max_bytes = 2305843009213693951ULL;
    const size_t tampered_over = (size_t)(bloom_max_bytes + 1ULL);

    uint8_t guard[18];
    uint8_t src_guard[18];
    for (int i = 0; i < 18; i++) {
        guard[i] = 0x5A;
        src_guard[i] = 0x3C;
    }

    // 8a. bloom_clear rejects tampered huge lengths (returns -1, no OOB trap)
    assert(bloom_clear(guard, SIZE_MAX) == -1);
    assert(bloom_clear(guard, tampered_over) == -1);
    for (int i = 0; i < 18; i++) assert(guard[i] == 0x5A);

    // 8b. bloom_insert / bloom_query reject tampered bits_len and item_len
    auto tb1 = bloom_insert(guard, SIZE_MAX, (const uint8_t *)"x", 1, 4);
    assert(!tb1.is_ok && tb1.u.err == BloomErr_LengthOverflow);
    auto tb2 = bloom_insert(guard, tampered_over, (const uint8_t *)"x", 1, 4);
    assert(!tb2.is_ok && tb2.u.err == BloomErr_LengthOverflow);
    auto tb3 = bloom_insert(guard, 16, (const uint8_t *)"x", SIZE_MAX, 4);
    assert(!tb3.is_ok && tb3.u.err == BloomErr_LengthOverflow);
    auto tb4 = bloom_insert(guard, 16, (const uint8_t *)"x", tampered_over, 4);
    assert(!tb4.is_ok && tb4.u.err == BloomErr_LengthOverflow);
    auto tq1 = bloom_query(guard, SIZE_MAX, (const uint8_t *)"x", 1, 4);
    assert(!tq1.is_ok && tq1.u.err == BloomErr_LengthOverflow);
    auto tq2 = bloom_query(guard, tampered_over, (const uint8_t *)"x", 1, 4);
    assert(!tq2.is_ok && tq2.u.err == BloomErr_LengthOverflow);
    auto tq3 = bloom_query(guard, 16, (const uint8_t *)"x", SIZE_MAX, 4);
    assert(!tq3.is_ok && tq3.u.err == BloomErr_LengthOverflow);
    auto tq4 = bloom_query(guard, 16, (const uint8_t *)"x", tampered_over, 4);
    assert(!tq4.is_ok && tq4.u.err == BloomErr_LengthOverflow);
    auto tbk = bloom_insert(guard, 16, (const uint8_t *)"x", 1, UINT32_MAX);
    assert(!tbk.is_ok && tbk.u.err == BloomErr_InvalidK);
    for (int i = 0; i < 18; i++) assert(guard[i] == 0x5A);

    // 8c. bloom_hash_pair clamps tampered item lengths to the empty hash
    BloomHashes h_empty = bloom_hash_pair((const uint8_t *)"x", 0);
    assert(h_empty.h1 == 14695981039346656037ULL);
    BloomHashes h_over = bloom_hash_pair((const uint8_t *)"x", SIZE_MAX);
    assert(h_over.h1 == h_empty.h1 && h_over.h2 == h_empty.h2);
    BloomHashes h_over2 = bloom_hash_pair((const uint8_t *)"x", tampered_over);
    assert(h_over2.h1 == h_empty.h1 && h_over2.h2 == h_empty.h2);

    // 8d. bloom_popcount clamps tampered lengths to 0 (no wrap/trap)
    assert(bloom_popcount(guard, SIZE_MAX) == 0);
    assert(bloom_popcount(guard, tampered_over) == 0);
    assert(bloom_popcount(guard, 0) == 0);

    // 8e. bloom_union_into rejects tampered equal lengths, keeps mismatch gate
    auto tu1 = bloom_union_into(guard, SIZE_MAX, src_guard, SIZE_MAX);
    assert(!tu1.is_ok && tu1.u.err == BloomErr_LengthOverflow);
    auto tu2 = bloom_union_into(guard, tampered_over, src_guard, tampered_over);
    assert(!tu2.is_ok && tu2.u.err == BloomErr_LengthOverflow);
    auto tu3 = bloom_union_into(guard, SIZE_MAX, src_guard, 8);
    assert(!tu3.is_ok && tu3.u.err == BloomErr_SizeMismatch);
    for (int i = 0; i < 18; i++) {
        assert(guard[i] == 0x5A);
        assert(src_guard[i] == 0x3C);
    }

    printf(
        "[fmx_bloom_filter] PASS: hash/insert/query/union + "
        "k/empty/size/tampered-len adversarial gates"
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
    parser = argparse.ArgumentParser(description="Verify fmx_bloom_filter wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_bloom_filter_") as td:
        work = Path(td)
        diag = work / "fmx_bloom_filter.diag"
        emit_prefix = work / "fmx_bloom_filter_lib"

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
