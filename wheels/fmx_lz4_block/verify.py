#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_lz4_block."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_lz4_block.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_lz4_block_lib.h"

static int64_t verify_roundtrip(const uint8_t *data, size_t len, double min_ratio) {
    int64_t bound = lz4_compress_bound((int64_t)len);
    assert(bound >= 0);
    size_t comp_cap = (size_t)(bound > 0 ? bound : 1);
    size_t dec_cap = len > 0 ? len : 1;

    uint8_t *comp = (uint8_t *)malloc(comp_cap);
    uint8_t *dec = (uint8_t *)malloc(dec_cap);
    assert(comp != nullptr && dec != nullptr);

    int64_t csize = lz4_compress_default(data, len, comp, comp_cap);
    assert(csize >= 0 && csize <= bound);

    int64_t dsize = lz4_decompress_safe(comp, (size_t)csize, dec, len);
    assert(dsize == (int64_t)len);
    if (len > 0) {
        assert(memcmp(dec, data, len) == 0);
    }

    if (min_ratio > 0.0 && csize > 0) {
        double ratio = (double)len / (double)csize;
        assert(ratio >= min_ratio);
    }

    free(comp);
    free(dec);
    return csize;
}

int main(void) {
    uint8_t dummy[1] = {0};

    // 1. Bounds & short inputs (empty, 1B, 5B, 11B, 12B)
    assert(lz4_compress_bound(-1) == -1);
    assert(lz4_compress_bound(0) == 0);
    assert(lz4_compress_bound(65536) == 65536 + 257 + 16);

    verify_roundtrip(dummy, 0, 0.0);
    verify_roundtrip((const uint8_t *)"X", 1, 0.0);
    verify_roundtrip((const uint8_t *)"Hello", 5, 0.0);
    verify_roundtrip((const uint8_t *)"0123456789A", 11, 0.0);
    verify_roundtrip((const uint8_t *)"0123456789AB", 12, 0.0);

    // 2. RLE (offset == 1) & small-offset overlapping matches (offset == 2, 3, 7)
    uint8_t rle[4096];
    memset(rle, 'A', sizeof(rle));
    int64_t rle_c = verify_roundtrip(rle, sizeof(rle), 100.0);
    assert(rle_c < 40);

    uint8_t pat2[2048];
    for (size_t i = 0; i < sizeof(pat2); ++i) {
        pat2[i] = (i & 1) ? 'B' : 'A';
    }
    verify_roundtrip(pat2, sizeof(pat2), 50.0);

    uint8_t pat3[3000];
    for (size_t i = 0; i < sizeof(pat3); ++i) {
        pat3[i] = (uint8_t)('a' + (i % 3));
    }
    verify_roundtrip(pat3, sizeof(pat3), 50.0);

    uint8_t pat7[3500];
    for (size_t i = 0; i < sizeof(pat7); ++i) {
        pat7[i] = (uint8_t)('0' + (i % 7));
    }
    verify_roundtrip(pat7, sizeof(pat7), 50.0);

    // 3. Hand-crafted standard LZ4 wire-format vector -> "abcdabcdxyzw!"
    const uint8_t wire[] = {0x40, 'a', 'b', 'c', 'd', 0x04, 0x00, 0x50, 'x', 'y', 'z', 'w', '!'};
    uint8_t out[64];
    int64_t wn = lz4_decompress_safe(wire, sizeof(wire), out, sizeof(out));
    assert(wn == 13);
    assert(memcmp(out, "abcdabcdxyzw!", 13) == 0);

    // 4. Hand-crafted overlapping small-offset (offset=3, match_len=10)
    const uint8_t wire_ov[] = {0x36, 'a', 'b', 'c', 0x03, 0x00, 0x50, 'Z', 'Z', 'Z', 'Z', 'Z'};
    int64_t ovn = lz4_decompress_safe(wire_ov, sizeof(wire_ov), out, sizeof(out));
    assert(ovn == 18);
    assert(memcmp(out, "abcabcabcabcaZZZZZ", 18) == 0);

    // 5. Repetitive structured logs (64 KiB, > 2x ratio)
    const size_t log_size = 65536;
    uint8_t *logs = (uint8_t *)malloc(log_size);
    assert(logs != nullptr);
    const char *tpl =
        "{\"ts\":\"2026-12-15T15:00:00Z\",\"svc\":\"fermix-lz4-block\","
        "\"lvl\":\"INFO\",\"msg\":\"slice bulk copy ok\",\"seq\":%04zu}\n";
    size_t pos = 0;
    size_t seq = 0;
    while (pos < log_size) {
        char line[160];
        int n = snprintf(line, sizeof(line), tpl, seq++);
        size_t take = (size_t)n;
        if (pos + take > log_size) {
            take = log_size - pos;
        }
        memcpy(logs + pos, line, take);
        pos += take;
    }
    int64_t log_comp = verify_roundtrip(logs, log_size, 2.0);
    double log_ratio = (double)log_size / (double)log_comp;

    // 6. Pseudo-random incompressible 64 KiB block (xorshift64*)
    const size_t rand_size = 65536;
    uint8_t *rnd = (uint8_t *)malloc(rand_size);
    assert(rnd != nullptr);
    uint64_t state = 0x2545F4914F6CDD1DULL;
    for (size_t i = 0; i < rand_size; ++i) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        rnd[i] = (uint8_t)((state * 0x2545F4914F6CDD1DULL) >> 56);
    }
    verify_roundtrip(rnd, rand_size, 0.0);

    // 7. Adversarial / CVE-2014-4611 & CVE-2021-3520 boundary rejections
    const uint8_t bad_zero_off[] = {
        0x40, 'a', 'b', 'c', 'd', 0x00, 0x00, 0x50, '1', '2', '3', '4', '5'
    };
    const uint8_t bad_oob_off[] = {
        0x40, 'a', 'b', 'c', 'd', 0x05, 0x00, 0x50, '1', '2', '3', '4', '5'
    };
    const uint8_t bad_trunc_litl[] = {0xF0, 0xFF, 0xFF};
    const uint8_t bad_trunc_lit[]  = {0x50, 'a', 'b'};
    const uint8_t bad_trunc_off[]  = {0x40, 'a', 'b', 'c', 'd', 0x01};
    const uint8_t bad_trunc_ml[]   = {0x4F, 'a', 'b', 'c', 'd', 0x01, 0x00, 0xFF};
    const uint8_t bad_end_match[]  = {0x40, 'a', 'b', 'c', 'd', 0x01, 0x00};
    const uint8_t bad_final_ml[]   = {0x41, 'a', 'b', 'c', 'd'};
    const uint8_t bad_huge_lit[]   = {0xF0, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};

    assert(lz4_decompress_safe(bad_zero_off, sizeof(bad_zero_off), out, sizeof(out)) == -2);
    assert(lz4_decompress_safe(bad_oob_off, sizeof(bad_oob_off), out, sizeof(out)) == -2);
    assert(lz4_decompress_safe(bad_trunc_litl, sizeof(bad_trunc_litl), out, sizeof(out)) == -1);
    assert(lz4_decompress_safe(bad_trunc_lit, sizeof(bad_trunc_lit), out, sizeof(out)) == -1);
    assert(lz4_decompress_safe(bad_trunc_off, sizeof(bad_trunc_off), out, sizeof(out)) == -1);
    assert(lz4_decompress_safe(bad_trunc_ml, sizeof(bad_trunc_ml), out, sizeof(out)) == -1);
    assert(lz4_decompress_safe(bad_end_match, sizeof(bad_end_match), out, sizeof(out)) == -4);
    assert(lz4_decompress_safe(bad_final_ml, sizeof(bad_final_ml), out, sizeof(out)) == -4);
    assert(lz4_decompress_safe(bad_huge_lit, sizeof(bad_huge_lit), out, sizeof(out)) == -1);
    assert(lz4_decompress_safe(wire, sizeof(wire), out, 8) == -3);
    assert(lz4_decompress_safe(wire_ov, sizeof(wire_ov), out, 10) == -3);

    // Output too small during compression
    uint8_t tiny[4];
    const uint8_t msg18[] = "Hello, Fermix LZ4!";
    assert(lz4_compress_default(msg18, 18, tiny, sizeof(tiny)) == -3);

    free(logs);
    free(rnd);
    printf(
        "[fmx_lz4_block] PASS: roundtrip (log_ratio=%.2fx) + "
        "RLE/overlap + 12 CVE/adversarial gates",
        log_ratio
    );
    return 0;
}
"""


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_lz4_block wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_lz4_block_") as td:
        work = Path(td)
        diag = work / "fmx_lz4_block.diag"
        emit_prefix = work / "fmx_lz4_block_lib"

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
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        print(run([str(host_bin)], cwd=work, env=env))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
