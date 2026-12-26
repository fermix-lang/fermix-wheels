#!/usr/bin/env python3
"""End-to-end verification (-O2 & ASan+UBSan) for pure-Fermix Standard LZ4 Block Codec."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_lz4.fmx"

HOST_C_SOURCE = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "fmx_lz4_lib.h"

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static int64_t verify_roundtrip(Lz4Codec *c, const uint8_t *data, size_t len, double min_ratio) {
    int64_t bound = lz4_compress_bound((int64_t)len);
    size_t comp_cap = (size_t)(bound > 0 ? bound : 1);
    assert(len <= 66000 && comp_cap <= 66000);

    if (len > 0) {
        memcpy(c->src, data, len);
    }
    Lz4Outcome co = lz4_compress(c, (int64_t)len, (int64_t)comp_cap);
    assert(co.is_ok == 1 && co.err_code == 0);
    assert(co.bytes <= bound);

    uint8_t *compressed = (uint8_t *)malloc((size_t)(co.bytes > 0 ? co.bytes : 1));
    assert(compressed != nullptr);
    if (co.bytes > 0) {
        memcpy(compressed, c->dst, (size_t)co.bytes);
        memcpy(c->src, compressed, (size_t)co.bytes);
    }

    Lz4Outcome do_res = lz4_decompress(c, co.bytes, (int64_t)len);
    assert(do_res.is_ok == 1 && do_res.err_code == 0);
    assert((size_t)do_res.bytes == len);
    if (len > 0) {
        assert(memcmp(c->dst, data, len) == 0);
    }

    if (min_ratio > 0.0 && co.bytes > 0) {
        double ratio = (double)len / (double)co.bytes;
        assert(ratio >= min_ratio);
    }

    free(compressed);
    return co.bytes;
}

static void verify_periodic_pattern(
    Lz4Codec *c, size_t period, size_t total_len, double min_ratio
) {
    uint8_t *buf = (uint8_t *)malloc(total_len);
    assert(buf != nullptr);
    for (size_t i = 0; i < total_len; ++i) {
        buf[i] = (uint8_t)(0x21u + ((i % period) * 7u + (i % period)) % 90u);
    }
    verify_roundtrip(c, buf, total_len, min_ratio);
    free(buf);
}

static void expect_decompress_err(
    Lz4Codec *c,
    const uint8_t *bad,
    size_t bad_len,
    size_t dst_cap,
    int64_t expected_err
) {
    if (bad_len > 0) {
        memcpy(c->src, bad, bad_len);
    }
    Lz4Outcome res = lz4_decompress(c, (int64_t)bad_len, (int64_t)dst_cap);
    assert(res.is_ok == 0);
    assert(res.err_code == expected_err);
}

int main(void) {
    Lz4Codec *c = (Lz4Codec *)calloc(1, sizeof(Lz4Codec));
    assert(c != nullptr);

    // 1. Empty, short (< 12 bytes), and exact wildcopy boundary lengths (8, 16, 32, etc.)
    verify_roundtrip(c, (const uint8_t *)"", 0, 0.0);
    const size_t boundary_lens[] = {
        1, 2, 4, 6, 7, 8, 9, 11, 12, 15, 16, 17, 24, 31, 32, 33, 64
    };
    uint8_t bbuf[64];
    for (size_t i = 0; i < sizeof(bbuf); ++i) {
        bbuf[i] = (uint8_t)('A' + (i % 26));
    }
    for (size_t k = 0; k < sizeof(boundary_lens) / sizeof(boundary_lens[0]); ++k) {
        verify_roundtrip(c, bbuf, boundary_lens[k], 0.0);
    }

    // 2. Overlapping RLE matches (offset = 1, 2, 4, 7) and wildcopy thresholds (8, 16)
    uint8_t rle[4096];
    memset(rle, 'A', sizeof(rle));
    int64_t rle_comp = verify_roundtrip(c, rle, sizeof(rle), 100.0);
    assert(rle_comp < 40);

    verify_periodic_pattern(c, 2, 2048, 50.0);
    verify_periodic_pattern(c, 4, 4096, 50.0);
    verify_periodic_pattern(c, 7, 3500, 50.0);
    verify_periodic_pattern(c, 8, 4096, 50.0);
    verify_periodic_pattern(c, 16, 4096, 50.0);

    // 3. Hand-crafted standard LZ4 wire-format vector -> "abcdabcdxyzw!"
    const uint8_t wire[] = { 0x40, 'a', 'b', 'c', 'd', 0x04, 0x00, 0x50, 'x', 'y', 'z', 'w', '!' };
    memcpy(c->src, wire, sizeof(wire));
    Lz4Outcome wo = lz4_decompress(c, (int64_t)sizeof(wire), 32);
    assert(wo.is_ok == 1 && wo.bytes == 13);
    assert(memcmp(c->dst, "abcdabcdxyzw!", 13) == 0);

    // Hand-crafted overlapping offset=2, 4, 7 and wildcopy offset=8, 16 vectors
    const uint8_t wire_ov4[] = {
        0x4F, 'W', 'X', 'Y', 'Z', 0x04, 0x00, 0x05, 0x50, 'a', 'b', 'c', 'd', 'e'
    };
    memcpy(c->src, wire_ov4, sizeof(wire_ov4));
    Lz4Outcome w4 = lz4_decompress(c, (int64_t)sizeof(wire_ov4), 64);
    assert(w4.is_ok == 1 && w4.bytes == 33);
    for (size_t i = 0; i < 28; ++i) {
        assert(c->dst[i] == (uint8_t)("WXYZ"[i % 4]));
    }

    const uint8_t wire_w16[] = {
        0xFF, 0x01,
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        0x10, 0x00, 0x1D,
        0x50, 'Z', 'Z', 'Z', 'Z', 'Z'
    };
    memcpy(c->src, wire_w16, sizeof(wire_w16));
    Lz4Outcome w16 = lz4_decompress(c, (int64_t)sizeof(wire_w16), 128);
    assert(w16.is_ok == 1 && w16.bytes == 69);
    for (size_t i = 0; i < 64; ++i) {
        assert(c->dst[i] == (uint8_t)("0123456789abcdef"[i % 16]));
    }

    // 4. Repetitive structured logs (64 KiB, verify > 2x compression ratio)
    const size_t log_size = 65536;
    uint8_t *logs = (uint8_t *)malloc(log_size);
    assert(logs != nullptr);
    const char *tpl =
        "{\"ts\":\"2026-12-13T22:30:00Z\",\"svc\":\"fermix-lz4\","
        "\"lvl\":\"INFO\",\"msg\":\"block compressed ok\",\"seq\":%04zu}\n";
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
    int64_t log_comp = verify_roundtrip(c, logs, log_size, 2.0);
    double log_ratio = (double)log_size / (double)log_comp;

    // 5. Pseudo-random incompressible data (64 KiB, xorshift64*)
    const size_t rand_size = 65536;
    uint8_t *rnd = (uint8_t *)malloc(rand_size);
    assert(rnd != nullptr);
    uint64_t state = 0x2545F4914F6CDD1DULL;
    for (size_t i = 0; i < rand_size; i++) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        rnd[i] = (uint8_t)((state * 0x2545F4914F6CDD1DULL) >> 56);
    }
    int64_t rand_comp = verify_roundtrip(c, rnd, rand_size, 0.0);
    double rand_ratio = (double)rand_size / (double)rand_comp;

    // 6. 9 maliciously corrupted / truncated / undersized streams
    const uint8_t bad_zero_off[] = {
        0x40, 'a', 'b', 'c', 'd', 0x00, 0x00, 0x50, '1', '2', '3', '4', '5'
    };
    const uint8_t bad_oob_off[] = {
        0x40, 'a', 'b', 'c', 'd', 0x05, 0x00, 0x50, '1', '2', '3', '4', '5'
    };
    const uint8_t bad_trunc_litl[] = { 0xF0, 0xFF, 0xFF };
    const uint8_t bad_trunc_lit[]  = { 0x50, 'a', 'b' };
    const uint8_t bad_trunc_off[]  = { 0x40, 'a', 'b', 'c', 'd', 0x01 };
    const uint8_t bad_trunc_ml[]   = { 0x4F, 'a', 'b', 'c', 'd', 0x01, 0x00, 0xFF };
    const uint8_t bad_end_match[]  = { 0x40, 'a', 'b', 'c', 'd', 0x01, 0x00 };
    const uint8_t bad_final_ml[]   = { 0x41, 'a', 'b', 'c', 'd' };

    expect_decompress_err(c, bad_zero_off,   sizeof(bad_zero_off),   64, 3);
    expect_decompress_err(c, bad_oob_off,    sizeof(bad_oob_off),    64, 3);
    expect_decompress_err(c, bad_trunc_litl, sizeof(bad_trunc_litl), 64, 2);
    expect_decompress_err(c, bad_trunc_lit,  sizeof(bad_trunc_lit),  64, 2);
    expect_decompress_err(c, bad_trunc_off,  sizeof(bad_trunc_off),  64, 2);
    expect_decompress_err(c, bad_trunc_ml,   sizeof(bad_trunc_ml),   64, 2);
    expect_decompress_err(c, bad_end_match,  sizeof(bad_end_match),  64, 4);
    expect_decompress_err(c, bad_final_ml,   sizeof(bad_final_ml),   64, 4);
    expect_decompress_err(c, wire,           sizeof(wire),            8, 1);

    // Compress OutputTooSmall check
    memcpy(c->src, "Hello, Fermix LZ4!", 18);
    Lz4Outcome tiny_co = lz4_compress(c, 18, 4);
    assert(tiny_co.is_ok == 0 && tiny_co.err_code == 1);

    // Additional adversarial: multiple malformed streams
    // 10. Token 0x0F (high literal count) followed by only 1 literal then truncated
    const uint8_t bad_hi_lit_trunc[] = { 0x0F, 'a' };
    expect_decompress_err(c, bad_hi_lit_trunc, sizeof(bad_hi_lit_trunc), 64, 2);

    // 11. Valid literals then offset equal to output position (max valid distance)
    // Token: 0x40 means 0 literals + match. Need literal first to create output.
    // Actually: token 0x10 means 1 literal, then 4 bytes offset. dist must be <= op.
    // 'a' then offset=2, dist=2 > op=1 => OOB
    const uint8_t bad_dist_too_far[] = { 0x10, 'a', 0x02, 0x00, 0x00, 0x00 };
    expect_decompress_err(c, bad_dist_too_far, sizeof(bad_dist_too_far), 64, 3);

    // 12. Match at very end with extended length chain that exceeds input
    const uint8_t bad_ext_len_overflow[] = {
        0x0F, 'a','b','c','d','e','f','g','h','i','j','k','l','m','n','o', // 16 literals
        0x0F, // token for 16+ literals (need more)
        0xFF, 0xFF, 0xFF, 0xFF, // extended length (incomplete)
        0x01, 0x00 // partial offset
    };
    expect_decompress_err(c, bad_ext_len_overflow, sizeof(bad_ext_len_overflow), 256, 2);

    // 13. Compress then decompress with output buffer too small (OutputTooSmall)
    {
        uint8_t tiny_out[4];
        Lz4Codec *tc = malloc(sizeof(Lz4Codec));
        assert(tc != nullptr);
        tc->src = malloc(64);
        tc->dst = malloc(4);
        assert(tc->src != nullptr && tc->dst != nullptr);
        memcpy(tc->src, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", 32);
        Lz4Outcome co = lz4_compress(tc, 32, 4);
        assert(co.is_ok == 1 && co.bytes >= 5);
        memcpy(tc->src, tc->dst, (size_t)co.bytes);
        Lz4Outcome dc = lz4_decompress(tc, co.bytes, 32);
        assert(dc.is_ok == 0 && dc.err_code == 2); // OutputTooSmall
        free(tc->src); free(tc->dst); free(tc);
    }

    // 14. Multiple round-trip differential: different data patterns
    {
        struct { const char *name; const uint8_t *data; size_t len; } diffs[] = {
            { "zeros_1k", NULL, 1024 },
            { "incrementing", NULL, 2048 },
            { "alternating", NULL, 512 },
        };
        for (int di = 0; di < 3; di++) {
            uint8_t *plain = malloc(diffs[di].len);
            assert(plain != nullptr);
            if (di == 0) {
                memset(plain, 0, diffs[di].len);
            } else if (di == 1) {
                for (size_t j = 0; j < diffs[di].len; j++) plain[j] = (uint8_t)(j & 0xFF);
            } else {
                for (size_t j = 0; j < diffs[di].len; j++) plain[j] = (uint8_t)(j % 2 ? 0xAB : 0xCD);
            }
            memcpy(c->src, plain, diffs[di].len);
            int64_t bnd = lz4_compress_bound((int64_t)diffs[di].len);
            Lz4Outcome rco = lz4_compress(c, (int64_t)diffs[di].len, bnd);
            assert(rco.is_ok == 1);
            memcpy(c->src, c->dst, (size_t)rco.bytes);
            Lz4Outcome rdc = lz4_decompress(c, rco.bytes, (int64_t)diffs[di].len);
            assert(rdc.is_ok == 1 && (size_t)rdc.bytes == diffs[di].len);
            if (memcmp(c->dst, plain, diffs[di].len) != 0) {
                fprintf(stderr, "differential round-trip failed: %s\n", diffs[di].name);
                abort();
            }
            free(plain);
        }
    }

    // 7. Throughput benchmark (64 KiB structured logs x 25 iters)
    const int iters = 25;
    int64_t b_cap = lz4_compress_bound((int64_t)log_size);
    memcpy(c->src, logs, log_size);
    double t0 = now_sec();
    int64_t last_c = 0;
    for (int i = 0; i < iters; i++) {
        Lz4Outcome o = lz4_compress(c, (int64_t)log_size, b_cap);
        assert(o.is_ok == 1);
        last_c = o.bytes;
    }
    double t1 = now_sec();
    memcpy(c->src, c->dst, (size_t)last_c);
    double t2 = now_sec();
    for (int i = 0; i < iters; i++) {
        Lz4Outcome o = lz4_decompress(c, last_c, (int64_t)log_size);
        assert(o.is_ok == 1 && (size_t)o.bytes == log_size);
    }
    double t3 = now_sec();

    double comp_mb_s = ((double)(log_size * (size_t)iters) / (1024.0 * 1024.0)) / (t1 - t0);
    double dec_mb_s = ((double)(log_size * (size_t)iters) / (1024.0 * 1024.0)) / (t3 - t2);

    printf(
        "fmx_lz4 C23 PASS (log_ratio=%.2fx, rand_ratio=%.2fx, "
        "comp=%.1f MB/s, dec=%.1f MB/s, corrupt=14/14, diff=3/3)\n",
        log_ratio,
        rand_ratio,
        comp_mb_s,
        dec_mb_s
    );

    free(logs);
    free(rnd);
    free(c);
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


def build_and_run(
    cc: list[str],
    work: Path,
    emitted_c: Path,
    host_c: Path,
    runtime_dir: Path,
    tag: str,
    extra_flags: list[str],
) -> None:
    so_path = work / f"libfmx_lz4_{tag}.so"
    host_bin = work / f"host_c_{tag}"
    run(
        [
            *cc,
            "-shared",
            "-fPIC",
            "-std=c23",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            *extra_flags,
            "-DFMX_UNLIKELY(x)=__builtin_expect(!!(x),0)",
            str(emitted_c),
            f"-I{runtime_dir}",
            "-o",
            str(so_path),
        ],
        cwd=work,
    )
    run(
        [
            *cc,
            "-std=c23",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            *extra_flags,
            str(host_c),
            f"-I{work}",
            f"-L{work}",
            f"-lfmx_lz4_{tag}",
            f"-Wl,-rpath,{work}",
            "-o",
            str(host_bin),
        ],
        cwd=work,
    )
    env = os.environ.copy()
    if extra_flags:
        env["ASAN_OPTIONS"] = "detect_leaks=1"
    out = run([str(host_bin)], cwd=work, env=env)
    print(f"({tag}) {out}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_lz4 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_lz4_") as td:
        work = Path(td)
        diag = work / "fmx_lz4.diag"
        emit_prefix = work / "fmx_lz4_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        emitted_c = emit_prefix.with_suffix(".c")

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")

        build_and_run(cc, work, emitted_c, host_c, args.runtime_dir, "o2", [])
        build_and_run(
            cc,
            work,
            emitted_c,
            host_c,
            args.runtime_dir,
            "asan_ubsan",
            ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
