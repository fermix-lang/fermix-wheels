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

    // 6a. Deterministic fixed-seed roundtrip corpus (32 cases, modes: random/periodic/RLE/alternating)
    uint64_t fz_state = 0xA5A5F00DCAFEBABEULL;
    uint8_t fz_buf[1024];
    for (int fz_case = 0; fz_case < 32; ++fz_case) {
        fz_state ^= fz_state >> 12;
        fz_state ^= fz_state << 25;
        fz_state ^= fz_state >> 27;
        uint64_t fz_word = fz_state * 0x2545F4914F6CDD1DULL;
        size_t fz_len = (size_t)(fz_word >> 54);
        uint64_t fz_mode = (fz_word >> 48) & 3u;
        if (fz_mode == 0) {
            for (size_t i = 0; i < fz_len; ++i) {
                fz_state ^= fz_state >> 12;
                fz_state ^= fz_state << 25;
                fz_state ^= fz_state >> 27;
                fz_buf[i] = (uint8_t)((fz_state * 0x2545F4914F6CDD1DULL) >> 56);
            }
        } else if (fz_mode == 1) {
            size_t period = (size_t)((fz_word >> 44) % 17u) + 1u;
            for (size_t i = 0; i < fz_len; ++i) {
                fz_buf[i] = (uint8_t)('a' + (i % period));
            }
        } else if (fz_mode == 2) {
            for (size_t i = 0; i < fz_len; ++i) {
                fz_buf[i] = (uint8_t)((i / 7u) % 5u == 0u ? 'R' : (uint8_t)(i % 7u));
            }
        } else {
            for (size_t i = 0; i < fz_len; ++i) {
                fz_buf[i] = (uint8_t)((i & 1u) ? 0x00 : 0xFF);
            }
        }
        verify_roundtrip(c, fz_buf, fz_len, 0.0);
    }

    // 6b. Proper prefixes of every wire vector must be rejected (no OOB read under ASan)
    const uint8_t *const fz_wires[] = { wire, wire_ov4, wire_w16 };
    const size_t fz_wire_lens[] = { sizeof(wire), sizeof(wire_ov4), sizeof(wire_w16) };
    for (size_t wi = 0; wi < 3; ++wi) {
        for (size_t cut = 1; cut < fz_wire_lens[wi]; ++cut) {
            memcpy(c->src, fz_wires[wi], cut);
            Lz4Outcome tr = lz4_decompress(c, (int64_t)cut, 256);
            if (wi == 0 && cut == 5) {
                /* Prefix ends at a literals-only sequence boundary (token low nibble 0). */
                assert(tr.is_ok == 1 && tr.bytes == 4);
                assert(memcmp(c->dst, "abcd", 4) == 0);
            } else {
                assert(tr.is_ok == 0);
                assert(tr.err_code >= 1 && tr.err_code <= 4);
            }
        }
    }

    // 6c. Extended literal length 15+255+1 = 271 exact boundary and one-byte truncation
    uint8_t fz_ext[3 + 271];
    fz_ext[0] = 0xF0;
    fz_ext[1] = 0xFF;
    fz_ext[2] = 0x01;
    for (size_t i = 0; i < 271; ++i) {
        fz_ext[3 + i] = (uint8_t)('A' + (i % 26));
    }
    memcpy(c->src, fz_ext, sizeof(fz_ext));
    Lz4Outcome fz_ok = lz4_decompress(c, (int64_t)sizeof(fz_ext), 512);
    assert(fz_ok.is_ok == 1 && fz_ok.bytes == 271);
    assert(memcmp(c->dst, fz_ext + 3, 271) == 0);
    expect_decompress_err(c, fz_ext, sizeof(fz_ext) - 1, 512, 2);

    // 6d. Offset boundary sweep: offset == produced bytes is valid; 0/oob rejected
    const uint8_t fz_off_eq[] = { 0x40, 'a', 'b', 'c', 'd', 0x04, 0x00, 0x00 };
    memcpy(c->src, fz_off_eq, sizeof(fz_off_eq));
    Lz4Outcome fz_oe = lz4_decompress(c, (int64_t)sizeof(fz_off_eq), 64);
    assert(fz_oe.is_ok == 1 && fz_oe.bytes == 8);
    assert(memcmp(c->dst, "abcdabcd", 8) == 0);
    const uint8_t fz_off_tpl[] = { 0x40, 'a', 'b', 'c', 'd', 0x01, 0x00, 0x00 };
    for (uint32_t off = 1; off <= 4; ++off) {
        uint8_t fz_vec[sizeof(fz_off_tpl)];
        memcpy(fz_vec, fz_off_tpl, sizeof(fz_vec));
        fz_vec[5] = (uint8_t)off;
        fz_vec[6] = (uint8_t)(off >> 8);
        memcpy(c->src, fz_vec, sizeof(fz_vec));
        Lz4Outcome r = lz4_decompress(c, (int64_t)sizeof(fz_vec), 64);
        assert(r.is_ok == 1 && r.bytes == 8);
    }
    const uint8_t fz_off5[] = { 0x40, 'a', 'b', 'c', 'd', 0x05, 0x00, 0x00 };
    expect_decompress_err(c, fz_off5, sizeof(fz_off5), 64, 3);
    const uint8_t fz_off_max[] = { 0x40, 'a', 'b', 'c', 'd', 0xFF, 0xFF, 0x00 };
    expect_decompress_err(c, fz_off_max, sizeof(fz_off_max), 64, 3);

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
        "comp=%.1f MB/s, dec=%.1f MB/s, corrupt=10/10)\n",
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
