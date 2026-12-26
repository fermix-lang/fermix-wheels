#!/usr/bin/env python3
"""End-to-end C23 (-O2 & ASan+UBSan) verifier for fmx_lz4_block."""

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
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fmx_lz4_block_lib.h"

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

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

static void verify_periodic_pattern(size_t period, size_t total_len, double min_ratio) {
    uint8_t *buf = (uint8_t *)malloc(total_len);
    assert(buf != nullptr);
    for (size_t i = 0; i < total_len; ++i) {
        buf[i] = (uint8_t)(0x21u + ((i % period) * 7u + (i % period)) % 90u);
    }
    verify_roundtrip(buf, total_len, min_ratio);
    free(buf);
}

int main(void) {
    uint8_t dummy[1] = {0};

    // 1. Bounds, short inputs, and exact wildcopy boundary lengths (8, 16, 32, etc.)
    assert(lz4_compress_bound(-1) == -1);
    assert(lz4_compress_bound(0) == 0);
    assert(lz4_compress_bound(65536) == 65536 + 257 + 16);
    assert(lz4_compress_bound(2113929216LL) == 2113929216LL + (2113929216LL / 255) + 16);
    assert(lz4_compress_bound(2113929217LL) == -1);
    /* Oversized input is rejected before src is dereferenced (hash offset u32 guard) */
    uint8_t dummy_dst[1] = {0};
    assert(lz4_compress_default(dummy, (size_t)2113929217LL, dummy_dst, sizeof(dummy_dst)) == -1);

    verify_roundtrip(dummy, 0, 0.0);
    const size_t boundary_lens[] = {
        1, 2, 3, 4, 5, 7, 8, 9, 11, 12, 15, 16, 17, 24, 31, 32, 33, 48, 64
    };
    uint8_t bbuf[64];
    for (size_t i = 0; i < sizeof(bbuf); ++i) {
        bbuf[i] = (uint8_t)('A' + (i % 26));
    }
    for (size_t k = 0; k < sizeof(boundary_lens) / sizeof(boundary_lens[0]); ++k) {
        verify_roundtrip(bbuf, boundary_lens[k], 0.0);
    }

    // 2. Overlapping RLE (offset 1, 2, 3, 4, 7) & wildcopy thresholds (8, 15, 16, 17, 32)
    uint8_t rle[4096];
    memset(rle, 'A', sizeof(rle));
    int64_t rle_c = verify_roundtrip(rle, sizeof(rle), 100.0);
    assert(rle_c < 40);

    verify_periodic_pattern(2, 2048, 50.0);
    verify_periodic_pattern(3, 3000, 50.0);
    verify_periodic_pattern(4, 4096, 50.0);
    verify_periodic_pattern(7, 3500, 50.0);
    verify_periodic_pattern(8, 4096, 50.0);
    verify_periodic_pattern(15, 4096, 50.0);
    verify_periodic_pattern(16, 4096, 50.0);
    verify_periodic_pattern(17, 4096, 50.0);
    verify_periodic_pattern(32, 4096, 50.0);

    // 3. Hand-crafted standard LZ4 wire-format vector -> "abcdabcdxyzw!"
    const uint8_t wire[] = {0x40, 'a', 'b', 'c', 'd', 0x04, 0x00, 0x50, 'x', 'y', 'z', 'w', '!'};
    uint8_t out[128];
    int64_t wn = lz4_decompress_safe(wire, sizeof(wire), out, sizeof(out));
    assert(wn == 13);
    assert(memcmp(out, "abcdabcdxyzw!", 13) == 0);

    // 4. Hand-crafted overlapping small-offset & wildcopy vectors (offset = 1, 2, 3, 4, 7, 8, 16)
    const uint8_t wire_ov1[] = {0x1F, 'Q', 0x01, 0x00, 0x05, 0x50, 'E', 'N', 'D', '!', '!'};
    assert(lz4_decompress_safe(wire_ov1, sizeof(wire_ov1), out, sizeof(out)) == 1 + 24 + 5);
    for (size_t i = 0; i < 25; ++i) {
        assert(out[i] == 'Q');
    }
    assert(memcmp(out + 25, "END!!", 5) == 0);

    const uint8_t wire_ov2[] = {0x2F, 'a', 'b', 0x02, 0x00, 0x01, 0x50, '1', '2', '3', '4', '5'};
    assert(lz4_decompress_safe(wire_ov2, sizeof(wire_ov2), out, sizeof(out)) == 2 + 20 + 5);
    for (size_t i = 0; i < 22; ++i) {
        assert(out[i] == ((i & 1) ? 'b' : 'a'));
    }

    const uint8_t wire_ov3[] = {0x36, 'a', 'b', 'c', 0x03, 0x00, 0x50, 'Z', 'Z', 'Z', 'Z', 'Z'};
    int64_t ovn = lz4_decompress_safe(wire_ov3, sizeof(wire_ov3), out, sizeof(out));
    assert(ovn == 18);
    assert(memcmp(out, "abcabcabcabcaZZZZZ", 18) == 0);

    const uint8_t wire_ov4[] = {
        0x4F, 'W', 'X', 'Y', 'Z', 0x04, 0x00, 0x05, 0x50, 'a', 'b', 'c', 'd', 'e'
    };
    assert(lz4_decompress_safe(wire_ov4, sizeof(wire_ov4), out, sizeof(out)) == 4 + 24 + 5);
    for (size_t i = 0; i < 28; ++i) {
        assert(out[i] == (uint8_t)("WXYZ"[i % 4]));
    }

    const uint8_t wire_ov7[] = {
        0x7F, '0', '1', '2', '3', '4', '5', '6', 0x07, 0x00, 0x02, 0x50, 'T', 'A', 'I', 'L', '!'
    };
    assert(lz4_decompress_safe(wire_ov7, sizeof(wire_ov7), out, sizeof(out)) == 7 + 21 + 5);
    for (size_t i = 0; i < 28; ++i) {
        assert(out[i] == (uint8_t)('0' + (i % 7)));
    }

    // offset == 8 triggers @copy_8 wildcopy loop (match_len = 24)
    const uint8_t wire_w8[] = {
        0x8F, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
        0x08, 0x00, 0x05, 0x50, 'x', 'x', 'x', 'x', 'x'
    };
    assert(lz4_decompress_safe(wire_w8, sizeof(wire_w8), out, sizeof(out)) == 8 + 24 + 5);
    for (size_t i = 0; i < 32; ++i) {
        assert(out[i] == (uint8_t)('A' + (i % 8)));
    }

    // offset == 16 triggers @copy_16 wildcopy loop (match_len = 48)
    const uint8_t wire_w16[] = {
        0xFF, 0x01,
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        0x10, 0x00, 0x1D,
        0x50, 'Z', 'Z', 'Z', 'Z', 'Z'
    };
    assert(lz4_decompress_safe(wire_w16, sizeof(wire_w16), out, sizeof(out)) == 16 + 48 + 5);
    for (size_t i = 0; i < 64; ++i) {
        assert(out[i] == (uint8_t)("0123456789abcdef"[i % 16]));
    }

    // 5. Large repetitive structured logs (256 KiB, > 2x ratio)
    const size_t log_size = 262144;
    uint8_t *logs = (uint8_t *)malloc(log_size);
    assert(logs != nullptr);
    const char *tpl =
        "{\"ts\":\"2026-12-15T15:00:00Z\",\"svc\":\"fermix-lz4-block\","
        "\"lvl\":\"INFO\",\"msg\":\"cursor bce wildcopy ok\",\"seq\":%05zu}\n";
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

    // 6. Large pseudo-random incompressible block (256 KiB, xorshift64*)
    const size_t rand_size = 262144;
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
    assert(lz4_decompress_safe(wire_ov3, sizeof(wire_ov3), out, 10) == -3);

    // Output too small during compression
    uint8_t tiny[4];
    const uint8_t msg18[] = "Hello, Fermix LZ4!";
    assert(lz4_compress_default(msg18, 18, tiny, sizeof(tiny)) == -3);

    // 7b. Deterministic fixed-seed roundtrip corpus (24 cases)
    uint64_t fz_state = 0x0123456789ABCDEFULL;
    static const size_t fz_lens[] = {
        0, 1, 7, 15, 16, 17, 63, 64, 127, 255, 256, 257, 258, 271, 289, 512, 1024
    };
    uint8_t fz_buf[1024];
    for (size_t fz_case = 0; fz_case < 24; ++fz_case) {
        fz_state ^= fz_state >> 12;
        fz_state ^= fz_state << 25;
        fz_state ^= fz_state >> 27;
        uint64_t fz_word = fz_state * 0x2545F4914F6CDD1DULL;
        size_t fz_len = fz_lens[(fz_case + (size_t)(fz_word >> 60)) %
                                (sizeof(fz_lens) / sizeof(fz_lens[0]))];
        if (fz_case % 4 == 0) {
            for (size_t i = 0; i < fz_len; ++i) {
                fz_state ^= fz_state >> 12;
                fz_state ^= fz_state << 25;
                fz_state ^= fz_state >> 27;
                fz_buf[i] = (uint8_t)((fz_state * 0x2545F4914F6CDD1DULL) >> 56);
            }
        } else if (fz_case % 4 == 1) {
            size_t period = (size_t)((fz_word >> 44) % 17u) + 1u;
            for (size_t i = 0; i < fz_len; ++i) {
                fz_buf[i] = (uint8_t)('a' + (i % period));
            }
        } else if (fz_case % 4 == 2) {
            for (size_t i = 0; i < fz_len; ++i) {
                fz_buf[i] = (uint8_t)((i / 7u) % 5u == 0u ? 'R' : (uint8_t)(i % 7u));
            }
        } else {
            for (size_t i = 0; i < fz_len; ++i) {
                fz_buf[i] = (uint8_t)((i / 3u) % 2u ? 0x00 : 0xFF);
            }
        }
        verify_roundtrip(fz_buf, fz_len, 0.0);
    }

    // 7c. Proper prefixes of hand-crafted wire vectors must be rejected (no OOB read)
    const uint8_t *const fz_wires[] = {
        wire, wire_ov1, wire_ov2, wire_ov3, wire_ov4, wire_ov7, wire_w8, wire_w16
    };
    const size_t fz_wire_lens[] = {
        sizeof(wire), sizeof(wire_ov1), sizeof(wire_ov2), sizeof(wire_ov3),
        sizeof(wire_ov4), sizeof(wire_ov7), sizeof(wire_w8), sizeof(wire_w16)
    };
    for (size_t wi = 0; wi < sizeof(fz_wires) / sizeof(fz_wires[0]); ++wi) {
        for (size_t cut = 1; cut < fz_wire_lens[wi]; ++cut) {
            int64_t pr = lz4_decompress_safe(fz_wires[wi], cut, out, sizeof(out));
            if (wi == 0 && cut == 5) {
                /* Prefix ends at a literals-only sequence boundary (token low nibble 0). */
                assert(pr == 4 && memcmp(out, "abcd", 4) == 0);
            } else {
                assert(pr < 0);
            }
        }
    }

    // 7d. Extended literal length 15+255+1 = 271 exact boundary and one-byte truncation
    uint8_t fz_ext[3 + 271];
    uint8_t big_out[512];
    fz_ext[0] = 0xF0;
    fz_ext[1] = 0xFF;
    fz_ext[2] = 0x01;
    for (size_t i = 0; i < 271; ++i) {
        fz_ext[3 + i] = (uint8_t)('A' + (i % 26));
    }
    assert(lz4_decompress_safe(fz_ext, sizeof(fz_ext), big_out, sizeof(big_out)) == 271);
    assert(memcmp(big_out, fz_ext + 3, 271) == 0);
    assert(lz4_decompress_safe(fz_ext, sizeof(fz_ext) - 1, big_out, sizeof(big_out)) == -1);

    // 7e. Destination exact-length boundary and offset sweep (offset==op valid; 0/oob/max rejected)
    assert(lz4_decompress_safe(wire, sizeof(wire), out, 13) == 13);
    assert(lz4_decompress_safe(wire, sizeof(wire), out, 12) == -3);
    const uint8_t fz_off_tpl[] = {0x40, 'a', 'b', 'c', 'd', 0x01, 0x00, 0x00};
    for (uint32_t off = 1; off <= 4; ++off) {
        uint8_t fz_vec[sizeof(fz_off_tpl)];
        memcpy(fz_vec, fz_off_tpl, sizeof(fz_vec));
        fz_vec[5] = (uint8_t)off;
        fz_vec[6] = (uint8_t)(off >> 8);
        int64_t rr = lz4_decompress_safe(fz_vec, sizeof(fz_vec), out, sizeof(out));
        assert(rr == 8 && memcmp(out, "abcd", 4) == 0);
    }
    const uint8_t fz_off5[] = {0x40, 'a', 'b', 'c', 'd', 0x05, 0x00, 0x00};
    const uint8_t fz_off_max[] = {0x40, 'a', 'b', 'c', 'd', 0xFF, 0xFF, 0x00};
    assert(lz4_decompress_safe(fz_off5, sizeof(fz_off5), out, sizeof(out)) == -2);
    assert(lz4_decompress_safe(fz_off_max, sizeof(fz_off_max), out, sizeof(out)) == -2);

    // 8. Throughput smoke benchmark (256 KiB logs x 20 iters)
    int64_t bcap = lz4_compress_bound((int64_t)log_size);
    uint8_t *cbuf = (uint8_t *)malloc((size_t)bcap);
    uint8_t *dbuf = (uint8_t *)malloc(log_size);
    assert(cbuf != nullptr && dbuf != nullptr);
    const int iters = 20;
    double t0 = now_sec();
    int64_t last_c = 0;
    for (int i = 0; i < iters; ++i) {
        last_c = lz4_compress_default(logs, log_size, cbuf, (size_t)bcap);
        assert(last_c > 0);
    }
    double t1 = now_sec();
    double t2 = now_sec();
    for (int i = 0; i < iters; ++i) {
        int64_t dn = lz4_decompress_safe(cbuf, (size_t)last_c, dbuf, log_size);
        assert(dn == (int64_t)log_size);
    }
    double t3 = now_sec();
    double comp_mb_s = ((double)(log_size * (size_t)iters) / (1024.0 * 1024.0)) / (t1 - t0);
    double dec_mb_s = ((double)(log_size * (size_t)iters) / (1024.0 * 1024.0)) / (t3 - t2);

    free(cbuf);
    free(dbuf);
    free(logs);
    free(rnd);
    printf(
        "[fmx_lz4_block] PASS: roundtrip (256KiB log_ratio=%.2fx, comp=%.1f MB/s, dec=%.1f MB/s) + "
        "boundaries + RLE/wildcopy + 12 CVE gates",
        log_ratio,
        comp_mb_s,
        dec_mb_s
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

        # 1. Pure -O2 build & execution
        host_o2 = work / "host_c_o2"
        run(
            [
                *cc,
                "-std=c23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emit_prefix.with_suffix(".c")),
                "-o",
                str(host_o2),
            ],
            cwd=work,
        )
        out_o2 = run([str(host_o2)], cwd=work)
        print(f"(-O2) {out_o2}")

        # 2. -O2 + ASan+UBSan build & execution
        host_san = work / "host_c_san"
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
                str(host_san),
            ],
            cwd=work,
        )
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        out_san = run([str(host_san)], cwd=work, env=env)
        print(f"(ASan+UBSan) {out_san}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
