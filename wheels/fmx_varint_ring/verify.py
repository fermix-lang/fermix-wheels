#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix Protobuf Varint + ZigZag Ring Buffer."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_varint_ring.fmx"

HOST_C_SOURCE = r"""
#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include "fmx_varint_ring_lib.h"

static double now_sec(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

static void check_zigzag_i64(VarintRing *r, int64_t val, uint64_t expected_len) {
    auto enc = varint_encode_i64(r, val);
    assert(enc.is_ok && enc.u.ok == expected_len);
    auto dec = varint_decode_i64(r);
    assert(dec.is_ok && dec.u.ok == val);
    assert(ring_len(r) == 0);
}

static void check_u64(VarintRing *r, uint64_t val, uint64_t expected_len) {
    auto enc = varint_encode_u64(r, val);
    assert(enc.is_ok && enc.u.ok == expected_len);
    auto dec = varint_decode_u64(r);
    assert(dec.is_ok && dec.u.ok == val);
    assert(ring_len(r) == 0);
}

static void check_u32(VarintRing *r, uint32_t val, uint64_t expected_len) {
    auto enc = varint_encode_u32(r, val);
    assert(enc.is_ok && enc.u.ok == expected_len);
    auto dec = varint_decode_u32(r);
    assert(dec.is_ok && dec.u.ok == val);
    assert(ring_len(r) == 0);
}

int main(void) {
    VarintRing r = ring_new();
    assert(ring_len(&r) == 0 && ring_free(&r) == 64);

    // 1. 0, 1, -1 ZigZag roundtrip
    assert(zigzag_encode_i64(0) == 0ULL);
    assert(zigzag_encode_i64(-1) == 1ULL);
    assert(zigzag_encode_i64(1) == 2ULL);
    check_zigzag_i64(&r, 0, 1);
    check_zigzag_i64(&r, 1, 1);
    check_zigzag_i64(&r, -1, 1);

    // 2. i64::MIN (-9223372036854775808) ZigZag roundtrip
    assert(zigzag_encode_i64(INT64_MIN) == UINT64_MAX);
    check_zigzag_i64(&r, INT64_MIN, 10);

    // 3. i64::MAX (9223372036854775807) ZigZag roundtrip
    assert(zigzag_encode_i64(INT64_MAX) == UINT64_MAX - 1ULL);
    check_zigzag_i64(&r, INT64_MAX, 10);

    // 4. u64::MAX 10-byte Varint roundtrip + wire byte verification
    auto enc_max = varint_encode_u64(&r, UINT64_MAX);
    assert(enc_max.is_ok && enc_max.u.ok == 10);
    for (uint64_t i = 0; i < 9; i++) {
        auto pk = ring_peek_at(&r, i);
        assert(pk.is_ok && pk.u.ok == 0xFF);
    }
    auto pk9 = ring_peek_at(&r, 9);
    assert(pk9.is_ok && pk9.u.ok == 0x01);
    auto dec_max = varint_decode_u64(&r);
    assert(dec_max.is_ok && dec_max.u.ok == UINT64_MAX);
    assert(ring_len(&r) == 0);

    // 5. Overlong >10-byte Varint (11 bytes with MSB set -> Overlong)
    ring_clear(&r);
    for (int i = 0; i < 11; i++) {
        auto p = ring_push_byte(&r, 0x80);
        assert(p.is_ok);
    }
    auto ovl = varint_decode_u64(&r);
    assert(!ovl.is_ok && ovl.u.err == CodecErr_Overlong);

    // 6. 10th-byte overflow (10th byte > 0x01 -> Overflow)
    ring_clear(&r);
    for (int i = 0; i < 9; i++) {
        assert(ring_push_byte(&r, 0xFF).is_ok);
    }
    assert(ring_push_byte(&r, 0x02).is_ok);
    auto ovf = varint_decode_u64(&r);
    assert(!ovf.is_ok && ovf.u.err == CodecErr_Overflow);

    // 7. Truncated Varint (MSB set at end of stream -> Truncated, then complete it)
    ring_clear(&r);
    assert(ring_push_byte(&r, 0xAC).is_ok);
    auto tr = varint_decode_u64(&r);
    assert(!tr.is_ok && tr.u.err == CodecErr_Truncated);
    assert(ring_len(&r) == 1);
    assert(ring_push_byte(&r, 0x02).is_ok);
    auto ok_300 = varint_decode_u64(&r);
    assert(ok_300.is_ok && ok_300.u.ok == 300ULL);

    // 8. Empty ring pop/decode -> Empty
    ring_clear(&r);
    auto emp0 = ring_pop_byte(&r);
    assert(!emp0.is_ok && emp0.u.err == CodecErr_Empty);
    auto emp1 = varint_decode_u64(&r);
    assert(!emp1.is_ok && emp1.u.err == CodecErr_Empty);
    auto emp2 = varint_decode_i64(&r);
    assert(!emp2.is_ok && emp2.u.err == CodecErr_Empty);
    auto emp3 = varint_decode_u32(&r);
    assert(!emp3.is_ok && emp3.u.err == CodecErr_Empty);

    // 9. Full ring push -> Full
    ring_clear(&r);
    for (uint64_t i = 0; i < 64; i++) {
        auto pb = ring_push_byte(&r, (uint8_t)i);
        assert(pb.is_ok && pb.u.ok == i + 1);
    }
    assert(ring_free(&r) == 0);
    auto full_b = ring_push_byte(&r, 0x99);
    assert(!full_b.is_ok && full_b.u.err == CodecErr_Full);
    for (int i = 0; i < 5; i++) {
        assert(ring_pop_byte(&r).is_ok);
    }
    assert(ring_free(&r) == 5);
    auto full_v = varint_encode_u64(&r, UINT64_MAX);
    assert(!full_v.is_ok && full_v.u.err == CodecErr_Full);
    assert(ring_len(&r) == 59);

    // 10. Multi-wraparound push/pop cycles across CAP=64 boundary
    ring_clear(&r);
    for (uint64_t cycle = 0; cycle < 500; cycle++) {
        uint64_t v = (cycle * 0x9E3779B97F4A7C15ULL) ^ (cycle << 13);
        int64_t s = (cycle % 2 == 0) ? (int64_t)(v >> 1) : -(int64_t)(v >> 1);
        check_u64(&r, v, varint_encoded_len_u64(v));
        check_zigzag_i64(&r, s, varint_encoded_len_u64(zigzag_encode_i64(s)));
    }

    // 11. Mixed multi-value stream encode/decode across wraparound boundary
    ring_clear(&r);
    for (int i = 0; i < 53; i++) {
        assert(ring_push_byte(&r, 0xAA).is_ok);
        assert(ring_pop_byte(&r).is_ok);
    }
    assert(r.head == 53 && r.tail == 53 && ring_len(&r) == 0);
    assert(varint_encode_u64(&r, UINT64_MAX).is_ok);
    assert(varint_encode_i64(&r, INT64_MIN).is_ok);
    assert(varint_encode_u32(&r, UINT32_MAX).is_ok);
    assert(varint_encode_i64(&r, -4242424242LL).is_ok);
    assert(ring_push_byte(&r, 0x5A).is_ok);
    assert(ring_len(&r) == 31);

    assert(varint_decode_u64(&r).u.ok == UINT64_MAX);
    assert(varint_decode_i64(&r).u.ok == INT64_MIN);
    assert(varint_decode_u32(&r).u.ok == UINT32_MAX);
    assert(varint_decode_i64(&r).u.ok == -4242424242LL);
    assert(ring_pop_byte(&r).u.ok == 0x5A);
    assert(ring_len(&r) == 0);

    // 12. u32 / u8 boundary values (127, 128, 16383, 16384, u32::MAX, u32 overflow)
    check_u32(&r, 0U, 1);
    check_u32(&r, 127U, 1);
    check_u32(&r, 128U, 2);
    check_u32(&r, 16383U, 2);
    check_u32(&r, 16384U, 3);
    check_u32(&r, UINT32_MAX, 5);
    ring_clear(&r);
    for (int i = 0; i < 4; i++) {
        assert(ring_push_byte(&r, 0xFF).is_ok);
    }
    assert(ring_push_byte(&r, 0x10).is_ok);
    auto u32_ovf = varint_decode_u32(&r);
    assert(!u32_ovf.is_ok && u32_ovf.u.err == CodecErr_Overflow);

    // 12b. Desynced head/tail/len C-ABI state must fail closed via ring_is_sane
    ring_clear(&r);
    r.head = 0;
    r.tail = 2;
    r.len = 1;
    assert(!ring_push_byte(&r, 0x01).is_ok);
    assert(!ring_pop_byte(&r).is_ok);
    assert(!varint_decode_u64(&r).is_ok);

    // 12c. Tampered C-ABI struct fields must fail closed without OOB/UB
    ring_clear(&r);
    r.head = 100;
    r.tail = 100;
    r.len = 0;
    assert(ring_len(&r) == 0);
    assert(ring_free(&r) == 64);
    assert(!ring_push_byte(&r, 0x01).is_ok);
    assert(ring_push_byte(&r, 0x01).u.err == CodecErr_Full);
    assert(!ring_pop_byte(&r).is_ok);
    assert(!ring_peek_at(&r, 0).is_ok);
    assert(!varint_encode_u64(&r, 1).is_ok);
    assert(!varint_decode_u64(&r).is_ok);
    assert(!varint_decode_u32(&r).is_ok);

    ring_clear(&r);
    r.head = UINT64_MAX;
    r.tail = 63;
    r.len = 0;
    assert(ring_len(&r) == 0);
    assert(!ring_push_byte(&r, 0x02).is_ok);
    assert(!ring_pop_byte(&r).is_ok);
    assert(!ring_peek_at(&r, 0).is_ok);
    assert(!varint_decode_i64(&r).is_ok);
    assert(ring_clear(&r) == 0 && ring_len(&r) == 0 && ring_free(&r) == 64);
    assert(ring_push_byte(&r, 0x02).is_ok && ring_pop_byte(&r).u.ok == 0x02);

    ring_clear(&r);
    r.len = 65ULL;
    assert(ring_len(&r) == 64);
    assert(ring_free(&r) == 0);
    assert(ring_push_byte(&r, 0x01).u.err == CodecErr_Full);
    assert(ring_pop_byte(&r).u.err == CodecErr_Empty);
    assert(ring_peek_at(&r, 0).u.err == CodecErr_Empty);
    assert(varint_encode_u64(&r, 1).u.err == CodecErr_Full);
    assert(varint_decode_u64(&r).u.err == CodecErr_Empty);
    assert(varint_decode_u32(&r).u.err == CodecErr_Empty);

    ring_clear(&r);
    r.head = 0;
    r.tail = 0;
    r.len = UINT64_MAX;
    assert(ring_len(&r) == 64);
    assert(ring_free(&r) == 0);
    assert(ring_push_byte(&r, 0x01).u.err == CodecErr_Full);
    assert(ring_pop_byte(&r).u.err == CodecErr_Empty);
    assert(ring_peek_at(&r, UINT64_MAX).u.err == CodecErr_Empty);

    // Full sized len with tampered non-canonical head/tail is rejected.
    ring_clear(&r);
    r.head = 1;
    r.tail = 2;
    r.len = 64;
    assert(ring_len(&r) == 64 && ring_free(&r) == 0);
    assert(ring_push_byte(&r, 0x01).u.err == CodecErr_Full);
    assert(ring_pop_byte(&r).u.err == CodecErr_Empty);

    // Peek offsets beyond len (including u64::MAX) fail closed; valid offsets work.
    ring_clear(&r);
    for (uint64_t i = 0; i < 4; i++) {
        assert(ring_push_byte(&r, (uint8_t)(0x10 + i)).is_ok);
    }
    for (uint64_t off = 4; off < 8; off++) {
        assert(!ring_peek_at(&r, off).is_ok);
    }
    assert(ring_peek_at(&r, UINT64_MAX).u.err == CodecErr_Empty);
    auto pk_ok = ring_peek_at(&r, 2);
    assert(pk_ok.is_ok && pk_ok.u.ok == 0x12);

    // 13. Throughput benchmark: 200,000 Varint+ZigZag i64 encode+decode ops
    ring_clear(&r);
    const uint64_t iters = 200000ULL;
    uint64_t total_bytes = 0;
    uint64_t sink = 0;
    double t0 = now_sec();
    for (uint64_t i = 0; i < iters; i++) {
        int64_t v = (int64_t)((i * 2654435761ULL) ^ (i << 17));
        if (i & 1ULL) {
            v = -v;
        }
        auto e = varint_encode_i64(&r, v);
        assert(e.is_ok);
        total_bytes += e.u.ok;
        auto d = varint_decode_i64(&r);
        assert(d.is_ok);
        sink += (uint64_t)d.u.ok;
    }
    double dt = now_sec() - t0;
    assert(sink != 0);
    double ops_per_sec = (double)iters / dt;
    double mb_per_sec = ((double)total_bytes / (1024.0 * 1024.0)) / dt;

    printf(
        "fmx_varint_ring C23 ASan+UBSan PASS "
        "(cases=12+, %.2f M ops/s, %.1f MB/s, state_size=%zuB)\n",
        ops_per_sec / 1e6,
        mb_per_sec,
        sizeof(VarintRing)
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
    parser = argparse.ArgumentParser(description="Verify fmx_varint_ring wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_varint_ring_") as td:
        work = Path(td)
        diag = work / "fmx_varint_ring.diag"
        emit_prefix = work / "fmx_varint_ring_lib"
        so_path = work / "libfmx_varint_ring.so"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        emitted_c = emit_prefix.with_suffix(".c")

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
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                "-DFMX_UNLIKELY(x)=__builtin_expect(!!(x),0)",
                str(emitted_c),
                f"-I{args.runtime_dir}",
                "-o",
                str(so_path),
            ],
            cwd=work,
        )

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
                str(host_c),
                f"-I{work}",
                f"-L{work}",
                "-lfmx_varint_ring",
                f"-Wl,-rpath,{work}",
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        out = run([str(host_bin)], cwd=work, env=env)
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
