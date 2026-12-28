#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_str_fmt."""

from __future__ import annotations

import argparse
import random
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_str_fmt.fmx"


def _c_u32_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint32_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u16_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint16_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u8_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint8_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u64_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}ULL" for v in data) if data else "0ULL"
    return f"static const uint64_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_i64_array(name: str, data: list[int]) -> str:
    toks = []
    for v in data:
        if v == -(1 << 63):
            toks.append("(-9223372036854775807LL - 1LL)")
        else:
            toks.append(f"{v}LL")
    body = ", ".join(toks) if toks else "0LL"
    return f"static const int64_t {name}[{max(len(toks), 1)}] = {{{body}}};\n"


def _escape_c_string(pool: list[str]) -> str:
    return "".join(ch if ch not in ('"', "\\") else "\\" + ch for ch in pool)


def _str_fmt_vectors_header() -> str:
    rng = random.Random(0x182)

    u64_vals = [
        0, 1, 9, 10, 42, 99, 100, 255, 256, 999, 1000,
        12345678901234567890, (1 << 63) - 1, 1 << 63, (1 << 64) - 1,
    ]
    u64_vals += [rng.getrandbits(64) for _ in range(24)]

    i64_vals = [
        -(1 << 63), -(1 << 63) + 1, -(1 << 63) + 2, -(10**18),
        -999999999, -100, -42, -10, -9, -1, 0, 1, 9, 10, 42, 100,
        999999999, 10**18, (1 << 63) - 2, (1 << 63) - 1,
    ]
    i64_vals += [rng.randrange(-(1 << 63), 1 << 63) for _ in range(24)]

    hex_vals = [
        0, 1, 0xF, 0x10, 0xAB, 0xDEADBEEF, 0xFFFFFFFFFFFFFFFF,
        1 << 63, 0x0123456789ABCDEF,
    ]
    hex_vals += [rng.getrandbits(64) for _ in range(8)]

    u64_pool: list[str] = []
    u64_off: list[int] = []
    u64_len: list[int] = []
    for v in u64_vals:
        s = str(v)
        u64_off.append(len(u64_pool))
        u64_len.append(len(s))
        u64_pool.extend(s)

    i64_pool: list[str] = []
    i64_off: list[int] = []
    i64_len: list[int] = []
    for v in i64_vals:
        s = str(v)
        i64_off.append(len(i64_pool))
        i64_len.append(len(s))
        i64_pool.extend(s)

    hex_vals_out: list[int] = []
    hex_upper: list[int] = []
    hex_width: list[int] = []
    hex_pool: list[str] = []
    hex_off: list[int] = []
    hex_len: list[int] = []
    for v in hex_vals:
        for upper in (0, 1):
            for min_width in (0, 1, 2, 8, 16, 20):
                s = format(v, "X" if upper else "x")
                if min_width > len(s):
                    s = "0" * (min_width - len(s)) + s
                hex_vals_out.append(v)
                hex_upper.append(upper)
                hex_width.append(min_width)
                hex_off.append(len(hex_pool))
                hex_len.append(len(s))
                hex_pool.extend(s)

    def c_str_array(name: str, pool: list[str]) -> str:
        escaped = _escape_c_string(pool)
        return f'static const char {name}[{len(pool) + 1}] = "{escaped}";\n'

    lines = [
        "#pragma once\n",
        f"#define FMT_U64_COUNT {len(u64_vals)}\n",
        f"#define FMT_I64_COUNT {len(i64_vals)}\n",
        f"#define FMT_HEX_COUNT {len(hex_vals_out)}\n",
        _c_u64_array("fmt_u64_vals", u64_vals),
        c_str_array("fmt_u64_expected", u64_pool),
        _c_u32_array("fmt_u64_off", u64_off),
        _c_u16_array("fmt_u64_len", u64_len),
        _c_i64_array("fmt_i64_vals", i64_vals),
        c_str_array("fmt_i64_expected", i64_pool),
        _c_u32_array("fmt_i64_off", i64_off),
        _c_u16_array("fmt_i64_len", i64_len),
        _c_u64_array("fmt_hex_vals", hex_vals_out),
        _c_u8_array("fmt_hex_upper", hex_upper),
        _c_u8_array("fmt_hex_width", hex_width),
        c_str_array("fmt_hex_expected", hex_pool),
        _c_u32_array("fmt_hex_off", hex_off),
        _c_u16_array("fmt_hex_len", hex_len),
    ]
    return "".join(lines)

HOST_C_SOURCE = r"""
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_str_fmt_lib.h"
#include "str_fmt_vectors.h"

int main(void) {
    // 1. String predicates & search
    const uint8_t *s1 = (const uint8_t *)"fermix-os-kernel";
    const uint8_t *p1 = (const uint8_t *)"fermix";
    const uint8_t *e1 = (const uint8_t *)"kernel";
    const uint8_t *m1 = (const uint8_t *)"-os-";
    const uint8_t *miss = (const uint8_t *)"linux";

    assert(str_eq(s1, 16, s1, 16) == 1);
    assert(str_eq(s1, 16, p1, 6) == 0);
    assert(str_starts_with(s1, 16, p1, 6) == 1);
    assert(str_starts_with(s1, 16, miss, 5) == 0);
    assert(str_ends_with(s1, 16, e1, 6) == 1);
    assert(str_ends_with(s1, 16, miss, 5) == 0);
    assert(str_find_byte(s1, 16, '-') == 6);
    assert(str_find_byte(s1, 16, 'z') == -1);
    assert(str_find_sub(s1, 16, m1, 4) == 6);
    assert(str_find_sub(s1, 16, miss, 5) == -1);

    // 2. ASCII trim
    const uint8_t *ws = (const uint8_t *)" \t\r\nhello world\n\t ";
    StrSpan sp = {0};
    assert(str_trim_ascii(ws, strlen((const char *)ws), &sp) == 0);
    assert(sp.start == 4 && sp.len == 11);
    assert(memcmp(ws + sp.start, "hello world", 11) == 0);

    // 3. Formatting decimal & hex
    uint8_t buf[32];
    int64_t n = fmt_u64_dec(0ULL, buf, sizeof(buf));
    assert(n == 1 && memcmp(buf, "0", 1) == 0);

    n = fmt_u64_dec(UINT64_MAX, buf, sizeof(buf));
    assert(n == 20 && memcmp(buf, "18446744073709551615", 20) == 0);
    assert(fmt_u64_dec(UINT64_MAX, buf, 19) == -1);

    n = fmt_i64_dec(INT64_MIN, buf, sizeof(buf));
    assert(n == 20 && memcmp(buf, "-9223372036854775808", 20) == 0);

    n = fmt_i64_dec(-42, buf, sizeof(buf));
    assert(n == 3 && memcmp(buf, "-42", 3) == 0);

    n = fmt_u64_hex(0x0000cafeULL, 1, 8, buf, sizeof(buf));
    assert(n == 8 && memcmp(buf, "0000CAFE", 8) == 0);

    n = fmt_u64_hex(0xdeadbeefULL, 0, 0, buf, sizeof(buf));
    assert(n == 8 && memcmp(buf, "deadbeef", 8) == 0);

    // min_width > 16 pads instead of silently clamping to 16.
    n = fmt_u64_hex(0xabULL, 0, 20, buf, sizeof(buf));
    assert(n == 20 && memcmp(buf, "000000000000000000ab", 20) == 0);
    n = fmt_u64_hex(0ULL, 1, 17, buf, sizeof(buf));
    assert(n == 17 && memcmp(buf, "00000000000000000", 17) == 0);
    uint8_t small_buf[16];
    assert(fmt_u64_hex(0xabULL, 0, 20, small_buf, sizeof(small_buf)) == -1);

    // 4. Parsing u64, i64, hex with overflow & adversarial rejections
    uint64_t uval = 0;
    int64_t ival = 0;
    assert(parse_u64_dec((const uint8_t *)"18446744073709551615", 20, &uval) == 0);
    assert(uval == UINT64_MAX);
    assert(parse_u64_dec((const uint8_t *)"18446744073709551616", 20, &uval) == -4);
    assert(parse_u64_dec((const uint8_t *)"", 0, &uval) == -2);
    assert(parse_u64_dec((const uint8_t *)"12a4", 4, &uval) == -3);

    assert(parse_i64_dec((const uint8_t *)"-9223372036854775808", 20, &ival) == 0);
    assert(ival == INT64_MIN);
    assert(parse_i64_dec((const uint8_t *)"-9223372036854775809", 20, &ival) == -4);
    assert(parse_i64_dec((const uint8_t *)"9223372036854775807", 19, &ival) == 0);
    assert(ival == INT64_MAX);
    assert(parse_i64_dec((const uint8_t *)"9223372036854775808", 19, &ival) == -4);
    assert(parse_i64_dec((const uint8_t *)"-", 1, &ival) == -3);

    assert(parse_u64_hex((const uint8_t *)"0xDeadBeef01234567", 18, &uval) == 0);
    assert(uval == 0xDEADBEEF01234567ULL);
    assert(parse_u64_hex((const uint8_t *)"0x10000000000000000", 19, &uval) == -4);
    assert(parse_u64_hex((const uint8_t *)"0x", 2, &uval) == -3);

    // Arbitrary leading zeros are valid when the numeric value fits u64.
    assert(parse_u64_hex((const uint8_t *)"00000000000000010", 17, &uval) == 0);
    assert(uval == 0x10ULL);
    assert(parse_u64_hex((const uint8_t *)"0X00000000000000000000000000000001", 34, &uval) == 0);
    assert(uval == 1ULL);
    assert(parse_u64_hex(
        (const uint8_t *)"00000000000000000FFFFFFFFFFFFFFFF", 33, &uval) == 0);
    assert(uval == UINT64_MAX);
    assert(parse_u64_hex(
        (const uint8_t *)"000000000000000010000000000000000", 33, &uval) == -4);
    assert(parse_u64_hex(
        (const uint8_t *)"0x0000000000000000FFFFFFFFFFFFFFFFFF", 36, &uval) == -4);

    // 4b. Differential exact-fit / truncation / INT64_MIN invariants
    uint8_t exact_buf[40];
    uint8_t guard_buf[40];
    for (int ci = 0; ci < FMT_U64_COUNT; ci++) {
        uint64_t v = fmt_u64_vals[ci];
        uint32_t off = fmt_u64_off[ci];
        uint32_t len = fmt_u64_len[ci];
        const char *exp = fmt_u64_expected + off;
        assert(len + 4 <= sizeof(exact_buf));
        memset(exact_buf, 0xA5, sizeof(exact_buf));
        assert(fmt_u64_dec(v, exact_buf, (int64_t)len) == (int64_t)len);
        assert(memcmp(exact_buf, exp, len) == 0);
        for (uint32_t k = len; k < sizeof(exact_buf); k++) {
            assert(exact_buf[k] == 0xA5);
        }
        memset(guard_buf, 0x5A, sizeof(guard_buf));
        assert(fmt_u64_dec(v, guard_buf, (int64_t)len - 1) == -1);
        for (size_t k = 0; k < sizeof(guard_buf); k++) {
            assert(guard_buf[k] == 0x5A);
        }
        memset(guard_buf, 0x5A, sizeof(guard_buf));
        assert(fmt_u64_dec(v, guard_buf, (int64_t)len + 3) == (int64_t)len);
        assert(memcmp(guard_buf, exp, len) == 0);
        for (size_t k = len; k < sizeof(guard_buf); k++) {
            assert(guard_buf[k] == 0x5A);
        }
        uint64_t pval = 0;
        assert(parse_u64_dec((const uint8_t *)exp, len, &pval) == 0 && pval == v);
    }
    for (int ci = 0; ci < FMT_I64_COUNT; ci++) {
        int64_t v = fmt_i64_vals[ci];
        uint32_t off = fmt_i64_off[ci];
        uint32_t len = fmt_i64_len[ci];
        const char *exp = fmt_i64_expected + off;
        assert(len + 4 <= sizeof(exact_buf));
        memset(exact_buf, 0xA5, sizeof(exact_buf));
        assert(fmt_i64_dec(v, exact_buf, (int64_t)len) == (int64_t)len);
        assert(memcmp(exact_buf, exp, len) == 0);
        for (uint32_t k = len; k < sizeof(exact_buf); k++) {
            assert(exact_buf[k] == 0xA5);
        }
        memset(guard_buf, 0x5A, sizeof(guard_buf));
        assert(fmt_i64_dec(v, guard_buf, (int64_t)len - 1) == -1);
        for (size_t k = 0; k < sizeof(guard_buf); k++) {
            assert(guard_buf[k] == 0x5A);
        }
        memset(guard_buf, 0x5A, sizeof(guard_buf));
        assert(fmt_i64_dec(v, guard_buf, (int64_t)len + 3) == (int64_t)len);
        assert(memcmp(guard_buf, exp, len) == 0);
        for (size_t k = len; k < sizeof(guard_buf); k++) {
            assert(guard_buf[k] == 0x5A);
        }
        int64_t pval = 0;
        assert(parse_i64_dec((const uint8_t *)exp, len, &pval) == 0 && pval == v);
    }
    for (int ci = 0; ci < FMT_HEX_COUNT; ci++) {
        uint64_t v = fmt_hex_vals[ci];
        uint32_t off = fmt_hex_off[ci];
        uint32_t len = fmt_hex_len[ci];
        const char *exp = fmt_hex_expected + off;
        assert(len + 4 <= sizeof(exact_buf));
        memset(exact_buf, 0xA5, sizeof(exact_buf));
        assert(fmt_u64_hex(v, fmt_hex_upper[ci], fmt_hex_width[ci],
                           exact_buf, (int64_t)len) == (int64_t)len);
        assert(memcmp(exact_buf, exp, len) == 0);
        for (uint32_t k = len; k < sizeof(exact_buf); k++) {
            assert(exact_buf[k] == 0xA5);
        }
        memset(guard_buf, 0x5A, sizeof(guard_buf));
        assert(fmt_u64_hex(v, fmt_hex_upper[ci], fmt_hex_width[ci],
                           guard_buf, (int64_t)len - 1) == -1);
        for (size_t k = 0; k < sizeof(guard_buf); k++) {
            assert(guard_buf[k] == 0x5A);
        }
        memset(guard_buf, 0x5A, sizeof(guard_buf));
        assert(fmt_u64_hex(v, fmt_hex_upper[ci], fmt_hex_width[ci],
                           guard_buf, (int64_t)len + 3) == (int64_t)len);
        assert(memcmp(guard_buf, exp, len) == 0);
        for (size_t k = len; k < sizeof(guard_buf); k++) {
            assert(guard_buf[k] == 0x5A);
        }
        uint64_t pval = 0;
        assert(parse_u64_hex((const uint8_t *)exp, len, &pval) == 0 && pval == v);
    }

    // 5. NULL pointers and corrupted slices fail closed under ASan/UBSan
    StrSpan nsp = {0};
    uint8_t outbuf[8];
    assert(str_eq(NULL, 4, s1, 4) == 0);
    assert(str_eq(s1, 4, NULL, 4) == 0);
    assert(str_starts_with(NULL, 4, p1, 1) == 0);
    assert(str_starts_with(s1, 4, NULL, 1) == 0);
    assert(str_ends_with(NULL, 4, e1, 1) == 0);
    assert(str_ends_with(s1, 4, NULL, 1) == 0);
    assert(str_find_byte(NULL, 4, '-') == -1);
    assert(str_find_sub(NULL, 4, m1, 1) == -1);
    assert(str_find_sub(s1, 4, NULL, 1) == -1);
    assert(str_trim_ascii(NULL, 4, &nsp) == -5);
    assert(str_trim_ascii(ws, 4, NULL) == -5);
    assert(fmt_u64_dec(7ULL, NULL, 4) == -5);
    assert(fmt_i64_dec(-7, NULL, 4) == -5);
    assert(fmt_u64_hex(0xabULL, 0, 2, NULL, 4) == -5);
    assert(parse_u64_dec(NULL, 4, &uval) == -5);
    assert(parse_u64_dec(s1, 4, NULL) == -5);
    assert(parse_i64_dec(NULL, 4, &ival) == -5);
    assert(parse_i64_dec(s1, 4, NULL) == -5);
    assert(parse_u64_hex(NULL, 4, &uval) == -5);
    assert(parse_u64_hex(s1, 4, NULL) == -5);

    // NULL+0 empty slices remain well-defined; cap=0 / out_cap<required fail closed.
    assert(str_eq(NULL, 0, NULL, 0) == 1);
    assert(str_find_byte(NULL, 0, 'x') == -1);
    assert(str_find_sub(NULL, 0, NULL, 0) == 0);
    assert(parse_u64_dec(NULL, 0, &uval) == -2);
    assert(fmt_u64_dec(0ULL, outbuf, 0) == -1);
    assert(fmt_u64_hex(0xabULL, 0, 8, outbuf, 4) == -1);

    printf("[fmx_str_fmt] PASS: search/trim + dec/hex fmt + INT64_MIN/UINT64_MAX overflow gates");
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
    parser = argparse.ArgumentParser(description="Verify fmx_str_fmt wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_str_fmt_") as td:
        work = Path(td)
        diag = work / "fmx_str_fmt.diag"
        emit_prefix = work / "fmx_str_fmt_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        (work / "str_fmt_vectors.h").write_text(_str_fmt_vectors_header(), encoding="utf-8")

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
