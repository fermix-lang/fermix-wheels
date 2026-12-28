#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_str_fmt."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_str_fmt.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_str_fmt_lib.h"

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
