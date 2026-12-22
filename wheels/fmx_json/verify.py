#!/usr/bin/env python3
"""End-to-end adversarial verification for pure-Fermix RFC 8259 JSON scanner."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_json.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_json_lib.h"

static JsonSummary scan_str(const char *s, size_t n) {
    JsonScanner *st = (JsonScanner *)calloc(1, sizeof(JsonScanner));
    assert(st != nullptr);
    int64_t rc = json_scan_slice(st, (const uint8_t *)s, n);
    JsonSummary sum = json_summary(st);
    assert((rc == 0) == (sum.ok == 1));
    free(st);
    return sum;
}

static JsonSummary scan_stream_1by1(const char *s, size_t n) {
    JsonScanner *st = (JsonScanner *)calloc(1, sizeof(JsonScanner));
    assert(st != nullptr);
    json_init(st);
    int64_t rc = 0;
    for (size_t i = 0; i < n; i++) {
        rc = json_feed_byte(st, (int64_t)(unsigned char)s[i]);
        if (rc < 0) {
            break;
        }
    }
    if (rc == 0) {
        rc = json_finish(st);
    }
    JsonSummary sum = json_summary(st);
    assert((rc == 0) == (sum.ok == 1));
    free(st);
    return sum;
}

static void assert_valid(
    const char *s,
    int64_t objs,
    int64_t arrs,
    int64_t strs,
    int64_t nums,
    int64_t lits,
    int64_t max_depth
) {
    size_t n = strlen(s);
    JsonSummary a = scan_str(s, n);
    JsonSummary b = scan_stream_1by1(s, n);
    assert(a.ok == 1 && b.ok == 1);
    assert(a.err_code == 0 && b.err_code == 0);
    assert(a.objects == objs && b.objects == objs);
    assert(a.arrays == arrs && b.arrays == arrs);
    assert(a.strings == strs && b.strings == strs);
    assert(a.numbers == nums && b.numbers == nums);
    assert(a.literals == lits && b.literals == lits);
    assert(a.max_depth == max_depth && b.max_depth == max_depth);
}

static void assert_invalid(const char *s, size_t n, int64_t expected_err) {
    JsonSummary a = scan_str(s, n);
    JsonSummary b = scan_stream_1by1(s, n);
    assert(a.ok == 0 && b.ok == 0);
    assert(a.err_code == expected_err && b.err_code == expected_err);
}

int main(void) {
    // ABI invariance: JsonScanner layout must stay 624 bytes
    assert(sizeof(JsonScanner) == 624);

    // 1. Valid scalars, containers, numbers, escapes, unicode, nesting
    assert_valid("null", 0, 0, 0, 0, 1, 0);
    assert_valid("true", 0, 0, 0, 0, 1, 0);
    assert_valid("false", 0, 0, 0, 0, 1, 0);
    assert_valid("0", 0, 0, 0, 1, 0, 0);
    assert_valid("-0", 0, 0, 0, 1, 0, 0);
    assert_valid("-12345.6789e+10", 0, 0, 0, 1, 0, 0);
    assert_valid("0.0E-5", 0, 0, 0, 1, 0, 0);
    assert_valid("\"hello\\n\\t\\\"\\\\\\/\\b\\f\\r\\u0041\\u4e2d\"", 0, 0, 1, 0, 0, 0);
    assert_valid("{}", 1, 0, 0, 0, 0, 1);
    assert_valid("[]", 0, 1, 0, 0, 0, 1);
    assert_valid(
        " \t\r\n{\"name\":\"fermix\",\"ver\":[0,2,true,false,null,{\"ok\":-3.14e2}]}\n",
        2, 1, 4, 3, 3, 3
    );
    // UTF-16 BMP boundaries & valid surrogate pairs (values + object keys)
    assert_valid("\"\\uD7FF\\uE000\"", 0, 0, 1, 0, 0, 0);
    assert_valid("\"\\uD800\\uDC00\"", 0, 0, 1, 0, 0, 0);
    assert_valid("\"\\uDBFF\\uDFFF\"", 0, 0, 1, 0, 0, 0);
    assert_valid("\"\\uD83D\\uDE00\"", 0, 0, 1, 0, 0, 0);
    assert_valid("\"\\ud83d\\ude00\"", 0, 0, 1, 0, 0, 0);
    assert_valid("{\"\\uD83D\\uDE00\":1}", 1, 0, 1, 1, 0, 1);

    // 2. Exact maximum nesting depth = 64 must pass; depth = 65 must fail with -7
    char d64[130];
    for (int i = 0; i < 64; i++) {
        d64[i] = '[';
        d64[127 - i] = ']';
    }
    d64[128] = '\0';
    assert_valid(d64, 0, 64, 0, 0, 0, 64);

    char d65[132];
    for (int i = 0; i < 65; i++) {
        d65[i] = '[';
        d65[129 - i] = ']';
    }
    d65[130] = '\0';
    assert_invalid(d65, 130, -7);

    // 3. Adversarial malformed JSON rejections
    assert_invalid("", 0, -9);                        // empty input
    assert_invalid("   \n\t ", 6, -9);                // whitespace only
    assert_invalid("{", 1, -9);                       // unclosed object
    assert_invalid("[1, 2", 5, -9);                   // unclosed array
    assert_invalid("[1,]", 4, -1);                    // trailing comma in array
    assert_invalid("{\"a\":1,}", 8, -4);              // trailing comma in object
    assert_invalid("{1:2}", 5, -4);                   // non-string object key
    assert_invalid("{\"a\" 1}", 7, -4);               // missing colon
    assert_invalid("{\"a\":}", 6, -1);                // missing object value
    assert_invalid("[1, 2}", 6, -3);                  // mismatched delimiter
    assert_invalid("{\"a\":1]", 7, -3);               // mismatched delimiter
    assert_invalid("true false", 10, -2);             // trailing value
    assert_invalid("01", 2, -6);                      // leading zero
    assert_invalid("-01", 3, -6);                     // negative leading zero
    assert_invalid("-", 1, -9);                       // bare minus
    assert_invalid("1.", 2, -9);                      // trailing decimal point
    assert_invalid("1.e5", 4, -6);                    // missing fraction digits
    assert_invalid("1e", 2, -9);                      // incomplete exponent
    assert_invalid("1e+", 3, -9);                     // exponent sign without digits
    assert_invalid("+1", 2, -1);                      // leading plus forbidden
    assert_invalid("\"unterminated", 13, -9);         // unclosed string
    assert_invalid("\"bad\nnewline\"", 13, -5);       // unescaped control char
    assert_invalid("\"bad\x01ctrl\"", 11, -5);        // unescaped 0x01 control char
    assert_invalid("\"\\x41\"", 6, -5);               // invalid escape \x
    assert_invalid("\"\\u123g\"", 8, -5);             // non-hex unicode escape
    assert_invalid("\"\\u12\"", 6, -5);               // truncated unicode escape
    assert_invalid("tru", 3, -9);                     // truncated literal
    assert_invalid("trux", 4, -8);                    // invalid literal
    assert_invalid("nulL", 4, -8);                    // case-sensitive literal
    assert_invalid("fals", 4, -9);                    // truncated false
    // UTF-16 surrogate-pair adversarial rejections (RFC 8259 §7)
    assert_invalid("\"\\uD800\"", 8, -5);            // lone min high surrogate
    assert_invalid("\"\\uDBFF\"", 8, -5);            // lone max high surrogate
    assert_invalid("\"\\uDC00\"", 8, -5);            // lone min low surrogate
    assert_invalid("\"\\uDFFF\"", 8, -5);            // lone max low surrogate
    assert_invalid("\"\\uD800\\uD800\"", 14, -5);  // high + high surrogate
    assert_invalid("\"\\uD800\\n\"", 10, -5);      // high + non-u escape
    assert_invalid("\"\\uD800\\u0041\"", 14, -5);  // high + BMP escape
    assert_invalid("\"\\uD800\\uD7FF\"", 14, -5);  // high + below low surrogate
    assert_invalid("\"\\uD800\\uE000\"", 14, -5);  // high + above low surrogate
    assert_invalid("{\"\\uD800\":1}", 12, -5);      // lone high surrogate in object key
    assert_invalid("\"\\uD83D", 7, -9);              // truncated EOF expecting low slash
    assert_invalid("\"\\uD83D\\", 8, -9);          // truncated EOF expecting low u
    assert_invalid("\"\\uD83D\\uDE", 11, -9);      // truncated EOF inside low hex

    printf(
        "fmx_json C23 ASan+UBSan PASS (valid=18, depth64=1, adversarial=44, state_size=%zuB)\n",
        sizeof(JsonScanner)
    );
    return 0;
}
"""


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(cmd, check=False, cwd=str(cwd), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_json wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_json_") as td:
        work = Path(td)
        diag = work / "fmx_json.diag"
        emit_prefix = work / "fmx_json_lib"
        out_c = work / "fmx_json_lib.c"
        host_c = work / "host.c"
        host_bin = work / "host_verify"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=WHEEL_DIR)
        diag_text = diag.read_text(encoding="utf-8").strip()
        if diag_text:
            raise RuntimeError(f"Unexpected diagnostics for {FMX_SRC}:\n{diag_text}")

        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=WHEEL_DIR)
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")

        run(
            [
                *cc,
                "-std=c23",
                "-O1",
                "-g",
                "-fwrapv",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{work}",
                str(host_c),
                str(out_c),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        output = run([str(host_bin)], cwd=work, env=env)
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
