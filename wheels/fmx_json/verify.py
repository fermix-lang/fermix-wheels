#!/usr/bin/env python3
"""End-to-end adversarial verification for pure-Fermix RFC 8259 JSON scanner."""

from __future__ import annotations

import argparse
import json
import os
import random
import re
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

    // 4. Additional RFC 8259 boundary corpora (objects nesting, raw controls, escapes)
    char od64[512];
    char od65[512];
    int opos = 0;
    for (int i = 0; i < 64; i++) {
        memcpy(od64 + opos, "{\"a\":", 5);
        opos += 5;
    }
    od64[opos++] = '0';
    for (int i = 0; i < 64; i++) od64[opos++] = '}';
    od64[opos] = '\0';
    JsonSummary od64a = scan_str(od64, (size_t)opos);
    JsonSummary od64b = scan_stream_1by1(od64, (size_t)opos);
    assert(od64a.ok == 1 && od64b.ok == 1);
    assert(od64a.objects == 64 && od64a.max_depth == 64);
    assert(od64b.objects == 64 && od64b.max_depth == 64);

    int opos65 = 0;
    for (int i = 0; i < 65; i++) {
        memcpy(od65 + opos65, "{\"a\":", 5);
        opos65 += 5;
    }
    od65[opos65++] = '0';
    for (int i = 0; i < 65; i++) od65[opos65++] = '}';
    od65[opos65] = '\0';
    assert_invalid(od65, (size_t)opos65, -7);

    const char nul_in_str[] = { '"', 'a', '\0', 'b', '"' };
    assert_invalid(nul_in_str, sizeof(nul_in_str), -5);
    assert_valid("\"\\u0000\"", 0, 0, 1, 0, 0, 0);
    assert_valid("\"\x7f\"", 0, 0, 1, 0, 0, 0);
    assert_valid("\r\n\t 0 \r\n\t", 0, 0, 0, 1, 0, 0);
    assert_valid("123456789012345678901234567890.5e-300", 0, 0, 0, 1, 0, 0);
    assert_valid("[true,false,null]", 0, 1, 0, 0, 3, 1);
    assert_invalid(".5", 2, -1);
    assert_invalid("--1", 3, -6);
    assert_invalid("1e--2", 5, -6);
    assert_invalid("[1 2]", 5, -2);
    assert_invalid("\"\\uD800\\uDBFF\"", 14, -5);

    // 5. Deterministic fixed-seed mutation & truncation corpus: slice vs stream must agree
    {
        static const char *const seeds[] = {
            "{\"a\":[1,true,false,null,\"x\\n\\u4e2d\"],\"b\":-12.5e+3}",
            "[[[[[[[[[[0]]]]]]]]]]",
            "\"\\uD83D\\uDE00\\uD7FF\\uE000\"",
            "{\"k\":{\"n\":[0,0.0,1e-5,2E+10]}}",
            "[true,false,null]",
            "[]",
            "{}"
        };
        uint64_t rng = 0x9E3779B97F4A7C15ULL;
        for (size_t iter = 0; iter < 2000; iter++) {
            const char *seed = seeds[iter % (sizeof(seeds) / sizeof(seeds[0]))];
            size_t seed_len = strlen(seed);
            uint8_t buf[128];
            assert(seed_len <= sizeof(buf));
            memcpy(buf, seed, seed_len);
            size_t len = seed_len;
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            switch (rng % 5u) {
                case 0:
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    len = (size_t)(rng % (len + 1u));
                    break;
                case 1: {
                    if (len == 0) break;
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    size_t idx = (size_t)(rng % len);
                    buf[idx] ^= (uint8_t)(1u << (rng % 8u));
                    break;
                }
                case 2: {
                    if (len >= sizeof(buf)) break;
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    size_t idx = (size_t)(rng % (len + 1u));
                    memmove(buf + idx + 1, buf + idx, len - idx);
                    buf[idx] = (uint8_t)(rng & 0xFFu);
                    len++;
                    break;
                }
                case 3: {
                    if (len == 0) break;
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    size_t idx = (size_t)(rng % len);
                    memmove(buf + idx, buf + idx + 1, len - idx - 1);
                    len--;
                    break;
                }
                default: {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    size_t n = (size_t)(rng % 16u) + 1u;
                    len = n;
                    for (size_t i = 0; i < n; i++) {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        buf[i] = (uint8_t)(rng & 0xFFu);
                    }
                    break;
                }
            }
            JsonScanner *sa = (JsonScanner *)calloc(1, sizeof(JsonScanner));
            JsonScanner *sb = (JsonScanner *)calloc(1, sizeof(JsonScanner));
            JsonScanner *sc = (JsonScanner *)calloc(1, sizeof(JsonScanner));
            assert(sa != nullptr && sb != nullptr && sc != nullptr);
            int64_t rca = json_scan_slice(sa, buf, len);
            json_init(sb);
            int64_t rcb = 0;
            for (size_t i = 0; i < len; i++) {
                rcb = json_feed_byte(sb, (int64_t)buf[i]);
                if (rcb < 0) break;
            }
            if (rcb == 0) rcb = json_finish(sb);
            JsonSummary a = json_summary(sa);
            JsonSummary b = json_summary(sb);
            assert((rca == 0) == (a.ok == 1));
            assert((rcb == 0) == (b.ok == 1));
            assert((a.ok == 1) == (b.ok == 1));
            if (a.ok == 0) {
                assert(a.err_code == b.err_code);
                assert(a.err_pos == b.err_pos);
                assert(a.bytes == b.bytes);
            } else {
                assert(a.bytes == (int64_t)len && b.bytes == (int64_t)len);
                assert(a.objects == b.objects && a.arrays == b.arrays);
                assert(a.strings == b.strings && a.numbers == b.numbers);
                assert(a.literals == b.literals && a.max_depth == b.max_depth);
            }
            if (rca < 0) {
                assert(json_feed_byte(sb, ']') == a.err_code);
            }
            assert(json_scan_slice(sc, buf, len) == rca);
            JsonSummary c = json_summary(sc);
            assert(c.ok == a.ok && c.err_code == a.err_code && c.err_pos == a.err_pos);
            assert(c.bytes == a.bytes && c.objects == a.objects && c.arrays == a.arrays);
            assert(c.strings == a.strings && c.numbers == a.numbers);
            assert(c.literals == a.literals && c.max_depth == a.max_depth);
            free(sa);
            free(sb);
            free(sc);
        }
    }

    printf(
        "fmx_json C23 ASan+UBSan PASS (valid=24, depth64=2, adversarial=50, "
        "mutation_corpus=2000, state_size=%zuB)\n",
        sizeof(JsonScanner)
    );
    return 0;
}
"""

JSON_DIFF_C_SOURCE = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_json_lib.h"

int main(void) {
    char line[4096];
    while (fgets(line, sizeof(line), stdin) != nullptr) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
            line[--n] = '\0';
        }
        if (n % 2 != 0 || n / 2 > 1024) {
            return 2;
        }
        uint8_t buf[1024];
        size_t len = n / 2;
        for (size_t i = 0; i < len; i++) {
            unsigned int hi = 0;
            unsigned int lo = 0;
            if (sscanf(line + i * 2, "%1x%1x", &hi, &lo) != 2) {
                return 3;
            }
            buf[i] = (uint8_t)((hi << 4) | lo);
        }
        JsonScanner *st = (JsonScanner *)calloc(1, sizeof(JsonScanner));
        if (st == nullptr) {
            return 4;
        }
        int64_t rc = json_scan_slice(st, buf, len);
        JsonSummary s = json_summary(st);
        printf(
            "%lld %lld %lld %lld %lld %lld %lld %lld\n",
            (long long)rc,
            (long long)s.ok,
            (long long)s.err_code,
            (long long)s.objects,
            (long long)s.arrays,
            (long long)s.strings,
            (long long)s.numbers,
            (long long)s.literals
        );
        free(st);
    }
    return 0;
}
"""


def _py_json_accepts(data: bytes) -> bool:
    def reject_constant(_value: str) -> object:
        raise ValueError("non-RFC-8259 constant")

    try:
        text = data.decode("latin-1")
        json.loads(text, parse_constant=reject_constant)
    except (ValueError, RecursionError):
        return False
    return True


def _build_json_corpus() -> list[tuple[bytes, bool]]:
    rng = random.Random(0x5EED0158)
    bases: list[bytes] = [
        b"{\"a\":[1,true,false,null,\"x\\n\\u4e2d\"],\"b\":-12.5e+3}",
        b"[[[[[[[[[[0]]]]]]]]]]",
        b"\"\\uD83D\\uDE00\\uD7FF\\uE000\"",
        b"{\"k\":{\"n\":[0,0.0,1e-5,2E+10]}}",
        b"[true,false,null]",
        b"[]",
        b"{}",
        b"0",
        b"\"caf\xc3\xa9\"",
        b"",
        b" ",
        b"{\"a\":1,}",
        b"[1,]",
        b"01",
        b"-",
        b"tru",
        b"\"\\uD800\"",
        b"\"\\uD83D\\uDE00\"",
    ]

    def gen(depth: int) -> object:
        kind = rng.randrange(7 if depth < 5 else 4)
        if kind == 0:
            return None
        if kind == 1:
            return rng.choice([True, False])
        if kind == 2:
            return rng.choice([0, 1, -1, 42, 3.5, -0.25, 1e10])
        if kind == 3:
            alphabet = ["a", "b", " ", "\\", "\"", "\n", "é", "中", "🚀"]
            return "".join(rng.choice(alphabet) for _ in range(rng.randrange(6)))
        if kind == 4:
            return [gen(depth + 1) for _ in range(rng.randrange(4))]
        if kind == 5:
            return {
                f"k{i}": gen(depth + 1) for i in range(rng.randrange(4))
            }
        return rng.randrange(-1000, 1000)

    all_inputs: list[bytes] = list(bases)
    for _ in range(64):
        doc = gen(0)
        text = json.dumps(
            doc,
            ensure_ascii=rng.choice([True, False]),
            separators=rng.choice([(",", ":"), (", ", ": ")]),
        )
        all_inputs.append(text.encode("utf-8"))

    pool = list(all_inputs)
    for _ in range(600):
        src = bytearray(rng.choice(pool))
        op = rng.randrange(5)
        if op == 0 and src:
            del src[rng.randrange(len(src)):]
        elif op == 1 and src:
            src[rng.randrange(len(src))] ^= 1 << rng.randrange(8)
        elif op == 2:
            src.insert(rng.randrange(len(src) + 1), rng.randrange(256))
        elif op == 3 and src:
            del src[rng.randrange(len(src))]
        else:
            src = bytearray(rng.randrange(256) for _ in range(rng.randrange(1, 9)))
        if len(src) <= 256:
            all_inputs.append(bytes(src))

    surrogate_escape = re.compile(rb"\\u[dD][89abAB][0-9a-fA-F]{2}")
    corpus: list[tuple[bytes, bool]] = []
    for data in all_inputs:
        if len(data) > 256 or surrogate_escape.search(data) is not None:
            continue
        corpus.append((data, _py_json_accepts(data)))
    return corpus


def run(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
) -> str:
    res = subprocess.run(
        cmd,
        check=False,
        cwd=str(cwd),
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
    )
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

        diff_c = work / "json_diff.c"
        diff_bin = work / "json_diff"
        diff_c.write_text(JSON_DIFF_C_SOURCE, encoding="utf-8")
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
                str(diff_c),
                str(out_c),
                "-o",
                str(diff_bin),
            ],
            cwd=work,
        )
        corpus = _build_json_corpus()
        payload = "".join(data.hex() + "\n" for data, _ in corpus)
        first = run([str(diff_bin)], cwd=work, env=env, input_text=payload)
        lines = first.splitlines()
        if len(lines) != len(corpus):
            raise RuntimeError(f"json_diff line count {len(lines)} != corpus {len(corpus)}")
        for (data, expected_ok), line in zip(corpus, lines, strict=True):
            fields = line.split()
            if len(fields) != 8:
                raise RuntimeError(f"malformed json_diff output: {line!r}")
            rc = int(fields[0])
            ok = int(fields[1])
            if (rc == 0) != (ok == 1):
                raise RuntimeError(f"rc/ok mismatch for {data!r}: {line}")
            if (ok == 1) != expected_ok:
                raise RuntimeError(
                    f"Python json differential mismatch for {data!r}: "
                    f"expected_ok={expected_ok} got {line}"
                )
        second = run([str(diff_bin)], cwd=work, env=env, input_text=payload)
        if first != second:
            raise RuntimeError("json differential replay is not deterministic")
        print(f"[fmx_json] differential PASS: {len(corpus)} vectors vs Python json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
