#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_ini_toml."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_ini_toml.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_ini_toml_lib.h"

static void check_lookup(
    const char *doc,
    const char *sec,
    const char *key,
    const char *expected,
    uint32_t expected_quoted
) {
    IniSpan sp = {0};
    int64_t rc = ini_get_value(
        (const uint8_t *)doc,
        strlen(doc),
        (const uint8_t *)sec,
        strlen(sec),
        (const uint8_t *)key,
        strlen(key),
        &sp
    );
    assert(rc == 0);
    assert(sp.quoted == expected_quoted);
    assert(sp.len == strlen(expected));
    assert(memcmp(doc + sp.start, expected, sp.len) == 0);
}

int main(void) {
    const char *doc =
        "# Root config\n"
        "root_flag = true ; inline comment\n"
        "\n"
        "[package]\n"
        "name = \"fmx_ini_toml\" # quoted string\n"
        "port = 8080\n"
        "offset = -42\n"
        "\n"
        "[capabilities]\n"
        "freestanding = true\n"
        "forbid_raw_ffi = false\n"
        "note = \"hello \\\"world\\\"\"\n";

    uint32_t count = 0;
    assert(ini_validate((const uint8_t *)doc, strlen(doc), &count) == 0);
    assert(count == 7);

    check_lookup(doc, "", "root_flag", "true", 0);
    check_lookup(doc, "package", "name", "fmx_ini_toml", 1);
    check_lookup(doc, "package", "port", "8080", 0);
    check_lookup(doc, "package", "offset", "-42", 0);
    check_lookup(doc, "capabilities", "note", "hello \\\"world\\\"", 1);

    // Typed decoders
    IniSpan sp = {0};
    uint32_t bval = 99;
    int64_t ival = 0;
    assert(
        ini_get_value(
            (const uint8_t *)doc, strlen(doc),
            (const uint8_t *)"capabilities", 12,
            (const uint8_t *)"freestanding", 12,
            &sp
        ) == 0
    );
    assert(ini_parse_bool((const uint8_t *)doc, strlen(doc), sp, &bval) == 0 && bval == 1);

    assert(
        ini_get_value(
            (const uint8_t *)doc, strlen(doc),
            (const uint8_t *)"capabilities", 12,
            (const uint8_t *)"forbid_raw_ffi", 14,
            &sp
        ) == 0
    );
    assert(ini_parse_bool((const uint8_t *)doc, strlen(doc), sp, &bval) == 0 && bval == 0);

    assert(
        ini_get_value(
            (const uint8_t *)doc, strlen(doc),
            (const uint8_t *)"package", 7,
            (const uint8_t *)"offset", 6,
            &sp
        ) == 0
    );
    assert(ini_parse_i64((const uint8_t *)doc, strlen(doc), sp, &ival) == 0 && ival == -42);

    // Missing key
    assert(
        ini_get_value(
            (const uint8_t *)doc, strlen(doc),
            (const uint8_t *)"package", 7,
            (const uint8_t *)"missing", 7,
            &sp
        ) == -1
    );

    // Adversarial syntax rejections
    const char *bad_sec = "[unclosed\nk = 1\n";
    const char *empty_sec = "[  ]\nk = 1\n";
    const char *no_eq = "[s]\njust_a_key\n";
    const char *empty_key = "[s]\n = 1\n";
    const char *bad_quote = "[s]\nk = \"unterminated\n";
    const char *trailing = "[s]\nk = \"ok\" garbage\n";

    assert(ini_validate((const uint8_t *)bad_sec, strlen(bad_sec), &count) == -2);
    assert(ini_validate((const uint8_t *)empty_sec, strlen(empty_sec), &count) == -2);
    assert(ini_validate((const uint8_t *)no_eq, strlen(no_eq), &count) == -3);
    assert(ini_validate((const uint8_t *)empty_key, strlen(empty_key), &count) == -4);
    assert(ini_validate((const uint8_t *)bad_quote, strlen(bad_quote), &count) == -5);
    assert(ini_validate((const uint8_t *)trailing, strlen(trailing), &count) == -6);

    // Section trailing-garbage symmetry (ini_validate vs ini_get_value)
    const char *sec_garbage = "[sec] trailing\nk = 1\n";
    const char *sec_garbage2 = "[sec]x\nk = 1\n";
    const char *bad_before_ok = "[bad] garbage\n[ok]\nk = 1\n";
    const char *sec_hash_comment = "[sec] # ok comment\nk = 7\n";
    const char *sec_semi_comment = "[sec] ; ok comment\nk = 9\n";

    assert(ini_validate((const uint8_t *)sec_garbage, strlen(sec_garbage), &count) == -2);
    assert(
        ini_get_value(
            (const uint8_t *)sec_garbage, strlen(sec_garbage),
            (const uint8_t *)"sec", 3, (const uint8_t *)"k", 1, &sp
        ) == -2
    );
    assert(
        ini_get_value(
            (const uint8_t *)sec_garbage2, strlen(sec_garbage2),
            (const uint8_t *)"sec", 3, (const uint8_t *)"k", 1, &sp
        ) == -2
    );
    assert(
        ini_get_value(
            (const uint8_t *)bad_before_ok, strlen(bad_before_ok),
            (const uint8_t *)"ok", 2, (const uint8_t *)"k", 1, &sp
        ) == -2
    );
    assert(
        ini_get_value(
            (const uint8_t *)sec_hash_comment, strlen(sec_hash_comment),
            (const uint8_t *)"sec", 3, (const uint8_t *)"k", 1, &sp
        ) == 0
    );
    assert(
        ini_parse_i64(
            (const uint8_t *)sec_hash_comment, strlen(sec_hash_comment), sp, &ival
        ) == 0 && ival == 7
    );
    assert(
        ini_get_value(
            (const uint8_t *)sec_semi_comment, strlen(sec_semi_comment),
            (const uint8_t *)"sec", 3, (const uint8_t *)"k", 1, &sp
        ) == 0
    );
    assert(
        ini_parse_i64(
            (const uint8_t *)sec_semi_comment, strlen(sec_semi_comment), sp, &ival
        ) == 0 && ival == 9
    );

    // ini_parse_i64 boundary & overflow checks
    const char *s_max = "9223372036854775807";
    const char *s_min = "-9223372036854775808";
    const char *s_ovf = "9223372036854775808";
    const char *s_unf = "-9223372036854775809";
    const char *s_empty = "";
    const char *s_plus = "+";
    const char *s_minus = "-";
    const char *s_pzero = "+0";
    const char *s_mzero = "-0";
    IniSpan bsp;
    bsp.start = 0; bsp.len = strlen(s_max);
    assert(ini_parse_i64((const uint8_t *)s_max, bsp.len, bsp, &ival) == 0 && ival == INT64_MAX);
    bsp.len = strlen(s_min);
    assert(ini_parse_i64((const uint8_t *)s_min, bsp.len, bsp, &ival) == 0 && ival == INT64_MIN);
    bsp.len = strlen(s_ovf);
    assert(ini_parse_i64((const uint8_t *)s_ovf, bsp.len, bsp, &ival) != 0);
    bsp.len = strlen(s_unf);
    assert(ini_parse_i64((const uint8_t *)s_unf, bsp.len, bsp, &ival) != 0);
    bsp.len = strlen(s_empty);
    assert(ini_parse_i64((const uint8_t *)s_empty, bsp.len, bsp, &ival) != 0);
    bsp.len = strlen(s_plus);
    assert(ini_parse_i64((const uint8_t *)s_plus, bsp.len, bsp, &ival) != 0);
    bsp.len = strlen(s_minus);
    assert(ini_parse_i64((const uint8_t *)s_minus, bsp.len, bsp, &ival) != 0);
    bsp.len = strlen(s_pzero);
    assert(ini_parse_i64((const uint8_t *)s_pzero, bsp.len, bsp, &ival) == 0 && ival == 0);
    bsp.len = strlen(s_mzero);
    assert(ini_parse_i64((const uint8_t *)s_mzero, bsp.len, bsp, &ival) == 0 && ival == 0);

    // Tampered IniSpan bounds must fail closed (no cast wrap / OOB read)
    const char *s_true = "true";
    IniSpan tsp = {0};
    tsp.start = UINT64_MAX;
    tsp.len = 0;
    assert(ini_parse_bool((const uint8_t *)s_true, 4, tsp, &bval) == -6);
    assert(ini_parse_i64((const uint8_t *)s_max, strlen(s_max), tsp, &ival) == -6);
    tsp.start = 0;
    tsp.len = UINT64_MAX;
    assert(ini_parse_bool((const uint8_t *)s_true, 4, tsp, &bval) == -6);
    assert(ini_parse_i64((const uint8_t *)s_max, strlen(s_max), tsp, &ival) == -6);
    tsp.start = UINT64_MAX;
    tsp.len = UINT64_MAX;
    assert(ini_parse_bool((const uint8_t *)s_true, 4, tsp, &bval) == -6);
    assert(ini_parse_i64((const uint8_t *)s_max, strlen(s_max), tsp, &ival) == -6);
    tsp.start = strlen(s_max) + 1;
    tsp.len = 0;
    assert(ini_parse_bool((const uint8_t *)s_true, 4, tsp, &bval) == -6);
    assert(ini_parse_i64((const uint8_t *)s_max, strlen(s_max), tsp, &ival) == -6);
    tsp.start = 0;
    tsp.len = 0;
    assert(ini_parse_bool((const uint8_t *)s_true, 4, tsp, &bval) == -6);
    assert(ini_parse_i64((const uint8_t *)s_max, strlen(s_max), tsp, &ival) == -6);

    // Nonzero quoted/reserved metadata on a valid span remains benign
    tsp.start = 0;
    tsp.len = 4;
    tsp.quoted = 1;
    tsp.reserved = UINT32_MAX;
    bval = 7;
    assert(ini_parse_bool((const uint8_t *)s_true, 4, tsp, &bval) == 0 && bval == 1);
    tsp.len = 3;
    tsp.start = 2;
    ival = 0;
    assert(ini_parse_i64((const uint8_t *)"xx-42", 5, tsp, &ival) == 0 && ival == -42);

    printf(
        "[fmx_ini_toml] PASS: sections + i64 boundaries + trailing-garbage parity\n"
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
    parser = argparse.ArgumentParser(description="Verify fmx_ini_toml wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_ini_toml_") as td:
        work = Path(td)
        diag = work / "fmx_ini_toml.diag"
        emit_prefix = work / "fmx_ini_toml_lib"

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
