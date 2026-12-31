#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix deterministic Thompson NFA regex."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_regex_nfa.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "fmx_regex_nfa_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

typedef struct RegexNfa RegexNfaLocal;
static RegexNfa nfa;

static void compile_ok(const char *pat) {
    RegexErr rc = regex_compile(&nfa, (const uint8_t *)pat, strlen(pat));
    if (rc != RegexErr_Ok) {
        fprintf(stderr, "compile failed rc=%u pat='%s'\n", (unsigned)rc, pat);
        abort();
    }
}

static uint8_t search_ok(const char *pat, const char *text) {
    compile_ok(pat);
    return regex_search(&nfa, (const uint8_t *)text, strlen(text));
}

static uint8_t full_ok(const char *pat, const char *text) {
    compile_ok(pat);
    return regex_fullmatch(&nfa, (const uint8_t *)text, strlen(text));
}

static void reject(const char *pat, RegexErr want) {
    RegexErr rc = regex_compile(&nfa, (const uint8_t *)pat, strlen(pat));
    if (rc == RegexErr_Ok) {
        fprintf(stderr, "expected compile reject for '%s'\n", pat);
        abort();
    }
    if (want != RegexErr_Ok && rc != want) {
        fprintf(stderr, "wrong err for '%s': got %u want %u\n", pat, (unsigned)rc, (unsigned)want);
        abort();
    }
}

int main(void) {
    memset(&nfa, 0, sizeof(nfa));

    /* 1. Literals, concatenation, alternation, grouping */
    assert(full_ok("abc", "abc") == 1);
    assert(full_ok("abc", "ab") == 0);
    assert(full_ok("abc", "abcd") == 0);
    assert(search_ok("abc", "xxabcxx") == 1);
    assert(full_ok("foo|bar", "foo") == 1);
    assert(full_ok("foo|bar", "bar") == 1);
    assert(full_ok("foo|bar", "baz") == 0);
    assert(search_ok("foo|bar", "zzbarzz") == 1);
    assert(full_ok("(ab|cd)+ef", "abcdabef") == 1);
    assert(full_ok("(ab|cd)+ef", "abef") == 1);
    assert(full_ok("(ab|cd)+ef", "abcf") == 0);
    assert(full_ok("a(b|c)*d", "ad") == 1);
    assert(full_ok("a(b|c)*d", "abcbd") == 1);
    assert(full_ok("a(b|c)*d", "abde") == 0);

    /* 2. Closures * + ? */
    assert(full_ok("a*", "") == 1);
    assert(full_ok("a*", "aaaa") == 1);
    assert(full_ok("a+", "") == 0);
    assert(full_ok("a+", "aaa") == 1);
    assert(full_ok("ab?c", "ac") == 1);
    assert(full_ok("ab?c", "abc") == 1);
    assert(full_ok("ab?c", "abbc") == 0);
    assert(full_ok("a(bc)+d", "abcbcd") == 1);
    assert(full_ok("(a|b?)*", "abba") == 1);
    assert(full_ok("", "") == 1);
    assert(full_ok("", "x") == 0);
    assert(search_ok("", "xyz") == 1);

    /* 3. Character classes, negated classes, dot */
    assert(full_ok("[0-9]+", "12345") == 1);
    assert(full_ok("[0-9]+", "12a45") == 0);
    assert(search_ok("[0-9]+", "abc987xyz") == 1);
    assert(full_ok("[a-cx-z]+", "abcxyz") == 1);
    assert(full_ok("[a-cx-z]+", "abcd") == 0);
    assert(full_ok("[^a-c]+", "XYZ!") == 1);
    assert(full_ok("[^a-c]+", "XbZ") == 0);
    assert(full_ok("a.b", "aXb") == 1);
    assert(full_ok("a.b", "ab") == 0);
    assert(full_ok("[a-]+", "a--") == 1);
    assert(full_ok("[\\]\\-\\^]+", "]^-") == 1);
    assert(full_ok("\\d+\\w+\\s+", "123abc_ ") == 1);
    assert(full_ok("[\\d]+", "0123456789") == 1);
    assert(full_ok("[\\d]+", "12a") == 0);
    assert(full_ok("\\x41\\x42", "AB") == 1);
    assert(full_ok("a\\.b", "a.b") == 1);
    assert(full_ok("a\\.b", "axb") == 0);
    assert(full_ok("\\n\\t\\r", "\n\t\r") == 1);

    /* 4. Anchors */
    assert(full_ok("^abc$", "abc") == 1);
    assert(full_ok("^abc$", "xabc") == 0);
    assert(search_ok("^abc", "abcdef") == 1);
    assert(search_ok("^abc", "xabc") == 0);
    assert(search_ok("abc$", "xxabc") == 1);
    assert(search_ok("abc$", "abcx") == 0);
    assert(full_ok("^a+$", "aaaa") == 1);
    assert(full_ok("^$", "") == 1);
    assert(full_ok("^$", "a") == 0);
    assert(full_ok("()", "") == 1);
    assert(full_ok("(())", "") == 1);

    /* 5. Malformed patterns rejected with typed errors */
    reject("(", RegexErr_UnbalancedParen);
    reject("(abc", RegexErr_UnbalancedParen);
    reject("abc)", RegexErr_UnbalancedParen);
    reject("[abc", RegexErr_InvalidClass);
    reject("[]", RegexErr_InvalidClass);
    reject("[^]", RegexErr_InvalidClass);
    reject("[z-a]", RegexErr_InvalidRange);
    reject("a**", RegexErr_UnexpectedToken);
    reject("*abc", RegexErr_UnexpectedToken);
    reject("+a", RegexErr_UnexpectedToken);
    reject("a|", RegexErr_UnexpectedToken);
    reject("|a", RegexErr_UnexpectedToken);
    reject("a||b", RegexErr_UnexpectedToken);
    reject("\\", RegexErr_InvalidEscape);
    reject("\\x4", RegexErr_InvalidEscape);
    reject("\\xG1", RegexErr_InvalidEscape);
    reject("[\\xG1]", RegexErr_InvalidEscape);

    /* 6. Capacity limits: state table 256 and nesting depth 128 */
    char big[400];
    for (int i = 0; i < 250; ++i) big[i] = 'a';
    big[250] = 0;
    compile_ok(big);
    assert(regex_state_count(&nfa) <= 256);
    for (int i = 0; i < 300; ++i) big[i] = 'a';
    big[300] = 0;
    reject(big, RegexErr_TooManyStates);

    char deep[400];
    int dp = 0;
    for (int i = 0; i < 140; ++i) deep[dp++] = '(';
    deep[dp++] = 'a';
    for (int i = 0; i < 140; ++i) deep[dp++] = ')';
    deep[dp] = 0;
    reject(deep, RegexErr_PatternTooDeep);

    /* 7. ReDoS pathological patterns: linear-time Thompson NFA simulation */
    size_t nlong = 6000;
    uint8_t *longs = (uint8_t *)malloc(nlong + 1);
    assert(longs != nullptr);
    memset(longs, 'a', nlong);
    longs[nlong - 1] = 'b';
    const char *evil[] = { "(a+)+$", "(a|aa)+$", "(a*)*b", "((a+)*)+$" };
    for (size_t k = 0; k < sizeof(evil) / sizeof(evil[0]); ++k) {
        compile_ok(evil[k]);
        clock_t t0 = clock();
        uint8_t r = regex_fullmatch(&nfa, longs, nlong);
        clock_t t1 = clock();
        double secs = (double)(t1 - t0) / (double)CLOCKS_PER_SEC;
        assert(secs < 2.0);
        if (strcmp(evil[k], "(a*)*b") == 0) {
            assert(r == 1); /* trailing 'b' matches */
        } else {
            assert(r == 0);
        }
    }
    /* Reject across all prefixes quickly (backtracking engines blow up) */
    compile_ok("(a+)+$");
    clock_t t0 = clock();
    for (size_t len = 1; len <= 600; ++len) {
        longs[len - 1] = 'b';
        assert(regex_fullmatch(&nfa, longs, len) == 0);
        longs[len - 1] = 'a';
    }
    clock_t t1 = clock();
    assert((double)(t1 - t0) / (double)CLOCKS_PER_SEC < 3.0);
    free(longs);

    /* 8. Tampered RegexNfa fields fail closed without OOB reads/writes */
    compile_ok("a");
    assert(regex_search(&nfa, (const uint8_t *)"a", 1) == 1);
    nfa.count = 100000;
    assert(regex_state_count(&nfa) == 256U);
    assert(regex_fullmatch(&nfa, (const uint8_t *)"a", 1) <= 1);
    assert(regex_search(&nfa, (const uint8_t *)"a", 1) <= 1);
    nfa.count = -7;
    assert(regex_state_count(&nfa) == 0U);
    assert(regex_search(&nfa, (const uint8_t *)"a", 1) == 0);
    assert(regex_fullmatch(&nfa, (const uint8_t *)"a", 1) == 0);

    compile_ok("abc");
    nfa.start = 1000;
    nfa.count = 10;
    assert(regex_state_count(&nfa) == 10U);
    assert(regex_search(&nfa, (const uint8_t *)"abc", 3) == 0);
    assert(regex_fullmatch(&nfa, (const uint8_t *)"abc", 3) == 0);
    nfa.start = -1;
    assert(regex_search(&nfa, (const uint8_t *)"abc", 3) == 0);
    nfa.start = 0;
    nfa.count = 100000;
    assert(regex_state_count(&nfa) == 256U);
    assert(regex_search(&nfa, (const uint8_t *)"abc", 3) <= 1);
    assert(regex_fullmatch(&nfa, (const uint8_t *)"abc", 3) <= 1);

    compile_ok("a");
    nfa.out1[0] = 100000;
    assert(regex_search(&nfa, (const uint8_t *)"a", 1) == 0);
    nfa.out1[0] = -100000;
    assert(regex_search(&nfa, (const uint8_t *)"a", 1) == 0);
    nfa.start = 0;
    nfa.count = 1;
    nfa.kind[0] = 200;
    assert(regex_search(&nfa, (const uint8_t *)"a", 1) == 0);

    /* 9. Diamond / fan-out epsilon-dense closure deduplication */
    assert(full_ok("(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)z", "z") == 1);
    assert(full_ok("(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)z", "ababz") == 1);
    assert(full_ok("(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)(a?|b?)z", "x") == 0);
    assert(full_ok("((a?)|(b?))((c?)|(d?))((e?)|(f?))((g?)|(h?))z", "") == 0);
    assert(full_ok("((a?)|(b?))((c?)|(d?))((e?)|(f?))((g?)|(h?))z", "z") == 1);
    assert(full_ok("((a?)|(b?))((c?)|(d?))((e?)|(f?))((g?)|(h?))z", "acegz") == 1);
    assert(full_ok("((a?)|(b?))((c?)|(d?))((e?)|(f?))((g?)|(h?))z", "y") == 0);

    /* Constructed 256-state fan-out/diamond epsilon graph:
     * states 0..252: K_SPLIT (3) -> (out1=253 duplicate target, out2=i+1)
     * state 253: K_JMP (4) -> 254
     * state 254: K_CHAR (0) 'z' -> 255
     * state 255: K_MATCH (5)
     */
    memset(&nfa, 0, sizeof(nfa));
    nfa.start = 0;
    nfa.count = 256;
    for (int i = 0; i < 253; ++i) {
        nfa.kind[i] = 3; /* K_SPLIT */
        nfa.out1[i] = 253;
        nfa.out2[i] = i + 1;
    }
    nfa.kind[253] = 4; /* K_JMP */
    nfa.out1[253] = 254;
    nfa.out2[253] = -1;
    nfa.kind[254] = 0; /* K_CHAR */
    nfa.ch[254] = (uint8_t)'z';
    nfa.out1[254] = 255;
    nfa.out2[254] = -1;
    nfa.kind[255] = 5; /* K_MATCH */
    nfa.out1[255] = -1;
    nfa.out2[255] = -1;
    assert(regex_fullmatch(&nfa, (const uint8_t *)"z", 1) == 1);
    assert(regex_fullmatch(&nfa, (const uint8_t *)"x", 1) == 0);
    assert(regex_search(&nfa, (const uint8_t *)"abczdef", 7) == 1);
    assert(regex_search(&nfa, (const uint8_t *)"abcdef", 6) == 0);

    /* Mix duplicate + out-of-bounds out1 edges into the same 256-state chain */
    for (int i = 0; i < 253; i += 2) {
        nfa.out1[i] = 999;
    }
    assert(regex_fullmatch(&nfa, (const uint8_t *)"z", 1) == 1);
    assert(regex_fullmatch(&nfa, (const uint8_t *)"x", 1) == 0);

    printf("[fmx_regex_nfa] PASS: literals/groups/classes/anchors + "
        "malformed/capacity + ReDoS O(N*M) + closure-dedup");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_regex_nfa wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_regex_nfa_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_regex_nfa_{std}"
            run(
                [
                    str(args.fermix1),
                    "emit",
                    "--lib",
                    "--profile=freestanding",
                    f"--c-std={std}",
                    str(FMX_SRC),
                    str(work / stem),
                ],
                cwd=work,
            )
            c_text = (work / f"{stem}.c").read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(f"fmx_regex_nfa ({std}) leaked hosted headers/symbols")
            run(
                [
                    *cc,
                    f"-std={std}",
                    "-O2",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(work / f"{stem}.c"),
                    "-o",
                    str(work / f"{stem}.o"),
                ],
                cwd=work,
            )

        host_c = work / "host.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        exe = work / "host"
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
                str(host_c),
                str(work / "fmx_regex_nfa_c99.c"),
                "-o",
                str(exe),
            ],
            cwd=work,
        )
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        res = subprocess.run([str(exe)], cwd=str(work), capture_output=True, text=True, env=env)
        print(res.stdout.strip())
        if res.returncode != 0:
            raise RuntimeError(f"host failed: {res.stderr}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
