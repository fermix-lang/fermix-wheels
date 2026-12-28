#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_cli_args."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_cli_args.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_cli_args_lib.h"

int main(void) {
    // 1. Full CLI stream: flags, options, quoted values, -- terminator, post-terminator flags
    const char *cmd =
        "  --verbose -o --out=\"hello world\" --mode=fast 'file name.txt' -- --not-a-flag -x ";
    const uint8_t *src = (const uint8_t *)cmd;
    size_t len = strlen(cmd);

    uint32_t total = 0;
    assert(cli_count_tokens(src, len, &total) == 0);
    assert(total == 8);

    CliParser p = {0};
    CliToken t = {0};
    assert(cli_parser_init(&p) == 0);

    // Token 1: --verbose (LONG_FLAG = 1)
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 1 && t.quoted == 0 && t.key_len == 7);
    assert(memcmp(src + t.key_start, "verbose", 7) == 0);

    // Token 2: -o (SHORT_FLAG = 3)
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 3 && t.key_len == 1 && src[t.key_start] == 'o');

    // Token 3: --out="hello world" (LONG_OPT = 2, quoted = 1)
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 2 && t.quoted == 1 && t.key_len == 3 && t.val_len == 11);
    assert(memcmp(src + t.key_start, "out", 3) == 0);
    assert(memcmp(src + t.val_start, "hello world", 11) == 0);

    // Token 4: --mode=fast (LONG_OPT = 2, quoted = 0)
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 2 && t.quoted == 0 && t.key_len == 4 && t.val_len == 4);
    assert(memcmp(src + t.val_start, "fast", 4) == 0);

    // Token 5: 'file name.txt' (POSITIONAL = 4, quoted = 1)
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 4 && t.quoted == 1 && t.key_len == 13);
    assert(memcmp(src + t.key_start, "file name.txt", 13) == 0);

    // Token 6: -- (TERMINATOR = 5)
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 5 && t.key_len == 2);

    // Token 7: --not-a-flag treated as POSITIONAL (4) after --
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 4 && t.key_len == 12);
    assert(memcmp(src + t.key_start, "--not-a-flag", 12) == 0);

    // Token 8: -x treated as POSITIONAL (4) after --
    assert(cli_next_token(src, len, &p, &t) == 1);
    assert(t.kind == 4 && t.key_len == 2);
    assert(memcmp(src + t.key_start, "-x", 2) == 0);

    // EOF
    assert(cli_next_token(src, len, &p, &t) == 0);

    // 2. Adversarial rejections
    uint32_t bad_cnt = 0;
    assert(cli_count_tokens((const uint8_t *)"\"unclosed", 9, &bad_cnt) == -1);
    assert(cli_count_tokens((const uint8_t *)"--k=\"unclosed", 13, &bad_cnt) == -1);
    assert(cli_count_tokens((const uint8_t *)"--=val", 6, &bad_cnt) == -2);
    assert(cli_count_tokens((const uint8_t *)"\"abc\"def", 8, &bad_cnt) == -3);
    assert(cli_count_tokens((const uint8_t *)"--k=\"a\"b", 8, &bad_cnt) == -3);
    assert(cli_count_tokens((const uint8_t *)"'unclosed", 9, &bad_cnt) == -1);
    assert(cli_count_tokens((const uint8_t *)"'a'b", 4, &bad_cnt) == -3);
    assert(cli_count_tokens((const uint8_t *)"--=", 3, &bad_cnt) == -2);
    uint32_t dash_cnt = 0;
    assert(cli_count_tokens((const uint8_t *)"---", 3, &dash_cnt) == -4);
    assert(dash_cnt == 0);

    // 3. Empty input and whitespace-only input
    uint32_t empty_cnt = 99;
    assert(cli_count_tokens((const uint8_t *)"", 0, &empty_cnt) == 0);
    assert(empty_cnt == 0);
    assert(cli_count_tokens((const uint8_t *)" \t\r\n ", 5, &empty_cnt) == 0);
    assert(empty_cnt == 0);

    assert(cli_parser_init(&p) == 0);
    assert(cli_next_token((const uint8_t *)"", 0, &p, &t) == 0);
    assert(t.kind == 0 && t.quoted == 0 && t.key_len == 0 && t.val_len == 0);
    assert(cli_next_token((const uint8_t *)" \t\r\n ", 5, &p, &t) == 0);
    assert(t.kind == 0 && t.quoted == 0 && t.key_len == 0 && t.val_len == 0);

    // 4. Bare/repeated -- terminator and post-terminator quoted positional
    assert(cli_count_tokens((const uint8_t *)"--", 2, &empty_cnt) == 0);
    assert(empty_cnt == 1);
    assert(cli_count_tokens((const uint8_t *)"-- ", 3, &empty_cnt) == 0);
    assert(empty_cnt == 1);
    assert(cli_count_tokens((const uint8_t *)"-- --", 5, &empty_cnt) == 0);
    assert(empty_cnt == 2);
    assert(cli_count_tokens((const uint8_t *)"-- -x --flag=1", 14, &empty_cnt) == 0);
    assert(empty_cnt == 3);

    assert(cli_parser_init(&p) == 0);
    const char *post = "-- -x \"a b\"";
    const uint8_t *psrc = (const uint8_t *)post;
    size_t plen = strlen(post);
    assert(cli_count_tokens(psrc, plen, &empty_cnt) == 0);
    assert(empty_cnt == 3);
    assert(cli_next_token(psrc, plen, &p, &t) == 1);
    assert(t.kind == 5 && t.key_len == 2);
    assert(cli_next_token(psrc, plen, &p, &t) == 1);
    assert(t.kind == 4 && t.key_len == 2 && memcmp(psrc + t.key_start, "-x", 2) == 0);
    assert(cli_next_token(psrc, plen, &p, &t) == 1);
    assert(t.kind == 4 && t.quoted == 1 && t.key_len == 3);
    assert(memcmp(psrc + t.key_start, "a b", 3) == 0);
    assert(cli_next_token(psrc, plen, &p, &t) == 0);

    // 5. Unknown flags, missing/empty option values, bundled short flags, lone '-'
    const char *edge = "--unknown --empty= --mode - -- -x \"quoted after term\"";
    const uint8_t *esrc = (const uint8_t *)edge;
    size_t elen = strlen(edge);
    assert(cli_count_tokens(esrc, elen, &empty_cnt) == 0);
    assert(empty_cnt == 7);

    assert(cli_parser_init(&p) == 0);
    assert(cli_next_token(esrc, elen, &p, &t) == 1);
    assert(t.kind == 1 && t.quoted == 0 && t.key_len == 7 && t.val_len == 0);
    assert(memcmp(esrc + t.key_start, "unknown", 7) == 0);
    assert(cli_next_token(esrc, elen, &p, &t) == 1);
    assert(t.kind == 2 && t.quoted == 0 && t.key_len == 5 && t.val_len == 0);
    assert(memcmp(esrc + t.key_start, "empty", 5) == 0);
    assert(cli_next_token(esrc, elen, &p, &t) == 1);
    assert(t.kind == 1 && t.key_len == 4 && memcmp(esrc + t.key_start, "mode", 4) == 0);
    assert(cli_next_token(esrc, elen, &p, &t) == 1);
    assert(t.kind == 4 && t.key_len == 1 && esrc[t.key_start] == '-');
    assert(cli_next_token(esrc, elen, &p, &t) == 1);
    assert(t.kind == 5 && t.key_len == 2);
    assert(cli_next_token(esrc, elen, &p, &t) == 1);
    assert(t.kind == 4 && t.key_len == 2 && memcmp(esrc + t.key_start, "-x", 2) == 0);
    assert(cli_next_token(esrc, elen, &p, &t) == 1);
    assert(t.kind == 4 && t.quoted == 1 && t.key_len == 17);
    assert(memcmp(esrc + t.key_start, "quoted after term", 17) == 0);
    assert(cli_next_token(esrc, elen, &p, &t) == 0);

    const char *bundled = "-abc -x -";
    const uint8_t *bsrc = (const uint8_t *)bundled;
    size_t blen = strlen(bundled);
    assert(cli_count_tokens(bsrc, blen, &empty_cnt) == 0);
    assert(empty_cnt == 3);
    assert(cli_parser_init(&p) == 0);
    assert(cli_next_token(bsrc, blen, &p, &t) == 1);
    assert(t.kind == 3 && t.key_len == 3 && memcmp(bsrc + t.key_start, "abc", 3) == 0);
    assert(cli_next_token(bsrc, blen, &p, &t) == 1);
    assert(t.kind == 3 && t.key_len == 1 && bsrc[t.key_start] == 'x');
    assert(cli_next_token(bsrc, blen, &p, &t) == 1);
    assert(t.kind == 4 && t.key_len == 1 && bsrc[t.key_start] == '-');
    assert(cli_next_token(bsrc, blen, &p, &t) == 0);

    // 6. "---" / "---*" contract: rejected with -4 before "--", positional after it
    {
        const char *tri = "---";
        const char *tri_foo = "---foo";
        const char *tri_eq = "---=val";
        const char *tri_mid = "--ok --- --z";
        uint32_t scnt = 77;
        assert(cli_count_tokens((const uint8_t *)tri, strlen(tri), &scnt) == -4);
        assert(scnt == 77);
        assert(cli_count_tokens((const uint8_t *)tri_foo, strlen(tri_foo), &scnt) == -4);
        assert(scnt == 77);
        assert(cli_count_tokens((const uint8_t *)tri_eq, strlen(tri_eq), &scnt) == -4);
        assert(scnt == 77);
        assert(cli_count_tokens((const uint8_t *)tri_mid, strlen(tri_mid), &scnt) == -4);
        assert(scnt == 77);

        // Rejection does not advance parser state or populate out_tok
        const char *bad = "--- --ok";
        const uint8_t *bads = (const uint8_t *)bad;
        size_t badn = strlen(bad);
        assert(cli_parser_init(&p) == 0);
        assert(cli_next_token(bads, badn, &p, &t) == -4);
        assert(p.pos == 0 && p.after_terminator == 0);
        assert(t.kind == 0 && t.quoted == 0 && t.key_len == 0 && t.val_len == 0);
        assert(cli_next_token(bads, badn, &p, &t) == -4);
        assert(p.pos == 0);

        // After "--", "---" and "---x" are ordinary positional arguments
        const char *post3 = "-- --- ---x";
        const uint8_t *p3s = (const uint8_t *)post3;
        size_t p3n = strlen(post3);
        assert(cli_count_tokens(p3s, p3n, &scnt) == 0);
        assert(scnt == 3);
        assert(cli_parser_init(&p) == 0);
        assert(cli_next_token(p3s, p3n, &p, &t) == 1);
        assert(t.kind == 5 && t.key_len == 2);
        assert(cli_next_token(p3s, p3n, &p, &t) == 1);
        assert(t.kind == 4 && t.key_len == 3 && memcmp(p3s + t.key_start, "---", 3) == 0);
        assert(cli_next_token(p3s, p3n, &p, &t) == 1);
        assert(t.kind == 4 && t.key_len == 4 && memcmp(p3s + t.key_start, "---x", 4) == 0);
        assert(cli_next_token(p3s, p3n, &p, &t) == 0);

        // Terminator and regular long options remain unaffected
        assert(cli_count_tokens((const uint8_t *)"-- --", 5, &scnt) == 0 && scnt == 2);
        assert(cli_count_tokens((const uint8_t *)"--a=1", 5, &scnt) == 0 && scnt == 1);
    }

    printf("[fmx_cli_args] PASS: flags/options/quoted/-- terminator + adversarial rejections");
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
    parser = argparse.ArgumentParser(description="Verify fmx_cli_args wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_cli_args_") as td:
        work = Path(td)
        diag = work / "fmx_cli_args.diag"
        emit_prefix = work / "fmx_cli_args_lib"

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
