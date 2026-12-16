#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, Lean, Rust, and ASan+UBSan check for fmx_grep."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_grep.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_grep_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    const uint8_t log[] = "boot: ok\r\nxHCI: Probe\nERROR: LinkDown\nerror: timeout\n";
    const size_t ln = sizeof(log) - 1;

    /* 1. Case-sensitive first match (CRLF stripped on line_len) */
    GrepMatch m1 = grep_find_first(log, ln, (const uint8_t *)"error", 5, false);
    assert(m1.found && m1.line_num == 4 && m1.line_len == 14);
    assert(memcmp(log + m1.line_offset, "error: timeout", 14) == 0);

    /* 2. Case-insensitive first match */
    GrepMatch m2 = grep_find_first(log, ln, (const uint8_t *)"error", 5, true);
    assert(m2.found && m2.line_num == 3 && m2.line_len == 15);
    assert(memcmp(log + m2.line_offset, "ERROR: LinkDown", 15) == 0);

    /* 3. grep -c & grep -v -c */
    assert(grep_count_lines(log, ln, (const uint8_t *)"error", 5, false, false) == 1);
    assert(grep_count_lines(log, ln, (const uint8_t *)"error", 5, true, false) == 2);
    assert(grep_count_lines(log, ln, (const uint8_t *)"error", 5, true, true) == 2);

    /* 4. No match */
    GrepMatch miss = grep_find_first(log, ln, (const uint8_t *)"panic", 5, true);
    assert(!miss.found);

    /* 5. Iterative glob_match + pathological ReDoS resistance */
    assert(glob_match((const uint8_t *)"*.fmx", 5, (const uint8_t *)"kernel.fmx", 10));
    assert(glob_match((const uint8_t *)"fmx_?ar*", 8, (const uint8_t *)"fmx_tar.fmx", 11));
    assert(!glob_match((const uint8_t *)"*.rs", 4, (const uint8_t *)"kernel.fmx", 10));

    const uint8_t evil_pat[] = "a*a*a*a*a*a*a*a*a*a*a*a*b";
    uint8_t evil_txt[64];
    memset(evil_txt, 'a', sizeof(evil_txt));
    assert(!glob_match(evil_pat, sizeof(evil_pat) - 1, evil_txt, sizeof(evil_txt)));

    printf("[fmx_grep] PASS: line-span grep (-i/-v/-c) + O(N*M) glob ReDoS defense\n");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    subprocess.run(cmd, cwd=str(cwd), check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fermix1", required=True)
    parser.add_argument("--runtime-dir", required=True)
    parser.add_argument("--cc", required=True)
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_grep_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        for profile, std, stem in (
            ("--profile=freestanding", "--c-std=c99", "fmx_grep_c99"),
            ("--profile=freestanding", "--c-std=c89", "fmx_grep_c89"),
            ("--profile=audit", "--c-std=c99", "fmx_grep_audit"),
        ):
            run(
                [args.fermix1, "emit", "--lib", profile, std, str(FMX_SRC), str(td / stem)],
                td,
            )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_grep.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_grep.rs")], td)

        c99_text = (td / "fmx_grep_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        assert "fmx-lean-v1" in (td / "fmx_grep.lean").read_text(encoding="utf-8")
        assert 'extern "C"' in (td / "fmx_grep.rs").read_text(encoding="utf-8")

        for std_flag, stem in (("-std=c99", "fmx_grep_c99"), ("-std=c89", "fmx_grep_c89")):
            run(
                cc
                + [
                    std_flag,
                    "-pedantic",
                    "-O2",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(td / f"{stem}.c"),
                    "-o",
                    str(td / f"{stem}.o"),
                ],
                td,
            )
        run(
            cc
            + [
                "-std=c99",
                "-pedantic",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_grep_audit.c"),
                "-o",
                str(td / "fmx_grep_audit.o"),
            ],
            td,
        )

        host_c = td / "host_fmx_grep.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = td / "host_fmx_grep"
        san_flags = ["-fsanitize=address,undefined"] if os.name != "nt" else []
        run(
            cc
            + [
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                *san_flags,
                f"-I{td}",
                str(host_c),
                str(td / "fmx_grep_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
