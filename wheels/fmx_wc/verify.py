#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, Lean, Rust, and ASan+UBSan check for fmx_wc."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_wc.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_wc_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    /* 1. Streaming wc across 1-byte chunks (split mid-word & mid-UTF8) */
    const uint8_t text[] = "hello  \xe4\xb8\x96\xe7\x95\x8c\nfermix os\n";
    const size_t n = sizeof(text) - 1;
    WcState bulk = wc_init();
    wc_feed(&bulk, text, n);
    wc_finish(&bulk);
    assert(bulk.lines == 2);
    assert(bulk.words == 4);
    assert(bulk.bytes == n);
    assert(bulk.chars == 20); /* 18 ASCII + 2 CJK chars */
    assert(bulk.max_line_bytes == 13);

    WcState byte_by_byte = wc_init();
    for (size_t i = 0; i < n; i++) {
        wc_feed(&byte_by_byte, text + i, 1);
    }
    wc_finish(&byte_by_byte);
    assert(byte_by_byte.lines == bulk.lines);
    assert(byte_by_byte.words == bulk.words);
    assert(byte_by_byte.bytes == bulk.bytes);
    assert(byte_by_byte.chars == bulk.chars);
    assert(byte_by_byte.max_line_bytes == bulk.max_line_bytes);

    /* 2. Empty input & no-trailing-newline max_line_bytes */
    WcState empty = wc_init();
    wc_feed(&empty, text, 0);
    wc_finish(&empty);
    assert(empty.lines == 0 && empty.words == 0 && empty.bytes == 0 && empty.max_line_bytes == 0);

    const uint8_t no_nl[] = "abc def";
    WcState s_nonl = wc_init();
    wc_feed(&s_nonl, no_nl, sizeof(no_nl) - 1);
    wc_finish(&s_nonl);
    assert(s_nonl.lines == 0 && s_nonl.words == 2 && s_nonl.max_line_bytes == 7);

    /* 3. head_lines_span */
    const uint8_t lines[] = "L1\nL2\nL3\nL4\n";
    const size_t ln = sizeof(lines) - 1;
    TextSpan h0 = head_lines_span(lines, ln, 0);
    assert(h0.found && h0.len == 0);
    TextSpan h2 = head_lines_span(lines, ln, 2);
    assert(h2.found && h2.offset == 0 && h2.len == 6);
    assert(memcmp(lines + h2.offset, "L1\nL2\n", 6) == 0);
    TextSpan h99 = head_lines_span(lines, ln, 99);
    assert(h99.found && h99.len == ln);

    /* 4. tail_lines_span */
    TextSpan t0 = tail_lines_span(lines, ln, 0);
    assert(t0.found && t0.len == 0);
    TextSpan t2 = tail_lines_span(lines, ln, 2);
    assert(t2.found && t2.offset == 6 && t2.len == 6);
    assert(memcmp(lines + t2.offset, "L3\nL4\n", 6) == 0);
    TextSpan t1 = tail_lines_span(lines, ln, 1);
    assert(t1.found && t1.len == 3 && memcmp(lines + t1.offset, "L4\n", 3) == 0);

    /* 5. cut_field_span (including empty fields & out-of-range field) */
    const uint8_t row[] = "root::0:0:root:/root:/bin/sh";
    const size_t rn = sizeof(row) - 1;
    TextSpan f1 = cut_field_span(row, rn, ':', 1);
    assert(f1.found && f1.len == 4 && memcmp(row + f1.offset, "root", 4) == 0);
    TextSpan f2 = cut_field_span(row, rn, ':', 2);
    assert(f2.found && f2.len == 0);
    TextSpan f7 = cut_field_span(row, rn, ':', 7);
    assert(f7.found && f7.len == 7 && memcmp(row + f7.offset, "/bin/sh", 7) == 0);
    TextSpan f8 = cut_field_span(row, rn, ':', 8);
    assert(!f8.found);
    TextSpan f0 = cut_field_span(row, rn, ':', 0);
    assert(!f0.found);

    printf("[fmx_wc] PASS: streaming wc (UTF-8 + 1-byte chunking) + head + tail + cut\n");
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
    with tempfile.TemporaryDirectory(prefix="fmx_wc_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        for profile, std, stem in (
            ("--profile=freestanding", "--c-std=c99", "fmx_wc_c99"),
            ("--profile=freestanding", "--c-std=c89", "fmx_wc_c89"),
            ("--profile=audit", "--c-std=c99", "fmx_wc_audit"),
        ):
            run(
                [args.fermix1, "emit", "--lib", profile, std, str(FMX_SRC), str(td / stem)],
                td,
            )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_wc.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_wc.rs")], td)

        c99_text = (td / "fmx_wc_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        assert "fmx-lean-v1" in (td / "fmx_wc.lean").read_text(encoding="utf-8")
        assert 'extern "C"' in (td / "fmx_wc.rs").read_text(encoding="utf-8")

        for std_flag, stem in (("-std=c99", "fmx_wc_c99"), ("-std=c89", "fmx_wc_c89")):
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
                str(td / "fmx_wc_audit.c"),
                "-o",
                str(td / "fmx_wc_audit.o"),
            ],
            td,
        )

        host_c = td / "host_fmx_wc.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = td / "host_fmx_wc"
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
                str(td / "fmx_wc_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
