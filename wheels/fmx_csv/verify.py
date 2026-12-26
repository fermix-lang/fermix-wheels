#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_csv."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_csv.fmx"

HOST_C_SOURCE = r'''
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_csv_lib.h"

int main(void) {
    // 1. Multi-row RFC 4180: CRLF/LF, quoted commas, doubled "", embedded newline, empty
    const char *csv =
        "id,name,note\r\n"
        "1,\"Alice, \"\"A\"\"\",\"line1\nline2\"\n"
        "2,,trailing,";
    const uint8_t *src = (const uint8_t *)csv;
    size_t len = strlen(csv);

    CsvReader r = {0};
    CsvField f = {0};
    uint8_t buf[64];
    assert(csv_reader_init(&r) == 0);

    // Row 0: id, name, note
    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 0 && f.col == 0 && f.quoted == 0 && f.end_of_row == 0);
    assert(f.len == 2 && memcmp(src + f.start, "id", 2) == 0);

    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 0 && f.col == 1 && f.end_of_row == 0);
    assert(f.len == 4 && memcmp(src + f.start, "name", 4) == 0);

    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 0 && f.col == 2 && f.end_of_row == 1);
    assert(f.len == 4 && memcmp(src + f.start, "note", 4) == 0);

    // Row 1: 1, "Alice, ""A""", "line1\nline2"
    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 1 && f.col == 0 && f.end_of_row == 0);
    assert(f.len == 1 && src[f.start] == '1');

    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 1 && f.col == 1 && f.quoted == 1 && f.end_of_row == 0);
    int64_t n = csv_unescape_field(src, len, f, buf, sizeof(buf));
    assert(n == 10 && memcmp(buf, "Alice, \"A\"", 10) == 0);

    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 1 && f.col == 2 && f.quoted == 1 && f.end_of_row == 1);
    n = csv_unescape_field(src, len, f, buf, sizeof(buf));
    assert(n == 11 && memcmp(buf, "line1\nline2", 11) == 0);

    // Row 2: 2, "", trailing, "" (trailing comma before EOF)
    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 2 && f.col == 0 && f.len == 1 && src[f.start] == '2');

    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 2 && f.col == 1 && f.len == 0 && f.end_of_row == 0);

    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 2 && f.col == 2 && f.len == 8 && f.end_of_row == 0);

    assert(csv_next_field(src, len, &r, &f) == 1);
    assert(f.row == 2 && f.col == 3 && f.len == 0 && f.end_of_row == 1);

    assert(csv_next_field(src, len, &r, &f) == 0);

    // 2. Adversarial rejections: unclosed/stray quote, trailing junk, bare CR
    const uint8_t *bad1 = (const uint8_t *)"\"unclosed";
    assert(csv_reader_init(&r) == 0);
    assert(csv_next_field(bad1, 9, &r, &f) == -1);

    const uint8_t *bad2 = (const uint8_t *)"ab\"cd";
    assert(csv_reader_init(&r) == 0);
    assert(csv_next_field(bad2, 5, &r, &f) == -2);

    const uint8_t *bad3 = (const uint8_t *)"\"ok\"junk";
    assert(csv_reader_init(&r) == 0);
    assert(csv_next_field(bad3, 8, &r, &f) == -2);

    const uint8_t *bad4 = (const uint8_t *)"a\rb";
    assert(csv_reader_init(&r) == 0);
    assert(csv_next_field(bad4, 3, &r, &f) == -3);

    // 3. Tampered C-ABI structs must fail-closed or saturate without UB/wrap
    const uint8_t *ok = (const uint8_t *)"a,b";
    r.pos = UINT64_MAX;
    r.row = UINT32_MAX;
    r.col = UINT32_MAX;
    r.pending_empty = 1;
    r.done = 0;
    assert(csv_next_field(ok, 3, &r, &f) == 1);
    assert(f.start == 3 && f.len == 0 && f.row == UINT32_MAX && f.col == UINT32_MAX);
    assert(f.end_of_row == 1 && r.done == 1 && r.row == UINT32_MAX);
    assert(csv_next_field(ok, 3, &r, &f) == 0);

    r.pos = UINT64_MAX;
    r.row = 0;
    r.col = 0;
    r.pending_empty = 0;
    r.done = 0;
    assert(csv_next_field(ok, 3, &r, &f) == 0);

    r.pos = 0;
    r.row = UINT32_MAX;
    r.col = UINT32_MAX;
    r.pending_empty = 0;
    r.done = 0;
    assert(csv_next_field(ok, 3, &r, &f) == 1);
    assert(f.len == 1 && f.row == UINT32_MAX && f.col == UINT32_MAX);
    assert(csv_next_field(ok, 3, &r, &f) == 1);
    assert(f.len == 1 && f.end_of_row == 1 && f.row == UINT32_MAX && f.col == UINT32_MAX);
    assert(r.col == 0 && r.row == UINT32_MAX);

    r.pos = 0;
    r.row = 0;
    r.col = 0;
    r.pending_empty = 1;
    r.done = 1;
    assert(csv_next_field(ok, 3, &r, &f) == 0);

    CsvField tf = {0};
    tf.start = UINT64_MAX;
    tf.len = 0;
    assert(csv_unescape_field(ok, 3, tf, buf, sizeof(buf)) == -4);
    tf.start = 0;
    tf.len = UINT64_MAX;
    assert(csv_unescape_field(ok, 3, tf, buf, sizeof(buf)) == -4);
    tf.start = 4;
    tf.len = 0;
    assert(csv_unescape_field(ok, 3, tf, buf, sizeof(buf)) == -4);
    tf.start = 0;
    tf.len = 1;
    tf.quoted = 0xFFFFFFFFU;
    assert(csv_unescape_field(ok, 3, tf, buf, sizeof(buf)) == 1 && buf[0] == 'a');

    printf("[fmx_csv] PASS: RFC 4180 CSV + doubled quotes + CRLF/LF + rejections");
    return 0;
}
'''


def run(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_csv wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_csv_") as td:
        work = Path(td)
        diag = work / "fmx_csv.diag"
        emit_prefix = work / "fmx_csv_lib"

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
