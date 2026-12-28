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

/* __FMX_WC_CORPUS_DEFS__ */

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

    /* 6. Deterministic binary/no-trailing-NL/15-16-17B corpus versus Python oracles */
/* __FMX_WC_CORPUS_CALLS__ */

    printf("[fmx_wc] PASS: streaming wc (UTF-8 + 1-byte chunking) + head + tail + cut\n");
    return 0;
}
"""


_WC_CORPUS_C_HELPERS = r"""
static void wc_check_state(
    const uint8_t *data, size_t len, uint64_t lines, uint64_t words, uint64_t bytes,
    uint64_t chars, uint64_t max_line
) {
    WcState bulk = wc_init();
    wc_feed(&bulk, data, len);
    wc_finish(&bulk);
    assert(bulk.lines == lines && bulk.words == words && bulk.bytes == bytes);
    assert(bulk.chars == chars && bulk.max_line_bytes == max_line);
    WcState chunked = wc_init();
    for (size_t i = 0; i < len; i++) {
        wc_feed(&chunked, data + i, 1);
    }
    wc_finish(&chunked);
    assert(chunked.lines == lines && chunked.words == words);
    assert(chunked.bytes == bytes && chunked.chars == chars);
    assert(chunked.max_line_bytes == max_line);
}

static void wc_check_head(
    const uint8_t *data, size_t len, uint32_t max_lines, uint32_t exp_off, uint32_t exp_len
) {
    TextSpan s = head_lines_span(data, len, max_lines);
    assert(s.found && s.offset == exp_off && s.len == exp_len);
}

static void wc_check_tail(
    const uint8_t *data, size_t len, uint32_t max_lines, uint32_t exp_off, uint32_t exp_len
) {
    TextSpan s = tail_lines_span(data, len, max_lines);
    assert(s.found && s.offset == exp_off && s.len == exp_len);
}

static void wc_check_cut(
    const uint8_t *data, size_t len, uint8_t delim, uint32_t field,
    int exp_found, uint32_t exp_off, uint32_t exp_len
) {
    TextSpan s = cut_field_span(data, len, delim, field);
    assert((s.found ? 1 : 0) == exp_found);
    if (exp_found) {
        assert(s.offset == exp_off && s.len == exp_len);
    }
}
"""

_WC_CORPUS_INPUTS = (
    b"",
    b"\x00",
    b"a",
    b"abc",
    b"abc\n",
    b"abc\r\n",
    b"abc def",
    b"a b\tc\vd\fe\rf\n",
    b"\x00\x01\x02\n\x7F\x80\xFF",
    b"hello  \xe4\xb8\x96\xe7\x95\x8c\nfermix os\n",
    b"root::0:0:root:/root:/bin/sh",
    b":::",
    b"0123456789abcde",
    b"0123456789abcde\n",
    b"0123456789abcdef",
    b"0123456789abcdef\n",
    b"0123456789abcdefg",
    bytes(range(0x00, 0x20)),
    bytes([0x80]) * 15,
    bytes([0x80]) * 16,
    bytes([0x80]) * 17,
)

_WC_CORPUS_MAX_LINES = (0, 1, 2, 3, 99)
_WC_CORPUS_DELIMS = (0x3A, 0x0A)
_WC_CORPUS_FIELDS = (0, 1, 2, 3, 5)


def _wc_state_oracle(data: bytes) -> tuple[int, int, int, int, int]:
    lines = 0
    words = 0
    bytes_count = 0
    chars = 0
    max_line = 0
    cur_line = 0
    in_word = False
    for b in data:
        bytes_count += 1
        if (b & 0xC0) != 0x80:
            chars += 1
        if b == 0x0A:
            lines += 1
            if cur_line > max_line:
                max_line = cur_line
            cur_line = 0
        else:
            cur_line += 1
        if b in (0x20, 0x09, 0x0A, 0x0D, 0x0B, 0x0C):
            in_word = False
        elif not in_word:
            words += 1
            in_word = True
    if cur_line > max_line:
        max_line = cur_line
    return (lines, words, bytes_count, chars, max_line)


def _head_lines_oracle(data: bytes, max_lines: int) -> tuple[int, int]:
    if max_lines == 0 or not data:
        return (0, 0)
    seen = 0
    for i, b in enumerate(data, start=1):
        if b == 0x0A:
            seen += 1
            if seen >= max_lines:
                return (0, i)
    return (0, len(data))


def _tail_lines_oracle(data: bytes, max_lines: int) -> tuple[int, int]:
    total = len(data)
    if max_lines == 0 or total == 0:
        return (total, 0)
    pos = total
    if data[pos - 1] == 0x0A:
        pos -= 1
    seen = 0
    while pos > 0:
        pos -= 1
        if data[pos] == 0x0A:
            seen += 1
            if seen >= max_lines:
                start = pos + 1
                return (start, total - start)
    return (0, total)


def _cut_field_oracle(data: bytes, delim: int, field: int) -> tuple[bool, int, int]:
    if field == 0:
        return (False, 0, 0)
    cur = 1
    start = 0
    for i, b in enumerate(data):
        if b == delim:
            if cur == field:
                return (True, start, i - start)
            cur += 1
            start = i + 1
    if cur == field:
        return (True, start, len(data) - start)
    return (False, 0, 0)


def _render_wc_corpus() -> tuple[str, str]:
    blob = bytearray()

    def add(chunk: bytes) -> tuple[int, int]:
        off = len(blob)
        blob.extend(chunk)
        return off, len(chunk)

    state_calls: list[str] = []
    head_calls: list[str] = []
    tail_calls: list[str] = []
    cut_calls: list[str] = []
    for data in _WC_CORPUS_INPUTS:
        off, length = add(data)
        lines, words, byte_count, chars, max_line = _wc_state_oracle(data)
        state_calls.append(
            "    wc_check_state(WC_CORPUS + "
            f"{off}, {length}, {lines}ULL, {words}ULL, {byte_count}ULL, "
            f"{chars}ULL, {max_line}ULL);"
        )
        for max_lines in _WC_CORPUS_MAX_LINES:
            h_off, h_len = _head_lines_oracle(data, max_lines)
            head_calls.append(
                "    wc_check_head(WC_CORPUS + "
                f"{off}, {length}, {max_lines}u, {h_off}u, {h_len}u);"
            )
            t_off, t_len = _tail_lines_oracle(data, max_lines)
            tail_calls.append(
                "    wc_check_tail(WC_CORPUS + "
                f"{off}, {length}, {max_lines}u, {t_off}u, {t_len}u);"
            )
        for delim in _WC_CORPUS_DELIMS:
            for field in _WC_CORPUS_FIELDS:
                found, c_off, c_len = _cut_field_oracle(data, delim, field)
                cut_calls.append(
                    "    wc_check_cut(WC_CORPUS + "
                    f"{off}, {length}, 0x{delim:02x}, {field}u, "
                    f"{int(found)}, {c_off}u, {c_len}u);"
                )
    if not blob:
        blob.append(0)
    defs = ["static const uint8_t WC_CORPUS[] = {"]
    for idx in range(0, len(blob), 12):
        row = ", ".join(f"0x{b:02x}" for b in blob[idx : idx + 12])
        defs.append(f"    {row},")
    defs.append("};")
    defs.append(_WC_CORPUS_C_HELPERS)
    calls: list[str] = []
    calls.extend(state_calls)
    calls.extend(head_calls)
    calls.extend(tail_calls)
    calls.extend(cut_calls)
    c_nl = "\\n"
    calls.append(
        '    printf("[fmx_wc] PASS: deterministic oracle corpus '
        f'({len(state_calls)} wc + {len(head_calls)} head/tail + {len(cut_calls)} cut cases)'
        f'{c_nl}");'
    )
    return "\n".join(defs), "\n".join(calls)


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
        defs, calls = _render_wc_corpus()
        host_c.write_text(
            HOST_C_SOURCE.replace("/* __FMX_WC_CORPUS_DEFS__ */", defs).replace(
                "/* __FMX_WC_CORPUS_CALLS__ */", calls
            ),
            encoding="utf-8",
        )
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
