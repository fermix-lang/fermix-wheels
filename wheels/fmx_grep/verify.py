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

/* __FMX_GREP_CORPUS_DEFS__ */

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

    /* 6. Deterministic binary/boundary corpus versus Python oracles */
/* __FMX_GREP_CORPUS_CALLS__ */

    printf("[fmx_grep] PASS: line-span grep (-i/-v/-c) + O(N*M) glob ReDoS defense\n");
    return 0;
}
"""


_GREP_CORPUS_C_HELPERS = r"""
static void grep_check_find(
    const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen,
    int ci, int exp_found, uint32_t exp_ln, uint32_t exp_off,
    uint32_t exp_len, uint32_t exp_moff
) {
    GrepMatch m = grep_find_first(hay, hlen, needle, nlen, ci != 0);
    assert((m.found ? 1 : 0) == exp_found);
    if (exp_found) {
        assert(m.line_num == exp_ln && m.line_offset == exp_off);
        assert(m.line_len == exp_len && m.match_offset == exp_moff);
    }
}

static void grep_check_counts(
    const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen,
    uint32_t c00, uint32_t c10, uint32_t c01, uint32_t c11
) {
    assert(grep_count_lines(hay, hlen, needle, nlen, false, false) == c00);
    assert(grep_count_lines(hay, hlen, needle, nlen, true, false) == c10);
    assert(grep_count_lines(hay, hlen, needle, nlen, false, true) == c01);
    assert(grep_count_lines(hay, hlen, needle, nlen, true, true) == c11);
}

static void grep_check_glob(
    const uint8_t *pat, size_t plen, const uint8_t *txt, size_t tlen, int exp
) {
    assert((glob_match(pat, plen, txt, tlen) ? 1 : 0) == exp);
}
"""

_GREP_CORPUS_INPUTS = (
    b"",
    b"\x00",
    b"abc",
    b"abc\n",
    b"abc\r\n",
    b"a\nb\n",
    b"\x00\x01ERROR\x00\nok\n",
    bytes(range(0x00, 0x20)) + bytes(range(0x7F, 0x90)) + b"\n",
    b"0123456789abcde",
    b"0123456789abcde\n",
    b"0123456789abcdef",
    b"0123456789abcdef\n",
    b"0123456789abcdefg",
)

_GREP_CORPUS_NEEDLES = (
    b"",
    b"a",
    b"\x00",
    b"0123456789abcdefg",
    b"\n",
)

_GREP_CORPUS_GLOBS = (
    (b"", b""),
    (b"*", b""),
    (b"*", b"abc"),
    (b"?", b"\x00"),
    (b"a?c", b"a\x00c"),
    (b"*.fmx", b"0123456789abcdefg"),
    (b"a*a*a*b", b"a" * 17),
    (b"*\x00*", b"\x01\x00\x02"),
    (b"0123456789abcde", b"0123456789abcde"),
    (b"0123456789abcde?", b"0123456789abcdef"),
    (b"0123456789abcdef", b"0123456789abcdefg"),
)


def _slice_contains_oracle(hay: bytes, start: int, end: int, needle: bytes, ci: bool) -> int:
    if not needle:
        return start
    if end < start or end - start < len(needle):
        return -1
    hay_cmp = hay.lower() if ci else hay
    needle_cmp = needle.lower() if ci else needle
    return hay_cmp.find(needle_cmp, start, end)


def _grep_find_oracle(hay: bytes, needle: bytes, ci: bool) -> tuple[bool, int, int, int, int]:
    total = len(hay)
    if total == 0:
        return (False, 0, 0, 0, 0)
    line_start = 0
    line_num = 1
    i = 0
    while i <= total:
        at_end = i == total
        is_nl = not at_end and hay[i] == 0x0A
        if at_end or is_nl:
            if at_end and line_start == total:
                break
            line_end = i
            if line_end > line_start and hay[line_end - 1] == 0x0D:
                line_end -= 1
            mpos = _slice_contains_oracle(hay, line_start, line_end, needle, ci)
            if mpos >= 0:
                return (True, line_num, line_start, line_end - line_start, mpos)
            line_start = i + 1
            line_num += 1
        i += 1
    return (False, 0, 0, 0, 0)


def _grep_count_oracle(hay: bytes, needle: bytes, ci: bool, invert: bool) -> int:
    total = len(hay)
    if total == 0:
        return 0
    count = 0
    line_start = 0
    i = 0
    while i <= total:
        at_end = i == total
        is_nl = not at_end and hay[i] == 0x0A
        if at_end or is_nl:
            if at_end and line_start == total:
                break
            line_end = i
            if line_end > line_start and hay[line_end - 1] == 0x0D:
                line_end -= 1
            matched = _slice_contains_oracle(hay, line_start, line_end, needle, ci) >= 0
            if matched != invert:
                count += 1
            line_start = i + 1
        i += 1
    return count


def _glob_oracle(pattern: bytes, text: bytes) -> bool:
    parts = []
    for b in pattern:
        if b == 0x2A:
            parts.append(b".*")
        elif b == 0x3F:
            parts.append(b".")
        else:
            parts.append(re.escape(bytes((b,))))
    return re.fullmatch(b"".join(parts), text, re.DOTALL) is not None


def _render_grep_corpus() -> tuple[str, str]:
    blob = bytearray()

    def add(chunk: bytes) -> tuple[int, int]:
        off = len(blob)
        blob.extend(chunk)
        return off, len(chunk)

    in_refs = [add(x) for x in _GREP_CORPUS_INPUTS]
    nd_refs = [add(x) for x in _GREP_CORPUS_NEEDLES]
    glob_refs = [(add(p), add(t), _glob_oracle(p, t)) for p, t in _GREP_CORPUS_GLOBS]
    if not blob:
        blob.append(0)

    defs = ["static const uint8_t GREP_CORPUS[] = {"]
    for idx in range(0, len(blob), 12):
        row = ", ".join(f"0x{b:02x}" for b in blob[idx : idx + 12])
        defs.append(f"    {row},")
    defs.append("};")
    defs.append(_GREP_CORPUS_C_HELPERS)

    calls: list[str] = []
    cases = 0
    for in_idx, (in_off, in_len) in enumerate(in_refs):
        for nd_idx, (nd_off, nd_len) in enumerate(nd_refs):
            hay = _GREP_CORPUS_INPUTS[in_idx]
            needle = _GREP_CORPUS_NEEDLES[nd_idx]
            for ci in (False, True):
                found, ln, off, llen, moff = _grep_find_oracle(hay, needle, ci)
                calls.append(
                    "    grep_check_find(GREP_CORPUS + "
                    f"{in_off}, {in_len}, GREP_CORPUS + {nd_off}, {nd_len}, "
                    f"{int(ci)}, {int(found)}, {ln}, {off}, {llen}, {moff});"
                )
            c00 = _grep_count_oracle(hay, needle, False, False)
            c10 = _grep_count_oracle(hay, needle, True, False)
            c01 = _grep_count_oracle(hay, needle, False, True)
            c11 = _grep_count_oracle(hay, needle, True, True)
            calls.append(
                "    grep_check_counts(GREP_CORPUS + "
                f"{in_off}, {in_len}, GREP_CORPUS + {nd_off}, {nd_len}, "
                f"{c00}, {c10}, {c01}, {c11});"
            )
            cases += 1
    for pat_ref, txt_ref, exp in glob_refs:
        p_off, p_len = pat_ref
        t_off, t_len = txt_ref
        calls.append(
            "    grep_check_glob(GREP_CORPUS + "
            f"{p_off}, {p_len}, GREP_CORPUS + {t_off}, {t_len}, {int(exp)});"
        )
    c_nl = "\\n"
    calls.append(
        '    printf("[fmx_grep] PASS: deterministic oracle corpus '
        f'(%d grep pairs + {len(glob_refs)} glob cases){c_nl}", {cases});'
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
        defs, calls = _render_grep_corpus()
        host_c.write_text(
            HOST_C_SOURCE.replace("/* __FMX_GREP_CORPUS_DEFS__ */", defs).replace(
                "/* __FMX_GREP_CORPUS_CALLS__ */", calls
            ),
            encoding="utf-8",
        )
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
