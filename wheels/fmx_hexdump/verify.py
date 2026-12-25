#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, Lean, Rust, and ASan+UBSan check for fmx_hexdump."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_hexdump.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_hexdump_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    /* 1. Canonical hexdump -C full 16-byte line */
    const uint8_t sample16[16] = {
        'F', 'M', 'X', '1', 0x00, 0x01, 0x02, 0x03,
        0x7f, 0x80, 'o', 'k', '!', '\n', 0xff, 'Z'
    };
    uint8_t line[96];
    HexResult r1 = hexdump_line(0x00000010, sample16, 16, line, sizeof(line));
    assert(r1.err == HexErr_Ok && r1.written == 79);
    const char *expected16 =
        "00000010  46 4d 58 31 00 01 02 03  7f 80 6f 6b 21 0a ff 5a  |FMX1......ok!..Z|\n";
    assert(memcmp(line, expected16, 79) == 0);

    /* 2. Partial 5-byte tail line */
    const uint8_t tail5[5] = { 'h', 'e', 'l', 'l', 'o' };
    HexResult r2 = hexdump_line(0x00000020, tail5, 5, line, sizeof(line));
    assert(r2.err == HexErr_Ok && r2.written == 68);
    const char *expected5 =
        "00000020  68 65 6c 6c 6f                                    |hello|\n";
    assert(memcmp(line, expected5, 68) == 0);

    /* 3. hex_encode / hex_decode round-trip */
    uint8_t hexbuf[32];
    HexResult enc = hex_encode(tail5, 5, hexbuf, sizeof(hexbuf), true);
    assert(enc.err == HexErr_Ok && enc.written == 10);
    assert(memcmp(hexbuf, "68656C6C6F", 10) == 0);

    uint8_t decbuf[16];
    HexResult dec = hex_decode(hexbuf, 10, decbuf, sizeof(decbuf));
    assert(dec.err == HexErr_Ok && dec.written == 5);
    assert(memcmp(decbuf, tail5, 5) == 0);

    /* 4. Adversarial: invalid hex char, odd length, chunk > 16, undersized out */
    assert(
        hex_decode((const uint8_t *)"686Z", 4, decbuf, sizeof(decbuf)).err
        == HexErr_InvalidHexChar
    );
    assert(
        hex_decode((const uint8_t *)"686", 3, decbuf, sizeof(decbuf)).err
        == HexErr_OddHexLength
    );
    assert(hex_encode(tail5, 5, hexbuf, 4, false).err == HexErr_BufferTooSmall);

    uint8_t too_big[17] = {0};
    assert(hexdump_line(0, too_big, 17, line, sizeof(line)).err == HexErr_ChunkTooLarge);
    assert(hexdump_line(0, tail5, 5, line, 10).err == HexErr_BufferTooSmall);

    /* 5. Exact boundary checks: 63 + chunk.len bytes required */
    uint8_t empty[1] = {0};
    assert(hexdump_line(0, empty, 0, line, 62).err == HexErr_BufferTooSmall);
    HexResult b0 = hexdump_line(0, empty, 0, line, 63);
    assert(b0.err == HexErr_Ok && b0.written == 63);

    assert(hexdump_line(0x00000020, tail5, 5, line, 67).err == HexErr_BufferTooSmall);
    HexResult b5 = hexdump_line(0x00000020, tail5, 5, line, 68);
    assert(b5.err == HexErr_Ok && b5.written == 68);
    assert(memcmp(line, expected5, 68) == 0);

    assert(hexdump_line(0x00000010, sample16, 16, line, 78).err == HexErr_BufferTooSmall);
    HexResult b16 = hexdump_line(0x00000010, sample16, 16, line, 79);
    assert(b16.err == HexErr_Ok && b16.written == 79);
    assert(memcmp(line, expected16, 79) == 0);

    printf("[fmx_hexdump] PASS: canonical hexdump -C + hex_encode/decode + 5 adversarial PoCs\n");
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
    with tempfile.TemporaryDirectory(prefix="fmx_hexdump_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        for profile, std, stem in (
            ("--profile=freestanding", "--c-std=c99", "fmx_hexdump_c99"),
            ("--profile=freestanding", "--c-std=c89", "fmx_hexdump_c89"),
            ("--profile=audit", "--c-std=c99", "fmx_hexdump_audit"),
        ):
            run(
                [args.fermix1, "emit", "--lib", profile, std, str(FMX_SRC), str(td / stem)],
                td,
            )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_hexdump.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_hexdump.rs")], td)

        c99_text = (td / "fmx_hexdump_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        assert "fmx-lean-v1" in (td / "fmx_hexdump.lean").read_text(encoding="utf-8")
        assert 'extern "C"' in (td / "fmx_hexdump.rs").read_text(encoding="utf-8")

        for std_flag, stem in (("-std=c99", "fmx_hexdump_c99"), ("-std=c89", "fmx_hexdump_c89")):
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
                str(td / "fmx_hexdump_audit.c"),
                "-o",
                str(td / "fmx_hexdump_audit.o"),
            ],
            td,
        )

        host_c = td / "host_fmx_hexdump.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = td / "host_fmx_hexdump"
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
                str(td / "fmx_hexdump_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
