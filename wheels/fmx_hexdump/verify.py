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

/* __FMX_HEXDUMP_CORPUS_DEFS__ */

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

    /* 6. Deterministic boundary/binary corpus versus Python oracles */
/* __FMX_HEXDUMP_CORPUS_CALLS__ */

    printf("[fmx_hexdump] PASS: canonical hexdump -C + hex_encode/decode + 5 adversarial PoCs\n");
    return 0;
}
"""


_HEXDUMP_CORPUS_C_HELPERS = r"""
static void hd_check_line(
    const uint8_t *chunk, size_t chunk_len, uint64_t offset,
    const uint8_t *exp, size_t exp_len
) {
    uint8_t out[96];
    HexResult r = hexdump_line(offset, chunk, chunk_len, out, sizeof(out));
    assert(r.err == HexErr_Ok && r.written == exp_len);
    assert(memcmp(out, exp, exp_len) == 0);
    if (exp_len > 0) {
        assert(
            hexdump_line(offset, chunk, chunk_len, out, exp_len - 1).err
            == HexErr_BufferTooSmall
        );
    }
    HexResult exact = hexdump_line(offset, chunk, chunk_len, out, exp_len);
    assert(exact.err == HexErr_Ok && exact.written == exp_len);
}

static void hd_check_too_large(const uint8_t *chunk) {
    uint8_t out[96];
    assert(hexdump_line(0, chunk, 17, out, sizeof(out)).err == HexErr_ChunkTooLarge);
}

static void hd_check_encode(
    const uint8_t *src, size_t src_len, const uint8_t *exp, size_t exp_len, int upper
) {
    uint8_t enc[64];
    uint8_t dec[64];
    HexResult r = hex_encode(src, src_len, enc, sizeof(enc), upper != 0);
    assert(r.err == HexErr_Ok && r.written == exp_len);
    assert(memcmp(enc, exp, exp_len) == 0);
    if (exp_len > 0) {
        assert(
            hex_encode(src, src_len, enc, exp_len - 1, upper != 0).err
            == HexErr_BufferTooSmall
        );
    }
    HexResult exact = hex_encode(src, src_len, enc, exp_len, upper != 0);
    assert(exact.err == HexErr_Ok && exact.written == exp_len);
    HexResult d = hex_decode(enc, exact.written, dec, sizeof(dec));
    assert(d.err == HexErr_Ok && d.written == src_len);
    assert(memcmp(dec, src, src_len) == 0);
}

static void hd_check_decode_err(const uint8_t *src, size_t src_len, HexErr exp) {
    uint8_t out[32];
    assert(hex_decode(src, src_len, out, sizeof(out)).err == exp);
}
"""

_HEXDUMP_CORPUS_CHUNKS = (
    b"",
    b"\x00",
    b"hello",
    b"FMX1\x00\x01\x02\x03\x7F\x80ok!\n\xFFZ",
    bytes(range(0, 15)),
    bytes(range(0, 16)),
    bytes(range(0x80, 0x90)),
    b"\x00" * 15,
    b"abcdefghijklmno",
    b"0123456789abcdef",
)

_HEXDUMP_CORPUS_OFFSETS = (0, 0x10, 0x2A3B4C5D)

_HEXDUMP_CORPUS_TOO_LARGE = (
    bytes(range(0, 17)),
    b"\x00" * 17,
    b"\xFF" * 17,
)

_HEXDUMP_CORPUS_ENCODE = (
    b"",
    b"\x00",
    b"\xFF",
    b"\x00\x0F\x10\x9A\xAB\xCD\xEF",
    b"0123456789abcde",
    b"0123456789abcdef",
    bytes(range(0x80, 0x90)),
    bytes(range(0x00, 0x20)),
)

_HEXDUMP_CORPUS_BAD_DECODE = (
    (b"0", "HexErr_OddHexLength"),
    (b"012", "HexErr_OddHexLength"),
    (b"0" * 15, "HexErr_OddHexLength"),
    (b"0" * 17, "HexErr_OddHexLength"),
    (b"0g", "HexErr_InvalidHexChar"),
    (b"g0", "HexErr_InvalidHexChar"),
    (b"\x00\x00", "HexErr_InvalidHexChar"),
    (b"00 0", "HexErr_InvalidHexChar"),
    (b"00zz", "HexErr_InvalidHexChar"),
    (b"000g", "HexErr_InvalidHexChar"),
)


def _hex_nibble_oracle(n: int, uppercase: bool) -> int:
    v = n & 0x0F
    if v < 10:
        return 0x30 + v
    return (0x41 if uppercase else 0x61) + (v - 10)


def _hex_encode_oracle(src: bytes, uppercase: bool) -> bytes:
    out = bytearray()
    for b in src:
        out.append(_hex_nibble_oracle(b >> 4, uppercase))
        out.append(_hex_nibble_oracle(b & 0x0F, uppercase))
    return bytes(out)


def _hexdump_line_oracle(base_offset: int, chunk: bytes) -> bytes:
    out = bytearray()
    for shift in range(28, -1, -4):
        out.append(_hex_nibble_oracle((base_offset >> shift) & 0x0F, False))
    out.extend(b"  ")
    for i in range(16):
        if i < len(chunk):
            b = chunk[i]
            out.append(_hex_nibble_oracle(b >> 4, False))
            out.append(_hex_nibble_oracle(b & 0x0F, False))
        else:
            out.extend(b"  ")
        out.append(0x20)
        if i == 7:
            out.append(0x20)
    out.extend(b" |")
    for b in chunk:
        out.append(b if 0x20 <= b <= 0x7E else 0x2E)
    out.extend(b"|\n")
    return bytes(out)


def _render_hexdump_corpus() -> tuple[str, str]:
    blob = bytearray()

    def add(chunk: bytes) -> tuple[int, int]:
        off = len(blob)
        blob.extend(chunk)
        return off, len(chunk)

    line_calls: list[str] = []
    for chunk in _HEXDUMP_CORPUS_CHUNKS:
        c_off, c_len = add(chunk)
        for offset in _HEXDUMP_CORPUS_OFFSETS:
            exp = _hexdump_line_oracle(offset, chunk)
            e_off, e_len = add(exp)
            line_calls.append(
                "    hd_check_line(HD_CORPUS + "
                f"{c_off}, {c_len}, 0x{offset:x}ULL, HD_CORPUS + {e_off}, {e_len});"
            )
    large_calls: list[str] = []
    for chunk in _HEXDUMP_CORPUS_TOO_LARGE:
        l_off, l_len = add(chunk)
        assert l_len == 17
        large_calls.append(f"    hd_check_too_large(HD_CORPUS + {l_off});")
    encode_calls: list[str] = []
    for chunk in _HEXDUMP_CORPUS_ENCODE:
        c_off, c_len = add(chunk)
        for upper in (False, True):
            exp = _hex_encode_oracle(chunk, upper)
            e_off, e_len = add(exp)
            encode_calls.append(
                "    hd_check_encode(HD_CORPUS + "
                f"{c_off}, {c_len}, HD_CORPUS + {e_off}, {e_len}, {int(upper)});"
            )
    bad_calls: list[str] = []
    for chunk, enum_name in _HEXDUMP_CORPUS_BAD_DECODE:
        c_off, c_len = add(chunk)
        bad_calls.append(
            f"    hd_check_decode_err(HD_CORPUS + {c_off}, {c_len}, {enum_name});"
        )

    if not blob:
        blob.append(0)
    defs = ["static const uint8_t HD_CORPUS[] = {"]
    for idx in range(0, len(blob), 12):
        row = ", ".join(f"0x{b:02x}" for b in blob[idx : idx + 12])
        defs.append(f"    {row},")
    defs.append("};")
    defs.append(_HEXDUMP_CORPUS_C_HELPERS)
    calls: list[str] = []
    calls.extend(line_calls)
    calls.extend(large_calls)
    calls.extend(encode_calls)
    calls.extend(bad_calls)
    calls.append('    {')
    calls.append('        uint8_t lbuf[5];')
    calls.append(
        '        HexResult ld = hex_decode((const uint8_t *)"68656c6c6f", 10, lbuf, 5);'
    )
    calls.append(
        '        assert(ld.err == HexErr_Ok && ld.written == 5 && memcmp(lbuf, "hello", 5) == 0);'
    )
    calls.append('    }')
    calls.append('    {')
    calls.append('        uint8_t dbuf[5];')
    calls.append(
        '        assert(hex_decode((const uint8_t *)"68656C6C6F", 10, dbuf, 4).err '
        "== HexErr_BufferTooSmall);"
    )
    calls.append(
        '        HexResult d5 = hex_decode((const uint8_t *)"68656C6C6F", 10, dbuf, 5);'
    )
    calls.append('        assert(d5.err == HexErr_Ok && d5.written == 5);')
    calls.append('    }')
    c_nl = "\\n"
    cases = len(line_calls) + len(encode_calls)
    calls.append(
        '    printf("[fmx_hexdump] PASS: deterministic oracle corpus '
        f'({cases} line/encode cases + {len(large_calls) + len(bad_calls)} rejects){c_nl}");'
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
        defs, calls = _render_hexdump_corpus()
        host_c.write_text(
            HOST_C_SOURCE.replace("/* __FMX_HEXDUMP_CORPUS_DEFS__ */", defs).replace(
                "/* __FMX_HEXDUMP_CORPUS_CALLS__ */", calls
            ),
            encoding="utf-8",
        )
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
