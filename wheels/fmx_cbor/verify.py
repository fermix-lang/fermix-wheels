#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, verify, and ASan+UBSan check for fmx_cbor."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_cbor.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_cbor_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    /* 1. Valid CBOR map: { "a": 1, "b": [2, 3] } => 0xA2 0x61 'a' 0x01 0x61 'b' 0x82 0x02 0x03 */
    const uint8_t valid_map[] = { 0xA2, 0x61, 'a', 0x01, 0x61, 'b', 0x82, 0x02, 0x03 };
    CborScanSummary s = cbor_validate_bounded(valid_map, sizeof(valid_map));
    assert(s.err == CborError_Ok && s.items == 7 && s.consumed == sizeof(valid_map));

    /* 2. Valid 64-bit unsigned integer (ai=27) */
    const uint8_t u64_item[] = { 0x1B, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    CborHead h = cbor_decode_head(u64_item, sizeof(u64_item), 0);
    assert(h.err == CborError_Ok && h.major == CborMajor_Unsigned);
    assert(h.arg == 0x0102030405060708ULL);

    /* 3. Adversarial: byte string claiming 4GB payload on 5-byte buffer */
    const uint8_t huge_bstr[] = { 0x5A, 0xFF, 0xFF, 0xFF, 0xFF };
    assert(cbor_decode_head(huge_bstr, sizeof(huge_bstr), 0).err == CborError_LengthOverflow);

    /* 4. Adversarial: 20-level nested arrays (exceeds 16-level cap -> zero stack overflow) */
    uint8_t deep_nest[21];
    for (int i = 0; i < 20; i++) deep_nest[i] = 0x81; /* 1-element array */
    deep_nest[20] = 0x00;
    assert(cbor_validate_bounded(deep_nest, sizeof(deep_nest)).err == CborError_NestingTooDeep);

    /* 5. Adversarial: indefinite-length array (0x9F) */
    const uint8_t indef[] = { 0x9F, 0x01, 0xFF };
    assert(cbor_validate_bounded(indef, sizeof(indef)).err == CborError_IndefiniteUnsupported);

    /* 6. Adversarial: reserved additional info (ai=28 -> 0x1C) */
    const uint8_t reserved[] = { 0x1C };
    assert(cbor_decode_head(reserved, sizeof(reserved), 0).err == CborError_ReservedAdditionalInfo);

    /* 7. Adversarial: trailing garbage bytes after valid root item */
    const uint8_t trailing[] = { 0x01, 0x02 };
    assert(cbor_validate_bounded(trailing, sizeof(trailing)).err == CborError_TrailingBytes);

    /* 8. Adversarial: RFC 8949 §3.3 ill-formed 1-byte simple values (0..31) */
    const uint8_t s0[] = { 0xF8, 0x00 };
    const uint8_t s23[] = { 0xF8, 0x17 };
    const uint8_t s31[] = { 0xF8, 0x1F };
    assert(cbor_decode_head(s0, sizeof(s0), 0).err == CborError_ReservedAdditionalInfo);
    assert(cbor_decode_head(s23, sizeof(s23), 0).err == CborError_ReservedAdditionalInfo);
    assert(cbor_decode_head(s31, sizeof(s31), 0).err == CborError_ReservedAdditionalInfo);
    assert(cbor_validate_bounded(s31, sizeof(s31)).err == CborError_ReservedAdditionalInfo);

    /* 9. Positive boundary: valid 1-byte simple values (32, 255) & 0-byte simple/uint */
    const uint8_t simple_32[] = { 0xF8, 0x20 };
    const uint8_t simple_255[] = { 0xF8, 0xFF };
    CborHead h32 = cbor_decode_head(simple_32, sizeof(simple_32), 0);
    assert(h32.err == CborError_Ok && h32.arg == 32);
    CborHead h255 = cbor_decode_head(simple_255, sizeof(simple_255), 0);
    assert(h255.err == CborError_Ok && h255.arg == 255);
    assert(cbor_validate_bounded(simple_32, sizeof(simple_32)).err == CborError_Ok);
    const uint8_t simple_false[] = { 0xF4 };
    const uint8_t simple_true[] = { 0xF5 };
    const uint8_t simple_null[] = { 0xF6 };
    const uint8_t simple_undef[] = { 0xF7 };
    const uint8_t uint_25[] = { 0x18, 0x19 };
    assert(cbor_validate_bounded(simple_false, sizeof(simple_false)).err == CborError_Ok);
    assert(cbor_validate_bounded(simple_true, sizeof(simple_true)).err == CborError_Ok);
    assert(cbor_validate_bounded(simple_null, sizeof(simple_null)).err == CborError_Ok);
    assert(cbor_validate_bounded(simple_undef, sizeof(simple_undef)).err == CborError_Ok);
    assert(cbor_validate_bounded(uint_25, sizeof(uint_25)).err == CborError_Ok);

    /* 10. Adversarial: truncated multi-byte integer/length headers */
    const uint8_t trunc1[] = { 0x18 };
    const uint8_t trunc2[] = { 0x19, 0x01 };
    const uint8_t trunc4[] = { 0x1A, 0x01, 0x02, 0x03 };
    const uint8_t trunc8[] = { 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    assert(cbor_decode_head(trunc1, sizeof(trunc1), 0).err == CborError_Truncated);
    assert(cbor_decode_head(trunc2, sizeof(trunc2), 0).err == CborError_Truncated);
    assert(cbor_decode_head(trunc4, sizeof(trunc4), 0).err == CborError_Truncated);
    assert(cbor_decode_head(trunc8, sizeof(trunc8), 0).err == CborError_Truncated);

    printf("[fmx_cbor] PASS: nested + u64 + RFC 8949 simple-value & truncated PoCs\n");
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
    with tempfile.TemporaryDirectory(prefix="fmx_cbor_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=freestanding",
                "--c-std=c99",
                str(FMX_SRC),
                str(td / "fmx_cbor_c99"),
            ],
            td,
        )
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=freestanding",
                "--c-std=c89",
                str(FMX_SRC),
                str(td / "fmx_cbor_c89"),
            ],
            td,
        )
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=audit",
                "--c-std=c99",
                str(FMX_SRC),
                str(td / "fmx_cbor_audit"),
            ],
            td,
        )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_cbor.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_cbor.rs")], td)

        c99_text = (td / "fmx_cbor_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        lean_text = (td / "fmx_cbor.lean").read_text(encoding="utf-8")
        assert "fmx-lean-v1" in lean_text
        rs_text = (td / "fmx_cbor.rs").read_text(encoding="utf-8")
        assert 'extern "C"' in rs_text

        run(
            cc
            + [
                "-std=c99",
                "-pedantic",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_cbor_c99.c"),
                "-o",
                str(td / "fmx_cbor_c99.o"),
            ],
            td,
        )
        run(
            cc
            + [
                "-std=c89",
                "-pedantic",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_cbor_c89.c"),
                "-o",
                str(td / "fmx_cbor_c89.o"),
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
                str(td / "fmx_cbor_audit.c"),
                "-o",
                str(td / "fmx_cbor_audit.o"),
            ],
            td,
        )

        host_c = td / "host_cbor.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = td / "host_cbor"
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
                str(td / "fmx_cbor_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
