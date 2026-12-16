#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_msgpack."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_msgpack.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_msgpack_lib.h"

void fermix_trap_code(uint32_t code) {
    (void)code;
    assert(0 && "unexpected fermix_trap_code");
}

int main(void) {
    // 1. Official MessagePack example: {"compact":true,"schema":0}
    const uint8_t example1[] = {
        0x82, 0xA7, 'c','o','m','p','a','c','t', 0xC3,
        0xA6, 's','c','h','e','m','a', 0x00
    };
    MpScanSummary s1 = mp_validate_bounded(example1, sizeof(example1));
    assert(s1.err == MpErr_Ok && s1.items == 5 && s1.consumed == sizeof(example1));

    // [1, 2, 3] = 93 01 02 03
    const uint8_t example2[] = { 0x93, 0x01, 0x02, 0x03 };
    MpScanSummary s2 = mp_validate_bounded(example2, sizeof(example2));
    assert(s2.err == MpErr_Ok && s2.items == 4 && s2.max_depth == 2);

    // 2. Scalar big-endian decode vectors
    const uint8_t u16[] = { 0xCD, 0x12, 0x34 };
    MpHead h16 = mp_decode_head(u16, sizeof(u16), 0);
    assert(h16.err == MpErr_Ok && h16.kind == MpKind_Uint && h16.aux == 0x1234);

    const uint8_t u64[] = { 0xCF, 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
    MpHead h64 = mp_decode_head(u64, sizeof(u64), 0);
    assert(h64.err == MpErr_Ok && h64.kind == MpKind_Uint && h64.aux == 0x0102030405060708ULL);

    const uint8_t i32[] = { 0xD2, 0xFF, 0xFF, 0xFF, 0xFF };
    MpHead hi32 = mp_decode_head(i32, sizeof(i32), 0);
    assert(hi32.err == MpErr_Ok && hi32.kind == MpKind_Int && hi32.aux == 0xFFFFFFFFULL);

    const uint8_t negfix[] = { 0xFF };
    MpHead hn = mp_decode_head(negfix, sizeof(negfix), 0);
    assert(hn.err == MpErr_Ok && hn.kind == MpKind_Int && hn.aux == 0xFF);

    const uint8_t f32[] = { 0xCA, 0x3F, 0x80, 0x00, 0x00 };
    MpHead hf = mp_decode_head(f32, sizeof(f32), 0);
    assert(hf.err == MpErr_Ok && hf.kind == MpKind_Float32 && hf.payload_len == 4);

    // 3. str8 / str16 / bin8 / fixstr payload bounds
    const uint8_t str8[] = { 0xD9, 0x03, 'a', 'b', 'c' };
    MpHead hs = mp_decode_head(str8, sizeof(str8), 0);
    assert(hs.err == MpErr_Ok && hs.kind == MpKind_Str && hs.payload_len == 3);
    assert(hs.next_offset == sizeof(str8));

    const uint8_t bin8[] = { 0xC4, 0x02, 0xDE, 0xAD };
    MpHead hb = mp_decode_head(bin8, sizeof(bin8), 0);
    assert(hb.err == MpErr_Ok && hb.kind == MpKind_Bin && hb.payload_len == 2);

    const uint8_t fixext4[] = { 0xD6, 0x05, 1, 2, 3, 4 };
    MpHead hx = mp_decode_head(fixext4, sizeof(fixext4), 0);
    assert(hx.err == MpErr_Ok && hx.kind == MpKind_Ext && hx.payload_len == 5);

    // 4. Adversarial: reserved 0xC1
    const uint8_t reserved[] = { 0xC1 };
    assert(mp_decode_head(reserved, sizeof(reserved), 0).err == MpErr_ReservedByte);
    assert(mp_validate_bounded(reserved, sizeof(reserved)).err == MpErr_ReservedByte);

    // 5. Adversarial: truncated headers/payloads and oversized length
    const uint8_t empty[] = { 0x00 };
    assert(mp_validate_bounded(empty, 0).err == MpErr_Truncated);
    const uint8_t trunc_u64[] = { 0xCF, 0x01, 0x02 };
    assert(mp_decode_head(trunc_u64, sizeof(trunc_u64), 0).err == MpErr_Truncated);
    const uint8_t huge_str[] = { 0xDB, 0xFF, 0xFF, 0xFF, 0xFF, 'a' };
    assert(mp_decode_head(huge_str, sizeof(huge_str), 0).err == MpErr_LengthOverflow);
    const uint8_t trunc_str[] = { 0xD9, 0x05, 'a', 'b' };
    assert(mp_decode_head(trunc_str, sizeof(trunc_str), 0).err == MpErr_LengthOverflow);

    // 6. Adversarial: 20-level nested fixarray exceeds 16-level stack cap
    uint8_t deep[21];
    for (int i = 0; i < 20; i++) deep[i] = 0x91;
    deep[20] = 0x00;
    assert(mp_validate_bounded(deep, sizeof(deep)).err == MpErr_NestingTooDeep);

    // 7. Adversarial: container count > 64 rejected before looping
    const uint8_t big_arr[] = { 0xDC, 0x01, 0x00 };
    assert(mp_validate_bounded(big_arr, sizeof(big_arr)).err == MpErr_LengthOverflow);
    const uint8_t big_map[] = { 0xDE, 0x00, 0x21 };
    assert(mp_validate_bounded(big_map, sizeof(big_map)).err == MpErr_LengthOverflow);

    // 8. Trailing bytes after root item
    const uint8_t trailing[] = { 0x01, 0x02 };
    assert(mp_validate_bounded(trailing, sizeof(trailing)).err == MpErr_TrailingBytes);

    printf("[fmx_msgpack] PASS: big-endian/fixint/str/bin/ext + 10 adversarial depth/length gates");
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
    parser = argparse.ArgumentParser(description="Verify fmx_msgpack wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_msgpack_") as td:
        work = Path(td)
        diag = work / "fmx_msgpack.diag"
        emit_prefix = work / "fmx_msgpack_lib"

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
