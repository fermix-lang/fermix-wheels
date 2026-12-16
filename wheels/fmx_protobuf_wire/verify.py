#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_protobuf_wire."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_protobuf_wire.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_protobuf_wire_lib.h"

void fermix_trap_code(uint32_t code) {
    (void)code;
    assert(0 && "unexpected fermix_trap_code");
}

int main(void) {
    // 1. ZigZag official protobuf vectors
    assert(pb_zigzag_encode_i64(0) == 0ULL);
    assert(pb_zigzag_encode_i64(-1) == 1ULL);
    assert(pb_zigzag_encode_i64(1) == 2ULL);
    assert(pb_zigzag_encode_i64(-2) == 3ULL);
    assert(pb_zigzag_encode_i64(INT64_MAX) == UINT64_MAX - 1ULL);
    assert(pb_zigzag_encode_i64(INT64_MIN) == UINT64_MAX);
    assert(pb_zigzag_decode_i64(UINT64_MAX) == INT64_MIN);
    assert(pb_zigzag_decode_i64(UINT64_MAX - 1ULL) == INT64_MAX);

    // 2. Varint decode/encode canonical boundaries
    const uint8_t v0[] = { 0x00 };
    PbVarint r0 = pb_varint_decode(v0, sizeof(v0), 0);
    assert(r0.err == PbErr_Ok && r0.value == 0 && r0.len == 1);

    const uint8_t v300[] = { 0xAC, 0x02 };
    PbVarint r300 = pb_varint_decode(v300, sizeof(v300), 0);
    assert(r300.err == PbErr_Ok && r300.value == 300 && r300.len == 2);

    const uint8_t vmax[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01 };
    PbVarint rmax = pb_varint_decode(vmax, sizeof(vmax), 0);
    assert(rmax.err == PbErr_Ok && rmax.value == UINT64_MAX && rmax.len == 10);
    assert(pb_encoded_len_u64(0) == 1 && pb_encoded_len_u64(300) == 2);
    assert(pb_encoded_len_u64(UINT64_MAX) == 10);

    uint8_t enc[16] = {0};
    uint32_t n = pb_varint_encode_u64(enc, sizeof(enc), UINT64_MAX).u.ok;
    assert(n == 10);
    for (int i = 0; i < 10; i++) assert(enc[i] == vmax[i]);

    // 3. Adversarial varint: truncated, overlong (>10 bytes), 10th-byte overflow
    const uint8_t trunc[] = { 0x80, 0x80 };
    assert(pb_varint_decode(trunc, sizeof(trunc), 0).err == PbErr_Truncated);
    assert(pb_varint_decode(trunc, sizeof(trunc), 2).err == PbErr_Truncated);
    const uint8_t overlong[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
    assert(pb_varint_decode(overlong, sizeof(overlong), 0).err == PbErr_OverlongVarint);
    const uint8_t overflow[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 };
    assert(pb_varint_decode(overflow, sizeof(overflow), 0).err == PbErr_VarintOverflow);

    // 4. Tag decode: field/wire extraction + invalid field 0 + reserved wire 6/7 + groups 3/4
    const uint8_t tag1[] = { 0x08 }; // field 1, varint
    PbTag t1 = pb_tag_decode(tag1, sizeof(tag1), 0);
    assert(t1.err == PbErr_Ok && t1.field_num == 1 && t1.wire_type == 0 && t1.len == 1);
    const uint8_t tag0[] = { 0x00 };
    assert(pb_tag_decode(tag0, sizeof(tag0), 0).err == PbErr_InvalidFieldNumber);
    const uint8_t tag6[] = { 0x0E }; // field 1, wire 6
    assert(pb_tag_decode(tag6, sizeof(tag6), 0).err == PbErr_InvalidWireType);
    const uint8_t taggrp[] = { 0x0B }; // field 1, start group
    assert(pb_tag_decode(taggrp, sizeof(taggrp), 0).err == PbErr_UnsupportedGroup);

    // 5. Valid message: {field1: 150 varint, field2: "testing" len-delimited}
    const uint8_t msg[] = {
        0x08, 0x96, 0x01,
        0x12, 0x07, 't', 'e', 's', 't', 'i', 'n', 'g'
    };
    PbMessageSummary s = pb_validate_message(msg, sizeof(msg));
    assert(s.err == PbErr_Ok && s.fields == 2 && s.consumed == sizeof(msg) && s.max_field == 2);

    // 6. Adversarial message: length-delimited payload overflows buffer
    const uint8_t badlen[] = { 0x12, 0x7F, 0x01, 0x02 };
    assert(pb_validate_message(badlen, sizeof(badlen)).err == PbErr_LengthOverflow);
    // Truncated fixed64 payload
    const uint8_t bad64[] = { 0x09, 0x01, 0x02, 0x03 };
    assert(pb_validate_message(bad64, sizeof(bad64)).err == PbErr_Truncated);
    // Truncated fixed32 payload
    const uint8_t bad32[] = { 0x0D, 0x01, 0x02 };
    assert(pb_validate_message(bad32, sizeof(bad32)).err == PbErr_Truncated);
    // Valid fixed64 + fixed32 fields
    const uint8_t fixedm[] = {
        0x09, 1,2,3,4,5,6,7,8,
        0x15, 9,10,11,12
    };
    assert(pb_validate_message(fixedm, sizeof(fixedm)).fields == 2);
    // Empty buffer is a valid empty message
    PbMessageSummary empty = pb_validate_message(msg, 0);
    assert(empty.err == PbErr_Ok && empty.fields == 0 && empty.consumed == 0);

    // 7. Step budget: >256 fields rejected without unbounded work
    uint8_t many[520];
    for (int i = 0; i < 260; i++) { many[i * 2] = 0x08; many[i * 2 + 1] = 0x01; }
    assert(pb_validate_message(many, sizeof(many)).err == PbErr_StepBudgetExceeded);

    printf("[fmx_protobuf_wire] PASS: varint/zigzag/tag/message vectors + 9 adversarial gates");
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
    parser = argparse.ArgumentParser(description="Verify fmx_protobuf_wire wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_protobuf_wire_") as td:
        work = Path(td)
        diag = work / "fmx_protobuf_wire.diag"
        emit_prefix = work / "fmx_protobuf_wire_lib"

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
