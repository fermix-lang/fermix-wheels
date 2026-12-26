#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix WebAssembly MVP subset interpreter."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_wasm_interp.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")


def uleb(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(n: int, bits: int = 32) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if (n == 0 and (b & 0x40) == 0) or (n == -1 and (b & 0x40) != 0):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def section(sid: int, payload: bytes) -> bytes:
    return bytes([sid]) + uleb(len(payload)) + payload


def build_module(
    bodies: list[tuple[list[tuple[int, int]], bytes]],
    *,
    result: int = 0x7E,
    exports: list[tuple[str, int, int]] | None = None,
    ntypes: int = 1,
) -> bytes:
    out = bytearray(b"\x00asm\x01\x00\x00\x00")
    # Type section
    tp = bytearray(uleb(ntypes))
    for _ in range(ntypes):
        tp.append(0x60)
        tp.append(0x00)  # 0 params
        if result:
            tp.extend([0x01, result])
        else:
            tp.append(0x00)
    out += section(1, bytes(tp))
    # Function section
    fp = bytearray(uleb(len(bodies)))
    for _ in bodies:
        fp += uleb(0)
    out += section(3, bytes(fp))
    if exports is not None:
        ep = bytearray(uleb(len(exports)))
        for name, kind, idx in exports:
            nb = name.encode()
            ep += uleb(len(nb)) + nb + bytes([kind]) + uleb(idx)
        out += section(7, bytes(ep))
    # Code section
    cp = bytearray(uleb(len(bodies)))
    for locals_groups, instr in bodies:
        body = bytearray()
        body += uleb(len(locals_groups))
        for count, vt in locals_groups:
            body += uleb(count) + bytes([vt])
        assert instr.endswith(b"\x0b")
        body += instr
        cp += uleb(len(body)) + body
    out += section(10, bytes(cp))
    return bytes(out)


def i32c(n: int) -> bytes:
    return bytes([0x41]) + sleb(n, 32)


def i64c(n: int) -> bytes:
    return bytes([0x42]) + sleb(n, 64)


def lget(i: int) -> bytes:
    return bytes([0x20]) + uleb(i)


def lset(i: int) -> bytes:
    return bytes([0x21]) + uleb(i)


def ltee(i: int) -> bytes:
    return bytes([0x22]) + uleb(i)


def simple(instr: bytes) -> bytes:
    return instr + b"\x0b"


VALID_CASES: list[tuple[str, bytes, int, int]] = []

# 1. i32 arithmetic: ((10 + 3) * 4) / 2 - 1 = 25
VALID_CASES.append((
    "arith32",
    build_module([([], simple(
        i32c(10) + i32c(3) + b"\x6a" + i32c(4) + b"\x6c" +
        i32c(2) + b"\x6d" + i32c(1) + b"\x6b"
    ))], result=0x7F),
    0, 25,
))

# 2. i64 arithmetic: ((-5 + 7) * 3) / 2 = 3
VALID_CASES.append((
    "arith64",
    build_module([([], simple(
        i64c(-5) + i64c(7) + b"\x7c" + i64c(3) + b"\x7e" +
        i64c(2) + b"\x7f"
    ))], result=0x7E),
    0, 3,
))

# 3. loop sum 1..10 = 55
self_sum = (
    i32c(10) + lset(1) +
    b"\x02\x40" + b"\x03\x40" +
    lget(0) + lget(1) + b"\x6a" + lset(0) +
    lget(1) + i32c(1) + b"\x6b" + lset(1) +
    lget(1) + b"\x0d\x00" +
    b"\x0b" + b"\x0b" +
    lget(0) + b"\x0b"
)
VALID_CASES.append((
    "loop_sum",
    build_module([([(2, 0x7F)], self_sum)], result=0x7F),
    0, 55,
))

# 4. if/else: cond 1 -> 10, cond 0 -> 20
if_body = (
    i32c(1) + b"\x04\x40" + i32c(10) + b"\x05" + i32c(20) + b"\x0b" + b"\x0b"
)
if_else = (
    i32c(0) + b"\x04\x40" + i32c(10) + b"\x05" + i32c(20) + b"\x0b" + b"\x0b"
)
VALID_CASES.append(("if_then", build_module([([], if_body)], result=0x7F), 0, 10))
VALID_CASES.append(("if_else", build_module([([], if_else)], result=0x7F), 0, 20))

# 5. block + br out via local: result 42
block_br = (
    b"\x02\x40" + i32c(42) + lset(0) + b"\x0c\x00" +
    i32c(99) + lset(0) + b"\x0b" + lget(0) + b"\x0b"
)
VALID_CASES.append((
    "block_br",
    build_module([([(1, 0x7F)], block_br)], result=0x7F),
    0, 42,
))

# 6. local.tee, drop, select, add: 5->local0, select(5,6,0)=6, +9=15
tee_sel = (
    i32c(5) + lset(0) +
    i32c(5) + ltee(0) + b"\x1a" +
    lget(0) + i32c(6) + i32c(0) + b"\x1b" +
    i32c(9) + b"\x6a" + b"\x0b"
)
VALID_CASES.append((
    "tee_select",
    build_module([([(1, 0x7F)], tee_sel)], result=0x7F),
    0, 15,
))

# 7. i64 shl 1 << 40
VALID_CASES.append((
    "i64_shift",
    build_module([([], simple(i64c(1) + i64c(40) + b"\x86"))], result=0x7E),
    0, 1 << 40,
))

# 8. i32 arithmetic shift right -8 >> 1 = -4 (zero-extended 0xFFFFFFFC)
VALID_CASES.append((
    "i32_shr_s",
    build_module([([], simple(i32c(-8) + i32c(1) + b"\x75"))], result=0x7F),
    0, 0xFFFFFFFC,
))

# 9. i64 arithmetic shift right -16 >> 2 = -4
VALID_CASES.append((
    "i64_shr_s",
    build_module([([], simple(i64c(-16) + i64c(2) + b"\x87"))], result=0x7E),
    0, -4,
))

# 10. multiple functions, execute function index 1
VALID_CASES.append((
    "multi_func",
    build_module([([], simple(i32c(1))), ([], simple(i32c(7)))], result=0x7F),
    1, 7,
))

# 11. i32 signed remainder -7 % 3 = -1 (0xFFFFFFFF)
VALID_CASES.append((
    "i32_rem_s",
    build_module([([], simple(i32c(-7) + i32c(3) + b"\x6f"))], result=0x7F),
    0, 0xFFFFFFFF,
))

# 12. i32 rotate right 0x12345678 ror 8 = 0x78123456
VALID_CASES.append((
    "i32_rotr",
    build_module([([], simple(i32c(0x12345678) + i32c(8) + b"\x78"))], result=0x7F),
    0, 0x78123456,
))

# 13. i32 comparison -1 < 1 signed -> 1
VALID_CASES.append((
    "i32_lt_s",
    build_module([([], simple(i32c(-1) + i32c(1) + b"\x48"))], result=0x7F),
    0, 1,
))

# 14. i64 comparison -1 <u 1 -> 0
VALID_CASES.append((
    "i64_lt_u",
    build_module([([], simple(i64c(-1) + i64c(1) + b"\x54"))], result=0x7E),
    0, 0,
))

# 15. i32.wrap_i64
VALID_CASES.append((
    "wrap64",
    build_module([([], simple(i64c(4294967301) + bytes([0xA7])))], result=0x7F),
    0, 5,
))

# 16. export section validated and custom section accepted
exp_mod = build_module(
    [([], simple(i32c(3)))],
    result=0x7F,
    exports=[("main", 0, 0)],
)
VALID_CASES.append(("with_export", exp_mod, 0, 3))

# 17. valid -1 immediates must not collide with the decoder error status
VALID_CASES.append((
    "i32_const_neg_one",
    build_module([([], simple(i32c(-1)))], result=0x7F),
    0,
    0xFFFFFFFF,
))
VALID_CASES.append((
    "i64_const_neg_one",
    build_module([([], simple(i64c(-1)))], result=0x7E),
    0,
    -1,
))

# Trap cases (all structurally valid modules)
TRAP_CASES: list[tuple[str, bytes, int, int]] = []
TRAP_CASES.append((
    "stack_overflow",
    build_module([([], simple(i32c(1) * 70))], result=0x7F),
    0, -20,
))
TRAP_CASES.append((
    "stack_underflow",
    build_module([([], simple(b"\x6a"))], result=0x7F),
    0, -21,
))
TRAP_CASES.append((
    "div_zero_i32",
    build_module([([], simple(i32c(7) + i32c(0) + b"\x6d"))], result=0x7F),
    0, -22,
))
TRAP_CASES.append((
    "div_zero_i64",
    build_module([([], simple(i64c(7) + i64c(0) + b"\x7f"))], result=0x7E),
    0, -22,
))
TRAP_CASES.append((
    "overflow_i32",
    build_module([([], simple(i32c(-2147483648) + i32c(-1) + b"\x6d"))], result=0x7F),
    0, -23,
))
TRAP_CASES.append((
    "overflow_i64",
    build_module(
        [([], simple(i64c(-9223372036854775808) + i64c(-1) + b"\x7f"))],
        result=0x7E,
    ),
    0, -23,
))
TRAP_CASES.append((
    "bad_opcode",
    build_module([([], b"\xff\x0b")], result=0x7F),
    0, -24,
))
TRAP_CASES.append((
    "bad_local",
    build_module([([(1, 0x7F)], simple(lget(5)))], result=0x7F),
    0, -25,
))
TRAP_CASES.append((
    "bad_branch",
    build_module([([], simple(b"\x0c\x03"))], result=0x7F),
    0, -26,
))
TRAP_CASES.append((
    "unreachable",
    build_module([([], b"\x00\x0b")], result=0x7F),
    0, -27,
))
TRAP_CASES.append((
    "bad_func_index",
    build_module([([], simple(i32c(1)))], result=0x7F),
    5, -28,
))
TRAP_CASES.append((
    "bad_blocktype",
    build_module([([], simple(b"\x02\x55\x0b"))], result=0x7F),
    0, -29,
))
# Truncated/overlong signed LEB128 operands must return W_ERR_LEB (-5), not be
# mistaken for a valid -1 immediate after consuming bytes.
TRAP_CASES.append((
    "truncated_i32_leb",
    build_module([([], b"\x41" + b"\x80" * 5 + b"\x0b")], result=0x7F),
    0, -5,
))
TRAP_CASES.append((
    "truncated_i64_leb",
    build_module([([], b"\x42" + b"\x80" * 10 + b"\x0b")], result=0x7E),
    0, -5,
))

# Malformed modules (wasm_validate must reject)
MALFORMED: list[tuple[str, bytes]] = [
    ("empty", b""),
    ("short_header", b"\x00asm\x01\x00"),
    ("bad_magic", b"\x00asX\x01\x00\x00\x00"),
    ("bad_version", b"\x00asm\x02\x00\x00\x00"),
    ("bad_section_id", b"\x00asm\x01\x00\x00\x00" + bytes([12, 0])),
    ("truncated_size", b"\x00asm\x01\x00\x00\x00\x01\x05\x01\x60"),
    ("section_oob", b"\x00asm\x01\x00\x00\x00" + bytes([1]) + b"\x20"),
    ("bad_leb_size",
     b"\x00asm\x01\x00\x00\x00" + bytes([1]) + bytes([0x80] * 6)),
    ("dup_type_section", build_module([([], simple(i32c(1)))])[:24] + section(1, b"\x00")),
    ("bad_type_valtype", b"\x00asm\x01\x00\x00\x00" + section(1, bytes([1, 0x60, 0, 1, 0x7B]))),
    ("func_type_oob",
     b"\x00asm\x01\x00\x00\x00" + section(1, bytes([1, 0x60, 0, 0])) +
     section(3, bytes([1, 1]))),
    ("func_code_mismatch", b"\x00asm\x01\x00\x00\x00" +
        section(1, bytes([1, 0x60, 0, 0])) +
        section(3, bytes([2, 0, 0])) +
        section(10, bytes([1, 2, 0, 0x0B]))),
    ("body_size_oob", b"\x00asm\x01\x00\x00\x00" +
        section(1, bytes([1, 0x60, 0, 0])) +
        section(3, bytes([1, 0])) +
        section(10, bytes([1, 10, 0, 0x0B]))),
    ("locals_overflow", b"\x00asm\x01\x00\x00\x00" +
        section(1, bytes([1, 0x60, 0, 0])) +
        section(3, bytes([1, 0])) +
        section(10, bytes([1]) + uleb(1 + 2 + 1) + bytes([1]) + uleb(40) + bytes([0x7F, 0x0B]))),
    ("locals_wrap_single_group", b"\x00asm\x01\x00\x00\x00" +
        section(1, bytes([1, 0x60, 0, 0])) +
        section(3, bytes([1, 0])) +
        section(10, bytes([1]) + uleb(1 + 5 + 1 + 1) +
            bytes([1]) + uleb(0xFFFFFFFF) + bytes([0x7F, 0x0B]))),
    ("locals_wrap_32_plus_max", b"\x00asm\x01\x00\x00\x00" +
        section(1, bytes([1, 0x60, 0, 0])) +
        section(3, bytes([1, 0])) +
        section(10, bytes([1]) + uleb(1 + 2 + 6 + 1) +
            bytes([2]) + uleb(32) + bytes([0x7F]) +
            uleb(0xFFFFFFFF) + bytes([0x7F, 0x0B]))),
    ("missing_end", build_module([([], simple(i32c(1)))])[:-1] + b"\x01"),
    ("bad_export_kind", b"\x00asm\x01\x00\x00\x00" +
        section(1, bytes([1, 0x60, 0, 0])) +
        section(3, bytes([1, 0])) +
        section(7, bytes([1, 1, 0x61, 5, 0])) +
        section(10, bytes([1, 2, 0, 0x0B]))),
    ("export_func_oob", b"\x00asm\x01\x00\x00\x00" +
        section(1, bytes([1, 0x60, 0, 0])) +
        section(3, bytes([1, 0])) +
        section(7, bytes([1, 1, 0x61, 0, 9])) +
        section(10, bytes([1, 2, 0, 0x0B]))),
    ("out_of_order_sections", b"\x00asm\x01\x00\x00\x00" +
        section(10, bytes([0])) + section(1, bytes([0]))),
]

# ---------------------------------------------------------------------------
# Deterministic adversarial corpus (fixed-seed xorshift64, zero-flake).
# The Python reference models below are independent re-implementations of the
# documented fmx_wasm_interp subset contract (validator + stack interpreter).
# ---------------------------------------------------------------------------


class WasmPrng:
    """Deterministic xorshift64 PRNG for fixed-seed adversarial corpora."""

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        x = self.state
        x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
        x ^= x >> 7
        x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
        self.state = x
        return x

    def below(self, n: int) -> int:
        return self.next_u64() % n


W_TRAP_STACK_OVERFLOW = -20
W_TRAP_STACK_UNDERFLOW = -21
W_TRAP_DIV_ZERO = -22
W_TRAP_INT_OVERFLOW = -23
W_TRAP_BAD_OPCODE = -24
W_TRAP_BAD_INDEX = -25
W_TRAP_CONTROL = -26
W_TRAP_UNREACHABLE = -27
W_TRAP_BAD_FUNC = -28
W_TRAP_BAD_TYPE = -29


def ref_read_uleb(code: bytes, pos: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    for _ in range(5):
        if pos >= len(code):
            return None
        b = code[pos]
        pos += 1
        if shift == 28 and (b & 0xF0) != 0:
            return None
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if result > 0xFFFFFFFF:
                return None
            return result, pos
        shift += 7
    return None


def ref_read_sleb32(code: bytes, pos: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    count = 0
    while True:
        if count >= 5 or pos >= len(code):
            return None
        b = code[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if shift == 28:
                rem = b & 0x7F
                if (rem & 0x08) != 0:
                    if (rem & 0x70) != 0x70:
                        return None
                elif (rem & 0x70) != 0:
                    return None
                val = result & 0xFFFFFFFF
                if (val & 0x80000000) != 0:
                    val -= 0x100000000
                return val, pos
            total_bits = shift + 7
            val = result
            if (val >> (total_bits - 1)) & 1:
                val -= 1 << total_bits
            return val, pos
        shift += 7
        count += 1


def ref_read_sleb64(code: bytes, pos: int) -> tuple[int, int] | None:
    result = 0
    shift = 0
    count = 0
    while True:
        if count >= 10 or pos >= len(code):
            return None
        b = code[pos]
        pos += 1
        if shift < 64:
            result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if shift == 63:
                rem = b & 0x7F
                if rem != 0 and rem != 127:
                    return None
            break
        shift += 7
        count += 1
    if shift < 63:
        total_bits = shift + 7
        if (result >> (total_bits - 1)) & 1:
            result -= 1 << total_bits
    result &= 0xFFFFFFFFFFFFFFFF
    if (result & 0x8000000000000000) != 0:
        result -= 1 << 64
    return result, pos


def ref_validate(code: bytes) -> int:
    if len(code) < 8:
        return -1
    if code[0] != 0 or code[1] != 97 or code[2] != 115 or code[3] != 109:
        return -2
    if code[4] != 1 or code[5] != 0 or code[6] != 0 or code[7] != 0:
        return -2
    pos = 8
    last_id = 0
    type_count = 0
    func_count = 0
    code_count = 0
    saw_type = False
    saw_func = False
    saw_code = False
    while pos < len(code):
        sid = code[pos]
        pos += 1
        if sid > 11:
            return -3
        r = ref_read_uleb(code, pos)
        if r is None:
            return -5
        sz, pos = r
        sec_start = pos
        if sec_start + sz > len(code):
            return -4
        sec_end = sec_start + sz
        if sid != 0:
            if sid <= last_id:
                return -3
            last_id = sid
        if sid == 1:
            if saw_type:
                return -3
            saw_type = True
            r = ref_read_uleb(code, pos)
            if r is None or r[1] > sec_end:
                return -5
            type_count, pos = r
            for _ in range(type_count):
                if pos >= sec_end or code[pos] != 0x60:
                    return -6
                pos += 1
                r = ref_read_uleb(code, pos)
                if r is None or r[1] > sec_end:
                    return -5
                pcnt, pos = r
                for _ in range(pcnt):
                    if pos >= sec_end:
                        return -4
                    if code[pos] not in (0x7F, 0x7E):
                        return -6
                    pos += 1
                r = ref_read_uleb(code, pos)
                if r is None or r[1] > sec_end:
                    return -5
                rcnt, pos = r
                for _ in range(rcnt):
                    if pos >= sec_end:
                        return -4
                    if code[pos] not in (0x7F, 0x7E):
                        return -6
                    pos += 1
            if pos != sec_end:
                return -4
        elif sid == 3:
            if saw_func or not saw_type:
                return -3
            saw_func = True
            r = ref_read_uleb(code, pos)
            if r is None or r[1] > sec_end:
                return -5
            func_count, pos = r
            for _ in range(func_count):
                r = ref_read_uleb(code, pos)
                if r is None or r[1] > sec_end:
                    return -5
                ti, pos = r
                if ti >= type_count:
                    return -6
            if pos != sec_end:
                return -4
        elif sid == 7:
            r = ref_read_uleb(code, pos)
            if r is None or r[1] > sec_end:
                return -5
            ecnt, pos = r
            for _ in range(ecnt):
                r = ref_read_uleb(code, pos)
                if r is None or r[1] > sec_end:
                    return -5
                nlen, pos = r
                if pos + nlen > sec_end:
                    return -9
                pos += nlen
                if pos >= sec_end:
                    return -9
                kind = code[pos]
                pos += 1
                if kind > 3:
                    return -9
                r = ref_read_uleb(code, pos)
                if r is None or r[1] > sec_end:
                    return -5
                idx, pos = r
                if kind == 0 and idx >= func_count:
                    return -7
            if pos != sec_end:
                return -4
        elif sid == 10:
            if saw_code or not saw_func:
                return -3
            saw_code = True
            r = ref_read_uleb(code, pos)
            if r is None or r[1] > sec_end:
                return -5
            code_count, pos = r
            for _ in range(code_count):
                r = ref_read_uleb(code, pos)
                if r is None or r[1] > sec_end:
                    return -5
                bsz, pos = r
                bstart = pos
                if bstart + bsz > sec_end:
                    return -8
                bend = bstart + bsz
                if bsz == 0:
                    return -8
                r = ref_read_uleb(code, pos)
                if r is None or r[1] > bend:
                    return -5
                lcnt, pos = r
                total_locals = 0
                for _ in range(lcnt):
                    r = ref_read_uleb(code, pos)
                    if r is None or r[1] >= bend:
                        return -8
                    lcount, pos = r
                    vt = code[pos]
                    pos += 1
                    if vt not in (0x7F, 0x7E):
                        return -6
                    if lcount > 32 - total_locals:
                        return -8
                    total_locals += lcount
                if pos > bend:
                    return -8
                pos = bend
                if code[bend - 1] != 11:
                    return -8
            if pos != sec_end:
                return -4
        elif sid == 0:
            r = ref_read_uleb(code, pos)
            if r is None or r[1] > sec_end:
                return -5
            nlen, pos = r
            if pos + nlen > sec_end:
                return -4
            pos = sec_end
        else:
            pos = sec_end
    if not saw_func or not saw_code:
        return -3
    if func_count != code_count or func_count == 0:
        return -7
    return 0


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    if (v & 0x80000000) != 0:
        return v - 0x100000000
    return v


def _s64(v: int) -> int:
    v &= 0xFFFFFFFFFFFFFFFF
    if (v & 0x8000000000000000) != 0:
        return v - (1 << 64)
    return v


def _trunc_div(a: int, b: int) -> int:
    q = abs(a) // abs(b)
    if (a < 0) != (b < 0):
        return -q
    return q


def _skip_imm(code: bytes, pos: int, op: int) -> int | None:
    if op in (2, 3, 4):
        if pos >= len(code):
            return None
        return pos + 1
    if op in (12, 13, 16, 32, 33, 34):
        r = ref_read_uleb(code, pos)
        return None if r is None else r[1]
    if op == 65:
        r = ref_read_sleb32(code, pos)
        return None if r is None else r[1]
    if op == 66:
        r = ref_read_sleb64(code, pos)
        return None if r is None else r[1]
    return pos


def _scan_matching_end(code: bytes, body_end: int, start: int) -> int | None:
    pos = start
    depth = 1
    while pos < body_end:
        op = code[pos]
        pos += 1
        if op in (2, 3, 4):
            depth += 1
        elif op == 11:
            depth -= 1
            if depth == 0:
                return pos
        np = _skip_imm(code, pos, op)
        if np is None:
            return None
        pos = np
    return None


def _scan_find_else(code: bytes, body_end: int, start: int) -> int | None:
    pos = start
    depth = 1
    while pos < body_end:
        op = code[pos]
        pos += 1
        if op in (2, 3, 4):
            depth += 1
        elif op == 5:
            if depth == 1:
                return pos
        elif op == 11:
            depth -= 1
            if depth == 0:
                return None
        np = _skip_imm(code, pos, op)
        if np is None:
            return None
        pos = np
    return None


def _ref_locate_body(code: bytes, func_index: int) -> tuple[int, int, int]:
    pos = 8
    while pos < len(code):
        sid = code[pos]
        pos += 1
        r = ref_read_uleb(code, pos)
        if r is None:
            return -5, 0, 0
        sz, pos = r
        sec_end = pos + sz
        if sid == 10:
            r = ref_read_uleb(code, pos)
            if r is None:
                return -5, 0, 0
            cnt, pos = r
            if func_index >= cnt:
                return W_TRAP_BAD_FUNC, 0, 0
            for b in range(cnt):
                r = ref_read_uleb(code, pos)
                if r is None:
                    return -5, 0, 0
                bsz, pos = r
                if b == func_index:
                    return 0, pos, bsz
                pos += bsz
            return W_TRAP_BAD_FUNC, 0, 0
        pos = sec_end
    return W_TRAP_BAD_FUNC, 0, 0


def _do_branch(
    code: bytes,
    body_end: int,
    stack: list[int],
    ctrl: list[tuple[int, int, int]],
    depth: int,
) -> tuple[int, int]:
    if depth >= len(ctrl):
        return W_TRAP_CONTROL, 0
    target = len(ctrl) - 1 - depth
    kind, height, start = ctrl[target]
    if kind == 2:
        del stack[height:]
        del ctrl[target + 1 :]
        return 0, start
    end_pc = _scan_matching_end(code, body_end, start)
    if end_pc is None:
        return W_TRAP_CONTROL, 0
    del stack[height:]
    del ctrl[target:]
    return 0, end_pc


def ref_exec(code: bytes, func_index: int) -> tuple[int, int]:
    vrc = ref_validate(code)
    if vrc != 0:
        return vrc, 0
    lrc, body_start, body_size = _ref_locate_body(code, func_index)
    if lrc != 0:
        return lrc, 0
    body_end = body_start + body_size
    pos = body_start
    r = ref_read_uleb(code, pos)
    if r is None:
        return -5, 0
    lcnt, pos = r
    locals_: list[int] = []
    for _ in range(lcnt):
        r = ref_read_uleb(code, pos)
        if r is None or r[1] >= body_end:
            return -8, 0
        lcount, pos = r
        vt = code[pos]
        pos += 1
        if vt not in (0x7F, 0x7E):
            return -6, 0
        for _ in range(lcount):
            if len(locals_) >= 32:
                return -8, 0
            locals_.append(0)
    pc = pos
    stack: list[int] = []
    ctrl: list[tuple[int, int, int]] = []
    while pc < body_end:
        op = code[pc]
        pc += 1
        if op == 0:
            return W_TRAP_UNREACHABLE, 0
        if op == 1:
            continue
        if op in (2, 3, 4):
            if pc >= body_end:
                return W_TRAP_CONTROL, 0
            bt = code[pc]
            pc += 1
            if bt not in (0x40, 0x7F, 0x7E):
                return W_TRAP_BAD_TYPE, 0
            cond = 1
            if op == 4:
                if not stack:
                    return W_TRAP_STACK_UNDERFLOW, 0
                cond = stack.pop()
            if len(ctrl) >= 16:
                return W_TRAP_CONTROL, 0
            kind = 1 if op == 2 else (2 if op == 3 else 3)
            ctrl.append((kind, len(stack), pc))
            if op == 4 and cond == 0:
                else_pc = _scan_find_else(code, body_end, pc)
                if else_pc is not None:
                    pc = else_pc
                else:
                    end_pc = _scan_matching_end(code, body_end, pc)
                    if end_pc is None:
                        return W_TRAP_CONTROL, 0
                    ctrl.pop()
                    pc = end_pc
            continue
        if op == 5:
            if not ctrl or ctrl[-1][0] != 3:
                return W_TRAP_CONTROL, 0
            end_pc = _scan_matching_end(code, body_end, pc)
            if end_pc is None:
                return W_TRAP_CONTROL, 0
            ctrl.pop()
            pc = end_pc
            continue
        if op == 11:
            if not ctrl:
                if pc != body_end:
                    return W_TRAP_CONTROL, 0
                return 0, (stack[-1] if stack else 0)
            ctrl.pop()
            continue
        if op == 12:
            r = ref_read_uleb(code, pc)
            if r is None:
                return W_TRAP_CONTROL, 0
            depth, pc = r
            rc, pc = _do_branch(code, body_end, stack, ctrl, depth)
            if rc != 0:
                return rc, 0
            continue
        if op == 13:
            r = ref_read_uleb(code, pc)
            if r is None:
                return W_TRAP_CONTROL, 0
            depth, pc = r
            if not stack:
                return W_TRAP_STACK_UNDERFLOW, 0
            if stack.pop() != 0:
                rc, pc = _do_branch(code, body_end, stack, ctrl, depth)
                if rc != 0:
                    return rc, 0
            continue
        if op == 15:
            return 0, (stack[-1] if stack else 0)
        if op == 26:
            if not stack:
                return W_TRAP_STACK_UNDERFLOW, 0
            stack.pop()
            continue
        if op == 27:
            if len(stack) < 3:
                return W_TRAP_STACK_UNDERFLOW, 0
            cond = stack.pop()
            v2 = stack.pop()
            v1 = stack.pop()
            stack.append(v1 if cond != 0 else v2)
            continue
        if op in (32, 33, 34):
            r = ref_read_uleb(code, pc)
            if r is None:
                return W_TRAP_BAD_INDEX, 0
            li, pc = r
            if li >= len(locals_):
                return W_TRAP_BAD_INDEX, 0
            if op == 32:
                if len(stack) >= 64:
                    return W_TRAP_STACK_OVERFLOW, 0
                stack.append(locals_[li])
            elif op == 33:
                if not stack:
                    return W_TRAP_STACK_UNDERFLOW, 0
                locals_[li] = stack.pop()
            else:
                if not stack:
                    return W_TRAP_STACK_UNDERFLOW, 0
                lv = stack.pop()
                locals_[li] = lv
                stack.append(lv)
            continue
        if op == 65:
            r = ref_read_sleb32(code, pc)
            if r is None:
                return -5, 0
            v, pc = r
            if len(stack) >= 64:
                return W_TRAP_STACK_OVERFLOW, 0
            stack.append(v & 0xFFFFFFFF)
            continue
        if op == 66:
            r = ref_read_sleb64(code, pc)
            if r is None:
                return -5, 0
            v, pc = r
            if len(stack) >= 64:
                return W_TRAP_STACK_OVERFLOW, 0
            stack.append(v)
            continue
        if op == 69:
            if not stack:
                return W_TRAP_STACK_UNDERFLOW, 0
            av = stack.pop()
            stack.append(1 if (av & 0xFFFFFFFF) == 0 else 0)
            continue
        if 70 <= op <= 79:
            if len(stack) < 2:
                return W_TRAP_STACK_UNDERFLOW, 0
            bv = stack.pop()
            av = stack.pop()
            ua = av & 0xFFFFFFFF
            ub = bv & 0xFFFFFFFF
            sa = _s32(ua)
            sb = _s32(ub)
            if op == 70:
                cond = ua == ub
            elif op == 71:
                cond = ua != ub
            elif op == 72:
                cond = sa < sb
            elif op == 73:
                cond = ua < ub
            elif op == 74:
                cond = sa > sb
            elif op == 75:
                cond = ua > ub
            elif op == 76:
                cond = sa <= sb
            elif op == 77:
                cond = ua <= ub
            elif op == 78:
                cond = sa >= sb
            else:
                cond = ua >= ub
            stack.append(1 if cond else 0)
            continue
        if op == 80:
            if not stack:
                return W_TRAP_STACK_UNDERFLOW, 0
            av = stack.pop()
            stack.append(1 if av == 0 else 0)
            continue
        if 81 <= op <= 90:
            if len(stack) < 2:
                return W_TRAP_STACK_UNDERFLOW, 0
            bv = stack.pop()
            av = stack.pop()
            ua = av & 0xFFFFFFFFFFFFFFFF
            ub = bv & 0xFFFFFFFFFFFFFFFF
            sa = _s64(av)
            sb = _s64(bv)
            if op == 81:
                cond = sa == sb
            elif op == 82:
                cond = sa != sb
            elif op == 83:
                cond = sa < sb
            elif op == 84:
                cond = ua < ub
            elif op == 85:
                cond = sa > sb
            elif op == 86:
                cond = ua > ub
            elif op == 87:
                cond = sa <= sb
            elif op == 88:
                cond = ua <= ub
            elif op == 89:
                cond = sa >= sb
            else:
                cond = ua >= ub
            stack.append(1 if cond else 0)
            continue
        if 106 <= op <= 120:
            if len(stack) < 2:
                return W_TRAP_STACK_UNDERFLOW, 0
            bv = stack.pop()
            av = stack.pop()
            ua = av & 0xFFFFFFFF
            ub = bv & 0xFFFFFFFF
            sa = _s32(ua)
            sb = _s32(ub)
            if op == 106:
                res = (ua + ub) & 0xFFFFFFFF
            elif op == 107:
                res = (ua - ub) & 0xFFFFFFFF
            elif op == 108:
                res = (ua * ub) & 0xFFFFFFFF
            elif op == 109:
                if sb == 0:
                    return W_TRAP_DIV_ZERO, 0
                if sa == -0x80000000 and sb == -1:
                    return W_TRAP_INT_OVERFLOW, 0
                res = _trunc_div(sa, sb) & 0xFFFFFFFF
            elif op == 110:
                if ub == 0:
                    return W_TRAP_DIV_ZERO, 0
                res = ua // ub
            elif op == 111:
                if sb == 0:
                    return W_TRAP_DIV_ZERO, 0
                # Wheel contract: signed rem overflow traps like div_s.
                if sa == -0x80000000 and sb == -1:
                    return W_TRAP_INT_OVERFLOW, 0
                res = (sa - _trunc_div(sa, sb) * sb) & 0xFFFFFFFF
            elif op == 112:
                if ub == 0:
                    return W_TRAP_DIV_ZERO, 0
                res = ua % ub
            elif op == 113:
                res = ua & ub
            elif op == 114:
                res = ua | ub
            elif op == 115:
                res = ua ^ ub
            elif op == 116:
                res = (ua << (ub & 31)) & 0xFFFFFFFF
            elif op == 117:
                res = (sa >> (ub & 31)) & 0xFFFFFFFF
            elif op == 118:
                res = ua >> (ub & 31)
            elif op == 119:
                sh = ub & 31
                res = ua if sh == 0 else ((ua << sh) | (ua >> (32 - sh))) & 0xFFFFFFFF
            else:
                sh = ub & 31
                res = ua if sh == 0 else ((ua >> sh) | (ua << (32 - sh))) & 0xFFFFFFFF
            stack.append(res)
            continue
        if 124 <= op <= 138:
            if len(stack) < 2:
                return W_TRAP_STACK_UNDERFLOW, 0
            bv = stack.pop()
            av = stack.pop()
            sa = _s64(av)
            sb = _s64(bv)
            ua = av & 0xFFFFFFFFFFFFFFFF
            ub = bv & 0xFFFFFFFFFFFFFFFF
            if op == 124:
                res = _s64(ua + ub)
            elif op == 125:
                res = _s64(ua - ub)
            elif op == 126:
                res = _s64(ua * ub)
            elif op == 127:
                if sb == 0:
                    return W_TRAP_DIV_ZERO, 0
                if sa == -(1 << 63) and sb == -1:
                    return W_TRAP_INT_OVERFLOW, 0
                res = _trunc_div(sa, sb)
            elif op == 128:
                if ub == 0:
                    return W_TRAP_DIV_ZERO, 0
                res = _s64(ua // ub)
            elif op == 129:
                if sb == 0:
                    return W_TRAP_DIV_ZERO, 0
                # Wheel contract: signed rem overflow traps like div_s.
                if sa == -(1 << 63) and sb == -1:
                    return W_TRAP_INT_OVERFLOW, 0
                res = sa - _trunc_div(sa, sb) * sb
            elif op == 130:
                if ub == 0:
                    return W_TRAP_DIV_ZERO, 0
                res = _s64(ua % ub)
            elif op == 131:
                res = _s64(ua & ub)
            elif op == 132:
                res = _s64(ua | ub)
            elif op == 133:
                res = _s64(ua ^ ub)
            elif op == 134:
                res = _s64(ua << (ub & 63))
            elif op == 135:
                res = _s64(sa >> (ub & 63))
            elif op == 136:
                res = _s64(ua >> (ub & 63))
            elif op == 137:
                sh = ub & 63
                res = sa if sh == 0 else _s64((ua << sh) | (ua >> (64 - sh)))
            else:
                sh = ub & 63
                res = sa if sh == 0 else _s64((ua >> sh) | (ua << (64 - sh)))
            stack.append(res)
            continue
        if op == 167:
            if not stack:
                return W_TRAP_STACK_UNDERFLOW, 0
            stack.append(stack.pop() & 0xFFFFFFFF)
            continue
        if op in (172, 173):
            if not stack:
                return W_TRAP_STACK_UNDERFLOW, 0
            ev = stack.pop()
            if op == 172:
                stack.append(_s32(ev))
            else:
                stack.append(ev & 0xFFFFFFFF)
            continue
        return W_TRAP_BAD_OPCODE, 0
    return W_TRAP_CONTROL, 0


# ---------------------------------------------------------------------------
# Handcrafted adversarial corpora (valid edge cases, traps, malformed modules)
# ---------------------------------------------------------------------------


def raw_module(*sections: bytes) -> bytes:
    return b"\x00asm\x01\x00\x00\x00" + b"".join(sections)


def section_raw(sid: int, size_bytes: bytes, payload: bytes) -> bytes:
    return bytes([sid]) + size_bytes + payload


def uleb_nc(n: int) -> bytes:
    """Non-canonical two-byte ULEB128 encoding for small values."""
    return bytes([0x80 | (n & 0x7F), (n >> 7) & 0x7F])


def uleb5_nc(n: int) -> bytes:
    """Non-canonical five-byte ULEB128 encoding for small values."""
    return bytes([0x80 | (n & 0x7F), 0x80, 0x80, 0x80, (n >> 7) & 0x7F])


def section_nc(sid: int, payload: bytes) -> bytes:
    return section_raw(sid, uleb_nc(len(payload)), payload)


def section_nc5(sid: int, payload: bytes) -> bytes:
    return section_raw(sid, uleb5_nc(len(payload)), payload)


SIMPLE_BODY = bytes([0x00]) + i32c(7) + b"\x0b"
TYPE_SEC = section(1, bytes([1, 0x60, 0, 1, 0x7F]))
FUNC_SEC = section(3, bytes([1, 0]))
CODE_SEC = section(10, bytes([1, len(SIMPLE_BODY)]) + SIMPLE_BODY)
VALID_SIMPLE = raw_module(TYPE_SEC, FUNC_SEC, CODE_SEC)


def build_sections(
    *,
    body: bytes,
    groups: list[tuple[int, int]] | None = None,
    result: int = 0x7F,
    exports: list[tuple[str, int, int]] | None = None,
    extra: list[tuple[int, bytes]] | None = None,
) -> bytes:
    tp = bytearray(b"\x01\x60\x00")
    if result:
        tp += bytes([0x01, result])
    else:
        tp.append(0x00)
    secs: dict[int, bytes] = {1: section(1, bytes(tp)), 3: FUNC_SEC}
    if exports is not None:
        ep = bytearray(uleb(len(exports)))
        for name, kind, idx in exports:
            nb = name.encode()
            ep += uleb(len(nb)) + nb + bytes([kind]) + uleb(idx)
        secs[7] = section(7, bytes(ep))
    body_bytes = bytearray(uleb(len(groups or [])))
    for count, vt in (groups or []):
        body_bytes += uleb(count) + bytes([vt])
    if not body.endswith(b"\x0b"):
        raise ValueError("body must end with end opcode")
    body_bytes += body
    secs[10] = section(10, uleb(1) + uleb(len(body_bytes)) + bytes(body_bytes))
    for sid, payload in extra or []:
        secs[sid] = section(sid, payload)
    return raw_module(*(secs[k] for k in sorted(secs)))


def _loop_sum_body(n: int) -> bytes:
    return (
        i32c(0) + lset(0) + i32c(n) + lset(1) +
        b"\x02\x40\x03\x40" +
        lget(1) + b"\x45" + b"\x0d\x01" +
        lget(0) + lget(1) + b"\x6a" + lset(0) +
        lget(1) + i32c(1) + b"\x6b" + lset(1) +
        b"\x0c\x00" + b"\x0b\x0b" + lget(0) + b"\x0b"
    )


_CUSTOM_SEC = section(0, b"\x01xpayload")
_MEMORY_TABLE_MOD = build_sections(
    body=i32c(7) + b"\x0b",
    extra=[
        (4, b"\x01\x70\x00\x01"),
        (5, b"\x01\x00\x01"),
        (6, b"\x00"),
        (8, b"\x00"),
        (9, b"\x00"),
        (11, b"\x00"),
    ],
)
_CUSTOM_AROUND_MOD = raw_module(
    _CUSTOM_SEC,
    TYPE_SEC,
    _CUSTOM_SEC,
    FUNC_SEC,
    _CUSTOM_SEC,
    CODE_SEC,
    section(0, b"\x00"),
)
_NESTED_BLOCKS_MOD = build_sections(body=b"\x02\x40" * 16 + i32c(9) + b"\x0b" * 16 + b"\x0b")

ADVERSARIAL_VALID: list[tuple[str, bytes, int, int]] = [
    (
        "noncanonical_ulebs",
        raw_module(
            section_nc(1, b"\x81\x00\x60\x80\x00\x01\x7f"),
            section_nc(3, b"\x81\x00\x80\x00"),
            section_nc(10, b"\x81\x00" + uleb_nc(4) + b"\x00\x41\x07\x0b"),
        ),
        0,
        7,
    ),
    (
        "noncanonical_5byte_ulebs",
        raw_module(
            section_nc5(1, b"\x81\x80\x80\x80\x00\x60\x80\x00\x01\x7f"),
            section_nc5(3, b"\x81\x80\x80\x80\x00\x80\x80\x80\x80\x00"),
            section_nc5(
                10,
                b"\x81\x80\x80\x80\x00" + uleb5_nc(4) + b"\x00\x41\x07\x0b",
            ),
        ),
        0,
        7,
    ),
    (
        "noncanonical_i32_const_neg1",
        build_sections(body=b"\x41\xff\xff\xff\xff\x7f\x0b"),
        0,
        0xFFFFFFFF,
    ),
    ("noncanonical_i32_const_zero", build_sections(body=b"\x41\x80\x00\x0b"), 0, 0),
    (
        "noncanonical_i64_const_neg1",
        build_sections(body=b"\x42" + b"\xff" * 9 + b"\x7f\x0b", result=0x7E),
        0,
        -1,
    ),
    (
        "i64_const_min",
        build_sections(body=i64c(-9223372036854775808) + b"\x0b", result=0x7E),
        0,
        -9223372036854775808,
    ),
    (
        "i64_const_max",
        build_sections(body=i64c(9223372036854775807) + b"\x0b", result=0x7E),
        0,
        9223372036854775807,
    ),
    (
        "i32_const_min",
        build_sections(body=i32c(-2147483648) + b"\x0b"),
        0,
        0x80000000,
    ),
    (
        "i32_const_max",
        build_sections(body=i32c(2147483647) + b"\x0b"),
        0,
        0x7FFFFFFF,
    ),
    (
        "locals_32_single_group",
        build_sections(body=lget(31) + b"\x0b", groups=[(32, 0x7F)]),
        0,
        0,
    ),
    (
        "locals_32_two_groups",
        build_sections(body=lget(31) + b"\x0b", groups=[(16, 0x7F), (16, 0x7F)]),
        0,
        0,
    ),
    (
        "locals_32_mixed",
        build_sections(body=lget(31) + b"\x0b", groups=[(1, 0x7E), (31, 0x7F)]),
        0,
        0,
    ),
    (
        "nested_blocks_16",
        build_sections(body=b"\x02\x40" * 16 + i32c(9) + b"\x0b" * 16 + b"\x0b"),
        0,
        9,
    ),
    (
        "nested_ifs_16",
        build_sections(
            body=(i32c(1) + b"\x04\x40") * 16 + i32c(5) + b"\x0b" * 16 + b"\x0b"
        ),
        0,
        5,
    ),
    (
        "empty_export_name",
        build_module([([], simple(i32c(3)))], result=0x7F, exports=[("", 0, 0)]),
        0,
        3,
    ),
    ("custom_sections_around", _CUSTOM_AROUND_MOD, 0, 7),
    ("skipped_memory_table_sections", _MEMORY_TABLE_MOD, 0, 7),
    (
        "block_result_fallthrough",
        build_sections(body=b"\x02\x7f" + i32c(21) + i32c(2) + b"\x6c\x0b\x0b"),
        0,
        42,
    ),
    (
        "if_no_else_false",
        build_sections(body=i32c(0) + b"\x04\x40" + i32c(99) + b"\x0b" + i32c(7) + b"\x0b"),
        0,
        7,
    ),
    (
        "if_no_else_true",
        build_sections(body=i32c(1) + b"\x04\x40" + i32c(99) + b"\x0b\x0b"),
        0,
        99,
    ),
    (
        "br_if_taken_local",
        build_sections(
            body=i32c(11) + lset(0) + b"\x02\x40" + i32c(1) + b"\x0d\x00" +
            i32c(22) + lset(0) + b"\x0b" + lget(0) + b"\x0b",
            groups=[(1, 0x7F)],
        ),
        0,
        11,
    ),
    (
        "br_if_not_taken_local",
        build_sections(
            body=i32c(11) + lset(0) + b"\x02\x40" + i32c(0) + b"\x0d\x00" +
            i32c(22) + lset(0) + b"\x0b" + lget(0) + b"\x0b",
            groups=[(1, 0x7F)],
        ),
        0,
        22,
    ),
    (
        "return_early",
        build_sections(body=i32c(11) + b"\x0f" + i32c(22) + b"\x0b"),
        0,
        11,
    ),
    (
        "loop_zero",
        build_sections(body=_loop_sum_body(0), groups=[(2, 0x7F)]),
        0,
        0,
    ),
    (
        "loop_sum_5",
        build_sections(body=_loop_sum_body(5), groups=[(2, 0x7F)]),
        0,
        15,
    ),
    ("stack_depth_64", build_sections(body=i32c(1) * 64 + b"\x0b"), 0, 1),
    (
        "i64_wrap_neg1",
        build_sections(body=i64c(-1) + b"\xa7\x0b"),
        0,
        0xFFFFFFFF,
    ),
    (
        "i32_extend_s_neg1",
        build_sections(body=i32c(-1) + b"\xac\x0b", result=0x7E),
        0,
        -1,
    ),
    (
        "i32_extend_u_neg1",
        build_sections(body=i32c(-1) + b"\xad\x0b", result=0x7E),
        0,
        0xFFFFFFFF,
    ),
    (
        "i64_eqz_neg1",
        build_sections(body=i64c(-1) + b"\x50\x0b", result=0x7E),
        0,
        0,
    ),
    (
        "i64_eqz_zero",
        build_sections(body=i64c(0) + b"\x50\x0b", result=0x7E),
        0,
        1,
    ),
    (
        "i32_shl_mask32",
        build_sections(body=i32c(1) + i32c(32) + b"\x74\x0b"),
        0,
        1,
    ),
    (
        "i32_shl_mask33",
        build_sections(body=i32c(1) + i32c(33) + b"\x74\x0b"),
        0,
        2,
    ),
    (
        "i32_rotl_zero",
        build_sections(body=i32c(0x12345678) + i32c(0) + b"\x77\x0b"),
        0,
        0x12345678,
    ),
    (
        "i64_rotr_zero",
        build_sections(body=i64c(0x123456789ABCDEF0) + i64c(0) + b"\x8a\x0b", result=0x7E),
        0,
        0x123456789ABCDEF0,
    ),
    (
        "i32_div_u_high",
        build_sections(body=i32c(-1) + i32c(2) + b"\x6e\x0b"),
        0,
        0x7FFFFFFF,
    ),
    (
        "i64_div_u_high",
        build_sections(body=i64c(-1) + i64c(2) + b"\x80\x0b", result=0x7E),
        0,
        0x7FFFFFFFFFFFFFFF,
    ),
    (
        "select_i64",
        build_sections(body=i64c(5) + i64c(6) + i32c(0) + b"\x1b\x0b", result=0x7E),
        0,
        6,
    ),
    (
        "block_br_depth_1",
        build_sections(
            body=i32c(33) + lset(0) + b"\x02\x40\x02\x40" + b"\x0c\x01" +
            i32c(99) + lset(0) + b"\x0b" + i32c(88) + lset(0) + b"\x0b" +
            lget(0) + b"\x0b",
            groups=[(1, 0x7F)],
        ),
        0,
        33,
    ),
    (
        "type_multi_result_accepted",
        raw_module(
            section(1, bytes([1, 0x60, 0, 2, 0x7F, 0x7F])),
            FUNC_SEC,
            section(10, bytes([1, len(SIMPLE_BODY)]) + SIMPLE_BODY),
        ),
        0,
        7,
    ),
    (
        "multi_func_export",
        build_module(
            [([], simple(i32c(7))), ([], simple(i32c(42)))],
            result=0x7F,
            exports=[("a", 0, 0), ("b", 0, 1)],
        ),
        1,
        42,
    ),
    (
        "noncanonical_func_type_index",
        raw_module(
            TYPE_SEC,
            section(3, b"\x01\x80\x00"),
            CODE_SEC,
        ),
        0,
        7,
    ),
    (
        "memory_limits_huge_skipped",
        build_sections(
            body=i32c(5) + b"\x0b",
            extra=[(5, b"\x01\x01" + uleb(0xFFFFFFFF) + uleb(0xFFFFFFFF))],
        ),
        0,
        5,
    ),
    (
        "memory_data_oob_skipped",
        build_sections(
            body=i32c(5) + b"\x0b",
            extra=[
                (5, b"\x01\x00\x00"),
                (
                    11,
                    bytes([1, 0x00, 0x41, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x05,
                           1, 2, 3, 4, 5]),
                ),
            ],
        ),
        0,
        5,
    ),
    (
        "table_elem_oob_skipped",
        build_sections(
            body=i32c(5) + b"\x0b",
            extra=[
                (4, b"\x01\x70\x00\x00"),
                (9, bytes([1, 0x00, 0x41, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x00])),
            ],
        ),
        0,
        5,
    ),
]

ADVERSARIAL_TRAPS: list[tuple[str, bytes, int, int]] = [
    (
        "nested_block_17",
        build_sections(body=b"\x02\x40" * 17 + i32c(1) + b"\x0b" * 17 + b"\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "nested_block_100",
        build_sections(body=b"\x02\x40" * 100 + i32c(1) + b"\x0b" * 100 + b"\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "nested_if_17",
        build_sections(
            body=(i32c(1) + b"\x04\x40") * 17 + i32c(1) + b"\x0b" * 17 + b"\x0b"
        ),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "stack_overflow_65_i32",
        build_sections(body=i32c(1) * 65 + b"\x0b"),
        0,
        W_TRAP_STACK_OVERFLOW,
    ),
    (
        "stack_overflow_65_i64",
        build_sections(body=i64c(1) * 65 + b"\x0b", result=0x7E),
        0,
        W_TRAP_STACK_OVERFLOW,
    ),
    (
        "stack_overflow_local_get",
        build_sections(body=i32c(1) * 64 + lget(0) + b"\x0b", groups=[(1, 0x7F)]),
        0,
        W_TRAP_STACK_OVERFLOW,
    ),
    (
        "stack_underflow_select",
        build_sections(body=i32c(1) + i32c(2) + b"\x1b\x0b"),
        0,
        W_TRAP_STACK_UNDERFLOW,
    ),
    (
        "stack_underflow_br_if",
        build_sections(body=b"\x0d\x00\x0b"),
        0,
        W_TRAP_STACK_UNDERFLOW,
    ),
    (
        "stack_underflow_tee",
        build_sections(body=ltee(0) + b"\x0b", groups=[(1, 0x7F)]),
        0,
        W_TRAP_STACK_UNDERFLOW,
    ),
    (
        "stack_underflow_i64_eqz",
        build_sections(body=b"\x50\x0b", result=0x7E),
        0,
        W_TRAP_STACK_UNDERFLOW,
    ),
    (
        "bad_local_tee",
        build_sections(body=i32c(1) + ltee(5) + b"\x0b", groups=[(1, 0x7F)]),
        0,
        W_TRAP_BAD_INDEX,
    ),
    (
        "bad_local_set",
        build_sections(body=lset(0) + b"\x0b"),
        0,
        W_TRAP_BAD_INDEX,
    ),
    (
        "bad_local_leb_overlong",
        build_sections(body=b"\x20" + b"\x80" * 5 + b"\x0b"),
        0,
        W_TRAP_BAD_INDEX,
    ),
    (
        "br_depth_huge",
        build_sections(body=b"\x0c\xff\xff\xff\xff\x0f\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "br_depth_leb_bad",
        build_sections(body=b"\x0c" + b"\x80" * 5 + b"\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "br_if_depth_huge",
        build_sections(body=i32c(1) + b"\x0d\xff\xff\xff\xff\x0f\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "bad_blocktype_if",
        build_sections(body=i32c(1) + b"\x04\x55\x0b\x0b"),
        0,
        W_TRAP_BAD_TYPE,
    ),
    (
        "bad_blocktype_loop",
        build_sections(body=b"\x03\x55\x0b\x0b"),
        0,
        W_TRAP_BAD_TYPE,
    ),
    (
        "if_cond_underflow",
        build_sections(body=b"\x04\x40\x0b\x0b"),
        0,
        W_TRAP_STACK_UNDERFLOW,
    ),
    (
        "else_without_if",
        build_sections(body=b"\x05\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "else_in_block",
        build_sections(body=b"\x02\x40\x05\x0b\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "end_early_extra",
        build_sections(body=i32c(1) + b"\x0b" + i32c(2) + b"\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "unreachable_in_block",
        build_sections(body=b"\x02\x40\x00\x0b\x0b"),
        0,
        W_TRAP_UNREACHABLE,
    ),
    (
        "bad_opcode_fc_prefix",
        build_sections(body=b"\xfc\x00\x0b"),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_memory_load",
        build_sections(
            body=i32c(0) + b"\x28\x02\xff\xff\xff\xff\x0f\x0b",
            extra=[(5, b"\x01\x00\x01")],
        ),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_memory_store",
        build_sections(
            body=i32c(0) + i32c(1) + b"\x36\x02\x00\x0b",
            extra=[(5, b"\x01\x00\x01")],
        ),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_memory_size",
        build_sections(body=b"\x3f\x00\x0b", extra=[(5, b"\x01\x00\x01")]),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_memory_grow",
        build_sections(body=b"\x40\x00\x0b", extra=[(5, b"\x01\x00\x01")]),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_table_get",
        build_sections(body=i32c(0) + b"\x25\x00\x0b", extra=[(4, b"\x01\x70\x00\x01")]),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_table_set",
        build_sections(
            body=i32c(0) + i32c(0) + b"\x26\x00\x0b",
            extra=[(4, b"\x01\x70\x00\x01")],
        ),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_call",
        build_sections(body=b"\x10\x00\x0b"),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_call_indirect",
        build_sections(body=i32c(0) + b"\x11\x00\x00\x0b"),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_global_get",
        build_sections(body=b"\x23\x00\x0b"),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_br_table",
        build_sections(body=i32c(0) + b"\x0e\x01\x00\x00\x0b"),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_f32_const",
        build_sections(body=b"\x43\x00\x00\x00\x00\x0b"),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "bad_opcode_ref_null",
        build_sections(body=b"\xd0\x70\x0b"),
        0,
        W_TRAP_BAD_OPCODE,
    ),
    (
        "i32_const_leb_bad_high",
        build_sections(body=b"\x41\x80\x80\x80\x80\x10\x0b"),
        0,
        -5,
    ),
    (
        "i32_const_leb_6bytes",
        build_sections(body=b"\x41" + b"\x80" * 6 + b"\x0b"),
        0,
        -5,
    ),
    (
        "i64_const_leb_bad_last",
        build_sections(body=b"\x42" + b"\x80" * 9 + b"\x02\x0b", result=0x7E),
        0,
        -5,
    ),
    (
        "i64_const_leb_11bytes",
        build_sections(body=b"\x42" + b"\x80" * 10 + b"\x0b", result=0x7E),
        0,
        -5,
    ),
    (
        "i32_const_eats_end",
        build_sections(body=b"\x41\x0b"),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "i64_const_eats_end",
        build_sections(body=b"\x42\x0b", result=0x7E),
        0,
        W_TRAP_CONTROL,
    ),
    (
        "div_zero_i32_u",
        build_sections(body=i32c(7) + i32c(0) + b"\x6e\x0b"),
        0,
        W_TRAP_DIV_ZERO,
    ),
    (
        "rem_zero_i32_u",
        build_sections(body=i32c(7) + i32c(0) + b"\x70\x0b"),
        0,
        W_TRAP_DIV_ZERO,
    ),
    (
        "rem_zero_i32_s",
        build_sections(body=i32c(7) + i32c(0) + b"\x6f\x0b"),
        0,
        W_TRAP_DIV_ZERO,
    ),
    (
        "div_zero_i64_u",
        build_sections(body=i64c(7) + i64c(0) + b"\x80\x0b", result=0x7E),
        0,
        W_TRAP_DIV_ZERO,
    ),
    (
        "rem_zero_i64_s",
        build_sections(body=i64c(7) + i64c(0) + b"\x81\x0b", result=0x7E),
        0,
        W_TRAP_DIV_ZERO,
    ),
    (
        "rem_zero_i64_u",
        build_sections(body=i64c(7) + i64c(0) + b"\x82\x0b", result=0x7E),
        0,
        W_TRAP_DIV_ZERO,
    ),
    (
        "overflow_i32_rem_s",
        build_sections(body=i32c(-2147483648) + i32c(-1) + b"\x6f\x0b"),
        0,
        W_TRAP_INT_OVERFLOW,
    ),
    (
        "overflow_i64_rem_s",
        build_sections(
            body=i64c(-9223372036854775808) + i64c(-1) + b"\x81\x0b",
            result=0x7E,
        ),
        0,
        W_TRAP_INT_OVERFLOW,
    ),
    (
        "bad_func_index_eq_count",
        build_module([([], simple(i32c(1))), ([], simple(i32c(2)))], result=0x7F),
        2,
        W_TRAP_BAD_FUNC,
    ),
    (
        "bad_func_index_huge",
        build_module([([], simple(i32c(1)))], result=0x7F),
        0xFFFFFFFF,
        W_TRAP_BAD_FUNC,
    ),
]

ADVERSARIAL_MALFORMED: list[tuple[str, bytes]] = [
    # Invalid magic / version / short headers
    ("header_empty", b""),
    ("header_one", b"\x00"),
    ("header_seven", b"\x00asm\x01\x00\x00"),
    ("magic_byte0", b"\x01asm\x01\x00\x00\x00"),
    ("magic_byte1", b"\x00bsm\x01\x00\x00\x00"),
    ("magic_byte2", b"\x00aXm\x01\x00\x00\x00"),
    ("magic_byte3", b"\x00asn\x01\x00\x00\x00"),
    ("version_zero", b"\x00asm\x00\x00\x00\x00"),
    ("version_major2", b"\x00asm\x02\x00\x00\x00"),
    ("version_minor1", b"\x00asm\x01\x01\x00\x00"),
    ("version_patch1", b"\x00asm\x01\x00\x01\x00"),
    ("version_last1", b"\x00asm\x01\x00\x00\x01"),
    # Malformed section ids / lengths / LEB128
    ("section_id_12", raw_module(bytes([12, 0]), TYPE_SEC, FUNC_SEC, CODE_SEC)),
    ("section_id_255", raw_module(bytes([255, 0]), TYPE_SEC, FUNC_SEC, CODE_SEC)),
    ("section_size_huge", raw_module(bytes([1]) + uleb(0xFFFFFFFF) + b"\x00")),
    ("section_size_5byte_high", raw_module(bytes([1]) + b"\x80\x80\x80\x80\x10")),
    ("section_size_6byte", raw_module(bytes([1]) + b"\x80" * 6)),
    ("section_size_one_past_end", raw_module(TYPE_SEC, bytes([3, 2, 1]))),
    ("section_type_zero_size", raw_module(section(1, b""), FUNC_SEC, CODE_SEC)),
    ("type_count_zero_trailing", raw_module(section(1, b"\x00\x00"), FUNC_SEC, CODE_SEC)),
    ("type_count_huge", raw_module(section(1, uleb(0xFFFFFFFF)), FUNC_SEC, CODE_SEC)),
    ("type_missing_form", raw_module(section(1, bytes([1, 0x61, 0, 0])), FUNC_SEC, CODE_SEC)),
    (
        "type_params_count_huge",
        raw_module(section(1, bytes([1, 0x60]) + uleb(0xFFFFFFFF) + b"\x7f"), FUNC_SEC, CODE_SEC),
    ),
    (
        "type_param_bad_valtype",
        raw_module(section(1, bytes([1, 0x60, 1, 0x7B, 0])), FUNC_SEC, CODE_SEC),
    ),
    (
        "type_result_bad_valtype",
        raw_module(section(1, bytes([1, 0x60, 0, 1, 0x7A])), FUNC_SEC, CODE_SEC),
    ),
    (
        "type_truncated_results",
        raw_module(section(1, bytes([1, 0x60, 0, 2, 0x7F])), FUNC_SEC, CODE_SEC),
    ),
    (
        "type_trailing_byte",
        raw_module(section(1, bytes([1, 0x60, 0, 0, 0x00])), FUNC_SEC, CODE_SEC),
    ),
    ("func_before_type", raw_module(FUNC_SEC, TYPE_SEC, CODE_SEC)),
    ("dup_type_section", raw_module(TYPE_SEC, TYPE_SEC, FUNC_SEC, CODE_SEC)),
    ("dup_func_section", raw_module(TYPE_SEC, FUNC_SEC, FUNC_SEC, CODE_SEC)),
    ("dup_code_section", raw_module(TYPE_SEC, FUNC_SEC, CODE_SEC, CODE_SEC)),
    ("code_before_func", raw_module(TYPE_SEC, CODE_SEC, FUNC_SEC)),
    ("code_before_type", raw_module(CODE_SEC, TYPE_SEC, FUNC_SEC)),
    ("type_after_code", raw_module(TYPE_SEC, FUNC_SEC, CODE_SEC, section(1, b"\x00"))),
    ("missing_type_section", raw_module(FUNC_SEC, CODE_SEC)),
    ("missing_func_section", raw_module(TYPE_SEC, CODE_SEC)),
    ("missing_code_section", raw_module(TYPE_SEC, FUNC_SEC)),
    ("only_type_section", raw_module(TYPE_SEC)),
    ("func_section_empty_payload", raw_module(TYPE_SEC, section(3, b""), CODE_SEC)),
    ("func_section_trailing", raw_module(TYPE_SEC, section(3, bytes([1, 0, 0])), CODE_SEC)),
    ("func_type_oob_two", raw_module(TYPE_SEC, section(3, bytes([1, 1])), CODE_SEC)),
    ("func_count_huge", raw_module(TYPE_SEC, section(3, uleb(0xFFFFFFFF)), CODE_SEC)),
    (
        "func_count_mismatch_more",
        raw_module(TYPE_SEC, section(3, bytes([2, 0, 0])), CODE_SEC),
    ),
    (
        "func_count_mismatch_less",
        raw_module(
            TYPE_SEC,
            FUNC_SEC,
            section(
                10,
                bytes([2, len(SIMPLE_BODY)])
                + SIMPLE_BODY
                + bytes([len(SIMPLE_BODY)])
                + SIMPLE_BODY,
            ),
        ),
    ),
    ("func_count_zero", raw_module(TYPE_SEC, section(3, b"\x00"), section(10, b"\x00"))),
    (
        "export_name_len_oob",
        raw_module(TYPE_SEC, FUNC_SEC, section(7, bytes([1, 5, 0x61, 0x62])), CODE_SEC),
    ),
    (
        "export_kind_bad",
        raw_module(TYPE_SEC, FUNC_SEC, section(7, bytes([1, 1, 0x61, 4, 0])), CODE_SEC),
    ),
    (
        "export_truncated_after_kind",
        raw_module(TYPE_SEC, FUNC_SEC, section(7, bytes([1, 1, 0x61, 0])), CODE_SEC),
    ),
    (
        "export_count_zero_trailing",
        raw_module(TYPE_SEC, FUNC_SEC, section(7, b"\x00\x00"), CODE_SEC),
    ),
    (
        "export_idx_oob",
        raw_module(TYPE_SEC, FUNC_SEC, section(7, bytes([1, 1, 0x61, 0, 1])), CODE_SEC),
    ),
    (
        "export_name_len_leb_bad",
        raw_module(TYPE_SEC, FUNC_SEC, section(7, bytes([1]) + b"\x80" * 5 + b"\x61"), CODE_SEC),
    ),
    (
        "export_count_huge",
        raw_module(TYPE_SEC, FUNC_SEC, section(7, uleb(0xFFFFFFFF)), CODE_SEC),
    ),
    ("code_body_size_zero", raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 0])))),
    (
        "code_body_size_huge",
        raw_module(
            TYPE_SEC, FUNC_SEC, section(10, bytes([1]) + uleb(0xFFFFFFFF) + SIMPLE_BODY)
        ),
    ),
    (
        "code_body_size_leb_bad",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1]) + b"\x80" * 5)),
    ),
    (
        "code_body_truncated",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 3, 0, 0x41]))),
    ),
    (
        "code_missing_end",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 3, 0, 0x41, 0x01]))),
    ),
    (
        "code_locals_valtype_bad",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 4, 1, 1, 0x7B, 0x0B]))),
    ),
    (
        "code_locals_count_leb_bad",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 6]) + b"\x80" * 5 + b"\x0b")),
    ),
    (
        "code_locals_group_count_huge",
        raw_module(
            TYPE_SEC,
            FUNC_SEC,
            section(10, bytes([1, 8]) + uleb(0xFFFFFFFF) + b"\x7f\x7f\x0b"),
        ),
    ),
    (
        "code_locals_pos_past_end",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 3, 1, 0x81, 0x00]))),
    ),
    (
        "code_locals_33",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 4, 1, 33, 0x7F, 0x0B]))),
    ),
    (
        "code_locals_groups_overflow",
        raw_module(
            TYPE_SEC,
            FUNC_SEC,
            section(10, bytes([1, 6, 2, 32, 0x7F, 1, 0x7F, 0x0B])),
        ),
    ),
    ("code_count_huge", raw_module(TYPE_SEC, FUNC_SEC, section(10, uleb(0xFFFFFFFF)))),
    (
        "code_locals_count_leb_huge",
        raw_module(
            TYPE_SEC,
            FUNC_SEC,
            section(10, bytes([1, 8]) + uleb(0xFFFFFFFF) + b"\x7f\x7f\x0b"),
        ),
    ),
    (
        "custom_name_len_oob",
        raw_module(section(0, bytes([5, 0x61])), TYPE_SEC, FUNC_SEC, CODE_SEC),
    ),
    ("custom_name_leb_bad", raw_module(section(0, b"\x80" * 5), TYPE_SEC, FUNC_SEC, CODE_SEC)),
    ("custom_section_empty", raw_module(section(0, b""), TYPE_SEC, FUNC_SEC, CODE_SEC)),
    (
        "body_last_byte_not_end",
        raw_module(TYPE_SEC, FUNC_SEC, section(10, bytes([1, 2, 0, 0x01]))),
    ),
]

TRUNCATION_MODULES: list[tuple[str, bytes]] = [
    ("trunc_simple", VALID_SIMPLE),
    (
        "trunc_arith",
        build_sections(body=i32c(10) + i32c(3) + b"\x6a" + i32c(4) + b"\x6c" + b"\x0b"),
    ),
    (
        "trunc_export",
        build_module([([], simple(i32c(3)))], result=0x7F, exports=[("main", 0, 0)]),
    ),
    (
        "trunc_multi_func",
        build_module([([], simple(i32c(1))), ([], simple(i32c(42)))], result=0x7F),
    ),
    (
        "trunc_loop",
        build_sections(body=_loop_sum_body(3), groups=[(2, 0x7F)]),
    ),
    ("trunc_memory_table", _MEMORY_TABLE_MOD),
    ("trunc_custom", _CUSTOM_AROUND_MOD),
    ("trunc_nested_blocks", _NESTED_BLOCKS_MOD),
]

TRAP_RECOVERY_DIV0_MOD = build_sections(body=i32c(7) + i32c(0) + b"\x6d\x0b")
TRAP_RECOVERY_OVERFLOW_MOD = build_sections(
    body=i32c(-2147483648) + i32c(-1) + b"\x6d\x0b"
)
TRAP_RECOVERY_UNREACH_MOD = build_sections(body=b"\x00\x0b")
TRAP_RECOVERY_OK_MOD = build_sections(body=i32c(7) + b"\x0b")
TRAP_RECOVERY_ALT_MOD = build_module(
    [([], simple(i32c(7))), ([], simple(i32c(42)))], result=0x7F
)

# ---------------------------------------------------------------------------
# Fixed-seed generated differential corpora
# ---------------------------------------------------------------------------

I32_CONST_POOL = [0, 1, -1, 2, 7, 0x7FFFFFFF, -0x80000000, 0x12345678, -2, 0x55555555]
I64_CONST_POOL = [
    0,
    1,
    -1,
    2,
    0x7FFFFFFFFFFFFFFF,
    -0x8000000000000000,
    0x123456789ABCDEF0,
    -2,
    0x5555555555555555,
]
I32_BIN_POOL = [
    0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70, 0x71,
    0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
]
I32_CMP_POOL = [0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F]
I64_BIN_POOL = [
    0x7C, 0x7D, 0x7E, 0x7F, 0x80, 0x81, 0x82, 0x83,
    0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A,
]
I64_CMP_POOL = [0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A]
MUTATE_BYTES = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x0B, 0x0C, 0x0D, 0x10,
    0x40, 0x41, 0x60, 0x7E, 0x7F, 0x80, 0xFF,
]


def gen_expr(prng: WasmPrng, width: int, depth: int) -> bytes:
    """Generate a type-correct straight-line expression ending on the stack."""
    r = prng.below(100)
    if depth <= 0 or r < 32:
        if width == 0x7F:
            return i32c(I32_CONST_POOL[prng.below(len(I32_CONST_POOL))])
        return i64c(I64_CONST_POOL[prng.below(len(I64_CONST_POOL))])
    if r < 64:
        pool = I32_BIN_POOL if width == 0x7F else I64_BIN_POOL
        op = pool[prng.below(len(pool))]
        return gen_expr(prng, width, depth - 1) + gen_expr(prng, width, depth - 1) + bytes([op])
    if r < 78 and width == 0x7F:
        op = I32_CMP_POOL[prng.below(len(I32_CMP_POOL))]
        return gen_expr(prng, 0x7F, depth - 1) + gen_expr(prng, 0x7F, depth - 1) + bytes([op])
    if r < 90:
        cond = gen_expr(prng, 0x7F, depth - 1)
        a = gen_expr(prng, width, depth - 1)
        b = gen_expr(prng, width, depth - 1)
        return cond + a + b + b"\x1b"
    if width == 0x7F:
        return gen_expr(prng, 0x7E, depth - 1) + b"\xa7"
    a = gen_expr(prng, 0x7F, depth - 1)
    if prng.below(2) == 0:
        return a + b"\xac"
    return a + b"\xad"


def build_diff_exec_cases() -> list[tuple[str, bytes, int, int, int]]:
    prng = WasmPrng(0x160A5EED)
    cases: list[tuple[str, bytes, int, int, int]] = []
    for idx in range(120):
        width = 0x7F if prng.below(2) == 0 else 0x7E
        depth = 1 + prng.below(3)
        mod = build_sections(body=gen_expr(prng, width, depth) + b"\x0b", result=width)
        rc, res = ref_exec(mod, 0)
        cases.append((f"expr-{idx}", mod, 0, rc, res))
    for idx in range(40):
        width = 0x7F if prng.below(2) == 0 else 0x7E
        cond = gen_expr(prng, 0x7F, 2)
        then_e = gen_expr(prng, width, 2)
        else_e = gen_expr(prng, width, 2)
        body = cond + b"\x04" + bytes([width]) + then_e + b"\x05" + else_e + b"\x0b\x0b"
        mod = build_sections(body=body, result=width)
        rc, res = ref_exec(mod, 0)
        cases.append((f"if-{idx}", mod, 0, rc, res))
    for idx in range(30):
        a_val = prng.below(1000) - 500
        b_val = prng.below(1000) - 500
        cond = gen_expr(prng, 0x7F, 2)
        body = (
            i32c(a_val) + lset(0) + b"\x02\x40" + cond + b"\x0d\x00" +
            i32c(b_val) + lset(0) + b"\x0b" + lget(0) + b"\x0b"
        )
        mod = build_sections(body=body, groups=[(1, 0x7F)], result=0x7F)
        rc, res = ref_exec(mod, 0)
        cases.append((f"blk-{idx}", mod, 0, rc, res))
    for idx in range(20):
        n = prng.below(16)
        mod = build_sections(body=_loop_sum_body(n), groups=[(2, 0x7F)], result=0x7F)
        rc, res = ref_exec(mod, 0)
        cases.append((f"loop-{idx}", mod, 0, rc, res))
    return cases


def _mutate(prng: WasmPrng, base: bytes, kind: int) -> bytes:
    buf = bytearray(base)
    if kind == 0:
        for _ in range(1 + prng.below(3)):
            if not buf:
                break
            buf[prng.below(len(buf))] = MUTATE_BYTES[prng.below(len(MUTATE_BYTES))]
    elif kind == 1:
        buf = buf[: prng.below(len(buf) + 1)]
    elif kind == 2:
        buf.insert(prng.below(len(buf) + 1), MUTATE_BYTES[prng.below(len(MUTATE_BYTES))])
    elif kind == 3:
        if buf:
            del buf[prng.below(len(buf))]
    elif kind == 4:
        if buf:
            buf[prng.below(len(buf))] = 0x80 if prng.below(2) == 0 else 0xFF
    else:
        for _ in range(prng.below(5)):
            buf.append(MUTATE_BYTES[prng.below(len(MUTATE_BYTES))])
    return bytes(buf)


def build_diff_validate_cases() -> list[tuple[str, bytes, bool]]:
    cases: list[tuple[str, bytes, bool]] = []
    for name, mod, _, _ in VALID_CASES:
        cases.append((f"valid-{name}", mod, True))
    for name, mod, _, _ in TRAP_CASES:
        cases.append((f"trap-{name}", mod, True))
    for name, mod, _, _ in ADVERSARIAL_VALID:
        cases.append((f"adv-valid-{name}", mod, True))
    for name, mod, _, _ in ADVERSARIAL_TRAPS:
        cases.append((f"adv-trap-{name}", mod, True))
    for name, mod in MALFORMED:
        cases.append((f"malformed-{name}", mod, False))
    for name, mod in ADVERSARIAL_MALFORMED:
        cases.append((f"adv-malformed-{name}", mod, False))
    seeds = [
        VALID_SIMPLE,
        TRUNCATION_MODULES[1][1],
        TRUNCATION_MODULES[2][1],
        TRUNCATION_MODULES[4][1],
        _MEMORY_TABLE_MOD,
        _CUSTOM_AROUND_MOD,
    ]
    for idx, (_, seed) in enumerate(TRUNCATION_MODULES):
        for val in (0x00, 0x7F, 0x80, 0xFF):
            buf = bytearray(seed)
            if len(buf) > 9:
                buf[9] = val
            cases.append((f"sizecorrupt-{idx}-{val}", bytes(buf), ref_validate(bytes(buf)) == 0))
    prng = WasmPrng(0x160BEEF)
    for idx in range(200):
        base = seeds[prng.below(len(seeds))]
        mutated = _mutate(prng, base, prng.below(6))
        cases.append((f"mut-{idx}", mutated, ref_validate(mutated) == 0))
    return cases


HOST_TEMPLATE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_wasm_interp_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static const int64_t WASM_SENTINEL = 0x5A5A5A5A5A5A5A5ALL;

static void check_exec_case(const char *label, const uint8_t *mod, size_t len,
                            uint32_t fidx, int64_t expect_rc, int64_t expect_result) {
    int64_t r = WASM_SENTINEL;
    int64_t rc = wasm_exec(mod, len, fidx, &r);
    if (rc != expect_rc) {
        fprintf(stderr, "EXEC RC [%s]: got %lld want %lld\n",
                label, (long long)rc, (long long)expect_rc);
        abort();
    }
    if (expect_rc == 0) {
        if (r != expect_result) {
            fprintf(stderr, "EXEC RESULT [%s]: got %lld want %lld\n",
                    label, (long long)r, (long long)expect_result);
            abort();
        }
    } else if (r != WASM_SENTINEL) {
        fprintf(stderr, "EXEC OUT_RESULT TOUCHED [%s]\n", label);
        abort();
    }
}

static void check_reject_case(const char *label, const uint8_t *mod, size_t len) {
    int64_t v = wasm_validate(mod, len);
    if (v == 0) {
        fprintf(stderr, "REJECT ACCEPTED [%s]\n", label);
        abort();
    }
    int64_t r = WASM_SENTINEL;
    int64_t e = wasm_exec(mod, len, 0u, &r);
    if (e != v) {
        fprintf(stderr, "REJECT EXEC RC [%s]: e=%lld v=%lld\n",
                label, (long long)e, (long long)v);
        abort();
    }
    if (r != WASM_SENTINEL) {
        fprintf(stderr, "REJECT OUT_RESULT TOUCHED [%s]\n", label);
        abort();
    }
}

static void sweep_truncations(const char *name, const uint8_t *mod, size_t len,
                              const uint8_t *expect_ok) {
    if (wasm_validate(mod, len) != 0) {
        fprintf(stderr, "TRUNC FULL REJECTED [%s]\n", name);
        abort();
    }
    for (size_t cut = 0; cut < len; cut++) {
        int64_t v = wasm_validate(mod, cut);
        if ((v == 0) != (expect_ok[cut] != 0)) {
            fprintf(stderr, "TRUNC VALIDATE [%s] cut=%zu v=%lld expect=%u\n",
                    name, cut, (long long)v, (unsigned)expect_ok[cut]);
            abort();
        }
        if (v != 0) {
            int64_t r = WASM_SENTINEL;
            int64_t e = wasm_exec(mod, cut, 0u, &r);
            if (e != v || r != WASM_SENTINEL) {
                fprintf(stderr, "TRUNC EXEC [%s] cut=%zu e=%lld v=%lld\n",
                        name, cut, (long long)e, (long long)v);
                abort();
            }
        }
    }
}

static void run_trap_recovery(const uint8_t *trap_div, size_t len_div,
                              const uint8_t *trap_ovf, size_t len_ovf,
                              const uint8_t *trap_unreach, size_t len_unreach,
                              const uint8_t *ok_mod, size_t ok_len,
                              const uint8_t *alt_mod, size_t alt_len) {
    for (int i = 0; i < 8; i++) {
        int64_t r = WASM_SENTINEL;
        assert(wasm_exec(trap_div, len_div, 0u, &r) == -22);
        assert(r == WASM_SENTINEL);
        r = WASM_SENTINEL;
        assert(wasm_exec(ok_mod, ok_len, 0u, &r) == 0);
        assert(r == 7);
        r = WASM_SENTINEL;
        assert(wasm_exec(trap_ovf, len_ovf, 0u, &r) == -23);
        assert(r == WASM_SENTINEL);
        r = WASM_SENTINEL;
        assert(wasm_exec(alt_mod, alt_len, 1u, &r) == 0);
        assert(r == 42);
        r = WASM_SENTINEL;
        assert(wasm_exec(trap_unreach, len_unreach, 0u, &r) == -27);
        assert(r == WASM_SENTINEL);
        r = WASM_SENTINEL;
        assert(wasm_exec(alt_mod, alt_len, 0u, &r) == 0);
        assert(r == 7);
        r = WASM_SENTINEL;
        assert(wasm_exec(trap_div, len_div, 0u, &r) == -22);
        assert(r == WASM_SENTINEL);
        assert(wasm_validate(ok_mod, ok_len) == 0);
        assert(wasm_validate(trap_div, len_div) == 0);
        assert(wasm_validate(trap_ovf, len_ovf) == 0);
        assert(wasm_validate(trap_unreach, len_unreach) == 0);
    }
}

typedef struct {
    const char *label;
    uint32_t offset;
    uint32_t len;
    int32_t expect_ok;
} WasmValidateCase;

typedef struct {
    const char *label;
    uint32_t offset;
    uint32_t len;
    uint32_t fidx;
    int64_t expect_rc;
    int64_t expect_result;
} WasmExecCase;

__ADVERSARIAL_DATA__

static void run_diff_validate(void) {
    size_t ncases = sizeof(DIFF_VALIDATE_CASES) / sizeof(DIFF_VALIDATE_CASES[0]);
    for (size_t i = 0; i < ncases; i++) {
        const WasmValidateCase *c = &DIFF_VALIDATE_CASES[i];
        const uint8_t *mod = DIFF_VALIDATE_DATA + c->offset;
        int64_t v = wasm_validate(mod, c->len);
        if ((v == 0) != (c->expect_ok != 0)) {
            fprintf(stderr, "DIFF-VALIDATE [%s]: rc=%lld expect_ok=%d\n",
                    c->label, (long long)v, (int)c->expect_ok);
            abort();
        }
        if (v != 0) {
            int64_t r = WASM_SENTINEL;
            int64_t e = wasm_exec(mod, c->len, 0u, &r);
            if (e != v || r != WASM_SENTINEL) {
                fprintf(stderr, "DIFF-VALIDATE-EXEC [%s]: e=%lld v=%lld\n",
                        c->label, (long long)e, (long long)v);
                abort();
            }
        }
    }
}

static void run_diff_exec(void) {
    size_t ncases = sizeof(DIFF_EXEC_CASES) / sizeof(DIFF_EXEC_CASES[0]);
    for (size_t i = 0; i < ncases; i++) {
        const WasmExecCase *c = &DIFF_EXEC_CASES[i];
        const uint8_t *mod = DIFF_EXEC_DATA + c->offset;
        check_exec_case(c->label, mod, c->len, c->fidx, c->expect_rc, c->expect_result);
    }
}

int main(void) {
    int64_t result = 0;
__VALID_CASES__
__TRAP_CASES__
__MALFORMED_CASES__
__ADVERSARIAL_CASES__
__TRUNC_SWEEP_CALLS__
__TRAP_RECOVERY_CALL__
    run_diff_validate();
    run_diff_exec();
    printf("[fmx_wasm_interp] PASS: MVP decode/validate + i32/i64/control flow "
           "+ traps + malformed modules + adversarial corpus "
           "(valid=__COUNT_VALID__, trap=__COUNT_TRAP__, malformed=__COUNT_MALFORMED__, "
           "trunc_modules=__COUNT_TRUNC__, diff_exec=__COUNT_DIFF_EXEC__, "
           "diff_validate=__COUNT_DIFF_VALIDATE__)\n");
    return 0;
}
"""


def c_array(name: str, data: bytes) -> str:
    body = ", ".join(str(b) for b in data)
    return f"    static const uint8_t {name}[] = {{ {body} }};"


def render_c_blob(name: str, blob: bytes) -> str:
    lines = [f"static const uint8_t {name}[] = {{"]
    for i in range(0, len(blob), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in blob[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def c_i64(v: int) -> str:
    if v == -(1 << 63):
        return "(-9223372036854775807LL - 1)"
    return f"{v}LL"


def check_validate_model(name: str, code: bytes, expect_ok: bool) -> None:
    if (ref_validate(code) == 0) != expect_ok:
        raise RuntimeError(f"reference validator mismatch on corpus case: {name}")


def check_exec_model(
    name: str, code: bytes, fidx: int, expect_rc: int, expect_result: int | None = None
) -> None:
    rc, res = ref_exec(code, fidx)
    if rc != expect_rc:
        raise RuntimeError(
            f"reference exec rc mismatch on corpus case {name}: {rc} != {expect_rc}"
        )
    if expect_result is not None and rc == 0 and res != expect_result:
        raise RuntimeError(
            f"reference exec result mismatch on corpus case {name}: {res} != {expect_result}"
        )


def render_diff_tables(
    vcases: list[tuple[str, bytes, bool]],
    ecases: list[tuple[str, bytes, int, int, int]],
) -> str:
    vblob = bytearray()
    vrows: list[str] = []
    for label, mod, ok in vcases:
        offset = len(vblob)
        vblob.extend(mod)
        vrows.append(f'    {{"{label}", {offset}u, {len(mod)}u, {1 if ok else 0}}},')
    eblob = bytearray()
    erows: list[str] = []
    for label, mod, fidx, rc, res in ecases:
        offset = len(eblob)
        eblob.extend(mod)
        erows.append(
            f'    {{"{label}", {offset}u, {len(mod)}u, {fidx}u, '
            f"{c_i64(rc)}, {c_i64(res)}}},"
        )
    parts = [
        render_c_blob("DIFF_VALIDATE_DATA", bytes(vblob) if vblob else b"\x00"),
        "",
        "static const WasmValidateCase DIFF_VALIDATE_CASES[] = {",
        *vrows,
        "};",
        "",
        render_c_blob("DIFF_EXEC_DATA", bytes(eblob) if eblob else b"\x00"),
        "",
        "static const WasmExecCase DIFF_EXEC_CASES[] = {",
        *erows,
        "};",
    ]
    return "\n".join(parts)


def build_host() -> str:
    for name, data, fidx, expected in VALID_CASES:
        check_validate_model(name, data, True)
        check_exec_model(name, data, fidx, 0, expected)
    for name, data, fidx, expected_trap in TRAP_CASES:
        check_validate_model(name, data, True)
        check_exec_model(name, data, fidx, expected_trap)
    for name, data in MALFORMED:
        check_validate_model(name, data, False)
    for name, data, fidx, expected in ADVERSARIAL_VALID:
        check_validate_model(name, data, True)
        check_exec_model(name, data, fidx, 0, expected)
    for name, data, fidx, expected_trap in ADVERSARIAL_TRAPS:
        check_validate_model(name, data, True)
        check_exec_model(name, data, fidx, expected_trap)
    for name, data in ADVERSARIAL_MALFORMED:
        check_validate_model(name, data, False)
    for name, data in TRUNCATION_MODULES:
        check_validate_model(name, data, True)
    check_exec_model("recovery-div0", TRAP_RECOVERY_DIV0_MOD, 0, W_TRAP_DIV_ZERO)
    check_exec_model("recovery-overflow", TRAP_RECOVERY_OVERFLOW_MOD, 0, W_TRAP_INT_OVERFLOW)
    check_exec_model("recovery-unreach", TRAP_RECOVERY_UNREACH_MOD, 0, W_TRAP_UNREACHABLE)
    check_exec_model("recovery-ok", TRAP_RECOVERY_OK_MOD, 0, 0, 7)
    check_exec_model("recovery-alt-0", TRAP_RECOVERY_ALT_MOD, 0, 0, 7)
    check_exec_model("recovery-alt-1", TRAP_RECOVERY_ALT_MOD, 1, 0, 42)

    valid_lines: list[str] = []
    for idx, (name, data, fidx, expected) in enumerate(VALID_CASES):
        varname = f"mod_v{idx}_{name}"
        valid_lines.append(c_array(varname, data))
        valid_lines.append(
            f"    assert(wasm_validate({varname}, sizeof({varname})) == 0);\n"
            f"    result = 0;\n"
            f"    assert(wasm_exec({varname}, sizeof({varname}), {fidx}, &result) == 0);\n"
            f"    assert(result == (int64_t)({expected}LL));"
        )
    trap_lines: list[str] = []
    for idx, (name, data, fidx, expected_trap) in enumerate(TRAP_CASES):
        varname = f"mod_t{idx}_{name}"
        trap_lines.append(c_array(varname, data))
        trap_lines.append(
            f"    assert(wasm_validate({varname}, sizeof({varname})) == 0);\n"
            f"    result = 0;\n"
            f"    assert(wasm_exec({varname}, sizeof({varname}), {fidx}, &result)"
            f" == {expected_trap});"
        )
    mal_lines: list[str] = []
    for idx, (name, data) in enumerate(MALFORMED):
        varname = f"mod_m{idx}_{name}"
        mal_lines.append(c_array(varname, data))
        mal_lines.append(f"    assert(wasm_validate({varname}, sizeof({varname})) != 0);")

    adv_lines: list[str] = []
    for idx, (name, data, fidx, expected) in enumerate(ADVERSARIAL_VALID):
        varname = f"adv_v{idx}_{name}"
        adv_lines.append(c_array(varname, data))
        adv_lines.append(
            f"    assert(wasm_validate({varname}, sizeof({varname})) == 0);\n"
            f'    check_exec_case("{name}", {varname}, sizeof({varname}), {fidx}u, '
            f"0, {c_i64(expected)});\n"
            f'    check_exec_case("{name}-repeat", {varname}, sizeof({varname}), '
            f"{fidx}u, 0, {c_i64(expected)});"
        )
    for idx, (name, data, fidx, expected_trap) in enumerate(ADVERSARIAL_TRAPS):
        varname = f"adv_t{idx}_{name}"
        adv_lines.append(c_array(varname, data))
        adv_lines.append(
            f"    assert(wasm_validate({varname}, sizeof({varname})) == 0);\n"
            f'    check_exec_case("{name}", {varname}, sizeof({varname}), {fidx}u, '
            f"{expected_trap}, 0);\n"
            f'    check_exec_case("{name}-repeat", {varname}, sizeof({varname}), '
            f"{fidx}u, {expected_trap}, 0);"
        )
    for idx, (name, data) in enumerate(ADVERSARIAL_MALFORMED):
        varname = f"adv_m{idx}_{name}"
        adv_lines.append(c_array(varname, data))
        adv_lines.append(f'    check_reject_case("{name}", {varname}, sizeof({varname}));')

    trunc_lines: list[str] = []
    for idx, (name, data) in enumerate(TRUNCATION_MODULES):
        varname = f"trunc_m{idx}_{name}"
        ename = f"trunc_e{idx}_{name}"
        expect = bytes(
            1 if ref_validate(data[:cut]) == 0 else 0 for cut in range(len(data))
        )
        trunc_lines.append(c_array(varname, data))
        trunc_lines.append(c_array(ename, expect))
        trunc_lines.append(
            f'    sweep_truncations("{name}", {varname}, sizeof({varname}), {ename});'
        )

    recovery_lines = [
        c_array("rec_div", TRAP_RECOVERY_DIV0_MOD),
        c_array("rec_ovf", TRAP_RECOVERY_OVERFLOW_MOD),
        c_array("rec_unreach", TRAP_RECOVERY_UNREACH_MOD),
        c_array("rec_ok", TRAP_RECOVERY_OK_MOD),
        c_array("rec_alt", TRAP_RECOVERY_ALT_MOD),
        "    run_trap_recovery(rec_div, sizeof(rec_div), rec_ovf, sizeof(rec_ovf), "
        "rec_unreach, sizeof(rec_unreach), rec_ok, sizeof(rec_ok), "
        "rec_alt, sizeof(rec_alt));",
    ]

    vcases = build_diff_validate_cases()
    ecases = build_diff_exec_cases()
    diff_data = render_diff_tables(vcases, ecases)

    return (
        HOST_TEMPLATE.replace("__ADVERSARIAL_DATA__", diff_data)
        .replace("__VALID_CASES__", "\n".join(valid_lines))
        .replace("__TRAP_CASES__", "\n".join(trap_lines))
        .replace("__MALFORMED_CASES__", "\n".join(mal_lines))
        .replace("__ADVERSARIAL_CASES__", "\n".join(adv_lines))
        .replace("__TRUNC_SWEEP_CALLS__", "\n".join(trunc_lines))
        .replace("__TRAP_RECOVERY_CALL__", "\n".join(recovery_lines))
        .replace("__COUNT_VALID__", str(len(ADVERSARIAL_VALID)))
        .replace("__COUNT_TRAP__", str(len(ADVERSARIAL_TRAPS)))
        .replace("__COUNT_MALFORMED__", str(len(ADVERSARIAL_MALFORMED)))
        .replace("__COUNT_TRUNC__", str(len(TRUNCATION_MODULES)))
        .replace("__COUNT_DIFF_EXEC__", str(len(ecases)))
        .replace("__COUNT_DIFF_VALIDATE__", str(len(vcases)))
    )


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_wasm_interp wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_wasm_interp_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_wasm_interp_{std}"
            run(
                [
                    str(args.fermix1),
                    "emit",
                    "--lib",
                    "--profile=freestanding",
                    f"--c-std={std}",
                    str(FMX_SRC),
                    str(work / stem),
                ],
                cwd=work,
            )
            c_text = (work / f"{stem}.c").read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(f"fmx_wasm_interp ({std}) leaked hosted headers/symbols")
            run(
                [
                    *cc,
                    f"-std={std}",
                    "-O2",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(work / f"{stem}.c"),
                    "-o",
                    str(work / f"{stem}.o"),
                ],
                cwd=work,
            )

        host_c = work / "host.c"
        host_c.write_text(build_host(), encoding="utf-8")
        exe = work / "host"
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
                str(host_c),
                str(work / "fmx_wasm_interp_c99.c"),
                "-o",
                str(exe),
            ],
            cwd=work,
        )
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        res = subprocess.run([str(exe)], cwd=str(work), capture_output=True, text=True, env=env)
        print(res.stdout.strip())
        if res.returncode != 0:
            raise RuntimeError(f"host failed: {res.stderr}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
