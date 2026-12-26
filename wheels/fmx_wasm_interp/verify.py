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

int main(void) {
    int64_t result = 0;
__VALID_CASES__
__TRAP_CASES__
__MALFORMED_CASES__
    printf("[fmx_wasm_interp] PASS: MVP decode/validate + i32/i64/control flow "
           "+ traps + malformed modules");
    return 0;
}
"""


def c_array(name: str, data: bytes) -> str:
    body = ", ".join(str(b) for b in data)
    return f"    static const uint8_t {name}[] = {{ {body} }};"


def build_host() -> str:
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
    return (
        HOST_TEMPLATE.replace("__VALID_CASES__", "\n".join(valid_lines))
        .replace("__TRAP_CASES__", "\n".join(trap_lines))
        .replace("__MALFORMED_CASES__", "\n".join(mal_lines))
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
