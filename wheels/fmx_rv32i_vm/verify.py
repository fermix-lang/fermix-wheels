#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix RV32I emulator."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_rv32i_vm.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_rv32i_vm_c99.h"

#define RV_STEP_OK 0
#define RV_STEP_HALT 1
#define RV_TRAP_ILLEGAL (-1)
#define RV_TRAP_IMEM (-2)
#define RV_TRAP_ALIGN (-3)
#define RV_TRAP_MEM (-4)
#define RV_TRAP_TIMEOUT (-5)

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static uint32_t enc_r(uint32_t f7, uint32_t rs2, uint32_t rs1, uint32_t f3,
                      uint32_t rd, uint32_t op) {
    return (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
}

static uint32_t enc_i(int32_t imm, uint32_t rs1, uint32_t f3, uint32_t rd,
                      uint32_t op) {
    return (((uint32_t)imm & 0xFFFu) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op;
}

static uint32_t enc_s(int32_t imm, uint32_t rs2, uint32_t rs1, uint32_t f3,
                      uint32_t op) {
    uint32_t u = (uint32_t)imm;
    return (((u >> 5) & 0x7Fu) << 25) | (rs2 << 20) | (rs1 << 15) |
           (f3 << 12) | ((u & 0x1Fu) << 7) | op;
}

static uint32_t enc_b(int32_t off, uint32_t rs2, uint32_t rs1, uint32_t f3,
                      uint32_t op) {
    uint32_t u = (uint32_t)off;
    return (((u >> 12) & 1u) << 31) | (((u >> 5) & 0x3Fu) << 25) |
           (rs2 << 20) | (rs1 << 15) | (f3 << 12) |
           (((u >> 1) & 0xFu) << 8) | (((u >> 11) & 1u) << 7) | op;
}

static uint32_t enc_u(uint32_t imm20, uint32_t rd, uint32_t op) {
    return (imm20 << 12) | (rd << 7) | op;
}

static uint32_t enc_j(int32_t off, uint32_t rd, uint32_t op) {
    uint32_t u = (uint32_t)off;
    return (((u >> 20) & 1u) << 31) | (((u >> 1) & 0x3FFu) << 21) |
           (((u >> 11) & 1u) << 20) | (((u >> 12) & 0xFFu) << 12) |
           (rd << 7) | op;
}

static void load_word(Rv32Vm *vm, uint32_t addr, uint32_t w) {
    uint8_t b[4];
    b[0] = (uint8_t)(w & 0xFF);
    b[1] = (uint8_t)((w >> 8) & 0xFF);
    b[2] = (uint8_t)((w >> 16) & 0xFF);
    b[3] = (uint8_t)((w >> 24) & 0xFF);
    assert(rv32_load(vm, addr, b, 4) == RV_STEP_OK);
}

static void start(Rv32Vm *vm, uint32_t insn) {
    rv32_init(vm);
    load_word(vm, 0, insn);
}

static void expect_branch(uint32_t f3, uint32_t a, uint32_t b, int taken) {
    Rv32Vm vm;
    start(&vm, enc_b(8, 2, 1, f3, 0x63));
    rv32_set_reg(&vm, 1, a);
    rv32_set_reg(&vm, 2, b);
    assert(rv32_step(&vm) == RV_STEP_OK);
    assert(rv32_get_pc(&vm) == (taken ? 8u : 4u));
}

int main(void) {
    Rv32Vm vm;
    rv32_init(&vm);
    assert(rv32_get_pc(&vm) == 0);
    assert(rv32_get_reg(&vm, 0) == 0);
    assert(rv32_is_halted(&vm) == 0);

    /* LUI / AUIPC */
    start(&vm, enc_u(0x12345, 1, 0x37));
    assert(rv32_step(&vm) == RV_STEP_OK);
    assert(rv32_get_reg(&vm, 1) == 0x12345000u);
    assert(rv32_get_pc(&vm) == 4);
    start(&vm, enc_u(0x1, 2, 0x17));
    assert(rv32_step(&vm) == RV_STEP_OK);
    assert(rv32_get_reg(&vm, 2) == 0x1000u);

    /* JAL / JALR */
    start(&vm, enc_j(8, 1, 0x6F));
    assert(rv32_step(&vm) == RV_STEP_OK);
    assert(rv32_get_reg(&vm, 1) == 4 && rv32_get_pc(&vm) == 8);
    start(&vm, enc_i(4, 2, 0, 1, 0x67));
    rv32_set_reg(&vm, 2, 16);
    assert(rv32_step(&vm) == RV_STEP_OK);
    assert(rv32_get_reg(&vm, 1) == 4 && rv32_get_pc(&vm) == 20);
    /* JALR clears bit 0 and traps on non-4-aligned target */
    start(&vm, enc_i(3, 2, 0, 1, 0x67));
    rv32_set_reg(&vm, 2, 16);
    assert(rv32_step(&vm) == RV_TRAP_IMEM);
    start(&vm, enc_i(5, 2, 0, 1, 0x67));
    rv32_set_reg(&vm, 2, 16);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_pc(&vm) == 20);

    /* Branches: all 6 funct3, taken and not taken, signed vs unsigned edges */
    expect_branch(0, 7, 7, 1);
    expect_branch(0, 7, 8, 0);
    expect_branch(1, 7, 8, 1);
    expect_branch(1, 7, 7, 0);
    expect_branch(4, 0xFFFFFFFFu, 1, 1); /* -1 < 1 signed */
    expect_branch(4, 1, 0xFFFFFFFFu, 0);
    expect_branch(5, 0xFFFFFFFFu, 1, 0); /* -1 >= 1 false */
    expect_branch(5, 1, 0xFFFFFFFFu, 1);
    expect_branch(6, 0xFFFFFFFFu, 1, 0); /* unsigned 0xFFFFFFFF > 1 */
    expect_branch(6, 1, 0xFFFFFFFFu, 1);
    expect_branch(7, 0xFFFFFFFFu, 1, 1);
    expect_branch(7, 1, 0xFFFFFFFFu, 0);
    /* Backward taken branch from pc=100 to pc=92 */
    rv32_init(&vm);
    load_word(&vm, 100, enc_b(-8, 0, 0, 0, 0x63));
    rv32_set_pc(&vm, 100);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_pc(&vm) == 92);

    /* OP-IMM */
    start(&vm, enc_i(-5, 0, 0, 1, 0x13));
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0xFFFFFFFBu);
    start(&vm, enc_i(5, 2, 2, 1, 0x13));
    rv32_set_reg(&vm, 2, (uint32_t)-3);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 1);
    start(&vm, enc_i(5, 2, 3, 1, 0x13));
    rv32_set_reg(&vm, 2, (uint32_t)-3);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0);
    start(&vm, enc_i(0xFF, 2, 4, 1, 0x13));
    rv32_set_reg(&vm, 2, 0x0F0F0F0Fu);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0x0F0F0FF0u);
    start(&vm, enc_i(0x0F, 2, 6, 1, 0x13));
    rv32_set_reg(&vm, 2, 0xF0F0F0F0u);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0xF0F0F0FFu);
    start(&vm, enc_i(0x0F, 2, 7, 1, 0x13));
    rv32_set_reg(&vm, 2, 0xF0F0F0FFu);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0x0000000Fu);
    start(&vm, enc_i(4, 2, 1, 1, 0x13));
    rv32_set_reg(&vm, 2, 0x80000001u);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0x00000010u);
    start(&vm, enc_i(4, 2, 5, 1, 0x13));
    rv32_set_reg(&vm, 2, 0x80000010u);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0x08000001u);
    start(&vm, enc_i((int32_t)(0x20u << 5) | 4u, 2, 5, 1, 0x13));
    rv32_set_reg(&vm, 2, 0x80000010u);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 1) == 0xF8000001u);

    /* OP: register ALU */
    start(&vm, enc_r(0, 2, 1, 0, 3, 0x33));
    rv32_set_reg(&vm, 1, 0x7FFFFFF0u);
    rv32_set_reg(&vm, 2, 0x20u);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0x80000010u);
    start(&vm, enc_r(0x20, 2, 1, 0, 3, 0x33));
    rv32_set_reg(&vm, 1, 0x10u);
    rv32_set_reg(&vm, 2, 0x20u);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xFFFFFFF0u);
    start(&vm, enc_r(0, 2, 1, 1, 3, 0x33));
    rv32_set_reg(&vm, 1, 1);
    rv32_set_reg(&vm, 2, 33); /* shift masks to 1 */
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 2);
    start(&vm, enc_r(0, 2, 1, 2, 3, 0x33));
    rv32_set_reg(&vm, 1, 0xFFFFFFFFu);
    rv32_set_reg(&vm, 2, 1);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 1);
    start(&vm, enc_r(0, 2, 1, 3, 3, 0x33));
    rv32_set_reg(&vm, 1, 0xFFFFFFFFu);
    rv32_set_reg(&vm, 2, 1);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0);
    start(&vm, enc_r(0, 2, 1, 4, 3, 0x33));
    rv32_set_reg(&vm, 1, 0xABCD);
    rv32_set_reg(&vm, 2, 0x1234);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xB9F9u);
    start(&vm, enc_r(0, 2, 1, 5, 3, 0x33));
    rv32_set_reg(&vm, 1, 0x80000010u);
    rv32_set_reg(&vm, 2, 4);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0x08000001u);
    start(&vm, enc_r(0x20, 2, 1, 5, 3, 0x33));
    rv32_set_reg(&vm, 1, 0x80000010u);
    rv32_set_reg(&vm, 2, 4);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xF8000001u);
    start(&vm, enc_r(0, 2, 1, 6, 3, 0x33));
    rv32_set_reg(&vm, 1, 0xF0);
    rv32_set_reg(&vm, 2, 0x0F);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xFFu);
    start(&vm, enc_r(0, 2, 1, 7, 3, 0x33));
    rv32_set_reg(&vm, 1, 0xF0);
    rv32_set_reg(&vm, 2, 0x3F);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0x30u);

    /* Loads and stores: SW/LW/SH/LH/LHU/SB/LB/LBU */
    rv32_init(&vm);
    load_word(&vm, 0, enc_s(64, 2, 1, 2, 0x23)); /* sw x2, 64(x1) */
    rv32_set_reg(&vm, 1, 100);
    rv32_set_reg(&vm, 2, 0xDEADBEEFu);
    assert(rv32_step(&vm) == RV_STEP_OK);
    assert(vm.mem[164] == 0xEF && vm.mem[165] == 0xBE &&
           vm.mem[166] == 0xAD && vm.mem[167] == 0xDE);
    start(&vm, enc_i(64, 1, 2, 3, 0x03)); /* lw x3, 64(x1) */
    rv32_set_reg(&vm, 1, 100);
    vm.mem[164] = 0xEF; vm.mem[165] = 0xBE; vm.mem[166] = 0xAD; vm.mem[167] = 0xDE;
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xDEADBEEFu);
    start(&vm, enc_s(80, 2, 1, 1, 0x23)); /* sh */
    rv32_set_reg(&vm, 1, 100);
    rv32_set_reg(&vm, 2, 0x1234ABCDu);
    assert(rv32_step(&vm) == RV_STEP_OK);
    assert(vm.mem[180] == 0xCD && vm.mem[181] == 0xAB);
    start(&vm, enc_i(80, 1, 1, 3, 0x03)); /* lh */
    rv32_set_reg(&vm, 1, 100);
    vm.mem[180] = 0xCD; vm.mem[181] = 0xAB;
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xFFFFABCDu);
    start(&vm, enc_i(80, 1, 5, 3, 0x03)); /* lhu */
    rv32_set_reg(&vm, 1, 100);
    vm.mem[180] = 0xCD; vm.mem[181] = 0xAB;
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xABCDu);
    start(&vm, enc_s(90, 2, 1, 0, 0x23)); /* sb */
    rv32_set_reg(&vm, 1, 100);
    rv32_set_reg(&vm, 2, 0x1FF);
    assert(rv32_step(&vm) == RV_STEP_OK && vm.mem[190] == 0xFF);
    start(&vm, enc_i(90, 1, 0, 3, 0x03)); /* lb */
    rv32_set_reg(&vm, 1, 100);
    vm.mem[190] = 0x80;
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0xFFFFFF80u);
    start(&vm, enc_i(90, 1, 4, 3, 0x03)); /* lbu */
    rv32_set_reg(&vm, 1, 100);
    vm.mem[190] = 0x80;
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 3) == 0x80u);

    /* x0 hardwired to zero */
    start(&vm, enc_i(5, 0, 0, 0, 0x13));
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_reg(&vm, 0) == 0);

    /* FENCE / ECALL / EBREAK */
    start(&vm, 0x0000000Fu);
    assert(rv32_step(&vm) == RV_STEP_OK && rv32_get_pc(&vm) == 4);
    start(&vm, 0x00000073u);
    assert(rv32_step(&vm) == RV_STEP_HALT);
    start(&vm, 0x00100073u);
    assert(rv32_step(&vm) == RV_STEP_HALT);
    assert(rv32_step(&vm) == RV_STEP_HALT); /* halted remains halted */

    /* Illegal instruction and traps */
    start(&vm, 0x00000000u);
    assert(rv32_step(&vm) == RV_TRAP_ILLEGAL);
    start(&vm, 0xFFFFFFFFu);
    assert(rv32_step(&vm) == RV_TRAP_ILLEGAL);
    start(&vm, enc_i(0, 1, 1, 2, 0x67)); /* jalr with funct3=1 illegal */
    assert(rv32_step(&vm) == RV_TRAP_ILLEGAL);

    start(&vm, enc_i(0, 1, 2, 2, 0x03)); /* lw x2,0(x1) */
    rv32_set_reg(&vm, 1, 1022);
    assert(rv32_step(&vm) == RV_TRAP_ALIGN);
    start(&vm, enc_i(0, 1, 2, 2, 0x03));
    rv32_set_reg(&vm, 1, 1024);
    assert(rv32_step(&vm) == RV_TRAP_MEM);
    start(&vm, enc_i(0, 1, 2, 1, 0x03)); /* lh */
    rv32_set_reg(&vm, 1, 101);
    assert(rv32_step(&vm) == RV_TRAP_ALIGN);
    start(&vm, enc_i(1024, 0, 0, 2, 0x03)); /* lb x2,1024(x0) */
    assert(rv32_step(&vm) == RV_TRAP_MEM);
    start(&vm, enc_s(1024, 2, 0, 2, 0x23)); /* sw x2,1024(x0) */
    rv32_set_reg(&vm, 2, 7);
    assert(rv32_step(&vm) == RV_TRAP_MEM);
    rv32_init(&vm);
    rv32_set_pc(&vm, 1022);
    assert(rv32_step(&vm) == RV_TRAP_IMEM);
    rv32_init(&vm);
    rv32_set_pc(&vm, 1024);
    assert(rv32_step(&vm) == RV_TRAP_IMEM);

    /* Bounds of rv32_load */
    uint8_t tiny[8] = {0};
    assert(rv32_load(&vm, 1020, tiny, 4) == RV_STEP_OK);
    assert(rv32_load(&vm, 1020, tiny, 5) == RV_TRAP_MEM);
    assert(rv32_load(&vm, 1024, tiny, 1) == RV_TRAP_MEM);

    /* Full machine-code program: sum 1..10, store to memory, call subroutine */
    rv32_init(&vm);
    uint32_t prog[] = {
        enc_i(0, 0, 0, 1, 0x13),          /* 0:  addi x1,x0,0   sum */
        enc_i(10, 0, 0, 2, 0x13),         /* 4:  addi x2,x0,10  i */
        enc_r(0, 2, 1, 0, 1, 0x33),       /* 8:  add x1,x1,x2 */
        enc_i(-1, 2, 0, 2, 0x13),         /* 12: addi x2,x2,-1 */
        enc_b(-8, 0, 2, 1, 0x63),         /* 16: bne x2,x0,8 */
        enc_i(256, 0, 0, 3, 0x13),        /* 20: addi x3,x0,256 */
        enc_s(0, 1, 3, 2, 0x23),          /* 24: sw x1,0(x3) */
        enc_j(12, 5, 0x6F),               /* 28: jal x5,40 */
        enc_i(1, 0, 0, 6, 0x13),          /* 32: addi x6,x0,1 */
        0x00100073u,                      /* 36: ebreak */
        enc_i(9, 0, 0, 7, 0x13),          /* 40: addi x7,x0,9 */
        enc_i(0, 5, 0, 0, 0x67),          /* 44: jalr x0,0(x5) */
    };
    for (uint32_t i = 0; i < sizeof(prog) / sizeof(prog[0]); ++i) {
        load_word(&vm, i * 4, prog[i]);
    }
    int64_t steps = rv32_run(&vm, 1000);
    assert(steps > 0);
    assert(rv32_is_halted(&vm) == 1);
    assert(rv32_get_reg(&vm, 1) == 55);
    assert(rv32_get_reg(&vm, 3) == 256);
    assert(rv32_get_reg(&vm, 5) == 32);
    assert(rv32_get_reg(&vm, 6) == 1);
    assert(rv32_get_reg(&vm, 7) == 9);
    assert(vm.mem[256] == 55 && vm.mem[257] == 0 &&
           vm.mem[258] == 0 && vm.mem[259] == 0);

    /* Infinite loop timeout guard */
    rv32_init(&vm);
    load_word(&vm, 0, enc_j(0, 0, 0x6F));
    assert(rv32_run(&vm, 16) == RV_TRAP_TIMEOUT);

    printf("[fmx_rv32i_vm] PASS: all RV32I instructions + "
           "branches/loads/stores + traps + sum program");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_rv32i_vm wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_rv32i_vm_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_rv32i_vm_{std}"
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
                raise RuntimeError(f"fmx_rv32i_vm ({std}) leaked hosted headers/symbols")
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
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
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
                str(work / "fmx_rv32i_vm_c99.c"),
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
