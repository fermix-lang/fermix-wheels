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

RV_MEM_SIZE = 1024
RV_STEP_OK = 0
RV_STEP_HALT = 1
RV_TRAP_ILLEGAL = -1
RV_TRAP_IMEM = -2
RV_TRAP_ALIGN = -3
RV_TRAP_MEM = -4
RV_TRAP_TIMEOUT = -5


class Rv32Prng:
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


def _xorshift64(state: int) -> int:
    state ^= (state << 13) & 0xFFFFFFFFFFFFFFFF
    state ^= state >> 7
    state ^= (state << 17) & 0xFFFFFFFFFFFFFFFF
    return state


def _u32(x: int) -> int:
    return x & 0xFFFFFFFF


def _s32(x: int) -> int:
    x &= 0xFFFFFFFF
    return x - 0x100000000 if x & 0x80000000 else x


def _sext(v: int, bits: int) -> int:
    v &= (1 << bits) - 1
    if v & (1 << (bits - 1)):
        return _u32(v - (1 << bits))
    return v


def _shl32(x: int, sh: int) -> int:
    s = sh & 31
    return x if s == 0 else _u32(x << s)


def _srl32(x: int, sh: int) -> int:
    s = sh & 31
    return x if s == 0 else x >> s


def _sra32(x: int, sh: int) -> int:
    s = sh & 31
    if s == 0:
        return x
    if x & 0x80000000:
        return _u32((x >> s) | (0xFFFFFFFF << (32 - s)))
    return x >> s


def _enc_r(f7: int, rs2: int, rs1: int, f3: int, rd: int, op: int) -> int:
    return _u32((f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op)


def _enc_i(imm: int, rs1: int, f3: int, rd: int, op: int) -> int:
    return _u32(((imm & 0xFFF) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op)


def _enc_s(imm: int, rs2: int, rs1: int, f3: int, op: int) -> int:
    u = imm & 0xFFFFFFFF
    return _u32(
        (((u >> 5) & 0x7F) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((u & 0x1F) << 7) | op
    )


def _enc_b(off: int, rs2: int, rs1: int, f3: int, op: int) -> int:
    u = off & 0xFFFFFFFF
    return _u32(
        (((u >> 12) & 1) << 31)
        | (((u >> 5) & 0x3F) << 25)
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | (((u >> 1) & 0xF) << 8)
        | (((u >> 11) & 1) << 7)
        | op
    )


def _enc_u(imm20: int, rd: int, op: int) -> int:
    return _u32((imm20 << 12) | (rd << 7) | op)


def _enc_j(off: int, rd: int, op: int) -> int:
    u = off & 0xFFFFFFFF
    return _u32(
        (((u >> 20) & 1) << 31)
        | (((u >> 1) & 0x3FF) << 21)
        | (((u >> 11) & 1) << 20)
        | (((u >> 12) & 0xFF) << 12)
        | (rd << 7)
        | op
    )


class Rv32Ref:
    """Independent Python reference model mirroring the wheel's RV32I contract."""

    def __init__(self) -> None:
        self.x = [0] * 32
        self.pc = 0
        self.mem = bytearray(RV_MEM_SIZE)
        self.halted = 0
        self.trap = 0
        self.cycles = 0

    def fill_regs(self, seed: int) -> None:
        state = (seed * 0x9E3779B97F4A7C15 + 0x0123456789ABCDEF) & 0xFFFFFFFFFFFFFFFF
        for i in range(1, 32):
            state = _xorshift64(state)
            self.x[i] = state & 0xFFFFFFFF

    def fill_state(self, seed: int) -> None:
        state = (seed * 0x9E3779B97F4A7C15 + 0x0123456789ABCDEF) & 0xFFFFFFFFFFFFFFFF
        for i in range(1, 32):
            state = _xorshift64(state)
            self.x[i] = state & 0xFFFFFFFF
        for i in range(RV_MEM_SIZE):
            state = _xorshift64(state)
            self.mem[i] = state & 0xFF

    def load(self, addr: int, data: bytes) -> int:
        addr &= 0xFFFFFFFF
        end = addr + len(data)
        if end > RV_MEM_SIZE:
            return RV_TRAP_MEM
        self.mem[addr:end] = data
        return RV_STEP_OK

    def set_reg(self, idx: int, val: int) -> None:
        idx &= 0xFFFFFFFF
        if idx < 32 and idx != 0:
            self.x[idx] = val & 0xFFFFFFFF

    def get_reg(self, idx: int) -> int:
        idx &= 0xFFFFFFFF
        return self.x[idx] if idx < 32 else 0

    def set_pc(self, pc: int) -> None:
        self.pc = pc & 0xFFFFFFFF

    def load_word(self, addr: int) -> int:
        return (
            self.mem[addr]
            | (self.mem[addr + 1] << 8)
            | (self.mem[addr + 2] << 16)
            | (self.mem[addr + 3] << 24)
        )

    def store_word(self, addr: int, word: int) -> None:
        for k in range(4):
            self.mem[addr + k] = (word >> (8 * k)) & 0xFF

    def trap_abort(self, code: int) -> int:
        self.trap = code
        self.halted = 1
        return code

    def step(self) -> int:
        if self.halted != 0:
            return RV_STEP_HALT
        if self.pc & 3:
            return self.trap_abort(RV_TRAP_IMEM)
        if self.pc + 4 > RV_MEM_SIZE:
            return self.trap_abort(RV_TRAP_IMEM)
        insn = self.load_word(self.pc)
        opcode = insn & 127
        rd = (insn >> 7) & 31
        funct3 = (insn >> 12) & 7
        rs1 = (insn >> 15) & 31
        rs2 = (insn >> 20) & 31
        funct7 = (insn >> 25) & 127
        pc0 = self.pc
        next_pc = _u32(pc0 + 4)
        v1 = self.x[rs1]
        v2 = self.x[rs2]

        if opcode == 55:
            self.set_reg(rd, insn & 0xFFFFF000)
        elif opcode == 23:
            self.set_reg(rd, _u32(pc0 + (insn & 0xFFFFF000)))
        elif opcode == 111:
            rawv = (
                (((insn >> 31) & 1) << 20)
                | (((insn >> 12) & 255) << 12)
                | (((insn >> 20) & 1) << 11)
                | (((insn >> 21) & 1023) << 1)
            )
            off = _sext(rawv, 21)
            next_pc = _u32(pc0 + off)
            if next_pc & 3:
                return self.trap_abort(RV_TRAP_IMEM)
            self.set_reg(rd, _u32(pc0 + 4))
        elif opcode == 103:
            if funct3 != 0:
                return self.trap_abort(RV_TRAP_ILLEGAL)
            imm = _sext(insn >> 20, 12)
            next_pc = _u32(v1 + imm) & 0xFFFFFFFE
            if next_pc & 3:
                return self.trap_abort(RV_TRAP_IMEM)
            self.set_reg(rd, _u32(pc0 + 4))
        elif opcode == 99:
            rawv = (
                (((insn >> 31) & 1) << 12)
                | (((insn >> 7) & 1) << 11)
                | (((insn >> 25) & 63) << 5)
                | (((insn >> 8) & 15) << 1)
            )
            off = _sext(rawv, 13)
            if funct3 == 0:
                take = v1 == v2
            elif funct3 == 1:
                take = v1 != v2
            elif funct3 == 4:
                take = _s32(v1) < _s32(v2)
            elif funct3 == 5:
                take = _s32(v1) >= _s32(v2)
            elif funct3 == 6:
                take = v1 < v2
            elif funct3 == 7:
                take = v1 >= v2
            else:
                return self.trap_abort(RV_TRAP_ILLEGAL)
            if take:
                next_pc = _u32(pc0 + off)
                if next_pc & 3:
                    return self.trap_abort(RV_TRAP_IMEM)
        elif opcode == 3:
            imm = _sext(insn >> 20, 12)
            addr = _u32(v1 + imm)
            if funct3 in (0, 4):
                size = 1
            elif funct3 in (1, 5):
                size = 2
            elif funct3 == 2:
                size = 4
            else:
                return self.trap_abort(RV_TRAP_ILLEGAL)
            if addr & (size - 1):
                return self.trap_abort(RV_TRAP_ALIGN)
            if addr + size > RV_MEM_SIZE:
                return self.trap_abort(RV_TRAP_MEM)
            if funct3 == 0:
                b = self.mem[addr]
                self.set_reg(rd, b | 0xFFFFFF00 if b & 128 else b)
            elif funct3 == 4:
                self.set_reg(rd, self.mem[addr])
            elif funct3 == 1:
                v0 = self.mem[addr] | (self.mem[addr + 1] << 8)
                self.set_reg(rd, v0 | 0xFFFF0000 if v0 & 32768 else v0)
            elif funct3 == 5:
                self.set_reg(rd, self.mem[addr] | (self.mem[addr + 1] << 8))
            else:
                self.set_reg(rd, self.load_word(addr))
        elif opcode == 35:
            rawv = ((insn >> 25) << 5) | ((insn >> 7) & 31)
            imm = _sext(rawv, 12)
            addr = _u32(v1 + imm)
            if funct3 == 0:
                size = 1
            elif funct3 == 1:
                size = 2
            elif funct3 == 2:
                size = 4
            else:
                return self.trap_abort(RV_TRAP_ILLEGAL)
            if addr & (size - 1):
                return self.trap_abort(RV_TRAP_ALIGN)
            if addr + size > RV_MEM_SIZE:
                return self.trap_abort(RV_TRAP_MEM)
            if funct3 == 0:
                self.mem[addr] = v2 & 255
            elif funct3 == 1:
                self.mem[addr] = v2 & 255
                self.mem[addr + 1] = (v2 >> 8) & 255
            else:
                for k in range(4):
                    self.mem[addr + k] = (v2 >> (8 * k)) & 255
        elif opcode == 19:
            imm = _sext(insn >> 20, 12)
            sh = (insn >> 20) & 31
            if funct3 == 0:
                self.set_reg(rd, _u32(v1 + imm))
            elif funct3 == 2:
                self.set_reg(rd, 1 if _s32(v1) < _s32(imm) else 0)
            elif funct3 == 3:
                self.set_reg(rd, 1 if v1 < imm else 0)
            elif funct3 == 4:
                self.set_reg(rd, v1 ^ imm)
            elif funct3 == 6:
                self.set_reg(rd, v1 | imm)
            elif funct3 == 7:
                self.set_reg(rd, v1 & imm)
            elif funct3 == 1:
                if funct7 != 0:
                    return self.trap_abort(RV_TRAP_ILLEGAL)
                self.set_reg(rd, _shl32(v1, sh))
            elif funct3 == 5:
                if funct7 == 0:
                    self.set_reg(rd, _srl32(v1, sh))
                elif funct7 == 32:
                    self.set_reg(rd, _sra32(v1, sh))
                else:
                    return self.trap_abort(RV_TRAP_ILLEGAL)
            else:
                return self.trap_abort(RV_TRAP_ILLEGAL)
        elif opcode == 51:
            if funct7 == 0:
                if funct3 == 0:
                    self.set_reg(rd, _u32(v1 + v2))
                elif funct3 == 1:
                    self.set_reg(rd, _shl32(v1, v2))
                elif funct3 == 2:
                    self.set_reg(rd, 1 if _s32(v1) < _s32(v2) else 0)
                elif funct3 == 3:
                    self.set_reg(rd, 1 if v1 < v2 else 0)
                elif funct3 == 4:
                    self.set_reg(rd, v1 ^ v2)
                elif funct3 == 5:
                    self.set_reg(rd, _srl32(v1, v2))
                elif funct3 == 6:
                    self.set_reg(rd, v1 | v2)
                elif funct3 == 7:
                    self.set_reg(rd, v1 & v2)
                else:
                    return self.trap_abort(RV_TRAP_ILLEGAL)
            elif funct7 == 32:
                if funct3 == 0:
                    self.set_reg(rd, _u32(v1 - v2))
                elif funct3 == 5:
                    self.set_reg(rd, _sra32(v1, v2))
                else:
                    return self.trap_abort(RV_TRAP_ILLEGAL)
            else:
                return self.trap_abort(RV_TRAP_ILLEGAL)
        elif opcode == 15:
            if funct3 != 0:
                return self.trap_abort(RV_TRAP_ILLEGAL)
        elif opcode == 115:
            if funct3 != 0 or rd != 0 or rs1 != 0:
                return self.trap_abort(RV_TRAP_ILLEGAL)
            imm = insn >> 20
            if imm != 0 and imm != 1:
                return self.trap_abort(RV_TRAP_ILLEGAL)
            self.pc = next_pc
            self.halted = 1
            self.trap = 0
            self.cycles += 1
            return RV_STEP_HALT
        else:
            return self.trap_abort(RV_TRAP_ILLEGAL)
        self.pc = next_pc
        self.cycles += 1
        return RV_STEP_OK

    def run(self, max_steps: int) -> int:
        steps = 0
        while steps < max_steps:
            rc = self.step()
            if rc < 0:
                return rc
            steps += 1
            if rc == RV_STEP_HALT:
                return steps
        if self.halted != 0:
            return steps
        return RV_TRAP_TIMEOUT

    def state_hash(self) -> int:
        h = 0xCBF29CE484222325
        for val in self.x:
            for k in range(4):
                h ^= (val >> (8 * k)) & 0xFF
                h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        for byte in self.mem:
            h ^= byte
            h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        return h


def _rv32_random_valid_insn(prng: Rv32Prng) -> int:
    kind = prng.below(10)
    rd = prng.below(32)
    rs1 = prng.below(32)
    rs2 = prng.below(32)
    if kind == 0:
        return _enc_u(prng.below(1 << 20), rd, 0x37)
    if kind == 1:
        return _enc_u(prng.below(1 << 20), rd, 0x17)
    if kind == 2:
        return _enc_i(prng.below(4096) - 2048, rs1, 0, rd, 0x13)
    if kind == 3:
        return _enc_r(0, rs2, rs1, prng.below(8), rd, 0x33)
    if kind == 4:
        return _enc_r(0x20, rs2, rs1, (0, 5)[prng.below(2)], rd, 0x33)
    if kind == 5:
        return _enc_i(prng.below(4096) - 2048, rs1, (0, 1, 2, 4, 5)[prng.below(5)], rd, 0x03)
    if kind == 6:
        return _enc_s(prng.below(4096) - 2048, rs2, rs1, (0, 1, 2)[prng.below(3)], 0x23)
    if kind == 7:
        off = (prng.below(512) - 256) * 2
        return _enc_b(off, rs2, rs1, (0, 1, 4, 5, 6, 7)[prng.below(6)], 0x63)
    if kind == 8:
        return _enc_j((prng.below(512) - 256) * 2, rd, 0x6F)
    return _enc_i((prng.below(512) - 256) * 2, rs1, 0, rd, 0x67)


def _rv32_magic_words() -> list[int]:
    prng = Rv32Prng(0x0F1E2D3C4B5A6978)
    words = [
        0x00000000,
        0xFFFFFFFF,
        0xAAAAAAAA,
        0x55555555,
        0xDEADBEEF,
        0x00000001,
        0x0000007F,
        0x7F000000,
        0x80000000,
        0x0000000F,
        0x00000073,
        0x00100073,
        0x00008073,
        0x00001073,
        0x0000000B,
        0x0000001B,
        0x0000002B,
        0x0000003B,
        0x0000004B,
        0x0000005B,
        0x0000006B,
        0x0000007B,
        0x0000006F,
        0x00000067,
    ]
    for op in range(128):
        words.append(op)
        for _ in range(3):
            fields = prng.next_u64()
            rd = (fields >> 7) & 31
            f3 = (fields >> 12) & 7
            rs1 = (fields >> 15) & 31
            rs2 = (fields >> 20) & 31
            f7 = (fields >> 25) & 127
            words.append(op | (rd << 7) | (f3 << 12) | (rs1 << 15) | (rs2 << 20) | (f7 << 25))
    for f3 in range(1, 8):
        words.append(_enc_i(0, 1, f3, 2, 0x67))
    for f3 in (2, 3):
        words.append(_enc_b(4, 2, 1, f3, 0x63))
    for f3 in (3, 6, 7):
        words.append(_enc_i(0, 1, f3, 2, 0x03))
    for f3 in range(3, 8):
        words.append(_enc_s(0, 2, 1, f3, 0x23))
    for f7 in (1, 2, 32, 64, 127):
        words.append(_enc_i(1, 2, 1, 3, 0x13) | (f7 << 25))
        words.append(_enc_i(1, 2, 5, 3, 0x13) | (f7 << 25))
    for f7 in (1, 31, 64, 127):
        for f3 in range(8):
            words.append(_enc_r(f7, 2, 1, f3, 3, 0x33))
    for f3 in (1, 2, 3, 4, 6, 7):
        words.append(_enc_r(0x20, 2, 1, f3, 3, 0x33))
    for f3 in range(1, 8):
        words.append(_enc_i(0, 0, f3, 0, 0x0F))
        words.append(_enc_i(0, 0, f3, 0, 0x73))
    for imm in (2, 3, 0x7FF, 0xFFF):
        words.append((imm << 20) | 0x73)
    words.append((1 << 20) | (1 << 7) | 0x73)
    return words


def _rv32_random_step_cases() -> list[tuple[int, int]]:
    prng = Rv32Prng(0xC0FFEE123456789A)
    cases: list[tuple[int, int]] = []
    for i in range(600):
        seed = (prng.next_u64() & 0xFFFFFFFF) or 1
        if i % 3 == 0:
            word = prng.next_u64() & 0xFFFFFFFF
        elif i % 3 == 1:
            word = _rv32_random_valid_insn(prng)
        else:
            word = _rv32_random_valid_insn(prng) ^ (prng.below(8) << 12)
        cases.append((word, seed))
    return cases


def _rv32_mem_cases() -> list[tuple[int, int, int]]:
    prng = Rv32Prng(0xDEADBEEFCAFEBABE)
    cases: list[tuple[int, int, int]] = []
    bases = [
        0,
        1,
        2,
        3,
        4,
        7,
        100,
        1020,
        1021,
        1022,
        1023,
        1024,
        1025,
        0x7FFFFFFF,
        0x80000000,
        0xFFFFFFFC,
        0xFFFFFFFF,
    ]
    imms = [0, 1, 2, 3, 4, -1, -2, -3, -4, 1020, 1024, -1024, 2047, -2048]
    for base in bases:
        for imm in imms:
            if prng.below(2) == 0:
                f3 = (0, 1, 2, 4, 5)[prng.below(5)]
                word = _enc_i(imm, 1, f3, 2, 0x03)
            else:
                f3 = (0, 1, 2)[prng.below(3)]
                word = _enc_s(imm, 2, 1, f3, 0x23)
            seed = (prng.next_u64() & 0xFFFFFFFF) or 1
            cases.append((word, base, seed))
    for f3 in range(8):
        for base in (0, 1, 2, 1022, 1023, 1024, 0xFFFFFFFF):
            seed = (prng.next_u64() & 0xFFFFFFFF) or 1
            cases.append((_enc_i(0, 1, f3, 2, 0x03), base, seed))
            seed = (prng.next_u64() & 0xFFFFFFFF) or 1
            cases.append((_enc_s(0, 2, 1, f3, 0x23), base, seed))
    return cases


def _rv32_trunc_cases() -> list[tuple[int, int, int]]:
    prng = Rv32Prng(0x13579BDF2468ACE0)
    words = [
        _enc_i(1, 0, 0, 1, 0x13),
        _enc_i(-1, 1, 0, 2, 0x13),
        _enc_r(0, 2, 1, 0, 3, 0x33),
        _enc_i(64, 1, 2, 4, 0x03),
        _enc_s(64, 2, 1, 2, 0x23),
        _enc_b(8, 2, 1, 0, 0x63),
        _enc_j(8, 5, 0x6F),
        0xFFFFFFFF,
        0x00100073,
    ]
    words.extend(prng.next_u64() & 0xFFFFFFFF for _ in range(6))
    cases: list[tuple[int, int, int]] = []
    for word in words:
        for keep in range(4):
            seed = (prng.next_u64() & 0xFFFFFFFF) or 1
            cases.append((word, keep, seed))
    return cases


def _rv32_program_cases() -> tuple[list[tuple[int, int, int, int]], bytes]:
    prng = Rv32Prng(0x2468ACE013579BDF)
    programs: list[tuple[bytes, int, int]] = []
    for i in range(96):
        seed = (prng.next_u64() & 0xFFFFFFFF) or 1
        style = i % 4
        n_insns = 4 + prng.below(12)
        words: list[int] = []
        for _ in range(n_insns):
            if style == 0:
                words.append(prng.next_u64() & 0xFFFFFFFF)
            elif style == 1:
                words.append(_rv32_random_valid_insn(prng))
            elif style == 2:
                if prng.below(4) == 0:
                    words.append(prng.next_u64() & 0xFFFFFFFF)
                else:
                    words.append(_rv32_random_valid_insn(prng))
            else:
                words.append(_rv32_random_valid_insn(prng))
        if style == 3:
            words[-1] = 0x00000073
        data = b"".join(word.to_bytes(4, "little") for word in words)
        if prng.below(3) == 0 and len(data) > 4:
            cut = 1 + prng.below(3)
            data = data[:-cut]
        max_steps = 16 + prng.below(160)
        programs.append((data, seed, max_steps))
    programs.append((bytes([0x93, 0x00, 0x10]), 0x11111111, 16))
    programs.append((bytes([0x93, 0x00]), 0x22222222, 16))
    programs.append((bytes([0x93]), 0x33333333, 16))
    programs.append((b"", 0x44444444, 16))
    blob = bytearray()
    entries: list[tuple[int, int, int, int]] = []
    for data, seed, max_steps in programs:
        off = len(blob)
        blob.extend(data)
        entries.append((off, len(data), seed, max_steps))
    return entries, bytes(blob)


def _rv32_load_cases() -> list[tuple[int, int]]:
    addrs = [
        0,
        1,
        2,
        3,
        4,
        7,
        16,
        511,
        512,
        1020,
        1021,
        1022,
        1023,
        1024,
        1025,
        0x7FFFFFFF,
        0x80000000,
        0xFFFFFFFC,
        0xFFFFFFFF,
    ]
    lens = [0, 1, 2, 3, 4, 5, 8, 16, 64, 512, 1023, 1024, 1025]
    return [(addr, length) for addr in addrs for length in lens]


def _render_step_cases(name: str, rows: list[tuple[int, int]]) -> list[str]:
    out = [f"static const struct AdvStepCase {name}[] = {{"]
    for word, seed in rows:
        ref = Rv32Ref()
        ref.fill_state(seed)
        ref.store_word(0, word)
        rc = ref.step()
        out.append(
            f"    {{ 0x{word:08X}u, 0x{seed:08X}u, {rc}, 0x{ref.pc:08X}u, "
            f"{ref.halted}u, {ref.trap}, 0x{ref.cycles:X}ULL, "
            f"0x{ref.state_hash():016X}ULL }},"
        )
    out.append("};")
    return out


def _render_mem_cases(rows: list[tuple[int, int, int]]) -> list[str]:
    out = ["static const struct AdvMemCase ADV_MEM_CASES[] = {"]
    for word, base, seed in rows:
        ref = Rv32Ref()
        ref.fill_state(seed)
        ref.store_word(0, word)
        ref.set_reg(1, base)
        rc = ref.step()
        out.append(
            f"    {{ 0x{word:08X}u, 0x{base:08X}u, 0x{seed:08X}u, {rc}, "
            f"0x{ref.pc:08X}u, {ref.halted}u, {ref.trap}, "
            f"0x{ref.cycles:X}ULL, 0x{ref.state_hash():016X}ULL }},"
        )
    out.append("};")
    return out


def _render_trunc_cases(rows: list[tuple[int, int, int]]) -> list[str]:
    out = ["static const struct AdvTruncCase ADV_TRUNC_CASES[] = {"]
    for word, keep, seed in rows:
        ref = Rv32Ref()
        ref.fill_regs(seed)
        assert ref.load(0, word.to_bytes(4, "little")[:keep]) == RV_STEP_OK
        rc = ref.step()
        out.append(
            f"    {{ 0x{word:08X}u, 0x{seed:08X}u, {keep}u, {rc}, "
            f"0x{ref.pc:08X}u, {ref.halted}u, {ref.trap}, "
            f"0x{ref.cycles:X}ULL, 0x{ref.state_hash():016X}ULL }},"
        )
    out.append("};")
    return out


def _render_program_cases(entries: list[tuple[int, int, int, int]], blob: bytes) -> list[str]:
    out = ["static const uint8_t ADV_PROGRAM_BLOB[] = {"]
    for i in range(0, len(blob), 12):
        chunk = blob[i : i + 12]
        out.append("    " + ", ".join(f"0x{byte:02X}u" for byte in chunk) + ",")
    out.append("};")
    out.append("static const struct AdvProgramCase ADV_PROGRAM_CASES[] = {")
    for off, length, seed, max_steps in entries:
        ref = Rv32Ref()
        ref.fill_state(seed)
        assert ref.load(0, blob[off : off + length]) == RV_STEP_OK
        rc = ref.run(max_steps)
        out.append(
            f"    {{ {off}u, {length}u, 0x{seed:08X}u, {max_steps}u, {rc}, "
            f"0x{ref.pc:08X}u, {ref.halted}u, {ref.trap}, "
            f"0x{ref.cycles:X}ULL, 0x{ref.state_hash():016X}ULL }},"
        )
    out.append("};")
    return out


def _render_load_cases(rows: list[tuple[int, int]]) -> list[str]:
    src = bytes((i * 37 + 11) & 0xFF for i in range(1025))
    init_mem = bytes((j * 17 + 0x5A) & 0xFF for j in range(RV_MEM_SIZE))
    out = ["static const struct AdvLoadCase ADV_LOAD_CASES[] = {"]
    for addr, length in rows:
        ref = Rv32Ref()
        ref.mem = bytearray(init_mem)
        rc = ref.load(addr, src[:length])
        out.append(f"    {{ 0x{addr:08X}u, {length}u, {rc}, 0x{ref.state_hash():016X}ULL }},")
    out.append("};")
    return out


def _rv32_recovery_hash() -> int:
    ref = Rv32Ref()
    prog = [
        _enc_i(1, 0, 0, 1, 0x13),
        _enc_i(2, 1, 0, 1, 0x13),
        _enc_i(4, 1, 0, 1, 0x13),
        _enc_s(64, 1, 0, 2, 0x23),
        0x00100073,
    ]
    for i, word in enumerate(prog):
        ref.store_word(i * 4, word)
    assert ref.run(64) == 5
    return ref.state_hash()


def _rv32_magic_cases() -> list[tuple[int, int]]:
    prng = Rv32Prng(0x0F1E2D3C4B5A6978)
    cases: list[tuple[int, int]] = []
    for word in _rv32_magic_words():
        seed = (prng.next_u64() & 0xFFFFFFFF) or 1
        cases.append((word, seed))
    return cases


def _render_rv32_adversarial() -> str:
    lines: list[str] = [
        "/* ---- Deterministic adversarial corpus (issue #160) ---- */",
        "static uint64_t adv_next_u64(uint64_t *state) {",
        "    uint64_t x = *state;",
        "    x ^= x << 13;",
        "    x ^= x >> 7;",
        "    x ^= x << 17;",
        "    *state = x;",
        "    return x;",
        "}",
        "",
        "static uint64_t adv_seed_state(uint32_t seed) {",
        "    return (uint64_t)seed * 0x9E3779B97F4A7C15ULL + 0x0123456789ABCDEFULL;",
        "}",
        "",
        "static void adv_fill_regs(Rv32Vm *vm, uint32_t seed) {",
        "    uint64_t state = adv_seed_state(seed);",
        "    for (uint32_t i = 1; i < 32; ++i) {",
        "        vm->x[i] = (uint32_t)adv_next_u64(&state);",
        "    }",
        "}",
        "",
        "static void adv_fill_state(Rv32Vm *vm, uint32_t seed) {",
        "    uint64_t state = adv_seed_state(seed);",
        "    for (uint32_t i = 1; i < 32; ++i) {",
        "        vm->x[i] = (uint32_t)adv_next_u64(&state);",
        "    }",
        "    for (uint32_t i = 0; i < 1024; ++i) {",
        "        vm->mem[i] = (uint8_t)(adv_next_u64(&state) & 0xFFu);",
        "    }",
        "}",
        "",
        "static uint64_t adv_hash(const Rv32Vm *vm) {",
        "    uint64_t h = 0xCBF29CE484222325ULL;",
        "    for (uint32_t i = 0; i < 32; ++i) {",
        "        for (uint32_t k = 0; k < 4; ++k) {",
        "            h ^= (uint8_t)((vm->x[i] >> (8u * k)) & 0xFFu);",
        "            h *= 0x100000001B3ULL;",
        "        }",
        "    }",
        "    for (uint32_t i = 0; i < 1024; ++i) {",
        "        h ^= vm->mem[i];",
        "        h *= 0x100000001B3ULL;",
        "    }",
        "    return h;",
        "}",
        "",
        "struct AdvStepCase {",
        "    uint32_t insn;",
        "    uint32_t seed;",
        "    int64_t rc;",
        "    uint32_t pc;",
        "    uint32_t halted;",
        "    int64_t trap;",
        "    uint64_t cycles;",
        "    uint64_t hash;",
        "};",
        "",
        "struct AdvMemCase {",
        "    uint32_t insn;",
        "    uint32_t base;",
        "    uint32_t seed;",
        "    int64_t rc;",
        "    uint32_t pc;",
        "    uint32_t halted;",
        "    int64_t trap;",
        "    uint64_t cycles;",
        "    uint64_t hash;",
        "};",
        "",
        "struct AdvTruncCase {",
        "    uint32_t word;",
        "    uint32_t seed;",
        "    uint32_t keep;",
        "    int64_t rc;",
        "    uint32_t pc;",
        "    uint32_t halted;",
        "    int64_t trap;",
        "    uint64_t cycles;",
        "    uint64_t hash;",
        "};",
        "",
        "struct AdvProgramCase {",
        "    uint32_t off;",
        "    uint32_t len;",
        "    uint32_t seed;",
        "    uint32_t max_steps;",
        "    int64_t rc;",
        "    uint32_t pc;",
        "    uint32_t halted;",
        "    int64_t trap;",
        "    uint64_t cycles;",
        "    uint64_t hash;",
        "};",
        "",
        "struct AdvLoadCase {",
        "    uint32_t addr;",
        "    uint32_t len;",
        "    int64_t rc;",
        "    uint64_t hash;",
        "};",
        "",
    ]
    lines.extend(_render_step_cases("ADV_MAGIC_CASES", _rv32_magic_cases()))
    lines.append("")
    lines.extend(_render_step_cases("ADV_RANDOM_STEP_CASES", _rv32_random_step_cases()))
    lines.append("")
    lines.extend(_render_mem_cases(_rv32_mem_cases()))
    lines.append("")
    lines.extend(_render_trunc_cases(_rv32_trunc_cases()))
    lines.append("")
    prog_entries, prog_blob = _rv32_program_cases()
    lines.extend(_render_program_cases(prog_entries, prog_blob))
    lines.append("")
    lines.extend(_render_load_cases(_rv32_load_cases()))
    lines.append("")
    lines.append(f"static const uint64_t ADV_RECOVERY_HASH = 0x{_rv32_recovery_hash():016X}ULL;")
    lines.append("")
    lines.extend(
        [
            "static void adv_check_step_cases(const struct AdvStepCase *cases, size_t count) {",
            "    for (size_t i = 0; i < count; ++i) {",
            "        Rv32Vm vm;",
            "        rv32_init(&vm);",
            "        adv_fill_state(&vm, cases[i].seed);",
            "        load_word(&vm, 0, cases[i].insn);",
            "        int64_t rc = rv32_step(&vm);",
            "        assert(rc == cases[i].rc);",
            "        assert(rv32_get_pc(&vm) == cases[i].pc);",
            "        assert(rv32_is_halted(&vm) == cases[i].halted);",
            "        assert(rv32_trap_value(&vm) == cases[i].trap);",
            "        assert(vm.cycles == cases[i].cycles);",
            "        assert(adv_hash(&vm) == cases[i].hash);",
            "        if (cases[i].halted != 0) {",
            "            assert(rv32_step(&vm) == RV_STEP_HALT);",
            "            assert(rv32_get_pc(&vm) == cases[i].pc);",
            "            assert(rv32_trap_value(&vm) == cases[i].trap);",
            "            assert(vm.cycles == cases[i].cycles);",
            "            assert(adv_hash(&vm) == cases[i].hash);",
            "        }",
            "    }",
            "}",
            "",
            "static void adv_check_mem_cases(const struct AdvMemCase *cases, size_t count) {",
            "    for (size_t i = 0; i < count; ++i) {",
            "        Rv32Vm vm;",
            "        rv32_init(&vm);",
            "        adv_fill_state(&vm, cases[i].seed);",
            "        rv32_set_reg(&vm, 1, cases[i].base);",
            "        load_word(&vm, 0, cases[i].insn);",
            "        int64_t rc = rv32_step(&vm);",
            "        assert(rc == cases[i].rc);",
            "        assert(rv32_get_pc(&vm) == cases[i].pc);",
            "        assert(rv32_is_halted(&vm) == cases[i].halted);",
            "        assert(rv32_trap_value(&vm) == cases[i].trap);",
            "        assert(vm.cycles == cases[i].cycles);",
            "        assert(adv_hash(&vm) == cases[i].hash);",
            "        if (cases[i].halted != 0) {",
            "            assert(rv32_step(&vm) == RV_STEP_HALT);",
            "            assert(adv_hash(&vm) == cases[i].hash);",
            "        }",
            "    }",
            "}",
            "",
            "static void adv_check_trunc_cases(const struct AdvTruncCase *cases, size_t count) {",
            "    for (size_t i = 0; i < count; ++i) {",
            "        Rv32Vm vm;",
            "        rv32_init(&vm);",
            "        adv_fill_regs(&vm, cases[i].seed);",
            "        uint8_t bytes[4] = {",
            "            (uint8_t)(cases[i].word & 0xFFu),",
            "            (uint8_t)((cases[i].word >> 8) & 0xFFu),",
            "            (uint8_t)((cases[i].word >> 16) & 0xFFu),",
            "            (uint8_t)((cases[i].word >> 24) & 0xFFu),",
            "        };",
            "        assert(rv32_load(&vm, 0u, bytes, cases[i].keep) == RV_STEP_OK);",
            "        int64_t rc = rv32_step(&vm);",
            "        assert(rc == cases[i].rc);",
            "        assert(rv32_get_pc(&vm) == cases[i].pc);",
            "        assert(rv32_is_halted(&vm) == cases[i].halted);",
            "        assert(rv32_trap_value(&vm) == cases[i].trap);",
            "        assert(vm.cycles == cases[i].cycles);",
            "        assert(adv_hash(&vm) == cases[i].hash);",
            "    }",
            "}",
            "",
            "static void adv_check_program_cases(",
            "    const uint8_t *blob, const struct AdvProgramCase *cases, size_t count",
            ") {",
            "    for (size_t i = 0; i < count; ++i) {",
            "        Rv32Vm vm;",
            "        rv32_init(&vm);",
            "        adv_fill_state(&vm, cases[i].seed);",
            "        assert(rv32_load(&vm, 0u, blob + cases[i].off, cases[i].len) == RV_STEP_OK);",
            "        int64_t rc = rv32_run(&vm, cases[i].max_steps);",
            "        assert(rc == cases[i].rc);",
            "        assert(rv32_get_pc(&vm) == cases[i].pc);",
            "        assert(rv32_is_halted(&vm) == cases[i].halted);",
            "        assert(rv32_trap_value(&vm) == cases[i].trap);",
            "        assert(vm.cycles == cases[i].cycles);",
            "        assert(adv_hash(&vm) == cases[i].hash);",
            "    }",
            "}",
            "",
            "static void adv_check_load_cases(const struct AdvLoadCase *cases, size_t count) {",
            "    uint8_t src[1025];",
            "    for (size_t i = 0; i < sizeof(src); ++i) {",
            "        src[i] = (uint8_t)((i * 37u + 11u) & 0xFFu);",
            "    }",
            "    for (size_t i = 0; i < count; ++i) {",
            "        Rv32Vm vm;",
            "        rv32_init(&vm);",
            "        for (uint32_t j = 0; j < 1024; ++j) {",
            "            vm.mem[j] = (uint8_t)((j * 17u + 0x5Au) & 0xFFu);",
            "        }",
            "        uint64_t before = adv_hash(&vm);",
            "        int64_t rc = rv32_load(&vm, cases[i].addr, src, cases[i].len);",
            "        assert(rc == cases[i].rc);",
            "        assert(adv_hash(&vm) == cases[i].hash);",
            "        if (rc != RV_STEP_OK) {",
            "            assert(adv_hash(&vm) == before);",
            "        }",
            "        assert(rv32_is_halted(&vm) == 0);",
            "        assert(rv32_get_pc(&vm) == 0);",
            "        assert(rv32_trap_value(&vm) == 0);",
            "        assert(vm.cycles == 0);",
            "    }",
            "}",
            "",
            "static void adv_check_boundary_streams(void) {",
            "    Rv32Vm vm;",
            "    rv32_init(&vm);",
            "    load_word(&vm, 1020, enc_i(1, 0, 0, 1, 0x13));",
            "    rv32_set_pc(&vm, 1020);",
            "    assert(rv32_step(&vm) == RV_STEP_OK);",
            "    assert(rv32_get_reg(&vm, 1) == 1);",
            "    assert(rv32_get_pc(&vm) == 1024);",
            "    assert(vm.cycles == 1);",
            "    assert(rv32_step(&vm) == RV_TRAP_IMEM);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_IMEM);",
            "    assert(rv32_get_pc(&vm) == 1024 && vm.cycles == 1);",
            "",
            "    static const uint32_t bad_pcs[] = {",
            "        1u, 2u, 3u, 5u, 1019u, 1021u, 1022u, 1023u, 1024u, 1025u, 2048u,",
            "        0x7FFFFFFFu, 0x80000000u, 0xFFFFFFFCu, 0xFFFFFFFDu, 0xFFFFFFFFu,",
            "    };",
            "    for (size_t i = 0; i < sizeof(bad_pcs) / sizeof(bad_pcs[0]); ++i) {",
            "        rv32_init(&vm);",
            "        rv32_set_pc(&vm, bad_pcs[i]);",
            "        assert(rv32_step(&vm) == RV_TRAP_IMEM);",
            "        assert(rv32_get_pc(&vm) == bad_pcs[i]);",
            "        assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_IMEM);",
            "        assert(vm.cycles == 0);",
            "        assert(rv32_step(&vm) == RV_STEP_HALT);",
            "    }",
            "",
            "    rv32_init(&vm);",
            "    rv32_set_pc(&vm, 1020);",
            "    assert(rv32_step(&vm) == RV_TRAP_ILLEGAL);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_ILLEGAL);",
            "    static const uint8_t tail_bytes[] = {0x93u, 0x00u, 0x10u, 0x00u};",
            "    for (uint32_t keep = 1; keep <= 4; ++keep) {",
            "        rv32_init(&vm);",
            "        assert(rv32_load(&vm, 1020u, tail_bytes, keep) == RV_STEP_OK);",
            "        rv32_set_pc(&vm, 1020);",
            "        assert(rv32_step(&vm) == RV_STEP_OK);",
            "        assert(rv32_get_pc(&vm) == 1024);",
            "        assert(rv32_step(&vm) == RV_TRAP_IMEM);",
            "        assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_IMEM);",
            "    }",
            '    printf("[fmx_rv32i_vm] PASS: truncated/malformed stream boundaries: "',
            '           "%zu bad PCs + 4 partial tails\\n",',
            "           sizeof(bad_pcs) / sizeof(bad_pcs[0]));",
            "}",
            "",
            "static void adv_assert_recovery_program(void) {",
            "    Rv32Vm vm;",
            "    rv32_init(&vm);",
            "    const uint32_t prog[] = {",
            "        enc_i(1, 0, 0, 1, 0x13),",
            "        enc_i(2, 1, 0, 1, 0x13),",
            "        enc_i(4, 1, 0, 1, 0x13),",
            "        enc_s(64, 1, 0, 2, 0x23),",
            "        0x00100073u,",
            "    };",
            "    for (uint32_t i = 0; i < sizeof(prog) / sizeof(prog[0]); ++i) {",
            "        load_word(&vm, i * 4, prog[i]);",
            "    }",
            "    assert(rv32_run(&vm, 64) == 5);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == 0);",
            "    assert(rv32_get_pc(&vm) == 20 && vm.cycles == 5);",
            "    assert(rv32_get_reg(&vm, 1) == 7);",
            "    assert(vm.mem[64] == 7 && vm.mem[65] == 0 && vm.mem[66] == 0 && vm.mem[67] == 0);",
            "    assert(adv_hash(&vm) == ADV_RECOVERY_HASH);",
            "}",
            "",
            "static void adv_check_trap_recovery(void) {",
            "    Rv32Vm vm;",
            "    int scenarios = 0;",
            "",
            "    rv32_init(&vm);",
            "    load_word(&vm, 0, 0x00000000u);",
            "    assert(rv32_run(&vm, 16) == RV_TRAP_ILLEGAL);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_ILLEGAL);",
            "    assert(rv32_get_pc(&vm) == 0 && vm.cycles == 0);",
            "    assert(rv32_step(&vm) == RV_STEP_HALT);",
            "    assert(rv32_run(&vm, 16) == 1);",
            "    assert(rv32_trap_value(&vm) == RV_TRAP_ILLEGAL);",
            "    rv32_set_pc(&vm, 4);",
            "    assert(rv32_step(&vm) == RV_STEP_HALT);",
            "    assert(rv32_get_pc(&vm) == 4);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    load_word(&vm, 0, enc_i(1, 0, 0, 1, 0x13));",
            "    rv32_set_pc(&vm, 2);",
            "    assert(rv32_run(&vm, 8) == RV_TRAP_IMEM);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_IMEM);",
            "    assert(rv32_get_pc(&vm) == 2 && vm.cycles == 0);",
            "    assert(rv32_get_reg(&vm, 1) == 0);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    rv32_set_pc(&vm, 1024);",
            "    assert(rv32_run(&vm, 8) == RV_TRAP_IMEM);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_IMEM);",
            "    assert(rv32_get_pc(&vm) == 1024 && vm.cycles == 0);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    load_word(&vm, 0, enc_i(0, 1, 1, 2, 0x03));",
            "    rv32_set_reg(&vm, 1, 101);",
            "    rv32_set_reg(&vm, 2, 0x12345678u);",
            "    assert(rv32_run(&vm, 8) == RV_TRAP_ALIGN);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_ALIGN);",
            "    assert(rv32_get_reg(&vm, 2) == 0x12345678u);",
            "    assert(rv32_get_pc(&vm) == 0 && vm.cycles == 0);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    load_word(&vm, 0, enc_i(0, 1, 2, 2, 0x03));",
            "    rv32_set_reg(&vm, 1, 1024);",
            "    rv32_set_reg(&vm, 2, 0x89ABCDEFu);",
            "    assert(rv32_run(&vm, 8) == RV_TRAP_MEM);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_MEM);",
            "    assert(rv32_get_reg(&vm, 2) == 0x89ABCDEFu);",
            "    assert(rv32_get_pc(&vm) == 0 && vm.cycles == 0);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    load_word(&vm, 0, enc_s(0, 2, 1, 2, 0x23));",
            "    rv32_set_reg(&vm, 1, 1024);",
            "    rv32_set_reg(&vm, 2, 0xDEADBEEFu);",
            "    uint64_t before = adv_hash(&vm);",
            "    assert(rv32_run(&vm, 8) == RV_TRAP_MEM);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_MEM);",
            "    assert(adv_hash(&vm) == before);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    const uint32_t timeout_prog[] = {",
            "        enc_i(1, 0, 0, 1, 0x13),",
            "        enc_i(2, 1, 0, 1, 0x13),",
            "        enc_i(4, 1, 0, 1, 0x13),",
            "        enc_s(64, 1, 0, 2, 0x23),",
            "        0x00100073u,",
            "    };",
            "    for (uint32_t i = 0; i < sizeof(timeout_prog) / sizeof(timeout_prog[0]); ++i) {",
            "        load_word(&vm, i * 4, timeout_prog[i]);",
            "    }",
            "    assert(rv32_run(&vm, 3) == RV_TRAP_TIMEOUT);",
            "    assert(rv32_is_halted(&vm) == 0 && rv32_trap_value(&vm) == 0);",
            "    assert(rv32_get_pc(&vm) == 12 && vm.cycles == 3);",
            "    assert(rv32_get_reg(&vm, 1) == 7);",
            "    assert(rv32_run(&vm, 10) == 2);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == 0);",
            "    assert(rv32_get_pc(&vm) == 20 && vm.cycles == 5);",
            "    assert(rv32_get_reg(&vm, 1) == 7 && vm.mem[64] == 7);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    load_word(&vm, 0, enc_j(0, 0, 0x6F));",
            "    assert(rv32_run(&vm, 0) == RV_TRAP_TIMEOUT);",
            "    assert(vm.cycles == 0 && rv32_is_halted(&vm) == 0);",
            "    assert(rv32_run(&vm, 8) == RV_TRAP_TIMEOUT);",
            "    assert(vm.cycles == 8 && rv32_get_pc(&vm) == 0 && rv32_is_halted(&vm) == 0);",
            "    assert(rv32_run(&vm, 4) == RV_TRAP_TIMEOUT);",
            "    assert(vm.cycles == 12 && rv32_get_pc(&vm) == 0);",
            "    load_word(&vm, 0, 0x00100073u);",
            "    assert(rv32_run(&vm, 4) == 1);",
            "    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == 0);",
            "    assert(vm.cycles == 13 && rv32_get_pc(&vm) == 4);",
            "    assert(rv32_run(&vm, 0) == 0);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    uint8_t one = 0xAAu;",
            "    assert(rv32_load(&vm, 1024u, &one, 1) == RV_TRAP_MEM);",
            "    assert(rv32_is_halted(&vm) == 0 && rv32_trap_value(&vm) == 0);",
            "    assert(rv32_get_pc(&vm) == 0 && vm.cycles == 0);",
            "    assert(rv32_get_reg(&vm, 1) == 0);",
            "    adv_assert_recovery_program();",
            "    ++scenarios;",
            "",
            "    rv32_init(&vm);",
            "    rv32_set_reg(&vm, 1, 0x11223344u);",
            "    rv32_set_reg(&vm, 0, 0xFFFFFFFFu);",
            "    rv32_set_reg(&vm, 32, 0xFFFFFFFFu);",
            "    rv32_set_reg(&vm, 33, 0xFFFFFFFFu);",
            "    rv32_set_reg(&vm, 0xFFFFFFFFu, 0xFFFFFFFFu);",
            "    assert(rv32_get_reg(&vm, 0) == 0);",
            "    assert(rv32_get_reg(&vm, 1) == 0x11223344u);",
            "    assert(rv32_get_reg(&vm, 32) == 0);",
            "    assert(rv32_get_reg(&vm, 33) == 0);",
            "    assert(rv32_get_reg(&vm, 0xFFFFFFFFu) == 0);",
            "    ++scenarios;",
            "",
            '    printf("[fmx_rv32i_vm] PASS: trap recovery + register bounds: %d sequences\\n",',
            "           scenarios);",
            "}",
            "",
            "static void run_rv32_adversarial(void) {",
            "    adv_check_step_cases(",
            "        ADV_MAGIC_CASES, sizeof(ADV_MAGIC_CASES) / sizeof(ADV_MAGIC_CASES[0]));",
            '    printf("[fmx_rv32i_vm] PASS: invalid opcode/magic differential corpus: "',
            '           "%zu cases\\n",',
            "           sizeof(ADV_MAGIC_CASES) / sizeof(ADV_MAGIC_CASES[0]));",
            "    adv_check_step_cases(",
            "        ADV_RANDOM_STEP_CASES,",
            "        sizeof(ADV_RANDOM_STEP_CASES) / sizeof(ADV_RANDOM_STEP_CASES[0]));",
            '    printf("[fmx_rv32i_vm] PASS: random instruction differential corpus: "',
            '           "%zu cases\\n",',
            "           sizeof(ADV_RANDOM_STEP_CASES) / sizeof(ADV_RANDOM_STEP_CASES[0]));",
            "    adv_check_mem_cases(",
            "        ADV_MEM_CASES, sizeof(ADV_MEM_CASES) / sizeof(ADV_MEM_CASES[0]));",
            '    printf("[fmx_rv32i_vm] PASS: OOB/alignment memory differential corpus: "',
            '           "%zu cases\\n",',
            "           sizeof(ADV_MEM_CASES) / sizeof(ADV_MEM_CASES[0]));",
            "    adv_check_trunc_cases(",
            "        ADV_TRUNC_CASES, sizeof(ADV_TRUNC_CASES) / sizeof(ADV_TRUNC_CASES[0]));",
            '    printf("[fmx_rv32i_vm] PASS: truncated/malformed prefix corpus: "',
            '           "%zu cases\\n",',
            "           sizeof(ADV_TRUNC_CASES) / sizeof(ADV_TRUNC_CASES[0]));",
            "    adv_check_boundary_streams();",
            "    adv_check_program_cases(",
            "        ADV_PROGRAM_BLOB, ADV_PROGRAM_CASES,",
            "        sizeof(ADV_PROGRAM_CASES) / sizeof(ADV_PROGRAM_CASES[0]));",
            '    printf("[fmx_rv32i_vm] PASS: random program differential corpus: "',
            '           "%zu programs\\n",',
            "           sizeof(ADV_PROGRAM_CASES) / sizeof(ADV_PROGRAM_CASES[0]));",
            "    adv_check_load_cases(",
            "        ADV_LOAD_CASES, sizeof(ADV_LOAD_CASES) / sizeof(ADV_LOAD_CASES[0]));",
            '    printf("[fmx_rv32i_vm] PASS: rv32_load bounds corpus: %zu cases\\n",',
            "           sizeof(ADV_LOAD_CASES) / sizeof(ADV_LOAD_CASES[0]));",
            "    adv_check_trap_recovery();",
            "}",
        ]
    )
    return "\n".join(lines)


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

/* __RV32_ADVERSARIAL_CORPUS__ */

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
    /* Misaligned JAL must trap without clobbering rd */
    start(&vm, 0x002000EFu); /* jal x1, +2 */
    rv32_set_reg(&vm, 1, 0xDEADBEEFu);
    assert(rv32_step(&vm) == RV_TRAP_IMEM);
    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_IMEM);
    assert(rv32_get_pc(&vm) == 0 && rv32_get_reg(&vm, 1) == 0xDEADBEEFu);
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
    start(&vm, 0x00008073u); /* SYSTEM rs1=1, imm=0 illegal */
    assert(rv32_step(&vm) == RV_TRAP_ILLEGAL);
    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_ILLEGAL);
    start(&vm, 0x00108073u); /* SYSTEM rs1=1, imm=1 illegal */
    assert(rv32_step(&vm) == RV_TRAP_ILLEGAL);
    assert(rv32_is_halted(&vm) == 1 && rv32_trap_value(&vm) == RV_TRAP_ILLEGAL);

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

    /* Deterministic fixed-seed adversarial corpus + Python reference differential */
    run_rv32_adversarial();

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
        host_c.write_text(
            HOST_C_SOURCE.replace("/* __RV32_ADVERSARIAL_CORPUS__ */", _render_rv32_adversarial()),
            encoding="utf-8",
        )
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
