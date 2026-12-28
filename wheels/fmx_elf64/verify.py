#!/usr/bin/env python3
"""End-to-end adversarial verification for pure-Fermix ELF64 header & PT_LOAD parser."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_elf64.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t (*fn_u64_t)(void);
typedef void (*fn_state_t)(void *);
typedef int64_t (*fn_push_t)(void *, int64_t);
typedef int64_t (*fn_i64_t)(void *);
typedef uint64_t (*fn_q_u64_t)(void *);
typedef uint64_t (*fn_seg_u64_t)(void *, int64_t);

static void *must_sym(void *handle, const char *name) {
    void *sym = dlsym(handle, name);
    if (sym == nullptr) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
        exit(1);
    }
    return sym;
}

static void put_u16(uint8_t *buf, size_t off, uint16_t v) {
    buf[off] = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
}

static void put_u32(uint8_t *buf, size_t off, uint32_t v) {
    buf[off] = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void put_u64(uint8_t *buf, size_t off, uint64_t v) {
    put_u32(buf, off, (uint32_t)(v & 0xFFFFFFFFULL));
    put_u32(buf, off + 4, (uint32_t)(v >> 32));
}

static void write_ehdr(
    uint8_t *buf,
    uint16_t e_type,
    uint16_t e_machine,
    uint64_t e_entry,
    uint64_t e_phoff,
    uint16_t e_phnum
) {
    memset(buf, 0, 64);
    buf[0] = 0x7F;
    buf[1] = 'E';
    buf[2] = 'L';
    buf[3] = 'F';
    buf[4] = 2;  // ELFCLASS64
    buf[5] = 1;  // ELFDATA2LSB
    buf[6] = 1;  // EV_CURRENT
    put_u16(buf, 16, e_type);
    put_u16(buf, 18, e_machine);
    put_u32(buf, 20, 1);  // EV_CURRENT
    put_u64(buf, 24, e_entry);
    put_u64(buf, 32, e_phoff);
    put_u16(buf, 52, 64);  // e_ehsize
    put_u16(buf, 54, 56);  // e_phentsize
    put_u16(buf, 56, e_phnum);
}

static void write_phdr(
    uint8_t *buf,
    size_t off,
    uint32_t p_type,
    uint32_t p_flags,
    uint64_t p_offset,
    uint64_t p_vaddr,
    uint64_t p_filesz,
    uint64_t p_memsz,
    uint64_t p_align
) {
    memset(buf + off, 0, 56);
    put_u32(buf, off, p_type);
    put_u32(buf, off + 4, p_flags);
    put_u64(buf, off + 8, p_offset);
    put_u64(buf, off + 16, p_vaddr);
    put_u64(buf, off + 24, p_vaddr);
    put_u64(buf, off + 32, p_filesz);
    put_u64(buf, off + 40, p_memsz);
    put_u64(buf, off + 48, p_align);
}

static int64_t feed_and_parse(
    void *p,
    fn_state_t fn_reset,
    fn_push_t fn_push,
    fn_i64_t fn_parse,
    const uint8_t *img,
    size_t len
) {
    fn_reset(p);
    for (size_t i = 0; i < len; i++) {
        assert(fn_push(p, (int64_t)img[i]) == 0);
    }
    return fn_parse(p);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (handle == nullptr) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", argv[1], dlerror());
        return 1;
    }

    fn_u64_t fn_size = nullptr;
    fn_u64_t fn_align = nullptr;
    fn_state_t fn_init = nullptr;
    fn_state_t fn_reset = nullptr;
    fn_push_t fn_push = nullptr;
    fn_i64_t fn_parse = nullptr;
    fn_i64_t fn_is_valid = nullptr;
    fn_q_u64_t fn_entry = nullptr;
    fn_q_u64_t fn_machine = nullptr;
    fn_q_u64_t fn_type = nullptr;
    fn_i64_t fn_load_count = nullptr;
    fn_seg_u64_t fn_seg_vaddr = nullptr;
    fn_seg_u64_t fn_seg_offset = nullptr;
    fn_seg_u64_t fn_seg_filesz = nullptr;
    fn_seg_u64_t fn_seg_memsz = nullptr;
    fn_seg_u64_t fn_seg_flags = nullptr;
    fn_seg_u64_t fn_seg_align = nullptr;

    void *s_size = must_sym(handle, "elf64_state_size");
    void *s_align = must_sym(handle, "elf64_state_align");
    void *s_init = must_sym(handle, "elf64_init");
    void *s_reset = must_sym(handle, "elf64_reset");
    void *s_push = must_sym(handle, "elf64_push_byte");
    void *s_parse = must_sym(handle, "elf64_parse");
    void *s_valid = must_sym(handle, "elf64_is_valid");
    void *s_entry = must_sym(handle, "elf64_entry");
    void *s_machine = must_sym(handle, "elf64_machine");
    void *s_type = must_sym(handle, "elf64_type");
    void *s_lcnt = must_sym(handle, "elf64_load_count");
    void *s_vaddr = must_sym(handle, "elf64_seg_vaddr");
    void *s_off = must_sym(handle, "elf64_seg_offset");
    void *s_fsz = must_sym(handle, "elf64_seg_filesz");
    void *s_msz = must_sym(handle, "elf64_seg_memsz");
    void *s_flg = must_sym(handle, "elf64_seg_flags");
    void *s_aln = must_sym(handle, "elf64_seg_align");

    memcpy(&fn_size, &s_size, sizeof(fn_size));
    memcpy(&fn_align, &s_align, sizeof(fn_align));
    memcpy(&fn_init, &s_init, sizeof(fn_init));
    memcpy(&fn_reset, &s_reset, sizeof(fn_reset));
    memcpy(&fn_push, &s_push, sizeof(fn_push));
    memcpy(&fn_parse, &s_parse, sizeof(fn_parse));
    memcpy(&fn_is_valid, &s_valid, sizeof(fn_is_valid));
    memcpy(&fn_entry, &s_entry, sizeof(fn_entry));
    memcpy(&fn_machine, &s_machine, sizeof(fn_machine));
    memcpy(&fn_type, &s_type, sizeof(fn_type));
    memcpy(&fn_load_count, &s_lcnt, sizeof(fn_load_count));
    memcpy(&fn_seg_vaddr, &s_vaddr, sizeof(fn_seg_vaddr));
    memcpy(&fn_seg_offset, &s_off, sizeof(fn_seg_offset));
    memcpy(&fn_seg_filesz, &s_fsz, sizeof(fn_seg_filesz));
    memcpy(&fn_seg_memsz, &s_msz, sizeof(fn_seg_memsz));
    memcpy(&fn_seg_flags, &s_flg, sizeof(fn_seg_flags));
    memcpy(&fn_seg_align, &s_aln, sizeof(fn_seg_align));

    size_t sz = (size_t)fn_size();
    size_t al = (size_t)fn_align();
    if (al < 8) {
        al = 8;
    }
    size_t alloc_sz = ((sz + al - 1) / al) * al;
    void *p = aligned_alloc(al, alloc_sz);
    assert(p != nullptr);
    fn_init(p);

    uint8_t img[1024];
    int cases = 0;

    // 1. Valid x86_64 ET_EXEC with RX .text + RW .data/.bss + PT_NOTE
    memset(img, 0, sizeof(img));
    write_ehdr(img, 2, 62, 0x400200ULL, 64, 3);
    write_phdr(img, 64, 1, 5, 0x200, 0x400200ULL, 128, 128, 0x1000);       // PT_LOAD RX
    write_phdr(img, 120, 4, 4, 0x280, 0x400280ULL, 16, 16, 4);             // PT_NOTE (ignored)
    write_phdr(img, 176, 1, 6, 0x300, 0x401300ULL, 64, 256, 0x1000);       // PT_LOAD RW + .bss
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, img, 1024) == 0);
    assert(fn_is_valid(p) == 1);
    assert(fn_entry(p) == 0x400200ULL);
    assert(fn_machine(p) == 62);
    assert(fn_type(p) == 2);
    assert(fn_load_count(p) == 2);
    assert(fn_seg_vaddr(p, 0) == 0x400200ULL && fn_seg_flags(p, 0) == 5);
    assert(fn_seg_offset(p, 1) == 0x300 && fn_seg_filesz(p, 1) == 64 && fn_seg_memsz(p, 1) == 256);
    assert(fn_seg_align(p, 1) == 0x1000);
    assert(fn_seg_vaddr(p, -1) == 0 && fn_seg_vaddr(p, 2) == 0);
    cases++;

    // 2. Valid RISC-V 64 ET_DYN & AArch64 ET_EXEC
    memset(img, 0, sizeof(img));
    write_ehdr(img, 3, 243, 0x10100ULL, 64, 1);
    write_phdr(img, 64, 1, 5, 0x100, 0x10100ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, img, 512) == 0);
    assert(fn_machine(p) == 243 && fn_type(p) == 3);
    cases++;

    put_u16(img, 16, 2);
    put_u16(img, 18, 183);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, img, 512) == 0);
    assert(fn_machine(p) == 183);
    cases++;

    // --- Adversarial malformed ELF64 rejections ---

    // 3. Truncated < 64B -> ERR_TOO_SHORT (-2)
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, img, 63) == -2);
    assert(fn_is_valid(p) == 0);
    cases++;

    // 4. Bad magic -> ERR_BAD_MAGIC (-3)
    uint8_t bad[512];
    memcpy(bad, img, 512);
    bad[0] = 0x7E;
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -3);
    cases++;

    // 5. ELF32 class -> ERR_BAD_CLASS (-4)
    memcpy(bad, img, 512);
    bad[4] = 1;
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -4);
    cases++;

    // 6. Big-endian -> ERR_BAD_ENDIAN (-5)
    memcpy(bad, img, 512);
    bad[5] = 2;
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -5);
    cases++;

    // 7. Bad ident version & e_version -> ERR_BAD_VERSION (-6)
    memcpy(bad, img, 512);
    bad[6] = 2;
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -6);
    memcpy(bad, img, 512);
    put_u32(bad, 20, 0);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -6);
    cases += 2;

    // 8. ET_REL -> ERR_BAD_TYPE (-7)
    memcpy(bad, img, 512);
    put_u16(bad, 16, 1);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -7);
    cases++;

    // 9. Unsupported machine (EM_386=3) -> ERR_BAD_MACHINE (-8)
    memcpy(bad, img, 512);
    put_u16(bad, 18, 3);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -8);
    cases++;

    // 10. Wrong e_ehsize / e_phentsize / e_phnum -> -9, -10, -11
    memcpy(bad, img, 512);
    put_u16(bad, 52, 52);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -9);
    memcpy(bad, img, 512);
    put_u16(bad, 54, 32);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -10);
    memcpy(bad, img, 512);
    put_u16(bad, 56, 0);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -11);
    memcpy(bad, img, 512);
    put_u16(bad, 56, 65);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -11);
    cases += 4;

    // 11. PHDR table integer overflow (e_phoff = UINT64_MAX - 16) -> ERR_PHDR_BOUNDS (-12)
    memcpy(bad, img, 512);
    put_u64(bad, 32, UINT64_MAX - 16ULL);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -12);
    // PHDR table overlapping ehdr (e_phoff = 32) -> ERR_PHDR_BOUNDS (-12)
    memcpy(bad, img, 512);
    put_u64(bad, 32, 32);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -12);
    cases += 2;

    // 12. p_filesz > p_memsz -> ERR_FILESZ_GT_MEMSZ (-13)
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 5, 0x100, 0x10100ULL, 96, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -13);
    cases++;

    // 13. p_offset + p_filesz overflow / OOB -> ERR_SEG_FILE_BOUNDS (-14)
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 5, 0x100, 0x10100ULL, 257, 257, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -14);
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 5, UINT64_MAX - 8ULL, 0x10100ULL, 16, 16, 0);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -14);
    cases += 2;

    // 14. p_vaddr + p_memsz u64 wraparound -> ERR_SEG_VADDR_OVERFLOW (-15)
    memcpy(bad, img, 512);
    write_ehdr(bad, 2, 62, UINT64_MAX - 16ULL, 64, 1);
    write_phdr(bad, 64, 1, 5, 0x100, UINT64_MAX - 31ULL, 16, 64, 0);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -15);
    cases++;

    // 15. Non-power-of-2 p_align -> ERR_SEG_BAD_ALIGN (-16)
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 5, 0x100, 0x10100ULL, 64, 64, 0x3000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -16);
    cases++;

    // 16. Alignment congruence violation (p_offset % align != p_vaddr % align) -> -17
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 5, 0x100, 0x10200ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -17);
    cases++;

    // 17. Overlapping PT_LOAD virtual ranges -> ERR_SEG_OVERLAP (-18)
    memset(bad, 0, sizeof(bad));
    write_ehdr(bad, 2, 62, 0x400200ULL, 64, 2);
    write_phdr(bad, 64, 1, 5, 0x100, 0x400100ULL, 64, 0x200, 0x1000);
    write_phdr(bad, 120, 1, 6, 0x180, 0x400280ULL, 64, 0x100, 0x100);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -18);
    cases++;

    // 18. W^X violation (PF_W | PF_X) -> ERR_WX_VIOLATION (-20)
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 7, 0x100, 0x10100ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -20);
    cases++;

    // 19. Entry point outside executable PT_LOAD -> ERR_ENTRY_OUT_OF_RANGE (-21)
    memcpy(bad, img, 512);
    put_u64(bad, 24, 0x999999ULL);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -21);
    // Entry point inside non-executable RW PT_LOAD -> ERR_ENTRY_OUT_OF_RANGE (-21)
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 6, 0x100, 0x10100ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -21);
    cases += 2;

    // 20. Zero PT_LOAD segments (only PT_NOTE) -> ERR_NO_LOAD_SEGS (-22)
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 4, 4, 0x100, 0x10100ULL, 16, 16, 4);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -22);
    cases++;

    // 21. Buffer capacity enforcement (>4096B -> ERR_BUF_FULL -1)
    fn_reset(p);
    for (int i = 0; i < 4096; i++) {
        assert(fn_push(p, 0) == 0);
    }
    assert(fn_push(p, 0) == -1);
    cases++;

    // 22. Fail-closed partial commit: valid RX seg 0 + WX seg 1 -> ERR_WX_VIOLATION (-20)
    memset(bad, 0, sizeof(bad));
    write_ehdr(bad, 2, 62, 0x400100ULL, 64, 2);
    write_phdr(bad, 64, 1, 5, 0x100, 0x400100ULL, 64, 64, 0x1000);
    write_phdr(bad, 120, 1, 7, 0x180, 0x401180ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -20);
    assert(fn_is_valid(p) == 0);
    assert(fn_entry(p) == 0 && fn_machine(p) == 0 && fn_type(p) == 0 && fn_load_count(p) == 0);
    assert(fn_seg_vaddr(p, 0) == 0 && fn_seg_offset(p, 0) == 0);
    assert(fn_seg_filesz(p, 0) == 0 && fn_seg_memsz(p, 0) == 0);
    assert(fn_seg_flags(p, 0) == 0 && fn_seg_align(p, 0) == 0);
    cases++;

    // 23. Fail-closed partial commit: valid RX seg 0 + bad entry -> ERR_ENTRY_OUT_OF_RANGE (-21)
    memset(bad, 0, sizeof(bad));
    write_ehdr(bad, 2, 62, 0x999999ULL, 64, 1);
    write_phdr(bad, 64, 1, 5, 0x100, 0x400100ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -21);
    assert(fn_is_valid(p) == 0);
    assert(fn_entry(p) == 0 && fn_machine(p) == 0 && fn_type(p) == 0 && fn_load_count(p) == 0);
    assert(fn_seg_vaddr(p, 0) == 0 && fn_seg_offset(p, 0) == 0);
    assert(fn_seg_filesz(p, 0) == 0 && fn_seg_memsz(p, 0) == 0);
    assert(fn_seg_flags(p, 0) == 0 && fn_seg_align(p, 0) == 0);
    cases++;

    // 24. Post-mutation stale-metadata fail-closed: valid parse then push byte clears valid
    memset(img, 0, sizeof(img));
    write_ehdr(img, 2, 62, 0x400100ULL, 64, 1);
    write_phdr(img, 64, 1, 5, 0x100, 0x400100ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, img, 512) == 0);
    assert(fn_is_valid(p) == 1);
    assert(fn_entry(p) == 0x400100ULL && fn_load_count(p) == 1);
    assert(fn_push(p, 0) == 0);
    assert(fn_is_valid(p) == 0);
    assert(fn_entry(p) == 0 && fn_machine(p) == 0 && fn_type(p) == 0 && fn_load_count(p) == 0);
    assert(fn_seg_vaddr(p, 0) == 0 && fn_seg_offset(p, 0) == 0);
    assert(fn_seg_filesz(p, 0) == 0 && fn_seg_memsz(p, 0) == 0);
    assert(fn_seg_flags(p, 0) == 0 && fn_seg_align(p, 0) == 0);
    cases++;

    // 25. Deterministic corrupted-header & u64 wraparound / OOB-offset fuzz corpus
    memset(img, 0, sizeof(img));
    write_ehdr(img, 2, 62, 0x400100ULL, 64, 1);
    write_phdr(img, 64, 1, 5, 0x100, 0x400100ULL, 64, 64, 0x1000);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, img, 512) == 0);

    // 25a. Each ELF magic byte independently corrupted -> ERR_BAD_MAGIC (-3)
    static const uint8_t magic_alt[4] = {0x7E, 'E' ^ 1, 'L' ^ 1, 'F' ^ 1};
    for (size_t i = 0; i < 4; i++) {
        memcpy(bad, img, 512);
        bad[i] = magic_alt[i];
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -3);
    }
    cases += 4;

    // 25b. Truncation ladder below the 64B ELF64 header -> ERR_TOO_SHORT (-2)
    static const size_t short_lens[] = {0, 1, 4, 8, 16, 32, 56, 63};
    for (size_t i = 0; i < sizeof(short_lens) / sizeof(short_lens[0]); i++) {
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, img, short_lens[i]) == -2);
        assert(fn_is_valid(p) == 0);
    }
    cases += 8;

    // 25c. e_phnum extremes -> ERR_BAD_PHNUM (-11); oversized table -> ERR_PHDR_BOUNDS (-12)
    static const uint16_t bad_phnum[] = {0, 65, 256, 65535};
    for (size_t i = 0; i < sizeof(bad_phnum) / sizeof(bad_phnum[0]); i++) {
        memcpy(bad, img, 512);
        put_u16(bad, 56, bad_phnum[i]);
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -11);
    }
    memcpy(bad, img, 512);
    put_u16(bad, 56, 64);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -12);
    static const uint64_t bad_phoff[] = {
        0, 32, 63, 512, UINT64_MAX, UINT64_MAX - 15ULL,
    };
    for (size_t i = 0; i < sizeof(bad_phoff) / sizeof(bad_phoff[0]); i++) {
        memcpy(bad, img, 512);
        put_u64(bad, 32, bad_phoff[i]);
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -12);
    }
    cases += 5 + 4 + 6;

    // 25d. PT_LOAD p_offset/p_filesz OOB & u64 wraparound -> ERR_SEG_FILE_BOUNDS (-14)
    static const struct { uint64_t off, fsz, msz; } oob_file[] = {
        {UINT64_MAX, 1, 1},
        {UINT64_MAX - 63ULL, 128, 128},
        {UINT64_MAX - 7ULL, 16, 16},
        {512, 1, 1},
        {505, 8, 8},
        {448, 65, 65},
    };
    for (size_t i = 0; i < sizeof(oob_file) / sizeof(oob_file[0]); i++) {
        memcpy(bad, img, 512);
        write_phdr(bad, 64, 1, 5, oob_file[i].off, 0x400100ULL,
                   oob_file[i].fsz, oob_file[i].msz, 0);
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -14);
    }
    cases += 6;

    // 25e. p_vaddr + p_memsz u64 wraparound -> ERR_SEG_VADDR_OVERFLOW (-15)
    static const struct { uint64_t vaddr, memsz; } vaddr_wrap[] = {
        {1, UINT64_MAX},
        {UINT64_MAX, 1},
        {0x1000, UINT64_MAX - 0x1000ULL + 1ULL},
        {0x8000000000000000ULL, 0x8000000000000000ULL},
    };
    for (size_t i = 0; i < sizeof(vaddr_wrap) / sizeof(vaddr_wrap[0]); i++) {
        memcpy(bad, img, 512);
        write_phdr(bad, 64, 1, 5, 0x100, vaddr_wrap[i].vaddr, 0,
                   vaddr_wrap[i].memsz, 0);
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -15);
    }
    cases += 4;

    // 25f. Extreme p_align (non-pow2 -> -16, huge pow2 mismatch -> -17)
    static const uint64_t bad_align[] = {3, 5, 0x3000, UINT64_MAX};
    for (size_t i = 0; i < sizeof(bad_align) / sizeof(bad_align[0]); i++) {
        memcpy(bad, img, 512);
        write_phdr(bad, 64, 1, 5, 0x100, 0x400100ULL, 64, 64, bad_align[i]);
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -16);
    }
    memcpy(bad, img, 512);
    write_phdr(bad, 64, 1, 5, 0x100, 0x400100ULL, 64, 64, 0x8000000000000000ULL);
    assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -17);
    cases += 5;

    // 25g. W^X flag matrix (any PF_W | PF_X combination) -> ERR_WX_VIOLATION (-20)
    static const uint32_t wx_flags[] = {3, 7, 0xFFFFFFFFU};
    for (size_t i = 0; i < sizeof(wx_flags) / sizeof(wx_flags[0]); i++) {
        memcpy(bad, img, 512);
        write_phdr(bad, 64, 1, wx_flags[i], 0x100, 0x400100ULL, 64, 64, 0x1000);
        assert(feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512) == -20);
    }
    cases += 3;

    // 25h. Deterministic byte-mutation corpus over a valid seed image: every parse
    // either fails closed (zeroed metadata) or yields a self-consistent valid image
    // whose entry lies in an executable PT_LOAD with W^X respected.
    int accepted = 0;
    uint64_t lcg = 0x183F00D5EEDULL;
    for (int iter = 0; iter < 512; iter++) {
        memcpy(bad, img, 512);
        lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
        int flips = (int)((lcg >> 33) % 4ULL) + 1;
        for (int f = 0; f < flips; f++) {
            lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
            size_t pos = (size_t)((lcg >> 16) % 512ULL);
            lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
            bad[pos] ^= (uint8_t)(1U << ((lcg >> 40) & 7ULL));
        }
        int64_t rc = feed_and_parse(p, fn_reset, fn_push, fn_parse, bad, 512);
        if (rc == 0) {
            accepted++;
            assert(fn_is_valid(p) == 1);
            int64_t lc = fn_load_count(p);
            assert(lc >= 1 && lc <= 16);
            uint64_t entry = fn_entry(p);
            int in_exec = 0;
            for (int64_t s = 0; s < lc; s++) {
                uint64_t v = fn_seg_vaddr(p, s);
                uint64_t ms = fn_seg_memsz(p, s);
                uint64_t fl = fn_seg_flags(p, s);
                assert((fl & 3ULL) != 3ULL);
                if ((fl & 1ULL) != 0 && ms > 0 && entry >= v && (entry - v) < ms) {
                    in_exec = 1;
                }
            }
            assert(in_exec == 1);
        } else {
            assert(rc < 0);
            assert(fn_is_valid(p) == 0);
            assert(fn_entry(p) == 0 && fn_machine(p) == 0 && fn_type(p) == 0);
            assert(fn_load_count(p) == 0);
            assert(fn_seg_vaddr(p, 0) == 0 && fn_seg_flags(p, 0) == 0);
        }
    }
    assert(accepted >= 1);
    cases += 512;
    (void)accepted;

    free(p);
    dlclose(handle);
    printf(
        "fmx_elf64 C23 ASan+UBSan PASS (cases=%d, state_size=%zuB align=%zuB)\n",
        cases,
        sz,
        al
    );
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
    parser = argparse.ArgumentParser(description="Verify fmx_elf64 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_elf64_") as td:
        work = Path(td)
        diag = work / "fmx_elf64.diag"
        emit_prefix = work / "fmx_elf64_lib"
        so_path = work / "libfmx_elf64.so"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        emitted_c = emit_prefix.with_suffix(".c")

        run(
            [
                *cc,
                "-shared",
                "-fPIC",
                "-std=c23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                str(emitted_c),
                f"-I{args.runtime_dir}",
                "-o",
                str(so_path),
            ],
            cwd=work,
        )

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
                str(host_c),
                "-ldl",
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        out = run([str(host_bin), str(so_path)], cwd=work)
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
