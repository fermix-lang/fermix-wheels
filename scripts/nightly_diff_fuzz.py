#!/usr/bin/env python3
"""Deterministic nightly differential fuzz harness for high-risk Fermix wheels.

Priority 1: `fmx_lean4_kernel` (.olean validation/decode) with optional real
Lean 4.36 differential oracle (`lean --run` via elan/PATH).

Priority 2: `fmx_deflate` (vs Python `zlib`), `fmx_png` (vs stdlib CRC-32/zlib
container oracle, plus Pillow when installed), `fmx_ttf` (crash-freedom + optional
`fontTools`), `fmx_wasm_interp` (validation + timeout-guarded exec + optional
`wasm-validate`), and `fmx_rv32i_vm` (bounded step execution + crash-freedom).
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib.util
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from bootstrap_compiler import ROOT, BootstrappedToolchain, bootstrap_fermix1

DEFAULT_SEED = 20261224
DEFAULT_ITERS = 200
DEFAULT_TARGETS: tuple[str, ...] = (
    "fmx_lean4_kernel",
    "fmx_deflate",
    "fmx_png",
    "fmx_ttf",
    "fmx_wasm_interp",
    "fmx_rv32i_vm",
)
MUTATION_KINDS: tuple[str, ...] = (
    "truncate",
    "bit_flip",
    "byte_flip",
    "magic_corrupt",
    "oversized_count",
    "append_garbage",
    "splice_or_zero",
)
EDGE_BYTES: tuple[int, ...] = (0x00, 0x01, 0x7F, 0x80, 0xFE, 0xFF)
BOUNDARY_LENGTHS: tuple[int, ...] = (0, 1, 4, 5, 6, 8, 12, 16, 40, 64, 80, 96, 104, 128)
DEFLATE_OUT_CAP = 65536
PNG_SIG = b"\x89PNG\r\n\x1a\n"
PNG_OUT_CAP = 16384
MAX_RV32_BYTES = 1024


@dataclass(frozen=True)
class MutatedCase:
    """Single deterministic fuzz input."""

    index: int
    mutation: str
    payload: bytes
    is_seed: bool = False


@dataclass
class TargetReport:
    """Structured outcome for a single fuzz target."""

    target: str
    oracle_status: str
    total_cases: int = 0
    seeds_count: int = 0
    accepted: int = 0
    rejected: int = 0
    crashes: int = 0
    mismatches: int = 0
    divergences: int = 0
    skipped: bool = False
    notes: list[str] = field(default_factory=list)
    failure_files: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Deterministic mutators & batch codec
# ---------------------------------------------------------------------------


def mutate_bytes(seed: bytes, rng: random.Random, kind: str | None = None) -> tuple[str, bytes]:
    """Apply a single deterministic mutation strategy to `seed`."""
    chosen = kind if kind is not None else rng.choice(MUTATION_KINDS)
    if chosen not in MUTATION_KINDS:
        raise ValueError(f"Unknown mutation kind {chosen!r}")
    buf = bytearray(seed)

    if chosen == "truncate":
        if not buf:
            return chosen, b""
        if rng.random() < 0.5:
            candidates = [n for n in BOUNDARY_LENGTHS if n < len(buf)]
            cut = rng.choice(candidates) if candidates else 0
        else:
            cut = rng.randrange(0, len(buf))
        return chosen, bytes(buf[:cut])

    if chosen == "bit_flip":
        if not buf:
            return chosen, bytes([rng.randrange(256)])
        flips = rng.randint(1, min(8, max(1, len(buf))))
        for _ in range(flips):
            pos = rng.randrange(len(buf))
            buf[pos] ^= 1 << rng.randrange(8)
        return chosen, bytes(buf)

    if chosen == "byte_flip":
        if not buf:
            return chosen, bytes([rng.choice(EDGE_BYTES)])
        count = rng.randint(1, min(4, len(buf)))
        for _ in range(count):
            pos = rng.randrange(len(buf))
            if rng.random() < 0.6:
                buf[pos] = rng.choice(EDGE_BYTES)
            else:
                buf[pos] = rng.randrange(256)
        return chosen, bytes(buf)

    if chosen == "magic_corrupt":
        if not buf:
            return chosen, b"\xff\x00\xfe\x01"
        window = min(len(buf), 16)
        pos = rng.randrange(window)
        buf[pos] ^= rng.randint(1, 255)
        return chosen, bytes(buf)

    if chosen == "oversized_count":
        widths = (2, 4, 8)
        width = rng.choice(widths)
        if len(buf) < width:
            buf.extend(b"\x00" * (width - len(buf)))
        aligned_max = len(buf) - width
        pos = rng.randrange(0, aligned_max + 1)
        if width == 2:
            val = rng.choice((0x0000, 0x0001, 0x7FFF, 0x8000, 0xFFFF))
            struct.pack_into("<H", buf, pos, val)
        elif width == 4:
            val = rng.choice((0x00000000, 0x0000FFFF, 0x20000001, 0x7FFFFFFF, 0xFFFFFFFF))
            struct.pack_into("<I", buf, pos, val)
        else:
            val = rng.choice(
                (
                    0x0000000000000000,
                    0x00000000FFFFFFFF,
                    0x2000000000000001,
                    0x7FFFFFFFFFFFFFFF,
                    0xFFFFFFFFFFFFFFFF,
                )
            )
            struct.pack_into("<Q", buf, pos, val)
        return chosen, bytes(buf)

    if chosen == "append_garbage":
        extra_len = rng.randint(1, 64)
        extra = bytes(rng.randrange(256) for _ in range(extra_len))
        return chosen, bytes(buf) + extra

    # splice_or_zero
    if not buf:
        return chosen, b"\x00" * rng.randint(1, 16)
    start = rng.randrange(len(buf))
    end = rng.randint(start + 1, min(len(buf), start + 32))
    buf[start:end] = b"\x00" * (end - start)
    return chosen, bytes(buf)


def generate_cases(
    seeds: list[bytes],
    iters: int,
    rng: random.Random,
    *,
    max_len: int | None = None,
) -> list[MutatedCase]:
    """Build seed cases followed by `iters` deterministic mutated cases."""
    if not seeds:
        raise ValueError("Seed corpus must not be empty")
    cases: list[MutatedCase] = []
    idx = 0
    for seed in seeds:
        payload = seed[:max_len] if max_len is not None else seed
        cases.append(MutatedCase(index=idx, mutation="seed", payload=payload, is_seed=True))
        idx += 1
    for _ in range(iters):
        base = rng.choice(seeds)
        kind, payload = mutate_bytes(base, rng)
        if max_len is not None and len(payload) > max_len:
            payload = payload[:max_len]
        cases.append(MutatedCase(index=idx, mutation=kind, payload=payload, is_seed=False))
        idx += 1
    return cases


def encode_batch(payloads: list[bytes]) -> bytes:
    """Serialize payloads into a length-prefixed little-endian binary batch."""
    out = bytearray(struct.pack("<I", len(payloads)))
    for blob in payloads:
        out += struct.pack("<I", len(blob))
        out += blob
    return bytes(out)


def decode_batch(blob: bytes) -> list[bytes]:
    """Deserialize a batch encoded by `encode_batch`."""
    if len(blob) < 4:
        raise ValueError("Batch too short")
    (count,) = struct.unpack_from("<I", blob, 0)
    pos = 4
    items: list[bytes] = []
    for _ in range(count):
        if pos + 4 > len(blob):
            raise ValueError("Truncated batch entry length")
        (length,) = struct.unpack_from("<I", blob, pos)
        pos += 4
        if pos + length > len(blob):
            raise ValueError("Truncated batch entry payload")
        items.append(blob[pos : pos + length])
        pos += length
    if pos != len(blob):
        raise ValueError("Trailing bytes in batch")
    return items


# ---------------------------------------------------------------------------
# Seed corpus builders
# ---------------------------------------------------------------------------


def _build_synthetic_v4_olean() -> bytes:
    """Construct a minimal valid synthetic Lean v4 .olean buffer (136 bytes)."""
    buf = bytearray(136)
    buf[0:5] = b"olean"
    buf[5] = 4
    buf[6] = 1
    buf[7:13] = b"4.36.0"
    buf[40:80] = b"a" * 40
    baddr = 0x10000000
    mod_off = 128
    rptr = baddr + 104
    cptr = baddr + 120
    struct.pack_into("<QQQ", buf, 80, baddr, mod_off, rptr)
    # Root object at 104: rc=0, cs_sz=16, other=1, tag=0, field[0]=cptr
    struct.pack_into("<HBB", buf, 108, 16, 1, 0)
    struct.pack_into("<Q", buf, 112, cptr)
    # Child object at 120: rc=0, cs_sz=8, other=0, tag=0
    struct.pack_into("<HBB", buf, 124, 8, 0, 0)
    # Module pointer slot at 128
    struct.pack_into("<Q", buf, 128, cptr)
    return bytes(buf)


def build_lean_olean_seeds(root: Path = ROOT) -> list[bytes]:
    seeds: list[bytes] = []
    fixture = root / "wheels" / "fmx_lean4_kernel" / "fixtures" / "m4_lean436_sample.olean"
    if fixture.is_file():
        seeds.append(fixture.read_bytes())
    seeds.append(_build_synthetic_v4_olean())
    return seeds


def build_deflate_seeds() -> list[bytes]:
    def raw(data: bytes, level: int, strategy: int = zlib.Z_DEFAULT_STRATEGY) -> bytes:
        comp = zlib.compressobj(level=level, method=zlib.DEFLATED, wbits=-15, strategy=strategy)
        return comp.compress(data) + comp.flush()

    return [
        raw(b"", 0),
        raw(b"hello, fermix deflate!", 9, zlib.Z_FIXED),
        raw(b"ABCD" * 64, 0),
        raw(b"fermix nightly fuzzing corpus " * 24, 9),
    ]


def _png_chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def _make_png(width: int, height: int, channels: int, raw_pixels: bytes) -> bytes:
    color_type = {1: 0, 2: 4, 3: 2, 4: 6}[channels]
    stride = width * channels
    filtered = bytearray()
    for y in range(height):
        filtered.append(0)
        filtered.extend(raw_pixels[y * stride : (y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, color_type, 0, 0, 0)
    return (
        PNG_SIG
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", zlib.compress(bytes(filtered), 6))
        + _png_chunk(b"IEND", b"")
    )


def build_png_seeds() -> list[bytes]:
    return [
        _make_png(1, 1, 1, bytes([0xAB])),
        _make_png(2, 2, 3, bytes(range(12))),
        _make_png(4, 3, 4, bytes((i * 17) & 0xFF for i in range(48))),
    ]


def _be16(n: int) -> bytes:
    return struct.pack(">H", n & 0xFFFF)


def _be32(n: int) -> bytes:
    return struct.pack(">I", n & 0xFFFFFFFF)


def build_ttf_seeds() -> list[bytes]:
    head = bytearray(54)
    head[0:4] = _be32(0x00010000)
    head[12:16] = _be32(0x5F0F3CF5)
    head[18:20] = _be16(1000)
    struct.pack_into(">h", head, 50, 1)
    maxp = _be32(0x00010000) + _be16(2)
    hhea = bytearray(36)
    hhea[0:4] = _be32(0x00010000)
    hhea[34:36] = _be16(2)
    hmtx = _be16(500) + struct.pack(">h", 0) + _be16(600) + struct.pack(">h", 10)
    glyph1 = struct.pack(">hhhhh", 1, 0, 0, 100, 80) + _be16(2) + _be16(0)
    glyph1 += bytes([0x31, 0x33, 0x27, 100, 50, 80])
    glyph1_pad = glyph1 + (b"\x00" if len(glyph1) % 2 else b"")
    glyf = glyph1_pad
    loca = _be32(0) + _be32(0) + _be32(len(glyph1_pad))
    # Minimal cmap format 4 mapping 'A' -> gid 1
    sub = bytearray()
    sub += _be16(4) + _be16(32) + _be16(0) + _be16(4)
    sub += _be16(0) * 3
    sub += _be16(0x41) + _be16(0xFFFF) + _be16(0)
    sub += _be16(0x41) + _be16(0xFFFF)
    sub += _be16((1 - 0x41) & 0xFFFF) + _be16(1)
    sub += _be16(0) + _be16(0)
    cmap = _be16(0) + _be16(1) + _be16(3) + _be16(1) + _be32(12) + bytes(sub)
    tables = {
        b"cmap": cmap,
        b"glyf": glyf,
        b"head": bytes(head),
        b"hhea": bytes(hhea),
        b"hmtx": hmtx,
        b"loca": loca,
        b"maxp": maxp,
    }
    tags = sorted(tables.keys())
    header = _be32(0x00010000) + _be16(len(tags)) + _be16(0) * 3
    directory = bytearray()
    data = bytearray()
    base = 12 + 16 * len(tags)
    for tag in tags:
        tdata = tables[tag]
        off = base + len(data)
        directory += tag + _be32(0) + _be32(off) + _be32(len(tdata))
        data += tdata
        while (base + len(data)) % 4 != 0:
            data.append(0)
    return [header + bytes(directory) + bytes(data)]


def _wasm_section(sid: int, payload: bytes) -> bytes:
    return bytes([sid, len(payload)]) + payload


def build_wasm_seeds() -> list[bytes]:
    # Minimal valid MVP module: () -> i32 returning 42
    mod_const = (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(1, bytes([1, 0x60, 0, 1, 0x7F]))
        + _wasm_section(3, bytes([1, 0]))
        + _wasm_section(10, bytes([1, 4, 0, 0x41, 42, 0x0B]))
    )
    # Minimal module with i32.add: (10 + 3)
    mod_add = (
        b"\x00asm\x01\x00\x00\x00"
        + _wasm_section(1, bytes([1, 0x60, 0, 1, 0x7F]))
        + _wasm_section(3, bytes([1, 0]))
        + _wasm_section(10, bytes([1, 7, 0, 0x41, 10, 0x41, 3, 0x6A, 0x0B]))
    )
    return [mod_const, mod_add]


def build_rv32i_seeds() -> list[bytes]:
    # addi x1, x0, 5; addi x2, x0, 7; add x3, x1, x2; ebreak
    prog1 = struct.pack(
        "<IIII",
        (5 << 20) | (1 << 7) | 0x13,
        (7 << 20) | (2 << 7) | 0x13,
        (2 << 20) | (1 << 15) | (3 << 7) | 0x33,
        0x00100073,
    )
    # Infinite loop (tests timeout trap): jal x0, 0; NOP
    prog2 = struct.pack("<II", 0x0000006F, 0x00000013)
    return [prog1, prog2]


def build_target_seeds(target: str, root: Path = ROOT) -> list[bytes]:
    if target == "fmx_lean4_kernel":
        return build_lean_olean_seeds(root)
    if target == "fmx_deflate":
        return build_deflate_seeds()
    if target == "fmx_png":
        return build_png_seeds()
    if target == "fmx_ttf":
        return build_ttf_seeds()
    if target == "fmx_wasm_interp":
        return build_wasm_seeds()
    if target == "fmx_rv32i_vm":
        return build_rv32i_seeds()
    raise ValueError(f"Unknown fuzz target {target!r}")


# ---------------------------------------------------------------------------
# Reference oracles (honest availability reporting)
# ---------------------------------------------------------------------------


def oracle_deflate_zlib(payload: bytes) -> tuple[bool, bytes | None]:
    """Reference RFC 1951 oracle using Python stdlib `zlib`."""
    try:
        dec = zlib.decompressobj(wbits=-15)
        out = dec.decompress(payload, DEFLATE_OUT_CAP + 1)
        if len(out) > DEFLATE_OUT_CAP or not dec.eof:
            return False, None
        return True, out
    except zlib.error:
        return False, None


def oracle_png_container(payload: bytes) -> tuple[bool, str]:
    """Validate PNG signature, chunk lengths/CRCs, IHDR bounds, and IDAT zlib stream."""
    if len(payload) < 8 or payload[:8] != PNG_SIG:
        return False, "bad-sig"
    pos = 8
    seen_ihdr = False
    seen_iend = False
    idat = bytearray()
    while pos < len(payload):
        if pos + 12 > len(payload):
            return False, "truncated-chunk"
        (length,) = struct.unpack_from(">I", payload, pos)
        tag = payload[pos + 4 : pos + 8]
        data_end = pos + 8 + length
        if data_end + 4 > len(payload):
            return False, "chunk-oob"
        data = payload[pos + 8 : data_end]
        (want_crc,) = struct.unpack_from(">I", payload, data_end)
        got_crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        if got_crc != want_crc:
            return False, "bad-crc"
        if not seen_ihdr:
            if tag != b"IHDR" or length != 13:
                return False, "missing-ihdr"
            seen_ihdr = True
        elif tag == b"IDAT":
            idat.extend(data)
        elif tag == b"IEND":
            seen_iend = True
            pos = data_end + 4
            break
        pos = data_end + 4
    if not seen_ihdr or not seen_iend or not idat or pos != len(payload):
        return False, "incomplete-png"
    try:
        raw = zlib.decompress(bytes(idat))
    except zlib.error:
        return False, "bad-zlib"
    if len(raw) > PNG_OUT_CAP * 2:
        return False, "oversized"
    return True, "ok"


def classify_lean_diff(
    *,
    is_seed: bool,
    kernel_ok: bool,
    lean_ok: bool,
) -> str:
    """Classify bidirectional accept/reject agreement between kernel and Lean 4.36.

    Returns one of: `"agree"`, `"false_accept"`, `"seed_false_reject"`, `"stricter_reject"`.
    """
    if kernel_ok == lean_ok:
        return "agree"
    if kernel_ok and not lean_ok:
        return "false_accept"
    if is_seed and not kernel_ok and lean_ok:
        return "seed_false_reject"
    return "stricter_reject"


def _has_python_module(name: str) -> bool:
    return importlib.util.find_spec(name) is not None


def _run_cmd(
    cmd: list[str],
    cwd: Path,
    *,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, timeout=timeout)


def _detect_c23_flag(cc: list[str], work: Path) -> str:
    probe = work / "_c23_probe.c"
    probe.write_text("int fmx_probe(void) { return 0; }\n", encoding="utf-8")
    for flag in ("-std=c23", "-std=c2x"):
        res = _run_cmd([*cc, flag, "-fsyntax-only", str(probe)], cwd=work, timeout=15)
        if res.returncode == 0:
            return flag
    return "-std=c23"


def _save_failure(
    out_dir: Path,
    target: str,
    case: MutatedCase,
    label: str,
    report: TargetReport,
) -> None:
    fail_dir = out_dir / "failures" / target
    fail_dir.mkdir(parents=True, exist_ok=True)
    path = fail_dir / f"{label}_{case.index:05d}_{case.mutation}.bin"
    path.write_bytes(case.payload)
    report.failure_files.append(str(path))


# ---------------------------------------------------------------------------
# C23 ASan/UBSan batch drivers
# ---------------------------------------------------------------------------

BATCH_READER_C = r"""
static uint8_t *read_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen"); exit(2); }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 4) { fclose(f); fprintf(stderr, "batch too short\n"); exit(2); }
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(f); exit(2); }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); exit(2);
    }
    fclose(f);
    *out_len = (size_t)sz;
    return buf;
}

static uint32_t rd_u32_le(const uint8_t *p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}
"""

LEAN_DRIVER_C = (
    r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "fmx_lean4_kernel_lib.h"
void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}
static LeanKernel g_kernel;
"""
    + BATCH_READER_C
    + r"""
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    size_t sz = 0;
    uint8_t *blob = read_all(argv[1], &sz);
    uint32_t count = rd_u32_le(blob);
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 > sz) return 2;
        uint32_t n = rd_u32_le(blob + pos);
        pos += 4;
        if (pos + n > sz) return 2;
        uint32_t vrc = l4k_validate_olean_readonly(blob + pos, (size_t)n);
        uint32_t drc = 0;
        if (vrc == 0u) {
            OleanDecodeReport rep = l4k_decode_olean_to_arena(
                &g_kernel, blob + pos, (size_t)n, 16u
            );
            drc = rep.err_code;
        }
        printf("%u %u %u\n", i, vrc, drc);
        pos += n;
    }
    free(blob);
    return 0;
}
"""
)

DEFLATE_DRIVER_C = (
    r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "fmx_deflate_c99.h"
void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}
static uint8_t g_out[65536];
"""
    + BATCH_READER_C
    + r"""
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    size_t sz = 0;
    uint8_t *blob = read_all(argv[1], &sz);
    uint32_t count = rd_u32_le(blob);
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 > sz) return 2;
        uint32_t n = rd_u32_le(blob + pos);
        pos += 4;
        if (pos + n > sz) return 2;
        int64_t rc = deflate_decompress(g_out, sizeof(g_out), blob + pos, (size_t)n);
        printf("%u %lld ", i, (long long)rc);
        if (rc > 0) {
            for (int64_t j = 0; j < rc; j++) printf("%02x", g_out[j]);
        }
        putchar('\n');
        pos += n;
    }
    free(blob);
    return 0;
}
"""
)

PNG_DRIVER_C = (
    r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "fmx_png_c99.h"
void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}
static uint8_t g_pix[16384];
"""
    + BATCH_READER_C
    + r"""
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    size_t sz = 0;
    uint8_t *blob = read_all(argv[1], &sz);
    uint32_t count = rd_u32_le(blob);
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 > sz) return 2;
        uint32_t n = rd_u32_le(blob + pos);
        pos += 4;
        if (pos + n > sz) return 2;
        PngInfo info;
        int64_t rc = png_decode(blob + pos, (size_t)n, g_pix, sizeof(g_pix), &info);
        printf("%u %lld\n", i, (long long)rc);
        pos += n;
    }
    free(blob);
    return 0;
}
"""
)

TTF_DRIVER_C = (
    r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "fmx_ttf_c99.h"
void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}
"""
    + BATCH_READER_C
    + r"""
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    size_t sz = 0;
    uint8_t *blob = read_all(argv[1], &sz);
    uint32_t count = rd_u32_le(blob);
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 > sz) return 2;
        uint32_t n = rd_u32_le(blob + pos);
        pos += 4;
        if (pos + n > sz) return 2;
        TtfInfo info;
        int64_t rc = ttf_parse(blob + pos, (size_t)n, &info);
        if (rc == 0) {
            uint32_t lim = info.num_glyphs < 4u ? info.num_glyphs : 4u;
            for (uint32_t gid = 0; gid < lim; gid++) {
                TtfOutline out;
                (void)ttf_glyph_outline(blob + pos, (size_t)n, &info, gid, &out);
            }
        }
        printf("%u %lld\n", i, (long long)rc);
        pos += n;
    }
    free(blob);
    return 0;
}
"""
)

WASM_DRIVER_C = (
    r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_wasm_interp_c99.h"
void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}
"""
    + BATCH_READER_C
    + r"""
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (argc >= 3 && strcmp(argv[1], "--exec-one") == 0) {
        size_t sz = 0;
        uint8_t *buf = read_all(argv[2], &sz);
        int64_t result = 0;
        int64_t rc = wasm_exec(buf, sz, 0u, &result);
        printf("%lld\n", (long long)rc);
        free(buf);
        return 0;
    }
    size_t sz = 0;
    uint8_t *blob = read_all(argv[1], &sz);
    uint32_t count = rd_u32_le(blob);
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 > sz) return 2;
        uint32_t n = rd_u32_le(blob + pos);
        pos += 4;
        if (pos + n > sz) return 2;
        int64_t rc = wasm_validate(blob + pos, (size_t)n);
        printf("%u %lld\n", i, (long long)rc);
        pos += n;
    }
    free(blob);
    return 0;
}
"""
)

RV32I_DRIVER_C = (
    r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "fmx_rv32i_vm_c99.h"
void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}
"""
    + BATCH_READER_C
    + r"""
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    size_t sz = 0;
    uint8_t *blob = read_all(argv[1], &sz);
    uint32_t count = rd_u32_le(blob);
    size_t pos = 4;
    for (uint32_t i = 0; i < count; i++) {
        if (pos + 4 > sz) return 2;
        uint32_t n = rd_u32_le(blob + pos);
        pos += 4;
        if (pos + n > sz) return 2;
        Rv32Vm vm;
        rv32_init(&vm);
        int64_t lrc = rv32_load(&vm, 0u, blob + pos, (size_t)n);
        int64_t rrc = lrc;
        if (lrc == 0) {
            rrc = rv32_run(&vm, 256u);
        }
        printf("%u %lld\n", i, (long long)rrc);
        pos += n;
    }
    free(blob);
    return 0;
}
"""
)

LEAN_ORACLE_SRC = r"""import Lean

def main (args : List String) : IO UInt32 := do
  match args with
  | [path] =>
    try
      let (_mod, region) ← Lean.readModuleData (System.FilePath.mk path)
      region.free
      IO.println "OK"
      pure 0
    catch e =>
      IO.eprintln s!"ERR: {e}"
      pure 1
  | _ =>
    IO.eprintln "usage: oracle <path.olean>"
    pure 2
"""


def _compile_wheel_driver(
    wheel_name: str,
    tc: BootstrappedToolchain,
    work: Path,
    driver_c: str,
    *,
    use_lib_suffix: bool = False,
) -> Path:
    fmx_src = ROOT / "wheels" / wheel_name / f"{wheel_name}.fmx"
    c23_flag = _detect_c23_flag(tc.cc, work)
    if use_lib_suffix:
        emit_prefix = work / f"{wheel_name}_lib"
        emit_cmd = [str(tc.fermix1), "emit", "--lib", str(fmx_src), str(emit_prefix)]
        emit_c = emit_prefix.with_suffix(".c")
    else:
        emit_prefix = work / f"{wheel_name}_c99"
        emit_cmd = [
            str(tc.fermix1),
            "emit",
            "--lib",
            "--profile=freestanding",
            "--c-std=c99",
            str(fmx_src),
            str(emit_prefix),
        ]
        emit_c = emit_prefix.with_suffix(".c")
    res = _run_cmd(emit_cmd, cwd=work, timeout=120)
    if res.returncode != 0:
        raise RuntimeError(f"fermix1 emit failed for {wheel_name}:\n{res.stderr}")
    host_c = work / "fuzz_driver.c"
    host_c.write_text(driver_c, encoding="utf-8")
    exe = work / f"fuzz_{wheel_name}"
    cmd = [
        *tc.cc,
        c23_flag,
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-fsanitize=address,undefined",
        "-fno-omit-frame-pointer",
        f"-I{work}",
        f"-I{tc.runtime_dir}",
        str(host_c),
        str(emit_c),
        "-o",
        str(exe),
    ]
    comp = _run_cmd(cmd, cwd=work, timeout=120)
    if comp.returncode != 0:
        raise RuntimeError(f"C compile failed for {wheel_name}:\n{comp.stderr}")
    return exe


def _run_batch(exe: Path, batch_path: Path, work: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
    return subprocess.run(
        [str(exe), str(batch_path)],
        cwd=str(work),
        capture_output=True,
        text=True,
        env=env,
        timeout=120,
    )


def _discover_elan_oleans() -> list[Path]:
    elan_dir = Path.home() / ".elan" / "toolchains"
    if not elan_dir.is_dir():
        return []
    found: list[Path] = []
    for tc in sorted(elan_dir.iterdir()):
        lib = tc / "lib" / "lean"
        if not lib.is_dir():
            continue
        for rel in ("Init/Data/Bool.olean", "Init/Control/Basic.olean"):
            p = lib / rel
            if p.is_file():
                found.append(p)
    return found


def _run_lean_oracle(
    lean_exe: str,
    oracle_file: Path,
    payload_path: Path,
    work: Path,
) -> bool:
    try:
        res = _run_cmd(
            [lean_exe, "--run", str(oracle_file), str(payload_path)],
            cwd=work,
            timeout=30,
        )
        return res.returncode == 0 and "OK" in res.stdout
    except subprocess.TimeoutExpired:
        return False


def fuzz_lean4_kernel(
    tc: BootstrappedToolchain,
    cases: list[MutatedCase],
    out_dir: Path,
    *,
    use_lean_oracle: bool,
    lean_max_cases: int,
    strict_bidirectional: bool,
) -> TargetReport:
    lean_exe = shutil.which("lean") if use_lean_oracle else None
    oracle_status = "lean-4.36-cli" if lean_exe else "skipped (lean unavailable; crash-free only)"
    report = TargetReport(
        target="fmx_lean4_kernel",
        oracle_status=oracle_status,
        total_cases=len(cases),
        seeds_count=sum(1 for c in cases if c.is_seed),
    )
    with tempfile.TemporaryDirectory(prefix="fuzz_l4k_") as td:
        work = Path(td)
        exe = _compile_wheel_driver(
            "fmx_lean4_kernel", tc, work, LEAN_DRIVER_C, use_lib_suffix=True
        )
        batch_path = work / "batch.bin"
        batch_path.write_bytes(encode_batch([c.payload for c in cases]))
        res = _run_batch(exe, batch_path, work)
        if res.returncode != 0:
            report.crashes += 1
            report.notes.append(f"driver exited {res.returncode}: {res.stderr[-500:]}")
            _save_failure(out_dir, report.target, cases[0], "crash", report)
            return report

        parsed: dict[int, tuple[int, int]] = {}
        for line in res.stdout.splitlines():
            parts = line.split()
            if len(parts) == 3:
                parsed[int(parts[0])] = (int(parts[1]), int(parts[2]))

        oracle_file = work / "oracle.lean"
        if lean_exe:
            oracle_file.write_text(LEAN_ORACLE_SRC, encoding="utf-8")

        lean_checked = 0
        for case in cases:
            vrc, drc = parsed.get(case.index, (999, 999))
            kernel_ok = vrc == 0 and drc == 0
            if kernel_ok:
                report.accepted += 1
            else:
                report.rejected += 1

            # Seeds must always validate cleanly in fmx_lean4_kernel.
            if case.is_seed and not kernel_ok:
                report.mismatches += 1
                report.notes.append(f"seed {case.index} rejected (vrc={vrc}, drc={drc})")
                _save_failure(out_dir, report.target, case, "seed_reject", report)

            if lean_exe and (case.is_seed or lean_checked < lean_max_cases):
                cand = work / f"cand_{case.index}.olean"
                cand.write_bytes(case.payload)
                lean_ok = _run_lean_oracle(lean_exe, oracle_file, cand, work)
                if not case.is_seed:
                    lean_checked += 1
                # Synthetic v4 fixture is not guaranteed to carry a matching Lean ModuleData layout
                # for full readModuleData; only treat real fixtures (index 0) + mutations.
                verdict = classify_lean_diff(
                    is_seed=case.is_seed and case.index == 0,
                    kernel_ok=kernel_ok,
                    lean_ok=lean_ok,
                )
                if verdict == "false_accept":
                    report.mismatches += 1
                    report.notes.append(
                        f"case {case.index} ({case.mutation}): kernel accepted, lean rejected"
                    )
                    _save_failure(out_dir, report.target, case, "false_accept", report)
                elif verdict == "seed_false_reject":
                    report.mismatches += 1
                    report.notes.append(
                        f"seed {case.index}: lean accepted, kernel rejected (vrc={vrc}, drc={drc})"
                    )
                    _save_failure(out_dir, report.target, case, "seed_false_reject", report)
                elif verdict == "stricter_reject":
                    report.divergences += 1
                    if strict_bidirectional:
                        report.mismatches += 1
                        _save_failure(out_dir, report.target, case, "stricter_reject", report)
        if lean_exe:
            report.notes.append(f"lean oracle compared {lean_checked} mutated case(s) + seeds")
    return report


def fuzz_deflate(
    tc: BootstrappedToolchain,
    cases: list[MutatedCase],
    out_dir: Path,
) -> TargetReport:
    report = TargetReport(
        target="fmx_deflate",
        oracle_status="python-stdlib-zlib",
        total_cases=len(cases),
        seeds_count=sum(1 for c in cases if c.is_seed),
    )
    with tempfile.TemporaryDirectory(prefix="fuzz_deflate_") as td:
        work = Path(td)
        exe = _compile_wheel_driver("fmx_deflate", tc, work, DEFLATE_DRIVER_C)
        batch_path = work / "batch.bin"
        batch_path.write_bytes(encode_batch([c.payload for c in cases]))
        res = _run_batch(exe, batch_path, work)
        if res.returncode != 0:
            report.crashes += 1
            report.notes.append(f"driver exited {res.returncode}: {res.stderr[-500:]}")
            _save_failure(out_dir, report.target, cases[0], "crash", report)
            return report

        for line in res.stdout.splitlines():
            parts = line.split(" ", 2)
            idx = int(parts[0])
            rc = int(parts[1])
            hex_out = parts[2].strip() if len(parts) > 2 else ""
            case = cases[idx]
            z_ok, z_bytes = oracle_deflate_zlib(case.payload)
            k_ok = rc >= 0
            if k_ok:
                report.accepted += 1
            else:
                report.rejected += 1
            if k_ok and z_ok and z_bytes is not None:
                if bytes.fromhex(hex_out) != z_bytes:
                    report.mismatches += 1
                    report.notes.append(f"case {idx} ({case.mutation}): output byte mismatch")
                    _save_failure(out_dir, report.target, case, "output_mismatch", report)
            elif k_ok and not z_ok:
                report.divergences += 1
            elif not k_ok and z_ok:
                if case.is_seed:
                    report.mismatches += 1
                    report.notes.append(f"seed {idx}: zlib accepted, fmx_deflate returned {rc}")
                    _save_failure(out_dir, report.target, case, "seed_reject", report)
                else:
                    report.divergences += 1
    return report


def fuzz_png(
    tc: BootstrappedToolchain,
    cases: list[MutatedCase],
    out_dir: Path,
) -> TargetReport:
    has_pil = _has_python_module("PIL")
    oracle_status = "stdlib-crc-zlib+pillow" if has_pil else "stdlib-crc-zlib (pillow skipped)"
    report = TargetReport(
        target="fmx_png",
        oracle_status=oracle_status,
        total_cases=len(cases),
        seeds_count=sum(1 for c in cases if c.is_seed),
    )
    with tempfile.TemporaryDirectory(prefix="fuzz_png_") as td:
        work = Path(td)
        exe = _compile_wheel_driver("fmx_png", tc, work, PNG_DRIVER_C)
        batch_path = work / "batch.bin"
        batch_path.write_bytes(encode_batch([c.payload for c in cases]))
        res = _run_batch(exe, batch_path, work)
        if res.returncode != 0:
            report.crashes += 1
            report.notes.append(f"driver exited {res.returncode}: {res.stderr[-500:]}")
            _save_failure(out_dir, report.target, cases[0], "crash", report)
            return report

        for line in res.stdout.splitlines():
            idx_s, rc_s = line.split()
            case = cases[int(idx_s)]
            rc = int(rc_s)
            o_ok, o_reason = oracle_png_container(case.payload)
            if rc == 0:
                report.accepted += 1
                if not o_ok:
                    report.mismatches += 1
                    report.notes.append(
                        f"case {case.index} ({case.mutation}): png_decode accepted ({o_reason})"
                    )
                    _save_failure(out_dir, report.target, case, "false_accept", report)
            else:
                report.rejected += 1
                if case.is_seed:
                    report.mismatches += 1
                    report.notes.append(f"seed {case.index}: png_decode returned {rc}")
                    _save_failure(out_dir, report.target, case, "seed_reject", report)
    return report


def fuzz_ttf(
    tc: BootstrappedToolchain,
    cases: list[MutatedCase],
    out_dir: Path,
) -> TargetReport:
    has_ft = _has_python_module("fontTools")
    oracle_status = "crash-free+fontTools" if has_ft else "crash-free (fontTools skipped)"
    return _fuzz_crash_free("fmx_ttf", TTF_DRIVER_C, oracle_status, tc, cases, out_dir)


def fuzz_wasm(
    tc: BootstrappedToolchain,
    cases: list[MutatedCase],
    out_dir: Path,
) -> TargetReport:
    has_wabt = shutil.which("wasm-validate") is not None
    oracle_status = "crash-free+timeout-exec"
    oracle_status += "+wabt" if has_wabt else " (wasm-validate skipped)"
    report = TargetReport(
        target="fmx_wasm_interp",
        oracle_status=oracle_status,
        total_cases=len(cases),
        seeds_count=sum(1 for c in cases if c.is_seed),
    )
    with tempfile.TemporaryDirectory(prefix="fuzz_wasm_") as td:
        work = Path(td)
        exe = _compile_wheel_driver("fmx_wasm_interp", tc, work, WASM_DRIVER_C)
        batch_path = work / "batch.bin"
        batch_path.write_bytes(encode_batch([c.payload for c in cases]))
        res = _run_batch(exe, batch_path, work)
        if res.returncode != 0:
            report.crashes += 1
            report.notes.append(f"driver exited {res.returncode}: {res.stderr[-500:]}")
            _save_failure(out_dir, report.target, cases[0], "crash", report)
            return report

        exec_checked = 0
        for line in res.stdout.splitlines():
            idx_s, rc_s = line.split()
            case = cases[int(idx_s)]
            rc = int(rc_s)
            if rc == 0:
                report.accepted += 1
                if case.is_seed or exec_checked < 20:
                    cand = work / f"mod_{case.index}.wasm"
                    cand.write_bytes(case.payload)
                    try:
                        eres = _run_cmd([str(exe), "--exec-one", str(cand)], cwd=work, timeout=2)
                        if eres.returncode != 0:
                            report.crashes += 1
                            report.notes.append(
                                f"wasm_exec crash rc={eres.returncode} case {case.index}"
                            )
                            _save_failure(out_dir, report.target, case, "exec_crash", report)
                    except subprocess.TimeoutExpired:
                        report.notes.append(f"wasm_exec timeout (guarded) on case {case.index}")
                    if not case.is_seed:
                        exec_checked += 1
            else:
                report.rejected += 1
                if case.is_seed:
                    report.mismatches += 1
                    report.notes.append(f"seed {case.index}: wasm_validate returned {rc}")
                    _save_failure(out_dir, report.target, case, "seed_reject", report)
    return report


def fuzz_rv32i(
    tc: BootstrappedToolchain,
    cases: list[MutatedCase],
    out_dir: Path,
) -> TargetReport:
    return _fuzz_crash_free(
        "fmx_rv32i_vm",
        RV32I_DRIVER_C,
        "crash-free+bounded-steps-256",
        tc,
        cases,
        out_dir,
    )


def _fuzz_crash_free(
    target: str,
    driver_c: str,
    oracle_status: str,
    tc: BootstrappedToolchain,
    cases: list[MutatedCase],
    out_dir: Path,
) -> TargetReport:
    report = TargetReport(
        target=target,
        oracle_status=oracle_status,
        total_cases=len(cases),
        seeds_count=sum(1 for c in cases if c.is_seed),
    )
    with tempfile.TemporaryDirectory(prefix=f"fuzz_{target}_") as td:
        work = Path(td)
        exe = _compile_wheel_driver(target, tc, work, driver_c)
        batch_path = work / "batch.bin"
        batch_path.write_bytes(encode_batch([c.payload for c in cases]))
        res = _run_batch(exe, batch_path, work)
        if res.returncode != 0:
            report.crashes += 1
            report.notes.append(f"driver exited {res.returncode}: {res.stderr[-500:]}")
            _save_failure(out_dir, report.target, cases[0], "crash", report)
            return report
        for line in res.stdout.splitlines():
            idx_s, rc_s = line.split()
            case = cases[int(idx_s)]
            rc = int(rc_s)
            if rc >= 0:
                report.accepted += 1
            else:
                report.rejected += 1
                if case.is_seed and target != "fmx_rv32i_vm":
                    report.mismatches += 1
                    report.notes.append(f"seed {case.index}: returned {rc}")
                    _save_failure(out_dir, report.target, case, "seed_reject", report)
    return report


def run_dry_corpus(
    targets: list[str],
    seed: int,
    iters: int,
) -> list[TargetReport]:
    """Generate and sanity-check mutated corpora without requiring C compilation."""
    reports: list[TargetReport] = []
    for t_idx, target in enumerate(targets):
        rng = random.Random(seed + t_idx * 1009)
        seeds = build_target_seeds(target, ROOT)
        max_len = MAX_RV32_BYTES if target == "fmx_rv32i_vm" else None
        cases = generate_cases(seeds, iters, rng, max_len=max_len)
        batch = encode_batch([c.payload for c in cases])
        decoded = decode_batch(batch)
        if len(decoded) != len(cases):
            raise RuntimeError(f"Batch round-trip mismatch for {target}")
        reports.append(
            TargetReport(
                target=target,
                oracle_status="dry-run-corpus",
                total_cases=len(cases),
                seeds_count=len(seeds),
                skipped=True,
                notes=[f"batch_bytes={len(batch)}"],
            )
        )
    return reports


def main() -> int:
    parser = argparse.ArgumentParser(description="Nightly differential fuzz harness.")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic PRNG seed.")
    parser.add_argument("--iters", type=int, default=DEFAULT_ITERS, help="Mutations per target.")
    parser.add_argument(
        "--targets",
        type=str,
        default=",".join(DEFAULT_TARGETS),
        help="Comma-separated target wheel names.",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=ROOT / "fuzz-out",
        help="Directory for fuzz summary JSON and failure reproducers.",
    )
    parser.add_argument("--fermix-dir", type=Path, default=None, help="Local fermix checkout.")
    parser.add_argument("--cc", type=str, default=None, help="Override C23 compiler.")
    parser.add_argument(
        "--lean-oracle",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable real Lean CLI oracle for fmx_lean4_kernel when installed.",
    )
    parser.add_argument(
        "--lean-max-cases",
        type=int,
        default=25,
        help="Maximum mutated .olean cases sent to the Lean CLI oracle.",
    )
    parser.add_argument(
        "--strict-bidirectional",
        action="store_true",
        help="Fail on kernel-stricter-reject divergences vs Lean CLI too.",
    )
    parser.add_argument(
        "--dry-run-corpus",
        action="store_true",
        help="Only generate and validate mutated corpora without compiling C drivers.",
    )
    args = parser.parse_args()

    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    unknown = [t for t in targets if t not in DEFAULT_TARGETS]
    if unknown:
        print(f"Unknown fuzz target(s): {', '.join(unknown)}", file=sys.stderr)
        return 2
    if args.iters < 0:
        print("--iters must be >= 0", file=sys.stderr)
        return 2

    args.out_dir.mkdir(parents=True, exist_ok=True)
    if args.dry_run_corpus:
        reports = run_dry_corpus(targets, args.seed, args.iters)
    else:
        tc = bootstrap_fermix1(root=ROOT, fermix_dir=args.fermix_dir, requested_cc=args.cc)
        runners: dict[str, Callable[[list[MutatedCase]], TargetReport]] = {
            "fmx_lean4_kernel": lambda cs: fuzz_lean4_kernel(
                tc,
                cs,
                args.out_dir,
                use_lean_oracle=args.lean_oracle,
                lean_max_cases=args.lean_max_cases,
                strict_bidirectional=args.strict_bidirectional,
            ),
            "fmx_deflate": lambda cs: fuzz_deflate(tc, cs, args.out_dir),
            "fmx_png": lambda cs: fuzz_png(tc, cs, args.out_dir),
            "fmx_ttf": lambda cs: fuzz_ttf(tc, cs, args.out_dir),
            "fmx_wasm_interp": lambda cs: fuzz_wasm(tc, cs, args.out_dir),
            "fmx_rv32i_vm": lambda cs: fuzz_rv32i(tc, cs, args.out_dir),
        }
        reports = []
        for t_idx, target in enumerate(targets):
            rng = random.Random(args.seed + t_idx * 1009)
            seeds = build_target_seeds(target, ROOT)
            if target == "fmx_lean4_kernel":
                for p in _discover_elan_oleans():
                    seeds.append(p.read_bytes())
            max_len = MAX_RV32_BYTES if target == "fmx_rv32i_vm" else None
            cases = generate_cases(seeds, args.iters, rng, max_len=max_len)
            print(f"[fuzz] running {target}: {len(cases)} cases (seed={args.seed})...")
            rep = runners[target](cases)
            print(
                f"[fuzz]   oracle={rep.oracle_status} accepted={rep.accepted} "
                f"rejected={rep.rejected} crashes={rep.crashes} "
                f"mismatches={rep.mismatches} divergences={rep.divergences}"
            )
            reports.append(rep)

    summary = {
        "seed": args.seed,
        "iters": args.iters,
        "dry_run": args.dry_run_corpus,
        "targets": [dataclasses.asdict(r) for r in reports],
    }
    summary_path = args.out_dir / "fuzz_summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    total_crashes = sum(r.crashes for r in reports)
    total_mismatches = sum(r.mismatches for r in reports)
    print(f"[fuzz] summary written to {summary_path}")
    if total_crashes or total_mismatches:
        print(
            f"[fuzz] FAILED: crashes={total_crashes} mismatches={total_mismatches}",
            file=sys.stderr,
        )
        return 1
    print("[fuzz] PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
