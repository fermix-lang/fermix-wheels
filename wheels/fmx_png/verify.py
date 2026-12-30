#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix zero-alloc PNG decoder."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import struct
import subprocess
import tempfile
import zlib
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_png.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

SIG = b"\x89PNG\r\n\x1a\n"


def chunk(tag: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(tag + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def chunk_bad_crc(tag: bytes, data: bytes) -> bytes:
    crc = (zlib.crc32(tag + data) ^ 0xFFFFFFFF) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)


def ihdr_payload(w: int, h: int, bd: int = 8, ct: int = 6,
                 comp: int = 0, filt: int = 0, inter: int = 0) -> bytes:
    return struct.pack(">IIBBBBB", w, h, bd, ct, comp, filt, inter)


def paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def filter_rows(rows: list[bytes], bpp: int, ftypes: list[int]) -> bytes:
    out = bytearray()
    prev = bytes(len(rows[0]))
    for y, row in enumerate(rows):
        f = ftypes[y % len(ftypes)]
        out.append(f)
        for i, cur in enumerate(row):
            left = row[i - bpp] if i >= bpp else 0
            up = prev[i]
            upleft = prev[i - bpp] if i >= bpp else 0
            if f == 0:
                pred = 0
            elif f == 1:
                pred = left
            elif f == 2:
                pred = up
            elif f == 3:
                pred = (left + up) // 2
            else:
                pred = paeth(left, up, upleft)
            out.append((cur - pred) & 0xFF)
        prev = row
    return bytes(out)


def make_png(
    w: int, h: int, channels: int, rows: list[bytes], ftypes: list[int],
    *,
    level: int = 9,
    split_idat: int = 1,
    extra_chunk: bytes | None = None,
    idat_override: bytes | None = None,
    adler_override: int | None = None,
) -> bytes:
    bpp = channels
    raw = filter_rows(rows, bpp, ftypes)
    ct = {1: 0, 2: 4, 3: 2, 4: 6}[channels]
    comp = zlib.compress(raw, level)
    if idat_override is not None:
        comp = idat_override
    if adler_override is not None:
        comp = comp[:-4] + struct.pack(">I", adler_override)
    out = bytearray(SIG)
    out += chunk(b"IHDR", ihdr_payload(w, h, 8, ct))
    if extra_chunk is not None:
        out += extra_chunk
    if split_idat <= 1:
        out += chunk(b"IDAT", comp)
    else:
        step = max(1, len(comp) // split_idat)
        pos = 0
        while pos < len(comp):
            out += chunk(b"IDAT", comp[pos:pos + step])
            pos += step
    out += chunk(b"IEND", b"")
    return bytes(out)


def base_rgba() -> tuple[bytes, list[bytes], bytes]:
    w, h = 4, 5
    rows = []
    for y in range(h):
        row = bytearray()
        for x in range(w):
            row += bytes([(x * 40 + y * 11) & 0xFF, (y * 50 + x * 7) & 0xFF,
                          (x * 19 + y * 29) & 0xFF, 200 + (x + y) % 55])
        rows.append(bytes(row))
    png = make_png(w, h, 4, rows, [0, 1, 2, 3, 4])
    return png, rows, b"".join(rows)


VALID_CASES: list[tuple[str, bytes, int, int, bytes]] = []

# 1. 1x1 grayscale
g = make_png(1, 1, 1, [bytes([0xAB])], [0])
VALID_CASES.append(("gray1x1", g, 1, 1, bytes([0xAB])))

# 2. RGB 3x2 with sub/up filters
r1 = bytes([10, 20, 30, 40, 50, 60, 70, 80, 90])
r2 = bytes([200, 190, 180, 170, 160, 150, 140, 130, 120])
rgb = make_png(3, 2, 3, [r1, r2], [1, 2])
VALID_CASES.append(("rgb3x2", rgb, 3, 2, r1 + r2))

# 3. RGBA 4x5 covering all 5 filter types
rgba_png, rgba_rows, rgba_flat = base_rgba()
VALID_CASES.append(("rgba_filters", rgba_png, 4, 5, rgba_flat))

# 4. Gray+Alpha 2x2 with average/paeth
ga_r1 = bytes([5, 10, 15, 20])
ga_r2 = bytes([250, 240, 230, 220])
ga = make_png(2, 2, 2, [ga_r1, ga_r2], [3, 4])
VALID_CASES.append(("ga_avg_paeth", ga, 2, 2, ga_r1 + ga_r2))

# 5. Multiple IDAT chunks
multi = make_png(3, 2, 3, [r1, r2], [0, 1], split_idat=3)
VALID_CASES.append(("multi_idat", multi, 3, 2, r1 + r2))

# 6. Stored zlib blocks (level 0)
stored = make_png(3, 2, 3, [r1, r2], [2, 0], level=0)
VALID_CASES.append(("zlib_stored", stored, 3, 2, r1 + r2))

# 7. Valid ancillary chunk (tEXt) accepted
text = chunk(b"tEXt", b"Comment\x00fmx_png")
anc = make_png(1, 1, 1, [bytes([0x11])], [0], extra_chunk=text)
VALID_CASES.append(("ancillary", anc, 1, 1, bytes([0x11])))

# 8. Optional PLTE before IDAT on RGB (color_type=2) remains valid (PNG §11.2.3)
opt_plte = chunk(b"PLTE", b"\x11\x22\x33")
rgb_plte = make_png(1, 1, 3, [bytes([1, 2, 3])], [0], extra_chunk=opt_plte)
VALID_CASES.append(("rgb_optional_plte", rgb_plte, 1, 1, bytes([1, 2, 3])))

# Malformed / adversarial cases: (name, bytes, expected rc or None for nonzero)
MALFORMED: list[tuple[str, bytes, int | None]] = []
base = rgba_png

b = bytearray(base)
b[0] ^= 1
MALFORMED.append(("bad_sig", bytes(b), -1))
MALFORMED.append(("short_sig", b"\x89PNG", -1))

b = bytearray(base)
b[40] ^= 0x01  # inside IDAT payload -> CRC mismatch
MALFORMED.append(("bad_crc", bytes(b), -4))

MALFORMED.append((
    "chunk_len_oob",
    SIG + struct.pack(">I", 0x00FFFFFF) + b"IHDR" + ihdr_payload(1, 1, 8, 0),
    -3,
))
MALFORMED.append((
    "first_not_ihdr",
    SIG + chunk(b"IEND", b""),
    -5,
))
MALFORMED.append((
    "width_zero",
    SIG + chunk(b"IHDR", ihdr_payload(0, 1, 8, 0)) + chunk(b"IEND", b""),
    -2,
))
MALFORMED.append((
    "height_zero",
    SIG + chunk(b"IHDR", ihdr_payload(1, 0, 8, 0)) + chunk(b"IEND", b""),
    -2,
))
MALFORMED.append((
    "bad_bit_depth",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 16, 0)) + chunk(b"IEND", b""),
    -6,
))
MALFORMED.append((
    "bad_color_type",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 3)) + chunk(b"IEND", b""),
    -6,
))
MALFORMED.append((
    "interlaced_rejected",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0, 0, 0, 1)) + chunk(b"IEND", b""),
    -6,
))
MALFORMED.append((
    "bad_comp_method",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0, 1, 0, 0)) + chunk(b"IEND", b""),
    -6,
))
MALFORMED.append((
    "missing_iend",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) + chunk(b"IDAT", zlib.compress(b"\x00\x05")),
    None,
))
z_gray = zlib.compress(b"\x00\x05")
z_rgb = zlib.compress(b"\x00\x01\x02\x03")
plte3 = chunk(b"PLTE", b"\x11\x22\x33")
MALFORMED.append((
    "non_consecutive_idat",
    SIG
    + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
    + chunk(b"IDAT", z_gray[:2])
    + chunk(b"tEXt", b"k\x00v")
    + chunk(b"IDAT", z_gray[2:])
    + chunk(b"IEND", b""),
    -5,
))
MALFORMED.append((
    "plte_on_grayscale",
    SIG
    + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
    + plte3
    + chunk(b"IDAT", z_gray)
    + chunk(b"IEND", b""),
    -5,
))
MALFORMED.append((
    "plte_after_idat",
    SIG
    + chunk(b"IHDR", ihdr_payload(1, 1, 8, 2))
    + chunk(b"IDAT", z_rgb)
    + plte3
    + chunk(b"IEND", b""),
    -5,
))
MALFORMED.append((
    "duplicate_plte",
    SIG
    + chunk(b"IHDR", ihdr_payload(1, 1, 8, 2))
    + plte3
    + plte3
    + chunk(b"IDAT", z_rgb)
    + chunk(b"IEND", b""),
    -5,
))
MALFORMED.append((
    "no_idat",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) + chunk(b"IEND", b""),
    -5,
))
MALFORMED.append((
    "unknown_critical",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) + chunk(b"ABCD", b"x") + chunk(b"IEND", b""),
    -6,
))
MALFORMED.append((
    "trailing_bytes",
    base + b"JUNK",
    -5,
))
MALFORMED.append((
    "bad_zlib_header",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) +
    chunk(b"IDAT", b"\x00\x00" + zlib.compress(b"\x00\x05")) +
    chunk(b"IEND", b""),
    -7,
))
MALFORMED.append((
    "bad_zlib_fcheck",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) +
    chunk(b"IDAT", b"\x78\x9d" + zlib.compress(b"\x00\x05")[2:]) +
    chunk(b"IEND", b""),
    -7,
))

good_z = zlib.compress(b"\x00\x05")
MALFORMED.append((
    "truncated_deflate",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) +
    chunk(b"IDAT", good_z[:4] + good_z[-4:]) +
    chunk(b"IEND", b""),
    -8,
))
MALFORMED.append((
    "bad_adler",
    make_png(1, 1, 1, [bytes([5])], [0], adler_override=0x12345678),
    -9,
))
bad_raw = b"\x00\x05\x06"
MALFORMED.append((
    "raw_size_mismatch",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) +
    chunk(b"IDAT", zlib.compress(bad_raw)) +
    chunk(b"IEND", b""),
    -12,
))
bad_filt_raw = b"\x05\x05"
MALFORMED.append((
    "bad_filter_type",
    SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)) +
    chunk(b"IDAT", zlib.compress(bad_filt_raw)) +
    chunk(b"IEND", b""),
    -11,
))
MALFORMED.append((
    "oversized_dims",
    SIG + chunk(b"IHDR", ihdr_payload(5000, 5000, 8, 6)) + chunk(b"IEND", b""),
    -10,
))
MALFORMED.append((
    "ihdr_too_short",
    SIG + chunk(b"IHDR", b"\x00\x00\x00\x01") + chunk(b"IEND", b""),
    -2,
))

ADV_ANY_ERR = -1000
AdvInfo = tuple[int, int, int, int, int, int]
AdvCaseTuple = tuple[str, bytes, int, AdvInfo | None, bytes]


class PngPrng:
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

    def byte(self) -> int:
        return self.next_u64() & 0xFF


class BitWriter:
    """LSB-first bit packer for hand-crafted RFC 1951 streams."""

    def __init__(self) -> None:
        self.out = bytearray()
        self.cur = 0
        self.nbits = 0

    def bit(self, b: int) -> None:
        self.cur |= (b & 1) << self.nbits
        self.nbits += 1
        if self.nbits == 8:
            self.out.append(self.cur)
            self.cur = 0
            self.nbits = 0

    def bits_lsb(self, value: int, n: int) -> None:
        for i in range(n):
            self.bit((value >> i) & 1)

    def bits_msb(self, value: int, n: int) -> None:
        for i in range(n - 1, -1, -1):
            self.bit((value >> i) & 1)

    def finish(self) -> bytes:
        if self.nbits:
            self.out.append(self.cur)
            self.cur = 0
            self.nbits = 0
        return bytes(self.out)


def ref_decode_png(data: bytes) -> tuple[bool, AdvInfo, bytes]:
    """Python stdlib (zlib/struct) reference model for the fmx_png contract."""
    empty = (0, 0, 0, 0, 0, 0)
    if len(data) < 8 or data[:8] != SIG:
        return (False, empty, b"")
    pos = 8
    seen_ihdr = False
    seen_idat = False
    idat_closed = False
    seen_plte = False
    seen_iend = False
    idat = bytearray()
    width = height = bit_depth = color_type = channels = 0
    stride = raw_size = total_pixels = 0
    while not seen_iend:
        if pos + 12 > len(data):
            return (False, empty, b"")
        clen = struct.unpack_from(">I", data, pos)[0]
        type_off = pos + 4
        data_off = pos + 8
        data_end = data_off + clen
        if data_end + 4 > len(data):
            return (False, empty, b"")
        stored_crc = struct.unpack_from(">I", data, data_end)[0]
        calc_crc = zlib.crc32(data[type_off:data_end]) & 0xFFFFFFFF
        if stored_crc != calc_crc:
            return (False, empty, b"")
        tag = data[type_off:type_off + 4]
        payload = data[data_off:data_end]
        if tag == b"IHDR":
            if seen_ihdr or pos != 8 or clen != 13:
                return (False, empty, b"")
            seen_ihdr = True
            width, height, bit_depth, color_type, comp, filt, inter = struct.unpack(
                ">IIBBBBB", payload
            )
            if width == 0 or height == 0:
                return (False, empty, b"")
            if bit_depth != 8 or comp != 0 or filt != 0 or inter != 0:
                return (False, empty, b"")
            ch_map = {0: 1, 2: 3, 4: 2, 6: 4}
            if color_type not in ch_map:
                return (False, empty, b"")
            channels = ch_map[color_type]
            row_bytes = width * channels
            raw64 = (row_bytes + 1) * height
            pix64 = row_bytes * height
            if raw64 > 8192 or pix64 > 8192:
                return (False, empty, b"")
            stride = row_bytes
            raw_size = raw64
            total_pixels = pix64
        elif tag == b"IDAT":
            if not seen_ihdr or idat_closed:
                return (False, empty, b"")
            seen_idat = True
            if clen > 4096 - len(idat):
                return (False, empty, b"")
            idat.extend(payload)
        elif tag == b"IEND":
            if not seen_ihdr or len(idat) == 0 or clen != 0:
                return (False, empty, b"")
            seen_iend = True
            pos = data_end + 4
            if pos != len(data):
                return (False, empty, b"")
        elif tag == b"PLTE":
            if not seen_ihdr or seen_idat or seen_plte or color_type in (0, 4):
                return (False, empty, b"")
            if clen == 0 or clen % 3 != 0 or clen > 768:
                return (False, empty, b"")
            seen_plte = True
        else:
            if tag[0] < 97:
                return (False, empty, b"")
            if seen_idat:
                idat_closed = True
        if not seen_iend:
            pos = data_end + 4
    if not seen_ihdr or not seen_iend or len(idat) < 6:
        return (False, empty, b"")
    if total_pixels > 8192:
        return (False, empty, b"")
    if raw_size > 8192:
        return (False, empty, b"")
    cmf = idat[0]
    flg = idat[1]
    if (cmf & 15) != 8 or (cmf >> 4) > 7:
        return (False, empty, b"")
    if ((cmf * 256 + flg) % 31) != 0:
        return (False, empty, b"")
    if (flg & 32) != 0:
        return (False, empty, b"")
    zlimit = len(idat) - 4
    dec = zlib.decompressobj(-15)
    try:
        raw = dec.decompress(bytes(idat[2:zlimit]), 8193)
    except zlib.error:
        return (False, empty, b"")
    if len(raw) > 8192 or not dec.eof:
        return (False, empty, b"")
    if len(raw) != raw_size:
        return (False, empty, b"")
    expected_adler = struct.unpack_from(">I", idat, zlimit)[0]
    if (zlib.adler32(raw) & 0xFFFFFFFF) != expected_adler:
        return (False, empty, b"")
    bpp = channels
    prev = bytes(stride)
    pixels = bytearray()
    for y in range(height):
        row_start = y * (stride + 1)
        ftype = raw[row_start]
        if ftype > 4:
            return (False, empty, b"")
        row = bytearray(raw[row_start + 1:row_start + 1 + stride])
        for i in range(stride):
            left = row[i - bpp] if i >= bpp else 0
            up = prev[i]
            upleft = prev[i - bpp] if i >= bpp else 0
            if ftype == 1:
                pred = left
            elif ftype == 2:
                pred = up
            elif ftype == 3:
                pred = (left + up) // 2
            elif ftype == 4:
                pred = paeth(left, up, upleft)
            else:
                pred = 0
            row[i] = (row[i] + pred) & 0xFF
        pixels.extend(row)
        prev = bytes(row)
    info = (width, height, bit_depth, color_type, channels, len(idat))
    return (True, info, bytes(pixels))


def _model_case(label: str, data: bytes) -> AdvCaseTuple:
    ok, info, pixels = ref_decode_png(data)
    if ok:
        return (label, data, 0, info, pixels)
    return (label, data, ADV_ANY_ERR, None, b"")


def _err_case(label: str, data: bytes, rc: int = ADV_ANY_ERR) -> AdvCaseTuple:
    return (label, data, rc, None, b"")


def _fixed_lit_code(sym: int) -> tuple[int, int]:
    if sym <= 143:
        return (0x30 + sym, 8)
    if sym <= 255:
        return (0x190 + sym - 144, 9)
    if sym <= 279:
        return (sym - 256, 7)
    return (0xC0 + sym - 280, 8)


def _fixed_block(ops: list[tuple[str, int]]) -> bytes:
    bw = BitWriter()
    bw.bit(1)
    bw.bit(1)
    bw.bit(0)
    for kind, value in ops:
        if kind == "sym":
            code, nbits = _fixed_lit_code(value)
            bw.bits_msb(code, nbits)
        elif kind == "dist":
            bw.bits_msb(value, 5)
        elif kind == "zero_bits":
            for _ in range(value):
                bw.bit(0)
        else:
            raise ValueError(kind)
    return bw.finish()


def _dynamic_prefix(hlit: int, hdist: int, hclen: int, cl_values: list[int]) -> BitWriter:
    bw = BitWriter()
    bw.bit(1)
    bw.bit(0)
    bw.bit(1)
    bw.bits_lsb(hlit, 5)
    bw.bits_lsb(hdist, 5)
    bw.bits_lsb(hclen, 4)
    for value in cl_values:
        bw.bits_lsb(value, 3)
    return bw


def _zlib_idat(deflate: bytes, adler: int = 0) -> bytes:
    return b"\x78\x01" + deflate + struct.pack(">I", adler & 0xFFFFFFFF)


def _gray_idat_png(idat_payload: bytes) -> bytes:
    return (
        SIG
        + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
        + chunk(b"IDAT", idat_payload)
        + chunk(b"IEND", b"")
    )


def build_truncated_cases() -> list[AdvCaseTuple]:
    cases: list[AdvCaseTuple] = []
    trunc_bases = (
        ("gray1x1", g),
        ("rgb3x2", rgb),
        ("rgba_filters", rgba_png),
        ("multi_idat", multi),
        ("ancillary", anc),
    )
    for name, base in trunc_bases:
        for cut in range(len(base)):
            cases.append(_err_case(f"trunc_{name}_{cut}", base[:cut]))
    prng = PngPrng(0x1607A0C1)
    all_bases = (g, rgb, ga, rgba_png, multi, stored, anc, rgb_plte)
    for idx in range(48):
        base = all_bases[prng.below(len(all_bases))]
        cut = prng.below(len(base))
        cases.append(_err_case(f"trunc_rand_{idx}", base[:cut]))
    return cases


def build_magic_cases() -> list[AdvCaseTuple]:
    cases: list[AdvCaseTuple] = []
    prng = PngPrng(0x160BADC0DE)
    for n in range(8):
        cases.append(_err_case(f"magic_short_{n}", b"\x00" * n, -1))
        if n > 0:
            rand = bytes(prng.byte() for _ in range(n))
            cases.append(_err_case(f"magic_rand_{n}", rand, -1))
    bad8 = [
        b"\x00" * 8,
        b"PNG\r\n\x1a\n\x00",
        b"\x89PNG\r\n\x1a\x0b",
        b"\x88PNG\r\n\x1a\n",
        b"89504e470d0a1a0a",
        bytes(prng.byte() for _ in range(8)),
    ]
    for idx, raw in enumerate(bad8):
        cases.append(_err_case(f"magic_bad8_{idx}", raw, -1))
    for pos in range(8):
        for mask in (0x01, 0x80, 0xFF):
            buf = bytearray(SIG)
            buf[pos] ^= mask
            cases.append(_err_case(f"magic_flip_{pos}_{mask:02x}", bytes(buf), -1))
    return cases


def build_struct_cases() -> list[AdvCaseTuple]:
    cases: list[AdvCaseTuple] = []

    def add(name: str, data: bytes, rc: int) -> None:
        cases.append(_err_case(name, data, rc))

    ihdr = chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
    ihdr_rgb = chunk(b"IHDR", ihdr_payload(1, 1, 8, 2))
    ihdr_ga = chunk(b"IHDR", ihdr_payload(1, 1, 8, 4))
    iend = chunk(b"IEND", b"")
    idat_gray = chunk(b"IDAT", z_gray)
    idat_rgb = chunk(b"IDAT", z_rgb)
    idat_ga = chunk(b"IDAT", zlib.compress(b"\x00\x05\x0a"))
    plte = chunk(b"PLTE", b"\x11\x22\x33")
    anc = chunk(b"tEXt", b"k\x00v")

    add("sig_only", SIG, -3)
    add("sig_plus_3", SIG + b"abc", -3)
    add("sig_plus_11", SIG + bytes(11), -3)
    add("chunk_hdr_partial", SIG + ihdr + bytes(11), -3)
    add("ihdr_crc_truncated", SIG + ihdr[:-1], -3)
    add("idat_crc_truncated", SIG + ihdr + idat_gray[:-1], -3)
    add("iend_crc_truncated", SIG + ihdr + idat_gray + iend[:-1], -3)
    add(
        "chunk_len_ffffffff",
        SIG + struct.pack(">I", 0xFFFFFFFF) + b"IHDR" + ihdr_payload(1, 1, 8, 0),
        -3,
    )
    add(
        "chunk_len_80000000",
        SIG + struct.pack(">I", 0x80000000) + b"IHDR" + ihdr_payload(1, 1, 8, 0),
        -3,
    )
    add(
        "chunk_len_past_eof",
        SIG + struct.pack(">I", 14) + b"IHDR" + ihdr_payload(1, 1, 8, 0) + bytes(4),
        -3,
    )
    add(
        "chunk_len_remaining_minus3",
        SIG + struct.pack(">I", 13) + b"IHDR" + ihdr_payload(1, 1, 8, 0) + bytes(3),
        -3,
    )
    add("ihdr_len_0", SIG + chunk(b"IHDR", b""), -2)
    add("ihdr_len_12", SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0)[:12]), -2)
    add("ihdr_len_14", SIG + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0) + b"\x00"), -2)
    add("ihdr_len_100", SIG + chunk(b"IHDR", bytes(100)), -2)
    add("duplicate_ihdr", SIG + ihdr + ihdr, -2)
    add("ihdr_after_ancillary", SIG + anc + ihdr + iend, -2)
    add("iend_len_nonzero", SIG + ihdr + chunk(b"IEND", b"\x00"), -5)
    add("idat_before_ihdr", SIG + idat_gray + ihdr + iend, -5)
    add("duplicate_iend", SIG + ihdr + idat_gray + iend + iend, -5)
    add("trailing_1", SIG + ihdr + idat_gray + iend + b"\x00", -5)
    add("trailing_4", SIG + ihdr + idat_gray + iend + b"JUNK", -5)
    add("trailing_chunk", SIG + ihdr + idat_gray + iend + anc, -5)
    add(
        "nonconsecutive_idat",
        SIG
        + ihdr
        + chunk(b"IDAT", z_gray[:2])
        + anc
        + chunk(b"IDAT", z_gray[2:])
        + iend,
        -5,
    )
    add("zero_idat_only", SIG + ihdr + chunk(b"IDAT", b"") + iend, -5)
    add("plte_on_grayscale", SIG + ihdr + plte + idat_gray + iend, -5)
    add("plte_on_gray_alpha", SIG + ihdr_ga + plte + idat_ga + iend, -5)
    add("plte_after_idat", SIG + ihdr_rgb + idat_rgb + plte + iend, -5)
    add("duplicate_plte", SIG + ihdr_rgb + plte + plte + idat_rgb + iend, -5)
    for n in (0, 1, 2, 4, 769):
        add(
            f"plte_bad_len_{n}",
            SIG + ihdr_rgb + chunk(b"PLTE", bytes(n)) + idat_rgb + iend,
            -6,
        )
    add("unknown_critical", SIG + ihdr + chunk(b"ABCD", b"x") + iend, -6)
    add("unknown_critical_after_idat", SIG + ihdr + idat_gray + chunk(b"ABCD", b"") + iend, -6)
    add("bad_crc_ihdr", SIG + chunk_bad_crc(b"IHDR", ihdr_payload(1, 1, 8, 0)), -4)
    add("bad_crc_idat", SIG + ihdr + chunk_bad_crc(b"IDAT", z_gray), -4)
    add("bad_crc_iend", SIG + ihdr + idat_gray + chunk_bad_crc(b"IEND", b""), -4)
    add(
        "bad_crc_plte",
        SIG + ihdr_rgb + chunk_bad_crc(b"PLTE", b"\x11\x22\x33") + idat_rgb + iend,
        -4,
    )
    add(
        "bad_crc_ancillary",
        SIG + ihdr + chunk_bad_crc(b"tEXt", b"k\x00v") + idat_gray + iend,
        -4,
    )
    add("idat_total_4097", SIG + ihdr + chunk(b"IDAT", bytes(4097)) + iend, -10)
    add(
        "idat_4096_then_1",
        SIG + ihdr + chunk(b"IDAT", bytes(4096)) + chunk(b"IDAT", b"\x00") + iend,
        -10,
    )
    add(
        "idat_4095_then_2",
        SIG + ihdr + chunk(b"IDAT", bytes(4095)) + chunk(b"IDAT", b"\x00\x00") + iend,
        -10,
    )
    add(
        "ihdr_dims_huge",
        SIG + chunk(b"IHDR", ihdr_payload(0xFFFFFFFF, 0xFFFFFFFF, 8, 6)) + iend,
        -10,
    )
    add("ihdr_raw_8193", SIG + chunk(b"IHDR", ihdr_payload(8192, 1, 8, 0)) + iend, -10)
    add("ihdr_w_8193", SIG + chunk(b"IHDR", ihdr_payload(8193, 1, 8, 0)) + iend, -10)
    add("ihdr_h_8193", SIG + chunk(b"IHDR", ihdr_payload(1, 8193, 8, 0)) + iend, -10)
    unsupported = (
        ihdr_payload(1, 1, 4, 0),
        ihdr_payload(1, 1, 16, 0),
        ihdr_payload(1, 1, 8, 1),
        ihdr_payload(1, 1, 8, 5),
        ihdr_payload(1, 1, 8, 7),
        ihdr_payload(1, 1, 8, 0, 1, 0, 0),
        ihdr_payload(1, 1, 8, 0, 0, 1, 0),
        ihdr_payload(1, 1, 8, 0, 0, 0, 2),
    )
    for idx, payload in enumerate(unsupported):
        add(f"ihdr_unsupported_{idx}", SIG + chunk(b"IHDR", payload) + iend, -6)
    add("chunk_type_nul", SIG + ihdr + chunk(b"\x00\x00\x00\x00", b"") + iend, -6)
    add("no_ihdr_ancillary_only", SIG + anc + iend, -5)
    add("idat_after_ancillary_no_ihdr", SIG + anc + idat_gray, -5)
    add("iend_before_idat", SIG + ihdr + iend, -5)
    add("missing_iend_complete_chunks", SIG + ihdr + idat_gray, -3)
    add("idat_4096_boundary_bad_zlib", SIG + ihdr + chunk(b"IDAT", bytes(4096)) + iend, -7)
    return cases


def build_chunk_soup_cases() -> list[AdvCaseTuple]:
    cases: list[AdvCaseTuple] = []
    ihdr = chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
    idat_gray = chunk(b"IDAT", z_gray)
    iend = chunk(b"IEND", b"")
    anc = chunk(b"tEXt", b"k\x00v")
    plte = chunk(b"PLTE", b"\x11\x22\x33")
    perms = (
        ("perm_ihdr_idat_iend", SIG + ihdr + idat_gray + iend),
        ("perm_ihdr_anc_idat_iend", SIG + ihdr + anc + idat_gray + iend),
        ("perm_ihdr_idat_anc_iend", SIG + ihdr + idat_gray + anc + iend),
        ("perm_ihdr_idat_iend_anc", SIG + ihdr + idat_gray + iend + anc),
        ("perm_ihdr_plte_idat_iend", SIG + ihdr + plte + idat_gray + iend),
        ("perm_ihdr_idat_plte_iend", SIG + ihdr + idat_gray + plte + iend),
        ("perm_iend_ihdr_idat_iend", SIG + iend + ihdr + idat_gray + iend),
        ("perm_ihdr_idat_anc_idat_iend", SIG + ihdr + idat_gray + anc + idat_gray + iend),
        ("perm_ihdr_anc_anc_idat_iend", SIG + ihdr + anc + anc + idat_gray + iend),
        (
            "perm_ihdr_split_idat_iend",
            SIG + ihdr + chunk(b"IDAT", z_gray[:3]) + chunk(b"IDAT", z_gray[3:]) + iend,
        ),
    )
    for label, raw in perms:
        cases.append(_model_case(label, raw))
    prng = PngPrng(0x160C4A0F)
    tags = (
        b"IHDR",
        b"IDAT",
        b"IEND",
        b"PLTE",
        b"tEXt",
        b"gAMA",
        b"ABCD",
        b"aBCD",
        b"\x00\x01\x02\x03",
    )
    for idx in range(80):
        out = bytearray(SIG)
        nchunks = 1 + prng.below(5)
        for _ in range(nchunks):
            tag = tags[prng.below(len(tags))]
            payload = bytes(prng.byte() for _ in range(prng.below(20)))
            if prng.below(5) == 0:
                out += chunk_bad_crc(tag, payload)
            else:
                out += chunk(tag, payload)
        if prng.below(3) == 0:
            prefix = SIG[:prng.below(8)] + bytes(prng.byte() for _ in range(8))
            out = bytearray(prefix)
        cases.append(_model_case(f"soup_{idx}", bytes(out)))
    return cases


def build_bomb_cases() -> list[AdvCaseTuple]:
    cases: list[AdvCaseTuple] = []

    def add(name: str, data: bytes, rc: int) -> None:
        cases.append(_err_case(name, data, rc))

    # Compression bombs / output-buffer overflow attempts.
    add("bomb_8193", _gray_idat_png(zlib.compress(b"\x00" * 8193)), -8)
    add("bomb_100k", _gray_idat_png(zlib.compress(b"\x00" * 100000)), -8)
    add("bomb_8192_exact", _gray_idat_png(zlib.compress(b"\x00" * 8192)), -12)
    repeat_bomb = [("sym", 65)] + [("sym", 285), ("dist", 0)] * 32
    add("bomb_fixed_repeat", _gray_idat_png(_zlib_idat(_fixed_block(repeat_bomb))), -8)
    add("deflate_btype3", _gray_idat_png(_zlib_idat(b"\x07")), -8)

    # Out-of-bounds deflate back-references / invalid distance codes.
    add(
        "deflate_dist_oob_zero",
        _gray_idat_png(_zlib_idat(_fixed_block([("sym", 257), ("dist", 0)]))),
        -8,
    )
    add(
        "deflate_dist_oob_after_literal",
        _gray_idat_png(_zlib_idat(_fixed_block([("sym", 65), ("sym", 257), ("dist", 1)]))),
        -8,
    )
    add(
        "deflate_dist_oob_max",
        _gray_idat_png(
            _zlib_idat(_fixed_block([("sym", 65), ("sym", 257), ("dist", 29), ("zero_bits", 13)]))
        ),
        -8,
    )
    add(
        "deflate_dist_sym30",
        _gray_idat_png(_zlib_idat(_fixed_block([("sym", 257), ("dist", 30)]))),
        -8,
    )
    add(
        "deflate_len_sym286",
        _gray_idat_png(_zlib_idat(_fixed_block([("sym", 286)]))),
        -8,
    )

    # Valid deflate but wrong raw size / filter byte.
    add(
        "deflate_backref_raw_mismatch",
        _gray_idat_png(
            _zlib_idat(_fixed_block([("sym", 65), ("sym", 257), ("dist", 0), ("sym", 256)]))
        ),
        -12,
    )
    add("deflate_eob_only", _gray_idat_png(_zlib_idat(_fixed_block([("sym", 256)]))), -12)
    add(
        "deflate_literal_only",
        _gray_idat_png(_zlib_idat(_fixed_block([("sym", 65), ("sym", 256)]))),
        -12,
    )
    add("raw_short", _gray_idat_png(zlib.compress(b"\x00")), -12)
    add("raw_long", _gray_idat_png(zlib.compress(b"\x00\x05\x06")), -12)
    add("filter_5", _gray_idat_png(zlib.compress(bytes([5, 5]))), -11)
    add("filter_255", _gray_idat_png(zlib.compress(bytes([255, 5]))), -11)

    # Stored-block length corruption / truncation / bounded zero-length loop.
    add("stored_nlen_mismatch", _gray_idat_png(_zlib_idat(b"\x01\x01\x00\x02\x00")), -8)
    add("stored_len_oob", _gray_idat_png(_zlib_idat(b"\x01\xff\xff\x00\x00")), -8)
    add("stored_header_truncated", _gray_idat_png(_zlib_idat(b"\x01\x02")), -8)
    add("stored_len0_final", _gray_idat_png(_zlib_idat(b"\x01\x00\x00\xff\xff")), -12)
    add(
        "stored_nonfinal_zero_loop",
        _gray_idat_png(_zlib_idat(b"\x00\x00\x00\xff\xff" * 40)),
        -8,
    )

    # Malformed dynamic Huffman headers / code-length trees.
    add(
        "dynamic_hlit_overflow",
        _gray_idat_png(_zlib_idat(_dynamic_prefix(30, 0, 0, []).finish())),
        -8,
    )
    add(
        "dynamic_hdist_overflow",
        _gray_idat_png(_zlib_idat(_dynamic_prefix(0, 31, 0, []).finish())),
        -8,
    )
    add(
        "dynamic_cl_incomplete",
        _gray_idat_png(_zlib_idat(_dynamic_prefix(0, 0, 0, [1, 0, 0, 0]).finish())),
        -8,
    )
    add(
        "dynamic_cl_oversubscribed",
        _gray_idat_png(_zlib_idat(_dynamic_prefix(0, 0, 0, [1, 1, 1, 1]).finish())),
        -8,
    )
    bw = _dynamic_prefix(0, 0, 0, [1, 1, 0, 0])
    bw.bit(0)
    add("dynamic_repeat_at_start", _gray_idat_png(_zlib_idat(bw.finish())), -8)
    bw = _dynamic_prefix(0, 0, 0, [1, 0, 0, 1])
    for _ in range(257):
        bw.bit(0)
    bw.bit(1)
    bw.bits_lsb(3, 2)
    add("dynamic_repeat_overflow", _gray_idat_png(_zlib_idat(bw.finish())), -8)
    bw = _dynamic_prefix(0, 0, 0, [0, 0, 1, 1])
    for _ in range(2):
        bw.bit(1)
        bw.bits_lsb(118, 7)
    add("dynamic_missing_eob_len", _gray_idat_png(_zlib_idat(bw.finish())), -8)

    # zlib header / Adler-32 / IDAT boundary failures.
    add("zlib_bad_method", _gray_idat_png(b"\x77\x01" + bytes(4)), -7)
    add("zlib_bad_cinfo", _gray_idat_png(b"\x88\x00" + bytes(4)), -7)
    add("zlib_bad_fcheck", _gray_idat_png(b"\x78\x00" + bytes(4)), -7)
    add("zlib_fdict_set", _gray_idat_png(b"\x78\x20" + bytes(4)), -7)
    add("zlib_empty_deflate", _gray_idat_png(b"\x78\x01" + bytes(4)), -8)
    bad_adler = z_gray[:-4] + struct.pack(">I", (zlib.adler32(b"\x00\x05") ^ 1) & 0xFFFFFFFF)
    add("adler_mismatch", _gray_idat_png(bad_adler), -9)
    add("idat_4096_boundary_bad_zlib", _gray_idat_png(bytes(4096)), -7)
    add("idat_4097_overflow", _gray_idat_png(bytes(4097)), -10)

    # Out-of-bounds chunk lengths / truncated chunk offsets.
    ihdr = chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
    add(
        "oob_chunk_len_fffffff0",
        SIG + struct.pack(">I", 0xFFFFFFF0) + b"IDAT" + z_gray,
        -3,
    )
    add(
        "oob_chunk_len_7fffffff",
        SIG + ihdr + struct.pack(">I", 0x7FFFFFFF) + b"IDAT" + z_gray,
        -3,
    )
    add(
        "oob_idat_len_past_eof",
        SIG + ihdr + struct.pack(">I", 13) + b"IDAT" + z_gray[:4],
        -3,
    )
    return cases


def _split_chunks(png: bytes) -> list[tuple[bytes, bytes]]:
    chunks: list[tuple[bytes, bytes]] = []
    pos = 8
    while pos + 12 <= len(png):
        clen = struct.unpack_from(">I", png, pos)[0]
        if pos + 12 + clen > len(png):
            break
        tag = png[pos + 4:pos + 8]
        payload = png[pos + 8:pos + 8 + clen]
        chunks.append((tag, payload))
        pos += 12 + clen
    return chunks


def _join_chunks(chunks: list[tuple[bytes, bytes]]) -> bytes:
    out = bytearray(SIG)
    for tag, payload in chunks:
        out += chunk(tag, payload)
    return bytes(out)


def _compress_strategy(raw: bytes, level: int, strategy: int) -> bytes:
    co = zlib.compressobj(level, zlib.DEFLATED, 15, 8, strategy)
    return co.compress(raw) + co.flush()


def build_diff_cases() -> list[AdvCaseTuple]:
    cases: list[AdvCaseTuple] = []
    prng = PngPrng(0x160D1FF0)
    valid_generated: list[tuple[str, bytes]] = []

    # Boundary valid/invalid geometry cases.
    rows = [bytes(4095), bytes(4095)]
    cases.append(_model_case("edge_raw8192", make_png(4095, 2, 1, rows, [0, 1])))
    rows = [bytes(1) for _ in range(4096)]
    cases.append(_model_case("edge_h4096", make_png(1, 4096, 1, rows, [0])))
    bad = SIG + chunk(b"IHDR", ihdr_payload(8192, 1, 8, 0)) + chunk(b"IEND", b"")
    cases.append(_err_case("edge_raw8193", bad, -10))

    # All color types and valid PLTE/ancillary placements.
    for ct, ch in ((0, 1), (2, 3), (4, 2), (6, 4)):
        row = bytes((i * 17 + 3) & 0xFF for i in range(ch))
        cases.append(_model_case(f"edge_ct{ct}", make_png(1, 1, ch, [row], [4])))
    cases.append(
        _model_case(
            "edge_plte_768_rgb",
            make_png(1, 1, 3, [bytes([1, 2, 3])], [0], extra_chunk=chunk(b"PLTE", bytes(768))),
        )
    )
    cases.append(
        _model_case(
            "edge_plte_6_rgba",
            make_png(1, 1, 4, [bytes([1, 2, 3, 4])], [0], extra_chunk=chunk(b"PLTE", bytes(6))),
        )
    )
    cases.append(
        _model_case(
            "edge_anc_after_idat",
            SIG
            + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
            + chunk(b"IDAT", z_gray)
            + chunk(b"tEXt", b"k\x00v")
            + chunk(b"IEND", b""),
        )
    )
    cases.append(
        _model_case(
            "edge_lower_ancillary",
            SIG
            + chunk(b"IHDR", ihdr_payload(1, 1, 8, 0))
            + chunk(b"aBCD", b"\x00\x01")
            + chunk(b"IDAT", z_gray)
            + chunk(b"IEND", b""),
        )
    )

    # zlib strategy/level differential (stored, fixed, dynamic, RLE, Huffman-only).
    strat_rows = [
        bytes((x * 29 + y * 13 + c * 7) & 0xFF for x in range(4) for c in range(4))
        for y in range(4)
    ]
    strat_raw = filter_rows(strat_rows, 4, [0, 1, 2, 3, 4])
    strategies = (
        zlib.Z_DEFAULT_STRATEGY,
        zlib.Z_FILTERED,
        zlib.Z_HUFFMAN_ONLY,
        zlib.Z_RLE,
        zlib.Z_FIXED,
    )
    for idx, strategy in enumerate(strategies):
        comp = _compress_strategy(strat_raw, 6, strategy)
        png = make_png(4, 4, 4, strat_rows, [0, 1, 2, 3, 4], idat_override=comp)
        cases.append(_model_case(f"edge_strategy_{idx}", png))
    for idx, level in enumerate((0, 1, 6, 9)):
        png = make_png(4, 4, 4, strat_rows, [0, 1, 2, 3, 4], level=level, split_idat=2)
        cases.append(_model_case(f"edge_level_{idx}", png))

    # Random valid PNGs with random geometry, filters, chunk splits and ancillary data.
    for idx in range(24):
        ch = (1, 2, 3, 4)[prng.below(4)]
        w = 1 + prng.below(8)
        h = 1 + prng.below(8)
        rows = [bytes(prng.byte() for _ in range(w * ch)) for _ in range(h)]
        ftypes = [prng.below(5) for _ in range(h)]
        level = (0, 1, 6, 9)[prng.below(4)]
        split = 1 + prng.below(4)
        extra = bytearray()
        if prng.below(3) == 0:
            extra += chunk(
                b"tEXt", b"note\x00" + bytes(prng.byte() for _ in range(prng.below(8)))
            )
        if ch in (3, 4) and prng.below(3) == 0:
            entries = 1 + prng.below(8)
            extra += chunk(b"PLTE", bytes(prng.byte() for _ in range(entries * 3)))
        png = make_png(
            w,
            h,
            ch,
            rows,
            ftypes,
            level=level,
            split_idat=split,
            extra_chunk=bytes(extra) if extra else None,
        )
        if prng.below(3) == 0:
            png = png[:-12] + chunk(b"tEXt", b"tail\x00x") + png[-12:]
        expected = b"".join(rows)
        ok, info, pixels = ref_decode_png(png)
        if not ok or pixels != expected:
            raise RuntimeError(f"reference model rejected generated valid PNG #{idx}")
        cases.append((f"valid_rand_{idx}", png, 0, info, pixels))
        valid_generated.append((f"rand{idx}", png))

    # Deterministic mutation differential against Python zlib/struct model.
    bases: list[tuple[str, bytes]] = [
        *valid_generated[:8],
        ("gray1x1", g),
        ("rgb3x2", rgb),
        ("ga", ga),
        ("rgba", rgba_png),
        ("multi", multi),
        ("ancillary", anc),
        ("rgb_plte", rgb_plte),
        ("stored", stored),
    ]
    for name, base in bases:
        chunks = _split_chunks(base)
        for i in range(6):
            buf = bytearray(base)
            pos = prng.below(len(buf))
            buf[pos] ^= 1 << prng.below(8)
            cases.append(_model_case(f"mut_flip_{name}_{i}", bytes(buf)))
        for i in range(2):
            cut = prng.below(len(base))
            cases.append(_model_case(f"mut_trunc_{name}_{i}", base[:cut]))
        for i in range(2):
            buf = bytearray(base)
            pos = prng.below(len(buf) + 1)
            if prng.below(2) == 0:
                buf.insert(pos, prng.byte())
            else:
                del buf[min(pos, len(buf) - 1)]
            cases.append(_model_case(f"mut_indel_{name}_{i}", bytes(buf)))
        idat_idx = [j for j, (tag, _payload) in enumerate(chunks) if tag == b"IDAT"]
        if idat_idx:
            for i in range(6):
                j = idat_idx[prng.below(len(idat_idx))]
                tag, payload = chunks[j]
                if payload:
                    pbuf = bytearray(payload)
                    pbuf[prng.below(len(pbuf))] ^= 1 << prng.below(8)
                    new_payload = bytes(pbuf)
                else:
                    new_payload = bytes([prng.byte()])
                new_chunks = list(chunks)
                new_chunks[j] = (tag, new_payload)
                cases.append(_model_case(f"mut_idat_{name}_{i}", _join_chunks(new_chunks)))
        ihdr_idx = [j for j, (tag, _payload) in enumerate(chunks) if tag == b"IHDR"]
        if ihdr_idx:
            j = ihdr_idx[0]
            tag, payload = chunks[j]
            for i in range(3):
                pbuf = bytearray(payload)
                if pbuf:
                    pbuf[prng.below(len(pbuf))] ^= 1 << prng.below(8)
                new_chunks = list(chunks)
                new_chunks[j] = (tag, bytes(pbuf))
                cases.append(_model_case(f"mut_ihdr_{name}_{i}", _join_chunks(new_chunks)))
        for i in range(3):
            new_chunks = list(chunks)
            action = prng.below(3)
            if action == 0 and len(new_chunks) > 1:
                a = prng.below(len(new_chunks))
                b = prng.below(len(new_chunks))
                new_chunks[a], new_chunks[b] = new_chunks[b], new_chunks[a]
            elif action == 1:
                j = prng.below(len(new_chunks))
                new_chunks.insert(j, (b"tEXt", b"k\x00v"))
            else:
                j = prng.below(len(new_chunks))
                new_chunks.insert(j, new_chunks[j])
            cases.append(_model_case(f"mut_order_{name}_{i}", _join_chunks(new_chunks)))
    return cases


def _render_c_byte_array(name: str, blob: bytes) -> str:
    lines = [f"static const uint8_t {name}[] = {{"]
    for i in range(0, len(blob), 16):
        row = ", ".join(f"0x{b:02x}" for b in blob[i:i + 16])
        lines.append(f"    {row},")
    lines.append("};")
    return "\n".join(lines)


def build_adversarial_host() -> tuple[str, str]:
    groups = [
        ("truncated", build_truncated_cases()),
        ("invalid_magic", build_magic_cases()),
        ("malformed_lengths_nesting", build_struct_cases() + build_chunk_soup_cases()),
        ("compression_bombs_oob", build_bomb_cases()),
        ("stdlib_differential", build_diff_cases()),
    ]
    blob = bytearray()
    pixels_blob = bytearray()
    group_arrays: list[tuple[str, list[str]]] = []
    for group_name, cases in groups:
        if not cases:
            raise RuntimeError(f"empty adversarial group: {group_name}")
        rows: list[str] = []
        for label, data, expect_rc, info, pixels in cases:
            offset = len(blob)
            blob.extend(data)
            if expect_rc == 0:
                if info is None:
                    raise RuntimeError(f"missing info for success case {label}")
                width, height, bd, ct, ch, idat_bytes = info
                pix_off = len(pixels_blob)
                pixels_blob.extend(pixels)
                rows.append(
                    f'    {{"{label}", {offset}, {len(data)}, 1, 0, '
                    f"{width}, {height}, {bd}, {ct}, {ch}, {idat_bytes}, "
                    f"{pix_off}, {len(pixels)}}},"
                )
            else:
                rows.append(
                    f'    {{"{label}", {offset}, {len(data)}, 0, {expect_rc}, '
                    "0, 0, 0, 0, 0, 0, 0, 0},"
                )
        group_arrays.append((group_name, rows))
    if not blob:
        blob.extend(b"\x00")
    if not pixels_blob:
        pixels_blob.extend(b"\x00")
    decls: list[str] = [
        _render_c_byte_array("ADV_DATA", bytes(blob)),
        "",
        _render_c_byte_array("ADV_PIXELS", bytes(pixels_blob)),
        "",
        "typedef struct {",
        "    const char *label;",
        "    size_t offset;",
        "    size_t len;",
        "    int32_t expect_ok;",
        "    int64_t expect_rc;",
        "    uint32_t width;",
        "    uint32_t height;",
        "    uint32_t bit_depth;",
        "    uint32_t color_type;",
        "    uint32_t channels;",
        "    uint32_t idat_bytes;",
        "    size_t pixels_offset;",
        "    size_t pixels_len;",
        "} AdvCase;",
        "",
        "#define ADV_ANY_ERR (-1000)",
    ]
    for idx, (_group_name, rows) in enumerate(group_arrays):
        decls.append(f"static const AdvCase ADV_GROUP_{idx}[] = {{")
        decls.extend(rows)
        decls.append("};")
        decls.append("")
    decls.extend(
        [
            "static void run_adv_cases(const char *group, const AdvCase *cases, size_t ncases) {",
            "    uint8_t pixels[8192];",
            "    PngInfo info;",
            "    for (size_t i = 0; i < ncases; i++) {",
            "        const AdvCase *c = &cases[i];",
            "        memset(pixels, 0xA5, sizeof(pixels));",
            "        memset(&info, 0, sizeof(info));",
            "        int64_t rc = png_decode(",
            "            ADV_DATA + c->offset, c->len, pixels, sizeof(pixels), &info);",
            "        if (c->expect_ok) {",
            "            if (rc != 0) {",
            '                fprintf(stderr, "ADV FAIL [%s]: rc=%lld expected 0\\n",',
            "                        c->label, (long long)rc);",
            "                abort();",
            "            }",
            "            if (info.width != c->width || info.height != c->height",
            "                || info.bit_depth != c->bit_depth",
            "                || info.color_type != c->color_type",
            "                || info.channels != c->channels",
            "                || info.idat_bytes != c->idat_bytes) {",
            '                fprintf(stderr, "ADV FAIL [%s]: PngInfo mismatch\\n", c->label);',
            "                abort();",
            "            }",
            "            if (memcmp(pixels, ADV_PIXELS + c->pixels_offset, c->pixels_len) != 0) {",
            '                fprintf(stderr, "ADV FAIL [%s]: pixel mismatch\\n", c->label);',
            "                abort();",
            "            }",
            "        } else if (rc == 0) {",
            '            fprintf(stderr, "ADV FAIL [%s]: accepted malformed input\\n", c->label);',
            "            abort();",
            "        } else if (c->expect_rc != ADV_ANY_ERR && rc != c->expect_rc) {",
            '            fprintf(stderr, "ADV FAIL [%s]: rc=%lld expected %lld\\n",',
            "                    c->label, (long long)rc, (long long)c->expect_rc);",
            "            abort();",
            "        }",
            "    }",
            '    printf("[fmx_png] PASS: adversarial %s corpus (%zu cases)\\n", group, ncases);',
            "}",
            "",
            "static void run_adversarial_corpus(void) {",
        ]
    )
    for idx, (group_name, _rows) in enumerate(group_arrays):
        decls.append(
            f'    run_adv_cases("{group_name}", ADV_GROUP_{idx}, '
            f"sizeof(ADV_GROUP_{idx}) / sizeof(ADV_GROUP_{idx}[0]));"
        )
    decls.append("}")
    return ("\n".join(decls), "    run_adversarial_corpus();")


HOST_TEMPLATE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_png_c99.h"

#define PNG_OK 0
#define PNG_ERR_OUTPUT (-10)

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

__ADV_DECLS__

int main(void) {
    uint8_t pixels[8192];
    PngInfo info;
__VALID_CASES__
__INVALID_CASES__
    /* Output buffer too small */
    {
        uint8_t tiny[1];
        PngInfo ti;
        assert(png_decode(base_valid, sizeof(base_valid), tiny, 1, &ti) == PNG_ERR_OUTPUT);
    }
__ADV_CALL__
    printf("[fmx_png] PASS: chunks/CRC/zlib+deflate/5 filters + "
           "malformed chunk/size/truncation rejections");
    return 0;
}
"""


def c_bytes(name: str, data: bytes) -> str:
    body = ", ".join(str(b) for b in data)
    return f"    static const uint8_t {name}[] = {{ {body} }};"


def build_host() -> str:
    lines: list[str] = []
    for idx, (name, data, w, h, expected) in enumerate(VALID_CASES):
        vn = f"pngv{idx}_{name}"
        lines.append(c_bytes(vn, data))
        lines.append(c_bytes(f"exp{idx}", expected))
        lines.append(
            f"    memset(pixels, 0, sizeof(pixels));\n"
            f"    memset(&info, 0, sizeof(info));\n"
            f"    assert(png_decode({vn}, sizeof({vn}), pixels, sizeof(pixels), &info)"
            f" == PNG_OK);\n"
            f"    assert(info.width == {w} && info.height == {h});\n"
            f"    assert(memcmp(pixels, exp{idx}, sizeof(exp{idx})) == 0);"
        )
    # expose a valid base for tiny-buffer test
    vn_base = "base_valid"
    lines.append(c_bytes(vn_base, VALID_CASES[2][1]))
    for idx, (name, data, expected) in enumerate(MALFORMED):
        vn = f"pngm{idx}_{name}"
        lines.append(c_bytes(vn, data))
        if expected is None:
            lines.append(
                f"    assert(png_decode({vn}, sizeof({vn}), pixels, sizeof(pixels), &info) != 0);"
            )
        else:
            lines.append(
                f"    assert(png_decode({vn}, sizeof({vn}), pixels, sizeof(pixels), &info)"
                f" == {expected});"
            )
    adv_decls, adv_call = build_adversarial_host()
    return (
        HOST_TEMPLATE.replace("__VALID_CASES__", "\n".join(lines[: len(VALID_CASES) * 3 + 1]))
        .replace("__INVALID_CASES__", "\n".join(lines[len(VALID_CASES) * 3 + 1:]))
        .replace("__ADV_DECLS__", adv_decls)
        .replace("__ADV_CALL__", adv_call)
    )


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_png wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_png_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_png_{std}"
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
                raise RuntimeError(f"fmx_png ({std}) leaked hosted headers/symbols")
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
                str(work / "fmx_png_c99.c"),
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
