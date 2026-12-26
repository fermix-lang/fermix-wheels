#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix TrueType TTF parser/outline extractor."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import struct
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_ttf.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")


def be16(n: int) -> bytes:
    return struct.pack(">H", n & 0xFFFF)


def be32(n: int) -> bytes:
    return struct.pack(">I", n & 0xFFFFFFFF)


def i16(n: int) -> bytes:
    return struct.pack(">h", n)


def glyph_header(ncont: int, bbox: tuple[int, int, int, int] = (0, 0, 100, 100)) -> bytes:
    return i16(ncont) + struct.pack(">hhhh", *bbox)


def make_glyph1() -> bytes:
    out = bytearray(glyph_header(1, (0, 0, 100, 80)))
    out += be16(2)  # endPts [2]
    out += be16(0)  # instructionLength
    out += bytes([0x31, 0x33, 0x27])  # flags
    out += bytes([100, 50])           # x deltas: +100, -50
    out += bytes([80])                # y delta: +80
    return bytes(out)


def make_glyph2() -> bytes:
    out = bytearray(glyph_header(2, (0, -10, 10, 10)))
    out += be16(1) + be16(4)  # endPts [1, 4]
    out += be16(0)
    out += bytes([0x39, 0x01, 0x32, 0x15, 0x35])  # flags with repeat
    out += bytes([10])        # x delta p2 +10
    out += bytes([10, 20])    # y deltas p3 -10, p4 +20
    return bytes(out)


def make_glyph3_composite() -> bytes:
    out = bytearray(glyph_header(-1))
    out += be16(0) + be16(1) + bytes([0x07, 0x00])  # dummy component bytes
    return bytes(out)


def make_cmap(mutate: str | None = None) -> bytes:
    starts = [0x41, 0x61, 0xFFFF]
    ends = [0x43, 0x62, 0xFFFF]
    deltas = [(1 - 0x41) & 0xFFFF, 0, 1]
    segs = 3
    ro_base = 16 + 6 * segs
    glyph_array_base = 16 + 8 * segs
    ros = [0, glyph_array_base - (ro_base + 2), 0]
    if mutate == "bad_ro":
        ros[1] = 0x0F00
    glyph_array = [2, 3]
    sub = bytearray()
    sub += be16(4)
    sub += be16(16 + 8 * segs + 2 * len(glyph_array))
    sub += be16(0)
    sub += be16(segs * 2)
    sub += be16(0) + be16(0) + be16(0)
    for e in ends:
        sub += be16(e)
    sub += be16(0)
    for s in starts:
        sub += be16(s)
    for d in deltas:
        sub += be16(d)
    for r in ros:
        sub += be16(r)
    for g in glyph_array:
        sub += be16(g)
    if mutate == "bad_endcode":
        sub[14 + 4:14 + 6] = be16(0x1234)
    elif mutate == "overlap":
        sub[16 + segs * 2 + 2:16 + segs * 2 + 4] = be16(0x43)
    cmap = bytearray(be16(0) + be16(1) + be16(3) + be16(1) + be32(12))
    cmap += sub
    if mutate == "no_format4":
        cmap = bytearray(be16(0) + be16(1) + be16(3) + be16(1) + be32(12))
        cmap += be16(0) + be16(8) + be16(0) + be16(0)
    elif mutate == "oob_suboff":
        cmap[8:12] = be32(0x1000)
    elif mutate == "bad_segcount":
        cmap[12 + 6:12 + 8] = be16(3)
    return bytes(cmap)


def build_tables(
    glyphs: list[bytes],
    short_loca: bool = False,
    *,
    head_mutate: str | None = None,
    maxp_glyphs: int | None = None,
    hhea_numhm: int | None = None,
    hmtx_short: bool = False,
    loca_mutate: str | None = None,
    cmap_mutate: str | None = None,
) -> dict[bytes, bytes]:
    head = bytearray(54)
    head[0:4] = be32(0x00010000)
    head[12:16] = be32(0x5F0F3CF5)
    head[18:20] = be16(1000)
    head[50:52] = i16(0 if short_loca else 1)
    if head_mutate == "bad_magic":
        head[12:16] = be32(0x5F0F3CF4)
    elif head_mutate == "short":
        head = head[:20]
    elif head_mutate == "bad_locfmt":
        head[50:52] = i16(2)

    n = 4 if maxp_glyphs is None else maxp_glyphs
    maxp = be32(0x00010000) + be16(n)

    num_hmetrics = 3 if hhea_numhm is None else hhea_numhm
    hhea = bytearray(36)
    hhea[0:4] = be32(0x00010000)
    hhea[34:36] = be16(num_hmetrics)

    hmtx = bytearray()
    hmtx += be16(500) + i16(0)
    hmtx += be16(600) + i16(10)
    hmtx += be16(700) + i16(-20)
    hmtx += i16(5)
    if hmtx_short:
        hmtx = hmtx[:8]

    padded = []
    for g in glyphs:
        if len(g) % 2 == 1:
            padded.append(g + b"\x00")
        else:
            padded.append(g)
    glyf = b"".join(padded)
    offsets = [0]
    for g in padded:
        offsets.append(offsets[-1] + len(g))
    # Note: glyph0 empty means glyph1 starts at offset 0 naturally.
    if loca_mutate == "nonmonotonic":
        offsets[3] = offsets[2] - 2 if offsets[2] >= 2 else 0
    elif loca_mutate == "beyond":
        offsets[4] = len(glyf) + 100
    loca = bytearray()
    for off in offsets:
        if short_loca:
            loca += be16(off // 2)
        else:
            loca += be32(off)
    if loca_mutate == "short":
        loca = loca[: len(loca) - 2]

    cmap = make_cmap(cmap_mutate)
    return {
        b"head": bytes(head),
        b"maxp": bytes(maxp),
        b"hhea": bytes(hhea),
        b"hmtx": bytes(hmtx),
        b"cmap": cmap,
        b"loca": bytes(loca),
        b"glyf": bytes(glyf),
    }


def build_sfnt(
    tables: dict[bytes, bytes],
    *,
    table_record_override: tuple[bytes, int, int] | None = None,
) -> bytes:
    tags = sorted(tables.keys())
    num = len(tags)
    header = be32(0x00010000) + be16(num) + be16(0) + be16(0) + be16(0)
    directory = bytearray()
    data = bytearray()
    base = 12 + 16 * num
    # pad to 4-byte alignment start
    while (base + len(data)) % 4 != 0:
        data.append(0)
    for tag in tags:
        tdata = tables[tag]
        if tag == b"" or not tdata:
            # still valid table (empty glyf possible) - keep offset current
            pass
        off = base + len(data)
        length = len(tdata)
        if table_record_override is not None and table_record_override[0] == tag:
            off, length = table_record_override[1], table_record_override[2]
        directory += tag + be32(0) + be32(off) + be32(length)
        data += tdata
        while (base + len(data)) % 4 != 0:
            data.append(0)
    return header + bytes(directory) + bytes(data)


def base_font(short_loca: bool = False) -> bytes:
    tables = build_tables(
        [b"", make_glyph1(), make_glyph2(), make_glyph3_composite()],
        short_loca=short_loca,
    )
    return build_sfnt(tables)


VALID_FONTS = {
    "main": base_font(False),
    "short": base_font(True),
}

# Build special fonts for adversarial tests
trunc_glyph_font = build_sfnt(build_tables(
    [b"", glyph_header(1)[:10] + be16(2), make_glyph2(), make_glyph3_composite()],
    short_loca=False,
))
GLYPHS = [b"", make_glyph1(), make_glyph2(), make_glyph3_composite()]
bad_ro_font = build_sfnt(build_tables(GLYPHS, cmap_mutate="bad_ro"))


def mk_tables(**kwargs: object) -> dict[bytes, bytes]:
    return build_tables(GLYPHS, **kwargs)  # type: ignore[arg-type]


t = mk_tables()
t_no_head = {k: v for k, v in t.items() if k != b"head"}
t_bad_magic = mk_tables(head_mutate="bad_magic")
t_head_short = mk_tables(head_mutate="short")
t_bad_locfmt = mk_tables(head_mutate="bad_locfmt")
t_maxp0 = mk_tables(maxp_glyphs=0)
t_hhea0 = mk_tables(hhea_numhm=0)
t_hhea5 = mk_tables(hhea_numhm=5)
t_hmtx_short = mk_tables(hmtx_short=True)
t_loca_short = mk_tables(loca_mutate="short")
t_loca_nonmono = mk_tables(loca_mutate="nonmonotonic")
t_loca_beyond = mk_tables(loca_mutate="beyond")
t_cmap_no4 = mk_tables(cmap_mutate="no_format4")
t_cmap_badend = mk_tables(cmap_mutate="bad_endcode")
t_cmap_overlap = mk_tables(cmap_mutate="overlap")
t_cmap_badseg = mk_tables(cmap_mutate="bad_segcount")
t_cmap_oob = mk_tables(cmap_mutate="oob_suboff")

MALFORMED_FONTS: list[tuple[str, bytes, int]] = [
    ("short_header", b"\x00\x01\x00\x00\x00\x07\x00\x00", -1),
    ("bad_version", be32(0x4F54544F) + be16(7) + b"\x00" * 6 + b"\x00" * 112, -2),
    ("dir_oob", be32(0x00010000) + be16(1000) + b"\x00" * 6 + b"\x00" * 16, -3),
    ("table_oob", build_sfnt(t, table_record_override=(b"glyf", 0, 0x00FFFFFF)), -4),
    ("missing_head", build_sfnt(t_no_head), -5),
    ("head_bad_magic", build_sfnt(t_bad_magic), -6),
    ("head_short", build_sfnt(t_head_short), -6),
    ("head_bad_locfmt", build_sfnt(t_bad_locfmt), -6),
    ("maxp_zero_glyphs", build_sfnt(t_maxp0), -7),
    ("hhea_zero_hmetrics", build_sfnt(t_hhea0), -8),
    ("hhea_too_many_hmetrics", build_sfnt(t_hhea5), -8),
    ("hmtx_short", build_sfnt(t_hmtx_short), -8),
    ("loca_short", build_sfnt(t_loca_short), -9),
    ("loca_nonmonotonic", build_sfnt(t_loca_nonmono), -9),
    ("loca_beyond_glyf", build_sfnt(t_loca_beyond), -9),
    ("cmap_no_format4", build_sfnt(t_cmap_no4), -10),
    ("cmap_bad_endcode", build_sfnt(t_cmap_badend), -10),
    ("cmap_overlap_segments", build_sfnt(t_cmap_overlap), -10),
    ("cmap_bad_segcount", build_sfnt(t_cmap_badseg), -10),
    ("cmap_oob_suboff", build_sfnt(t_cmap_oob), -10),
]

# --- Deterministic adversarial corpus and Python stdlib (struct) differential model ---

TTF_OK = 0
TTF_ERR_HEADER = -1
TTF_ERR_SFNT = -2
TTF_ERR_DIR = -3
TTF_ERR_TABLE = -4
TTF_ERR_MISSING = -5
TTF_ERR_HEAD = -6
TTF_ERR_MAXP = -7
TTF_ERR_HMTX = -8
TTF_ERR_LOCA = -9
TTF_ERR_CMAP = -10
TTF_ERR_GID = -20
TTF_ERR_COMPOSITE = -21
TTF_ERR_GLYPH = -22
TTF_ERR_METRICS = -23
TTF_ERR_NOT_FOUND = -30

INFO_FIELDS = (
    "num_tables",
    "units_per_em",
    "num_glyphs",
    "index_to_loc_format",
    "num_hmetrics",
    "head_off",
    "head_len",
    "maxp_off",
    "maxp_len",
    "hhea_off",
    "hhea_len",
    "cmap_off",
    "cmap_len",
    "cmap4_sub",
    "cmap4_len",
    "cmap4_seg",
    "loca_off",
    "loca_len",
    "glyf_off",
    "glyf_len",
    "hmtx_off",
    "hmtx_len",
)

INDEX_PROBES = (0x0000, 0x0041, 0x0042, 0x0043, 0x0061, 0x0062, 0x007A, 0xFFFD, 0xFFFF, 0x10000)
GID_PROBES = (0, 1, 2, 3, 4)


class TtfPrng:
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


def _u16(b: bytes, off: int) -> int:
    return int(struct.unpack_from(">H", b, off)[0])


def _u32(b: bytes, off: int) -> int:
    return int(struct.unpack_from(">I", b, off)[0])


def _i16(b: bytes, off: int) -> int:
    return int(struct.unpack_from(">h", b, off)[0])


def model_parse(font: bytes) -> tuple[int, dict[str, int]]:
    info = {k: 0 for k in INFO_FIELDS}
    n = len(font)
    if n < 12:
        return TTF_ERR_HEADER, info
    version = _u32(font, 0)
    if version not in (0x00010000, 0x74727565):
        return TTF_ERR_SFNT, info
    num_tables = _u16(font, 4)
    if num_tables == 0 or num_tables * 16 + 12 > n:
        return TTF_ERR_DIR, info
    info["num_tables"] = num_tables
    found = {
        b"head": 0,
        b"maxp": 0,
        b"hhea": 0,
        b"hmtx": 0,
        b"cmap": 0,
        b"loca": 0,
        b"glyf": 0,
    }
    tag_map = {
        0x68656164: (b"head", "head_off", "head_len"),
        0x6D617870: (b"maxp", "maxp_off", "maxp_len"),
        0x68686561: (b"hhea", "hhea_off", "hhea_len"),
        0x686D7478: (b"hmtx", "hmtx_off", "hmtx_len"),
        0x636D6170: (b"cmap", "cmap_off", "cmap_len"),
        0x6C6F6361: (b"loca", "loca_off", "loca_len"),
        0x676C7966: (b"glyf", "glyf_off", "glyf_len"),
    }
    for i in range(num_tables):
        rec = 12 + i * 16
        tag = _u32(font, rec)
        off = _u32(font, rec + 8)
        length = _u32(font, rec + 12)
        if off + length > n:
            return TTF_ERR_TABLE, info
        if tag in tag_map:
            key, off_field, len_field = tag_map[tag]
            found[key] += 1
            info[off_field] = off
            info[len_field] = length
    if any(v != 1 for v in found.values()):
        return TTF_ERR_MISSING, info

    if info["head_len"] < 54:
        return TTF_ERR_HEAD, info
    ho = info["head_off"]
    if _u32(font, ho + 12) != 0x5F0F3CF5:
        return TTF_ERR_HEAD, info
    upem = _u16(font, ho + 18)
    if upem == 0 or upem > 16384:
        return TTF_ERR_HEAD, info
    info["units_per_em"] = upem
    locfmt = _i16(font, ho + 50)
    if locfmt not in (0, 1):
        return TTF_ERR_HEAD, info
    info["index_to_loc_format"] = locfmt

    if info["maxp_len"] < 6:
        return TTF_ERR_MAXP, info
    num_glyphs = _u16(font, info["maxp_off"] + 4)
    if num_glyphs == 0 or num_glyphs > 4096:
        return TTF_ERR_MAXP, info
    info["num_glyphs"] = num_glyphs

    if info["hhea_len"] < 36:
        return TTF_ERR_HMTX, info
    num_hm = _u16(font, info["hhea_off"] + 34)
    if num_hm == 0 or num_hm > num_glyphs:
        return TTF_ERR_HMTX, info
    info["num_hmetrics"] = num_hm
    need_hmtx = num_hm * 4 + (num_glyphs - num_hm) * 2
    if info["hmtx_len"] < need_hmtx:
        return TTF_ERR_HMTX, info

    esz = 2 if info["index_to_loc_format"] == 0 else 4
    need_loca = (num_glyphs + 1) * esz
    if info["loca_len"] < need_loca:
        return TTF_ERR_LOCA, info
    prev_off = 0
    for g in range(num_glyphs + 1):
        lo = info["loca_off"] + g * esz
        cur = _u16(font, lo) * 2 if esz == 2 else _u32(font, lo)
        if cur > info["glyf_len"] or cur < prev_off:
            return TTF_ERR_LOCA, info
        prev_off = cur

    if info["cmap_len"] < 4:
        return TTF_ERR_CMAP, info
    co = info["cmap_off"]
    nsub = _u16(font, co + 2)
    if nsub * 8 + 4 > info["cmap_len"]:
        return TTF_ERR_CMAP, info
    chosen = False
    chosen_sub = 0
    chosen_plat = 0
    chosen_enc = 0
    for r in range(nsub):
        rec = co + 4 + r * 8
        plat = _u16(font, rec)
        enc = _u16(font, rec + 2)
        suboff = _u32(font, rec + 4)
        if suboff + 4 > info["cmap_len"]:
            return TTF_ERR_CMAP, info
        fmt = _u16(font, co + suboff)
        if fmt == 4:
            prefer = (plat == 3 and enc == 1) or plat == 0
            if not chosen or (prefer and not (chosen_plat == 3 and chosen_enc == 1)):
                chosen = True
                chosen_sub = suboff
                chosen_plat = plat
                chosen_enc = enc
    if not chosen:
        return TTF_ERR_CMAP, info
    subabs = co + chosen_sub
    flen = _u16(font, subabs + 2)
    if flen < 16 or chosen_sub + flen > info["cmap_len"]:
        return TTF_ERR_CMAP, info
    seg2 = _u16(font, subabs + 6)
    if seg2 == 0 or (seg2 & 1) != 0:
        return TTF_ERR_CMAP, info
    segs = seg2 // 2
    if 16 + 8 * segs > flen:
        return TTF_ERR_CMAP, info
    prev_end = -1
    for s in range(segs):
        endc = _u16(font, subabs + 14 + s * 2)
        startc = _u16(font, subabs + 16 + segs * 2 + s * 2)
        if startc > endc or startc <= prev_end:
            return TTF_ERR_CMAP, info
        prev_end = endc
    if _u16(font, subabs + 14 + (segs - 1) * 2) != 65535:
        return TTF_ERR_CMAP, info
    info["cmap4_sub"] = chosen_sub
    info["cmap4_len"] = flen
    info["cmap4_seg"] = segs
    return TTF_OK, info


def model_check_cmap_info(font: bytes, info: dict[str, int]) -> int:
    flen = len(font)
    if info["cmap_len"] < 4:
        return TTF_ERR_CMAP
    if info["cmap_off"] + info["cmap_len"] > flen:
        return TTF_ERR_CMAP
    if info["cmap4_sub"] + info["cmap4_len"] > info["cmap_len"]:
        return TTF_ERR_CMAP
    if info["cmap4_len"] < 16 or info["cmap4_seg"] == 0:
        return TTF_ERR_CMAP
    if 16 + 8 * info["cmap4_seg"] > info["cmap4_len"]:
        return TTF_ERR_CMAP
    co = info["cmap_off"]
    sub = co + info["cmap4_sub"]
    segs = info["cmap4_seg"]
    prev_end = -1
    for i in range(segs):
        endc = _u16(font, sub + 14 + i * 2)
        startc = _u16(font, sub + 16 + segs * 2 + i * 2)
        if startc > endc or startc <= prev_end:
            return TTF_ERR_CMAP
        prev_end = endc
    if prev_end != 65535:
        return TTF_ERR_CMAP
    return TTF_OK


def model_glyph_index(font: bytes, info: dict[str, int], codepoint: int) -> int:
    if codepoint > 65535:
        return TTF_ERR_NOT_FOUND
    vc = model_check_cmap_info(font, info)
    if vc != TTF_OK:
        return vc
    co = info["cmap_off"]
    sub = co + info["cmap4_sub"]
    segs = info["cmap4_seg"]
    ro_base = sub + 16 + segs * 6
    for i in range(segs):
        endc = _u16(font, sub + 14 + i * 2)
        startc = _u16(font, sub + 16 + segs * 2 + i * 2)
        if startc <= codepoint <= endc:
            delta = _u16(font, sub + 16 + segs * 4 + i * 2)
            ro = _u16(font, ro_base + i * 2)
            gid = 0
            if ro == 0:
                gid = (codepoint + delta) & 65535
            else:
                entry_pos = ro_base + i * 2
                idx = entry_pos + ro + (codepoint - startc) * 2
                if idx + 2 > sub + info["cmap4_len"]:
                    return TTF_ERR_CMAP
                raw_gid = _u16(font, idx)
                if raw_gid != 0:
                    gid = (raw_gid + delta) & 65535
            if gid == 0 or gid >= info["num_glyphs"]:
                return TTF_ERR_NOT_FOUND
            return gid
    return TTF_ERR_NOT_FOUND


def model_glyph_metrics(font: bytes, info: dict[str, int], gid: int) -> tuple[int, int, int]:
    if gid >= info["num_glyphs"]:
        return TTF_ERR_GID, 0, 0
    if (
        info["num_glyphs"] == 0
        or info["num_hmetrics"] == 0
        or info["num_hmetrics"] > info["num_glyphs"]
    ):
        return TTF_ERR_METRICS, 0, 0
    if info["hmtx_off"] + info["hmtx_len"] > len(font):
        return TTF_ERR_METRICS, 0, 0
    need_hmtx = info["num_hmetrics"] * 4 + (
        info["num_glyphs"] - info["num_hmetrics"]
    ) * 2
    if info["hmtx_len"] < need_hmtx:
        return TTF_ERR_METRICS, 0, 0
    nhm = info["num_hmetrics"]
    base = info["hmtx_off"]
    if gid < nhm:
        off = base + gid * 4
        if off + 4 > len(font):
            return TTF_ERR_METRICS, 0, 0
        return TTF_OK, _u16(font, off), _i16(font, off + 2)
    off = base + (nhm - 1) * 4
    loff = base + nhm * 4 + (gid - nhm) * 2
    if loff + 2 > len(font) or off + 4 > len(font):
        return TTF_ERR_METRICS, 0, 0
    return TTF_OK, _u16(font, off), _i16(font, loff)


def model_loca_offset(font: bytes, info: dict[str, int], gid: int) -> tuple[int, int]:
    if gid > info["num_glyphs"]:
        return TTF_ERR_GID, 0
    esz = 2 if info["index_to_loc_format"] == 0 else 4
    lo = info["loca_off"] + gid * esz
    val = _u16(font, lo) * 2 if esz == 2 else _u32(font, lo)
    if val > info["glyf_len"]:
        return TTF_ERR_LOCA, 0
    return TTF_OK, val


def model_glyph_outline(
    font: bytes, info: dict[str, int], gid: int
) -> tuple[int, int, int, list[int], list[tuple[int, int, int]]]:
    if gid >= info["num_glyphs"]:
        return TTF_ERR_GID, 0, 0, [], []
    if info["num_glyphs"] == 0 or info["num_glyphs"] > 4096:
        return TTF_ERR_LOCA, 0, 0, [], []
    if info["index_to_loc_format"] not in (0, 1):
        return TTF_ERR_LOCA, 0, 0, [], []
    esz = 2 if info["index_to_loc_format"] == 0 else 4
    if (info["num_glyphs"] + 1) * esz > info["loca_len"]:
        return TTF_ERR_LOCA, 0, 0, [], []
    if info["loca_off"] + info["loca_len"] > len(font):
        return TTF_ERR_LOCA, 0, 0, [], []
    if info["glyf_off"] + info["glyf_len"] > len(font):
        return TTF_ERR_LOCA, 0, 0, [], []
    rc1, start_off = model_loca_offset(font, info, gid)
    if rc1 != TTF_OK:
        return rc1, 0, 0, [], []
    rc2, end_off = model_loca_offset(font, info, gid + 1)
    if rc2 != TTF_OK:
        return rc2, 0, 0, [], []
    if end_off < start_off:
        return TTF_ERR_LOCA, 0, 0, [], []
    glen = end_off - start_off
    if glen == 0:
        return TTF_OK, 0, 0, [], []
    gbase = info["glyf_off"] + start_off
    if gbase + glen > len(font):
        return TTF_ERR_GLYPH, 0, 0, [], []
    gend = gbase + glen
    if glen < 10:
        return TTF_ERR_GLYPH, 0, 0, [], []
    ncont = _i16(font, gbase)
    if ncont < 0:
        return TTF_ERR_COMPOSITE, 0, 0, [], []
    if ncont > 64:
        return TTF_ERR_GLYPH, 0, 0, [], []
    if ncont == 0:
        return TTF_OK, 0, 0, [], []
    pos = gbase + 10
    prev_end = -1
    end_pts: list[int] = []
    for _ in range(ncont):
        if pos + 2 > gend:
            return TTF_ERR_GLYPH, 0, 0, [], []
        ep = _u16(font, pos)
        pos += 2
        if ep <= prev_end:
            return TTF_ERR_GLYPH, 0, 0, [], []
        prev_end = ep
        end_pts.append(ep)
    npoints = prev_end + 1
    if npoints == 0 or npoints > 256:
        return TTF_ERR_GLYPH, 0, 0, [], []
    if pos + 2 > gend:
        return TTF_ERR_GLYPH, 0, 0, [], []
    ilen = _u16(font, pos)
    pos += 2
    if pos + ilen > gend:
        return TTF_ERR_GLYPH, 0, 0, [], []
    pos += ilen
    flags = [0] * npoints
    fi = 0
    while fi < npoints:
        if pos >= gend:
            return TTF_ERR_GLYPH, 0, 0, [], []
        fb = font[pos]
        pos += 1
        flags[fi] = fb
        fi += 1
        if (fb & 8) != 0:
            if pos >= gend:
                return TTF_ERR_GLYPH, 0, 0, [], []
            rep = font[pos]
            pos += 1
            for _ in range(rep):
                if fi >= npoints:
                    return TTF_ERR_GLYPH, 0, 0, [], []
                flags[fi] = fb
                fi += 1
    x = 0
    pts: list[tuple[int, int, int]] = []
    for pi in range(npoints):
        fl = flags[pi]
        if (fl & 2) != 0:
            if pos >= gend:
                return TTF_ERR_GLYPH, 0, 0, [], []
            v = font[pos]
            pos += 1
            dx = v if (fl & 16) != 0 else -v
        elif (fl & 16) != 0:
            dx = 0
        else:
            if pos + 2 > gend:
                return TTF_ERR_GLYPH, 0, 0, [], []
            dx = _i16(font, pos)
            pos += 2
        x += dx
        pts.append((x, 0, 1 if (fl & 1) != 0 else 0))
    y = 0
    for pi in range(npoints):
        fl2 = flags[pi]
        if (fl2 & 4) != 0:
            if pos >= gend:
                return TTF_ERR_GLYPH, 0, 0, [], []
            v2 = font[pos]
            pos += 1
            dy = v2 if (fl2 & 32) != 0 else -v2
        elif (fl2 & 32) != 0:
            dy = 0
        else:
            if pos + 2 > gend:
                return TTF_ERR_GLYPH, 0, 0, [], []
            dy = _i16(font, pos)
            pos += 2
        y += dy
        px, _, on = pts[pi]
        pts[pi] = (px, y, on)
    return TTF_OK, ncont, npoints, end_pts, pts


def _patch(data: bytes, off: int, repl: bytes) -> bytes:
    out = bytearray(data)
    if off + len(repl) > len(out):
        out.extend(b"\x00" * (off + len(repl) - len(out)))
    out[off : off + len(repl)] = repl
    return bytes(out)


def _patch_table(
    tables: dict[bytes, bytes], tag: bytes, off: int, repl: bytes
) -> dict[bytes, bytes]:
    out = dict(tables)
    out[tag] = _patch(out[tag], off, repl)
    return out


def build_sfnt_entries(
    entries: list[tuple[bytes, bytes]],
    *,
    version: int = 0x00010000,
    trailing: bytes = b"",
) -> bytes:
    num = len(entries)
    base = 12 + 16 * num
    data = bytearray()
    while (base + len(data)) % 4 != 0:
        data.append(0)
    directory = bytearray()
    for tag, tdata in entries:
        off = base + len(data)
        directory += tag + be32(0) + be32(off) + be32(len(tdata))
        data += tdata
        while (base + len(data)) % 4 != 0:
            data.append(0)
    header = be32(version) + be16(num) + be16(0) + be16(0) + be16(0)
    return header + bytes(directory) + bytes(data) + trailing


def cmap_format4(
    starts: list[int],
    ends: list[int],
    deltas: list[int],
    ros: list[int],
    glyph_array: list[int],
    *,
    length: int | None = None,
    segcount_x2: int | None = None,
    language: int = 0,
) -> bytes:
    segs = len(ends)
    flen = (16 + 8 * segs + 2 * len(glyph_array)) if length is None else length
    sc2 = segs * 2 if segcount_x2 is None else segcount_x2
    sub = bytearray()
    sub += be16(4) + be16(flen) + be16(language) + be16(sc2)
    sub += be16(0) + be16(0) + be16(0)
    for e in ends:
        sub += be16(e)
    sub += be16(0)
    for s in starts:
        sub += be16(s)
    for d in deltas:
        sub += be16(d)
    for r in ros:
        sub += be16(r)
    for g in glyph_array:
        sub += be16(g)
    return bytes(sub)


def cmap_raw(
    records: list[tuple[int, int, int]],
    payload: bytes,
    *,
    numsub: int | None = None,
    version: int = 0,
) -> bytes:
    n = len(records) if numsub is None else numsub
    out = bytearray(be16(version) + be16(n))
    for plat, enc, suboff in records:
        out += be16(plat) + be16(enc) + be32(suboff)
    out += payload
    return bytes(out)


def cmap_with_sub(
    sub: bytes,
    *,
    plat: int = 3,
    enc: int = 1,
    version: int = 0,
    trailing: bytes = b"",
) -> bytes:
    return cmap_raw([(plat, enc, 12)], sub + trailing, version=version)


def cmap_multi(
    subs: list[tuple[int, int, bytes]],
    *,
    numsub: int | None = None,
    trailing: bytes = b"",
) -> bytes:
    rec_end = 4 + 8 * len(subs)
    payload = bytearray()
    records: list[tuple[int, int, int]] = []
    for plat, enc, sub in subs:
        records.append((plat, enc, rec_end + len(payload)))
        payload += sub
    payload += trailing
    return cmap_raw(records, bytes(payload), numsub=numsub)


def font_with_cmap(cmap: bytes, *, short_loca: bool = False) -> bytes:
    tables = build_tables(GLYPHS, short_loca=short_loca)
    tables[b"cmap"] = cmap
    return build_sfnt(tables)


def font_with_glyf_bytes(
    glyf: bytes,
    offsets: list[int],
    *,
    short_loca: bool = False,
    num_glyphs: int = 4,
) -> bytes:
    tables = build_tables(GLYPHS, short_loca=short_loca, maxp_glyphs=num_glyphs)
    loca = bytearray()
    for off in offsets:
        loca += be16(off // 2) if short_loca else be32(off)
    tables[b"glyf"] = glyf
    tables[b"loca"] = bytes(loca)
    return build_sfnt(tables)


def make_raw_glyph_font(glyphs: list[bytes], *, short_loca: bool = False) -> bytes:
    glyf = b"".join(glyphs)
    offsets = [0]
    for g in glyphs:
        offsets.append(offsets[-1] + len(g))
    return font_with_glyf_bytes(
        glyf, offsets, short_loca=short_loca, num_glyphs=len(glyphs)
    )


def _glyph1_font(g1: bytes) -> bytes:
    return make_raw_glyph_font([b"", g1, make_glyph2(), make_glyph3_composite()])


def _structured_adversarial_fonts() -> list[bytes]:
    fonts: list[bytes] = []
    main = base_font(False)
    short = base_font(True)
    base_tabs = build_tables(GLYPHS)
    fonts.extend([main, short])

    # SFNT / head magic and accepted container versions
    for ver in (
        0x00010000,
        0x4F54544F,
        0x00020000,
        0x74727565,
        0x74797031,
        0,
        1,
        0xFFFFFFFF,
        0xDEADBEEF,
    ):
        fonts.append(be32(ver) + main[4:])
    for magic in (0, 0x5F0F3CF4, 0x5F0F3CF6, 0xFFFFFFFF, 0x5F0F3CF5):
        fonts.append(build_sfnt(_patch_table(base_tabs, b"head", 12, be32(magic))))
    for upem in (0, 1, 999, 1000, 16384, 16385, 65535):
        fonts.append(build_sfnt(_patch_table(base_tabs, b"head", 18, be16(upem))))
    for locfmt in (0, 1, 2, -1, 0x7FFF, -0x8000):
        fonts.append(build_sfnt(_patch_table(base_tabs, b"head", 50, i16(locfmt))))
    for cut in (0, 1, 20, 53, 54):
        tabs = dict(base_tabs)
        tabs[b"head"] = base_tabs[b"head"][:cut]
        fonts.append(build_sfnt(tabs))
    tabs = dict(base_tabs)
    tabs[b"head"] = base_tabs[b"head"] + b"\x00\x00"
    fonts.append(build_sfnt(tabs))

    # Truncated prefixes (exhaustive prefix loop runs separately in the C host)
    for base in (main, short):
        total = len(base)
        lens = {
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 20, 27, 28,
            31, 32, 40, 54, 64, 80, 100, 124, 128, 160, total // 2, total - 16,
            total - 8, total - 4, total - 3, total - 2, total - 1,
        }
        for n in sorted(x for x in lens if 0 <= x <= total):
            fonts.append(base[:n])

    # Directory header / table records with invalid counts, offsets and lengths
    for nt in (0, 1, 2, 7, 8, 100, 0xFFFF):
        fonts.append(_patch(main, 4, be16(nt)))
    fonts.append(build_sfnt_entries([]))
    for off, ln in (
        (0xFFFFFFFF, 0),
        (0xFFFFFFFF, 1),
        (len(main), 0),
        (len(main) + 1, 0),
        (len(main) - 1, 2),
        (0, len(main)),
    ):
        for tag in (b"head", b"maxp", b"hhea", b"hmtx", b"cmap", b"loca", b"glyf"):
            fonts.append(
                build_sfnt(base_tabs, table_record_override=(tag, off, ln))
            )
    entries = sorted(base_tabs.items())
    for dup_tag in (b"head", b"maxp", b"hhea", b"hmtx", b"cmap", b"loca", b"glyf"):
        fonts.append(
            build_sfnt_entries(entries + [(dup_tag, dict(entries)[dup_tag])])
        )
    for drop in (b"head", b"maxp", b"hhea", b"hmtx", b"cmap", b"loca", b"glyf"):
        fonts.append(
            build_sfnt({k: v for k, v in base_tabs.items() if k != drop})
        )
    fonts.append(build_sfnt_entries([(tag, b"") for tag, _ in entries]))
    fonts.append(
        build_sfnt_entries([(tag, base_tabs[b"head"]) for tag, _ in entries])
    )

    # maxp / hhea / hmtx boundary values
    for ng in (0, 1, 2, 3, 4, 5, 255, 256, 4095, 4096, 4097, 65535):
        fonts.append(build_sfnt(_patch_table(base_tabs, b"maxp", 4, be16(ng))))
    for cut in (0, 4, 5):
        tabs = dict(base_tabs)
        tabs[b"maxp"] = base_tabs[b"maxp"][:cut]
        fonts.append(build_sfnt(tabs))
    fonts.append(build_sfnt(build_tables(GLYPHS, maxp_glyphs=1, hhea_numhm=1)))
    fonts.append(build_sfnt(build_tables(GLYPHS, maxp_glyphs=2, hhea_numhm=1)))
    fonts.append(build_sfnt(build_tables(GLYPHS, maxp_glyphs=2, hhea_numhm=2)))
    huge_tabs = dict(base_tabs)
    huge_tabs[b"maxp"] = be32(0x00010000) + be16(4096)
    huge_tabs[b"loca"] = b"\x00" * ((4096 + 1) * 4)
    huge_tabs[b"hmtx"] = b"\x00" * (3 * 4 + (4096 - 3) * 2)
    fonts.append(build_sfnt(huge_tabs))

    for nhm in (0, 1, 2, 3, 4, 5, 6, 65535):
        fonts.append(build_sfnt(_patch_table(base_tabs, b"hhea", 34, be16(nhm))))
    for cut in (0, 34, 35):
        tabs = dict(base_tabs)
        tabs[b"hhea"] = base_tabs[b"hhea"][:cut]
        fonts.append(build_sfnt(tabs))
    for cut in (0, 1, 2, 4, 8, 12, 13, 14):
        tabs = dict(base_tabs)
        tabs[b"hmtx"] = base_tabs[b"hmtx"][:cut]
        fonts.append(build_sfnt(tabs))
    tabs = dict(base_tabs)
    tabs[b"hmtx"] = base_tabs[b"hmtx"] + b"\xAA" * 8
    fonts.append(build_sfnt(tabs))

    # loca monotonicity, truncation and OOB offsets
    for mut in ("short", "nonmonotonic", "beyond"):
        fonts.append(build_sfnt(build_tables(GLYPHS, loca_mutate=mut)))
    glyf_len = len(base_tabs[b"glyf"])

    def loca_font(offsets: list[int], *, short_loca: bool = False) -> bytes:
        tabs = dict(base_tabs)
        loca = bytearray()
        for off in offsets:
            loca += be16(off // 2) if short_loca else be32(off)
        tabs[b"loca"] = bytes(loca)
        return build_sfnt(tabs)

    for offsets in (
        [0, 0, 0, 0, 0],
        [0, 0, 0, 0, glyf_len],
        [0, 0, 0, 0, glyf_len + 1],
        [0, 0, 0, 0, 0xFFFFFFFF],
        [0, 0, glyf_len, glyf_len // 2, glyf_len],
        [1, 1, 1, 1, 1],
        [0, 0, glyf_len, glyf_len, glyf_len],
        [0, 0, glyf_len + 1, glyf_len + 1, glyf_len + 1],
    ):
        fonts.append(loca_font(offsets))
    for offsets in (
        [0, 0, 0, 0, glyf_len],
        [0, 0, glyf_len, 0, glyf_len],
        [0, 0, glyf_len + 2, glyf_len + 2, glyf_len + 2],
    ):
        fonts.append(loca_font(offsets, short_loca=True))
    for cut in (0, 2, 4, 8, 12, 16, 18, 19):
        tabs = dict(base_tabs)
        tabs[b"loca"] = base_tabs[b"loca"][:cut]
        fonts.append(build_sfnt(tabs))
    tabs = dict(base_tabs)
    tabs[b"loca"] = base_tabs[b"loca"] + b"\x00\x00\x00\x00"
    fonts.append(build_sfnt(tabs))

    # cmap format 4 valid variants, selection rules and malformed tables
    starts = [0x41, 0x61, 0xFFFF]
    ends = [0x43, 0x62, 0xFFFF]
    deltas = [(1 - 0x41) & 0xFFFF, 0, 1]
    segs = 3
    ro_base = 16 + 6 * segs
    glyph_base = 16 + 8 * segs
    ros = [0, glyph_base - (ro_base + 2), 0]
    base_sub = cmap_format4(starts, ends, deltas, ros, [2, 3])
    sub_a = cmap_format4(
        [0x41], [0xFFFF], [(1 - 0x41) & 0xFFFF], [0], []
    )
    sub_b = cmap_format4(
        [0x41, 0xFFFF], [0x41, 0xFFFF], [(2 - 0x41) & 0xFFFF, 1], [0, 0], []
    )
    bad_sub_last = cmap_format4([0x41], [0x1234], [0], [0], [])
    cmap_ro_base = 16 + 12
    cmap_glyph_base = 16 + 16
    sub_ro = cmap_format4(
        [0x41, 0xFFFF],
        [0x42, 0xFFFF],
        [0, 1],
        [cmap_glyph_base - cmap_ro_base, 0],
        [1, 2],
    )
    sub_ro_odd = cmap_format4(
        [0x41, 0xFFFF],
        [0x42, 0x41],
        [0, 1],
        [cmap_glyph_base - cmap_ro_base + 1, 0],
        [1, 2],
    )
    sub_ro_oob = cmap_format4(
        [0x41, 0xFFFF],
        [0x42, 0xFFFF],
        [0, 1],
        [0xFFFF, 0],
        [1, 2],
    )
    sub_ro_zero = cmap_format4(
        [0x41, 0xFFFF],
        [0x42, 0xFFFF],
        [0, 1],
        [cmap_glyph_base - cmap_ro_base, 0],
        [0, 2],
    )
    sub_ro_four = cmap_format4(
        [0x41, 0x41],
        [0x42, 0x41],
        [0, 1],
        [cmap_glyph_base - cmap_ro_base, 0],
        [4, 2],
    )
    sub_ro_wrap = cmap_format4(
        [0x41, 0xFFFF],
        [0x42, 0xFFFF],
        [1, 1],
        [cmap_glyph_base - cmap_ro_base, 0],
        [0xFFFF, 2],
    )
    sub_ro_last = cmap_format4(
        [0x41, 0xFFFF],
        [0x42, 0xFFFF],
        [0, 1],
        [cmap_glyph_base - cmap_ro_base, 0],
        [2, 3],
    )
    sub_ro_missing = cmap_format4(
        [0x41, 0xFFFF],
        [0x42, 0xFFFF],
        [0, 1],
        [4, 0],
        [],
    )
    sub_wrap = cmap_format4(
        [0x41], [0x41], [0xFFC0], [0], []
    )
    cmaps = [
        cmap_with_sub(base_sub),
        cmap_with_sub(base_sub, version=1),
        cmap_with_sub(base_sub, version=0xFFFF),
        cmap_with_sub(base_sub, plat=0, enc=3),
        cmap_with_sub(base_sub, trailing=b"\xAA\xBB\xCC\xDD"),
        cmap_with_sub(sub_a),
        cmap_with_sub(sub_b),
        cmap_with_sub(sub_ro),
        cmap_with_sub(sub_ro_odd),
        cmap_with_sub(sub_ro_oob),
        cmap_with_sub(sub_ro_zero),
        cmap_with_sub(sub_ro_four),
        cmap_with_sub(sub_ro_wrap),
        cmap_with_sub(sub_ro_last),
        cmap_with_sub(sub_ro_missing),
        cmap_with_sub(sub_wrap),
        cmap_multi([(1, 0, sub_a), (3, 1, sub_b)]),
        cmap_multi([(3, 1, sub_a), (0, 3, sub_b)]),
        cmap_multi([(0, 3, sub_a), (3, 1, sub_b)]),
        cmap_multi([(3, 1, bad_sub_last), (0, 3, sub_b)]),
        cmap_multi([(0, 3, bad_sub_last), (3, 1, sub_b)]),
        cmap_multi([(1, 0, sub_a), (3, 1, sub_b), (0, 4, sub_a)]),
        cmap_multi([(3, 10, be16(12) + be16(0) + be32(0)), (3, 1, sub_b)]),
        cmap_multi([(3, 10, be16(12) + be16(0) + be32(0))]),
        cmap_raw([(3, 1, 0)], sub_a),
        cmap_raw([(3, 1, 2)], sub_a),
        cmap_raw([(3, 1, 12)], b""),
        cmap_raw([], b"", numsub=0),
        cmap_raw([], b"", numsub=1),
        cmap_raw([(3, 1, 12)], sub_a, numsub=2),
        cmap_with_sub(be16(4) + be16(8)),
        cmap_with_sub(
            be16(4) + be16(16) + be16(0) + be16(2) + be16(0) * 3 + be16(0xFFFF)
        ),
        cmap_format4([0x41], [0xFFFF], [0], [0], [], length=15),
        cmap_format4([0x41], [0xFFFF], [0], [0], [], length=16),
        cmap_format4([0x41], [0xFFFF], [0], [0], [], length=0xFFFF),
        cmap_format4([], [], [], [], [], length=16, segcount_x2=0),
        cmap_format4([0x41], [0xFFFF], [0], [0], [], segcount_x2=3),
        cmap_format4([0x41], [0xFFFF], [0], [0], [], segcount_x2=0xFFFF),
        cmap_format4([0x50], [0x40], [0], [0], []),
        cmap_format4([0x41], [0x1234], [0], [0], []),
        cmap_format4([0x41, 0x42], [0x43, 0xFFFF], [0, 1], [0, 0], []),
        cmap_format4([0x41, 0x41], [0x43, 0xFFFF], [0, 1], [0, 0], []),
        cmap_format4([0x41, 0x50], [0x43, 0x45], [0, 1], [0, 0], []),
        cmap_format4([0xFFFF], [0xFFFF], [1], [0], []),
        cmap_format4([0], [0xFFFF], [0], [0], []),
    ]
    c0 = cmap_with_sub(sub_a)
    clen = len(c0)
    cmaps.append(_patch(c0, 8, be32(clen - 4)))
    cmaps.append(_patch(c0, 8, be32(clen - 3)))
    cmaps.append(_patch(c0, 8, be32(clen)))
    cmaps.append(_patch(c0, 8, be32(0xFFFFFFFF)))
    cmaps.append(_patch(c0, 2, be16(0)))
    cmaps.append(_patch(c0, 2, be16(2)))
    cmaps.append(_patch(c0, 2, be16(0xFFFF)))
    c_trailing = cmap_with_sub(sub_a, trailing=b"\x00" * 8)
    cmaps.append(_patch(c_trailing, 12 + 2, be16(len(sub_a) + 8)))
    cmaps.append(_patch(c_trailing, 12 + 2, be16(len(sub_a) + 12)))
    for cmap in cmaps:
        fonts.append(font_with_cmap(cmap))
    for cut in (0, 1, 2, 3, 4, 5, 11, 12, 13, 20):
        tabs = dict(base_tabs)
        tabs[b"cmap"] = base_tabs[b"cmap"][:cut]
        fonts.append(build_sfnt(tabs))

    # glyf: contour counts, endPts, instructions, flags, coordinates, slices
    glyph_cases = [
        b"",
        b"\x00",
        b"\x00\x01\x00\x00",
        glyph_header(0),
        glyph_header(0) + b"\xAA",
        glyph_header(-1),
        glyph_header(-1) + b"\x00\x00",
        glyph_header(-2),
        glyph_header(-32768),
        glyph_header(65),
        glyph_header(64),
        glyph_header(1) + be16(0xFFFF) + be16(0),
        glyph_header(1) + be16(0x0100) + be16(0),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x33, 10, 10]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x33, 10]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x33]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x3B, 0, 10, 10]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x3B, 1, 10, 10]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x3B]),
        glyph_header(1) + be16(0) + be16(2) + b"\xAA\xBB" + bytes([0x33, 1, 1]),
        glyph_header(1) + be16(0) + be16(0xFFFF) + bytes([0x33, 1, 1]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x01, 0, 0]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x00, 0, 0, 0, 0]),
        glyph_header(1) + be16(0) + be16(0) + bytes([0x00, 0, 0, 0]),
        glyph_header(2) + be16(5) + be16(5) + be16(0),
        glyph_header(2) + be16(5) + be16(4) + be16(0),
        glyph_header(2) + be16(0) + be16(0) + be16(0),
        glyph_header(2) + be16(0) + be16(1) + be16(0)
        + bytes([0x33, 0x33, 5, 7, 5, 7]),
    ]
    for g1 in glyph_cases:
        fonts.append(_glyph1_font(g1))
    # 256-point boundary glyph (repeat flag) and its truncated variant
    flags_256 = bytes([0x3B, 255]) + bytes([1] * 256) + bytes([2] * 256)
    glyph_256 = glyph_header(1) + be16(255) + be16(0) + flags_256
    fonts.append(_glyph1_font(glyph_256))
    fonts.append(_glyph1_font(glyph_256[:-1]))
    # Long deltas with negative accumulation
    fonts.append(
        _glyph1_font(
            glyph_header(1, (0, 0, 1, 1))
            + be16(0)
            + be16(0)
            + bytes([0x01])
            + i16(32767)
            + i16(-32768)
        )
    )
    # glyf slices at odd offsets / truncated lengths
    for glyf, offsets in (
        (glyph_header(0), [0, 0, 1, 1, 1]),
        (glyph_header(0), [0, 0, 9, 9, 9]),
        (glyph_header(0), [0, 0, 10, 10, 10]),
        (glyph_header(0), [0, 0, 11, 11, 11]),
        (glyph_header(0), [0, 0, 0, 0, 0]),
    ):
        fonts.append(font_with_glyf_bytes(glyf, offsets))
    g1 = make_glyph1()
    g2 = make_glyph2()
    glyf_odd = b"\xFF" + g1 + g2
    fonts.append(
        font_with_glyf_bytes(
            glyf_odd, [0, 0, 1, 1 + len(g1), len(glyf_odd)]
        )
    )
    glyf_tail = b"" + g1 + g2 + b"\x00\x00\x00"
    fonts.append(
        font_with_glyf_bytes(
            glyf_tail, [0, 0, len(g1), len(g1) + len(g2), len(glyf_tail)]
        )
    )
    fonts.append(
        font_with_glyf_bytes(
            g1 + g2, [0, 0, len(g1), len(g1) + len(g2), len(g1) + len(g2)]
        )
    )
    return fonts


def _random_adversarial_fonts() -> list[bytes]:
    prng = TtfPrng(0x7F4A7C159E3779B9)
    fonts: list[bytes] = []
    biased = [0, 1, 2, 3, 4, 7, 8, 11, 12, 13, 14, 15, 16, 31, 32, 63, 64, 127, 128, 255]
    fixed_lens = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 24, 28]
    for length in fixed_lens:
        fonts.append(bytes((prng.next_u64() & 0xFF) for _ in range(length)))
    for _ in range(40):
        length = prng.below(161)
        fonts.append(bytes(biased[prng.below(len(biased))] for _ in range(length)))
    bases = (base_font(False), base_font(True))
    for i in range(64):
        base = bytearray(bases[i % 2])
        nmut = 1 + prng.below(4)
        for _ in range(nmut):
            if not base:
                break
            kind = prng.below(5)
            if kind == 0:
                base[prng.below(len(base))] = prng.next_u64() & 0xFF
            elif kind == 1:
                pos = prng.below(len(base))
                base[pos] ^= 1 << prng.below(8)
            elif kind == 2:
                del base[prng.below(len(base) + 1):]
            elif kind == 3:
                base[prng.below(len(base))] = biased[prng.below(len(biased))]
            elif len(base) >= 4:
                pos = prng.below(len(base) - 3)
                val = 0xFFFFFFFF if prng.below(2) == 0 else prng.below(0x10000)
                base[pos : pos + 4] = be32(val)
        fonts.append(bytes(base))
    for _ in range(24):
        base = bytearray(base_font(False))
        for _ in range(1 + prng.below(6)):
            pos = prng.below(min(64, len(base)))
            base[pos] = prng.next_u64() & 0xFF
        fonts.append(bytes(base))
    return fonts


def _adversarial_fonts() -> list[bytes]:
    return list(
        dict.fromkeys(_structured_adversarial_fonts() + _random_adversarial_fonts())
    )


def _c_u8_array(name: str, data: bytes) -> list[str]:
    lines = [f"static const uint8_t {name}[] = {{"]
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    return lines


def _render_adversarial_corpus() -> str:
    assert len(INFO_FIELDS) == 22
    fonts = _adversarial_fonts()
    blob = bytearray()
    case_rows: list[str] = []
    index_rows: list[str] = []
    metric_rows: list[str] = []
    outline_rows: list[str] = []
    end_pts_pool: list[int] = []
    points_pool: list[tuple[int, int, int]] = []
    n_probes = len(INDEX_PROBES)
    n_gids = len(GID_PROBES)
    for font in fonts:
        off = len(blob)
        blob.extend(font)
        rc, info = model_parse(font)
        if rc == TTF_OK:
            info_vals = [info[k] for k in INFO_FIELDS]
            idx_vals = [model_glyph_index(font, info, cp) for cp in INDEX_PROBES]
            mvals: list[str] = []
            ovals: list[str] = []
            for gid in GID_PROBES:
                mrc, adv, lsb = model_glyph_metrics(font, info, gid)
                mvals.append(f"{{ {mrc}, {adv}u, {lsb} }}")
                orc, ncont, npts, epts, pts = model_glyph_outline(font, info, gid)
                ep_off = len(end_pts_pool)
                pt_off = len(points_pool)
                if orc == TTF_OK:
                    end_pts_pool.extend(epts)
                    points_pool.extend(pts)
                ovals.append(
                    f"{{ {orc}, {ncont}u, {npts}u, {ep_off}u, {pt_off}u }}"
                )
            index_rows.append(
                "    { " + ", ".join(str(v) for v in idx_vals) + " },"
            )
            metric_rows.append("    { " + ", ".join(mvals) + " },")
            outline_rows.append("    { " + ", ".join(ovals) + " },")
        else:
            info_vals = [0] * len(INFO_FIELDS)
            idx_vals = [0] * n_probes
            index_rows.append(
                "    { " + ", ".join(str(v) for v in idx_vals) + " },"
            )
            metric_rows.append(
                "    { " + ", ".join("{ 0, 0u, 0 }" for _ in range(n_gids)) + " },"
            )
            outline_rows.append(
                "    { "
                + ", ".join("{ 0, 0u, 0u, 0u, 0u }" for _ in range(n_gids))
                + " },"
            )
        info_str = ", ".join(f"{v}u" for v in info_vals)
        case_rows.append(
            f"    {{ {off}u, {len(font)}u, {rc}, {{ {info_str} }} }},"
        )
    if not blob:
        blob.extend(b"\x00")
    if not end_pts_pool:
        end_pts_pool.append(0)
    if not points_pool:
        points_pool.append((0, 0, 0))

    lines: list[str] = []
    lines.append(
        "#define TTF_CHECK_EQ(CI, WHAT, GOT, WANT) do { \\\n"
        "    int64_t _got = (int64_t)(GOT); \\\n"
        "    int64_t _want = (int64_t)(WANT); \\\n"
        "    if (_got != _want) { \\\n"
        '        fprintf(stderr, "case %zu %s: got %lld want %lld\\n", \\\n'
        "                (size_t)(CI), (WHAT), (long long)_got, (long long)_want); \\\n"
        "        abort(); \\\n"
        "    } \\\n"
        "} while (0)"
    )
    lines.append("")
    lines.append(f"#define TTF_DIFF_NPROBES {n_probes}")
    lines.append(f"#define TTF_DIFF_NGIDS {n_gids}")
    lines.append(f"#define TTF_DIFF_NINFO {len(INFO_FIELDS)}")
    lines.append("")
    lines.extend(_c_u8_array("TTF_DIFF_BLOB", bytes(blob)))
    lines.append("")
    lines.append("typedef struct {")
    lines.append("    uint32_t off;")
    lines.append("    uint32_t len;")
    lines.append("    int32_t parse_rc;")
    lines.append("    uint32_t info[TTF_DIFF_NINFO];")
    lines.append("} TtfDiffCase;")
    lines.append("static const TtfDiffCase TTF_DIFF_CASES[] = {")
    lines.extend(case_rows)
    lines.append("};")
    lines.append("")
    probes = ", ".join(f"0x{cp:x}u" for cp in INDEX_PROBES)
    lines.append(f"static const uint32_t TTF_DIFF_PROBES[TTF_DIFF_NPROBES] = {{ {probes} }};")
    gids = ", ".join(f"{gid}u" for gid in GID_PROBES)
    lines.append(f"static const uint32_t TTF_DIFF_GIDS[TTF_DIFF_NGIDS] = {{ {gids} }};")
    lines.append(
        "static const int64_t TTF_DIFF_INDEX[][TTF_DIFF_NPROBES] = {"
    )
    lines.extend(index_rows)
    lines.append("};")
    lines.append("")
    lines.append("typedef struct {")
    lines.append("    int32_t rc;")
    lines.append("    uint32_t adv;")
    lines.append("    int32_t lsb;")
    lines.append("} TtfDiffMetrics;")
    lines.append(
        "static const TtfDiffMetrics TTF_DIFF_METRICS[][TTF_DIFF_NGIDS] = {"
    )
    lines.extend(metric_rows)
    lines.append("};")
    lines.append("")
    lines.append("typedef struct {")
    lines.append("    int32_t rc;")
    lines.append("    uint32_t ncont;")
    lines.append("    uint32_t npts;")
    lines.append("    uint32_t ep_off;")
    lines.append("    uint32_t pt_off;")
    lines.append("} TtfDiffOutline;")
    lines.append(
        "static const TtfDiffOutline TTF_DIFF_OUTLINES[][TTF_DIFF_NGIDS] = {"
    )
    lines.extend(outline_rows)
    lines.append("};")
    lines.append("")
    lines.append("static const uint16_t TTF_DIFF_END_PTS[] = {")
    for i in range(0, len(end_pts_pool), 20):
        chunk = ", ".join(f"{v}u" for v in end_pts_pool[i : i + 20])
        lines.append(f"    {chunk},")
    lines.append("};")
    lines.append("typedef struct {")
    lines.append("    int32_t x;")
    lines.append("    int32_t y;")
    lines.append("    uint32_t on;")
    lines.append("} TtfDiffPoint;")
    lines.append("static const TtfDiffPoint TTF_DIFF_POINTS[] = {")
    for x, y, on in points_pool:
        lines.append(f"    {{ {x}, {y}, {on}u }},")
    lines.append("};")
    lines.append("")
    lines.append(_render_truncation_arrays())
    lines.append("")
    lines.append(r"""
static void ttf_check_trunc_prefixes(const uint8_t *font, size_t full_len,
                                     const int16_t *expect, size_t expect_len) {
    assert(expect_len == full_len + 1);
    for (size_t n = 0; n <= full_len; n++) {
        uint8_t *buf = (uint8_t *)malloc(n == 0 ? 1 : n);
        assert(buf != NULL);
        if (n > 0) {
            memcpy(buf, font, n);
        }
        TtfInfo info;
        memset(&info, 0, sizeof(info));
        int64_t rc = ttf_parse(buf, n, &info);
        TTF_CHECK_EQ(n, "trunc_parse", rc, expect[n]);
        if (rc == TTF_OK) {
            uint32_t adv = 0;
            int32_t lsb = 0;
            assert(ttf_glyph_metrics(buf, n, &info, 0, &adv, &lsb) == TTF_OK);
            assert(adv == 500 && lsb == 0);
            TtfOutline out;
            memset(&out, 0, sizeof(out));
            assert(ttf_glyph_outline(buf, n, &info, 0, &out) == TTF_OK);
            assert(out.num_contours == 0 && out.num_points == 0);
            assert(ttf_glyph_index(buf, n, &info, 'A') == 1);
        }
        free(buf);
    }
}

static void run_ttf_adversarial(void) {
    size_t index_checks = 0;
    size_t metric_checks = 0;
    size_t outline_checks = 0;
    size_t case_count = sizeof(TTF_DIFF_CASES) / sizeof(TTF_DIFF_CASES[0]);
    for (size_t ci = 0; ci < case_count; ci++) {
        const TtfDiffCase *c = &TTF_DIFF_CASES[ci];
        assert((size_t)c->off + (size_t)c->len <= sizeof(TTF_DIFF_BLOB));
        size_t len = (size_t)c->len;
        uint8_t *buf = (uint8_t *)malloc(len == 0 ? 1 : len);
        assert(buf != NULL);
        if (len > 0) {
            memcpy(buf, TTF_DIFF_BLOB + c->off, len);
        }
        TtfInfo info;
        memset(&info, 0, sizeof(info));
        int64_t rc = ttf_parse(buf, len, &info);
        TTF_CHECK_EQ(ci, "parse", rc, c->parse_rc);
        if (rc == TTF_OK) {
            uint32_t got_info[TTF_DIFF_NINFO] = {
                info.num_tables, info.units_per_em, info.num_glyphs,
                info.index_to_loc_format, info.num_hmetrics, info.head_off,
                info.head_len, info.maxp_off, info.maxp_len, info.hhea_off,
                info.hhea_len, info.cmap_off, info.cmap_len, info.cmap4_sub,
                info.cmap4_len, info.cmap4_seg, info.loca_off, info.loca_len,
                info.glyf_off, info.glyf_len, info.hmtx_off, info.hmtx_len
            };
            for (size_t k = 0; k < TTF_DIFF_NINFO; k++) {
                TTF_CHECK_EQ(ci, "info", got_info[k], c->info[k]);
            }
            for (size_t pi = 0; pi < TTF_DIFF_NPROBES; pi++) {
                int64_t gid = ttf_glyph_index(buf, len, &info, TTF_DIFF_PROBES[pi]);
                TTF_CHECK_EQ(ci, "glyph_index", gid, TTF_DIFF_INDEX[ci][pi]);
                index_checks++;
            }
            for (size_t gi = 0; gi < TTF_DIFF_NGIDS; gi++) {
                uint32_t gid = TTF_DIFF_GIDS[gi];
                uint32_t adv = 0;
                int32_t lsb = 0;
                int64_t mrc = ttf_glyph_metrics(buf, len, &info, gid, &adv, &lsb);
                const TtfDiffMetrics *em = &TTF_DIFF_METRICS[ci][gi];
                TTF_CHECK_EQ(ci, "metrics_rc", mrc, em->rc);
                if (mrc == TTF_OK) {
                    TTF_CHECK_EQ(ci, "metrics_adv", adv, em->adv);
                    TTF_CHECK_EQ(ci, "metrics_lsb", lsb, em->lsb);
                }
                metric_checks++;
                TtfOutline out;
                memset(&out, 0, sizeof(out));
                int64_t orc = ttf_glyph_outline(buf, len, &info, gid, &out);
                const TtfDiffOutline *eo = &TTF_DIFF_OUTLINES[ci][gi];
                TTF_CHECK_EQ(ci, "outline_rc", orc, eo->rc);
                if (orc == TTF_OK) {
                    TTF_CHECK_EQ(ci, "outline_ncont", out.num_contours, eo->ncont);
                    TTF_CHECK_EQ(ci, "outline_npts", out.num_points, eo->npts);
                    for (uint32_t k = 0; k < out.num_contours; k++) {
                        TTF_CHECK_EQ(ci, "end_pt", out.end_pts[k],
                                     TTF_DIFF_END_PTS[eo->ep_off + k]);
                    }
                    for (uint32_t k = 0; k < out.num_points; k++) {
                        TTF_CHECK_EQ(ci, "point_x", out.points[k].x,
                                     TTF_DIFF_POINTS[eo->pt_off + k].x);
                        TTF_CHECK_EQ(ci, "point_y", out.points[k].y,
                                     TTF_DIFF_POINTS[eo->pt_off + k].y);
                        TTF_CHECK_EQ(ci, "point_on", out.points[k].on_curve,
                                     TTF_DIFF_POINTS[eo->pt_off + k].on);
                    }
                } else {
                    TTF_CHECK_EQ(ci, "outline_err_ncont", out.num_contours, 0);
                    TTF_CHECK_EQ(ci, "outline_err_npts", out.num_points, 0);
                }
                outline_checks++;
            }
            uint32_t og = info.num_glyphs;
            uint32_t adv_og = 0;
            int32_t lsb_og = 0;
            TtfOutline out_og;
            memset(&out_og, 0, sizeof(out_og));
            TTF_CHECK_EQ(ci, "metrics_oob_gid",
                         ttf_glyph_metrics(buf, len, &info, og, &adv_og, &lsb_og),
                         TTF_ERR_GID);
            TTF_CHECK_EQ(ci, "outline_oob_gid",
                         ttf_glyph_outline(buf, len, &info, og, &out_og),
                         TTF_ERR_GID);
        }
        free(buf);
    }
    printf("[fmx_ttf] deterministic differential corpus: %zu fonts, %zu glyph_index, "
           "%zu metrics, %zu outline checks PASS\n",
           case_count, index_checks, metric_checks, outline_checks);
    ttf_check_trunc_prefixes(
        TTF_TRUNC_MAIN_FONT, sizeof(TTF_TRUNC_MAIN_FONT), TTF_TRUNC_MAIN_RC,
        sizeof(TTF_TRUNC_MAIN_RC) / sizeof(TTF_TRUNC_MAIN_RC[0]));
    ttf_check_trunc_prefixes(
        TTF_TRUNC_SHORT_FONT, sizeof(TTF_TRUNC_SHORT_FONT), TTF_TRUNC_SHORT_RC,
        sizeof(TTF_TRUNC_SHORT_RC) / sizeof(TTF_TRUNC_SHORT_RC[0]));
    printf("[fmx_ttf] exhaustive prefix truncation: %zu + %zu inputs PASS\n",
           sizeof(TTF_TRUNC_MAIN_FONT), sizeof(TTF_TRUNC_SHORT_FONT));
}
""")
    return "\n".join(lines)


def _render_truncation_arrays() -> str:
    lines: list[str] = []
    for name, data in (
        ("MAIN", VALID_FONTS["main"]),
        ("SHORT", VALID_FONTS["short"]),
    ):
        lines.extend(_c_u8_array(f"TTF_TRUNC_{name}_FONT", data))
        rcs = [model_parse(data[:n])[0] for n in range(len(data) + 1)]
        lines.append(f"static const int16_t TTF_TRUNC_{name}_RC[] = {{")
        for i in range(0, len(rcs), 20):
            chunk = ", ".join(str(v) for v in rcs[i : i + 20])
            lines.append(f"    {chunk},")
        lines.append("};")
    return "\n".join(lines)


HOST_TEMPLATE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_ttf_c99.h"

#define TTF_OK 0
#define TTF_ERR_HEADER (-1)
#define TTF_ERR_SFNT (-2)
#define TTF_ERR_DIR (-3)
#define TTF_ERR_TABLE (-4)
#define TTF_ERR_MISSING (-5)
#define TTF_ERR_HEAD (-6)
#define TTF_ERR_MAXP (-7)
#define TTF_ERR_HMTX (-8)
#define TTF_ERR_LOCA (-9)
#define TTF_ERR_GID (-20)
#define TTF_ERR_COMPOSITE (-21)
#define TTF_ERR_GLYPH (-22)
#define TTF_ERR_METRICS (-23)
#define TTF_ERR_CMAP (-10)
#define TTF_ERR_NOT_FOUND (-30)

static void check_tampered_info(const uint8_t *font, size_t len) {
    TtfInfo info;
    TtfInfo bad;
    uint32_t adv = 0;
    int32_t lsb = 0;
    TtfOutline out;

    assert(ttf_parse(font, len, &info) == TTF_OK);

    // metrics: num_hmetrics == 0 with num_glyphs > 0 previously underflowed u32
    bad = info;
    bad.num_hmetrics = 0;
    memset(&out, 0, sizeof(out));
    assert(ttf_glyph_metrics(font, len, &bad, 1, &adv, &lsb) == TTF_ERR_METRICS);
    bad = info;
    bad.num_hmetrics = bad.num_glyphs + 1;
    assert(ttf_glyph_metrics(font, len, &bad, 1, &adv, &lsb) == TTF_ERR_METRICS);
    bad = info;
    bad.hmtx_off = (uint32_t)len;
    assert(ttf_glyph_metrics(font, len, &bad, 1, &adv, &lsb) == TTF_ERR_METRICS);
    bad = info;
    bad.hmtx_len = 2;
    assert(ttf_glyph_metrics(font, len, &bad, 1, &adv, &lsb) == TTF_ERR_METRICS);

    // glyph_index: tampered cmap metadata must be re-validated before reads
    bad = info;
    bad.cmap_off = (uint32_t)len;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap4_sub = bad.cmap_len;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap4_len = bad.cmap_len + 16;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap4_seg = 0;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap4_seg = 1000;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap_len = 3;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);

    // glyph_outline: tampered loca/glyf info must be re-validated
    bad = info;
    bad.index_to_loc_format = 7;
    assert(ttf_glyph_outline(font, len, &bad, 1, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.loca_off = (uint32_t)len;
    assert(ttf_glyph_outline(font, len, &bad, 1, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.loca_len = 2;
    assert(ttf_glyph_outline(font, len, &bad, 1, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.glyf_off = (uint32_t)len;
    assert(ttf_glyph_outline(font, len, &bad, 1, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.num_glyphs = 0;
    assert(ttf_glyph_outline(font, len, &bad, 1, &out) == TTF_ERR_GID);
}

static void check_extra_tampered_info(const uint8_t *font, size_t len) {
    TtfInfo info;
    TtfInfo bad;
    uint32_t adv = 0;
    int32_t lsb = 0;
    TtfOutline out;
    assert(ttf_parse(font, len, &info) == TTF_OK);

    // glyph_index: every cmap metadata corruption must be rejected
    bad = info;
    bad.cmap_off = 0xFFFFFFFFu;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap_len = 0xFFFFFFFFu;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap4_sub = 0xFFFFFFFFu;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap4_len = 0xFFFFFFFFu;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap4_seg = 0xFFFFFFFFu;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap_len = 0;
    assert(ttf_glyph_index(font, len, &bad, 'A') == TTF_ERR_CMAP);
    bad = info;
    bad.cmap_off = (uint32_t)len;
    assert(ttf_glyph_index(font, len, &bad, 0x10000u) == TTF_ERR_NOT_FOUND);

    // glyph_metrics: metadata corruption and boundary gids
    bad = info;
    bad.hmtx_off = 0xFFFFFFFFu;
    assert(ttf_glyph_metrics(font, len, &bad, 1, &adv, &lsb) == TTF_ERR_METRICS);
    bad = info;
    bad.hmtx_len = 0xFFFFFFFFu;
    assert(ttf_glyph_metrics(font, len, &bad, 1, &adv, &lsb) == TTF_ERR_METRICS);
    bad = info;
    bad.num_glyphs = 0;
    assert(ttf_glyph_metrics(font, len, &bad, 0, &adv, &lsb) == TTF_ERR_GID);
    bad = info;
    bad.num_hmetrics = bad.num_glyphs + 1;
    assert(ttf_glyph_metrics(font, len, &bad, 0, &adv, &lsb) == TTF_ERR_METRICS);
    bad = info;
    bad.num_glyphs = 0xFFFFFFFFu;
    assert(ttf_glyph_metrics(font, len, &bad, 1, &adv, &lsb) == TTF_ERR_METRICS);

    // glyph_outline: metadata corruption and boundary gids
    bad = info;
    bad.num_glyphs = 4097;
    assert(ttf_glyph_outline(font, len, &bad, 0, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.index_to_loc_format = 0xFFFFFFFFu;
    assert(ttf_glyph_outline(font, len, &bad, 0, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.loca_off = 0xFFFFFFFFu;
    assert(ttf_glyph_outline(font, len, &bad, 0, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.loca_len = 0xFFFFFFFFu;
    assert(ttf_glyph_outline(font, len, &bad, 0, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.glyf_off = 0xFFFFFFFFu;
    assert(ttf_glyph_outline(font, len, &bad, 0, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.glyf_len = 0xFFFFFFFFu;
    assert(ttf_glyph_outline(font, len, &bad, 0, &out) == TTF_ERR_LOCA);
    bad = info;
    bad.glyf_len = 0;
    assert(ttf_glyph_outline(font, len, &bad, 1, &out) == TTF_ERR_LOCA);
    bad = info;
    assert(ttf_glyph_outline(font, len, &bad, bad.num_glyphs, &out) == TTF_ERR_GID);
    bad = info;
    assert(ttf_glyph_outline(font, len, &bad, 0xFFFFFFFFu, &out) == TTF_ERR_GID);
}

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static void check_main_font(const uint8_t *font, size_t len) {
    TtfInfo info;
    memset(&info, 0, sizeof(info));
    assert(ttf_parse(font, len, &info) == TTF_OK);
    assert(info.num_tables == 7);
    assert(info.units_per_em == 1000);
    assert(info.num_glyphs == 4);
    assert(info.num_hmetrics == 3);
    assert(ttf_glyph_index(font, len, &info, 'A') == 1);
    assert(ttf_glyph_index(font, len, &info, 'B') == 2);
    assert(ttf_glyph_index(font, len, &info, 'C') == 3);
    assert(ttf_glyph_index(font, len, &info, 'a') == 2);
    assert(ttf_glyph_index(font, len, &info, 'b') == 3);
    assert(ttf_glyph_index(font, len, &info, 'Z') == TTF_ERR_NOT_FOUND);
    assert(ttf_glyph_index(font, len, &info, 0x10000u) == TTF_ERR_NOT_FOUND);

    uint32_t adv = 0;
    int32_t lsb = 0;
    assert(ttf_glyph_metrics(font, len, &info, 0, &adv, &lsb) == TTF_OK);
    assert(adv == 500 && lsb == 0);
    assert(ttf_glyph_metrics(font, len, &info, 1, &adv, &lsb) == TTF_OK);
    assert(adv == 600 && lsb == 10);
    assert(ttf_glyph_metrics(font, len, &info, 2, &adv, &lsb) == TTF_OK);
    assert(adv == 700 && lsb == -20);
    assert(ttf_glyph_metrics(font, len, &info, 3, &adv, &lsb) == TTF_OK);
    assert(adv == 700 && lsb == 5);
    assert(ttf_glyph_metrics(font, len, &info, 4, &adv, &lsb) == TTF_ERR_GID);

    TtfOutline out;
    memset(&out, 0, sizeof(out));
    assert(ttf_glyph_outline(font, len, &info, 0, &out) == TTF_OK);
    assert(out.num_contours == 0 && out.num_points == 0);

    memset(&out, 0, sizeof(out));
    assert(ttf_glyph_outline(font, len, &info, 1, &out) == TTF_OK);
    assert(out.num_contours == 1 && out.num_points == 3);
    assert(out.end_pts[0] == 2);
    assert(out.points[0].x == 0 && out.points[0].y == 0 && out.points[0].on_curve == 1);
    assert(out.points[1].x == 100 && out.points[1].y == 0 && out.points[1].on_curve == 1);
    assert(out.points[2].x == 50 && out.points[2].y == 80 && out.points[2].on_curve == 1);

    memset(&out, 0, sizeof(out));
    assert(ttf_glyph_outline(font, len, &info, 2, &out) == TTF_OK);
    assert(out.num_contours == 2 && out.num_points == 5);
    assert(out.end_pts[0] == 1 && out.end_pts[1] == 4);
    assert(out.points[0].x == 0 && out.points[0].y == 0 && out.points[0].on_curve == 1);
    assert(out.points[1].x == 0 && out.points[1].y == 0 && out.points[1].on_curve == 1);
    assert(out.points[2].x == 10 && out.points[2].y == 0 && out.points[2].on_curve == 0);
    assert(out.points[3].x == 10 && out.points[3].y == -10 && out.points[3].on_curve == 1);
    assert(out.points[4].x == 10 && out.points[4].y == 10 && out.points[4].on_curve == 1);

    assert(ttf_glyph_outline(font, len, &info, 3, &out) == TTF_ERR_COMPOSITE);
    assert(ttf_glyph_outline(font, len, &info, 4, &out) == TTF_ERR_GID);
}

static uint64_t ttf_next_u64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void ttf_fuzz_probe(const uint8_t *buf, size_t len) {
    TtfInfo info;
    TtfInfo info2;
    memset(&info, 0, sizeof(info));
    memset(&info2, 0, sizeof(info2));
    int64_t rc = ttf_parse(buf, len, &info);
    int64_t rc2 = ttf_parse(buf, len, &info2);
    assert(rc == rc2);
    assert(rc <= 0 && rc >= -30);
    if (rc != TTF_OK) {
        return;
    }
    assert(info.num_tables == info2.num_tables);
    assert(info.units_per_em == info2.units_per_em);
    assert(info.num_glyphs == info2.num_glyphs);
    assert(info.index_to_loc_format == info2.index_to_loc_format);
    assert(info.num_hmetrics == info2.num_hmetrics);

    for (uint32_t cp = 0; cp < 0x10001u; cp += 0x1111u) {
        int64_t g1 = ttf_glyph_index(buf, len, &info, cp);
        int64_t g2 = ttf_glyph_index(buf, len, &info2, cp);
        assert(g1 == g2);
        assert(g1 >= (int64_t)TTF_ERR_NOT_FOUND);
        assert(g1 <= (int64_t)info.num_glyphs);
    }

    uint32_t adv1 = 0;
    uint32_t adv2 = 0;
    int32_t lsb1 = 0;
    int32_t lsb2 = 0;
    int64_t m1 = ttf_glyph_metrics(buf, len, &info, 0, &adv1, &lsb1);
    int64_t m2 = ttf_glyph_metrics(buf, len, &info2, 0, &adv2, &lsb2);
    assert(m1 == m2);
    assert(adv1 == adv2 && lsb1 == lsb2);
    assert(m1 <= 0);

    TtfOutline o1;
    TtfOutline o2;
    memset(&o1, 0, sizeof(o1));
    memset(&o2, 0, sizeof(o2));
    int64_t orc1 = ttf_glyph_outline(buf, len, &info, 0, &o1);
    int64_t orc2 = ttf_glyph_outline(buf, len, &info2, 0, &o2);
    assert(orc1 == orc2);
    assert(orc1 <= 0);
    if (orc1 == TTF_OK) {
        assert(o1.num_contours == o2.num_contours);
        assert(o1.num_points == o2.num_points);
        assert(o1.num_contours <= 64u && o1.num_points <= 256u);
        for (uint32_t k = 0; k < o1.num_contours; k++) {
            assert(o1.end_pts[k] == o2.end_pts[k]);
        }
        for (uint32_t k = 0; k < o1.num_points; k++) {
            assert(o1.points[k].x == o2.points[k].x);
            assert(o1.points[k].y == o2.points[k].y);
            assert(o1.points[k].on_curve == o2.points[k].on_curve);
        }
    }

    uint32_t adv_og = 0;
    int32_t lsb_og = 0;
    TtfOutline o3;
    memset(&o3, 0, sizeof(o3));
    assert(ttf_glyph_metrics(buf, len, &info, info.num_glyphs, &adv_og, &lsb_og)
           == TTF_ERR_GID);
    assert(ttf_glyph_outline(buf, len, &info, info.num_glyphs, &o3) == TTF_ERR_GID);
}

static void run_ttf_fuzz(const uint8_t *base, size_t base_len) {
    const size_t fixed_lens[] = {0, 1, 2, 3, 11, 12, 13, 16, 32, 64, 96, 128};
    const size_t nfixed = sizeof(fixed_lens) / sizeof(fixed_lens[0]);
    uint64_t state = 0x9E3779B97F4A7C15ULL;
    for (int iter = 0; iter < 1200; iter++) {
        uint8_t *buf = NULL;
        size_t len = 0;
        if (iter < 400) {
            len = (size_t)iter < nfixed
                ? fixed_lens[(size_t)iter]
                : (size_t)(ttf_next_u64(&state) % 161u);
            buf = (uint8_t *)malloc(len == 0 ? 1 : len);
            assert(buf != NULL);
            for (size_t i = 0; i < len; i++) {
                buf[i] = (uint8_t)(ttf_next_u64(&state) & 0xFFu);
            }
        } else {
            len = base_len;
            if ((ttf_next_u64(&state) & 3u) == 0u) {
                len = (size_t)(ttf_next_u64(&state) % (uint64_t)(base_len + 1));
            }
            buf = (uint8_t *)malloc(len == 0 ? 1 : len);
            assert(buf != NULL);
            if (len > 0) {
                memcpy(buf, base, len);
            }
            size_t nmut = 1u + (size_t)(ttf_next_u64(&state) % 6u);
            for (size_t m = 0; m < nmut && len > 0; m++) {
                size_t pos = (size_t)(ttf_next_u64(&state) % (uint64_t)len);
                uint64_t rnd = ttf_next_u64(&state);
                uint64_t kind = rnd & 3u;
                if (kind == 0u) {
                    buf[pos] = (uint8_t)((rnd >> 8) & 0xFFu);
                } else if (kind == 1u) {
                    buf[pos] ^= (uint8_t)(1u << ((rnd >> 8) & 7u));
                } else if (kind == 2u) {
                    buf[pos] = 0u;
                } else {
                    buf[pos] = 0xFFu;
                }
            }
        }
        ttf_fuzz_probe(buf, len);
        free(buf);
    }
    printf("[fmx_ttf] fixed-seed fuzz: 1200 inputs (random + mutated valid font) PASS\n");
}

/* __ADVERSARIAL_CORPUS__ */

int main(void) {
    TtfInfo info;
    TtfOutline out;
__VALID_FONTS__
__MALFORMED_FONTS__
__TRUNC_GLYPH__
    run_ttf_adversarial();
    run_ttf_fuzz(font_v0_main, sizeof(font_v0_main));
    printf("[fmx_ttf] PASS: head/maxp/hhea/hmtx/cmap4/loca/glyf + "
           "simple outlines + malformed bounds defense");
    return 0;
}
"""


def c_bytes(name: str, data: bytes) -> str:
    body = ", ".join(str(b) for b in data)
    return f"    static const uint8_t {name}[] = {{ {body} }};"


def build_host() -> str:
    lines: list[str] = []
    for idx, (name, data) in enumerate(sorted(VALID_FONTS.items())):
        vn = f"font_v{idx}_{name}"
        lines.append(c_bytes(vn, data))
        lines.append(f"    check_main_font({vn}, sizeof({vn}));")
        lines.append(
            f"    memset(&info, 0, sizeof(info));\n"
            f"    assert(ttf_parse({vn}, sizeof({vn}), &info) == TTF_OK);\n"
            f"    assert(info.index_to_loc_format == {0 if name == 'short' else 1});"
        )
        lines.append(f"    check_tampered_info({vn}, sizeof({vn}));")
        lines.append(f"    check_extra_tampered_info({vn}, sizeof({vn}));")
    mal_lines: list[str] = []
    for idx, (name, data, expected) in enumerate(MALFORMED_FONTS):
        vn = f"font_m{idx}_{name}"
        mal_lines.append(c_bytes(vn, data))
        mal_lines.append(
            f"    memset(&info, 0, sizeof(info));\n"
            f"    assert(ttf_parse({vn}, sizeof({vn}), &info) == {expected});"
        )
    trunc_lines: list[str] = []
    vn = "font_trunc_glyph"
    trunc_lines.append(c_bytes(vn, trunc_glyph_font))
    trunc_lines.append(
        f"    memset(&info, 0, sizeof(info));\n"
        f"    assert(ttf_parse({vn}, sizeof({vn}), &info) == TTF_OK);\n"
        f"    memset(&out, 0, sizeof(out));\n"
        f"    assert(ttf_glyph_outline({vn}, sizeof({vn}), &info, 1, &out) == TTF_ERR_GLYPH);"
    )
    vn_badro = "font_bad_ro"
    trunc_lines.append(c_bytes(vn_badro, bad_ro_font))
    trunc_lines.append(
        f"    memset(&info, 0, sizeof(info));\n"
        f"    assert(ttf_parse({vn_badro}, sizeof({vn_badro}), &info) == TTF_OK);\n"
        f"    assert(ttf_glyph_index({vn_badro}, sizeof({vn_badro}), &info, 'a') == TTF_ERR_CMAP);"
    )
    return (
        HOST_TEMPLATE.replace("__VALID_FONTS__", "\n".join(lines))
        .replace("__MALFORMED_FONTS__", "\n".join(mal_lines))
        .replace("__TRUNC_GLYPH__", "\n".join(trunc_lines))
        .replace("/* __ADVERSARIAL_CORPUS__ */", _render_adversarial_corpus())
    )


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_ttf wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_ttf_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_ttf_{std}"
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
                raise RuntimeError(f"fmx_ttf ({std}) leaked hosted headers/symbols")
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
                str(work / "fmx_ttf_c99.c"),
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
