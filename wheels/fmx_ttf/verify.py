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

HOST_TEMPLATE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_ttf_c99.h"

#define TTF_OK 0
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

int main(void) {
    TtfInfo info;
    TtfOutline out;
__VALID_FONTS__
__MALFORMED_FONTS__
__TRUNC_GLYPH__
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
