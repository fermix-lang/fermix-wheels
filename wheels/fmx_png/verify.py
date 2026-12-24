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
    return (
        HOST_TEMPLATE.replace("__VALID_CASES__", "\n".join(lines[: len(VALID_CASES) * 3 + 1]))
        .replace("__INVALID_CASES__", "\n".join(lines[len(VALID_CASES) * 3 + 1:]))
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
