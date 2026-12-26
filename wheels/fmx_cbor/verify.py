#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, verify, and ASan+UBSan check for fmx_cbor."""

from __future__ import annotations

import argparse
import os
import random
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

E_OK = 0
E_TRUNCATED = 1
E_INDEFINITE = 2
E_RESERVED = 3
E_LENGTH_OVERFLOW = 4
E_NESTING = 5
E_BUDGET = 6
E_TRAILING = 7

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_cbor.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_cbor_c99.h"
#include "cbor_corpus.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    /* 1. Valid CBOR map: { "a": 1, "b": [2, 3] } => 0xA2 0x61 'a' 0x01 0x61 'b' 0x82 0x02 0x03 */
    const uint8_t valid_map[] = { 0xA2, 0x61, 'a', 0x01, 0x61, 'b', 0x82, 0x02, 0x03 };
    CborScanSummary s = cbor_validate_bounded(valid_map, sizeof(valid_map));
    assert(s.err == CborError_Ok && s.items == 7 && s.consumed == sizeof(valid_map));

    /* 2. Valid 64-bit unsigned integer (ai=27) */
    const uint8_t u64_item[] = { 0x1B, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    CborHead h = cbor_decode_head(u64_item, sizeof(u64_item), 0);
    assert(h.err == CborError_Ok && h.major == CborMajor_Unsigned);
    assert(h.arg == 0x0102030405060708ULL);

    /* 3. Adversarial: byte string claiming 4GB payload on 5-byte buffer */
    const uint8_t huge_bstr[] = { 0x5A, 0xFF, 0xFF, 0xFF, 0xFF };
    assert(cbor_decode_head(huge_bstr, sizeof(huge_bstr), 0).err == CborError_LengthOverflow);

    /* 4. Adversarial: 20-level nested arrays (exceeds 16-level cap -> zero stack overflow) */
    uint8_t deep_nest[21];
    for (int i = 0; i < 20; i++) deep_nest[i] = 0x81; /* 1-element array */
    deep_nest[20] = 0x00;
    assert(cbor_validate_bounded(deep_nest, sizeof(deep_nest)).err == CborError_NestingTooDeep);

    /* 5. Adversarial: indefinite-length array (0x9F) */
    const uint8_t indef[] = { 0x9F, 0x01, 0xFF };
    assert(cbor_validate_bounded(indef, sizeof(indef)).err == CborError_IndefiniteUnsupported);

    /* 6. Adversarial: reserved additional info (ai=28 -> 0x1C) */
    const uint8_t reserved[] = { 0x1C };
    assert(cbor_decode_head(reserved, sizeof(reserved), 0).err == CborError_ReservedAdditionalInfo);

    /* 7. Adversarial: trailing garbage bytes after valid root item */
    const uint8_t trailing[] = { 0x01, 0x02 };
    assert(cbor_validate_bounded(trailing, sizeof(trailing)).err == CborError_TrailingBytes);

    /* 8. Adversarial: RFC 8949 §3.3 ill-formed 1-byte simple values (0..31) */
    const uint8_t s0[] = { 0xF8, 0x00 };
    const uint8_t s23[] = { 0xF8, 0x17 };
    const uint8_t s31[] = { 0xF8, 0x1F };
    assert(cbor_decode_head(s0, sizeof(s0), 0).err == CborError_ReservedAdditionalInfo);
    assert(cbor_decode_head(s23, sizeof(s23), 0).err == CborError_ReservedAdditionalInfo);
    assert(cbor_decode_head(s31, sizeof(s31), 0).err == CborError_ReservedAdditionalInfo);
    assert(cbor_validate_bounded(s31, sizeof(s31)).err == CborError_ReservedAdditionalInfo);

    /* 9. Positive boundary: valid 1-byte simple values (32, 255) & 0-byte simple/uint */
    const uint8_t simple_32[] = { 0xF8, 0x20 };
    const uint8_t simple_255[] = { 0xF8, 0xFF };
    CborHead h32 = cbor_decode_head(simple_32, sizeof(simple_32), 0);
    assert(h32.err == CborError_Ok && h32.arg == 32);
    CborHead h255 = cbor_decode_head(simple_255, sizeof(simple_255), 0);
    assert(h255.err == CborError_Ok && h255.arg == 255);
    assert(cbor_validate_bounded(simple_32, sizeof(simple_32)).err == CborError_Ok);
    const uint8_t simple_false[] = { 0xF4 };
    const uint8_t simple_true[] = { 0xF5 };
    const uint8_t simple_null[] = { 0xF6 };
    const uint8_t simple_undef[] = { 0xF7 };
    const uint8_t uint_25[] = { 0x18, 0x19 };
    assert(cbor_validate_bounded(simple_false, sizeof(simple_false)).err == CborError_Ok);
    assert(cbor_validate_bounded(simple_true, sizeof(simple_true)).err == CborError_Ok);
    assert(cbor_validate_bounded(simple_null, sizeof(simple_null)).err == CborError_Ok);
    assert(cbor_validate_bounded(simple_undef, sizeof(simple_undef)).err == CborError_Ok);
    assert(cbor_validate_bounded(uint_25, sizeof(uint_25)).err == CborError_Ok);

    /* 10. Adversarial: truncated multi-byte integer/length headers */
    const uint8_t trunc1[] = { 0x18 };
    const uint8_t trunc2[] = { 0x19, 0x01 };
    const uint8_t trunc4[] = { 0x1A, 0x01, 0x02, 0x03 };
    const uint8_t trunc8[] = { 0x1B, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    assert(cbor_decode_head(trunc1, sizeof(trunc1), 0).err == CborError_Truncated);
    assert(cbor_decode_head(trunc2, sizeof(trunc2), 0).err == CborError_Truncated);
    assert(cbor_decode_head(trunc4, sizeof(trunc4), 0).err == CborError_Truncated);
    assert(cbor_decode_head(trunc8, sizeof(trunc8), 0).err == CborError_Truncated);

    /* 11. Explicit RFC 8949 boundary corpora: depth cap, item budget, container limits */
    {
        uint8_t nest[17];
        for (int i = 0; i < 16; i++) nest[i] = 0x81;
        nest[16] = 0x00;
        assert(cbor_validate_bounded(nest, 16).err == CborError_NestingTooDeep);
        assert(cbor_validate_bounded(nest, 17).err == CborError_NestingTooDeep);
        nest[15] = 0x00;
        for (int i = 15; i < 17; i++) nest[i] = 0x00;
        /* 14 nested arrays around scalar: depth reaches 16 -> allowed */
        assert(cbor_validate_bounded(nest, 16).err == CborError_Ok);
        assert(cbor_validate_bounded(nest, 16).max_depth == 16);

        uint8_t arr64[66];
        arr64[0] = 0x98;
        arr64[1] = 0x40;
        for (int i = 0; i < 64; i++) arr64[2 + i] = 0x00;
        assert(cbor_validate_bounded(arr64, 66).err == CborError_StepBudgetExceeded);
        arr64[1] = 0x3F;
        assert(cbor_validate_bounded(arr64, 65).err == CborError_Ok);
        assert(cbor_validate_bounded(arr64, 65).items == 64);
        arr64[1] = 0x41;
        assert(cbor_validate_bounded(arr64, 66).err == CborError_LengthOverflow);

        const uint8_t map33[] = { 0xB8, 0x21 };
        assert(cbor_validate_bounded(map33, sizeof(map33)).err == CborError_LengthOverflow);
        uint8_t map32[66];
        map32[0] = 0xB8;
        map32[1] = 0x20;
        memset(map32 + 2, 0, 64);
        assert(cbor_validate_bounded(map32, sizeof(map32)).err == CborError_StepBudgetExceeded);
        assert(cbor_validate_bounded(map33, 0).err == CborError_Truncated);
        const uint8_t huge_arr[] = { 0x9B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        assert(cbor_validate_bounded(huge_arr, sizeof(huge_arr)).err == CborError_LengthOverflow);
        const uint8_t indef_bstr[] = { 0x5F, 0xFF };
        assert(cbor_validate_bounded(indef_bstr, sizeof(indef_bstr)).err
            == CborError_IndefiniteUnsupported);
    }

    /* 12. Deterministic Python-reference differential corpus (fixed seed) */
    for (size_t i = 0; i < CBOR_CORPUS_LEN; i++) {
        const CborCorpusVec *v = &CBOR_CORPUS[i];
        CborScanSummary a = cbor_validate_bounded(v->data, v->len);
        assert((int)a.err == v->expected_err);
        assert(a.items == v->expected_items);
        assert(a.consumed == v->expected_consumed);
        assert(a.max_depth == v->expected_max_depth);
        CborScanSummary b = cbor_validate_bounded(v->data, v->len);
        assert(b.err == a.err && b.items == a.items);
        assert(b.consumed == a.consumed && b.max_depth == a.max_depth);
        for (unsigned int off = 0; off <= v->len; off++) {
            CborHead h = cbor_decode_head(v->data, v->len, off);
            assert((int)h.err >= 0 && (int)h.err <= 7);
            assert((int)h.major >= 0 && (int)h.major <= 7);
            if (off >= v->len) {
                assert(h.err == CborError_Truncated);
            }
        }
    }

    /* 13. Deterministic fixed-seed mutation & prefix sweep */
    {
        static const uint8_t seed_map[] = { 0xA2, 0x61, 'a', 0x01, 0x61, 'b', 0x82, 0x02, 0x03 };
        static const uint8_t seed_tag[] = { 0xD8, 0x18, 0x45, 1, 2, 3, 4, 5 };
        static const uint8_t seed_txt[] = { 0x64, 't', 'e', 's', 't' };
        static const uint8_t *const seeds[3] = { seed_map, seed_tag, seed_txt };
        static const size_t lens[3] = {
            sizeof(seed_map), sizeof(seed_tag), sizeof(seed_txt)
        };
        uint64_t rng = 0xC0FFEE158ULL;
        for (size_t iter = 0; iter < 2000; iter++) {
            const uint8_t *seed = seeds[iter % 3];
            size_t len = lens[iter % 3];
            uint8_t buf[64];
            assert(len <= sizeof(buf));
            memcpy(buf, seed, len);
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            switch (rng % 5u) {
                case 0:
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    len = (size_t)(rng % (len + 1u));
                    break;
                case 1: {
                    if (len == 0) break;
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    buf[rng % len] ^= (uint8_t)(1u << (rng % 8u));
                    break;
                }
                case 2: {
                    if (len >= sizeof(buf)) break;
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    size_t idx = (size_t)(rng % (len + 1u));
                    memmove(buf + idx + 1, buf + idx, len - idx);
                    buf[idx] = (uint8_t)(rng & 0xFFu);
                    len++;
                    break;
                }
                case 3: {
                    if (len == 0) break;
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    size_t idx = (size_t)(rng % len);
                    memmove(buf + idx, buf + idx + 1, len - idx - 1);
                    len--;
                    break;
                }
                default: {
                    rng ^= rng << 13;
                    rng ^= rng >> 7;
                    rng ^= rng << 17;
                    len = (size_t)(rng % 16u) + 1u;
                    for (size_t i = 0; i < len; i++) {
                        rng ^= rng << 13;
                        rng ^= rng >> 7;
                        rng ^= rng << 17;
                        buf[i] = (uint8_t)(rng & 0xFFu);
                    }
                    break;
                }
            }
            CborScanSummary a = cbor_validate_bounded(buf, len);
            CborScanSummary b = cbor_validate_bounded(buf, len);
            assert((int)a.err >= 0 && (int)a.err <= 7);
            assert(a.err == b.err && a.items == b.items);
            assert(a.consumed == b.consumed && a.max_depth == b.max_depth);
            if (a.err == CborError_Ok) {
                assert(a.consumed == (unsigned int)len);
                assert(a.items > 0 && a.items <= 64);
            } else {
                assert(a.items == 0 && a.consumed == 0 && a.max_depth == 0);
            }
            for (size_t off = 0; off <= len; off++) {
                CborHead h = cbor_decode_head(buf, (unsigned int)len, (unsigned int)off);
                assert((int)h.err >= 0 && (int)h.err <= 7);
                assert((int)h.major >= 0 && (int)h.major <= 7);
            }
            for (size_t pl = 0; pl <= len; pl++) {
                CborScanSummary p = cbor_validate_bounded(buf, pl);
                assert((int)p.err >= 0 && (int)p.err <= 7);
            }
        }
        for (int si = 0; si < 3; si++) {
            for (size_t pl = 0; pl < lens[si]; pl++) {
                assert(cbor_validate_bounded(seeds[si], pl).err != CborError_Ok);
            }
            assert(cbor_validate_bounded(seeds[si], lens[si]).err == CborError_Ok);
        }
    }

    printf(
        "[fmx_cbor] PASS: nested + u64 + RFC 8949 PoCs + %u differential vectors\n",
        (unsigned int)CBOR_CORPUS_LEN
    );
    return 0;
}
"""


def _cbor_head_ref(data: bytes, offset: int) -> tuple[int, int, int, int]:
    """Python reference mirror of cbor_decode_head -> (err, major, arg, next_offset)."""
    total = len(data)
    if offset >= total:
        return (E_TRUNCATED, 0, 0, offset)
    ib = data[offset]
    major = (ib >> 5) & 7
    ai = ib & 31
    pos = offset + 1
    arg = 0
    if ai < 24:
        arg = ai
    elif ai == 24:
        if pos >= total:
            return (E_TRUNCATED, major, 0, pos)
        arg = data[pos]
        if major == 7 and arg < 32:
            return (E_RESERVED, major, arg, pos)
        pos += 1
    elif ai == 25:
        if pos + 2 > total:
            return (E_TRUNCATED, major, 0, pos)
        arg = int.from_bytes(data[pos : pos + 2], "big")
        pos += 2
    elif ai == 26:
        if pos + 4 > total:
            return (E_TRUNCATED, major, 0, pos)
        arg = int.from_bytes(data[pos : pos + 4], "big")
        pos += 4
    elif ai == 27:
        if pos + 8 > total:
            return (E_TRUNCATED, major, 0, pos)
        arg = int.from_bytes(data[pos : pos + 8], "big")
        pos += 8
    elif ai == 31:
        return (E_INDEFINITE, major, 0, pos)
    else:
        return (E_RESERVED, major, 0, pos)
    nxt = pos
    if major in (2, 3):
        if arg > total:
            return (E_LENGTH_OVERFLOW, major, arg, pos)
        if pos + arg > total:
            return (E_TRUNCATED, major, arg, pos)
        nxt = pos + arg
    return (E_OK, major, arg, nxt)


def _cbor_validate_ref(data: bytes) -> tuple[int, int, int, int]:
    """Python reference mirror of cbor_validate_bounded -> (err, items, max_depth, consumed)."""
    total = len(data)
    if total == 0:
        return (E_TRUNCATED, 0, 0, 0)
    stack = [0] * 16
    depth = 1
    stack[0] = 1
    max_depth = 1
    pos = 0
    items = 0
    for _ in range(64):
        if depth == 0:
            break
        err, major, arg, nxt = _cbor_head_ref(data, pos)
        if err != E_OK:
            return (err, 0, 0, 0)
        pos = nxt
        items += 1
        stack[depth - 1] -= 1
        children = 0
        is_container = False
        if major == 4:
            if arg > 64:
                return (E_LENGTH_OVERFLOW, 0, 0, 0)
            children = arg
            is_container = True
        elif major == 5:
            if arg > 32:
                return (E_LENGTH_OVERFLOW, 0, 0, 0)
            children = arg * 2
            is_container = True
        elif major == 6:
            children = 1
            is_container = True
        if is_container and children > 0:
            if depth >= 16:
                return (E_NESTING, 0, 0, 0)
            stack[depth] = children
            depth += 1
            if depth > max_depth:
                max_depth = depth
        else:
            while depth > 0 and stack[depth - 1] == 0:
                depth -= 1
    if depth != 0:
        return (E_BUDGET, 0, 0, 0)
    if pos != total:
        return (E_TRAILING, 0, 0, 0)
    return (E_OK, items, max_depth, pos)


def _cbor_head(major: int, arg: int, rng: random.Random) -> bytes:
    forms: list[int] = []
    if arg < 24:
        forms.append(0)
    for width in (1, 2, 4, 8):
        if arg < (1 << (8 * width)):
            forms.append(width)
    width = rng.choice(forms)
    if width == 0:
        return bytes([(major << 5) | arg])
    ai = {1: 24, 2: 25, 4: 26, 8: 27}[width]
    return bytes([(major << 5) | ai]) + arg.to_bytes(width, "big")


def _cbor_gen(depth: int, rng: random.Random) -> bytes:
    kind = rng.randrange(8 if depth < 5 else 4)
    if kind == 0:
        value = rng.choice([0, 1, 23, 24, 255, 65535, (1 << 32) + 7])
        return _cbor_head(0, value, rng)
    if kind == 1:
        return _cbor_head(1, rng.choice([0, 1, 99, 65535]), rng)
    if kind == 2:
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(2, 6)))
        return _cbor_head(2, len(payload), rng) + payload
    if kind == 3:
        text = rng.choice(["", "a", "héllo", "中文"]).encode()
        return _cbor_head(3, len(text), rng) + text
    if kind == 4:
        n = rng.randrange(4)
        body = b"".join(_cbor_gen(depth + 1, rng) for _ in range(n))
        return _cbor_head(4, n, rng) + body
    if kind == 5:
        n = rng.randrange(3)
        pairs = []
        for _ in range(n):
            pairs.append(_cbor_gen(depth + 1, rng) + _cbor_gen(depth + 1, rng))
        return _cbor_head(5, n, rng) + b"".join(pairs)
    if kind == 6:
        return _cbor_head(6, rng.choice([0, 1, 24, 55799]), rng) + _cbor_gen(depth + 1, rng)
    choice = rng.randrange(4)
    if choice == 0:
        return bytes([0xE0 | rng.randrange(24)])
    if choice == 1:
        return bytes([0xF8, rng.randrange(32, 256)])
    if choice == 2:
        return bytes([0xF9]) + rng.randrange(65536).to_bytes(2, "big")
    return bytes([0xFB]) + rng.randrange(1 << 40).to_bytes(8, "big")


def _build_cbor_corpus() -> list[bytes]:
    rng = random.Random(0xC0B0_0158)
    inputs: list[bytes] = [b""]
    for _ in range(160):
        inputs.append(_cbor_gen(0, rng))
    inputs.extend(
        [
            b"\x18",
            b"\x19\x01",
            b"\x1a\x01\x02\x03",
            b"\x1b" + b"\x00" * 7,
            b"\x1c",
            b"\x1d",
            b"\x1e",
            b"\x1f",
            b"\x3c",
            b"\x7c",
            b"\x5f",
            b"\x7f",
            b"\x5a\xff\xff\xff\xff",
            b"\x62a",
            b"\x63ab",
            b"\x81",
            b"\x82\x00",
            b"\x81\x01\x02",
            b"\xf8\x00",
            b"\xf8\x1f",
            b"\xf8\x20",
            b"\xf9\x00",
            b"\xfa\x00\x00\x00",
            b"\xfb\x00",
            b"\x98\x40" + b"\x00" * 64,
            b"\x98\x3f" + b"\x00" * 63,
            b"\x98\x41",
            b"\xb8\x21",
            b"\xb8\x20",
            b"\x81" * 15 + b"\x00",
            b"\x81" * 16 + b"\x00",
            b"\x9b\xff\xff\xff\xff\xff\xff\xff\xff",
            b"\xdb\xff\xff\xff\xff\xff\xff\xff\xff\x00",
            b"\xa2\x61a\x01\x61b\x82\x02\x03",
            b"\xd8\x18\x45test",
        ]
    )
    pool = list(inputs)
    for _ in range(500):
        src = bytearray(rng.choice(pool))
        op = rng.randrange(5)
        if op == 0 and src:
            del src[rng.randrange(len(src)) :]
        elif op == 1 and src:
            src[rng.randrange(len(src))] ^= 1 << rng.randrange(8)
        elif op == 2:
            src.insert(rng.randrange(len(src) + 1), rng.randrange(256))
        elif op == 3 and src:
            del src[rng.randrange(len(src))]
        else:
            src = bytearray(rng.randrange(256) for _ in range(rng.randrange(1, 10)))
        if len(src) <= 128:
            inputs.append(bytes(src))
    return [data for data in inputs if len(data) <= 128]


def _write_cbor_corpus_header(path: Path, corpus: list[bytes]) -> None:
    lines: list[str] = []
    for i, data in enumerate(corpus):
        body = ", ".join(f"0x{b:02X}" for b in data) if data else "0"
        lines.append(f"static const uint8_t cbor_v{i}[] = {{ {body} }};")
    lines.append("typedef struct {")
    lines.append("    const uint8_t *data;")
    lines.append("    unsigned int len;")
    lines.append("    int expected_err;")
    lines.append("    unsigned int expected_items;")
    lines.append("    unsigned int expected_consumed;")
    lines.append("    unsigned int expected_max_depth;")
    lines.append("} CborCorpusVec;")
    lines.append("static const CborCorpusVec CBOR_CORPUS[] = {")
    for i, data in enumerate(corpus):
        err, items, max_depth, consumed = _cbor_validate_ref(data)
        lines.append(
            f"    {{ cbor_v{i}, {len(data)}u, {err}, {items}u, {consumed}u, {max_depth}u }},"
        )
    lines.append("};")
    lines.append("#define CBOR_CORPUS_LEN (sizeof(CBOR_CORPUS) / sizeof(CBOR_CORPUS[0]))")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(cmd: list[str], cwd: Path) -> None:
    subprocess.run(cmd, cwd=str(cwd), check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fermix1", required=True)
    parser.add_argument("--runtime-dir", required=True)
    parser.add_argument("--cc", required=True)
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_cbor_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=freestanding",
                "--c-std=c99",
                str(FMX_SRC),
                str(td / "fmx_cbor_c99"),
            ],
            td,
        )
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=freestanding",
                "--c-std=c89",
                str(FMX_SRC),
                str(td / "fmx_cbor_c89"),
            ],
            td,
        )
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=audit",
                "--c-std=c99",
                str(FMX_SRC),
                str(td / "fmx_cbor_audit"),
            ],
            td,
        )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_cbor.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_cbor.rs")], td)

        c99_text = (td / "fmx_cbor_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        lean_text = (td / "fmx_cbor.lean").read_text(encoding="utf-8")
        assert "fmx-lean-v1" in lean_text
        rs_text = (td / "fmx_cbor.rs").read_text(encoding="utf-8")
        assert 'extern "C"' in rs_text

        run(
            cc
            + [
                "-std=c99",
                "-pedantic",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_cbor_c99.c"),
                "-o",
                str(td / "fmx_cbor_c99.o"),
            ],
            td,
        )
        run(
            cc
            + [
                "-std=c89",
                "-pedantic",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_cbor_c89.c"),
                "-o",
                str(td / "fmx_cbor_c89.o"),
            ],
            td,
        )
        run(
            cc
            + [
                "-std=c99",
                "-pedantic",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_cbor_audit.c"),
                "-o",
                str(td / "fmx_cbor_audit.o"),
            ],
            td,
        )

        host_c = td / "host_cbor.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        cbor_corpus = _build_cbor_corpus()
        _write_cbor_corpus_header(td / "cbor_corpus.h", cbor_corpus)
        host_bin = td / "host_cbor"
        san_flags = ["-fsanitize=address,undefined"] if os.name != "nt" else []
        run(
            cc
            + [
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                *san_flags,
                f"-I{td}",
                str(host_c),
                str(td / "fmx_cbor_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
