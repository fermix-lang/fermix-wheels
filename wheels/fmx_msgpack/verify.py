#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_msgpack."""

from __future__ import annotations

import argparse
import random
import shlex
import subprocess
import tempfile
from pathlib import Path

E2_OK = 0
E2_TRUNCATED = 1
E2_RESERVED = 2
E2_LENGTH_OVERFLOW = 3
E2_NESTING = 4
E2_BUDGET = 5
E2_TRAILING = 6
E2_INVALID_UTF8 = 7

K_NIL = 0
K_BOOL = 1
K_UINT = 2
K_INT = 3
K_FLOAT32 = 4
K_FLOAT64 = 5
K_STR = 6
K_BIN = 7
K_ARRAY = 8
K_MAP = 9
K_EXT = 10
K_RESERVED = 11

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_msgpack.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_msgpack_lib.h"
#include "mp_corpus.h"

void fermix_trap_code(uint32_t code) {
    (void)code;
    assert(0 && "unexpected fermix_trap_code");
}

int main(void) {
    // 1. Official MessagePack example: {"compact":true,"schema":0}
    const uint8_t example1[] = {
        0x82, 0xA7, 'c','o','m','p','a','c','t', 0xC3,
        0xA6, 's','c','h','e','m','a', 0x00
    };
    MpScanSummary s1 = mp_validate_bounded(example1, sizeof(example1));
    assert(s1.err == MpErr_Ok && s1.items == 5 && s1.consumed == sizeof(example1));

    // [1, 2, 3] = 93 01 02 03
    const uint8_t example2[] = { 0x93, 0x01, 0x02, 0x03 };
    MpScanSummary s2 = mp_validate_bounded(example2, sizeof(example2));
    assert(s2.err == MpErr_Ok && s2.items == 4 && s2.max_depth == 2);

    // 2. Scalar big-endian decode vectors
    const uint8_t u16[] = { 0xCD, 0x12, 0x34 };
    MpHead h16 = mp_decode_head(u16, sizeof(u16), 0);
    assert(h16.err == MpErr_Ok && h16.kind == MpKind_Uint && h16.aux == 0x1234);

    const uint8_t u64[] = { 0xCF, 0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08 };
    MpHead h64 = mp_decode_head(u64, sizeof(u64), 0);
    assert(h64.err == MpErr_Ok && h64.kind == MpKind_Uint && h64.aux == 0x0102030405060708ULL);

    const uint8_t i32[] = { 0xD2, 0xFF, 0xFF, 0xFF, 0xFF };
    MpHead hi32 = mp_decode_head(i32, sizeof(i32), 0);
    assert(hi32.err == MpErr_Ok && hi32.kind == MpKind_Int && hi32.aux == 0xFFFFFFFFULL);

    const uint8_t negfix[] = { 0xFF };
    MpHead hn = mp_decode_head(negfix, sizeof(negfix), 0);
    assert(hn.err == MpErr_Ok && hn.kind == MpKind_Int && hn.aux == 0xFF);

    const uint8_t f32[] = { 0xCA, 0x3F, 0x80, 0x00, 0x00 };
    MpHead hf = mp_decode_head(f32, sizeof(f32), 0);
    assert(hf.err == MpErr_Ok && hf.kind == MpKind_Float32 && hf.payload_len == 4);

    // 3. str8 / str16 / bin8 / fixstr payload bounds
    const uint8_t str8[] = { 0xD9, 0x03, 'a', 'b', 'c' };
    MpHead hs = mp_decode_head(str8, sizeof(str8), 0);
    assert(hs.err == MpErr_Ok && hs.kind == MpKind_Str && hs.payload_len == 3);
    assert(hs.next_offset == sizeof(str8));

    const uint8_t bin8[] = { 0xC4, 0x02, 0xDE, 0xAD };
    MpHead hb = mp_decode_head(bin8, sizeof(bin8), 0);
    assert(hb.err == MpErr_Ok && hb.kind == MpKind_Bin && hb.payload_len == 2);

    const uint8_t fixext4[] = { 0xD6, 0x05, 1, 2, 3, 4 };
    MpHead hx = mp_decode_head(fixext4, sizeof(fixext4), 0);
    assert(hx.err == MpErr_Ok && hx.kind == MpKind_Ext && hx.payload_len == 5);

    // 4. Adversarial: reserved 0xC1
    const uint8_t reserved[] = { 0xC1 };
    assert(mp_decode_head(reserved, sizeof(reserved), 0).err == MpErr_ReservedByte);
    assert(mp_validate_bounded(reserved, sizeof(reserved)).err == MpErr_ReservedByte);

    // 5. Adversarial: truncated headers/payloads and oversized length
    const uint8_t empty[] = { 0x00 };
    assert(mp_validate_bounded(empty, 0).err == MpErr_Truncated);
    const uint8_t trunc_u64[] = { 0xCF, 0x01, 0x02 };
    assert(mp_decode_head(trunc_u64, sizeof(trunc_u64), 0).err == MpErr_Truncated);
    const uint8_t huge_str[] = { 0xDB, 0xFF, 0xFF, 0xFF, 0xFF, 'a' };
    assert(mp_decode_head(huge_str, sizeof(huge_str), 0).err == MpErr_LengthOverflow);
    const uint8_t trunc_str[] = { 0xD9, 0x05, 'a', 'b' };
    assert(mp_decode_head(trunc_str, sizeof(trunc_str), 0).err == MpErr_LengthOverflow);

    // 6. Adversarial: 20-level nested fixarray exceeds 16-level stack cap
    uint8_t deep[21];
    for (int i = 0; i < 20; i++) deep[i] = 0x91;
    deep[20] = 0x00;
    assert(mp_validate_bounded(deep, sizeof(deep)).err == MpErr_NestingTooDeep);

    // 7. Adversarial: container count > 64 rejected before looping
    const uint8_t big_arr[] = { 0xDC, 0x01, 0x00 };
    assert(mp_validate_bounded(big_arr, sizeof(big_arr)).err == MpErr_LengthOverflow);
    const uint8_t big_map[] = { 0xDE, 0x00, 0x21 };
    assert(mp_validate_bounded(big_map, sizeof(big_map)).err == MpErr_LengthOverflow);

    // 8. Trailing bytes after root item
    const uint8_t trailing[] = { 0x01, 0x02 };
    assert(mp_validate_bounded(trailing, sizeof(trailing)).err == MpErr_TrailingBytes);

    // 9. Strict RFC 3629 UTF-8 validation on MpKind.Str (fixstr / str8 / str16 / str32)
    // Positive: ASCII + 2-byte ("café") + 3-byte ("中") + 4-byte ("🚀")
    const uint8_t utf8_cafe[] = { 0xA5, 'c', 'a', 'f', 0xC3, 0xA9 };
    MpHead hc = mp_decode_head(utf8_cafe, sizeof(utf8_cafe), 0);
    assert(hc.err == MpErr_Ok && hc.kind == MpKind_Str && hc.payload_len == 5);
    const uint8_t utf8_zh[] = { 0xD9, 0x03, 0xE4, 0xB8, 0xAD };
    MpHead hz = mp_decode_head(utf8_zh, sizeof(utf8_zh), 0);
    assert(hz.err == MpErr_Ok && hz.kind == MpKind_Str && hz.payload_len == 3);
    const uint8_t utf8_rocket[] = { 0xDA, 0x00, 0x04, 0xF0, 0x9F, 0x9A, 0x80 };
    MpHead hr = mp_decode_head(utf8_rocket, sizeof(utf8_rocket), 0);
    assert(hr.err == MpErr_Ok && hr.kind == MpKind_Str && hr.payload_len == 4);
    const uint8_t utf8_str32[] = { 0xDB, 0x00, 0x00, 0x00, 0x04, 0xF0, 0x9F, 0x9A, 0x80 };
    MpHead hr32 = mp_decode_head(utf8_str32, sizeof(utf8_str32), 0);
    assert(hr32.err == MpErr_Ok && hr32.kind == MpKind_Str && hr32.payload_len == 4);

    // Negative: invalid lead byte 0xFF, overlong 0xC0 0xAF, UTF-16 surrogate 0xED 0xA0 0x80,
    // truncated 3-byte 0xE2 0x82, out-of-range 0xF4 0x90 0x80 0x80.
    const uint8_t bad_lead[] = { 0xA1, 0xFF };
    assert(mp_decode_head(bad_lead, sizeof(bad_lead), 0).err == MpErr_InvalidUtf8);
    const uint8_t bad_overlong[] = { 0xD9, 0x02, 0xC0, 0xAF };
    assert(mp_decode_head(bad_overlong, sizeof(bad_overlong), 0).err == MpErr_InvalidUtf8);
    const uint8_t bad_surr[] = { 0xA3, 0xED, 0xA0, 0x80 };
    assert(mp_decode_head(bad_surr, sizeof(bad_surr), 0).err == MpErr_InvalidUtf8);
    const uint8_t bad_trunc3[] = { 0xDA, 0x00, 0x02, 0xE2, 0x82 };
    assert(mp_decode_head(bad_trunc3, sizeof(bad_trunc3), 0).err == MpErr_InvalidUtf8);
    const uint8_t bad_range[] = { 0xDB, 0x00, 0x00, 0x00, 0x04, 0xF4, 0x90, 0x80, 0x80 };
    assert(mp_decode_head(bad_range, sizeof(bad_range), 0).err == MpErr_InvalidUtf8);

    // Same raw invalid-UTF-8 bytes remain valid in MpKind.Bin.
    const uint8_t bin_lead[] = { 0xC4, 0x01, 0xFF };
    assert(mp_decode_head(bin_lead, sizeof(bin_lead), 0).err == MpErr_Ok);
    const uint8_t bin_overlong[] = { 0xC4, 0x02, 0xC0, 0xAF };
    assert(mp_decode_head(bin_overlong, sizeof(bin_overlong), 0).err == MpErr_Ok);
    const uint8_t bin_surr[] = { 0xC4, 0x03, 0xED, 0xA0, 0x80 };
    assert(mp_decode_head(bin_surr, sizeof(bin_surr), 0).err == MpErr_Ok);
    const uint8_t bin_trunc3[] = { 0xC4, 0x02, 0xE2, 0x82 };
    assert(mp_decode_head(bin_trunc3, sizeof(bin_trunc3), 0).err == MpErr_Ok);
    const uint8_t bin_range[] = { 0xC4, 0x04, 0xF4, 0x90, 0x80, 0x80 };
    assert(mp_decode_head(bin_range, sizeof(bin_range), 0).err == MpErr_Ok);

    // 10. Explicit boundaries: depth cap 15/16, array/map count gates, item budget 256
    {
        uint8_t nest[18];
        memset(nest, 0x91, 16);
        nest[16] = 0x00;
        assert(mp_validate_bounded(nest, 17).err == MpErr_NestingTooDeep);
        memset(nest, 0x91, 15);
        nest[15] = 0x00;
        MpScanSummary ok15 = mp_validate_bounded(nest, 16);
        assert(ok15.err == MpErr_Ok && ok15.max_depth == 16);

        uint8_t arr64[67];
        arr64[0] = 0xDC;
        arr64[1] = 0x00;
        arr64[2] = 0x40;
        memset(arr64 + 3, 0, 64);
        MpScanSummary a64 = mp_validate_bounded(arr64, sizeof(arr64));
        assert(a64.err == MpErr_Ok && a64.items == 65);
        const uint8_t arr65[] = { 0xDC, 0x00, 0x41 };
        assert(mp_validate_bounded(arr65, sizeof(arr65)).err == MpErr_LengthOverflow);
        const uint8_t map33[] = { 0xDE, 0x00, 0x21 };
        assert(mp_validate_bounded(map33, sizeof(map33)).err == MpErr_LengthOverflow);

        uint8_t budget[300];
        size_t bp = 0;
        for (int i = 0; i < 13; i++) budget[bp++] = 0x91;
        budget[bp++] = 0xDC;
        budget[bp++] = 0x00;
        budget[bp++] = 0x40;
        for (int i = 0; i < 64; i++) {
            budget[bp++] = 0x93;
            budget[bp++] = 0x00;
            budget[bp++] = 0x00;
            budget[bp++] = 0x00;
        }
        assert(mp_validate_bounded(budget, bp).err == MpErr_StepBudgetExceeded);

        const uint8_t fixext_trunc[] = { 0xD8, 0x01, 0x02 };
        assert(mp_decode_head(fixext_trunc, sizeof(fixext_trunc), 0).err == MpErr_Truncated);
        const uint8_t ext_trunc[] = { 0xC7, 0x04, 0x01, 0x02 };
        assert(mp_decode_head(ext_trunc, sizeof(ext_trunc), 0).err == MpErr_LengthOverflow);
        const uint8_t empty_buf[] = { 0x00 };
        assert(mp_validate_bounded(empty_buf, 0).err == MpErr_Truncated);
        assert(mp_decode_head(empty_buf, 0, 0).err == MpErr_Truncated);
    }

    // 11. Deterministic Python-reference differential corpus (fixed seed)
    for (size_t i = 0; i < MP_CORPUS_LEN; i++) {
        const MpCorpusVec *v = &MP_CORPUS[i];
        MpScanSummary a = mp_validate_bounded(v->data, v->len);
        assert((int)a.err == v->expected_err);
        assert(a.items == v->expected_items);
        assert(a.consumed == v->expected_consumed);
        assert(a.max_depth == v->expected_max_depth);
        MpScanSummary b = mp_validate_bounded(v->data, v->len);
        assert(b.err == a.err && b.items == a.items);
        assert(b.consumed == a.consumed && b.max_depth == a.max_depth);
        for (unsigned int off = 0; off <= v->len; off++) {
            MpHead h = mp_decode_head(v->data, v->len, off);
            assert((int)h.err >= 0 && (int)h.err <= 7);
            assert((int)h.kind >= 0 && (int)h.kind <= 11);
            if (off >= v->len) {
                assert(h.err == MpErr_Truncated);
            }
        }
    }

    // 12. Deterministic fixed-seed mutation & prefix sweep
    {
        static const uint8_t seed_map[] = { 0x82, 0xA1, 'a', 0x01, 0xA1, 'b', 0x92, 0x02, 0x03 };
        static const uint8_t seed_str[] = { 0xA5, 'c', 'a', 'f', 0xC3, 0xA9 };
        static const uint8_t seed_arr[] = { 0x93, 0x01, 0x02, 0x03 };
        static const uint8_t seed_ext[] = { 0xD6, 0x05, 1, 2, 3, 4 };
        static const uint8_t *const seeds[4] = { seed_map, seed_str, seed_arr, seed_ext };
        static const size_t lens[4] = {
            sizeof(seed_map), sizeof(seed_str), sizeof(seed_arr), sizeof(seed_ext)
        };
        uint64_t rng = 0x9B609158ULL;
        for (size_t iter = 0; iter < 2000; iter++) {
            const uint8_t *seed = seeds[iter % 4];
            size_t len = lens[iter % 4];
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
            MpScanSummary a = mp_validate_bounded(buf, len);
            MpScanSummary b = mp_validate_bounded(buf, len);
            assert((int)a.err >= 0 && (int)a.err <= 7);
            assert(a.err == b.err && a.items == b.items);
            assert(a.consumed == b.consumed && a.max_depth == b.max_depth);
            if (a.err == MpErr_Ok) {
                assert(a.consumed == (unsigned int)len);
                assert(a.items > 0 && a.items <= 256);
            } else {
                assert(a.items == 0 && a.consumed == 0 && a.max_depth == 0);
            }
            for (size_t off = 0; off <= len; off++) {
                MpHead h = mp_decode_head(buf, (unsigned int)len, (unsigned int)off);
                assert((int)h.err >= 0 && (int)h.err <= 7);
                assert((int)h.kind >= 0 && (int)h.kind <= 11);
            }
            for (size_t pl = 0; pl <= len; pl++) {
                MpScanSummary p = mp_validate_bounded(buf, pl);
                assert((int)p.err >= 0 && (int)p.err <= 7);
            }
        }
        for (int si = 0; si < 4; si++) {
            for (size_t pl = 0; pl < lens[si]; pl++) {
                assert(mp_validate_bounded(seeds[si], pl).err != MpErr_Ok);
            }
            assert(mp_validate_bounded(seeds[si], lens[si]).err == MpErr_Ok);
        }
    }

    printf(
        "[fmx_msgpack] PASS: big-endian/fixint/str/bin/ext + UTF-8"
        " + boundary gates + %u differential vectors",
        (unsigned int)MP_CORPUS_LEN
    );
    return 0;
}
"""


def _mp_is_cont(b: int) -> bool:
    return (b & 0xC0) == 0x80


def _mp_utf8_ref(buf: bytes, offset: int, length: int) -> bool:
    total = len(buf)
    if offset > total or length > total - offset:
        return False
    end = offset + length
    pos = offset
    while pos < end:
        b0 = buf[pos]
        if b0 <= 0x7F:
            pos += 1
        elif 0xC2 <= b0 <= 0xDF:
            if end - pos < 2 or not _mp_is_cont(buf[pos + 1]):
                return False
            pos += 2
        elif 0xE0 <= b0 <= 0xEF:
            if end - pos < 3:
                return False
            b1 = buf[pos + 1]
            b2 = buf[pos + 2]
            if not _mp_is_cont(b2):
                return False
            if b0 == 0xE0:
                if b1 < 0xA0 or b1 > 0xBF:
                    return False
            elif b0 == 0xED:
                if b1 < 0x80 or b1 > 0x9F:
                    return False
            elif not _mp_is_cont(b1):
                return False
            pos += 3
        elif 0xF0 <= b0 <= 0xF4:
            if end - pos < 4:
                return False
            b1 = buf[pos + 1]
            b2 = buf[pos + 2]
            b3 = buf[pos + 3]
            if not _mp_is_cont(b2) or not _mp_is_cont(b3):
                return False
            if b0 == 0xF0:
                if b1 < 0x90 or b1 > 0xBF:
                    return False
            elif b0 == 0xF4:
                if b1 < 0x80 or b1 > 0x8F:
                    return False
            elif not _mp_is_cont(b1):
                return False
            pos += 4
        else:
            return False
    return True


def _mp_decode_head_ref(buf: bytes, offset: int) -> tuple[int, int, int, int]:
    """Python reference mirror of mp_decode_head -> (err, kind, aux, next_offset)."""
    total = len(buf)
    if offset >= total:
        return (E2_TRUNCATED, K_NIL, 0, offset)
    b = buf[offset]
    pos = offset + 1
    if b <= 0x7F:
        return (E2_OK, K_UINT, b, pos)
    if b >= 0xE0:
        return (E2_OK, K_INT, b, pos)
    if 0x80 <= b <= 0x8F:
        return (E2_OK, K_MAP, b & 0x0F, pos)
    if 0x90 <= b <= 0x9F:
        return (E2_OK, K_ARRAY, b & 0x0F, pos)
    if 0xA0 <= b <= 0xBF:
        slen = b & 0x1F
        if slen > total - pos:
            return (E2_LENGTH_OVERFLOW, K_NIL, 0, pos)
        if not _mp_utf8_ref(buf, pos, slen):
            return (E2_INVALID_UTF8, K_NIL, 0, pos)
        return (E2_OK, K_STR, 0, pos + slen)
    if b == 0xC0:
        return (E2_OK, K_NIL, 0, pos)
    if b == 0xC1:
        return (E2_RESERVED, K_RESERVED, 0, pos)
    if b in (0xC2, 0xC3):
        return (E2_OK, K_BOOL, b - 0xC2, pos)
    if b in (0xC4, 0xC5, 0xC6):
        hdr = 1 if b == 0xC4 else (2 if b == 0xC5 else 4)
        if total - pos < hdr:
            return (E2_TRUNCATED, K_NIL, 0, pos)
        plen = int.from_bytes(buf[pos : pos + hdr], "big")
        start = pos + hdr
        if plen > total - start:
            return (E2_LENGTH_OVERFLOW, K_NIL, 0, start)
        return (E2_OK, K_BIN, 0, start + plen)
    if b in (0xC7, 0xC8, 0xC9):
        hdr = 1 if b == 0xC7 else (2 if b == 0xC8 else 4)
        if total - pos < hdr:
            return (E2_TRUNCATED, K_NIL, 0, pos)
        plen = int.from_bytes(buf[pos : pos + hdr], "big")
        start = pos + hdr
        if plen + 1 > total - start:
            return (E2_LENGTH_OVERFLOW, K_NIL, 0, start)
        return (E2_OK, K_EXT, 0, start + plen + 1)
    if b in (0xCA, 0xCB):
        need = 4 if b == 0xCA else 8
        if total - pos < need:
            return (E2_TRUNCATED, K_NIL, 0, pos)
        kind = K_FLOAT32 if b == 0xCA else K_FLOAT64
        return (E2_OK, kind, 0, pos + need)
    if 0xCC <= b <= 0xD3:
        if b in (0xCC, 0xD0):
            width = 1
        elif b in (0xCD, 0xD1):
            width = 2
        elif b in (0xCE, 0xD2):
            width = 4
        else:
            width = 8
        if total - pos < width:
            return (E2_TRUNCATED, K_NIL, 0, pos)
        val = int.from_bytes(buf[pos : pos + width], "big")
        kind = K_UINT if b <= 0xCF else K_INT
        return (E2_OK, kind, val, pos + width)
    if 0xD4 <= b <= 0xD8:
        data_len = {0xD4: 1, 0xD5: 2, 0xD6: 4, 0xD7: 8, 0xD8: 16}[b]
        plen = data_len + 1
        if plen > total - pos:
            return (E2_TRUNCATED, K_NIL, 0, pos)
        return (E2_OK, K_EXT, 0, pos + plen)
    if b in (0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF):
        if b == 0xD9:
            width = 1
        elif b in (0xDA, 0xDC, 0xDE):
            width = 2
        else:
            width = 4
        if total - pos < width:
            return (E2_TRUNCATED, K_NIL, 0, pos)
        cnt = int.from_bytes(buf[pos : pos + width], "big")
        start = pos + width
        if b in (0xD9, 0xDA, 0xDB):
            if cnt > total - start:
                return (E2_LENGTH_OVERFLOW, K_NIL, 0, start)
            if not _mp_utf8_ref(buf, start, cnt):
                return (E2_INVALID_UTF8, K_NIL, 0, start)
            return (E2_OK, K_STR, 0, start + cnt)
        kind = K_ARRAY if b in (0xDC, 0xDD) else K_MAP
        return (E2_OK, kind, cnt, start)
    return (E2_RESERVED, K_RESERVED, 0, pos)


def _mp_validate_ref(buf: bytes) -> tuple[int, int, int, int]:
    """Python reference mirror of mp_validate_bounded -> (err, items, max_depth, consumed)."""
    total = len(buf)
    if total == 0:
        return (E2_TRUNCATED, 0, 0, 0)
    stack = [0] * 16
    depth = 1
    stack[0] = 1
    max_depth = 1
    pos = 0
    items = 0
    for _ in range(256):
        if depth == 0:
            break
        if pos >= total:
            return (E2_TRUNCATED, 0, 0, 0)
        err, kind, aux, nxt = _mp_decode_head_ref(buf, pos)
        if err != E2_OK:
            return (err, 0, 0, 0)
        pos = nxt
        items += 1
        stack[depth - 1] -= 1
        children = 0
        is_container = False
        if kind == K_ARRAY:
            if aux > 64:
                return (E2_LENGTH_OVERFLOW, 0, 0, 0)
            children = aux
            is_container = True
        elif kind == K_MAP:
            if aux > 32:
                return (E2_LENGTH_OVERFLOW, 0, 0, 0)
            children = aux * 2
            is_container = True
        if is_container and children > 0:
            if depth >= 16:
                return (E2_NESTING, 0, 0, 0)
            stack[depth] = children
            depth += 1
            if depth > max_depth:
                max_depth = depth
        else:
            while depth > 0 and stack[depth - 1] == 0:
                depth -= 1
    if depth != 0:
        return (E2_BUDGET, 0, 0, 0)
    if pos != total:
        return (E2_TRAILING, 0, 0, 0)
    return (E2_OK, items, max_depth, pos)


def _mp_gen_str(payload: bytes, rng: random.Random) -> bytes:
    n = len(payload)
    forms: list[bytes] = []
    if n <= 31:
        forms.append(bytes([0xA0 | n]))
    if n <= 0xFF:
        forms.append(bytes([0xD9, n]))
    if n <= 0xFFFF:
        forms.append(bytes([0xDA]) + n.to_bytes(2, "big"))
    forms.append(b"\xDB" + n.to_bytes(4, "big"))
    return rng.choice(forms) + payload


def _mp_gen_bin(payload: bytes, rng: random.Random) -> bytes:
    n = len(payload)
    forms: list[bytes] = []
    if n <= 0xFF:
        forms.append(bytes([0xC4, n]))
    if n <= 0xFFFF:
        forms.append(bytes([0xC5]) + n.to_bytes(2, "big"))
    forms.append(b"\xC6" + n.to_bytes(4, "big"))
    return rng.choice(forms) + payload


def _mp_gen_array(children: list[bytes], rng: random.Random) -> bytes:
    n = len(children)
    forms: list[bytes] = []
    if n <= 15:
        forms.append(bytes([0x90 | n]))
    if n <= 0xFFFF:
        forms.append(b"\xDC" + n.to_bytes(2, "big"))
    forms.append(b"\xDD" + n.to_bytes(4, "big"))
    return rng.choice(forms) + b"".join(children)


def _mp_gen_map(pairs: list[tuple[bytes, bytes]], rng: random.Random) -> bytes:
    n = len(pairs)
    forms: list[bytes] = []
    if n <= 15:
        forms.append(bytes([0x80 | n]))
    if n <= 0xFFFF:
        forms.append(b"\xDE" + n.to_bytes(2, "big"))
    forms.append(b"\xDF" + n.to_bytes(4, "big"))
    return rng.choice(forms) + b"".join(k + v for k, v in pairs)


def _mp_gen(depth: int, rng: random.Random) -> bytes:
    kind = rng.randrange(9 if depth < 5 else 4)
    if kind == 0:
        return b"\xC0"
    if kind == 1:
        return b"\xC3" if rng.randrange(2) else b"\xC2"
    if kind == 2:
        choice = rng.randrange(6)
        if choice == 0:
            return bytes([rng.randrange(0x80)])
        if choice == 1:
            return bytes([0xE0 | rng.randrange(32)])
        if choice == 2:
            return bytes([0xCC, rng.randrange(256)])
        if choice == 3:
            return b"\xCD" + rng.randrange(65536).to_bytes(2, "big")
        if choice == 4:
            return b"\xCE" + rng.randrange(1 << 16).to_bytes(4, "big")
        return b"\xCF" + rng.randrange(1 << 40).to_bytes(8, "big")
    if kind == 3:
        choice = rng.randrange(4)
        if choice == 0:
            return b"\xCA" + rng.randrange(1 << 32).to_bytes(4, "big")
        if choice == 1:
            return b"\xCB" + rng.randrange(1 << 40).to_bytes(8, "big")
        if choice == 2:
            return bytes([0xD0, rng.randrange(256)])
        return b"\xD3" + rng.randrange(1 << 40).to_bytes(8, "big")
    if kind == 4:
        text = rng.choice(["", "a", "café", "中文", "🚀", "hello world"]).encode()
        return _mp_gen_str(text, rng)
    if kind == 5:
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(5)))
        return _mp_gen_bin(raw, rng)
    if kind == 6:
        n = rng.randrange(4)
        return _mp_gen_array([_mp_gen(depth + 1, rng) for _ in range(n)], rng)
    if kind == 7:
        n = rng.randrange(3)
        pairs = [(_mp_gen(depth + 1, rng), _mp_gen(depth + 1, rng)) for _ in range(n)]
        return _mp_gen_map(pairs, rng)
    payload_len = rng.choice([0, 1, 2, 4, 8, 16, 3, 5])
    return _mp_make_ext(payload_len, rng)


def _mp_make_ext(payload_len: int, rng: random.Random) -> bytes:
    body = bytes(rng.randrange(256) for _ in range(payload_len))
    type_byte = bytes([rng.randrange(256)])
    forms: list[bytes] = []
    if payload_len in (1, 2, 4, 8, 16):
        fix = {1: 0xD4, 2: 0xD5, 4: 0xD6, 8: 0xD7, 16: 0xD8}[payload_len]
        forms.append(bytes([fix]))
    forms.append(bytes([0xC7, payload_len]))
    forms.append(b"\xC8" + payload_len.to_bytes(2, "big"))
    forms.append(b"\xC9" + payload_len.to_bytes(4, "big"))
    return rng.choice(forms) + type_byte + body


def _build_mp_corpus() -> list[bytes]:
    rng = random.Random(0x9B60_0158)
    inputs: list[bytes] = [b""]
    for _ in range(180):
        inputs.append(_mp_gen(0, rng))
    for n in (0, 1, 2, 3, 4, 5, 8, 16):
        inputs.append(_mp_make_ext(n, rng))
    inputs.extend(
        [
            b"\xC1",
            b"\xCF\x01\x02",
            b"\xDB\xFF\xFF\xFF\xFF",
            b"\xD9\x05ab",
            b"\xA1\xFF",
            b"\xD9\x02\xC0\xAF",
            b"\xA3\xED\xA0\x80",
            b"\xDA\x00\x02\xE2\x82",
            b"\xDB\x00\x00\x00\x04\xF4\x90\x80\x80",
            b"\xC4\x01\xFF",
            b"\xDC\x00\x41",
            b"\xDE\x00\x21",
            b"\xDC\x00\x40" + b"\x00" * 64,
            b"\xD8\x01\x02",
            b"\xC7\x04\x01\x02",
            b"\x91" * 15 + b"\x00",
            b"\x91" * 16 + b"\x00",
            b"\x91" * 13 + b"\xDC\x00\x40" + b"\x93\x00\x00\x00" * 64,
            b"\x82\xA1a\x01\xA1b\x92\x02\x03",
            b"\xA5caf\xC3\xA9",
            b"\xD6\x05\x01\x02\x03\x04",
        ]
    )
    pool = list(inputs)
    for _ in range(600):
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
        if len(src) <= 300:
            inputs.append(bytes(src))
    return [data for data in inputs if len(data) <= 300]


def _write_mp_corpus_header(path: Path, corpus: list[bytes]) -> None:
    lines: list[str] = []
    for i, data in enumerate(corpus):
        body = ", ".join(f"0x{b:02X}" for b in data) if data else "0"
        lines.append(f"static const uint8_t mp_v{i}[] = {{ {body} }};")
    lines.append("typedef struct {")
    lines.append("    const uint8_t *data;")
    lines.append("    unsigned int len;")
    lines.append("    int expected_err;")
    lines.append("    unsigned int expected_items;")
    lines.append("    unsigned int expected_consumed;")
    lines.append("    unsigned int expected_max_depth;")
    lines.append("} MpCorpusVec;")
    lines.append("static const MpCorpusVec MP_CORPUS[] = {")
    for i, data in enumerate(corpus):
        err, items, max_depth, consumed = _mp_validate_ref(data)
        lines.append(
            f"    {{ mp_v{i}, {len(data)}u, {err}, {items}u, {consumed}u, {max_depth}u }},"
        )
    lines.append("};")
    lines.append("#define MP_CORPUS_LEN (sizeof(MP_CORPUS) / sizeof(MP_CORPUS[0]))")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_msgpack wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_msgpack_") as td:
        work = Path(td)
        diag = work / "fmx_msgpack.diag"
        emit_prefix = work / "fmx_msgpack_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        mp_corpus = _build_mp_corpus()
        _write_mp_corpus_header(work / "mp_corpus.h", mp_corpus)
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
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emit_prefix.with_suffix(".c")),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )
        print(run([str(host_bin)], cwd=work))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
