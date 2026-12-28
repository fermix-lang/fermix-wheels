#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_protobuf_wire."""

from __future__ import annotations

import argparse
import random
import shlex
import subprocess
import tempfile
from pathlib import Path

P_OK = 0
P_TRUNCATED = 1
P_OVERLONG = 2
P_OVERFLOW = 3
P_INVALID_WIRE = 4
P_INVALID_FIELD = 5
P_LENGTH_OVERFLOW = 6
P_UNSUPPORTED_GROUP = 7
P_STEP_BUDGET = 8

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_protobuf_wire.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_protobuf_wire_lib.h"
#include "pb_corpus.h"

void fermix_trap_code(uint32_t code) {
    (void)code;
    assert(0 && "unexpected fermix_trap_code");
}

int main(void) {
    // 1. ZigZag official protobuf vectors
    assert(pb_zigzag_encode_i64(0) == 0ULL);
    assert(pb_zigzag_encode_i64(-1) == 1ULL);
    assert(pb_zigzag_encode_i64(1) == 2ULL);
    assert(pb_zigzag_encode_i64(-2) == 3ULL);
    assert(pb_zigzag_encode_i64(INT64_MAX) == UINT64_MAX - 1ULL);
    assert(pb_zigzag_encode_i64(INT64_MIN) == UINT64_MAX);
    assert(pb_zigzag_decode_i64(UINT64_MAX) == INT64_MIN);
    assert(pb_zigzag_decode_i64(UINT64_MAX - 1ULL) == INT64_MAX);

    // 2. Varint decode/encode canonical boundaries
    const uint8_t v0[] = { 0x00 };
    PbVarint r0 = pb_varint_decode(v0, sizeof(v0), 0);
    assert(r0.err == PbErr_Ok && r0.value == 0 && r0.len == 1);

    const uint8_t v300[] = { 0xAC, 0x02 };
    PbVarint r300 = pb_varint_decode(v300, sizeof(v300), 0);
    assert(r300.err == PbErr_Ok && r300.value == 300 && r300.len == 2);

    const uint8_t vmax[] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01 };
    PbVarint rmax = pb_varint_decode(vmax, sizeof(vmax), 0);
    assert(rmax.err == PbErr_Ok && rmax.value == UINT64_MAX && rmax.len == 10);
    assert(pb_encoded_len_u64(0) == 1 && pb_encoded_len_u64(300) == 2);
    assert(pb_encoded_len_u64(UINT64_MAX) == 10);

    uint8_t enc[16] = {0};
    uint32_t n = pb_varint_encode_u64(enc, sizeof(enc), UINT64_MAX).u.ok;
    assert(n == 10);
    for (int i = 0; i < 10; i++) assert(enc[i] == vmax[i]);

    // 3. Adversarial varint: truncated, overlong (>10 bytes), 10th-byte overflow
    const uint8_t trunc[] = { 0x80, 0x80 };
    assert(pb_varint_decode(trunc, sizeof(trunc), 0).err == PbErr_Truncated);
    assert(pb_varint_decode(trunc, sizeof(trunc), 2).err == PbErr_Truncated);
    const uint8_t overlong[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 };
    assert(pb_varint_decode(overlong, sizeof(overlong), 0).err == PbErr_OverlongVarint);
    const uint8_t overflow[] = { 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 };
    assert(pb_varint_decode(overflow, sizeof(overflow), 0).err == PbErr_VarintOverflow);

    // 4. Tag decode: field/wire extraction + invalid field 0 + reserved wire 6/7 + groups 3/4
    const uint8_t tag1[] = { 0x08 }; // field 1, varint
    PbTag t1 = pb_tag_decode(tag1, sizeof(tag1), 0);
    assert(t1.err == PbErr_Ok && t1.field_num == 1 && t1.wire_type == 0 && t1.len == 1);
    const uint8_t tag0[] = { 0x00 };
    assert(pb_tag_decode(tag0, sizeof(tag0), 0).err == PbErr_InvalidFieldNumber);
    const uint8_t tag6[] = { 0x0E }; // field 1, wire 6
    assert(pb_tag_decode(tag6, sizeof(tag6), 0).err == PbErr_InvalidWireType);
    const uint8_t taggrp[] = { 0x0B }; // field 1, start group
    assert(pb_tag_decode(taggrp, sizeof(taggrp), 0).err == PbErr_UnsupportedGroup);

    // 5. Valid message: {field1: 150 varint, field2: "testing" len-delimited}
    const uint8_t msg[] = {
        0x08, 0x96, 0x01,
        0x12, 0x07, 't', 'e', 's', 't', 'i', 'n', 'g'
    };
    PbMessageSummary s = pb_validate_message(msg, sizeof(msg));
    assert(s.err == PbErr_Ok && s.fields == 2 && s.consumed == sizeof(msg) && s.max_field == 2);

    // 6. Adversarial message: length-delimited payload overflows buffer
    const uint8_t badlen[] = { 0x12, 0x7F, 0x01, 0x02 };
    assert(pb_validate_message(badlen, sizeof(badlen)).err == PbErr_LengthOverflow);
    // Truncated fixed64 payload
    const uint8_t bad64[] = { 0x09, 0x01, 0x02, 0x03 };
    assert(pb_validate_message(bad64, sizeof(bad64)).err == PbErr_Truncated);
    // Truncated fixed32 payload
    const uint8_t bad32[] = { 0x0D, 0x01, 0x02 };
    assert(pb_validate_message(bad32, sizeof(bad32)).err == PbErr_Truncated);
    // Valid fixed64 + fixed32 fields
    const uint8_t fixedm[] = {
        0x09, 1,2,3,4,5,6,7,8,
        0x15, 9,10,11,12
    };
    assert(pb_validate_message(fixedm, sizeof(fixedm)).fields == 2);
    // Empty buffer is a valid empty message
    PbMessageSummary empty = pb_validate_message(msg, 0);
    assert(empty.err == PbErr_Ok && empty.fields == 0 && empty.consumed == 0);

    // 7. Step budget: >256 fields rejected without unbounded work
    uint8_t many[520];
    for (int i = 0; i < 260; i++) { many[i * 2] = 0x08; many[i * 2 + 1] = 0x01; }
    assert(pb_validate_message(many, sizeof(many)).err == PbErr_StepBudgetExceeded);

    // 8. Explicit boundaries: field number limits, groups, wire gates, 256-field budget edge
    {
        uint8_t tag_max[8];
        uint64_t raw_max = ((uint64_t)536870911ULL << 3) | 0ULL;
        uint32_t max_len = pb_varint_encode_u64(tag_max, sizeof(tag_max), raw_max).u.ok;
        PbTag tmax = pb_tag_decode(tag_max, max_len, 0);
        assert(tmax.err == PbErr_Ok && tmax.field_num == 536870911u && tmax.wire_type == 0);
        uint8_t tag_bad[8];
        uint64_t raw_bad = ((uint64_t)536870912ULL << 3) | 0ULL;
        uint32_t bad_len = pb_varint_encode_u64(tag_bad, sizeof(tag_bad), raw_bad).u.ok;
        assert(pb_tag_decode(tag_bad, bad_len, 0).err == PbErr_InvalidFieldNumber);

        // Reserved field numbers 19000..=19999 are rejected; adjacent stay valid
        uint8_t tag_res[8];
        uint64_t raw_lo_ok = ((uint64_t)18999ULL << 3) | 0ULL;
        uint32_t lo_ok_len = pb_varint_encode_u64(tag_res, sizeof(tag_res), raw_lo_ok).u.ok;
        PbTag tlo_ok = pb_tag_decode(tag_res, lo_ok_len, 0);
        assert(tlo_ok.err == PbErr_Ok && tlo_ok.field_num == 18999u);
        uint64_t raw_res_lo = ((uint64_t)19000ULL << 3) | 0ULL;
        uint32_t res_lo_len = pb_varint_encode_u64(tag_res, sizeof(tag_res), raw_res_lo).u.ok;
        assert(pb_tag_decode(tag_res, res_lo_len, 0).err == PbErr_InvalidFieldNumber);
        uint64_t raw_res_hi = ((uint64_t)19999ULL << 3) | 0ULL;
        uint32_t res_hi_len = pb_varint_encode_u64(tag_res, sizeof(tag_res), raw_res_hi).u.ok;
        assert(pb_tag_decode(tag_res, res_hi_len, 0).err == PbErr_InvalidFieldNumber);
        uint64_t raw_hi_ok = ((uint64_t)20000ULL << 3) | 0ULL;
        uint32_t hi_ok_len = pb_varint_encode_u64(tag_res, sizeof(tag_res), raw_hi_ok).u.ok;
        PbTag thi_ok = pb_tag_decode(tag_res, hi_ok_len, 0);
        assert(thi_ok.err == PbErr_Ok && thi_ok.field_num == 20000u);

        const uint8_t tag_group_end[] = { 0x0C };
        assert(pb_tag_decode(tag_group_end, sizeof(tag_group_end), 0).err
            == PbErr_UnsupportedGroup);
        const uint8_t tag_wire6[] = { 0x0E };
        const uint8_t tag_wire7[] = { 0x0F };
        assert(pb_tag_decode(tag_wire6, sizeof(tag_wire6), 0).err == PbErr_InvalidWireType);
        assert(pb_tag_decode(tag_wire7, sizeof(tag_wire7), 0).err == PbErr_InvalidWireType);
        const uint8_t tag_pass[] = { 0x08, 0x01 };
        PbTag tpass = pb_tag_decode(tag_pass, 1, 1);
        assert(tpass.err == PbErr_Truncated);

        // Non-canonical 2-byte varint for 0 is accepted per Protobuf wire format
        const uint8_t noncanon[] = { 0x80, 0x00 };
        PbVarint ncr = pb_varint_decode(noncanon, sizeof(noncanon), 0);
        assert(ncr.err == PbErr_Ok && ncr.value == 0 && ncr.len == 2);
        // 256 fields consumes the buffer but still trips the 256-field budget gate
        uint8_t f256[512];
        for (int i = 0; i < 256; i++) {
            f256[i * 2] = 0x08;
            f256[i * 2 + 1] = 0x01;
        }
        PbMessageSummary s256 = pb_validate_message(f256, sizeof(f256));
        assert(s256.err == PbErr_StepBudgetExceeded && s256.fields == 256);
        PbMessageSummary s255 = pb_validate_message(f256, 510);
        assert(s255.err == PbErr_Ok && s255.fields == 255 && s255.consumed == 510);
        // 257 fields trips the cap at field 257 (256 fields consumed)
        uint8_t f257[514];
        for (int i = 0; i < 257; i++) {
            f257[i * 2] = 0x08;
            f257[i * 2 + 1] = 0x01;
        }
        PbMessageSummary s257 = pb_validate_message(f257, sizeof(f257));
        assert(s257.err == PbErr_StepBudgetExceeded && s257.fields == 256
            && s257.consumed == 512);

        // ZigZag round-trip on deterministic boundary values
        static const uint64_t zz_inputs[] = {
            0ULL, 1ULL, UINT64_MAX, UINT64_MAX - 1ULL, 0x80000000ULL, 0xFFFFFFFFULL
        };
        for (size_t i = 0; i < sizeof(zz_inputs) / sizeof(zz_inputs[0]); i++) {
            int64_t sv = (int64_t)zz_inputs[i];
            uint64_t zz = pb_zigzag_encode_i64(sv);
            assert(pb_zigzag_decode_i64(zz) == sv);
        }
    }

    // 9. Deterministic Python-reference differential corpus (fixed seed)
    for (size_t i = 0; i < PB_CORPUS_LEN; i++) {
        const PbCorpusVec *v = &PB_CORPUS[i];
        PbMessageSummary a = pb_validate_message((const uint8_t *)v->data, v->len);
        assert((int)a.err == v->expected_err);
        assert(a.fields == v->expected_fields);
        assert(a.consumed == v->expected_consumed);
        assert(a.max_field == v->expected_max_field);
        PbMessageSummary b = pb_validate_message((const uint8_t *)v->data, v->len);
        assert(b.err == a.err && b.fields == a.fields);
        assert(b.consumed == a.consumed && b.max_field == a.max_field);
        for (unsigned int off = 0; off <= v->len; off++) {
            PbTag tg = pb_tag_decode((const uint8_t *)v->data, v->len, off);
            assert((int)tg.err >= 0 && (int)tg.err <= 8);
            PbVarint vr = pb_varint_decode((const uint8_t *)v->data, v->len, off);
            assert((int)vr.err >= 0 && (int)vr.err <= 8);
            if (vr.err == PbErr_Ok) {
                assert(vr.len >= 1 && off + vr.len <= v->len);
            }
            if (off >= v->len) {
                assert(vr.err == PbErr_Truncated && tg.err == PbErr_Truncated);
            }
        }
    }

    // 10. Deterministic fixed-seed mutation & prefix sweep
    {
        static const uint8_t seed_varint[] = { 0x08, 0x96, 0x01, 0x10, 0x7F };
        static const uint8_t seed_len[] = {
            0x0A, 0x05, 'h', 'e', 'l', 'l', 'o', 0x12, 0x02, 0xAA, 0xBB
        };
        static const uint8_t seed_fixed[] = {
            0x09, 1, 2, 3, 4, 5, 6, 7, 8, 0x15, 9, 10, 11, 12
        };
        static const uint8_t *const seeds[3] = { seed_varint, seed_len, seed_fixed };
        static const size_t lens[3] = {
            sizeof(seed_varint), sizeof(seed_len), sizeof(seed_fixed)
        };
        uint64_t rng = 0x9B0F0158ULL;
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
            PbMessageSummary a = pb_validate_message(buf, len);
            PbMessageSummary b = pb_validate_message(buf, len);
            assert((int)a.err >= 0 && (int)a.err <= 8);
            assert(a.err == b.err && a.fields == b.fields);
            assert(a.consumed == b.consumed && a.max_field == b.max_field);
            if (a.err == PbErr_Ok) {
                assert(a.consumed == (unsigned int)len);
                assert(a.fields <= 256);
            } else {
                assert(a.consumed <= (unsigned int)len);
            }
            for (size_t off = 0; off <= len; off++) {
                PbTag tg = pb_tag_decode(buf, (unsigned int)len, (unsigned int)off);
                PbVarint vr = pb_varint_decode(buf, (unsigned int)len, (unsigned int)off);
                assert((int)tg.err >= 0 && (int)tg.err <= 8);
                assert((int)vr.err >= 0 && (int)vr.err <= 8);
                if (tg.err == PbErr_Ok) {
                    assert(tg.field_num >= 1 && tg.field_num <= 536870911u);
                    assert(tg.wire_type == 0 || tg.wire_type == 1
                        || tg.wire_type == 2 || tg.wire_type == 5);
                }
                if (vr.err == PbErr_Ok) {
                    assert(vr.len >= 1 && off + vr.len <= len);
                }
            }
            for (size_t pl = 0; pl <= len; pl++) {
                PbMessageSummary p = pb_validate_message(buf, pl);
                assert((int)p.err >= 0 && (int)p.err <= 8);
                assert(p.consumed <= (unsigned int)pl);
            }
        }
        for (int si = 0; si < 3; si++) {
            for (size_t pl = 0; pl < lens[si]; pl++) {
                PbMessageSummary p = pb_validate_message(seeds[si], pl);
                assert(p.err != PbErr_Ok || p.consumed == (unsigned int)pl);
            }
            assert(pb_validate_message(seeds[si], lens[si]).err == PbErr_Ok);
        }
    }

    printf(
        "[fmx_protobuf_wire] PASS: varint/zigzag/tag/message vectors"
        " + boundary gates + %u differential vectors",
        (unsigned int)PB_CORPUS_LEN
    );
    return 0;
}
"""


def _pb_varint_ref(buf: bytes, offset: int) -> tuple[int, int, int]:
    """Python reference mirror of pb_varint_decode -> (err, value, len)."""
    total = len(buf)
    if offset >= total:
        return (P_TRUNCATED, 0, 0)
    pos = offset
    acc = 0
    shift = 0
    for idx in range(10):
        if pos >= total:
            return (P_TRUNCATED, 0, 0)
        b = buf[pos]
        cont = b & 0x80
        if idx == 9:
            if cont != 0:
                return (P_OVERLONG, 0, 0)
            if b > 0x01:
                return (P_OVERFLOW, 0, 0)
        acc |= (b & 0x7F) << shift
        pos += 1
        if cont == 0:
            return (P_OK, acc, pos - offset)
        shift += 7
    return (P_OVERLONG, 0, 0)


def _pb_tag_ref(buf: bytes, offset: int) -> tuple[int, int, int, int]:
    """Python reference mirror of pb_tag_decode -> (err, field_num, wire_type, len)."""
    verr, raw, vlen = _pb_varint_ref(buf, offset)
    if verr != P_OK:
        return (verr, 0, 0, 0)
    wt = raw & 7
    field_num = raw >> 3
    if wt in (3, 4):
        return (P_UNSUPPORTED_GROUP, 0, 0, 0)
    if wt not in (0, 1, 2, 5):
        return (P_INVALID_WIRE, 0, 0, 0)
    if field_num == 0 or field_num > 536870911:
        return (P_INVALID_FIELD, 0, 0, 0)
    if 19000 <= field_num <= 19999:
        return (P_INVALID_FIELD, 0, 0, 0)
    return (P_OK, field_num, wt, vlen)


def _pb_validate_ref(buf: bytes) -> tuple[int, int, int, int]:
    """Python reference mirror of pb_validate_message.

    Returns (err, fields, consumed, max_field).
    """
    total = len(buf)
    pos = 0
    fields = 0
    max_field = 0
    for _ in range(256):
        if pos >= total:
            return (P_OK, fields, pos, max_field)
        if fields >= 256:
            return (P_STEP_BUDGET, fields, pos, max_field)
        err, fnum, wt, tlen = _pb_tag_ref(buf, pos)
        if err != P_OK:
            return (err, fields, pos, max_field)
        pos += tlen
        if wt == 0:
            verr, _val, vlen = _pb_varint_ref(buf, pos)
            if verr != P_OK:
                return (verr, fields, pos, max_field)
            pos += vlen
        elif wt == 1:
            if total - pos < 8:
                return (P_TRUNCATED, fields, pos, max_field)
            pos += 8
        elif wt == 5:
            if total - pos < 4:
                return (P_TRUNCATED, fields, pos, max_field)
            pos += 4
        else:
            verr, val, lvlen = _pb_varint_ref(buf, pos)
            if verr != P_OK:
                return (verr, fields, pos, max_field)
            after_len = pos + lvlen
            rem = total - after_len
            if val > rem:
                return (P_LENGTH_OVERFLOW, fields, after_len, max_field)
            pos = after_len + val
        fields += 1
        if fnum > max_field:
            max_field = fnum
    return (P_STEP_BUDGET, fields, pos, max_field)


def _pb_varint_enc(val: int, min_width: int = 1) -> bytes:
    out = bytearray()
    v = val
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v & 0x7F)
    while len(out) < min_width:
        out[-1] |= 0x80
        out.append(0)
    return bytes(out)


def _pb_gen_field(rng: random.Random) -> bytes:
    field_num = rng.choice([1, 2, 3, 15, 16, 2047, 536870911])
    wire = rng.choice([0, 1, 2, 5])
    tag = _pb_varint_enc((field_num << 3) | wire, rng.choice([1, 1, 2]))
    if wire == 0:
        values = [0, 1, 127, 128, 300, 65535, (1 << 32) - 1, (1 << 63) - 1, (1 << 64) - 1]
        val = rng.choice(values)
        return tag + _pb_varint_enc(val, rng.choice([1, 1, 2, 3]))
    if wire == 1:
        return tag + bytes(rng.randrange(256) for _ in range(8))
    if wire == 5:
        return tag + bytes(rng.randrange(256) for _ in range(4))
    payload = bytes(rng.randrange(256) for _ in range(rng.randrange(6)))
    plen = _pb_varint_enc(len(payload), rng.choice([1, 1, 2]))
    return tag + plen + payload


def _build_pb_corpus() -> list[bytes]:
    rng = random.Random(0x9B0F0158)
    inputs: list[bytes] = [b""]
    max_tag = _pb_varint_enc((536870911 << 3) | 0)
    bad_tag = _pb_varint_enc((536870912 << 3) | 0)
    inputs.extend(
        [
            b"\x00",
            b"\x0B",
            b"\x0C",
            b"\x0E",
            b"\x0F",
            b"\x08\x80",
            b"\x08" + b"\x80" * 10 + b"\x00",
            b"\x08" + b"\x80" * 9 + b"\x02",
            b"\x08\x80\x00",
            b"\x08\x96\x01",
            b"\x12\x7F\x01\x02",
            b"\x12\x80",
            b"\x09" + b"\x01" * 7,
            b"\x0D" + b"\x01" * 3,
            b"\x0A\x00\x12\x00",
            b"\x0A\x05hello",
            max_tag + b"\x01",
            bad_tag + b"\x01",
            b"\x08" + _pb_varint_enc((1 << 64) - 1),
            b"\x08\x00" * 256,
            b"\x08\x00" * 255,
            b"\x08\x96\x01\x12\x07testing",
        ]
    )
    for _ in range(160):
        nfields = rng.randrange(1, 6)
        inputs.append(b"".join(_pb_gen_field(rng) for _ in range(nfields)))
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
        if len(src) <= 600:
            inputs.append(bytes(src))
    return [data for data in inputs if len(data) <= 600]


def _write_pb_corpus_header(path: Path, corpus: list[bytes]) -> None:
    lines: list[str] = []
    for i, data in enumerate(corpus):
        body = ", ".join(f"0x{b:02X}" for b in data) if data else "0"
        lines.append(f"static const uint8_t pb_v{i}[] = {{ {body} }};")
    lines.append("typedef struct {")
    lines.append("    const uint8_t *data;")
    lines.append("    unsigned int len;")
    lines.append("    int expected_err;")
    lines.append("    unsigned int expected_fields;")
    lines.append("    unsigned int expected_consumed;")
    lines.append("    unsigned int expected_max_field;")
    lines.append("} PbCorpusVec;")
    lines.append("static const PbCorpusVec PB_CORPUS[] = {")
    for i, data in enumerate(corpus):
        err, fields, consumed, max_field = _pb_validate_ref(data)
        lines.append(
            f"    {{ pb_v{i}, {len(data)}u, {err}, {fields}u,"
            f" {consumed}u, {max_field}u }},"
        )
    lines.append("};")
    lines.append("#define PB_CORPUS_LEN (sizeof(PB_CORPUS) / sizeof(PB_CORPUS[0]))")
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
    parser = argparse.ArgumentParser(description="Verify fmx_protobuf_wire wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_protobuf_wire_") as td:
        work = Path(td)
        diag = work / "fmx_protobuf_wire.diag"
        emit_prefix = work / "fmx_protobuf_wire_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        pb_corpus = _build_pb_corpus()
        _write_pb_corpus_header(work / "pb_corpus.h", pb_corpus)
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
