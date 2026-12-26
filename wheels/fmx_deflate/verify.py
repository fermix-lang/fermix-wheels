#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix RFC 1951 Deflate decompressor."""

from __future__ import annotations

import argparse
import os
import random
import re
import shlex
import subprocess
import tempfile
import zlib
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_deflate.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15]


class BitWriter:
    def __init__(self) -> None:
        self.bits: list[int] = []

    def write_bits(self, value: int, n: int) -> None:
        for i in range(n):
            self.bits.append((value >> i) & 1)

    def write_huff(self, code: int, n: int) -> None:
        for i in range(n - 1, -1, -1):
            self.bits.append((code >> i) & 1)

    def align(self) -> None:
        while len(self.bits) % 8:
            self.bits.append(0)

    def to_bytes(self) -> bytes:
        out = bytearray()
        for i in range(0, len(self.bits), 8):
            v = 0
            for j in range(8):
                if i + j < len(self.bits) and self.bits[i + j]:
                    v |= 1 << j
            out.append(v)
        return bytes(out)


def make_codes(lengths: list[int]) -> dict[int, tuple[int, int]]:
    maxb = max(lengths) if lengths else 0
    bl = [0] * (maxb + 1)
    for ln in lengths:
        if ln:
            bl[ln] += 1
    code = 0
    nextc = [0] * (maxb + 1)
    for bits in range(1, maxb + 1):
        code = (code + bl[bits - 1]) << 1
        nextc[bits] = code
    codes: dict[int, tuple[int, int]] = {}
    for sym, ln in enumerate(lengths):
        if ln:
            codes[sym] = (nextc[ln], ln)
            nextc[ln] += 1
    return codes


def fixed_lengths() -> tuple[list[int], list[int]]:
    ll = [8] * 144 + [9] * (256 - 144) + [7] * (280 - 256) + [8] * (288 - 280)
    dl = [5] * 32
    return ll, dl


def write_dynamic(
    lit_lengths: list[int],
    dist_lengths: list[int],
    cl_lengths: list[int],
    tokens: list[tuple[int, int, int]] | None = None,
) -> bytes:
    w = BitWriter()
    w.write_bits(1, 1)  # final
    w.write_bits(2, 2)  # dynamic
    w.write_bits(len(lit_lengths) - 257, 5)
    w.write_bits(len(dist_lengths) - 1, 5)
    max_idx = 0
    for sym in range(19):
        if cl_lengths[sym]:
            max_idx = max(max_idx, ORDER.index(sym))
    ncode = max(4, max_idx + 1)
    w.write_bits(ncode - 4, 4)
    for i in range(ncode):
        w.write_bits(cl_lengths[ORDER[i]], 3)
    codes = make_codes(cl_lengths)
    if tokens is None:
        for ln in lit_lengths + dist_lengths:
            c, nb = codes[ln]
            w.write_huff(c, nb)
    else:
        for sym, extra, ebits in tokens:
            c, nb = codes[sym]
            w.write_huff(c, nb)
            if ebits:
                w.write_bits(extra, ebits)
    w.align()
    return w.to_bytes()


def two_symbol_cl(a: int, b: int) -> list[int]:
    cl = [0] * 19
    cl[a] = 1
    cl[b] = 1
    return cl


def build_adversarial() -> list[tuple[str, bytes, int]]:
    adv: list[tuple[str, bytes, int]] = []

    # 1. Invalid block type 3
    adv.append(("invalid_block_type", bytes([0x07]), -2))

    # 2. Stored block NLEN complement mismatch
    adv.append(
        ("stored_len_mismatch", bytes([0x01, 0x03, 0x00, 0x00, 0x00, 0x61, 0x62, 0x63]), -3)
    )

    # 3. Truncated stored payload
    adv.append(("stored_trunc_payload", bytes([0x01, 0x05, 0x00, 0xFA, 0xFF, 0x61, 0x62]), -1))

    # 4. Truncated stored header
    adv.append(("stored_trunc_header", bytes([0x01, 0x02]), -1))

    # 5. Truncated fixed block (no EOB bits)
    adv.append(("fixed_truncated", bytes([0x03]), -1))

    ll, dl = fixed_lengths()
    lit_codes = make_codes(ll)
    dist_codes = make_codes(dl)

    # 6. Fixed invalid literal/length symbol 286
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(1, 2)
    w.write_huff(*lit_codes[286])
    w.write_huff(*lit_codes[256])
    w.align()
    adv.append(("fixed_invalid_lit_286", w.to_bytes(), -5))

    # 7. Fixed invalid distance symbol 30
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(1, 2)
    w.write_huff(*lit_codes[ord("A")])
    w.write_huff(*lit_codes[257])
    w.write_huff(*dist_codes[30])
    w.write_huff(*lit_codes[256])
    w.align()
    adv.append(("fixed_invalid_dist_30", w.to_bytes(), -6))

    # 8. Fixed distance too far back (1 literal then dist 2)
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(1, 2)
    w.write_huff(*lit_codes[ord("A")])
    w.write_huff(*lit_codes[257])
    w.write_huff(*dist_codes[1])
    w.write_huff(*lit_codes[256])
    w.align()
    adv.append(("fixed_distance_too_far", w.to_bytes(), -7))

    # 9. Truncated extra bits for length code 265
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(1, 2)
    w.write_huff(*lit_codes[ord("A")])
    w.write_huff(*lit_codes[265])
    adv.append(("fixed_truncated_extra_bits", w.to_bytes(), -1))

    # 10. Dynamic HLIT too large (>286 lit/len codes)
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(2, 2)
    w.write_bits(31, 5)
    w.write_bits(0, 5)
    w.write_bits(0, 4)
    adv.append(("dynamic_hlit_too_large", w.to_bytes(), -10))

    # 11. Dynamic empty code-length tree
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(2, 2)
    w.write_bits(0, 5)
    w.write_bits(0, 5)
    w.write_bits(0, 4)
    for _ in range(4):
        w.write_bits(0, 3)
    adv.append(("dynamic_empty_cl_tree", w.to_bytes(), -4))

    # 12. Dynamic incomplete/lone code-length tree (one symbol length 2)
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(2, 2)
    w.write_bits(0, 5)
    w.write_bits(0, 5)
    w.write_bits(0, 4)  # 4 code-length codes: order 16,17,18,0
    w.write_bits(2, 3)  # symbol 16 length 2; others 0 => incomplete
    for _ in range(3):
        w.write_bits(0, 3)
    adv.append(("dynamic_lone_cl_tree", w.to_bytes(), -4))

    # 13. Dynamic code-length repeat symbol 16 at index 0
    cl = two_symbol_cl(0, 16)
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(2, 2)
    w.write_bits(0, 5)
    w.write_bits(0, 5)
    w.write_bits(0, 4)  # ncode=4
    for i in range(4):
        w.write_bits(cl[ORDER[i]], 3)
    cl_codes = make_codes(cl)
    w.write_huff(*cl_codes[16])
    w.write_bits(0, 2)
    adv.append(("dynamic_repeat16_at_start", w.to_bytes(), -9))

    # 14. Dynamic code-length repeat overflow: two 138-byte zero runs (> 258 total)
    cl_rep = two_symbol_cl(0, 18)
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(2, 2)
    w.write_bits(0, 5)
    w.write_bits(0, 5)
    w.write_bits(0, 4)  # ncode=4 covers order symbols 16,17,18,0
    for i in range(4):
        w.write_bits(cl_rep[ORDER[i]], 3)
    rep_codes = make_codes(cl_rep)
    w.write_huff(*rep_codes[18])
    w.write_bits(127, 7)
    w.write_huff(*rep_codes[18])
    w.write_bits(127, 7)
    adv.append(("dynamic_repeat_overflow", w.to_bytes(), -9))

    # 15. Dynamic incomplete lit/len tree: only EOB length 2
    lit = [0] * 257
    lit[256] = 2
    dist = [0]
    adv.append(
        (
            "dynamic_incomplete_lit_tree",
            write_dynamic(lit, dist, two_symbol_cl(0, 2)),
            -4,
        )
    )

    # 16. Dynamic over-subscribed lit/len tree: four symbols length 1
    lit = [0] * 257
    lit[0] = 1
    lit[1] = 1
    lit[2] = 1
    lit[256] = 1
    adv.append(
        (
            "dynamic_oversubscribed_lit_tree",
            write_dynamic(lit, [0], two_symbol_cl(0, 1)),
            -4,
        )
    )

    # 17. Dynamic block with an empty distance tree but a match symbol:
    # must report invalid distance symbol (-6), not invalid literal/length (-5).
    lit = [0] * 258
    lit[ord("A")] = 2
    lit[ord("B")] = 2
    lit[256] = 2
    lit[257] = 2
    dist = [0]
    cl = two_symbol_cl(0, 2)
    w = BitWriter()
    w.write_bits(1, 1)  # final
    w.write_bits(2, 2)  # dynamic
    w.write_bits(len(lit) - 257, 5)
    w.write_bits(len(dist) - 1, 5)
    max_idx = 0
    for sym in range(19):
        if cl[sym]:
            max_idx = max(max_idx, ORDER.index(sym))
    ncode = max(4, max_idx + 1)
    w.write_bits(ncode - 4, 4)
    for i in range(ncode):
        w.write_bits(cl[ORDER[i]], 3)
    cl_codes = make_codes(cl)
    for ln in lit + dist:
        c, nb = cl_codes[ln]
        w.write_huff(c, nb)
    dyn_lit_codes = make_codes(lit)
    w.write_huff(*dyn_lit_codes[ord("A")])
    w.write_huff(*dyn_lit_codes[257])
    w.align()
    adv.append(("dynamic_empty_dist_table_match", w.to_bytes(), -6))

    # 18. Non-final invalid block type 3
    adv.append(("invalid_block_type_nonfinal", bytes([0x06]), -2))

    # 19. Stored block with zero LEN and zero NLEN (complement must be 0xFFFF)
    adv.append(("stored_zero_len_bad_nlen", bytes([0x01, 0x00, 0x00, 0x00, 0x00]), -3))

    # 20. Dynamic HDIST too large (>30 distance codes)
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(2, 2)
    w.write_bits(0, 5)
    w.write_bits(31, 5)
    w.write_bits(0, 4)
    adv.append(("dynamic_hdist_too_large", w.to_bytes(), -10))

    # 21. Truncated dynamic header (HLIT present, HDIST/HCLEN missing)
    w = BitWriter()
    w.write_bits(1, 1)
    w.write_bits(2, 2)
    w.write_bits(0, 5)
    w.align()
    adv.append(("dynamic_truncated_header", w.to_bytes(), -1))

    return adv


def build_truncation_corpus(valid: list[tuple[str, bytes, bytes]]) -> list[tuple[str, bytes]]:
    """Every proper byte-prefix of a single-block stream must be rejected."""
    by_name = {name: comp for name, _plain, comp in valid}
    out: list[tuple[str, bytes]] = []
    for name in ("fixed_text", "fixed_repeat", "stored_900_bytes", "dynamic_logs"):
        stream = by_name[name]
        cuts = {0, 1, 2, 3, 5, len(stream) // 2, len(stream) - 1}
        for cut in sorted(c for c in cuts if 0 <= c < len(stream)):
            out.append((f"trunc_{name}_{cut}", stream[:cut]))
    return out


def build_valid_vectors() -> list[tuple[str, bytes, bytes]]:
    def raw(data: bytes, level: int, strategy: int = zlib.Z_DEFAULT_STRATEGY) -> bytes:
        c = zlib.compressobj(level=level, method=zlib.DEFLATED, wbits=-15, strategy=strategy)
        return c.compress(data) + c.flush()

    def first_btype(stream: bytes) -> int:
        return (stream[0] >> 1) & 3

    rng = random.Random(12345)
    rand_data = bytes(rng.randrange(256) for _ in range(2048))
    logs = []
    for i in range(160):
        logs.append(
            f"{{\"ts\":\"2026-12-17T01:02:03Z\",\"svc\":\"fmx-deflate\",\"lvl\":\"INFO\","
            f"\"msg\":\"rfc1951 dynamic huffman tree ok\",\"seq\":{i:05d}}}\n".encode()
        )
    log_data = b"".join(logs)

    vectors: list[tuple[str, bytes, bytes]] = []

    stored_empty = raw(b"", 0)
    assert first_btype(stored_empty) == 0
    vectors.append(("stored_empty", b"", stored_empty))

    fixed_small = raw(b"hello, fermix deflate!", 9, zlib.Z_FIXED)
    assert first_btype(fixed_small) == 1
    vectors.append(("fixed_text", b"hello, fermix deflate!", fixed_small))

    fixed_repeat = raw(b"abcabcabc" * 40, 9, zlib.Z_FIXED)
    assert first_btype(fixed_repeat) == 1
    vectors.append(("fixed_repeat", b"abcabcabc" * 40, fixed_repeat))

    stored_data = (b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789" * 28)[:900]
    stored_stream = raw(stored_data, 0)
    assert first_btype(stored_stream) == 0
    vectors.append(("stored_900_bytes", stored_data, stored_stream))

    dynamic_logs = raw(log_data, 9)
    assert first_btype(dynamic_logs) == 2
    vectors.append(("dynamic_logs", log_data, dynamic_logs))

    dynamic_random = raw(rand_data, 9)
    vectors.append(("random_2048", rand_data, dynamic_random))

    # Singleton literal/length tree (EOB only, length 1) + empty distance tree
    lit = [0] * 257
    lit[256] = 1
    stream = bytearray(write_dynamic(lit, [0], two_symbol_cl(0, 1)))
    # Append one bit for EOB code 0 (canonical single symbol code) in a new byte.
    stream.append(0x00)
    vectors.append(("dynamic_singleton_eob", b"", bytes(stream)))

    # Deep multi-block chain: 256 non-final empty stored blocks + final empty block.
    chain = bytes([0x00, 0x00, 0x00, 0xFF, 0xFF]) * 256 + bytes([0x01, 0x00, 0x00, 0xFF, 0xFF])
    vectors.append(("stored_256_block_chain", b"", chain))

    # High-ratio compression bomb payload (also exercised with too-small output).
    bomb_plain = b"\x00" * 4096
    bomb_stream = raw(bomb_plain, 9)
    assert zlib.decompress(bomb_stream, -15) == bomb_plain
    vectors.append(("bomb_zeroes_4096", bomb_plain, bomb_stream))

    # Fixed-seed differential corpus against Python zlib across levels/strategies.
    corpus_sizes = [0, 1, 2, 3, 7, 15, 31, 64, 127, 255, 511, 1024]
    corpus_levels = [0, 1, 6, 9]
    corpus_strats = [
        zlib.Z_DEFAULT_STRATEGY,
        zlib.Z_FIXED,
        zlib.Z_HUFFMAN_ONLY,
        zlib.Z_RLE,
    ]
    for idx, size in enumerate(corpus_sizes):
        rng = random.Random(0xDEF1A7E5 + idx)
        shape = idx % 4
        if shape == 0:
            payload = bytes(rng.randrange(256) for _ in range(size))
        elif shape == 1:
            unit = bytes(rng.randrange(32, 127) for _ in range(1 + (idx % 7)))
            payload = (unit * (size // len(unit) + 1))[:size]
        elif shape == 2:
            out = bytearray()
            while len(out) < size:
                out.extend([rng.randrange(256)] * (1 + rng.randrange(1, 25)))
            payload = bytes(out[:size])
        else:
            payload = bytes((0x41 + ((i * (idx + 1)) % 26)) for i in range(size))
        level = corpus_levels[idx % len(corpus_levels)]
        strategy = corpus_strats[(idx // 2) % len(corpus_strats)]
        stream = raw(payload, level, strategy)
        assert zlib.decompress(stream, -15) == payload
        vectors.append((f"diff_seed_{idx:02d}_l{level}_s{strategy}", payload, stream))

    # Single-bit mutations accepted by zlib must decode identically.
    added_mut = 0
    for tag, base in (
        ("bitflip_fixed", fixed_small),
        ("bitflip_repeat", fixed_repeat),
        ("bitflip_dynamic", dynamic_logs),
    ):
        for byte_idx in range(min(len(base), 48)):
            for bit in range(8):
                if added_mut >= 24:
                    break
                mut = bytearray(base)
                mut[byte_idx] ^= 1 << bit
                try:
                    dec = zlib.decompress(bytes(mut), -15)
                except zlib.error:
                    continue
                if len(dec) <= 4096:
                    vectors.append((f"{tag}_{byte_idx}_{bit}", dec, bytes(mut)))
                    added_mut += 1
    assert added_mut > 0

    return vectors


HOST_C_TEMPLATE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_deflate_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static int hn(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return 0;
}

static uint8_t *hex_decode(const char *hex, size_t *out_len) {
    size_t n = strlen(hex) / 2;
    uint8_t *buf = (uint8_t *)malloc(n == 0 ? 1 : n);
    assert(buf != nullptr);
    for (size_t i = 0; i < n; ++i) {
        buf[i] = (uint8_t)((hn(hex[2 * i]) << 4) | hn(hex[2 * i + 1]));
    }
    *out_len = n;
    return buf;
}

typedef struct { const char *name; const char *comp_hex; const char *plain_hex; } ValidVec;
typedef struct { const char *name; const char *stream_hex; int64_t want_err; } AdvVec;
typedef struct { const char *name; const char *stream_hex; } TruncVec;
typedef struct { const char *name; const char *stream_hex; } MutVec;

static const ValidVec VALID[] = {
__VALID_VECTORS__
};

static const AdvVec ADV[] = {
__ADV_VECTORS__
};

static const TruncVec TRUNC[] = {
__TRUNC_VECTORS__
};

static const MutVec MUT[] = {
__MUT_VECTORS__
};

int main(void) {
    for (size_t i = 0; i < sizeof(VALID) / sizeof(VALID[0]); ++i) {
        size_t clen = 0, plen = 0;
        uint8_t *comp = hex_decode(VALID[i].comp_hex, &clen);
        uint8_t *plain = hex_decode(VALID[i].plain_hex, &plen);
        uint8_t *out = (uint8_t *)malloc(plen == 0 ? 1 : plen);
        assert(out != nullptr);
        int64_t got = deflate_decompress(out, plen, comp, clen);
        if (got != (int64_t)plen) {
            fprintf(stderr, "%s: got %lld want %zu\n", VALID[i].name, (long long)got, plen);
            abort();
        }
        if (plen > 0) {
            assert(memcmp(out, plain, plen) == 0);
            /* Output buffer too small must be rejected with -8 */
            assert(deflate_decompress(out, plen - 1, comp, clen) == -8);
        }
        free(comp);
        free(plain);
        free(out);
    }

    for (size_t i = 0; i < sizeof(ADV) / sizeof(ADV[0]); ++i) {
        size_t len = 0;
        uint8_t *stream = hex_decode(ADV[i].stream_hex, &len);
        uint8_t *out = (uint8_t *)malloc(65536);
        assert(out != nullptr);
        int64_t got = deflate_decompress(out, 65536, stream, len);
        if (got != ADV[i].want_err) {
            fprintf(stderr, "%s: got %lld want %lld\n",
                ADV[i].name, (long long)got, (long long)ADV[i].want_err);
            abort();
        }
        free(stream);
        free(out);
    }

    for (size_t i = 0; i < sizeof(TRUNC) / sizeof(TRUNC[0]); ++i) {
        size_t len = 0;
        uint8_t *stream = hex_decode(TRUNC[i].stream_hex, &len);
        uint8_t *out = (uint8_t *)malloc(4096);
        assert(out != nullptr);
        int64_t got = deflate_decompress(out, 4096, stream, len);
        if (!(got < 0 && got >= -10)) {
            fprintf(stderr, "%s: truncated prefix must be rejected, got %lld\n",
                TRUNC[i].name, (long long)got);
            abort();
        }
        free(stream);
        free(out);
    }

    {
        const size_t guard = 32;
        uint8_t *mout = (uint8_t *)malloc(4096 + guard);
        assert(mout != nullptr);
        for (size_t i = 0; i < sizeof(MUT) / sizeof(MUT[0]); ++i) {
            size_t len = 0;
            uint8_t *base = hex_decode(MUT[i].stream_hex, &len);
            size_t limit = len < 24 ? len : 24;
            for (size_t byte_idx = 0; byte_idx < limit; ++byte_idx) {
                for (int bit = 0; bit < 8; ++bit) {
                    uint8_t *mut = (uint8_t *)malloc(len == 0 ? 1 : len);
                    assert(mut != nullptr);
                    memcpy(mut, base, len);
                    mut[byte_idx] ^= (uint8_t)(1u << bit);
                    memset(mout, 0xA5, 4096 + guard);
                    int64_t got = deflate_decompress(mout, 4096, mut, len);
                    if (!(got >= -10 && got <= 4096)) {
                        fprintf(stderr, "%s mut %zu/%d: bogus result %lld\n",
                            MUT[i].name, byte_idx, bit, (long long)got);
                        abort();
                    }
                    for (size_t g = 0; g < guard; ++g) {
                        if (mout[4096 + g] != 0xA5) {
                            fprintf(stderr, "%s mut wrote past capacity\n", MUT[i].name);
                            abort();
                        }
                    }
                    free(mut);
                }
            }
            free(base);
        }
        free(mout);
    }

    {
        uint64_t st = 0x9E3779B97F4A7C15ULL;
        uint8_t inbuf[96];
        const size_t guard = 32;
        uint8_t *fout = (uint8_t *)malloc(2048 + guard);
        assert(fout != nullptr);
        for (int iter = 0; iter < 512; ++iter) {
            st ^= st >> 12; st ^= st << 25; st ^= st >> 27;
            uint64_t word = st * 0x2545F4914F6CDD1DULL;
            size_t slen = (size_t)(word % 97);
            for (size_t j = 0; j < slen; ++j) {
                st ^= st >> 12; st ^= st << 25; st ^= st >> 27;
                uint64_t w2 = st * 0x2545F4914F6CDD1DULL;
                inbuf[j] = (uint8_t)(w2 >> 56);
            }
            size_t cap = (size_t)((word >> 16) % 2049);
            memset(fout, 0x5A, 2048 + guard);
            int64_t got = deflate_decompress(fout, cap, inbuf, slen);
            if (!(got >= -10 && got <= (int64_t)cap)) {
                fprintf(stderr, "fuzz %d: bogus result %lld cap %zu\n",
                    iter, (long long)got, cap);
                abort();
            }
            for (size_t g = 0; g < guard; ++g) {
                if (fout[cap + g] != 0x5A) {
                    fprintf(stderr, "fuzz %d: wrote past capacity %zu\n", iter, cap);
                    abort();
                }
            }
        }
        free(fout);
    }

    printf("[fmx_deflate] PASS: %zu zlib differential vectors + %zu malformed streams + "
        "%zu truncated prefixes + deterministic fuzz",
        sizeof(VALID) / sizeof(VALID[0]), sizeof(ADV) / sizeof(ADV[0]),
        sizeof(TRUNC) / sizeof(TRUNC[0]));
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
    parser = argparse.ArgumentParser(description="Verify fmx_deflate wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    valid = build_valid_vectors()
    adv = build_adversarial()
    trunc = build_truncation_corpus(valid)
    mut = [
        (name, comp)
        for name, _plain, comp in valid
        if name in ("fixed_text", "fixed_repeat", "dynamic_logs") and len(comp) <= 1024
    ]
    valid_rows = "\n".join(
        f'    {{ "{name}", "{comp.hex()}", "{plain.hex()}" }},'
        for name, plain, comp in valid
    )
    adv_rows = "\n".join(
        f'    {{ "{name}", "{stream.hex()}", {err} }},'
        for name, stream, err in adv
    )
    trunc_rows = "\n".join(
        f'    {{ "{name}", "{stream.hex()}" }},' for name, stream in trunc
    )
    mut_rows = "\n".join(
        f'    {{ "{name}", "{stream.hex()}" }},' for name, stream in mut
    )
    host_source = (
        HOST_C_TEMPLATE.replace("__VALID_VECTORS__", valid_rows)
        .replace("__ADV_VECTORS__", adv_rows)
        .replace("__TRUNC_VECTORS__", trunc_rows)
        .replace("__MUT_VECTORS__", mut_rows)
    )

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_deflate_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_deflate_{std}"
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
                raise RuntimeError(f"fmx_deflate ({std}) leaked hosted headers/symbols")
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
        host_c.write_text(host_source, encoding="utf-8")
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
                str(work / "fmx_deflate_c99.c"),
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
