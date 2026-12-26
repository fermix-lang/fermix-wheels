#!/usr/bin/env python3
"""End-to-end RFC 8439 ChaCha20-Poly1305 AEAD verification (C89/C99/C23 + ASan/UBSan)."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_chacha20_poly1305.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_chacha20_poly1305_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

typedef struct {
    size_t pt_len;
    size_t aad_len;
    const char *ct_hex;
    const char *tag_hex;
} AeadDiffCase;

static const AeadDiffCase CHACHA_DIFF_CASES[] = {
    {
        0, 0,
        "",
        "77b5101482529546a07d52884a6c2dde"
    },
    {
        0, 17,
        "",
        "751eddc409298be309124437002989e5"
    },
    {
        17, 0,
        "2efd52859caf250232479e1a1f361566bb",
        "661b06d8c5557c9dca4d5cf0584ace57"
    },
    {
        1, 0,
        "2e",
        "e5b1eb8f3db4744378152b82a587b8b5"
    },
    {
        1, 1,
        "2e",
        "766b026ab662f99a16914c4f47c3983e"
    },
    {
        15, 15,
        "2efd52859caf250232479e1a1f3615",
        "56bfa5e6396f39548e7ec14ee7cdd612"
    },
    {
        16, 16,
        "2efd52859caf250232479e1a1f361566",
        "742c99d3f0f90b51e733c79562bb7654"
    },
    {
        17, 17,
        "2efd52859caf250232479e1a1f361566bb",
        "2d5644f94009f1febe14d31e49af07be"
    },
    {
        63, 63,
        "2efd52859caf250232479e1a1f361566bbe4cfbe30a54f6f5c0ce7a1108cf46745665953457eccf8cbf5ae264e45dd1b85375de2d8d282c9472f56b2c9a2bd",
        "0f55a9f6b9fb3b91eaf3fa8041b94149"
    },
    {
        64, 64,
        "2efd52859caf250232479e1a1f361566bbe4cfbe30a54f6f5c0ce7a1108cf46745665953457eccf8cbf5ae264e45dd1b85375de2d8d282c9472f56b2c9a2bd46",
        "a9b1bb4f536fd5a0c9e3780eb9ed5242"
    },
    {
        65, 65,
        "2efd52859caf250232479e1a1f361566bbe4cfbe30a54f6f5c0ce7a1108cf46745665953457eccf8cbf5ae264e45dd1b85375de2d8d282c9472f56b2c9a2bd4659",
        "32c963a6cf6c28b194eb6a2934463851"
    },
    {
        257, 1,
        "2efd52859caf250232479e1a1f361566bbe4cfbe30a54f6f5c0ce7a1108cf46745665953457eccf8cbf5ae264e45dd1b85375de2d8d282c9472f56b2c9a2bd465980ed3fe7ec23d96293086b47ecdd2c2aa49343ab899115e743db3b4f650277853fe32a510bb3346c48c58272ae9a575fa629130bff0fe334257d605a39915fda5d048d04b402078078d274f8a975bb3b5b4c9315008901dbe13737d2f8086e7038b961d9b54eeeceb6cef8e5b8b544d889410cc3aa87e0cd4383d629b1617a6ed4697ea0da6f93ca15496b9781566486f886b11d86225be33eb545d6902ca4efa80d4e0d12aeb639584470ae8738c3e37dba9f8f3bbdb418f656b703a05ce30d",
        "2bbf9924b900c5090feec95d8918c4f9"
    },
    {
        257, 257,
        "2efd52859caf250232479e1a1f361566bbe4cfbe30a54f6f5c0ce7a1108cf46745665953457eccf8cbf5ae264e45dd1b85375de2d8d282c9472f56b2c9a2bd465980ed3fe7ec23d96293086b47ecdd2c2aa49343ab899115e743db3b4f650277853fe32a510bb3346c48c58272ae9a575fa629130bff0fe334257d605a39915fda5d048d04b402078078d274f8a975bb3b5b4c9315008901dbe13737d2f8086e7038b961d9b54eeeceb6cef8e5b8b544d889410cc3aa87e0cd4383d629b1617a6ed4697ea0da6f93ca15496b9781566486f886b11d86225be33eb545d6902ca4efa80d4e0d12aeb639584470ae8738c3e37dba9f8f3bbdb418f656b703a05ce30d",
        "ac4777a60f711939524a88de04d30cd5"
    },
    {
        1, 15,
        "2e",
        "c5334ef1a9a61e8b056b8498f06fbb94"
    },
    {
        15, 1,
        "2efd52859caf250232479e1a1f3615",
        "07f7595f462b14649fa489053e21b4bc"
    },
    {
        64, 65,
        "2efd52859caf250232479e1a1f361566bbe4cfbe30a54f6f5c0ce7a1108cf46745665953457eccf8cbf5ae264e45dd1b85375de2d8d282c9472f56b2c9a2bd46",
        "271a0cecabebb65fe50ec6ab6e95bf66"
    },
    {
        65, 64,
        "2efd52859caf250232479e1a1f361566bbe4cfbe30a54f6f5c0ce7a1108cf46745665953457eccf8cbf5ae264e45dd1b85375de2d8d282c9472f56b2c9a2bd4659",
        "dbf6970b910de5743d627c87cf8cf333"
    },
};

static void hex2bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned int hi = (unsigned int)(
            hex[2 * i] <= '9' ? hex[2 * i] - '0' : hex[2 * i] - 'a' + 10);
        unsigned int lo = (unsigned int)(
            hex[2 * i + 1] <= '9' ? hex[2 * i + 1] - '0' : hex[2 * i + 1] - 'a' + 10);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void check_diff_case(const AeadDiffCase *vc) {
    uint8_t key[32], nonce[12], aad[300], pt[300], ct[300], tag[16], dec[300];
    uint8_t exp_ct[300], exp_tag[16];
    size_t pt_len = vc->pt_len;
    size_t aad_len = vc->aad_len;
    for (size_t i = 0; i < 32; ++i) key[i] = (uint8_t)(i * 5 + 1);
    for (size_t i = 0; i < 12; ++i) nonce[i] = (uint8_t)(i * 7 + 0x30);
    for (size_t i = 0; i < aad_len; ++i) aad[i] = (uint8_t)(i * 3 + 9);
    for (size_t i = 0; i < pt_len; ++i) pt[i] = (uint8_t)(i * 11 + 7);

    memset(ct, 0x11, sizeof(ct));
    memset(tag, 0x22, sizeof(tag));
    memset(exp_ct, 0, sizeof(exp_ct));
    if (pt_len > 0) hex2bytes(vc->ct_hex, exp_ct, pt_len);
    hex2bytes(vc->tag_hex, exp_tag, 16);
    assert(chacha20_poly1305_seal(key, 32, nonce, 12, aad, aad_len,
                                  pt, pt_len, ct, pt_len, tag, 16) == AeadError_Ok);
    if (pt_len > 0) assert(memcmp(ct, exp_ct, pt_len) == 0);
    assert(memcmp(tag, exp_tag, 16) == 0);

    memset(dec, 0xa5, sizeof(dec));
    assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, aad_len,
                                  ct, pt_len, tag, 16, dec, pt_len) == AeadError_Ok);
    if (pt_len > 0) assert(memcmp(dec, pt, pt_len) == 0);

    /* 1-bit tag tamper must fail closed with untouched plaintext buffer */
    tag[0] ^= 1U;
    memset(dec, 0xa5, sizeof(dec));
    assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, aad_len,
                                  ct, pt_len, tag, 16, dec, pt_len) == AeadError_AuthFailed);
    for (size_t i = 0; i < pt_len; ++i) assert(dec[i] == 0xa5);
    tag[0] ^= 1U;

    /* 1-bit ciphertext tamper must fail closed */
    if (pt_len > 0) {
        ct[pt_len - 1] ^= 0x40U;
        memset(dec, 0xa5, sizeof(dec));
        assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, aad_len,
                                      ct, pt_len, tag, 16, dec, pt_len)
               == AeadError_AuthFailed);
        for (size_t i = 0; i < pt_len; ++i) assert(dec[i] == 0xa5);
        ct[pt_len - 1] ^= 0x40U;
    }

    /* 1-bit AAD tamper must fail closed */
    if (aad_len > 0) {
        aad[aad_len - 1] ^= 0x20U;
        memset(dec, 0xa5, sizeof(dec));
        assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, aad_len,
                                      ct, pt_len, tag, 16, dec, pt_len)
               == AeadError_AuthFailed);
        for (size_t i = 0; i < pt_len; ++i) assert(dec[i] == 0xa5);
        aad[aad_len - 1] ^= 0x20U;
    }
}


int main(void) {
    /* 1. RFC 8439 §2.5.2 Poly1305 test vector */
    const uint8_t poly_key[32] = {
        0x85,0xd6,0xbe,0x78,0x57,0x55,0x6d,0x33,0x7f,0x44,0x52,0xfe,0x42,0xd5,0x06,0xa8,
        0x01,0x03,0x80,0x8a,0xfb,0x0d,0xb2,0xfd,0x4a,0xbf,0xf6,0xaf,0x41,0x49,0xf5,0x1b
    };
    const char *poly_msg = "Cryptographic Forum Research Group";
    const uint8_t poly_expected[16] = {
        0xa8,0x06,0x1d,0xc1,0x30,0x51,0x36,0xc6,0xc2,0x2b,0x8b,0xaf,0x0c,0x01,0x27,0xa9
    };
    uint8_t poly_tag[16];
    assert(
        poly1305_mac(poly_key, 32, (const uint8_t *)poly_msg, strlen(poly_msg), poly_tag, 16)
        == AeadError_Ok
    );
    assert(memcmp(poly_tag, poly_expected, 16) == 0);

    /* 2. RFC 8439 §2.8.2 AEAD_CHACHA20_POLY1305 test vector */
    const uint8_t key[32] = {
        0x80,0x81,0x82,0x83,0x84,0x85,0x86,0x87,0x88,0x89,0x8a,0x8b,0x8c,0x8d,0x8e,0x8f,
        0x90,0x91,0x92,0x93,0x94,0x95,0x96,0x97,0x98,0x99,0x9a,0x9b,0x9c,0x9d,0x9e,0x9f
    };
    const uint8_t nonce[12] = {
        0x07,0x00,0x00,0x00,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47
    };
    const uint8_t aad[12] = {
        0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7
    };
    const char *pt =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for "
        "the future, sunscreen would be it.";
    const size_t pt_len = strlen(pt);
    assert(pt_len == 114);

    const uint8_t expected_ct[114] = {
        0xd3,0x1a,0x8d,0x34,0x64,0x8e,0x60,0xdb,0x7b,0x86,0xaf,0xbc,0x53,0xef,0x7e,0xc2,
        0xa4,0xad,0xed,0x51,0x29,0x6e,0x08,0xfe,0xa9,0xe2,0xb5,0xa7,0x36,0xee,0x62,0xd6,
        0x3d,0xbe,0xa4,0x5e,0x8c,0xa9,0x67,0x12,0x82,0xfa,0xfb,0x69,0xda,0x92,0x72,0x8b,
        0x1a,0x71,0xde,0x0a,0x9e,0x06,0x0b,0x29,0x05,0xd6,0xa5,0xb6,0x7e,0xcd,0x3b,0x36,
        0x92,0xdd,0xbd,0x7f,0x2d,0x77,0x8b,0x8c,0x98,0x03,0xae,0xe3,0x28,0x09,0x1b,0x58,
        0xfa,0xb3,0x24,0xe4,0xfa,0xd6,0x75,0x94,0x55,0x85,0x80,0x8b,0x48,0x31,0xd7,0xbc,
        0x3f,0xf4,0xde,0xf0,0x8e,0x4b,0x7a,0x9d,0xe5,0x76,0xd2,0x65,0x86,0xce,0xc6,0x4b,
        0x61,0x16
    };
    const uint8_t expected_tag[16] = {
        0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91
    };

    uint8_t ct[114];
    uint8_t tag[16];
    uint8_t dec[114];
    assert(
        chacha20_poly1305_seal(
            key, 32, nonce, 12, aad, 12, (const uint8_t *)pt, pt_len, ct, pt_len, tag, 16
        )
        == AeadError_Ok
    );
    assert(memcmp(ct, expected_ct, pt_len) == 0);
    assert(memcmp(tag, expected_tag, 16) == 0);

    /* Open must recover exact plaintext */
    memset(dec, 0, sizeof(dec));
    assert(
        chacha20_poly1305_open(key, 32, nonce, 12, aad, 12, ct, pt_len, tag, 16, dec, pt_len)
        == AeadError_Ok
    );
    assert(memcmp(dec, pt, pt_len) == 0);

    /* Tampering with 1 bit of tag, ciphertext, or AAD must fail with AuthFailed */
    tag[0] ^= 0x01U;
    assert(
        chacha20_poly1305_open(key, 32, nonce, 12, aad, 12, ct, pt_len, tag, 16, dec, pt_len)
        == AeadError_AuthFailed
    );
    tag[0] ^= 0x01U;
    ct[5] ^= 0x80U;
    assert(
        chacha20_poly1305_open(key, 32, nonce, 12, aad, 12, ct, pt_len, tag, 16, dec, pt_len)
        == AeadError_AuthFailed
    );


    /* Issue #177: differential boundary-length vectors (0/1/15/16/17/63/64/65/257B) */
    for (size_t i = 0; i < sizeof(CHACHA_DIFF_CASES) / sizeof(CHACHA_DIFF_CASES[0]); ++i) {
        check_diff_case(&CHACHA_DIFF_CASES[i]);
    }

    /* Issue #177: Wycheproof-style full bit-flip tamper matrix, fail-closed */
    {
        uint8_t key[32], nonce[12], aad[64], pt[65], ct[65], tag[16], dec[65];
        for (size_t i = 0; i < 32; ++i) key[i] = (uint8_t)(i * 5 + 1);
        for (size_t i = 0; i < 12; ++i) nonce[i] = (uint8_t)(i * 7 + 0x30);
        for (size_t i = 0; i < 64; ++i) aad[i] = (uint8_t)(i * 3 + 9);
        for (size_t i = 0; i < 65; ++i) pt[i] = (uint8_t)(i * 11 + 7);
        assert(chacha20_poly1305_seal(key, 32, nonce, 12, aad, 64, pt, 65, ct, 65, tag, 16)
            == AeadError_Ok);
        memset(dec, 0xa5, sizeof(dec));
        assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, 64, ct, 65, tag, 16, dec, 65)
            == AeadError_Ok);
        for (size_t i = 0; i < 65; ++i) assert(dec[i] == pt[i]);

        for (size_t i = 0; i < 16; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                tag[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, 64, ct, 65,
                                              tag, 16, dec, 65) == AeadError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                tag[i] ^= (uint8_t)(1U << b);
            }
        }
        for (size_t i = 0; i < 12; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                nonce[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, 64, ct, 65,
                                              tag, 16, dec, 65) == AeadError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                nonce[i] ^= (uint8_t)(1U << b);
            }
        }
        for (size_t i = 0; i < 64; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                aad[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, 64, ct, 65,
                                              tag, 16, dec, 65) == AeadError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                aad[i] ^= (uint8_t)(1U << b);
            }
        }
        for (size_t i = 0; i < 65; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                ct[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(chacha20_poly1305_open(key, 32, nonce, 12, aad, 64, ct, 65,
                                              tag, 16, dec, 65) == AeadError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                ct[i] ^= (uint8_t)(1U << b);
            }
        }
    }

    /* Issue #177: zero-capacity buffers and AEAD boundary validation */
    {
        uint8_t key[33], nonce[13], dummy[1] = { 0 }, one[1] = { 0 };
        uint8_t outz[1] = { 0 };
        uint8_t ztag[17];
        memset(key, 0, sizeof(key));
        memset(nonce, 0, sizeof(nonce));
        memset(ztag, 0, sizeof(ztag));
        assert(chacha20_poly1305_seal(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 16) == AeadError_Ok);
        assert(chacha20_poly1305_open(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_Ok);
        assert(outz[0] == 0);
        ztag[0] ^= 1U;
        assert(chacha20_poly1305_open(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_AuthFailed);
        assert(outz[0] == 0);
        ztag[0] ^= 1U;

        assert(chacha20_poly1305_seal(key, 32, nonce, 12, dummy, 0, one, 1,
                                      outz, 0, ztag, 16) == AeadError_BufferMismatch);
        assert(chacha20_poly1305_seal(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      one, 1, ztag, 16) == AeadError_BufferMismatch);
        assert(chacha20_poly1305_open(key, 32, nonce, 12, dummy, 0, one, 1,
                                      ztag, 16, outz, 0) == AeadError_BufferMismatch);
        assert(chacha20_poly1305_open(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 16, one, 1) == AeadError_BufferMismatch);
        assert(chacha20_poly1305_seal(key, 0, nonce, 12, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 16) == AeadError_InvalidKeyLen);
        assert(chacha20_poly1305_seal(key, 31, nonce, 12, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 16) == AeadError_InvalidKeyLen);
        assert(chacha20_poly1305_seal(key, 33, nonce, 12, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 16) == AeadError_InvalidKeyLen);
        assert(chacha20_poly1305_open(key, 0, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_InvalidKeyLen);
        assert(chacha20_poly1305_open(key, 31, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_InvalidKeyLen);
        assert(chacha20_poly1305_open(key, 33, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_InvalidKeyLen);
        assert(chacha20_poly1305_seal(key, 32, nonce, 0, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 16) == AeadError_InvalidNonceLen);
        assert(chacha20_poly1305_seal(key, 32, nonce, 11, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 16) == AeadError_InvalidNonceLen);
        assert(chacha20_poly1305_seal(key, 32, nonce, 13, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 16) == AeadError_InvalidNonceLen);
        assert(chacha20_poly1305_open(key, 32, nonce, 0, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_InvalidNonceLen);
        assert(chacha20_poly1305_open(key, 32, nonce, 11, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_InvalidNonceLen);
        assert(chacha20_poly1305_open(key, 32, nonce, 13, dummy, 0, dummy, 0,
                                      ztag, 16, outz, 0) == AeadError_InvalidNonceLen);
        assert(chacha20_poly1305_seal(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 0) == AeadError_InvalidTagLen);
        assert(chacha20_poly1305_seal(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 15) == AeadError_InvalidTagLen);
        assert(chacha20_poly1305_seal(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      outz, 0, ztag, 17) == AeadError_InvalidTagLen);
        assert(chacha20_poly1305_open(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 0, outz, 0) == AeadError_InvalidTagLen);
        assert(chacha20_poly1305_open(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 15, outz, 0) == AeadError_InvalidTagLen);
        assert(chacha20_poly1305_open(key, 32, nonce, 12, dummy, 0, dummy, 0,
                                      ztag, 17, outz, 0) == AeadError_InvalidTagLen);
    }

    printf("[fmx_chacha20_poly1305] PASS: RFC 8439 Poly1305 + AEAD seal/open + tamper rejection\n");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    subprocess.run(cmd, cwd=str(cwd), check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fermix1", required=True)
    parser.add_argument("--runtime-dir", required=True)
    parser.add_argument("--cc", required=True)
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_chacha_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_chacha20_poly1305_{std}"
            run(
                [
                    args.fermix1,
                    "emit",
                    "--lib",
                    "--profile=freestanding",
                    f"--c-std={std}",
                    str(FMX_SRC),
                    str(td / stem),
                ],
                td,
            )
            c_text = (td / f"{stem}.c").read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(f"fmx_chacha20_poly1305 ({std}) leaked hosted headers/symbols")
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
                    str(td / f"{stem}.c"),
                    "-o",
                    str(td / f"{stem}.o"),
                ],
                td,
            )

        host_c = td / "host.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        exe = td / ("host.exe" if os.name == "nt" else "host")
        san = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"] if os.name != "nt" else []
        run(
            [
                *cc,
                "-std=c99",
                "-O1",
                "-g",
                "-fwrapv",
                *san,
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{td}",
                str(host_c),
                str(td / "fmx_chacha20_poly1305_c99.c"),
                "-o",
                str(exe),
            ],
            td,
        )
        run([str(exe)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
