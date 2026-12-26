#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix AES-128/256-GCM."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_aes_gcm.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_aes_gcm_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static void hex2bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        unsigned int hi = (unsigned int)(
            hex[2 * i] <= '9' ? hex[2 * i] - '0' : hex[2 * i] - 'a' + 10);
        unsigned int lo = (unsigned int)(
            hex[2 * i + 1] <= '9' ? hex[2 * i + 1] - '0' : hex[2 * i + 1] - 'a' + 10);
        out[i] = (uint8_t)((hi << 4) | lo);
    }
}

static void check_seal(
    const char *key_hex, const char *iv_hex,
    const char *aad_hex, size_t aad_len,
    const char *pt_hex, size_t pt_len,
    const char *ct_hex, const char *tag_hex) {
    uint8_t key[32], iv[16], aad[64], pt[128], expected_ct[128], expected_tag[16];
    uint8_t ct[128], tag[16], dec[128];
    size_t key_len = strlen(key_hex) / 2;
    size_t iv_len = strlen(iv_hex) / 2;
    hex2bytes(key_hex, key, key_len);
    hex2bytes(iv_hex, iv, iv_len);
    if (aad_len > 0) hex2bytes(aad_hex, aad, aad_len);
    if (pt_len > 0) hex2bytes(pt_hex, pt, pt_len);
    memset(expected_ct, 0, sizeof(expected_ct));
    if (pt_len > 0) hex2bytes(ct_hex, expected_ct, pt_len);
    hex2bytes(tag_hex, expected_tag, 16);

    memset(ct, 0, sizeof(ct));
    memset(tag, 0, sizeof(tag));
    assert(aes_gcm_seal(key, key_len, iv, iv_len, aad, aad_len,
                        pt, pt_len, ct, pt_len, tag, 16) == AesGcmError_Ok);
    if (pt_len > 0) assert(memcmp(ct, expected_ct, pt_len) == 0);
    assert(memcmp(tag, expected_tag, 16) == 0);

    memset(dec, 0, sizeof(dec));
    assert(aes_gcm_open(key, key_len, iv, iv_len, aad, aad_len,
                        ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_Ok);
    if (pt_len > 0) assert(memcmp(dec, pt, pt_len) == 0);

    /* Tag tamper must fail and not emit plaintext */
    memset(dec, 0, sizeof(dec));
    tag[0] ^= 1;
    assert(aes_gcm_open(key, key_len, iv, iv_len, aad, aad_len,
                        ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_AuthFailed);
    for (size_t i = 0; i < pt_len; ++i) assert(dec[i] == 0);
    tag[0] ^= 1;

    /* Ciphertext 1-bit flip must fail */
    if (pt_len > 0) {
        ct[pt_len - 1] ^= 1;
        assert(aes_gcm_open(key, key_len, iv, iv_len, aad, aad_len,
                            ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_AuthFailed);
        ct[pt_len - 1] ^= 1;
    }

    /* AAD 1-bit tamper must fail when AAD non-empty */
    if (aad_len > 0) {
        aad[0] ^= 1;
        assert(aes_gcm_open(key, key_len, iv, iv_len, aad, aad_len,
                            ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_AuthFailed);
        aad[0] ^= 1;
    }
}

typedef struct {
    size_t key_len;
    size_t aad_len;
    size_t pt_len;
    const char *ct_hex;
    const char *tag_hex;
} AeadDiffCase;

static const AeadDiffCase AES_DIFF_CASES[] = {
    {
        16, 0, 0,
        "",
        "87aab4ffb667c6d1bf1a5fdefc8da078"
    },
    {
        16, 17, 0,
        "",
        "26d1d598833eec84e680468a6612068b"
    },
    {
        16, 0, 17,
        "a777e8f76a745be8acf42820d14f60c8c4",
        "5888e0691119bde9270166f6ab812276"
    },
    {
        16, 0, 1,
        "a7",
        "3d2f9df0ff59827bbee4e814467e61d6"
    },
    {
        16, 1, 1,
        "a7",
        "c507ae43a44d723f1f92497a09317713"
    },
    {
        16, 15, 15,
        "a777e8f76a745be8acf42820d14f60",
        "8f9f8edb678bad1d69c5f1dbc49fae14"
    },
    {
        16, 16, 16,
        "a777e8f76a745be8acf42820d14f60c8",
        "7c6f025ff3d09ae3f6f869a3b56f12d0"
    },
    {
        16, 17, 17,
        "a777e8f76a745be8acf42820d14f60c8c4",
        "3c36dbe61f4f5772dfc8950da1615200"
    },
    {
        16, 63, 63,
        "a777e8f76a745be8acf42820d14f60c8c46342fd5683f730205b7e7c04217b4d8dcc8194ee9fa3741f53e77aeb8f7716c340ead7380688a9d477ae0b0fc4b6",
        "977e3095b669667da8afc6b35b19ad62"
    },
    {
        16, 64, 64,
        "a777e8f76a745be8acf42820d14f60c8c46342fd5683f730205b7e7c04217b4d8dcc8194ee9fa3741f53e77aeb8f7716c340ead7380688a9d477ae0b0fc4b694",
        "92642ccd2ece190644107722c4c8d46b"
    },
    {
        16, 65, 65,
        "a777e8f76a745be8acf42820d14f60c8c46342fd5683f730205b7e7c04217b4d8dcc8194ee9fa3741f53e77aeb8f7716c340ead7380688a9d477ae0b0fc4b6942a",
        "f0a69310346ed8a8a8e532fc8a37ced8"
    },
    {
        16, 1, 257,
        "a777e8f76a745be8acf42820d14f60c8c46342fd5683f730205b7e7c04217b4d8dcc8194ee9fa3741f53e77aeb8f7716c340ead7380688a9d477ae0b0fc4b6942a49664d9b10e75faeaac0540c4f22023f0f27d699e2b7504d9492b8882ae5fbd719003a93b70b5159d3d87fd1a40506d9348f6f92b46caa2577050149601a89161cc56ae7c4d25c92a9bca0db80d4ec9fad8c1e4f29865767dfb10a4dd679a73664b223274729d7a74193fa072dff689b14518bc8b485cd52a8dd199c3c90f3cb6a36bbfc454090d103ff95966b30f13bf0ee17f721cf1ac5a5bd3b9c4f94fbff05b2a62b8dc4b41b277cb7a48e413c7d275fc398856a9aa747f03c96c30948ee",
        "171d35845c49c48ef8e40f85a04cb2fe"
    },
    {
        16, 257, 257,
        "a777e8f76a745be8acf42820d14f60c8c46342fd5683f730205b7e7c04217b4d8dcc8194ee9fa3741f53e77aeb8f7716c340ead7380688a9d477ae0b0fc4b6942a49664d9b10e75faeaac0540c4f22023f0f27d699e2b7504d9492b8882ae5fbd719003a93b70b5159d3d87fd1a40506d9348f6f92b46caa2577050149601a89161cc56ae7c4d25c92a9bca0db80d4ec9fad8c1e4f29865767dfb10a4dd679a73664b223274729d7a74193fa072dff689b14518bc8b485cd52a8dd199c3c90f3cb6a36bbfc454090d103ff95966b30f13bf0ee17f721cf1ac5a5bd3b9c4f94fbff05b2a62b8dc4b41b277cb7a48e413c7d275fc398856a9aa747f03c96c30948ee",
        "9c27fee5dbea15285335bc11c8e19ab0"
    },
    {
        32, 0, 0,
        "",
        "74718584ce759b7d3d2b9c4ca104df27"
    },
    {
        32, 1, 1,
        "86",
        "b2aa62ad5363eaa4e4776d1d75ef442b"
    },
    {
        32, 15, 15,
        "867178702d14040d93be1e3511a67d",
        "25a1732e67e2ee5d4d5df61ddafd0456"
    },
    {
        32, 16, 16,
        "867178702d14040d93be1e3511a67daf",
        "693bb712bec12046c959a87022f815dd"
    },
    {
        32, 17, 17,
        "867178702d14040d93be1e3511a67dafac",
        "72d297c80c64aa7758fbcc9d5988a7ca"
    },
    {
        32, 63, 63,
        "867178702d14040d93be1e3511a67dafac636e8b718e09e97c573be27141c56732d86c4cbc8db3cc13e4792a0a6bc5a4e051e1bd9cb9e17045113b1b89abb4",
        "64cdd23f17ed79508b9419d889b5b72b"
    },
    {
        32, 64, 64,
        "867178702d14040d93be1e3511a67dafac636e8b718e09e97c573be27141c56732d86c4cbc8db3cc13e4792a0a6bc5a4e051e1bd9cb9e17045113b1b89abb470",
        "0a365f294cf912418ded7810cd02c12f"
    },
    {
        32, 65, 65,
        "867178702d14040d93be1e3511a67dafac636e8b718e09e97c573be27141c56732d86c4cbc8db3cc13e4792a0a6bc5a4e051e1bd9cb9e17045113b1b89abb470e0",
        "9ea8019990069570614758c23f1ae041"
    },
    {
        32, 257, 257,
        "867178702d14040d93be1e3511a67dafac636e8b718e09e97c573be27141c56732d86c4cbc8db3cc13e4792a0a6bc5a4e051e1bd9cb9e17045113b1b89abb470e0f4f99e22dd32c0de82009dec44106922fee4ad4fbdec071c9424a1b776a8233d40ed1eb1f049a316bf1825652a0ac6cccb2963e1f187cf6eec08207aeed93472cbb1cb526d6cbba2c1134b7bac0ddf6a4154a5e608937f73e420b1f9a699c872f15dd97f61442f4c2bd8a769e74a0bbde55837c2f4705fd6db598a31110421c13edac9e568c824ebbf14893795b1a2ed22281bbbc8a62ba3361dc4540b75a0813775bc1cfc5cf70d65d1d88e6cdad41c94411d21cbf7c3f88f591747dcf31baa",
        "b4800e30cffdee5ab802568945f4ca41"
    },
};

static void check_diff_case(const AeadDiffCase *vc) {
    uint8_t key[32], iv[12], aad[300], pt[300], ct[300], tag[16], dec[300];
    uint8_t exp_ct[300], exp_tag[16];
    size_t pt_len = vc->pt_len;
    size_t aad_len = vc->aad_len;
    if (vc->key_len == 16) {
        for (size_t i = 0; i < 16; ++i) key[i] = (uint8_t)(i * 7 + 1);
    } else {
        for (size_t i = 0; i < 32; ++i) key[i] = (uint8_t)(i * 11 + 3);
    }
    for (size_t i = 0; i < 12; ++i) iv[i] = (uint8_t)(i * 5 + 0x40);
    for (size_t i = 0; i < aad_len; ++i) aad[i] = (uint8_t)(i * 3 + 5);
    for (size_t i = 0; i < pt_len; ++i) pt[i] = (uint8_t)(i * 13 + 7);

    memset(ct, 0x11, sizeof(ct));
    memset(tag, 0x22, sizeof(tag));
    memset(exp_ct, 0, sizeof(exp_ct));
    if (pt_len > 0) hex2bytes(vc->ct_hex, exp_ct, pt_len);
    hex2bytes(vc->tag_hex, exp_tag, 16);
    assert(aes_gcm_seal(key, vc->key_len, iv, 12, aad, aad_len,
                        pt, pt_len, ct, pt_len, tag, 16) == AesGcmError_Ok);
    if (pt_len > 0) assert(memcmp(ct, exp_ct, pt_len) == 0);
    assert(memcmp(tag, exp_tag, 16) == 0);

    memset(dec, 0xa5, sizeof(dec));
    assert(aes_gcm_open(key, vc->key_len, iv, 12, aad, aad_len,
                        ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_Ok);
    if (pt_len > 0) assert(memcmp(dec, pt, pt_len) == 0);

    /* 1-bit tag tamper must fail closed with untouched plaintext buffer */
    tag[0] ^= 1U;
    memset(dec, 0xa5, sizeof(dec));
    assert(aes_gcm_open(key, vc->key_len, iv, 12, aad, aad_len,
                        ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_AuthFailed);
    for (size_t i = 0; i < pt_len; ++i) assert(dec[i] == 0xa5);
    tag[0] ^= 1U;

    /* 1-bit ciphertext tamper must fail closed */
    if (pt_len > 0) {
        ct[pt_len - 1] ^= 0x40U;
        memset(dec, 0xa5, sizeof(dec));
        assert(aes_gcm_open(key, vc->key_len, iv, 12, aad, aad_len,
                            ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_AuthFailed);
        for (size_t i = 0; i < pt_len; ++i) assert(dec[i] == 0xa5);
        ct[pt_len - 1] ^= 0x40U;
    }

    /* 1-bit AAD tamper must fail closed */
    if (aad_len > 0) {
        aad[aad_len - 1] ^= 0x20U;
        memset(dec, 0xa5, sizeof(dec));
        assert(aes_gcm_open(key, vc->key_len, iv, 12, aad, aad_len,
                            ct, pt_len, tag, 16, dec, pt_len) == AesGcmError_AuthFailed);
        for (size_t i = 0; i < pt_len; ++i) assert(dec[i] == 0xa5);
        aad[aad_len - 1] ^= 0x20U;
    }
}


int main(void) {
    uint8_t dummy[1] = { 0 };

    /* NIST SP 800-38D Test Case 1: AES-128, empty pt/aad */
    check_seal(
        "00000000000000000000000000000000", "000000000000000000000000",
        "", 0, "", 0, "",
        "58e2fccefa7e3061367f1d57a4e7455a");

    /* NIST SP 800-38D Test Case 2: AES-128, 16 zero bytes */
    check_seal(
        "00000000000000000000000000000000", "000000000000000000000000",
        "", 0,
        "00000000000000000000000000000000", 16,
        "0388dace60b6a392f328c2b971b2fe78",
        "ab6e47d42cec13bdf53a67b21257bddf");

    /* NIST SP 800-38D Test Case 3: AES-128, 64 bytes */
    check_seal(
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "", 0,
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b391aafd255", 64,
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4");

    /* NIST SP 800-38D Test Case 4: AES-128, 60-byte pt + 20-byte AAD */
    check_seal(
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2", 20,
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39", 60,
        "42831ec2217774244b7221b784d0d49c"
        "e3aa212f2c02a4e035c17e2329aca12e"
        "21d514b25466931c7d8f6a5aac84aa05"
        "1ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47");

    /* NIST SP 800-38D Test Case 13: AES-256, empty */
    check_seal(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "", 0, "", 0, "",
        "530f8afbc74536b9a963b4f1c4cb738b");

    /* NIST SP 800-38D Test Case 14: AES-256, 16 zero bytes */
    check_seal(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "", 0,
        "00000000000000000000000000000000", 16,
        "cea7403d4d606b6e074ec5d3baf39d18",
        "d0d1c8a799996bf0265b98b5d48ab919");

    /* NIST SP 800-38D Test Case 15: AES-256, 64 bytes */
    check_seal(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "", 0,
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b391aafd255", 64,
        "522dc1f099567d07f47f37a32a84427d"
        "643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838"
        "c5f61e6393ba7a0abcc9f662898015ad",
        "b094dac5d93471bdec1a502270e3cc6c");

    /* NIST SP 800-38D Test Case 16: AES-256, 60-byte pt + 20-byte AAD */
    check_seal(
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2", 20,
        "d9313225f88406e5a55909c5aff5269a"
        "86a7a9531534f7da2e4c303d8a318a72"
        "1c3c0c95956809532fcf0e2449a6b525"
        "b16aedf5aa0de657ba637b39", 60,
        "522dc1f099567d07f47f37a32a84427d"
        "643a8cdcbfe5c0c97598a2bd2555d1aa"
        "8cb08e48590dbb3da7b08b1056828838"
        "c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b");

    /* Non-96-bit nonce (8-byte IV) self-consistent round trip */
    {
        uint8_t key[16], iv[8], aad[5], pt[37], ct[37], tag[16], dec[37];
        for (int i = 0; i < 16; ++i) key[i] = (uint8_t)(i * 7 + 1);
        for (int i = 0; i < 8; ++i) iv[i] = (uint8_t)(0xa0 + i);
        for (int i = 0; i < 5; ++i) aad[i] = (uint8_t)(i + 3);
        for (int i = 0; i < 37; ++i) pt[i] = (uint8_t)(i * 13 + 5);
        assert(aes_gcm_seal(key, 16, iv, 8, aad, 5, pt, 37, ct, 37, tag, 16)
            == AesGcmError_Ok);
        assert(aes_gcm_open(key, 16, iv, 8, aad, 5, ct, 37, tag, 16, dec, 37)
            == AesGcmError_Ok);
        assert(memcmp(dec, pt, 37) == 0);
        /* Nonce tamper rejected */
        iv[0] ^= 1;
        assert(aes_gcm_open(key, 16, iv, 8, aad, 5, ct, 37, tag, 16, dec, 37)
            == AesGcmError_AuthFailed);
    }

    /* API validation */
    uint8_t key[32] = {0}, iv[12] = {0}, tag[16] = {0}, buf[8] = {0};
    assert(aes_gcm_seal(key, 15, iv, 12, dummy, 0, dummy, 0, buf, 0, tag, 16)
        == AesGcmError_InvalidKeyLen);
    assert(aes_gcm_seal(key, 24, iv, 12, dummy, 0, dummy, 0, buf, 0, tag, 16)
        == AesGcmError_InvalidKeyLen);
    assert(aes_gcm_seal(key, 16, iv, 0, dummy, 0, dummy, 0, buf, 0, tag, 16)
        == AesGcmError_InvalidNonceLen);
    assert(aes_gcm_seal(key, 16, iv, 12, dummy, 0, dummy, 0, buf, 0, tag, 15)
        == AesGcmError_InvalidTagLen);
    assert(aes_gcm_seal(key, 16, iv, 12, dummy, 0, dummy, 0, buf, 1, tag, 16)
        == AesGcmError_BufferMismatch);
    uint8_t out2[1] = {0};
    assert(aes_gcm_open(key, 16, iv, 12, dummy, 0, buf, 1, tag, 16, out2, 0)
        == AesGcmError_BufferMismatch);


    /* Issue #177: differential boundary-length vectors (0/1/15/16/17/63/64/65/257B) */
    for (size_t i = 0; i < sizeof(AES_DIFF_CASES) / sizeof(AES_DIFF_CASES[0]); ++i) {
        check_diff_case(&AES_DIFF_CASES[i]);
    }

    /* Issue #177: 8-byte non-96-bit IV differential vector */
    {
        uint8_t key[16], iv[8], aad[17], pt[65], ct[65], tag[16], dec[65];
        uint8_t exp_ct[65], exp_tag[16];
        for (size_t i = 0; i < 16; ++i) key[i] = (uint8_t)(i * 7 + 1);
        for (size_t i = 0; i < 8; ++i) iv[i] = (uint8_t)(i * 9 + 0x21);
        for (size_t i = 0; i < 17; ++i) aad[i] = (uint8_t)(i * 3 + 5);
        for (size_t i = 0; i < 65; ++i) pt[i] = (uint8_t)(i * 13 + 7);
        hex2bytes(
            "2dc5688de767bb701384987ba05b8746d5ccb6a246019960382febfad20deca3d7a3bea4203a9f439ed3d00c22348d34096b75b511ae6d16a195c8455cc2e18a27",
            exp_ct, 65);
        hex2bytes("615b1d7763cc2b1bab219cf3b9e2deba", exp_tag, 16);
        memset(ct, 0x11, sizeof(ct));
        assert(aes_gcm_seal(key, 16, iv, 8, aad, 17, pt, 65, ct, 65, tag, 16)
            == AesGcmError_Ok);
        assert(memcmp(ct, exp_ct, 65) == 0);
        assert(memcmp(tag, exp_tag, 16) == 0);
        memset(dec, 0xa5, sizeof(dec));
        assert(aes_gcm_open(key, 16, iv, 8, aad, 17, ct, 65, tag, 16, dec, 65)
            == AesGcmError_Ok);
        assert(memcmp(dec, pt, 65) == 0);
        iv[7] ^= 0x80U;
        memset(dec, 0xa5, sizeof(dec));
        assert(aes_gcm_open(key, 16, iv, 8, aad, 17, ct, 65, tag, 16, dec, 65)
            == AesGcmError_AuthFailed);
        for (size_t i = 0; i < 65; ++i) assert(dec[i] == 0xa5);
    }

    /* Issue #177: Wycheproof-style full bit-flip tamper matrix, fail-closed */
    {
        uint8_t key[16], iv[12], aad[65], pt[65], ct[65], tag[16], dec[65];
        for (size_t i = 0; i < 16; ++i) key[i] = (uint8_t)(i * 7 + 1);
        for (size_t i = 0; i < 12; ++i) iv[i] = (uint8_t)(i * 5 + 0x40);
        for (size_t i = 0; i < 65; ++i) {
            aad[i] = (uint8_t)(i * 3 + 5);
            pt[i] = (uint8_t)(i * 13 + 7);
        }
        assert(aes_gcm_seal(key, 16, iv, 12, aad, 65, pt, 65, ct, 65, tag, 16)
            == AesGcmError_Ok);
        memset(dec, 0xa5, sizeof(dec));
        assert(aes_gcm_open(key, 16, iv, 12, aad, 65, ct, 65, tag, 16, dec, 65)
            == AesGcmError_Ok);
        for (size_t i = 0; i < 65; ++i) assert(dec[i] == pt[i]);

        for (size_t i = 0; i < 16; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                tag[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(aes_gcm_open(key, 16, iv, 12, aad, 65, ct, 65, tag, 16, dec, 65)
                    == AesGcmError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                tag[i] ^= (uint8_t)(1U << b);
            }
        }
        for (size_t i = 0; i < 12; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                iv[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(aes_gcm_open(key, 16, iv, 12, aad, 65, ct, 65, tag, 16, dec, 65)
                    == AesGcmError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                iv[i] ^= (uint8_t)(1U << b);
            }
        }
        for (size_t i = 0; i < 65; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                aad[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(aes_gcm_open(key, 16, iv, 12, aad, 65, ct, 65, tag, 16, dec, 65)
                    == AesGcmError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                aad[i] ^= (uint8_t)(1U << b);
            }
        }
        for (size_t i = 0; i < 65; ++i) {
            for (unsigned b = 0; b < 8; ++b) {
                ct[i] ^= (uint8_t)(1U << b);
                memset(dec, 0xa5, sizeof(dec));
                assert(aes_gcm_open(key, 16, iv, 12, aad, 65, ct, 65, tag, 16, dec, 65)
                    == AesGcmError_AuthFailed);
                for (size_t k = 0; k < 65; ++k) assert(dec[k] == 0xa5);
                ct[i] ^= (uint8_t)(1U << b);
            }
        }
    }

    /* Issue #177: zero-capacity buffers and AEAD boundary validation */
    {
        uint8_t key[33], iv[12], dummy[1] = { 0 }, one[1] = { 0 };
        uint8_t outz[1] = { 0 };
        uint8_t ztag[17];
        memset(key, 0, sizeof(key));
        memset(iv, 0, sizeof(iv));
        memset(ztag, 0, sizeof(ztag));
        assert(aes_gcm_seal(key, 16, iv, 12, dummy, 0, dummy, 0, outz, 0, ztag, 16)
            == AesGcmError_Ok);
        assert(aes_gcm_open(key, 16, iv, 12, dummy, 0, dummy, 0, ztag, 16, outz, 0)
            == AesGcmError_Ok);
        assert(outz[0] == 0);
        ztag[0] ^= 1U;
        assert(aes_gcm_open(key, 16, iv, 12, dummy, 0, dummy, 0, ztag, 16, outz, 0)
            == AesGcmError_AuthFailed);
        assert(outz[0] == 0);
        ztag[0] ^= 1U;

        assert(aes_gcm_seal(key, 16, iv, 12, dummy, 0, dummy, 0, outz, 1, ztag, 16)
            == AesGcmError_BufferMismatch);
        assert(aes_gcm_seal(key, 16, iv, 12, dummy, 0, one, 1, outz, 0, ztag, 16)
            == AesGcmError_BufferMismatch);
        assert(aes_gcm_open(key, 16, iv, 12, dummy, 0, dummy, 0, ztag, 16, one, 1)
            == AesGcmError_BufferMismatch);
        assert(aes_gcm_open(key, 16, iv, 12, dummy, 0, one, 1, ztag, 16, outz, 0)
            == AesGcmError_BufferMismatch);
        assert(aes_gcm_seal(key, 0, iv, 12, dummy, 0, dummy, 0, outz, 0, ztag, 16)
            == AesGcmError_InvalidKeyLen);
        assert(aes_gcm_seal(key, 33, iv, 12, dummy, 0, dummy, 0, outz, 0, ztag, 16)
            == AesGcmError_InvalidKeyLen);
        assert(aes_gcm_open(key, 0, iv, 12, dummy, 0, dummy, 0, ztag, 16, outz, 0)
            == AesGcmError_InvalidKeyLen);
        assert(aes_gcm_open(key, 33, iv, 12, dummy, 0, dummy, 0, ztag, 16, outz, 0)
            == AesGcmError_InvalidKeyLen);
        assert(aes_gcm_open(key, 16, iv, 0, dummy, 0, dummy, 0, ztag, 16, outz, 0)
            == AesGcmError_InvalidNonceLen);
        assert(aes_gcm_seal(key, 16, iv, 12, dummy, 0, dummy, 0, outz, 0, ztag, 0)
            == AesGcmError_InvalidTagLen);
        assert(aes_gcm_seal(key, 16, iv, 12, dummy, 0, dummy, 0, outz, 0, ztag, 17)
            == AesGcmError_InvalidTagLen);
        assert(aes_gcm_open(key, 16, iv, 12, dummy, 0, dummy, 0, ztag, 15, outz, 0)
            == AesGcmError_InvalidTagLen);
        assert(aes_gcm_open(key, 16, iv, 12, dummy, 0, dummy, 0, ztag, 0, outz, 0)
            == AesGcmError_InvalidTagLen);
    }

    printf("[fmx_aes_gcm] PASS: NIST SP 800-38D vectors (AES-128/256) + "
           "AAD/tag/1-bit tamper + non-96-bit IV");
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
    parser = argparse.ArgumentParser(description="Verify fmx_aes_gcm wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_aes_gcm_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_aes_gcm_{std}"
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
                raise RuntimeError(f"fmx_aes_gcm ({std}) leaked hosted headers/symbols")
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
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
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
                str(work / "fmx_aes_gcm_c99.c"),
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
