#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix Ed25519 (reference/prototype)."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_ed25519.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_ed25519_c99.h"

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

static void check_vector(
    const char *seed_hex, const char *pk_hex,
    const char *msg_hex, size_t msg_len,
    const char *sig_hex) {
    uint8_t seed[32], exp_pk[32], msg[256], exp_sig[64];
    uint8_t pk[32], sig[64];
    hex2bytes(seed_hex, seed, 32);
    hex2bytes(pk_hex, exp_pk, 32);
    hex2bytes(sig_hex, exp_sig, 64);
    if (msg_len > 0) hex2bytes(msg_hex, msg, msg_len);

    assert(ed25519_public_key(seed, 32, pk, 32) == Ed25519Error_Ok);
    assert(memcmp(pk, exp_pk, 32) == 0);

    memset(sig, 0, sizeof(sig));
    assert(ed25519_sign(seed, 32, msg, msg_len, sig, 64) == Ed25519Error_Ok);
    assert(memcmp(sig, exp_sig, 64) == 0);

    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) == Ed25519Error_Ok);

    /* Signature bit tamper */
    sig[0] ^= 1;
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) == Ed25519Error_InvalidSignature);
    sig[0] ^= 1;
    sig[63] ^= 1;
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) != Ed25519Error_Ok);
    sig[63] ^= 1;

    /* Message tamper */
    if (msg_len > 0) {
        msg[msg_len - 1] ^= 1;
        assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) == Ed25519Error_InvalidSignature);
        msg[msg_len - 1] ^= 1;
    }

    /* Public key bit tamper */
    pk[0] ^= 1;
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) != Ed25519Error_Ok);
    pk[0] ^= 1;
}

static void add_l_to_s(uint8_t sig[64]) {
    uint8_t L[32];
    hex2bytes("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010", L, 32);
    uint16_t carry = 0;
    for (int i = 0; i < 32; ++i) {
        uint16_t v = (uint16_t)sig[32 + i] + (uint16_t)L[i] + carry;
        sig[32 + i] = (uint8_t)(v & 0xff);
        carry = (uint16_t)(v >> 8);
    }
    assert(carry == 0);
}

static void check_vector_long(
    const char *seed_hex, const char *pk_hex,
    const char *msg_hex, size_t msg_len,
    const char *sig_hex) {
    static uint8_t msg[1024];
    uint8_t seed[32], exp_pk[32], exp_sig[64], pk[32], sig[64];
    assert(msg_len <= sizeof(msg));
    hex2bytes(seed_hex, seed, 32);
    hex2bytes(pk_hex, exp_pk, 32);
    hex2bytes(sig_hex, exp_sig, 64);
    memset(msg, 0, sizeof(msg));
    if (msg_len > 0) {
        hex2bytes(msg_hex, msg, msg_len);
    }
    memset(pk, 0, sizeof(pk));
    assert(ed25519_public_key(seed, 32, pk, 32) == Ed25519Error_Ok);
    assert(memcmp(pk, exp_pk, 32) == 0);
    memset(sig, 0, sizeof(sig));
    assert(ed25519_sign(seed, 32, msg, msg_len, sig, 64) == Ed25519Error_Ok);
    assert(memcmp(sig, exp_sig, 64) == 0);
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) == Ed25519Error_Ok);

    if (msg_len > 0) {
        msg[msg_len - 1] ^= 1;
        assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64)
            == Ed25519Error_InvalidSignature);
        msg[msg_len - 1] ^= 1;
    }
    sig[0] ^= 1;
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) != Ed25519Error_Ok);
    sig[0] ^= 1;
    sig[63] ^= 1;
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) != Ed25519Error_Ok);
    sig[63] ^= 1;
}

static void check_full_mutations(
    const char *pk_hex, const char *msg_hex,
    size_t msg_len, const char *sig_hex) {
    uint8_t pk[32], msg[256], sig[64];
    assert(msg_len <= sizeof(msg));
    hex2bytes(pk_hex, pk, 32);
    hex2bytes(sig_hex, sig, 64);
    if (msg_len > 0) {
        hex2bytes(msg_hex, msg, msg_len);
    }
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) == Ed25519Error_Ok);

    for (size_t pos = 0; pos < msg_len; ++pos) {
        for (int bit = 0; bit < 8; ++bit) {
            msg[pos] ^= (uint8_t)(1u << bit);
            assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) != Ed25519Error_Ok);
            msg[pos] ^= (uint8_t)(1u << bit);
        }
    }

    size_t focus[4] = {0, 31, 32, 63};
    for (size_t f = 0; f < 4; ++f) {
        size_t pos = focus[f];
        for (int bit = 0; bit < 8; ++bit) {
            sig[pos] ^= (uint8_t)(1u << bit);
            assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) != Ed25519Error_Ok);
            sig[pos] ^= (uint8_t)(1u << bit);
        }
    }
    for (size_t pos = 0; pos < 64; ++pos) {
        sig[pos] ^= 1;
        assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) != Ed25519Error_Ok);
        sig[pos] ^= 1;
    }
    assert(ed25519_verify(pk, 32, msg, msg_len, sig, 64) == Ed25519Error_Ok);
}

static void check_noncanonical_s_values(void) {
    uint8_t seed[32], pk[32], msg[4] = {1, 2, 3, 4}, sig[64], bad[64];
    hex2bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
    assert(ed25519_public_key(seed, 32, pk, 32) == Ed25519Error_Ok);
    assert(ed25519_sign(seed, 32, msg, 4, sig, 64) == Ed25519Error_Ok);
    assert(ed25519_verify(pk, 32, msg, 4, sig, 64) == Ed25519Error_Ok);

    static const char *const bad_s[] = {
        "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        "eed3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    for (size_t i = 0; i < sizeof(bad_s) / sizeof(bad_s[0]); ++i) {
        memcpy(bad, sig, 64);
        hex2bytes(bad_s[i], bad + 32, 32);
        assert(ed25519_verify(pk, 32, msg, 4, bad, 64) == Ed25519Error_NonCanonical);
    }
    memcpy(bad, sig, 64);
    bad[63] = (uint8_t)(bad[63] | 0x80u);
    assert(ed25519_verify(pk, 32, msg, 4, bad, 64) == Ed25519Error_NonCanonical);

    memcpy(bad, sig, 64);
    hex2bytes("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010",
        bad + 32, 32);
    assert(ed25519_verify(pk, 32, msg, 4, bad, 64) == Ed25519Error_InvalidSignature);
}

static void check_special_and_torsion_encodings(void) {
    uint8_t seed[32], pk[32], msg[4] = {1, 2, 3, 4}, sig[64], bad[64];
    hex2bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
    assert(ed25519_public_key(seed, 32, pk, 32) == Ed25519Error_Ok);
    assert(ed25519_sign(seed, 32, msg, 4, sig, 64) == Ed25519Error_Ok);
    assert(ed25519_verify(pk, 32, msg, 4, sig, 64) == Ed25519Error_Ok);

    typedef struct {
        const char *enc;
        Ed25519Error expected;
    } EncCase;
    static const EncCase special_cases[] = {
        {
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            Ed25519Error_NonCanonical,
        },
        {
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            Ed25519Error_NonCanonical,
        },
        {
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            Ed25519Error_NonCanonical,
        },
        {
            "0100000000000000000000000000000000000000000000000000000000000080",
            Ed25519Error_NonCanonical,
        },
        {
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            Ed25519Error_NonCanonical,
        },
        {
            "0200000000000000000000000000000000000000000000000000000000000000",
            Ed25519Error_InvalidSignature,
        },
    };
    for (size_t i = 0; i < sizeof(special_cases) / sizeof(special_cases[0]); ++i) {
        uint8_t enc[32];
        hex2bytes(special_cases[i].enc, enc, 32);
        assert(ed25519_verify(enc, 32, msg, 4, sig, 64) == special_cases[i].expected);
        memcpy(bad, sig, 64);
        memcpy(bad, enc, 32);
        assert(ed25519_verify(pk, 32, msg, 4, bad, 64) == special_cases[i].expected);
    }

    static const char *const torsion[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    };
    for (size_t i = 0; i < sizeof(torsion) / sizeof(torsion[0]); ++i) {
        uint8_t enc[32];
        hex2bytes(torsion[i], enc, 32);
        assert(ed25519_verify(enc, 32, msg, 4, sig, 64) == Ed25519Error_LowOrderPoint);
        memcpy(bad, sig, 64);
        memcpy(bad, enc, 32);
        assert(ed25519_verify(pk, 32, msg, 4, bad, 64) == Ed25519Error_LowOrderPoint);
    }
}

int main(void) {
    /* RFC 8032 §7.1 TEST 1: empty message */
    check_vector(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "", 0,
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    /* RFC 8032 §7.1 TEST 2: 1-byte message 0x72 */
    check_vector(
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72", 1,
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

    /* RFC 8032 §7.1 TEST 3: 2-byte message 0xaf82 */
    check_vector(
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82", 2,
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

    /* RFC 8032 §7.1 TEST SHA(abc): 64-byte message */
    check_vector(
        "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f", 64,
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
        "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704");

    /* S + L malleability must be rejected as NonCanonical */
    uint8_t seed[32], pk[32], sig[64], sig_malleable[64];
    hex2bytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", seed, 32);
    assert(ed25519_public_key(seed, 32, pk, 32) == Ed25519Error_Ok);
    assert(ed25519_sign(seed, 32, seed, 0, sig, 64) == Ed25519Error_Ok);
    memcpy(sig_malleable, sig, 64);
    add_l_to_s(sig_malleable);
    assert(ed25519_verify(pk, 32, seed, 0, sig_malleable, 64)
        == Ed25519Error_NonCanonical);

    /* Non-canonical y >= p in public key and in R */
    uint8_t p_enc[32];
    hex2bytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", p_enc, 32);
    uint8_t sig_r_bad[64];
    memcpy(sig_r_bad, sig, 64);
    memcpy(sig_r_bad, p_enc, 32);
    assert(ed25519_verify(pk, 32, seed, 0, sig_r_bad, 64) == Ed25519Error_NonCanonical);
    uint8_t sig_s_bad[64];
    memcpy(sig_s_bad, sig, 64);
    memcpy(sig_s_bad + 32, p_enc, 32);
    assert(ed25519_verify(pk, 32, seed, 0, sig_s_bad, 64) == Ed25519Error_NonCanonical);

    /* Low-order public keys must be rejected */
    uint8_t low_order[3][32];
    memset(low_order[0], 0, 32);           /* y = 0 (order 4) */
    memset(low_order[1], 0, 32);
    low_order[1][0] = 1;                    /* identity (order 1) */
    hex2bytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        low_order[2], 32);                  /* y = p - 1 (order 2) */
    for (int i = 0; i < 3; ++i) {
        assert(ed25519_verify(low_order[i], 32, seed, 0, sig, 64)
            == Ed25519Error_LowOrderPoint);
    }

    /* Low-order R commitment must be rejected */
    uint8_t sig_r_low[64];
    memcpy(sig_r_low, sig, 64);
    memcpy(sig_r_low, low_order[1], 32);
    assert(ed25519_verify(pk, 32, seed, 0, sig_r_low, 64)
        == Ed25519Error_LowOrderPoint);

    /* Length guards */
    uint8_t shortbuf[31];
    memset(shortbuf, 0, sizeof(shortbuf));
    assert(ed25519_public_key(shortbuf, 31, pk, 32) == Ed25519Error_InvalidKey);
    assert(ed25519_public_key(seed, 32, shortbuf, 31) == Ed25519Error_BufferMismatch);
    assert(ed25519_sign(seed, 32, seed, 0, shortbuf, 31) == Ed25519Error_BufferMismatch);
    assert(ed25519_verify(shortbuf, 31, seed, 0, sig, 64) == Ed25519Error_InvalidSignature);
    assert(ed25519_verify(pk, 32, seed, 0, shortbuf, 31) == Ed25519Error_InvalidSignature);


    /* RFC 8032 TEST 1024 and seeded multi-length differential vectors */
    check_vector_long(
        "f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5",
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e",
        "08b8b2b733424243760fe426a4b54908632110a66c2f6591eabd3345e3e4eb98"
        "fa6e264bf09efe12ee50f8f54e9f77b1e355f6c50544e23fb1433ddf73be84d8"
        "79de7c0046dc4996d9e773f4bc9efe5738829adb26c81b37c93a1b270b20329d"
        "658675fc6ea534e0810a4432826bf58c941efb65d57a338bbd2e26640f89ffbc"
        "1a858efcb8550ee3a5e1998bd177e93a7363c344fe6b199ee5d02e82d522c4fe"
        "ba15452f80288a821a579116ec6dad2b3b310da903401aa62100ab5d1a36553e"
        "06203b33890cc9b832f79ef80560ccb9a39ce767967ed628c6ad573cb116dbef"
        "efd75499da96bd68a8a97b928a8bbc103b6621fcde2beca1231d206be6cd9ec7"
        "aff6f6c94fcd7204ed3455c68c83f4a41da4af2b74ef5c53f1d8ac70bdcb7ed1"
        "85ce81bd84359d44254d95629e9855a94a7c1958d1f8ada5d0532ed8a5aa3fb2"
        "d17ba70eb6248e594e1a2297acbbb39d502f1a8c6eb6f1ce22b3de1a1f40cc24"
        "554119a831a9aad6079cad88425de6bde1a9187ebb6092cf67bf2b13fd65f270"
        "88d78b7e883c8759d2c4f5c65adb7553878ad575f9fad878e80a0c9ba63bcbcc"
        "2732e69485bbc9c90bfbd62481d9089beccf80cfe2df16a2cf65bd92dd597b07"
        "07e0917af48bbb75fed413d238f5555a7a569d80c3414a8d0859dc65a46128ba"
        "b27af87a71314f318c782b23ebfe808b82b0ce26401d2e22f04d83d1255dc51a"
        "ddd3b75a2b1ae0784504df543af8969be3ea7082ff7fc9888c144da2af58429e"
        "c96031dbcad3dad9af0dcbaaaf268cb8fcffead94f3c7ca495e056a9b47acdb7"
        "51fb73e666c6c655ade8297297d07ad1ba5e43f1bca32301651339e22904cc8c"
        "42f58c30c04aafdb038dda0847dd988dcda6f3bfd15c4b4c4525004aa06eeff8"
        "ca61783aacec57fb3d1f92b0fe2fd1a85f6724517b65e614ad6808d6f6ee34df"
        "f7310fdc82aebfd904b01e1dc54b2927094b2db68d6f903b68401adebf5a7e08"
        "d78ff4ef5d63653a65040cf9bfd4aca7984a74d37145986780fc0b16ac451649"
        "de6188a7dbdf191f64b5fc5e2ab47b57f7f7276cd419c17a3ca8e1b939ae49e4"
        "88acba6b965610b5480109c8b17b80e1b7b750dfc7598d5d5011fd2dcc5600a3"
        "2ef5b52a1ecc820e308aa342721aac0943bf6686b64b2579376504ccc493d97e"
        "6aed3fb0f9cd71a43dd497f01f17c0e2cb3797aa2a2f256656168e6c496afc5f"
        "b93246f6b1116398a346f1a641f3b041e989f7914f90cc2c7fff357876e506b5"
        "0d334ba77c225bc307ba537152f3f1610e4eafe595f6d9d90d11faa933a15ef1"
        "369546868a7f3a45a96768d40fd9d03412c091c6315cf4fde7cb68606937380d"
        "b2eaaa707b4c4185c32eddcdd306705e4dc1ffc872eeee475a64dfac86aba41c"
        "0618983f8741c5ef68d3a101e8a3b8cac60c905c15fc910840b94c00a0b9d0",
        1023,
        "0aab4c900501b3e24d7cdf4663326a3a87df5e4843b2cbdb67cbf6e460fec350"
        "aa5371b1508f9f4528ecea23c436d94b5e8fcd4f681e30a6ac00a9704a188a03");
    check_vector_long(
        "4b9f977434b2fed06f0e3859b258c428aa5d9d7ff3d7c96f9fb7c5cf5688e45c",
        "66bf8719bf14816e930394605f70646fe802c03b5ab3361796a02360cc02e76f",
        "6c22fc",
        3,
        "9f1803e0855aa710b19f7b1387c909c4e8355efa3ab677ef76af9fe4eed86bbe"
        "a2af91481426735100659c88238afc78fb755f146da12223cd4344b5d14c0b07");
    check_vector_long(
        "a749dce2ee1205ba5f9ee464dca99f78638dd213fec05046a62d20c3daf99e37",
        "7b0bc18a060fa5a8fac6746435f46da56d0e67fed9f02d76f032299f85d256cc",
        "206154c3785883883cb309d054cea2",
        15,
        "436d03bc4f7d8282389b6640964f617e4aaf92c8787cac8442b64d7fe2660abc"
        "626ae72beef92407ee210e129bb028412c1f03a01393344d046b252562e1e008");
    check_vector_long(
        "e0dae12b047ea3851631559e8a2a49781e821b58c185ae5c3fdf6532a8dba5b8",
        "9155fc0c15cad19385e01d430bf7f36da75c34cf8efd721d3eea8d95b0310f9d",
        "1cba886fa55bec777fd2987218b7b7ea",
        16,
        "020c231f332263b7e50412007977b9b6006ba197bc0f1b3e36070303c866be6f"
        "765f9d81dc57082b5b076664667148670fbce03fffef58f15957a4c282f67500");
    check_vector_long(
        "3f8355442af27b0b7571da40589815e610e0a7c8774e3e67cd9ed4b19d173173",
        "68d9a19a028a33da3c083a6789bb42c8b09a1d11108f86f589703286680d4267",
        "11d55722418928299cc11d86aa71d79bffb5a6972ff0a531c7b53dcea736a9",
        31,
        "ea709242b5ea5697eea62d87b2ec853a01cfaa7d9458f6b574938d988073a3f6"
        "cabacdeb29e1cc5737c691b9757ed62b4605252e72cd7ef8525752d5d164d309");
    check_vector_long(
        "3b69bbbd9e2fce3817d981b339ba328c65ac4f2ed6b501b83cb6557a0999fe1b",
        "7980f2223fe233e63aa08583dc8d8716dc315ddf4a5cdebbaaa569dff01c90e2",
        "6dea9d51644f8f55cc9e44dd13348ca3f297998b90b35d92ed78a1858ae53a0c",
        32,
        "69e9744976283fc52f8f82f6bff22c076f3442c4e365d096d030863e1e81e6ac"
        "4b233ff3a506a290529c821fa84845d2a606ab8a5b82a97ab8c47a619a3d8304");
    check_vector_long(
        "a1c7a052cdff6e73ba2478298e1161b9f3589a15d8b888d904fa3847d7f41fb8",
        "9f8aeb220b830f3df5e50526a20af83ec16e75a78182b1e30151f89076866582",
        "c4be111ab9f46f973e28960118decea7febd03a5b9c4c31d8a37ad68d53eb8c0"
        "36",
        33,
        "71f0f3cd6418f0554113712076639d408a6dc35324c8e84d2d9396ce41a46dd2"
        "860f46f9e3b2ee9112cbac5faabddfe2b2740cebd24969b70ad46e2a2354bc0f");
    check_vector_long(
        "d009df330ac56378175b981cfb81851e4291f3ee00092681b9b578c721026c3b",
        "08a13a0c8dc69307bbe78a603b56a4245206d21bf3be377a537c71569a294609",
        "7d4b3ab14760489e3d14de216c12e6a3a4df45bc5c9c84406009863e0f6a5e0f"
        "7b0ca35a785abf2502b8cda69f5b112d01fbb75b50b4adcf25ba18a5ce32fd",
        63,
        "684b52215e0bc216fb3cb7ed7c7c58e224d7fd3a42213eecd293b624f00dedf9"
        "8b12670563ad354cfa9b00f3d660bf6f7606ac74497e282d0f9de8fb257bb50f");
    check_vector_long(
        "972c861d147c80d825483dc07ad7c901cddd12af9a9c3de2b6baa8e00a45a948",
        "e7f532dba4898896335251dca3067762929e33877634b7349a31fb933f9980f0",
        "eed26af925dcc92611fef7de1d4825f576682a4081b77cf3447332bb7e9c70f7"
        "016637ed79e227d740ac6b899e8cc8c142c3dd0d8077a1e1df96acb6de09c35b",
        64,
        "bbf0bc6291339f2e441c994c356ec0eb1b4bde2c001f929e3a63e429d6d57e98"
        "7186b7520cdb79cbb0e19a378ae8d7a493f6772ecb710ab519444ff9093c5b00");
    check_vector_long(
        "88019118071a81029705e120147763dcc57981fd136d331540268cd3136b277a",
        "1ecd9f2b1d38442861fd5ddca10124de0e34a8ee20e31a48ea6b51679bbac287",
        "d2a6a419263e4b2270557c5db3fb855947b04072470c0922a84eeccb268dfaa4"
        "a75848fe46b657e72cfec09514f3b9ec0f5b4a77a5fb2266a85ba667183fc911"
        "0a",
        65,
        "abf968a7641c3205044dbcd5ce992f183c18d09856c36370827730b4d3fa03d0"
        "0ed963d55a2f3b8dab957690aa1502193478969d6747d1ba39ae2bee6b03c707");
    check_vector_long(
        "36a290259510827972bd9808ad7c49ec72a64081c3502359b480e808c72e4809",
        "7e87f1beff7c30b7df11d61891b7445c08a03ccdd2d93950b48d1513338fd8c2",
        "515c45aa835b21389302315b091e0f9a406a1068bd5d9f86063454353849e255"
        "9906bb78c331d8dd8db957cb9d88618b2e25c410f32e27674668e0b89d238d9b"
        "cac8ef07970e639c54b3aa71efb96668284f07b29dabbfc358355c3a73c8f333"
        "bc9885eb418a9fc3783ea76af2a09211a608a862f943867b05eddcb93f3ebe",
        127,
        "05f14a8c210337b3d902b441565339ed2d8af06390f5a0bb60731442bc184a0e"
        "fa645746d75ea32f0566aed46f82d5002906cfe3f9c0a5bf344be6a708380803");
    check_vector_long(
        "fbfd948ab34eba2bb9190111abf32c5334823b983fae77bbf1d5f269751e77d9",
        "a8995266378070656a3b712b42c19a9c36e9ad222a7c521cfa895dec02475ed0",
        "b93cd145702126cb5872095c9da88f6c56b3bc7b1371f3e140edc8641dd5d66d"
        "45ab9aac0e0f6b2d204720f72660a02c931de419eb2acf188854298c059ceb79"
        "24f3d4d94d2e40ed6c4d645577c410046a218d559b1216d6e9b7037cf3011609"
        "009ed161ed807c8a483edd9e9036aa3e10391ee5de921d08602806c08060103a",
        128,
        "abb2b3d229460b7ea01eeb04b38cf0ef4924276fe95a375f5f8db89be03428f0"
        "6b7a2e38ff5b15b588c049d571de810c85b3c07728ec7177b96bef609203f301");
    check_vector_long(
        "b2a48d34775bbb4203cb1f7591d84196d0adfecf21acdc42f508fe8bd15c0f6e",
        "c7bf71ffbd1dcbe885274110c07e6b58014822997abf418d512b5c87da95183f",
        "570f440fae11e43a7762c14c66edefd9604a525dcefc2ec27d01e26f1e803da8"
        "2e59ba69560e3f23c39136f22fd6d703adbf1c746a6c648d0e4c85aea36cc1b1"
        "56a667bd0b6b30859dc1159875b5e8475bb63a4d34439bc59eff889979ff5148"
        "fbb1ccbe0d21cdfc54eebf2eaa00845cda6558578b89461ca8dec8320660935c"
        "81",
        129,
        "918aa64aa793b0febcffe3de44adfa2481c441ecbdf601cdb1e282aedd10cc6f"
        "d49e8985d585bef0a9843fa0ae4b2244585589f0d369a724808e2130cdb0b40d");
    check_vector_long(
        "d67135400a047bb99e4d51441f26de3e06aecc32c21385dcf4734f39dcca29de",
        "b70430cd8af4e3cd7f158bf0b9598dee1a954b6880414b3b081a9dbf438aab23",
        "0ee1417184930a1cd99744ab826b3497a0b5b40362c7165561cd4fc05a8db2f9"
        "f6a89de44447dcdf88a6354a56bef9abcd49e4021f8a11636f8dac8c57bdf74a"
        "849fa84259063808d7f82cb2fb7a55f6966e2b9ca4764a9fa8afede5b01c0efe"
        "8caa125670d5941d95c84caa3e9576b97e337297d16be66c5b5b78db62ea0388"
        "373772f458ef4549b29b34c47e94f2860891c87b9f8ede490898fd07c05dcdcf"
        "91d2d9a7aef6844afa8abc800e77fbec40a0492c52e27b4a131fd666194d82",
        191,
        "af67e584951081eb2640e84f1718ad8583893c460ae04de505fcac413b4e7933"
        "378ee3c5e0c0360367078a2380455be8a956601c87d98b0ea61a72a8a31e2f0b");
    check_vector_long(
        "0fb8d82339cc4f84131ce2e6505f628d3f282b636a0ff8cc805bcd03546c2377",
        "cd50714580cb756f26d339ef7d6635b82f1f4fd0c7b4c0935d50c080e9945b70",
        "5bed7826dbf272a56dc517000fb3b927920024a3a427e40a560b9104b9d9b2b2"
        "7d33d0662e5f31574f20b4c17a7a0b5e323c9e3903d7c7f7320dff95dc4efb51"
        "dd27cc84749a34fbac204bdd021e20d559401e4c012c6668d7360c569e1c0663"
        "8dfe79b6fc013ba21ecbce4a41e852737ccd09e61218ecc2c58d16ddc28e3924"
        "4e86ac38dbf22850694e7516a4345877ff2a1db5699e339f70c1ee1103ef00cc"
        "ccecb53ce973f0a333bf6545705046e8be21b2ea72b9f1b389b9fa9fbb1c5904"
        "060bd192c505d2c1e78bcc8b741a333e58f6be6a0fafb622bb0d9c3b1eb91b34"
        "f129bea9075057288e25d8ef9ba34738f67e21cfc21801f69642875b2425d0",
        255,
        "404012e960dbf236f5f01253b26085bae2035008f5e0f181365ba80921f42a2f"
        "1951403afb3d38d46ca0a4b2ef4cf501fb88916fcd4571c19624e8f90150090c");
    check_vector_long(
        "a2909e37dea7cb1ac258be11ddc178b67cb99f7b45a2fe5a7847ad17a2a3d124",
        "cd15e422ca6f6459cef88c540e3d795b0056642772517d859c8675dadab87018",
        "bb2900ad7d9772d52ed0156824deffad605cd0a52640b839afde75c9e5f172f8"
        "683453d27c3e21cf2e70b6d9f3c2f849ff210ef9c880b9e884c85ad42bc9383c"
        "2be7f727f9f1a582aacd27b089c9e0d7aa263a0c102b35c44c52e5fe65ca16b2"
        "dbbbc0d00c6be9fbfa8510c2f6d3d66a1c769a4e45e71f70c76028d468e69cb3"
        "2e50e3e7e35e499f7c7d6c4d4ae2b59f9986fb656e04a4dfe60f858636a4e5dd"
        "27d0f33147790b88e57e87336c5c4f4969adf8ff96496137575da8ebefe26c01"
        "6c4186d20307974dc9e5a0dca1135cf517ac2d7d58dd9ae878befc6f1f4a6485"
        "a010ffab9c2c2d4f89692971c07eeed90e9622b4cab23ff05451fbc198b9c730",
        256,
        "3bab37fb3e12078ca97a967c65de5f7b9bec3179923d2f2f6c89a33750d15535"
        "c4c3722b748601f760b347e1f514e18959b7a22bd4c4f53e23ace2e6b9a74904");
    check_vector_long(
        "1dbf497027a2b1571dd034f23206b2bf2ea20d6fb0edeec061cb274ba58ed2d4",
        "1956aa7c489b0e9c2f312a3051786f57784ec887044f23ffab372f64fe1582d8",
        "68a52db4937aba7ccd83e1022c18bfd35b9056a3cd2909b2fb169a1ad999f0fa"
        "b6b16d285ae304b0998a2d4a449e9b803c9fccf9292c17e79ddfdb515b2f0a3f"
        "5b8f220eca795e08fdb889891b8c3207affab342fce0776a2323f9f5c63c503b"
        "193a0241e13367a1ed945714962a0f91c817f94755e7ecf8f10e12519a63f555"
        "fadc50fd49cad934dea1706d5c3aa6eb31a9046b300047028aa2745c74dc3eda"
        "6b3ad3313065e6d598897d63db3045c096dd802750eaf2e2e9bddc2a0a67c8cd"
        "e99d6bf5038a3956291c310aa2ba7917123cc33cf18182ef43ec4a6f50e29132"
        "3646bd2e30f1cbb2ad930e045370747ca123c5ef04b11c17b368250baef56e9b"
        "e7",
        257,
        "0e0d7ff35817ed201e1e59b5913d79acc99db3bfa9d9e0bedd7f9cd67484d070"
        "e3099b290ae40863db0f36678980cf6fa9bf2f55665a4acd79b54f46d0995305");

    /* SHA-512 128-byte padding boundary lengths (48/80/95 -> hash len 112/112/127 mod 128) */
    check_vector_long(
        "ba1338be763da3a4498c061d32704467a2e46c9f1d05fa7ab19ef87bd71adfe2",
        "7b3b00121d0823835402e8f0b820d1e40154d2f78646d99248f9a9154ca2c01c",
        "813775277d8fbc385feb13e47f1565f0742b673fe3e37e82ab9b32967604f635"
        "e0da1aa0b5515fab4a69eedabbb46c3a",
        48,
        "348873a7263498ba853e7edaf90794c7e778fe5916e93a81d536ec944a43428a"
        "c4dd8e985e7a97065278f0ddbbb8661b38a3779f2769429848f0992cf9d65a0d");
    check_vector_long(
        "55be3a9fcd79bf03c3067f3c0812bce1f94f3e57be6e4053777b8c92f8bd39ef",
        "621b8e9c63ca5ff1840c375c3068cd99b9d40e54018251a04b5e59956f28342f",
        "8fa06f6d2b29b807a040913aefac0c29c66cd8b20ce518e3d63b5de2b833c9fd"
        "6f97535ac3d31a802090aa699b678d4afaa5c0475d56fa36a9d36262f352c2a3"
        "f21f0a9518138347d0c93fdf4992d5e4",
        80,
        "cc695f81d7644766012018b6ac1a5086b90e0eaf3803ee4e1976affa72a0c5bb"
        "a0634788331b401954212372920afee0ac332b0ac63dddd93c42f86a965bde05");
    check_vector_long(
        "ad23a7f484507e7bb0d7d3823f408087a8aedbb2d72182f9e5b5e59d5ac27ca6",
        "418bb28e4d5e1e14bc37fa1395ad5a0370876506d4e0a222648879e456882d0b",
        "5d6adc7faed1340385016ebaa52fa0c8bbadc2e92d920962ee8cfc20595d4ea0"
        "9838f4a8942f5c16d7087afd4992f069f3c4555215f65f201176b56e847517d5"
        "23ec45a84fb22b1bc38b7844369083656da7502b04ab59cf194d4197acad84",
        95,
        "4dfe9185c9b4f70b7cb4c7a31949459121e76054e795f50905d744fd1a17e85e"
        "831a55d5985ea7b0bad3f67924c9234801c630fe2f8310bfc74713ac8843bd06");

    /* Exhaustive single-bit mutation rejection on RFC 8032 TEST 2 */
    check_full_mutations(
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        1,
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

    /* Non-canonical S rejection (L, L+1, 2^255-1, 2^255, 2^256-1, top bit) */
    check_noncanonical_s_values();

    /* Non-canonical / off-curve encodings and full torsion subgroup */
    check_special_and_torsion_encodings();

    printf("[fmx_ed25519] PASS: RFC 8032 vectors (4) + S+L malleability + "
           "non-canonical + low-order rejection");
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
    parser = argparse.ArgumentParser(description="Verify fmx_ed25519 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_ed25519_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_ed25519_{std}"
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
                raise RuntimeError(f"fmx_ed25519 ({std}) leaked hosted headers/symbols")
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
                str(work / "fmx_ed25519_c99.c"),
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
