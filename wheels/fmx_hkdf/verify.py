#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix HKDF-SHA256."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_hkdf.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_hkdf_c99.h"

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

static void check_case(
    const uint8_t *ikm, size_t ikm_len,
    const uint8_t *salt, size_t salt_len,
    const uint8_t *info, size_t info_len,
    const char *prk_hex, const char *okm_hex, size_t okm_len) {
    uint8_t prk[32];
    uint8_t okm[256];
    uint8_t expected_prk[32];
    uint8_t expected_okm[256];
    assert(hkdf_extract(salt, salt_len, ikm, ikm_len, prk, 32) == HkdfError_Ok);
    hex2bytes(prk_hex, expected_prk, 32);
    assert(memcmp(prk, expected_prk, 32) == 0);
    assert(okm_len <= sizeof(okm));
    assert(hkdf_expand(prk, 32, info, info_len, okm, okm_len) == HkdfError_Ok);
    hex2bytes(okm_hex, expected_okm, okm_len);
    assert(memcmp(okm, expected_okm, okm_len) == 0);
    memset(okm, 0, sizeof(okm));
    assert(hkdf_sha256(salt, salt_len, ikm, ikm_len, info, info_len, okm, okm_len)
        == HkdfError_Ok);
    assert(memcmp(okm, expected_okm, okm_len) == 0);
}

int main(void) {
    /* RFC 5869 A.1 Test Case 1 (SHA-256) */
    uint8_t ikm1[22];
    memset(ikm1, 0x0b, sizeof(ikm1));
    uint8_t salt1[13];
    for (int i = 0; i < 13; ++i) salt1[i] = (uint8_t)i;
    uint8_t info1[10];
    for (int i = 0; i < 10; ++i) info1[i] = (uint8_t)(0xf0 + i);
    check_case(
        ikm1, sizeof(ikm1), salt1, sizeof(salt1), info1, sizeof(info1),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865", 42);

    /* RFC 5869 A.2 Test Case 2 (SHA-256, long inputs/outputs) */
    uint8_t ikm2[80], salt2[80], info2[80];
    for (int i = 0; i < 80; ++i) {
        ikm2[i] = (uint8_t)i;
        salt2[i] = (uint8_t)(0x60 + i);
        info2[i] = (uint8_t)(0xb0 + i);
    }
    check_case(
        ikm2, sizeof(ikm2), salt2, sizeof(salt2), info2, sizeof(info2),
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87", 82);

    /* RFC 5869 A.3 Test Case 3 (SHA-256, empty salt and info) */
    check_case(
        ikm1, sizeof(ikm1), NULL, 0, NULL, 0,
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        "9d201395faa4b61a96c8", 42);

    /* Test Case 4-7 input patterns under the SHA-256 instantiation */
    uint8_t ikm4[11];
    memset(ikm4, 0x0b, sizeof(ikm4));
    check_case(
        ikm4, sizeof(ikm4), salt1, sizeof(salt1), info1, sizeof(info1),
        "8265f69d7ff7e5013793015ca0ef920cb1682199c8bc3a00da0cab47b7b00fdf",
        "58dce10d5801cdfda831726bfebcb743d14a7ee83aa057a93d59b0a1317ff09d"
        "105ccecf535692b14dd5", 42);
    check_case(
        ikm2, sizeof(ikm2), salt2, sizeof(salt2), info2, sizeof(info2),
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87", 82);
    check_case(
        ikm2, sizeof(ikm2), salt2, sizeof(salt2), info2, sizeof(info2),
        "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
        "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
        "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
        "cc30c58179ec3e87c14c01d5c1f3434f1d87", 42);
    uint8_t ikm7[22];
    memset(ikm7, 0x0c, sizeof(ikm7));
    check_case(
        ikm7, sizeof(ikm7), NULL, 0, NULL, 0,
        "aa841e1f3574f32d13fba8005fcd9b8d776782a5dfa1923892fd8b635d3a89df",
        "596899179ab1bc00a7c03786ff43ee535004be2bb9be68bc1406636f54bd338a"
        "66a237ba2acbcee3c9a7", 42);

    /* Error paths and boundaries */
    uint8_t prk_bad[31];
    assert(hkdf_extract(salt1, sizeof(salt1), ikm1, sizeof(ikm1), prk_bad, 31)
        == HkdfError_InvalidLength);
    uint8_t prk_len_buf[64];
    memset(prk_len_buf, 0, sizeof(prk_len_buf));
    static const size_t bad_prk_lens[] = { 0u, 31u, 33u, 64u };
    uint8_t okm_bad_out[1] = {0};
    for (size_t bi = 0; bi < sizeof(bad_prk_lens) / sizeof(bad_prk_lens[0]); bi++) {
        assert(hkdf_extract(salt1, sizeof(salt1), ikm1, sizeof(ikm1),
            prk_len_buf, bad_prk_lens[bi]) == HkdfError_InvalidLength);
        assert(hkdf_expand(prk_len_buf, bad_prk_lens[bi], info1, sizeof(info1),
            okm_bad_out, 1) == HkdfError_InvalidLength);
    }
    uint8_t prk[32];
    assert(hkdf_extract(salt1, sizeof(salt1), ikm1, sizeof(ikm1), prk, 32)
        == HkdfError_Ok);
    uint8_t out_tiny[1];
    assert(hkdf_expand(prk_bad, 31, info1, sizeof(info1), out_tiny, 1)
        == HkdfError_InvalidLength);
    static uint8_t huge[8161];
    assert(hkdf_expand(prk, 32, info1, sizeof(info1), huge, 8161)
        == HkdfError_OutputTooLong);
    assert(hkdf_expand(prk, 32, info1, sizeof(info1), huge, 8160)
        == HkdfError_Ok);
    assert(hkdf_expand(prk, 32, info1, sizeof(info1), huge, 0)
        == HkdfError_Ok);

    /* Aliasing contract: multi-block output overlapped with prk is not polluted */
    {
        uint8_t okm_ref[64];
        assert(hkdf_expand(prk, 32, info1, sizeof(info1), okm_ref, 64) == HkdfError_Ok);
        uint8_t alias_same[64];
        memset(alias_same, 0, sizeof(alias_same));
        memcpy(alias_same, prk, 32);
        const uint8_t * volatile prk_alias = alias_same;
        assert(hkdf_expand(prk_alias, 32, info1, sizeof(info1), alias_same, 64)
            == HkdfError_Ok);
        assert(memcmp(alias_same, okm_ref, 64) == 0);
        uint8_t okm_part_ref[60];
        assert(hkdf_expand(prk, 32, info1, sizeof(info1), okm_part_ref, 60)
            == HkdfError_Ok);
        uint8_t overlap[64];
        memset(overlap, 0, sizeof(overlap));
        memcpy(overlap, prk, 32);
        assert(hkdf_expand(overlap, 32, info1, sizeof(info1), overlap + 4, 60)
            == HkdfError_Ok);
        assert(memcmp(overlap + 4, okm_part_ref, 60) == 0);
    }

    /* Tamper sensitivity: one flipped PRK bit changes full OKM */
    uint8_t prk_t[32];
    memcpy(prk_t, prk, 32);
    prk_t[0] ^= 1;
    uint8_t okm_a[42], okm_b[42];
    assert(hkdf_expand(prk, 32, info1, sizeof(info1), okm_a, 42) == HkdfError_Ok);
    assert(hkdf_expand(prk_t, 32, info1, sizeof(info1), okm_b, 42) == HkdfError_Ok);
    assert(memcmp(okm_a, okm_b, 42) != 0);

    /* Differential vectors vs Python hmac/hashlib HKDF-SHA256 (RFC 5869):
       boundary lengths 0/1/55/56/63/64/65/128/1024 for IKM/salt/info and OKM L. */
    {
        static const size_t kdf_ikm_lens[] = {
            0u, 1u, 55u, 56u, 63u, 64u, 65u, 128u, 1024u, 22u, 22u, 22u, 22u, 22u, 22u, 22u,
            22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u, 22u,
            22u, 22u, 22u, 22u,
        };
        static const size_t kdf_salt_lens[] = {
            13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 0u, 1u, 55u, 56u, 63u, 64u, 65u, 128u,
            1024u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u, 13u,
            13u, 13u, 13u,
        };
        static const size_t kdf_info_lens[] = {
            10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u, 10u,
            10u, 10u, 0u, 1u, 55u, 56u, 63u, 64u, 65u, 128u, 1024u, 10u, 10u, 10u, 10u, 10u,
            10u, 10u, 10u, 10u,
        };
        static const size_t kdf_okm_lens[] = {
            42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u,
            42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 42u, 0u, 1u, 31u, 32u, 33u, 42u,
            64u, 82u, 136u,
        };
        static const char *const kdf_prk_hex[] = {
            "46fdae90f502e916e0d24e72ecf86b21ea6baaa269b655e3019107f4d1d4a5d3",
            "39839be718bb1b04707b8d7ea559a06d2fa752114792f522b451dbaf57f552df",
            "d216b584777896b0232e1d7cfef3d02db4eb73b4f1fec3ea7f8cc58d1a5bd212",
            "e3d6df0508545caeae668e457f85453ce979baef5f6bcb3c5eb8efeae89b42b9",
            "3b704b0b8abcc7b038c01ee33868108fdf83dbeb02a44a854e5c55746f32fa17",
            "d9b4b421181df224520f7fe78ec47a94f6859e48f6813f4e1b756b991fb5640d",
            "b118d4071b3bb8ec7e74a2663893f81827641a2c6b69b6ad49f68e7111bdaf6d",
            "14b0940f212f3c3edb2e59784aa1670f77d3f367729402cef11a3310399d0cc6",
            "745dd185747d7efb8df2fefec7ad8fabecc59d41b1830f190911832afa5b5b9b",
            "f3206ad9cba191deadd8f80bb13281a682281875085728381a55699315b520f9",
            "bb6f861abc4742d15761926366987b572f79ff9bc60f1fb9cd9e419867bdc308",
            "7a0811dbfcae90e7cf4af055f7df6a7557d3dea7788a2af69062c51c9fdd4924",
            "912d114e631fd03323a832024c38577634ea67cc6ea781e640f93c9766b074bd",
            "7a753f14e6158e9df2e71203781ca8de8ee6b76b5717b0a2d769336fb91a691b",
            "3f431c56752e417e3a56017c02c8bb5632410a458e3798967868995808d9c8ed",
            "6718f1d6ede8b6d2835924fb96f897303701e2b8c15e230497e01e18f976d899",
            "a8dcae52e17510c2588899ba7fa4200045f0ac925bf62b1029f0654602cf638a",
            "bf1db093fc9e05cc52b1dd5bdc7c60c2a249a450144d7aeffc46885f689531f0",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
            "7543e84c723fc9092f5d6a8271dfce0064f865708c957d19e515a756764bf09f",
        };
        static const char *const kdf_okm_hex[] = {
            "ef3380c54ac4dd29f05504334743ea02632acedb1546ddc9ad7db21020349d54"
            "f8eeb890bc21c2135346",
            "3c79bb00bca401b7d1b559d7e5ad83e0c608225769f4ab12a71896bd61293a65"
            "1ef7bcbbf5ea2edcc3ba",
            "cf38dcbf71459e14dd4847fe144ada2492f5a52ac25316e55270aca24677bb57"
            "eb57ff071c7347934a5e",
            "d244eddf61b0c926a17c2d9b0865f3439a815372fe74484d932921a54d152d20"
            "117108b71642cd399a07",
            "ce08e8746cce995d69b8ec82cbbd2f249980e527bbbbc641d35a9bce0e84773e"
            "956b58da15a006cd2a50",
            "00f7d473f9c61057ac800c7876b5026458e64a2568cd3e67fb4fba5e2cdb3f4b"
            "1cfe55c42a4044db0148",
            "aa6080d41969d7284db5a6b62e5311ff3d3dae784f8cb870826e65ed97e14b1e"
            "70df37c236d131970e9a",
            "cc2ba2b9c814f6aa0763934fdf1fba0e66eae69e0835f408245768a449825471"
            "c25fc2025d9409a5b575",
            "8211db9af1e383fa6b0ae8aa2bf9965f430672c585ee768dbcf6e41274799cce"
            "e90bd48c93b8e3b2fb90",
            "bcd13d39db7d5583360e2789bec6c49c34e198a77132dfdb0f3c8748b05176e0"
            "5d0c7ce1d0639b002c45",
            "bc05af967d3487420deeae4d231820435448b3f62d4174be28797d9fa371291b"
            "3d6e048257fccd771be5",
            "232459fe1b4640534b6f08f5ae0a33e07b42964eff88d8248e54a7e65be1e453"
            "62dd34e5b7d01e6cff4b",
            "ae5bd4b130f317f6fb0b61ea789dc950ea685c3d79fff3e66f26a46d82150845"
            "5da826dc0aafd25ecc4e",
            "6ce02c8122acec98641b62679663bf2ed421ecaa8bff7249b293568d3a32c991"
            "6dbb2a9da64990f60929",
            "44153069306f43aece250551ed5520a713a6d2bf1ee72fb972bdc8672aa99499"
            "100137706c91698e4892",
            "fd24718576333eb9413168314b2a35c58694f991e510b89d53376bcae101eae5"
            "b8e5c1ff08cc9135a5e4",
            "ed7ef8d517bd4fcc589c85dd10d37939f48432ca61099059a0b88dc1ff34da5f"
            "1cbcf8553084ca529e58",
            "ce749e50c9ffd265957beb2874e6ce5f7eadcf0b7c1a0164e7133fc5d7cab61d"
            "e2c84f64f88a007c689e",
            "5bc98d750c6606ad2784745a80c055707c7048bb98f76d783a7162309d0d54c6"
            "355e3b42b13f64971ab1",
            "8588b753c550d1320cf9449fd3e781baacbb64397837895c98512737fe216ccf"
            "6c1eb903f4858eb9546c",
            "eca201e96b1d51ae78ebc9d6bf4a91eb53999f0066e92312aa08166a990f7797"
            "1743a5fbde72540ce877",
            "8c43198cd0a4024020c0c3ccf28365a3e9d9aa52176a1ac530161b162b787cc8"
            "fd3fa4f9108c0178658e",
            "ce0bdf61c7e5cc738befc16945b9e5f5a9b42a0fa9ef20b6ff493b04181abe6b"
            "16a50f0c2e374720cbde",
            "4cce7d48896fb5c62c5ecfbcde2c1cd840a1bdd679762357c44bb73e7c307721"
            "8be834a685ac52c71543",
            "e95aacfb890dfcd7a29c9ebabba27acda10dcb2bd0c7fcd97bdda20a20d80d26"
            "7a226a991c82c50b0cd7",
            "0661944ddd92137f5f5eb767cfa7d96824af0499bbff204bea195de3980d9be7"
            "81ce4f9b2d6bdc72b19c",
            "950785ec969aa630af5628646b4d040712e06a30e10af31849f62cfaf04d92fd"
            "f7248f786ea8f7ca310a",
            "",
            "29",
            "299dfedee4b61c584ad40d71fd46ad1d3f24e5d49017f48ada3107ab22f361",
            "299dfedee4b61c584ad40d71fd46ad1d3f24e5d49017f48ada3107ab22f36177",
            "299dfedee4b61c584ad40d71fd46ad1d3f24e5d49017f48ada3107ab22f36177"
            "bd",
            "299dfedee4b61c584ad40d71fd46ad1d3f24e5d49017f48ada3107ab22f36177"
            "bd29b2eb920c16688440",
            "299dfedee4b61c584ad40d71fd46ad1d3f24e5d49017f48ada3107ab22f36177"
            "bd29b2eb920c1668844005a14200f743ef7c6dca51b57eeab3c83d52b0420fb1",
            "299dfedee4b61c584ad40d71fd46ad1d3f24e5d49017f48ada3107ab22f36177"
            "bd29b2eb920c1668844005a14200f743ef7c6dca51b57eeab3c83d52b0420fb1"
            "1c03b1c8456f01c90881ed9aa73f44bf356f",
            "299dfedee4b61c584ad40d71fd46ad1d3f24e5d49017f48ada3107ab22f36177"
            "bd29b2eb920c1668844005a14200f743ef7c6dca51b57eeab3c83d52b0420fb1"
            "1c03b1c8456f01c90881ed9aa73f44bf356f0989bee4faac2baa7f42b6dcfc89"
            "5cf002d5c398695a472201000aa6d240e5c20eeeeae8ff4e361c84220cb0a455"
            "d23f71db5b8b54c3",
        };
        uint8_t *ikm_buf = (uint8_t *)malloc(1024);
        uint8_t *salt_buf = (uint8_t *)malloc(1024);
        uint8_t *info_buf = (uint8_t *)malloc(1024);
        assert(ikm_buf != nullptr && salt_buf != nullptr && info_buf != nullptr);
        for (size_t i = 0; i < 1024; i++) {
            ikm_buf[i] = (uint8_t)(i % 251);
            salt_buf[i] = (uint8_t)((i * 7 + 1) % 256);
            info_buf[i] = (uint8_t)((i * 13 + 5) % 256);
        }
        for (size_t ci = 0; ci < sizeof(kdf_ikm_lens) / sizeof(kdf_ikm_lens[0]); ci++) {
            check_case(
                ikm_buf, kdf_ikm_lens[ci],
                kdf_salt_lens[ci] == 0 ? NULL : salt_buf, kdf_salt_lens[ci],
                kdf_info_lens[ci] == 0 ? NULL : info_buf, kdf_info_lens[ci],
                kdf_prk_hex[ci], kdf_okm_hex[ci], kdf_okm_lens[ci]);
        }
        free(info_buf);
        free(salt_buf);
        free(ikm_buf);
    }

    /* Oversized L rejection on the one-shot helper (RFC 5869 max 255*32 = 8160) */
    assert(hkdf_sha256(salt1, sizeof(salt1), ikm1, sizeof(ikm1),
        info1, sizeof(info1), huge, 8161) == HkdfError_OutputTooLong);
    assert(hkdf_sha256(salt1, sizeof(salt1), ikm1, sizeof(ikm1),
        info1, sizeof(info1), huge, 8160) == HkdfError_Ok);

    printf("[fmx_hkdf] PASS: RFC 5869 SHA-256 cases 1-7 + length gates + extend boundary");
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
    parser = argparse.ArgumentParser(description="Verify fmx_hkdf wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_hkdf_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_hkdf_{std}"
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
                raise RuntimeError(f"fmx_hkdf ({std}) leaked hosted headers/symbols")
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
                str(work / "fmx_hkdf_c99.c"),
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
