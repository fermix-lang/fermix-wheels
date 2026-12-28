#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix BLAKE3 hash / keyed / derive-key / XOF."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_blake3.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

VECTORS = {
    0: (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d",
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26b18171a2f22a4b94822c701f107153dba24918c4bae4d2945c20ece13387627d3b73cbf97b797d5e59948c7ef788f54372df45e45e4293c7dc18c1d41144a9758be58960856be1eabbe22c2653190de560ca3b2ac4aa692a9210694254c371e851bc8f",
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d905630c8be290dfcf3e6842f13bddd573c098c3f17361f1f206b8cad9d088aa4a3f746752c6b0ce6a83b0da81d59649257cdf8eb3e9f7d4998e41021fac119deefb896224ac99f860011f73609e6e0e4540f93b273e56547dfd3aa1a035ba6689d89a0",
    ),
    1: (
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b358ad4d79f97b47c3d5e79f179df87a3b9776ef8325f8329886ba42f07fb138bb502f4081cbcec3195c5871e6c23e2cc97d3c69a613eba131e5f1351f3f1da786545e5",
        "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b6568c0490609413006fbd428eb3fd14e7756d90f73a4725fad147f7bf70fd61c4e0cf7074885e92b0e3f125978b4154986d4fb202a3f331a3fb6cf349a3a70e49990f98fe4289761c8602c4e6ab1138d31d3b62218078b2f3ba9a88e1d08d0dd4cea11",
        "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c5827b91bf889b6b97c5477f535361caefca0b5d8c4746441c57617111933158950670f9aa8a05d791daae10ac683cbef8faf897c84e6114a59d2173c3f417023a35d6983f2c7dfa57e7fc559ad751dbfb9ffab39c2ef8c4aafebc9ae973a64f0c76551",
    ),
    3: (
        "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f",
        "39e67b76b5a007d4921969779fe666da67b5213b096084ab674742f0d5ec62b9",
        "440aba35cb006b61fc17c0529255de438efc06a8c9ebf3f2ddac3b5a86705797",
    ),
    64: (
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6",
        "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e",
    ),
    1024: (
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4",
        "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706",
    ),
    1025: (
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444f4c4a22b4b399155358a994e52bf255de60035742ec71bd08ac275a1b51cc6bfe332b0ef84b409108cda080e6269ed4b3e2c3f7d722aa4cdc98d16deb554e5627be8f955c98e1d5f9565a9194cad0c4285f93700062d9595adb992ae68ff12800ab67a",
        "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69362396b77fdc0d2634a552970843722066c3c15902ae5097e00ff53f1e116f1cd5352720113a837ab2452cafbde4d54085d9cf5d21ca613071551b25d52e69d6c81123872b6f19cd3bc1333edf0c52b94de23ba772cf82636cff4542540a7738d5b930",
        "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb5d31013a167509e9066273ab6e2123bc835b408b067d88f96addb550d96b6852dad38e320b9d940f86db74d398c770f462118b35d2724efa13da97194491d96dd37c3c09cbef665953f2ee85ec83d88b88d11547a6f911c8217cca46defa2751e7f3ad",
    ),
    2048: (
        "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1",
        "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23",
    ),
    4096: (
        "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969",
        "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0",
        "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9",
    ),
}

BOUNDARY_VECTORS = {
    0: (
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262e00f03e7b69af26b7faaf09fcd333050338ddfe085b8cc869ca98b206c08243a26f5487789e8f660afe6c99ef9e0c52b92e7393024a80459cf91f476f9ffdbda7001c22e159b402631f277ca96f2defdf1078282314e763699a31c5363165421cce14d",
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26b18171a2f22a4b94822c701f107153dba24918c4bae4d2945c20ece13387627d3b73cbf97b797d5e59948c7ef788f54372df45e45e4293c7dc18c1d41144a9758be58960856be1eabbe22c2653190de560ca3b2ac4aa692a9210694254c371e851bc8f",
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d905630c8be290dfcf3e6842f13bddd573c098c3f17361f1f206b8cad9d088aa4a3f746752c6b0ce6a83b0da81d59649257cdf8eb3e9f7d4998e41021fac119deefb896224ac99f860011f73609e6e0e4540f93b273e56547dfd3aa1a035ba6689d89a0",
    ),
    1: (
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213c3a6cb8bf623e20cdb535f8d1a5ffb86342d9c0b64aca3bce1d31f60adfa137b358ad4d79f97b47c3d5e79f179df87a3b9776ef8325f8329886ba42f07fb138bb502f4081cbcec3195c5871e6c23e2cc97d3c69a613eba131e5f1351f3f1da786545e5",
        "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b6568c0490609413006fbd428eb3fd14e7756d90f73a4725fad147f7bf70fd61c4e0cf7074885e92b0e3f125978b4154986d4fb202a3f331a3fb6cf349a3a70e49990f98fe4289761c8602c4e6ab1138d31d3b62218078b2f3ba9a88e1d08d0dd4cea11",
        "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c5827b91bf889b6b97c5477f535361caefca0b5d8c4746441c57617111933158950670f9aa8a05d791daae10ac683cbef8faf897c84e6114a59d2173c3f417023a35d6983f2c7dfa57e7fc559ad751dbfb9ffab39c2ef8c4aafebc9ae973a64f0c76551",
    ),
    55: (
        "d04ec5f6f5e7daf5ced7a1671fbe912580a56576c8bf6a2ed4b80e35548f9c13886cd64c52b01ebe9feb7568c6120da6b4075b35ac2597d5287493bd86e49b7731e771158c92e82331a4c9a80daf0e970924c87dfafd1db77aaa62c19c6e85fd593bd303c087a4a6023f2485f35bf9cbc39e3877391d12d38ba25d020cc3f83c664e30",
        "c156a5cc1d396ade9e96b954f49c37e050cd67ae4b6aa62a841e5b957951d7bbd24ca85244f90c87c3dc17651ac98549155f74f2af9a00c5faa7143a2d6a40d78e9a7c449dc25fd472dbb8a72e9d77ad5b9fb02bb2ff7976a55bcb0c5d8e3006b7672091d7c41258c536a6f06fbb06cccad4061e8438e2d7809a5e8470033fac48125b",
        "a5aa0f6c4f830fd530b27477f52f623dc9b8892ec61dfd50dae5b32e071d83a74f5c94185fe21aeecac05b8eb98ca24ffa5506be6d402481aded2d902952baf4daed5c478d06a7a7d95afbcafdd0947f85761d42984e92eb228c5e49ef0618c0c5a1df63e50b73429444d6c38ce0978ee77be78547e9ac533490513e34d644fc5769b9",
    ),
    56: (
        "60f238116f2936698a88cda03d8df79d7431249373b048ee7a063849fe6e9742658245489cbb5431a8fbd0f6f97f0c7ec6bb6dfdbf5d6a86d44a8bc297db22941068d29039e6a323f256fc967ba0473abb9c48fee5c82a036be4f8f9594514d22f1390b2fe1b8123a2ef94b0322e66b5180393026e54650f7928e4e40bfea42e3cc1c0",
        "e61180b8268ae5abd3de8df59c37cb6afff52417f644eab37f785ff687c49957766e2051bb1eae3557bc13b789d73babdb842d82b6729c9677ebeb88c2dec88e2b079f5d6a93b301f9215ec4719476c5e83fe38afc4b42207c22ff5e82ce59ad14a5f267a61b2fb6d9bc99b2991dc929d919187c4fb88d2763bf793ba3dfe6e11caa6b",
        "e4e1b0446425143765c5322fffef9a7b9ab8a9cef54b7113f63cae47d9add111d5a570bfd3288ea9ade002f13a23584426aed854f352af77d590481f19d5bc36eff11afc7ac61aae8152ac145b1c2b7f6cc92f645428b25c026320a5eedd04a874f4311b6da5835ee13f916720b9a3d94098eb9c5c505d5df824b628ea6cf132705ba0",
    ),
    63: (
        "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b1197012b1e7d9af4d7cb7bdd1f3bb49a90a9b5dec3ea2bbc6eaebce77f4e470cbf4687093b5352f04e4a4570fba233164e6acc36900e35d185886a827f7ea9bdc1e5c3ce88b095a200e62c10c043b3e9bc6cb9b6ac4dfa51794b02ace9f98779040755",
        "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37aea05a63d74a840aecd514f654f080e51ac50fd617d22610d91780fe6b07a26b0847abb38291058c97474ef6ddd190d30fc318185c09ca1589d2024f0a6f16d45f11678377483fa5c005b2a107cb9943e5da634e7046855eaa888663de55d6471371d55d",
        "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3b89e8ff572d3da4f4022199b9563b9d70ebb616efff0763e9abec71b550f1371e233319c4c4e74da936ba8e5bbb29a598e007a0bbfa929c99738ca2cc098d59134d11ff300c39f82e2fce9f7f0fa266459503f64ab9913befc65fddc474f6dc1c67669",
    ),
    64: (
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98fc9cc56cb831ffe33ea8e7e1d1df09b26efd2767670066aa82d023b1dfe8ab1b2b7fbb5b97592d46ffe3e05a6a9b592e2949c74160e4674301bc3f97e04903f8c6cf95b863174c33228924cdef7ae47559b10b294acd660666c4538833582b43f82d74",
        "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e68244c26010afc3f762615bbac552a1ca909e67c83e2fd5478cf46b9e811efccc93f77a21b17a152ebaca1695733fdb086e23cd0eb48c41c034d52523fc21236e5d8c9255306e48d52ba40b4dac24256460d56573d1312319afcf3ed39d72d0bfc69acb",
        "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e9b9493a9befebe0bf0c9509fb3105cfa0e262cde141aa8e3f2c2f77890bb64a4cca96922a21ead111f6338ad5244f2c15c44cb595443ac2ac294231e31be4a4307d0a91e874d36fc9852aeb1265c09b6e0cda7c37ef686fbbcab97e8ff66718be048bb",
    ),
    65: (
        "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee0e16e0a4749d6811dd1d6d1265c29729b1b75a9ac346cf93f0e1d7296dfcfd4313b3a227faaaaf7757cc95b4e87a49be3b8a270a12020233509b1c3632b3485eef309d0abc4a4a696c9decc6e90454b53b000f456a3f10079072baaf7a981653221f2c",
        "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72d5e795f46a596b02d3d4bfb43abad1e5d19211152722ec1f20fef2cd413e3c22f2fc5da3d73041275be6ede3517b3b9f0fc67ade5956a672b8b75d96cb43294b9041497de92637ed3f2439225e683910cb3ae923374449ca788fb0f9bea92731bc26ad",
        "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a82b02e8bd36d8498a75ad8c8e9b15eb386970283d6dd42c8ae7911cc592887fdbe26a0a5f0bf821cd92986c60b2502c9be3f98a9c133a7e8045ea867e0828c7252e739321f7c2d65daee4468eb4429efae469a42763f1f94977435d10dccae3e3dce88d",
    ),
    128: (
        "f17e570564b26578c33bb7f44643f539624b05df1a76c81f30acd548c44b45efa69faba091427f9c5c4caa873aa07828651f19c55bad85c47d1368b11c6fd99e47ecba5820a0325984d74fe3e4058494ca12e3f1d3293d0010a9722f7dee64f71246f75e9361f44cc8e214a100650db1313ff76a9f93ec6e84edb7add1cb4a95019b0c",
        "b04fe15577457267ff3b6f3c947d93be581e7e3a4b018679125eaf86f6a628ecd86bbe0001f10bda47e6077b735016fca8119da11348d93ca302bbd125bde0db2b50edbe728a620bb9d3e6f706286aedea973425c0b9eedf8a38873544cf91badf49ad92a635a93f71ddfcee1eae536c25d1b270956be16588ef1cfef2f1d15f650bd5",
        "81720f34452f58a0120a58b6b4608384b5c51d11f39ce97161a0c0e442ca022550e7cd651e312f0b4c6afb3c348ae5dd17d2b29fab3b894d9a0034c7b04fd9190cbd90043ff65d1657bbc05bfdecf2897dd894c7a1b54656d59a50b51190a9da44db426266ad6ce7c173a8c0bbe091b75e734b4dadb59b2861cd2518b4e7591e4b83c9",
    ),
    1024: (
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af71cf8107265ecdaf8505b95d8fcec83a98a6a96ea5109d2c179c47a387ffbb404756f6eeae7883b446b70ebb144527c2075ab8ab204c0086bb22b7c93d465efc57f8d917f0b385c6df265e77003b85102967486ed57db5c5ca170ba441427ed9afa684e",
        "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4a78bc838c72852d4f49c864acb7adafe2478e824afe51c8919d06168414c265f298a8094b1ad813a9b8614acabac321f24ce61c5a5346eb519520d38ecc43e89b5000236df0597243e4d2493fd626730e2ba17ac4d8824d09d1a4a8f57b8227778e2de",
        "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a6896843027066c23b601d3ddfb391e90d5c8eccdef4ae2a264bce9e612ba15e2bc9d654af1481b2e75dbabe615974f1070bba84d56853265a34330b4766f8e75edd1f4a1650476c10802f22b64bd3919d246ba20a17558bc51c199efdec67e80a227251808d8ce5bad",
    ),
}

HOST_C_SOURCE_TEMPLATE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_blake3_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return 0;
}

static void hex_to_bytes(const char *hex, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        out[i] = (uint8_t)((hex_nibble(hex[2 * i]) << 4) | hex_nibble(hex[2 * i + 1]));
    }
}

static void fill_input(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        buf[i] = (uint8_t)(i % 251);
    }
}

typedef struct VectorCase {
    size_t input_len;
    const char *hash_hex;
    const char *keyed_hex;
    const char *derive_hex;
} VectorCase;

static const VectorCase CASES[] = {
__VECTOR_CASES__
};

static const VectorCase BOUNDARY_CASES[] = {
__BOUNDARY_CASES__
};

static const char *KEY_ASCII = "whats the Elvish word for friend";
static const char *CTX_ASCII = "BLAKE3 2019-12-27 16:29:52 test vectors context";

int main(void) {
    uint8_t *input = (uint8_t *)calloc(4097, 1);
    assert(input != nullptr);

    for (size_t ci = 0; ci < sizeof(CASES) / sizeof(CASES[0]); ++ci) {
        const VectorCase *vc = &CASES[ci];
        size_t out_len = strlen(vc->hash_hex) / 2;
        assert(out_len == strlen(vc->keyed_hex) / 2);
        assert(out_len == strlen(vc->derive_hex) / 2);
        fill_input(input, vc->input_len);

        uint8_t expected[131];
        uint8_t got[131];
        assert(out_len <= sizeof(got));

        /* 1. One-shot hash / XOF */
        hex_to_bytes(vc->hash_hex, expected, out_len);
        assert(blake3_hash(input, vc->input_len, got, out_len) == 0);
        assert(memcmp(got, expected, out_len) == 0);

        /* 2. Keyed hash */
        hex_to_bytes(vc->keyed_hex, expected, out_len);
        assert(blake3_keyed_hash(
            (const uint8_t *)KEY_ASCII, 32, input, vc->input_len, got, out_len) == 0);
        assert(memcmp(got, expected, out_len) == 0);

        /* 3. Derive-key */
        hex_to_bytes(vc->derive_hex, expected, out_len);
        assert(blake3_derive_key(
            (const uint8_t *)CTX_ASCII, strlen(CTX_ASCII),
            input, vc->input_len, got, out_len) == 0);
        assert(memcmp(got, expected, out_len) == 0);
    }

    /* 4. Streaming 1-byte updates across chunk/Merkle boundaries (1025 bytes -> 131-byte XOF) */
    {
        uint8_t msg[1025];
        fill_input(msg, sizeof(msg));
        uint8_t expected[131];
        uint8_t got[131];
        hex_to_bytes(CASES[5].hash_hex, expected, sizeof(expected));
        assert(strlen(CASES[5].hash_hex) == 262);

        Blake3State st;
        memset(&st, 0, sizeof(st));
        blake3_init_hash(&st);
        for (size_t i = 0; i < sizeof(msg); ++i) {
            assert(blake3_update(&st, &msg[i], 1) == 0);
        }
        assert(blake3_finalize(&st, got, sizeof(got)) == 0);
        assert(memcmp(got, expected, sizeof(got)) == 0);

        /* Finalize prefix consistency (non-destructive squeeze prefix) */
        uint8_t got32[32];
        assert(blake3_finalize(&st, got32, sizeof(got32)) == 0);
        assert(memcmp(got32, expected, 32) == 0);
    }

    /* 5. Keyed streaming with awkward chunk sizes (300, 17, 1...) on 2048-byte vector */
    {
        uint8_t msg[2048];
        fill_input(msg, sizeof(msg));
        uint8_t expected[32];
        uint8_t got[32];
        hex_to_bytes(CASES[6].keyed_hex, expected, 32);
        Blake3State st;
        memset(&st, 0, sizeof(st));
        assert(blake3_init_keyed(&st, (const uint8_t *)KEY_ASCII, 32) == 0);
        size_t pos = 0;
        const size_t chunks[] = { 300, 17, 1, 500, 7, 1000, 223 };
        for (size_t k = 0; k < sizeof(chunks) / sizeof(chunks[0]) && pos < sizeof(msg); ++k) {
            size_t take = chunks[k];
            if (pos + take > sizeof(msg)) take = sizeof(msg) - pos;
            assert(blake3_update(&st, msg + pos, take) == 0);
            pos += take;
        }
        assert(pos == sizeof(msg));
        assert(blake3_finalize(&st, got, sizeof(got)) == 0);
        assert(memcmp(got, expected, 32) == 0);
    }

    /* 6. Adversarial/edge API checks */
    Blake3State bad;
    memset(&bad, 0, sizeof(bad));
    assert(blake3_init_keyed(&bad, (const uint8_t *)KEY_ASCII, 31) == -1);
    uint8_t smallout[32];
    assert(blake3_keyed_hash((const uint8_t *)KEY_ASCII, 31, input, 3, smallout, 32) == -1);
    /* Empty update chunks + empty input hash */
    assert(blake3_hash(input, 0, smallout, 32) == 0);
    uint8_t empty_expected[32];
    hex_to_bytes(CASES[0].hash_hex, empty_expected, 32);
    assert(memcmp(smallout, empty_expected, 32) == 0);
    /* Output length exactly 64 and 65 (root output block boundary) */
    uint8_t out65[65];
    assert(blake3_hash(input, 1, out65, 65) == 0);
    uint8_t exp65[65];
    hex_to_bytes(CASES[1].hash_hex, exp65, 65);
    assert(memcmp(out65, exp65, 65) == 0);

    /* 7. Differential boundary vectors vs independent BLAKE3 reference:
          lengths 0/1/55/56/63/64/65/128/1024 with 131-byte XOF outputs. */
    {
        uint8_t *bbuf = (uint8_t *)calloc(1025, 1);
        assert(bbuf != nullptr);
        for (size_t ci = 0; ci < sizeof(BOUNDARY_CASES) / sizeof(BOUNDARY_CASES[0]);
             ++ci) {
            const VectorCase *vc = &BOUNDARY_CASES[ci];
            size_t out_len = strlen(vc->hash_hex) / 2;
            assert(out_len == 131);
            assert(out_len == strlen(vc->keyed_hex) / 2);
            assert(out_len == strlen(vc->derive_hex) / 2);
            fill_input(bbuf, vc->input_len);
            uint8_t exp[131];
            uint8_t got[131];

            hex_to_bytes(vc->hash_hex, exp, out_len);
            assert(blake3_hash(bbuf, vc->input_len, got, out_len) == 0);
            assert(memcmp(got, exp, out_len) == 0);

            hex_to_bytes(vc->keyed_hex, exp, out_len);
            assert(blake3_keyed_hash(
                (const uint8_t *)KEY_ASCII, 32, bbuf, vc->input_len, got, out_len)
                == 0);
            assert(memcmp(got, exp, out_len) == 0);

            hex_to_bytes(vc->derive_hex, exp, out_len);
            assert(blake3_derive_key(
                (const uint8_t *)CTX_ASCII, strlen(CTX_ASCII),
                bbuf, vc->input_len, got, out_len) == 0);
            assert(memcmp(got, exp, out_len) == 0);
        }
        /* Streaming 1-byte hash + irregular-chunk keyed over each boundary length. */
        for (size_t ci = 0; ci < sizeof(BOUNDARY_CASES) / sizeof(BOUNDARY_CASES[0]);
             ++ci) {
            const VectorCase *vc = &BOUNDARY_CASES[ci];
            fill_input(bbuf, vc->input_len);
            uint8_t exp[131];
            uint8_t got[131];

            hex_to_bytes(vc->hash_hex, exp, 131);
            Blake3State st;
            memset(&st, 0, sizeof(st));
            blake3_init_hash(&st);
            for (size_t i = 0; i < vc->input_len; ++i) {
                assert(blake3_update(&st, &bbuf[i], 1) == 0);
            }
            assert(blake3_finalize(&st, got, 131) == 0);
            assert(memcmp(got, exp, 131) == 0);

            hex_to_bytes(vc->keyed_hex, exp, 131);
            memset(&st, 0, sizeof(st));
            assert(blake3_init_keyed(&st, (const uint8_t *)KEY_ASCII, 32) == 0);
            size_t pos = 0;
            size_t ck = 0;
            const size_t chunks[] = { 7, 1, 48, 63, 1, 13, 64, 2 };
            while (pos < vc->input_len) {
                size_t take = chunks[ck % (sizeof(chunks) / sizeof(chunks[0]))];
                if (pos + take > vc->input_len) take = vc->input_len - pos;
                assert(blake3_update(&st, bbuf + pos, take) == 0);
                pos += take;
                ck++;
            }
            assert(pos == vc->input_len);
            assert(blake3_finalize(&st, got, 131) == 0);
            assert(memcmp(got, exp, 131) == 0);
        }
        free(bbuf);
    }

    /* 8. C-ABI corrupted-state regression tests */
    {
        uint8_t byte_in[4] = { 0x42, 0x43, 0x44, 0x45 };
        uint8_t sentinel_out[32];
        uint8_t expected_sentinel[32];
        memset(expected_sentinel, 0xA5, sizeof(expected_sentinel));

        /* 8a. blake3_update with st.chunk_len = 1025 */
        Blake3State cs;
        memset(&cs, 0, sizeof(cs));
        blake3_init_hash(&cs);
        cs.chunk_len = 1025u;
        assert(blake3_update(&cs, byte_in, 1) < 0);
        assert(cs.chunk_len == 1025u);

        /* 8b. blake3_update with st.stack_len = 55 */
        memset(&cs, 0, sizeof(cs));
        blake3_init_hash(&cs);
        cs.stack_len = 55u;
        assert(blake3_update(&cs, byte_in, 1) < 0);
        assert(cs.stack_len == 55u);

        /* 8c. blake3_finalize with st.stack_len = 55 */
        memset(&cs, 0, sizeof(cs));
        blake3_init_hash(&cs);
        cs.stack_len = 55u;
        memset(sentinel_out, 0xA5, sizeof(sentinel_out));
        assert(blake3_finalize(&cs, sentinel_out, sizeof(sentinel_out)) < 0);
        assert(memcmp(sentinel_out, expected_sentinel, sizeof(sentinel_out)) == 0);

        /* 8d. blake3_finalize with st.stack_len = 0x80000000u (i32 underflow) */
        memset(&cs, 0, sizeof(cs));
        blake3_init_hash(&cs);
        cs.stack_len = 0x80000000u;
        memset(sentinel_out, 0xA5, sizeof(sentinel_out));
        assert(blake3_finalize(&cs, sentinel_out, sizeof(sentinel_out)) < 0);
        assert(memcmp(sentinel_out, expected_sentinel, sizeof(sentinel_out)) == 0);

        /* 8e. blake3_finalize with st.chunk_len = 0xFFFFFFC1u (u32 wrap in (len + 63) / 64) */
        memset(&cs, 0, sizeof(cs));
        blake3_init_hash(&cs);
        cs.chunk_len = 0xFFFFFFC1u;
        memset(sentinel_out, 0xA5, sizeof(sentinel_out));
        assert(blake3_finalize(&cs, sentinel_out, sizeof(sentinel_out)) < 0);
        assert(memcmp(sentinel_out, expected_sentinel, sizeof(sentinel_out)) == 0);

        /* 8f. blake3_update with chunk_counter = UINT64_MAX, chunk_len = 1024, stack_len = 2 */
        memset(&cs, 0, sizeof(cs));
        blake3_init_hash(&cs);
        cs.chunk_counter = UINT64_MAX;
        cs.chunk_len = 1024u;
        cs.stack_len = 2u;
        cs.cv_stack[0] = 0x11223344u;
        cs.cv_stack[8] = 0x55667788u;
        assert(blake3_update(&cs, byte_in, 1) < 0);
        assert(cs.chunk_counter == UINT64_MAX);
        assert(cs.stack_len == 2u);
        assert(cs.cv_stack[0] == 0x11223344u);
        assert(cs.cv_stack[8] == 0x55667788u);
    }

    free(input);
    printf("[fmx_blake3] PASS: official BLAKE3 vectors "
        "(hash/keyed/derive/XOF 131B) + 1-byte streaming + edge + C-ABI state-guard gates");
    return 0;
}
"""


def build_host_source() -> str:
    rows = []
    for length in sorted(VECTORS):
        h, k, d = VECTORS[length]
        rows.append(
            f"    {{ {length}u, \"{h}\", \"{k}\", \"{d}\" }},"
        )
    boundary_rows = []
    for length in sorted(BOUNDARY_VECTORS):
        h, k, d = BOUNDARY_VECTORS[length]
        boundary_rows.append(
            f"    {{ {length}u, \"{h}\", \"{k}\", \"{d}\" }},"
        )
    body = HOST_C_SOURCE_TEMPLATE.replace("__VECTOR_CASES__", "\n".join(rows))
    return body.replace("__BOUNDARY_CASES__", "\n".join(boundary_rows))


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_blake3 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_blake3_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_blake3_{std}"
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
                raise RuntimeError(f"fmx_blake3 ({std}) leaked hosted headers/symbols")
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
        host_c.write_text(build_host_source(), encoding="utf-8")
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
                str(work / "fmx_blake3_c99.c"),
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
