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

    free(input);
    printf("[fmx_blake3] PASS: official BLAKE3 vectors "
        "(hash/keyed/derive/XOF 131B) + 1-byte streaming + edge gates");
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
    return HOST_C_SOURCE_TEMPLATE.replace("__VECTOR_CASES__", "\n".join(rows))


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
