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

    /* Tamper sensitivity: one flipped PRK bit changes full OKM */
    uint8_t prk_t[32];
    memcpy(prk_t, prk, 32);
    prk_t[0] ^= 1;
    uint8_t okm_a[42], okm_b[42];
    assert(hkdf_expand(prk, 32, info1, sizeof(info1), okm_a, 42) == HkdfError_Ok);
    assert(hkdf_expand(prk_t, 32, info1, sizeof(info1), okm_b, 42) == HkdfError_Ok);
    assert(memcmp(okm_a, okm_b, 42) != 0);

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
