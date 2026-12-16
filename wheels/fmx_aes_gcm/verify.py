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
