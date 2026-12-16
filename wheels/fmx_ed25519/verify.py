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
