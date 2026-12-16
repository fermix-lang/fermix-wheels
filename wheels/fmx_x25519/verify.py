#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix Curve25519/X25519."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_x25519.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_x25519_c99.h"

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

int main(void) {
    uint8_t out[32];

    /* 1. RFC 7748 §5.2 vector 1 */
    uint8_t s1[32], u1[32], e1[32];
    hex2bytes("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", s1, 32);
    hex2bytes("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u1, 32);
    hex2bytes("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", e1, 32);
    assert(x25519_scalarmult(out, 32, s1, 32, u1, 32) == X25519Error_Ok);
    assert(memcmp(out, e1, 32) == 0);

    /* 2. RFC 7748 §5.2 vector 2 */
    uint8_t s2[32], u2[32], e2[32];
    hex2bytes("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d", s2, 32);
    hex2bytes("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493", u2, 32);
    hex2bytes("95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", e2, 32);
    assert(x25519_scalarmult(out, 32, s2, 32, u2, 32) == X25519Error_Ok);
    assert(memcmp(out, e2, 32) == 0);

    /* 3. RFC 7748 §5.2 iterated basepoint vector (1 and 1000 rounds) */
    uint8_t scalar[32], cur[32], exp1[32];
    memset(scalar, 0, 32);
    scalar[0] = 9;
    memcpy(cur, scalar, 32);
    hex2bytes("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079", exp1, 32);
    assert(x25519_scalarmult_base(out, 32, scalar, 32) == X25519Error_Ok);
    assert(memcmp(out, exp1, 32) == 0);
    /* Iterated vector: k = X25519(k, u); u = old k */
    memcpy(scalar, exp1, 32);
    memcpy(cur, (const uint8_t *)"\x09", 1);
    for (int b = 1; b < 32; ++b) cur[b] = 0;
    for (int round = 1; round < 1000; ++round) {
        uint8_t next[32];
        assert(x25519_scalarmult(next, 32, scalar, 32, cur, 32) == X25519Error_Ok);
        memcpy(cur, scalar, 32);
        memcpy(scalar, next, 32);
    }
    uint8_t exp1000[32];
    hex2bytes("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", exp1000, 32);
    assert(memcmp(scalar, exp1000, 32) == 0);

    /* 4. RFC 7748 §6.1 Diffie-Hellman exchange vectors */
    uint8_t alice_priv[32], bob_priv[32], alice_pub_exp[32], bob_pub_exp[32], shared_exp[32];
    hex2bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", alice_priv, 32);
    hex2bytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bob_priv, 32);
    hex2bytes(
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        alice_pub_exp, 32);
    hex2bytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bob_pub_exp, 32);
    hex2bytes("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", shared_exp, 32);

    uint8_t alice_pub[32], bob_pub[32], s_ab[32], s_ba[32];
    assert(x25519_scalarmult_base(alice_pub, 32, alice_priv, 32) == X25519Error_Ok);
    assert(memcmp(alice_pub, alice_pub_exp, 32) == 0);
    assert(x25519_scalarmult_base(bob_pub, 32, bob_priv, 32) == X25519Error_Ok);
    assert(memcmp(bob_pub, bob_pub_exp, 32) == 0);
    assert(x25519_scalarmult(s_ab, 32, alice_priv, 32, bob_pub, 32) == X25519Error_Ok);
    assert(x25519_scalarmult(s_ba, 32, bob_priv, 32, alice_pub, 32) == X25519Error_Ok);
    assert(memcmp(s_ab, shared_exp, 32) == 0);
    assert(memcmp(s_ba, shared_exp, 32) == 0);

    /* 5. Weak public keys / low-order points must be rejected */
    uint8_t zero[32];
    memset(zero, 0, 32);
    assert(x25519_scalarmult(out, 32, alice_priv, 32, zero, 32) == X25519Error_WeakPublicKey);
    const char *low_order[] = {
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880"
    };
    for (size_t i = 0; i < sizeof(low_order) / sizeof(low_order[0]); ++i) {
        uint8_t pt[32];
        hex2bytes(low_order[i], pt, 32);
        assert(x25519_scalarmult(out, 32, alice_priv, 32, pt, 32) == X25519Error_WeakPublicKey);
    }

    /* 6. Input validation lengths */
    assert(x25519_scalarmult(out, 31, alice_priv, 32, bob_pub, 32) == X25519Error_InvalidLength);
    assert(x25519_scalarmult(out, 32, alice_priv, 31, bob_pub, 32) == X25519Error_InvalidLength);
    assert(x25519_scalarmult(out, 32, alice_priv, 32, bob_pub, 31) == X25519Error_InvalidLength);
    assert(x25519_scalarmult_base(out, 32, alice_priv, 31) == X25519Error_InvalidLength);

    /* 7. RFC 7748 high-bit masking of u-coordinate and scalar clamping equivalence */
    uint8_t u_masked[32], u_high[32], out_a[32], out_b[32];
    memcpy(u_masked, u1, 32);
    memcpy(u_high, u1, 32);
    u_high[31] = (uint8_t)(u_high[31] | 0x80u);
    u_masked[31] = (uint8_t)(u_masked[31] & 0x7Fu);
    assert(x25519_scalarmult(out_a, 32, s1, 32, u_masked, 32) == X25519Error_Ok);
    assert(x25519_scalarmult(out_b, 32, s1, 32, u_high, 32) == X25519Error_Ok);
    assert(memcmp(out_a, out_b, 32) == 0);

    uint8_t s_clamped[32], s_alt[32];
    memcpy(s_clamped, alice_priv, 32);
    s_clamped[0] = (uint8_t)(s_clamped[0] & 248u);
    s_clamped[31] = (uint8_t)((s_clamped[31] & 127u) | 64u);
    memcpy(s_alt, alice_priv, 32);
    s_alt[0] = (uint8_t)(s_alt[0] | 0x07u);
    s_alt[31] = (uint8_t)((s_alt[31] & 63u) | 0xC0u);
    assert(x25519_scalarmult_base(out_a, 32, s_clamped, 32) == X25519Error_Ok);
    assert(x25519_scalarmult_base(out_b, 32, s_alt, 32) == X25519Error_Ok);
    assert(memcmp(out_a, out_b, 32) == 0);

    printf("[fmx_x25519] PASS: RFC 7748 vectors + 1000-round chain + DH + weak-key rejection");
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
    parser = argparse.ArgumentParser(description="Verify fmx_x25519 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_x25519_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_x25519_{std}"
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
                raise RuntimeError(f"fmx_x25519 ({std}) leaked hosted headers/symbols")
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
                str(work / "fmx_x25519_c99.c"),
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
