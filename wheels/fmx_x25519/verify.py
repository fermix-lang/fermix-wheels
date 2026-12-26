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


    /* 8. Seeded differential vectors against pure RFC 7748 reference */
    typedef struct {
        const char *scalar;
        const char *point;
        const char *expected;
    } X25519DiffCase;
    static const X25519DiffCase diff_cases[] = {
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0900000000000000000000000000000000000000000000000000000000000000",
            "2fe57da347cd62431528daac5fbb290730fff684afc4cfc2ed90995f58cb3b74",
        },
        {
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "0900000000000000000000000000000000000000000000000000000000000000",
            "847c0d2c375234f365e660955187a3735a0f7613d1609d3a6a4d8c53aeaa5a22",
        },
        {
            "0000000000000000000000000000000000000000000000000000000000000000",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "b32d1362c248d62fe62619cff04dd43db73ffc1b6308ede30b78d87380f1e834",
        },
        {
            "abb032ce469b77e925438bf97a04701429944ed7d88b062a0d57f993de587fbb",
            "0900000000000000000000000000000000000000000000000000000000000000",
            "1965f63445ce25f444ce2f21282ef8e4e3ba174c20c4bccc85096d66f008ed7d",
        },
        {
            "d03781d3601e63d58061c71ae4ea0e77a9a889c054de5def1ccce92535b2ec4c",
            "0900000000000000000000000000000000000000000000000000000000000000",
            "4d249ea509080ac69ab0b610173aa7b6bfe7cc870e43a051ad0d4760435f2007",
        },
        {
            "d73781d3601e63d58061c71ae4ea0e77a9a889c054de5def1ccce92535b2eccc",
            "0900000000000000000000000000000000000000000000000000000000000000",
            "4d249ea509080ac69ab0b610173aa7b6bfe7cc870e43a051ad0d4760435f2007",
        },
        {
            "da7fc3baafaa9aee6d38e2e3bd214520f7b4f5d62da32a44767a43d84574bf03",
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "137906c5ab2f4ef9554bdd3c58efd2ac675727011a3bf9c7477e0946d991a451",
        },
        {
            "090318d7572375ec0c8b7daa2567c7dc7097b29e674beff01b8a06920519bda8",
            "1200000000000000000000000000000000000000000000000000000000000000",
            "3c800330ffb4d28606c94d3460a2b2fdc6926a74ff096aa84fc772922bf4f452",
        },
        {
            "8c57d15eb7fc92dcea7b4c69a4d1bf9da82de242e76ffb4c0dc22366479fb3f0",
            "270830d19c2cc3fe5ea6f1ac8974369edf47360c6c14c0d3a7ada16ad2aaf68f",
            "b355ab1b1dcc28af4c9861672635f4f9ba766533a2dc95d9f748bb23d1302809",
        },
        {
            "147a5c850fbf376aaff83b05acf6771b7c24b841db6c92f4cc7c1e1dd0448760",
            "748c7e6dc91333c5252a02c53f36e259e548d3b5f66019241d27fb3842d4070b",
            "96608c86b5ae399971c957990d4b3b35e6b76da7e98c2ba1215308aa4bebec10",
        },
        {
            "f2de46c6f8ba96809343d91556bc7c1e1f129ba365d7660dd1480d6ae9b0ad1e",
            "1ffa19a2def95eab10a5cbec22d4abc42e051526e8c5ee39864b6884ae7d26f9",
            "1c6225145d59e0ecebb61137fe60e0b3c0187aa3cb3115cea8fffd57dc5e4317",
        },
        {
            "e20788ce4e751fd4e6e605a196ec166f1c47b036029b6fde56c06473cac69bc3",
            "cfb72bee67b12c02b17f94943ef898a57f65f9006cd0ed479f41d5c256f1e4fb",
            "488246a51f28f9165b659d53f5870baf1a38fdeada59ccbeef5c3dab6ec6492e",
        },
        {
            "efa607cda7310cd692b82f9fd03c3f47e3b479d3b88a9d096f692d9e5b4d9d8f",
            "b89c0b2c226204407010e4c3c9b087be901ec275a5a17c7c0e8ba213b2a2f3be",
            "0f0c7e5373c2cac4ffcfa1d2c25e8593267bcbaf986ef57d9def8dde99b8186a",
        },
        {
            "713dd8eeca63137847e2209a401d49944bf5a7659b82330faf35c129ce7d411c",
            "26540ad65abacca82515f9e831d4b214fd13ab1c99d7418617a0bfd2fd7f0829",
            "d6efdd057a5e24b4f11b36286abae2ae07b89f0908d032db3d8790521aeb2179",
        },
        {
            "7204ebf4e25b91ae6e113a9b6bfd67cd088122a8ff20bfa087788b5a2c4ca5c6",
            "ba37d522feb9bc995e608018479fe025d30af1d64c5315d4ac7965894759f6dc",
            "276e3f4eec3e28fdea21ae498776e620249deee54f920c82f60c915fa942f96b",
        },
        {
            "0085466667fa51f8c17b65a3b94e3abff458fd8e6dfd59a5f2d389c46c44a900",
            "261b751c448aa766782d8d1d845a9059d0ea0afd5229050f77953573aa79abdb",
            "04df41fe837e5c3d22cba5ff94c3f98b6a994fe7cd604ddf139212daca34640c",
        },
        {
            "0168eea36c54070631dd99315cad4c2cefd29ad56974f9cf74ad5a89c0eaf22b",
            "ddad8ac774b6223f2ba5509df0c1f9722bb8b87184cc2aa223d926807222ba80",
            "f4bc3771a1953e6cf3ed992ff8eba85bdc20c5f11815f144303c4397fb799e6c",
        },
        {
            "905dc104c04aa84d716929f0f1dd4c8771fc3e7cd28fd62626027342d5f3a712",
            "78d26da982a9e04d7b3c678c0b70886562a0865948640d367aa91a6b94600031",
            "6ba1b10a5bf7a552a614d99c0766e5151e2ed89ab660f918d308c70e8e02bd47",
        },
    };
    for (size_t i = 0; i < sizeof(diff_cases) / sizeof(diff_cases[0]); ++i) {
        uint8_t sc[32], pt[32], exp[32], got[32], hi_pt[32], alt_sc[32];
        hex2bytes(diff_cases[i].scalar, sc, 32);
        hex2bytes(diff_cases[i].point, pt, 32);
        hex2bytes(diff_cases[i].expected, exp, 32);
        memset(got, 0x5A, sizeof(got));
        assert(x25519_scalarmult(got, 32, sc, 32, pt, 32) == X25519Error_Ok);
        assert(memcmp(got, exp, 32) == 0);

        /* u-coordinate high bit (bit 255) must be ignored per RFC 7748. */
        memcpy(hi_pt, pt, 32);
        hi_pt[31] = (uint8_t)(hi_pt[31] | 0x80u);
        memset(got, 0x5A, sizeof(got));
        assert(x25519_scalarmult(got, 32, sc, 32, hi_pt, 32) == X25519Error_Ok);
        assert(memcmp(got, exp, 32) == 0);

        /* Clamping ignores bits 0-2 of byte 0 and bits 6-7 of byte 31. */
        memcpy(alt_sc, sc, 32);
        alt_sc[0] = (uint8_t)(alt_sc[0] ^ 0x07u);
        alt_sc[31] = (uint8_t)(alt_sc[31] ^ 0xC0u);
        memset(got, 0x5A, sizeof(got));
        assert(x25519_scalarmult(got, 32, alt_sc, 32, pt, 32) == X25519Error_Ok);
        assert(memcmp(got, exp, 32) == 0);
    }

    /* 9. Expanded low-order/all-zero point rejection (fail-closed output) */
    static const char *const extra_low_order[] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f11d7",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    uint8_t sentinel[64];
    for (size_t i = 0; i < sizeof(extra_low_order) / sizeof(extra_low_order[0]); ++i) {
        uint8_t pt[32];
        hex2bytes(extra_low_order[i], pt, 32);
        memset(sentinel, 0xA5, sizeof(sentinel));
        assert(x25519_scalarmult(sentinel, 64, alice_priv, 32, pt, 32)
            == X25519Error_WeakPublicKey);
        for (size_t j = 0; j < sizeof(sentinel); ++j) {
            assert(sentinel[j] == 0xA5);
        }
    }
    uint8_t zero_scalar[32];
    memset(zero_scalar, 0, 32);
    memset(sentinel, 0xA5, sizeof(sentinel));
    assert(x25519_scalarmult(sentinel, 64, zero_scalar, 32, zero, 32)
        == X25519Error_WeakPublicKey);
    for (size_t j = 0; j < sizeof(sentinel); ++j) {
        assert(sentinel[j] == 0xA5);
    }

    /* All-zero scalar clamps to 2^254 and matches the seeded basepoint result. */
    uint8_t base_exp[32];
    hex2bytes(diff_cases[0].expected, base_exp, 32);
    memset(sentinel, 0xA5, sizeof(sentinel));
    assert(x25519_scalarmult_base(sentinel, 64, zero_scalar, 32) == X25519Error_Ok);
    assert(memcmp(sentinel, base_exp, 32) == 0);
    for (size_t j = 32; j < sizeof(sentinel); ++j) {
        assert(sentinel[j] == 0xA5);
    }

    /* Larger output buffer (64 bytes) is only written in its first 32 bytes. */
    memset(sentinel, 0x3C, sizeof(sentinel));
    assert(x25519_scalarmult(sentinel, 64, alice_priv, 32, bob_pub_exp, 32)
        == X25519Error_Ok);
    assert(memcmp(sentinel, shared_exp, 32) == 0);
    for (size_t j = 32; j < sizeof(sentinel); ++j) {
        assert(sentinel[j] == 0x3C);
    }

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
