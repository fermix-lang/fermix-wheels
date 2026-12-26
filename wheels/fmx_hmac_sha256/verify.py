#!/usr/bin/env python3
"""End-to-end adversarial verification for pure-Fermix RFC 4231 HMAC-SHA256."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_hmac_sha256.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_hmac_sha256_lib.h"

static void format_tag(HmacSha256Tag d, char out[65]) {
    snprintf(
        out,
        65,
        "%08" PRIx64 "%08" PRIx64 "%08" PRIx64 "%08" PRIx64
        "%08" PRIx64 "%08" PRIx64 "%08" PRIx64 "%08" PRIx64,
        (uint64_t)d.h0,
        (uint64_t)d.h1,
        (uint64_t)d.h2,
        (uint64_t)d.h3,
        (uint64_t)d.h4,
        (uint64_t)d.h5,
        (uint64_t)d.h6,
        (uint64_t)d.h7
    );
}

static HmacSha256Tag hmac_oneshot(
    const uint8_t *key,
    size_t key_len,
    const uint8_t *msg,
    size_t msg_len,
    char out[65]
) {
    HmacSha256State *st = (HmacSha256State *)calloc(1, sizeof(HmacSha256State));
    assert(st != nullptr);
    hmac_sha256_init(st);
    for (size_t i = 0; i < key_len; i++) {
        assert(hmac_sha256_key_byte(st, (int64_t)key[i]) == 0);
    }
    assert(hmac_sha256_key_finish(st) == 0);
    // Out-of-phase key_byte must fail cleanly after key_finish.
    assert(hmac_sha256_key_byte(st, 0) == -1);
    for (size_t i = 0; i < msg_len; i++) {
        assert(hmac_sha256_update_byte(st, (int64_t)msg[i]) == 0);
    }
    HmacSha256Tag tag = hmac_sha256_finalize(st);
    // Out-of-phase update_byte must fail cleanly after finalize.
    assert(hmac_sha256_update_byte(st, 0) == -1);
    // Repeated finalize calls must be idempotent and return identical tags.
    HmacSha256Tag tag2 = hmac_sha256_finalize(st);
    assert(hmac_sha256_verify_eq(tag, tag2) == 1);
    HmacSha256Tag tag3 = hmac_sha256_finalize(st);
    assert(hmac_sha256_verify_eq(tag, tag3) == 1);
    assert(hmac_sha256_update_byte(st, 0) == -1);
    format_tag(tag, out);
    free(st);
    return tag;
}

int main(void) {
    char hex[65];

    // RFC 4231 Test Case 1: 20 bytes of 0x0b, "Hi There"
    uint8_t k1[20];
    memset(k1, 0x0b, sizeof(k1));
    HmacSha256Tag t1 = hmac_oneshot(k1, sizeof(k1), (const uint8_t *)"Hi There", 8, hex);
    assert(strcmp(hex, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") == 0);

    // RFC 4231 Test Case 2: "Jefe", "what do ya want for nothing?"
    const char *k2 = "Jefe";
    const char *m2 = "what do ya want for nothing?";
    HmacSha256Tag t2 = hmac_oneshot(
        (const uint8_t *)k2, strlen(k2), (const uint8_t *)m2, strlen(m2), hex
    );
    assert(strcmp(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") == 0);

    // RFC 4231 Test Case 3: 20 bytes of 0xaa, 50 bytes of 0xdd
    uint8_t k3[20];
    uint8_t m3[50];
    memset(k3, 0xaa, sizeof(k3));
    memset(m3, 0xdd, sizeof(m3));
    hmac_oneshot(k3, sizeof(k3), m3, sizeof(m3), hex);
    assert(strcmp(hex, "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe") == 0);

    // RFC 4231 Test Case 4: 0x01..0x19 (25 bytes), 50 bytes of 0xcd
    uint8_t k4[25];
    for (size_t i = 0; i < sizeof(k4); i++) {
        k4[i] = (uint8_t)(i + 1);
    }
    uint8_t m4[50];
    memset(m4, 0xcd, sizeof(m4));
    hmac_oneshot(k4, sizeof(k4), m4, sizeof(m4), hex);
    assert(strcmp(hex, "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b") == 0);

    // RFC 4231 Test Case 5: 20 bytes of 0x0c, "Test With Truncation"
    uint8_t k5[20];
    memset(k5, 0x0c, sizeof(k5));
    const char *m5 = "Test With Truncation";
    hmac_oneshot(k5, sizeof(k5), (const uint8_t *)m5, strlen(m5), hex);
    assert(strcmp(hex, "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5") == 0);

    // RFC 4231 Test Case 6: 131 bytes of 0xaa (long key > 64 bytes!), 54-byte message
    uint8_t k6[131];
    memset(k6, 0xaa, sizeof(k6));
    const char *m6 = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_oneshot(k6, sizeof(k6), (const uint8_t *)m6, strlen(m6), hex);
    assert(strcmp(hex, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54") == 0);

    // RFC 4231 Test Case 7: 131 bytes of 0xaa, 152-byte message (> 2 blocks)
    const char *m7 =
        "This is a test using a larger than block-size key and a larger "
        "than block-size data. The key needs to be hashed before being used "
        "by the HMAC algorithm.";
    hmac_oneshot(k6, sizeof(k6), (const uint8_t *)m7, strlen(m7), hex);
    assert(strcmp(hex, "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2") == 0);

    // Edge cases: empty key + empty message, exact 64-byte key, 65-byte key boundary
    hmac_oneshot((const uint8_t *)"", 0, (const uint8_t *)"", 0, hex);
    assert(strcmp(hex, "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad") == 0);

    uint8_t k64[64];
    memset(k64, 0x42, sizeof(k64));
    hmac_oneshot(k64, 64, (const uint8_t *)"boundary", 8, hex);
    assert(strcmp(hex, "530d9d42d5a799c52ff13d9b7dd313db2604204d1f327e0385c0db94b7e29ff6") == 0);

    uint8_t k65[65];
    memset(k65, 0x42, sizeof(k65));
    hmac_oneshot(k65, 65, (const uint8_t *)"boundary", 8, hex);
    assert(strcmp(hex, "76c506d36076cba6b3ee21d9956fc6fbf3c9d71fe33e2868063af84c08dde198") == 0);

    // Constant-time verification checks (exact match + single-bit flip rejection)
    assert(hmac_sha256_verify_eq(t1, t1) == 1);
    assert(hmac_sha256_verify_eq(t1, t2) == 0);
    HmacSha256Tag tampered = t1;
    tampered.h7 ^= 1;
    assert(hmac_sha256_verify_eq(t1, tampered) == 0);

    // Phase error before key_finish
    HmacSha256State *st = (HmacSha256State *)calloc(1, sizeof(HmacSha256State));
    assert(st != nullptr);
    hmac_sha256_init(st);
    assert(hmac_sha256_update_byte(st, 65) == -1);
    free(st);

    printf(
        "fmx_hmac_sha256 C23 ASan+UBSan PASS (rfc4231=7, edge=3, ct_verify=3, state_size=%zuB)\n",
        sizeof(HmacSha256State)
    );
    return 0;
}
"""


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(cmd, check=False, cwd=str(cwd), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_hmac_sha256 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_hmac_sha256_") as td:
        work = Path(td)
        diag = work / "fmx_hmac_sha256.diag"
        emit_prefix = work / "fmx_hmac_sha256_lib"
        out_c = work / "fmx_hmac_sha256_lib.c"
        host_c = work / "host.c"
        host_bin = work / "host_verify"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=WHEEL_DIR)
        diag_text = diag.read_text(encoding="utf-8").strip()
        if diag_text:
            raise RuntimeError(f"Unexpected diagnostics for {FMX_SRC}:\n{diag_text}")

        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=WHEEL_DIR)
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")

        run(
            [
                *cc,
                "-std=c23",
                "-O1",
                "-g",
                "-fwrapv",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                f"-I{work}",
                str(host_c),
                str(out_c),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1:halt_on_error=1"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1:halt_on_error=1"
        output = run([str(host_bin)], cwd=work, env=env)
        print(output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
