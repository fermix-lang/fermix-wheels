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

    // 4. Differential vectors vs Python hmac.new(key, msg, hashlib.sha256):
    //    key/msg lengths across 0/1/55/56/63/64/65/128/1024 boundaries.
    {
        static const size_t key_lens[] = {
            0u, 1u, 55u, 56u, 63u, 64u, 65u, 128u, 1024u,
            55u, 65u, 64u, 65u, 1u, 1024u
        };
        static const size_t msg_lens[] = {
            0u, 1u, 55u, 56u, 63u, 64u, 65u, 128u, 1024u,
            65u, 55u, 65u, 64u, 1024u, 1u
        };
        static const char *const tag_hex[] = {
            "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad",
            "a6d76548fe8ed070bb909d99999aab3123ea3de416a2d58bcefb8f867962bb86",
            "21e0d3b8fc8c814c110d69433b75814d331566592e1718d3cd922575f14334ef",
            "723ceeb2d4c4b0942d5d62c63e68e88dc6386f2da41ee6795c6cbf1856dc5b0e",
            "45f0e6089031a1792d92dbf459d2c03d3ac83b40a32325a3eb8b6de4342d6823",
            "05ddda412d58d27904355fea5a5872168f4d04282bf5e42240f6cd098bd78887",
            "8f1c476f8bf85954840a64324e049ca012c793c75f29b0d9d3b1c71dcdf801ff",
            "8f6d7fe333561a7355ac90bc3f6c97330b66d0deb5f2ab07ef6ea852d8c0b74a",
            "36c4fa768ccae2825198c317826bf565df860ac799e4dd9a0f15349c275142e2",
            "9520606fe35c56abb157f72d2b9641c0f6dfb760078f12ef5b65088a7c97f138",
            "a4c64c179d5e9172710f943f1549b3dde36b438767c8c369164387382ac83221",
            "dc74895b6780c83e1a8f7d5130e34d5e7aeed0529e35ae0e6061b8d335635f5d",
            "87a2fb0b49246d8fa3492974c8ba090d9dc419cd1487204339dc8d9422e8c2f3",
            "04378d8720f02960d19492846af3774a61b0ad8ef2be5a1f8f056b068917f647",
            "d86b39b746ac58b67e2392d8ef118858c264ad8aa77b140cfedb4eb19f5cc179",
        };
        uint8_t *kbuf = (uint8_t *)malloc(1024);
        uint8_t *mbuf = (uint8_t *)malloc(1024);
        assert(kbuf != nullptr && mbuf != nullptr);
        for (size_t i = 0; i < 1024; i++) {
            kbuf[i] = (uint8_t)(i % 251);
            mbuf[i] = (uint8_t)((i * 7 + 3) % 256);
        }
        for (size_t ci = 0; ci < sizeof(key_lens) / sizeof(key_lens[0]); ci++) {
            char got[65];
            hmac_oneshot(kbuf, key_lens[ci], mbuf, msg_lens[ci], got);
            assert(strcmp(got, tag_hex[ci]) == 0);
        }

        // Streaming differential: feed 128B key/128B message in irregular chunks.
        {
            HmacSha256State *st2 =
                (HmacSha256State *)calloc(1, sizeof(HmacSha256State));
            assert(st2 != nullptr);
            hmac_sha256_init(st2);
            size_t kpos = 0;
            const size_t kchunks[] = { 1, 7, 55, 1, 64 };
            for (size_t ki = 0; ki < sizeof(kchunks) / sizeof(kchunks[0]); ki++) {
                size_t end = kpos + kchunks[ki];
                for (; kpos < end; kpos++) {
                    assert(hmac_sha256_key_byte(st2, (int64_t)kbuf[kpos]) == 0);
                }
            }
            assert(kpos == 128);
            assert(hmac_sha256_key_finish(st2) == 0);
            size_t mpos = 0;
            const size_t mchunks[] = { 1, 6, 55, 1, 63, 2 };
            for (size_t mi = 0; mi < sizeof(mchunks) / sizeof(mchunks[0]); mi++) {
                size_t end = mpos + mchunks[mi];
                for (; mpos < end; mpos++) {
                    assert(hmac_sha256_update_byte(st2, (int64_t)mbuf[mpos]) == 0);
                }
            }
            assert(mpos == 128);
            char stream_hex[65];
            format_tag(hmac_sha256_finalize(st2), stream_hex);
            assert(strcmp(stream_hex, tag_hex[7]) == 0);
            free(st2);
        }

        // 5. Exhaustive single-bit MAC tamper rejection (all 256 tag bits).
        {
            HmacSha256Tag orig = t1;
            int64_t words[8];
            assert(sizeof(HmacSha256Tag) == sizeof(words));
            memcpy(words, &orig, sizeof(words));
            for (size_t w = 0; w < 8; w++) {
                for (int bit = 0; bit < 32; bit++) {
                    int64_t flipped[8];
                    memcpy(flipped, words, sizeof(flipped));
                    flipped[w] ^= ((int64_t)1 << bit);
                    HmacSha256Tag bad;
                    memcpy(&bad, flipped, sizeof(bad));
                    assert(hmac_sha256_verify_eq(orig, bad) == 0);
                }
            }
        }
        free(mbuf);
        free(kbuf);
    }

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
