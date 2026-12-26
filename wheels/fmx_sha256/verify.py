#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix FIPS 180-4 SHA-256."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_sha256.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_sha256_lib.h"

static void format_digest(Sha256Digest d, char out[65]) {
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

static void sha256_oneshot(const uint8_t *msg, size_t len, char out[65]) {
    Sha256State *st = (Sha256State *)calloc(1, sizeof(Sha256State));
    assert(st != nullptr);
    sha256_init(st);
    for (size_t i = 0; i < len; i++) {
        sha256_update_byte(st, (int64_t)msg[i]);
    }
    Sha256Digest d = sha256_finalize(st);
    format_digest(d, out);
    free(st);
}

int main(void) {
    char hex[65];

    // 1. Official NIST FIPS 180-4 vector: empty string ""
    sha256_oneshot((const uint8_t *)"", 0, hex);
    assert(strcmp(hex, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") == 0);

    // 2. Official NIST FIPS 180-4 vector: "abc"
    sha256_oneshot((const uint8_t *)"abc", 3, hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    // 3. Official NIST FIPS 180-4 vector: 448-bit message (padding spills to 2nd block)
    const char *v3 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256_oneshot((const uint8_t *)v3, strlen(v3), hex);
    assert(strcmp(hex, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1") == 0);

    // 4. Official NIST FIPS 180-4 vector: 1,000,000 repetitions of 'a'
    Sha256State *st = (Sha256State *)calloc(1, sizeof(Sha256State));
    assert(st != nullptr);
    sha256_init(st);
    for (int i = 0; i < 1000000; i++) {
        sha256_update_byte(st, (int64_t)'a');
    }
    format_digest(sha256_finalize(st), hex);
    assert(strcmp(hex, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0") == 0);

    // 5. Re-init & multi-chunk streaming across 55/56/64-byte block boundaries
    const char *v5 =
        "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
        "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    sha256_init(st);
    size_t v5_len = strlen(v5);
    for (size_t i = 0; i < v5_len; i++) {
        sha256_update_byte(st, (int64_t)(unsigned char)v5[i]);
    }
    format_digest(sha256_finalize(st), hex);
    assert(strcmp(hex, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1") == 0);

    // 6. Double-finalize equality (finalize must be non-destructive)
    Sha256Digest d1 = sha256_finalize(st);
    Sha256Digest d2 = sha256_finalize(st);
    assert(memcmp(&d1, &d2, sizeof(Sha256Digest)) == 0);
    format_digest(d1, hex);
    assert(strcmp(hex, "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1") == 0);

    // 7. Non-destructive incremental flow: update("a") -> finalize -> update("bc") -> finalize
    sha256_init(st);
    sha256_update_byte(st, (int64_t)'a');
    Sha256Digest da1 = sha256_finalize(st);
    Sha256Digest da2 = sha256_finalize(st);
    assert(memcmp(&da1, &da2, sizeof(Sha256Digest)) == 0);
    format_digest(da1, hex);
    assert(strcmp(hex, "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb") == 0);
    sha256_update_byte(st, (int64_t)'b');
    sha256_update_byte(st, (int64_t)'c');
    format_digest(sha256_finalize(st), hex);
    assert(strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0);

    // 8. Corrupted buf_len guard: must mask index instead of trapping OOB
    sha256_init(st);
    st->buf_len = 999;
    (void)sha256_finalize(st);
    assert(st->buf_len == 999);
    sha256_update_byte(st, (int64_t)'x');
    assert(st->buf_len == (999 & 63) + 1);

    // 9. Differential vectors vs Python hashlib.sha256 over fill(i % 251):
    //    lengths 0/1/55/56/63/64/65/128/1024 (block and padding boundaries).
    static const size_t diff_lens[] = { 0u, 1u, 55u, 56u, 63u, 64u, 65u, 128u, 1024u };
    static const char *const diff_hex[] = {
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
            "463eb28e72f82e0a96c0a4cc53690c571281131f672aa229e0d45ae59b598b59",
            "da2ae4d6b36748f2a318f23e7ab1dfdf45acdc9d049bd80e59de82a60895f562",
            "29af2686fd53374a36b0846694cc342177e428d1647515f078784d69cdb9e488",
            "fdeab9acf3710362bd2658cdc9a29e8f9c757fcf9811603a8c447cd1d9151108",
            "4bfd2c8b6f1eec7a2afeb48b934ee4b2694182027e6d0fc075074f2fabb31781",
            "471fb943aa23c511f6f72f8d1652d9c880cfa392ad80503120547703e56a2be5",
            "2bce1ba628720664be4b9fdd77aae0678e5f0f3f02fc6ff641ec879094f6a404",
    };
    uint8_t diff_buf[1024];
    for (size_t i = 0; i < sizeof(diff_buf); i++) {
        diff_buf[i] = (uint8_t)(i % 251);
    }
    for (size_t vi = 0; vi < sizeof(diff_lens) / sizeof(diff_lens[0]); vi++) {
        char out[65];
        sha256_oneshot(diff_buf, diff_lens[vi], out);
        assert(strcmp(out, diff_hex[vi]) == 0);
    }

    // Streaming differential: non-destructive finalize at 55/56/63/64/65/128
    // prefixes inside the 1024-byte message matches the corresponding hashlib vectors.
    {
        Sha256State *sst = (Sha256State *)calloc(1, sizeof(Sha256State));
        assert(sst != nullptr);
        sha256_init(sst);
        for (size_t i = 0; i < 1024; i++) {
            sha256_update_byte(sst, (int64_t)diff_buf[i]);
            if (i + 1 == 55 || i + 1 == 56 || i + 1 == 63 || i + 1 == 64
                || i + 1 == 65 || i + 1 == 128) {
                char prefix_hex[65];
                format_digest(sha256_finalize(sst), prefix_hex);
                for (size_t vi = 0; vi < sizeof(diff_lens) / sizeof(diff_lens[0]); vi++) {
                    if (diff_lens[vi] == i + 1) {
                        assert(strcmp(prefix_hex, diff_hex[vi]) == 0);
                    }
                }
            }
        }
        char final_hex[65];
        format_digest(sha256_finalize(sst), final_hex);
        assert(strcmp(final_hex, diff_hex[8]) == 0);

        // Irregular chunked streaming must match the byte-wise digest.
        sha256_init(sst);
        const size_t chunks[] = { 31, 1, 23, 64, 7, 129, 1, 500, 268 };
        size_t pos = 0;
        for (size_t ci = 0; ci < sizeof(chunks) / sizeof(chunks[0]); ci++) {
            size_t end = pos + chunks[ci];
            if (end > 1024) end = 1024;
            for (; pos < end; pos++) {
                sha256_update_byte(sst, (int64_t)diff_buf[pos]);
            }
        }
        assert(pos == 1024);
        format_digest(sha256_finalize(sst), final_hex);
        assert(strcmp(final_hex, diff_hex[8]) == 0);
        free(sst);
    }

    free(st);
    printf("fmx_sha256 C23 ASan+UBSan PASS (vectors=8, state_size=%zuB)\n", sizeof(Sha256State));
    return 0;
}
"""


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_sha256 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_sha256_") as td:
        work = Path(td)
        diag = work / "fmx_sha256.diag"
        emit_prefix = work / "fmx_sha256_lib"
        so_path = work / "libfmx_sha256.so"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        emitted_c = emit_prefix.with_suffix(".c")

        run(
            [
                *cc,
                "-shared",
                "-fPIC",
                "-std=c23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                str(emitted_c),
                f"-I{args.runtime_dir}",
                "-o",
                str(so_path),
            ],
            cwd=work,
        )

        host_c = work / "host_c.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = work / "host_c"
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
                str(host_c),
                f"-I{work}",
                f"-L{work}",
                "-lfmx_sha256",
                f"-Wl,-rpath,{work}",
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        out = run([str(host_bin)], cwd=work, env=env)
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
