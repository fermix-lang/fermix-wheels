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
