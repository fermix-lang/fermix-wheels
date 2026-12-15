#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_xxhash (XXH32 & XXH64 vectors)."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_xxhash.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_xxhash_lib.h"

int main(void) {
    // Official Cyan4973 xxHash sanity buffer (byteGen = PRIME32_1; byteGen *= PRIME64_1)
    const uint32_t PRIME32 = 2654435761U;
    const uint64_t PRIME64 = 11400714785074694791ULL;
    uint8_t buf[240];
    uint64_t byte_gen = PRIME32;
    for (size_t i = 0; i < sizeof(buf); ++i) {
        buf[i] = (uint8_t)(byte_gen >> 56);
        byte_gen *= PRIME64;
    }

    // XXH32 vectors across empty, tail-only, 4B-chunk, and >= 16B stripe paths
    assert(xxh32(buf, 0, 0) == 0x02CC5D05U);
    assert(xxh32(buf, 0, PRIME32) == 0x36B78AE7U);
    assert(xxh32(buf, 1, 0) == 0xCF65B03EU);
    assert(xxh32(buf, 1, PRIME32) == 0xB4545AA4U);
    assert(xxh32(buf, 4, 0) == 0xA4957822U);
    assert(xxh32(buf, 4, PRIME32) == 0xA4453CBAU);
    assert(xxh32(buf, 14, 0) == 0xB4EDF2ACU);
    assert(xxh32(buf, 14, PRIME32) == 0x411B08E6U);
    assert(xxh32(buf, 101, 0) == 0xFB70AEB1U);
    assert(xxh32(buf, 101, PRIME32) == 0xFCD87E0DU);
    assert(xxh32(buf, 222, 0) == 0xF5BDB5BEU);
    assert(xxh32(buf, 222, PRIME32) == 0xE95E0A6BU);

    // XXH64 vectors across empty, tail-only, 4B/8B-chunk, and >= 32B stripe paths
    assert(xxh64(buf, 0, 0) == 0xEF46DB3751D8E999ULL);
    assert(xxh64(buf, 0, PRIME32) == 0xAC75FDA2929B17EFULL);
    assert(xxh64(buf, 1, 0) == 0xE934A84ADB052768ULL);
    assert(xxh64(buf, 1, PRIME32) == 0x5014607643A9B4C3ULL);
    assert(xxh64(buf, 4, 0) == 0xE244DDBCF81E29E4ULL);
    assert(xxh64(buf, 4, PRIME32) == 0x9C2A66164D52EBC2ULL);
    assert(xxh64(buf, 14, 0) == 0xB89B3598E0BD0A0AULL);
    assert(xxh64(buf, 14, PRIME32) == 0x9BB5720D90B3D7F1ULL);
    assert(xxh64(buf, 101, 0) == 0x99EC31474028A952ULL);
    assert(xxh64(buf, 101, PRIME32) == 0x41DF7DC1FE0A4941ULL);
    assert(xxh64(buf, 222, 0) == 0x06CC5BD930BCEC3AULL);
    assert(xxh64(buf, 222, PRIME32) == 0x0B105469DF89AF66ULL);

    // Standard ASCII vector "123456789"
    const uint8_t s_123[] = "123456789";
    assert(xxh32(s_123, 9, 0) == 0x937BAD67U);
    assert(xxh64(s_123, 9, 0) == 0x8CB841DB40E6AE83ULL);

    printf("[fmx_xxhash] PASS: XXH32 & XXH64 specification vectors (0..222B + ASCII)");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_xxhash wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_xxhash_") as td:
        work = Path(td)
        diag = work / "fmx_xxhash.diag"
        emit_prefix = work / "fmx_xxhash_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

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
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emit_prefix.with_suffix(".c")),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )
        print(run([str(host_bin)], cwd=work))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
