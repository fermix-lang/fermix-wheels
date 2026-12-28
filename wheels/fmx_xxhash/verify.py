#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_xxhash (XXH32 & XXH64 vectors)."""

from __future__ import annotations

import argparse
import random
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_xxhash.fmx"

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF
_P32 = [2654435761, 2246822519, 3266489917, 668265263, 374761393]
_P64 = [
    11400714785074694791,
    14029467366897019727,
    1609587929392839161,
    9650029242287828579,
    2870177450012600261,
]


def _rotl(x: int, r: int, bits: int) -> int:
    mask = (1 << bits) - 1
    x &= mask
    return ((x << r) | (x >> (bits - r))) & mask


def _r32(acc: int, lane: int) -> int:
    acc = (acc + lane * _P32[1]) & _M32
    acc = _rotl(acc, 13, 32)
    return (acc * _P32[0]) & _M32


def _r64(acc: int, lane: int) -> int:
    acc = (acc + lane * _P64[1]) & _M64
    acc = _rotl(acc, 31, 64)
    return (acc * _P64[0]) & _M64


def _xxh32_ref(data: bytes, seed: int) -> int:
    n = len(data)
    p = 0
    seed &= _M32
    if n >= 16:
        v1 = (seed + _P32[0] + _P32[1]) & _M32
        v2 = (seed + _P32[1]) & _M32
        v3 = seed
        v4 = (seed - _P32[0]) & _M32
        while p <= n - 16:
            v1 = _r32(v1, int.from_bytes(data[p:p + 4], "little"))
            v2 = _r32(v2, int.from_bytes(data[p + 4:p + 8], "little"))
            v3 = _r32(v3, int.from_bytes(data[p + 8:p + 12], "little"))
            v4 = _r32(v4, int.from_bytes(data[p + 12:p + 16], "little"))
            p += 16
        h = (
            _rotl(v1, 1, 32) + _rotl(v2, 7, 32)
            + _rotl(v3, 12, 32) + _rotl(v4, 18, 32)
        ) & _M32
    else:
        h = (seed + _P32[4]) & _M32
    h = (h + n) & _M32
    while p + 4 <= n:
        h = (h + int.from_bytes(data[p:p + 4], "little") * _P32[2]) & _M32
        h = (_rotl(h, 17, 32) * _P32[3]) & _M32
        p += 4
    while p < n:
        h = (h + data[p] * _P32[4]) & _M32
        h = (_rotl(h, 11, 32) * _P32[0]) & _M32
        p += 1
    h ^= h >> 15
    h = (h * _P32[1]) & _M32
    h ^= h >> 13
    h = (h * _P32[2]) & _M32
    h ^= h >> 16
    return h & _M32


def _merge64(acc: int, val: int) -> int:
    acc ^= _r64(0, val)
    return (acc * _P64[0] + _P64[3]) & _M64


def _xxh64_ref(data: bytes, seed: int) -> int:
    n = len(data)
    p = 0
    seed &= _M64
    if n >= 32:
        v1 = (seed + _P64[0] + _P64[1]) & _M64
        v2 = (seed + _P64[1]) & _M64
        v3 = seed
        v4 = (seed - _P64[0]) & _M64
        while p <= n - 32:
            v1 = _r64(v1, int.from_bytes(data[p:p + 8], "little"))
            v2 = _r64(v2, int.from_bytes(data[p + 8:p + 16], "little"))
            v3 = _r64(v3, int.from_bytes(data[p + 16:p + 24], "little"))
            v4 = _r64(v4, int.from_bytes(data[p + 24:p + 32], "little"))
            p += 32
        h = (
            _rotl(v1, 1, 64) + _rotl(v2, 7, 64)
            + _rotl(v3, 12, 64) + _rotl(v4, 18, 64)
        ) & _M64
        h = _merge64(h, v1)
        h = _merge64(h, v2)
        h = _merge64(h, v3)
        h = _merge64(h, v4)
    else:
        h = (seed + _P64[4]) & _M64
    h = (h + n) & _M64
    while p + 8 <= n:
        k1 = _r64(0, int.from_bytes(data[p:p + 8], "little"))
        h ^= k1
        h = (_rotl(h, 27, 64) * _P64[0] + _P64[3]) & _M64
        p += 8
    if p + 4 <= n:
        h ^= (int.from_bytes(data[p:p + 4], "little") * _P64[0]) & _M64
        h = (_rotl(h, 23, 64) * _P64[1] + _P64[2]) & _M64
        p += 4
    while p < n:
        h ^= (data[p] * _P64[4]) & _M64
        h = (_rotl(h, 11, 64) * _P64[0]) & _M64
        p += 1
    h ^= h >> 33
    h = (h * _P64[1]) & _M64
    h ^= h >> 29
    h = (h * _P64[2]) & _M64
    h ^= h >> 32
    return h & _M64


def _c_u8_array(name: str, data: bytes) -> str:
    body = ", ".join(f"0x{b:02X}" for b in data) if data else "0"
    return f"static const uint8_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u32_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint32_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u64_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}ULL" for v in data) if data else "0ULL"
    return f"static const uint64_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _xxh_diff_header() -> str:
    assert _xxh32_ref(b"", 0) == 0x02CC5D05
    assert _xxh32_ref(b"", _P32[0]) == 0x36B78AE7
    assert _xxh64_ref(b"", 0) == 0xEF46DB3751D8E999
    assert _xxh64_ref(b"", _P32[0]) == 0xAC75FDA2929B17EF
    assert _xxh32_ref(b"123456789", 0) == 0x937BAD67
    assert _xxh64_ref(b"123456789", 0) == 0x8CB841DB40E6AE83

    pool = bytes(random.Random(0x184).randrange(256) for _ in range(257))
    seed32_a = 0
    seed32_b = 0x9E3779B9
    seed64_a = 0
    seed64_b = 0x9E3779B97F4A7C15
    x32_a: list[int] = []
    x32_b: list[int] = []
    x64_a: list[int] = []
    x64_b: list[int] = []
    for n in range(258):
        data = bytes(pool[(j + n) % 257] for j in range(n))
        x32_a.append(_xxh32_ref(data, seed32_a))
        x32_b.append(_xxh32_ref(data, seed32_b))
        x64_a.append(_xxh64_ref(data, seed64_a))
        x64_b.append(_xxh64_ref(data, seed64_b))
    lines = [
        "#pragma once\n",
        "#define XXH_DIFF_CASE_COUNT 258\n",
        f"#define XXH_DIFF_SEED32_B {seed32_b}U\n",
        f"#define XXH_DIFF_SEED64_B {seed64_b}ULL\n",
        _c_u8_array("xxh_diff_pool", pool),
        _c_u32_array("xxh_diff_32_s0", x32_a),
        _c_u32_array("xxh_diff_32_s1", x32_b),
        _c_u64_array("xxh_diff_64_s0", x64_a),
        _c_u64_array("xxh_diff_64_s1", x64_b),
    ]
    return "".join(lines)

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_xxhash_lib.h"
#include "xxh_diff_vectors.h"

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

    // Seeded 0..257B differential vs pure-Python XXH32/XXH64 reference
    uint8_t diff_buf[257];
    for (int n = 0; n <= 257; n++) {
        for (int j = 0; j < n; j++) {
            diff_buf[j] = xxh_diff_pool[(j + n) % 257];
        }
        assert(xxh32(diff_buf, (size_t)n, 0) == xxh_diff_32_s0[n]);
        assert(xxh32(diff_buf, (size_t)n, XXH_DIFF_SEED32_B) == xxh_diff_32_s1[n]);
        assert(xxh64(diff_buf, (size_t)n, 0) == xxh_diff_64_s0[n]);
        assert(xxh64(diff_buf, (size_t)n, XXH_DIFF_SEED64_B) == xxh_diff_64_s1[n]);
    }

    printf("[fmx_xxhash] PASS: XXH32 & XXH64 vectors (0..222B + ASCII)"
           " + seeded 0..257B differential");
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

        (work / "xxh_diff_vectors.h").write_text(_xxh_diff_header(), encoding="utf-8")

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
