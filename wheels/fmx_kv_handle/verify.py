#!/usr/bin/env python3
"""End-to-end ABI v1.0.1 RC FMX1 opaque-handle verification for fmx_kv_handle."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_kv_handle.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_kv_handle_abi.h"

typedef struct KvStoreMirror {
    uint64_t keys[32];
    int64_t vals[32];
    uint8_t states[32];
    uint32_t count;
    uint32_t generation;
} KvStoreMirror;

static void mirror_load(const KvStore *st, KvStoreMirror *m) {
    memcpy(m, st, sizeof(*m));
}

static void mirror_store(KvStore *st, const KvStoreMirror *m) {
    memcpy(st, m, sizeof(*m));
}

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    /* 1. Verify FMX1 ABI magic and opaque allocation (never sizeof(KvStore)!) */
    assert(kv_abi_magic() == FERMIX_VWT_MAGIC);
    uint64_t sz = kv_handle_size();
    uint64_t al = kv_handle_align();
    assert(sz >= 512U && al >= 8U);

    KvStore *st = (KvStore *)calloc(1U, (size_t)sz);
    assert(st != NULL);
    kv_init(st);
    assert(kv_len(st) == 0U && kv_generation(st) == 1U);

    /* 2. Insert 32 entries -> fill table to capacity */
    for (uint64_t k = 1U; k <= 32U; k++) {
        __fmx_res_i64_KvErr pr = kv_put(st, k * 100U, (int64_t)(k * 7U));
        assert(pr.is_ok && pr.u.ok == (int64_t)k);
    }
    assert(kv_len(st) == 32U);

    /* 3. 33rd unique key must fail with KvErr_TableFull */
    __fmx_res_i64_KvErr full_r = kv_put(st, 99999U, 123);
    assert(!full_r.is_ok && full_r.u.err == KvErr_TableFull);

    /* 4. Overwrite existing key succeeds even when full */
    __fmx_res_i64_KvErr upd_r = kv_put(st, 500U, 5555);
    assert(upd_r.is_ok && upd_r.u.ok == 32);

    /* 5. Lookup existing + missing keys */
    __fmx_res_i64_KvErr g5 = kv_get(st, 500U);
    assert(g5.is_ok && g5.u.ok == 5555);
    __fmx_res_i64_KvErr g32 = kv_get(st, 3200U);
    assert(g32.is_ok && g32.u.ok == 224);
    __fmx_res_i64_KvErr gmiss = kv_get(st, 777777U);
    assert(!gmiss.is_ok && gmiss.u.err == KvErr_NotFound);

    /* 6. Delete + tombstone reuse */
    __fmx_res_i64_KvErr del_r = kv_delete(st, 500U);
    assert(del_r.is_ok && del_r.u.ok == 31);
    assert(!kv_get(st, 500U).is_ok);
    __fmx_res_i64_KvErr reuse_r = kv_put(st, 99999U, 4242);
    assert(reuse_r.is_ok && reuse_r.u.ok == 32);
    __fmx_res_i64_KvErr gnew = kv_get(st, 99999U);
    assert(gnew.is_ok && gnew.u.ok == 4242);

    /* 7. Tampered C-ABI struct fields: fail-closed / saturating, zero wrap */
    KvStoreMirror m;
    assert(sizeof(KvStoreMirror) <= (size_t)sz);
    kv_init(st);
    mirror_load(st, &m);
    m.count = UINT32_MAX;
    m.generation = 1U;
    mirror_store(st, &m);
    assert(kv_len(st) == 32U);
    __fmx_res_i64_KvErr tamper_full = kv_put(st, 12345U, 1);
    assert(!tamper_full.is_ok && tamper_full.u.err == KvErr_TableFull);
    __fmx_res_i64_KvErr tamper_miss = kv_get(st, 12345U);
    assert(!tamper_miss.is_ok && tamper_miss.u.err == KvErr_NotFound);

    /* 8. Generation at UINT32_MAX saturates instead of wrapping to 0 */
    kv_init(st);
    mirror_load(st, &m);
    m.generation = UINT32_MAX;
    mirror_store(st, &m);
    __fmx_res_i64_KvErr genmax_put = kv_put(st, 10U, 20);
    assert(genmax_put.is_ok && genmax_put.u.ok == 1);
    assert(kv_generation(st) == UINT32_MAX);
    __fmx_res_i64_KvErr genmax_get = kv_get(st, 10U);
    assert(genmax_get.is_ok && genmax_get.u.ok == 20);

    /* 9. Delete with tampered count=0 must not underflow */
    kv_init(st);
    __fmx_res_i64_KvErr pre9 = kv_put(st, 77U, 88);
    assert(pre9.is_ok);
    mirror_load(st, &m);
    m.count = 0U;
    mirror_store(st, &m);
    __fmx_res_i64_KvErr del0 = kv_delete(st, 77U);
    assert(del0.is_ok && del0.u.ok == 0);
    assert(kv_len(st) == 0U);

    /* 10. Delete with count > cap clamps to cap before decrement */
    kv_init(st);
    __fmx_res_i64_KvErr pre10 = kv_put(st, 5U, 6);
    assert(pre10.is_ok);
    mirror_load(st, &m);
    m.count = UINT32_MAX;
    mirror_store(st, &m);
    __fmx_res_i64_KvErr delmax = kv_delete(st, 5U);
    assert(delmax.is_ok && delmax.u.ok == 31);
    assert(kv_len(st) == 31U);

    /* 11. Tampered states: unknown state bytes stay bounded by probe cap */
    kv_init(st);
    mirror_load(st, &m);
    for (int i = 0; i < 32; ++i) m.states[i] = 0xFFU;
    m.count = 32U;
    m.generation = 1U;
    mirror_store(st, &m);
    assert(kv_len(st) == 32U);
    __fmx_res_i64_KvErr gunk = kv_get(st, 1U);
    assert(!gunk.is_ok && gunk.u.err == KvErr_NotFound);
    __fmx_res_i64_KvErr punk = kv_put(st, 1U, 1);
    assert(!punk.is_ok && punk.u.err == KvErr_TableFull);

    /* 12. Free slot with tampered count=cap must not overflow count */
    kv_init(st);
    mirror_load(st, &m);
    memset(m.states, 0, sizeof(m.states));
    m.count = 32U;
    m.generation = 1U;
    mirror_store(st, &m);
    __fmx_res_i64_KvErr pfull = kv_put(st, 1U, 1);
    assert(!pfull.is_ok && pfull.u.err == KvErr_TableFull);
    assert(kv_len(st) == 32U);

    /* 13. Generation 0 fails closed across all mutating/query entry points */
    kv_init(st);
    mirror_load(st, &m);
    m.generation = 0U;
    mirror_store(st, &m);
    __fmx_res_i64_KvErr g0_put = kv_put(st, 3U, 4);
    assert(!g0_put.is_ok && g0_put.u.err == KvErr_InvalidGeneration);
    __fmx_res_i64_KvErr g0_get = kv_get(st, 3U);
    assert(!g0_get.is_ok && g0_get.u.err == KvErr_InvalidGeneration);
    __fmx_res_i64_KvErr g0_del = kv_delete(st, 3U);
    assert(!g0_del.is_ok && g0_del.u.err == KvErr_InvalidGeneration);

    free(st);
    printf("[fmx_kv_handle] PASS: FMX1 opaque handle (size=%lluB) + fallible ! KvErr ABI\n",
           (unsigned long long)sz);
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    subprocess.run(cmd, cwd=str(cwd), check=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fermix1", required=True)
    parser.add_argument("--runtime-dir", required=True)
    parser.add_argument("--cc", required=True)
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_kv_handle_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_kv_handle_{std}"
            run(
                [
                    args.fermix1,
                    "emit",
                    "--lib",
                    "--profile=freestanding",
                    f"--c-std={std}",
                    str(FMX_SRC),
                    str(td / stem),
                ],
                td,
            )
            abi_h = td / f"fmx_kv_handle_abi_{std}.h"
            run(
                [
                    args.fermix1,
                    "export-h",
                    "--profile=freestanding",
                    f"--c-std={std}",
                    str(FMX_SRC),
                    "-o",
                    str(abi_h),
                ],
                td,
            )
            h_text = abi_h.read_text(encoding="utf-8")
            c_text = (td / f"{stem}.c").read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(f"fmx_kv_handle ({std}) leaked hosted headers/symbols")
            for required in (
                "FERMIX_VWT_MAGIC",
                "typedef struct fermix_vwt_t",
                "typedef struct KvStore KvStore;",
            ):
                if required not in h_text:
                    raise RuntimeError(f"fmx_kv_handle ({std}) ABI header missing `{required}`")
            for private_field in ("keys[32]", "vals[32]", "states[32]", "uint32_t generation;"):
                if private_field in h_text:
                    raise RuntimeError(
                        f"fmx_kv_handle ({std}) ABI header leaked private field `{private_field}`"
                    )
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
                    str(td / f"{stem}.c"),
                    "-o",
                    str(td / f"{stem}.o"),
                ],
                td,
            )

        (td / "fmx_kv_handle_abi.h").write_text(
            (td / "fmx_kv_handle_abi_c99.h").read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        host_c = td / "host.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        exe = td / ("host.exe" if os.name == "nt" else "host")
        san = ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"] if os.name != "nt" else []
        run(
            [
                *cc,
                "-std=c99",
                "-O1",
                "-g",
                "-fwrapv",
                *san,
                "-Wall",
                "-Wextra",
                "-Werror",
                f"-I{td}",
                str(host_c),
                str(td / "fmx_kv_handle_c99.c"),
                "-o",
                str(exe),
            ],
            td,
        )
        run([str(exe)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
