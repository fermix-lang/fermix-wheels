#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix IEEE 802.3 CRC-32 & RFC 3720 CRC-32C."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_crc32.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t (*fn_u64_t)(void);
typedef void (*fn_state_t)(void *);
typedef void (*fn_update_t)(void *, int64_t);
typedef int64_t (*fn_query_t)(void *);

static void *must_sym(void *handle, const char *name) {
    void *sym = dlsym(handle, name);
    if (sym == nullptr) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
        exit(1);
    }
    return sym;
}

static uint32_t run_oneshot(
    fn_u64_t fn_size,
    fn_u64_t fn_align,
    fn_state_t fn_init,
    fn_update_t fn_update,
    fn_query_t fn_finalize,
    fn_query_t fn_bytes,
    const char *msg
) {
    size_t sz = (size_t)fn_size();
    size_t al = (size_t)fn_align();
    if (al < 8) {
        al = 8;
    }
    size_t alloc_sz = ((sz + al - 1) / al) * al;
    void *st = aligned_alloc(al, alloc_sz);
    assert(st != nullptr);
    memset(st, 0, alloc_sz);

    fn_init(st);
    size_t n = strlen(msg);
    for (size_t i = 0; i < n; i++) {
        fn_update(st, (int64_t)(unsigned char)msg[i]);
    }
    int64_t processed = fn_bytes(st);
    assert((size_t)processed == n);
    uint32_t digest = (uint32_t)fn_finalize(st);
    free(st);
    return digest;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (handle == nullptr) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", argv[1], dlerror());
        return 1;
    }

    fn_u64_t fn_size = nullptr;
    fn_u64_t fn_align = nullptr;
    fn_state_t fn_init_ieee = nullptr;
    fn_state_t fn_init_c = nullptr;
    fn_update_t fn_update = nullptr;
    fn_query_t fn_finalize = nullptr;
    fn_query_t fn_bytes = nullptr;
    fn_state_t fn_reset = nullptr;

    void *s_size = must_sym(handle, "crc32_state_size");
    void *s_align = must_sym(handle, "crc32_state_align");
    void *s_ieee = must_sym(handle, "crc32_init_ieee");
    void *s_c = must_sym(handle, "crc32_init_castagnoli");
    void *s_upd = must_sym(handle, "crc32_update_byte");
    void *s_fin = must_sym(handle, "crc32_finalize");
    void *s_cnt = must_sym(handle, "crc32_bytes_processed");
    void *s_rst = must_sym(handle, "crc32_reset");

    memcpy(&fn_size, &s_size, sizeof(fn_size));
    memcpy(&fn_align, &s_align, sizeof(fn_align));
    memcpy(&fn_init_ieee, &s_ieee, sizeof(fn_init_ieee));
    memcpy(&fn_init_c, &s_c, sizeof(fn_init_c));
    memcpy(&fn_update, &s_upd, sizeof(fn_update));
    memcpy(&fn_finalize, &s_fin, sizeof(fn_finalize));
    memcpy(&fn_bytes, &s_cnt, sizeof(fn_bytes));
    memcpy(&fn_reset, &s_rst, sizeof(fn_reset));

    // 1. Official IEEE 802.3 CRC-32 vectors
    assert(
        run_oneshot(fn_size, fn_align, fn_init_ieee, fn_update, fn_finalize, fn_bytes, "")
        == 0x00000000U
    );
    assert(
        run_oneshot(fn_size, fn_align, fn_init_ieee, fn_update, fn_finalize, fn_bytes, "123456789")
        == 0xCBF43926U
    );
    assert(
        run_oneshot(
            fn_size, fn_align, fn_init_ieee, fn_update, fn_finalize, fn_bytes,
            "The quick brown fox jumps over the lazy dog"
        ) == 0x414FA339U
    );

    // 2. Official RFC 3720 Castagnoli CRC-32C vectors
    assert(
        run_oneshot(fn_size, fn_align, fn_init_c, fn_update, fn_finalize, fn_bytes, "")
        == 0x00000000U
    );
    assert(
        run_oneshot(fn_size, fn_align, fn_init_c, fn_update, fn_finalize, fn_bytes, "123456789")
        == 0xE3069283U
    );
    assert(
        run_oneshot(
            fn_size, fn_align, fn_init_c, fn_update, fn_finalize, fn_bytes,
            "The quick brown fox jumps over the lazy dog"
        ) == 0x22620404U
    );

    // 3. Multi-chunk streaming + reset reuse check
    size_t sz = (size_t)fn_size();
    size_t al = (size_t)fn_align();
    if (al < 8) {
        al = 8;
    }
    size_t alloc_sz = ((sz + al - 1) / al) * al;
    void *st = aligned_alloc(al, alloc_sz);
    assert(st != nullptr);
    fn_init_c(st);
    const char *p1 = "1234";
    const char *p2 = "56789";
    for (size_t i = 0; i < strlen(p1); i++) {
        fn_update(st, (int64_t)(unsigned char)p1[i]);
    }
    for (size_t i = 0; i < strlen(p2); i++) {
        fn_update(st, (int64_t)(unsigned char)p2[i]);
    }
    assert((uint32_t)fn_finalize(st) == 0xE3069283U);
    assert(fn_bytes(st) == 9);
    fn_reset(st);
    assert(fn_bytes(st) == 0);
    assert((uint32_t)fn_finalize(st) == 0x00000000U);
    free(st);

    dlclose(handle);
    printf("fmx_crc32 C23 ASan+UBSan PASS (state_size=%zuB align=%zuB)\n", sz, al);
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
    parser = argparse.ArgumentParser(description="Verify fmx_crc32 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_crc32_") as td:
        work = Path(td)
        diag = work / "fmx_crc32.diag"
        emit_prefix = work / "fmx_crc32_lib"
        so_path = work / "libfmx_crc32.so"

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
                "-ldl",
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        out = run([str(host_bin), str(so_path)], cwd=work)
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
