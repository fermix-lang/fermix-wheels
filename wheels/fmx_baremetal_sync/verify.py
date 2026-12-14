#!/usr/bin/env python3
"""End-to-end verification for fmx_baremetal_sync (@asm, atomics, E2 closures, E4 aliases)."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_baremetal_sync.fmx"
E2_DOGFOOD_SRC = WHEEL_DIR / "e2_closures_dogfood.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t (*fn_u64_t)(void);
typedef void (*fn_lock_init_t)(void *);
typedef uint64_t (*fn_lock_u64_t)(void *);
typedef int64_t (*fn_lock_try_t)(void *, uint64_t);
typedef void (*fn_lock_rel_t)(void *);
typedef void (*fn_seq_init_t)(void *, uint64_t);
typedef void (*fn_seq_pub_t)(void *, uint64_t);
typedef int64_t (*fn_seq_read_t)(void *, uint64_t *);
typedef void (*fn_seq_odd_t)(void *);
typedef uint32_t (*fn_bswap32_t)(uint32_t);

static void *must_sym(void *handle, const char *name) {
    void *sym = dlsym(handle, name);
    if (sym == nullptr) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
        exit(1);
    }
    return sym;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (handle == nullptr) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", argv[1], dlerror());
        return 1;
    }

    fn_u64_t fn_lock_size = nullptr;
    fn_u64_t fn_lock_align = nullptr;
    fn_u64_t fn_seq_size = nullptr;
    fn_lock_init_t fn_lock_init = nullptr;
    fn_lock_u64_t fn_lock_acquire = nullptr;
    fn_lock_try_t fn_lock_try = nullptr;
    fn_lock_rel_t fn_lock_release = nullptr;
    fn_lock_u64_t fn_lock_spins = nullptr;
    fn_lock_u64_t fn_lock_serving = nullptr;
    fn_seq_init_t fn_seq_init = nullptr;
    fn_seq_pub_t fn_seq_pub = nullptr;
    fn_seq_read_t fn_seq_read = nullptr;
    fn_seq_odd_t fn_seq_odd = nullptr;
    fn_bswap32_t fn_bswap32 = nullptr;

    void *s_lsize = must_sym(handle, "sync_ticket_lock_size");
    void *s_lalign = must_sym(handle, "sync_ticket_lock_align");
    void *s_ssize = must_sym(handle, "sync_seq_counter_size");
    void *s_linit = must_sym(handle, "sync_ticket_lock_init");
    void *s_lacq = must_sym(handle, "sync_ticket_lock_acquire");
    void *s_ltry = must_sym(handle, "sync_ticket_lock_try_acquire");
    void *s_lrel = must_sym(handle, "sync_ticket_lock_release");
    void *s_lspins = must_sym(handle, "sync_ticket_lock_spins");
    void *s_lserv = must_sym(handle, "sync_ticket_lock_serving");
    void *s_sinit = must_sym(handle, "sync_seq_init");
    void *s_spub = must_sym(handle, "sync_seq_publish");
    void *s_sread = must_sym(handle, "sync_seq_try_read");
    void *s_sodd = must_sym(handle, "sync_seq_force_odd_for_test");
    void *s_bswap = must_sym(handle, "sync_asm_bswap32");

    memcpy(&fn_lock_size, &s_lsize, sizeof(fn_lock_size));
    memcpy(&fn_lock_align, &s_lalign, sizeof(fn_lock_align));
    memcpy(&fn_seq_size, &s_ssize, sizeof(fn_seq_size));
    memcpy(&fn_lock_init, &s_linit, sizeof(fn_lock_init));
    memcpy(&fn_lock_acquire, &s_lacq, sizeof(fn_lock_acquire));
    memcpy(&fn_lock_try, &s_ltry, sizeof(fn_lock_try));
    memcpy(&fn_lock_release, &s_lrel, sizeof(fn_lock_release));
    memcpy(&fn_lock_spins, &s_lspins, sizeof(fn_lock_spins));
    memcpy(&fn_lock_serving, &s_lserv, sizeof(fn_lock_serving));
    memcpy(&fn_seq_init, &s_sinit, sizeof(fn_seq_init));
    memcpy(&fn_seq_pub, &s_spub, sizeof(fn_seq_pub));
    memcpy(&fn_seq_read, &s_sread, sizeof(fn_seq_read));
    memcpy(&fn_seq_odd, &s_sodd, sizeof(fn_seq_odd));
    memcpy(&fn_bswap32, &s_bswap, sizeof(fn_bswap32));

    // 1. @align(64) cache-line layout verification
    size_t lsz = (size_t)fn_lock_size();
    size_t lal = (size_t)fn_lock_align();
    size_t ssz = (size_t)fn_seq_size();
    assert(lal == 64);
    assert(lsz >= 64 && (lsz % 64) == 0);
    assert(ssz >= 64 && (ssz % 64) == 0);

    void *lock = aligned_alloc(lal, lsz);
    void *sc = aligned_alloc(lal, ssz);
    assert(lock != nullptr && sc != nullptr);
    memset(lock, 0xA5, lsz);
    memset(sc, 0x5A, ssz);

    // 2. Ticket lock acquire / contention try-acquire / release
    fn_lock_init(lock);
    assert(fn_lock_spins(lock) == 0);
    assert(fn_lock_serving(lock) == 0);
    uint64_t t0 = fn_lock_acquire(lock);
    assert(t0 == 0);
    // Lock is currently held: bounded try-acquire must spin 5 times and return ERR_BUSY (-1)
    assert(fn_lock_try(lock, 5) == -1);
    assert(fn_lock_spins(lock) == 5);
    fn_lock_release(lock);
    assert(fn_lock_serving(lock) == 1);

    // Uncontended try-acquire must succeed immediately
    assert(fn_lock_try(lock, 4) == 0);
    fn_lock_release(lock);
    assert(fn_lock_serving(lock) == 2);

    // 3. SeqCounter atomic acquire/release publication + odd-epoch instability rejection
    fn_seq_init(sc, 12345ULL);
    uint64_t val = 0;
    assert(fn_seq_read(sc, &val) == 0);
    assert(val == 12345ULL);
    fn_seq_pub(sc, 0xCAFEBABE12345678ULL);
    assert(fn_seq_read(sc, &val) == 0);
    assert(val == 0xCAFEBABE12345678ULL);
    fn_seq_odd(sc);
    uint64_t sentinel = 0xDEADBEEFULL;
    assert(fn_seq_read(sc, &sentinel) == -2);
    assert(sentinel == 0xDEADBEEFULL);

    // 4. Audited @asm("bswap %0", ...) under raw(Asm) + BareMetal alias
    assert(fn_bswap32(0x12345678U) == 0x78563412U);
    assert(fn_bswap32(0x00000000U) == 0x00000000U);
    assert(fn_bswap32(0xFFFFFFFFU) == 0xFFFFFFFFU);
    assert(fn_bswap32(0xDEADBEEFU) == 0xEFBEADDEU);

    free(lock);
    free(sc);
    dlclose(handle);
    printf(
        "[fmx_baremetal_sync] PASS: @align(64) (lock=%zuB seq=%zuB) + @asm bswap/pause + "
        "atomics + E4 BareMetal/SyncCaps aliases",
        lsz, ssz
    );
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
    parser = argparse.ArgumentParser(description="Verify fmx_baremetal_sync wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_baremetal_sync_") as td:
        work = Path(td)
        diag = work / "fmx_baremetal_sync.diag"
        emit_prefix = work / "fmx_baremetal_sync_lib"
        so_path = work / "libfmx_baremetal_sync.so"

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

        lib_out = run([str(host_bin), str(so_path)], cwd=work)

        # Also verify companion E2 stack closures + top-level type aliases + E4 + @asm program
        e2_diag = work / "e2_closures_dogfood.diag"
        e2_c = work / "e2_closures_dogfood.c"
        e2_bin = work / "e2_closures_dogfood"
        run([str(args.fermix1), "check", str(E2_DOGFOOD_SRC), str(e2_diag)], cwd=work)
        run([str(args.fermix1), "emit", str(E2_DOGFOOD_SRC), str(e2_c)], cwd=work)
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
                str(e2_c),
                str(args.runtime_dir / "fermix_std.c"),
                f"-I{args.runtime_dir}",
                "-o",
                str(e2_bin),
            ],
            cwd=work,
        )
        e2_out = run([str(e2_bin)], cwd=work)
        if "e2_closures_e4_caps_asm_dogfood_passed" not in e2_out:
            raise RuntimeError(f"Unexpected E2 dogfood output: {e2_out!r}")
        print(f"{lib_out} + E2 stack closures OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
