#!/usr/bin/env python3
"""End-to-end adversarial and freestanding C89/C99/C23 verifier for fmx_spsc."""

from __future__ import annotations

import argparse
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_spsc.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(
    r"#\s*include\s*<(?:stdio|stdlib|string|pthread)\.h>|\b(?:malloc|calloc|realloc|free|printf)\s*\("
)

HOST_C_SOURCE = r"""
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint64_t (*fn_u64_t)(void);
typedef void (*fn_state_t)(void *);
typedef uint64_t (*fn_query_u64_t)(void *);
typedef int64_t (*fn_query_i64_t)(void *);
typedef int64_t (*fn_push_t)(void *, uint64_t);
typedef int64_t (*fn_pop_t)(void *, uint64_t *);
typedef int64_t (*fn_peek_t)(void *, uint64_t, uint64_t *);
typedef void (*fn_set_cursors_t)(void *, uint64_t, uint64_t);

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

    fn_u64_t fn_size = nullptr;
    fn_u64_t fn_align = nullptr;
    fn_u64_t fn_cap = nullptr;
    fn_state_t fn_init = nullptr;
    fn_state_t fn_reset = nullptr;
    fn_query_u64_t fn_len = nullptr;
    fn_query_u64_t fn_free = nullptr;
    fn_query_i64_t fn_is_empty = nullptr;
    fn_query_i64_t fn_is_full = nullptr;
    fn_query_u64_t fn_dropped = nullptr;
    fn_push_t fn_push = nullptr;
    fn_pop_t fn_pop = nullptr;
    fn_peek_t fn_peek = nullptr;
    fn_set_cursors_t fn_set_cursors = nullptr;

    void *s_size = must_sym(handle, "spsc_state_size");
    void *s_align = must_sym(handle, "spsc_state_align");
    void *s_cap = must_sym(handle, "spsc_capacity");
    void *s_init = must_sym(handle, "spsc_init");
    void *s_reset = must_sym(handle, "spsc_reset");
    void *s_len = must_sym(handle, "spsc_len");
    void *s_free = must_sym(handle, "spsc_free");
    void *s_empty = must_sym(handle, "spsc_is_empty");
    void *s_full = must_sym(handle, "spsc_is_full");
    void *s_drop = must_sym(handle, "spsc_dropped");
    void *s_push = must_sym(handle, "spsc_push");
    void *s_pop = must_sym(handle, "spsc_try_pop");
    void *s_peek = must_sym(handle, "spsc_peek");
    void *s_cursors = must_sym(handle, "spsc_debug_set_cursors");

    memcpy(&fn_size, &s_size, sizeof(fn_size));
    memcpy(&fn_align, &s_align, sizeof(fn_align));
    memcpy(&fn_cap, &s_cap, sizeof(fn_cap));
    memcpy(&fn_init, &s_init, sizeof(fn_init));
    memcpy(&fn_reset, &s_reset, sizeof(fn_reset));
    memcpy(&fn_len, &s_len, sizeof(fn_len));
    memcpy(&fn_free, &s_free, sizeof(fn_free));
    memcpy(&fn_is_empty, &s_empty, sizeof(fn_is_empty));
    memcpy(&fn_is_full, &s_full, sizeof(fn_is_full));
    memcpy(&fn_dropped, &s_drop, sizeof(fn_dropped));
    memcpy(&fn_push, &s_push, sizeof(fn_push));
    memcpy(&fn_pop, &s_pop, sizeof(fn_pop));
    memcpy(&fn_peek, &s_peek, sizeof(fn_peek));
    memcpy(&fn_set_cursors, &s_cursors, sizeof(fn_set_cursors));

    size_t sz = (size_t)fn_size();
    size_t al = (size_t)fn_align();
    if (al < 8) {
        al = 8;
    }
    size_t alloc_sz = ((sz + al - 1) / al) * al;
    void *q = aligned_alloc(al, alloc_sz);
    assert(q != nullptr);
    memset(q, 0xA5, alloc_sz);

    uint64_t cap = fn_cap();
    assert(cap == 64);

    int cases = 0;

    // 1. Freshly initialized invariants & empty rejections (out_val untouched)
    fn_init(q);
    assert(fn_len(q) == 0);
    assert(fn_free(q) == cap);
    assert(fn_is_empty(q) == 1);
    assert(fn_is_full(q) == 0);
    assert(fn_dropped(q) == 0);
    uint64_t out = 0xDEADBEEFULL;
    assert(fn_pop(q, &out) == -2);
    assert(out == 0xDEADBEEFULL);
    assert(fn_peek(q, 0, &out) == -3);
    assert(out == 0xDEADBEEFULL);
    assert(fn_peek(q, UINT64_MAX, &out) == -3);
    assert(out == 0xDEADBEEFULL);
    cases += 4;

    // 2. Fill to exact capacity + full rejection + dropped counter
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_push(q, 0x10000000ULL + i) == 0);
        assert(fn_len(q) == i + 1);
        assert(fn_free(q) == cap - (i + 1));
    }
    assert(fn_is_full(q) == 1);
    assert(fn_is_empty(q) == 0);
    assert(fn_push(q, 999999ULL) == -1);
    assert(fn_push(q, 888888ULL) == -1);
    assert(fn_dropped(q) == 2);
    cases += 5;

    // 3. Peek every offset + OOB offsets preserve out_val
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_peek(q, i, &out) == 0);
        assert(out == 0x10000000ULL + i);
    }
    out = 0x55AA1122ULL;
    assert(fn_peek(q, cap, &out) == -3 && out == 0x55AA1122ULL);
    assert(fn_peek(q, UINT64_MAX, &out) == -3 && out == 0x55AA1122ULL);
    cases += 3;

    // 4. Drain all 64 in strict FIFO order
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_pop(q, &out) == 0);
        assert(out == 0x10000000ULL + i);
    }
    assert(fn_is_empty(q) == 1);
    assert(fn_pop(q, &out) == -2);
    cases += 2;

    // 5. Multi-wraparound stress test (5,000+ items across prime batch sizes)
    const uint64_t batches[] = {1, 3, 7, 13, 17, 31, 63, 64};
    uint64_t next_in = 1;
    uint64_t next_out = 1;
    for (int round = 0; round < 400; round++) {
        uint64_t b = batches[round % 8];
        for (uint64_t k = 0; k < b; k++) {
            if (fn_is_full(q) == 0) {
                assert(fn_push(q, next_in * 0x9E3779B97F4A7C15ULL) == 0);
                next_in++;
            }
        }
        uint64_t pop_n = batches[(round + 3) % 8];
        for (uint64_t k = 0; k < pop_n; k++) {
            if (fn_is_empty(q) == 0) {
                assert(fn_pop(q, &out) == 0);
                assert(out == next_out * 0x9E3779B97F4A7C15ULL);
                next_out++;
            }
        }
    }
    while (fn_is_empty(q) == 0) {
        assert(fn_pop(q, &out) == 0);
        assert(out == next_out * 0x9E3779B97F4A7C15ULL);
        next_out++;
    }
    assert(next_in == next_out);
    assert(next_in > 5000);
    cases += 1;

    // 6. Single-element ping-pong across 512 wraparounds
    for (uint64_t i = 0; i < 512; i++) {
        uint64_t v = 0xBADC0FFEULL ^ (i * 0x10001ULL);
        assert(fn_push(q, v) == 0);
        assert(fn_len(q) == 1 && fn_free(q) == cap - 1);
        assert(fn_peek(q, 0, &out) == 0 && out == v);
        assert(fn_pop(q, &out) == 0 && out == v);
        assert(fn_is_empty(q) == 1);
    }
    cases += 1;

    // 7. Alternating full fill / half drain / refill stress
    fn_reset(q);
    uint64_t seq_in = 0;
    uint64_t seq_out = 0;
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_push(q, seq_in++) == 0);
    }
    for (int cycle = 0; cycle < 32; cycle++) {
        assert(fn_is_full(q) == 1);
        for (uint64_t k = 0; k < 32; k++) {
            assert(fn_pop(q, &out) == 0 && out == seq_out++);
        }
        assert(fn_len(q) == 32 && fn_free(q) == 32);
        for (uint64_t k = 0; k < 32; k++) {
            assert(fn_push(q, seq_in++) == 0);
        }
        assert(fn_push(q, 0xBADULL) == -1);
    }
    assert(fn_dropped(q) == 32);
    while (fn_is_empty(q) == 0) {
        assert(fn_pop(q, &out) == 0 && out == seq_out++);
    }
    assert(seq_in == seq_out);
    cases += 2;

    // 8. Monotonic u64 counter wraparound across exact UINT64_MAX -> 0
    fn_reset(q);
    assert(fn_dropped(q) == 0);
    fn_set_cursors(q, UINT64_MAX, UINT64_MAX);
    assert(fn_is_empty(q) == 1 && fn_len(q) == 0 && fn_free(q) == cap);
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_push(q, 0xCAFE0000ULL + i) == 0);
    }
    assert(fn_is_full(q) == 1 && fn_push(q, 0ULL) == -1);
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_peek(q, i, &out) == 0 && out == 0xCAFE0000ULL + i);
    }
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_pop(q, &out) == 0 && out == 0xCAFE0000ULL + i);
    }
    assert(fn_is_empty(q) == 1 && fn_pop(q, &out) == -2);
    cases += 3;

    // 9. Corrupted cursor invariant rejection (tail - head > CAP) & clamping
    fn_set_cursors(q, 0, cap + 5);
    assert(fn_len(q) == cap);
    assert(fn_free(q) == 0);
    assert(fn_is_full(q) == 1);
    assert(fn_is_empty(q) == 0);
    out = 0x1337C0DEULL;
    assert(fn_push(q, 1) == -4);
    assert(fn_pop(q, &out) == -4 && out == 0x1337C0DEULL);
    assert(fn_peek(q, 0, &out) == -4 && out == 0x1337C0DEULL);
    fn_reset(q);
    assert(fn_dropped(q) == 0);
    assert(fn_push(q, 42) == 0);
    assert(fn_pop(q, &out) == 0 && out == 42);
    cases += 4;

    // 10. Tampered struct: head > tail with non-wrappable span -> fail-closed
    fn_set_cursors(q, 100, 0);
    assert(fn_len(q) == cap);
    assert(fn_free(q) == 0);
    assert(fn_is_full(q) == 1);
    assert(fn_is_empty(q) == 0);
    out = 0xA1A2A3A4ULL;
    assert(fn_push(q, 1) == -4);
    assert(fn_dropped(q) == 0);
    assert(fn_pop(q, &out) == -4 && out == 0xA1A2A3A4ULL);
    assert(fn_peek(q, 0, &out) == -4 && out == 0xA1A2A3A4ULL);
    assert(fn_peek(q, UINT64_MAX, &out) == -4 && out == 0xA1A2A3A4ULL);
    cases += 5;

    // 11. Tampered struct: span just beyond the CAP-wide wraparound window
    fn_set_cursors(q, UINT64_MAX - 64, 0);
    assert(fn_len(q) == cap);
    assert(fn_free(q) == 0);
    assert(fn_is_full(q) == 1);
    assert(fn_is_empty(q) == 0);
    out = 0xB1B2B3B4ULL;
    assert(fn_push(q, 7) == -4);
    assert(fn_pop(q, &out) == -4 && out == 0xB1B2B3B4ULL);
    assert(fn_peek(q, 0, &out) == -4 && out == 0xB1B2B3B4ULL);
    fn_set_cursors(q, UINT64_MAX, cap);
    assert(fn_len(q) == cap);
    assert(fn_free(q) == 0);
    assert(fn_is_full(q) == 1);
    assert(fn_is_empty(q) == 0);
    out = 0xC1C2C3C4ULL;
    assert(fn_push(q, 8) == -4);
    assert(fn_pop(q, &out) == -4 && out == 0xC1C2C3C4ULL);
    assert(fn_peek(q, 0, &out) == -4 && out == 0xC1C2C3C4ULL);
    cases += 7;

    // 12. Valid wraparound states at the exact CAP boundary stay functional
    fn_reset(q);
    fn_set_cursors(q, UINT64_MAX, UINT64_MAX);
    assert(fn_is_empty(q) == 1 && fn_len(q) == 0 && fn_free(q) == cap);
    assert(fn_push(q, 0xFEEDF00DULL) == 0);
    assert(fn_len(q) == 1 && fn_free(q) == cap - 1);
    assert(fn_is_empty(q) == 0 && fn_is_full(q) == 0);
    assert(fn_push(q, 0x0D15EA5EULL) == 0);
    assert(fn_len(q) == 2 && fn_free(q) == cap - 2);
    assert(fn_peek(q, 0, &out) == 0 && out == 0xFEEDF00DULL);
    assert(fn_peek(q, 1, &out) == 0 && out == 0x0D15EA5EULL);
    out = 0x5151ULL;
    assert(fn_peek(q, 2, &out) == -3 && out == 0x5151ULL);
    assert(fn_pop(q, &out) == 0 && out == 0xFEEDF00DULL);
    assert(fn_pop(q, &out) == 0 && out == 0x0D15EA5EULL);
    assert(fn_is_empty(q) == 1 && fn_len(q) == 0 && fn_free(q) == cap);
    cases += 6;

    fn_reset(q);
    fn_set_cursors(q, UINT64_MAX - 63, UINT64_MAX - 63);
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_push(q, 0xABCD0000ULL + i) == 0);
    }
    assert(fn_len(q) == cap && fn_free(q) == 0);
    assert(fn_is_full(q) == 1 && fn_is_empty(q) == 0);
    assert(fn_push(q, 0ULL) == -1);
    assert(fn_peek(q, 0, &out) == 0 && out == 0xABCD0000ULL);
    assert(fn_peek(q, 63, &out) == 0 && out == 0xABCD0000ULL + 63);
    out = 0x7777ULL;
    assert(fn_peek(q, 64, &out) == -3 && out == 0x7777ULL);
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_pop(q, &out) == 0 && out == 0xABCD0000ULL + i);
    }
    assert(fn_is_empty(q) == 1 && fn_pop(q, &out) == -2);
    cases += 5;

    // 13. Direct struct memory tamper (head/tail) fail-closed + reset recovery
    assert(sz == cap * sizeof(uint64_t) + 3 * sizeof(uint64_t));
    fn_init(q);
    uint64_t bad_head = 100;
    uint64_t bad_tail = 0;
    memcpy((unsigned char *)q + sz - 3 * sizeof(uint64_t), &bad_head, sizeof(bad_head));
    memcpy((unsigned char *)q + sz - 2 * sizeof(uint64_t), &bad_tail, sizeof(bad_tail));
    out = 0x42424242ULL;
    assert(fn_len(q) == cap && fn_free(q) == 0);
    assert(fn_is_full(q) == 1 && fn_is_empty(q) == 0);
    assert(fn_push(q, 9) == -4);
    assert(fn_pop(q, &out) == -4 && out == 0x42424242ULL);
    assert(fn_peek(q, 0, &out) == -4 && out == 0x42424242ULL);
    fn_reset(q);
    assert(fn_len(q) == 0 && fn_free(q) == cap);
    assert(fn_is_empty(q) == 1 && fn_is_full(q) == 0);
    assert(fn_push(q, 77) == 0);
    assert(fn_pop(q, &out) == 0 && out == 77);
    cases += 6;

    fn_init(q);
    bad_head = 0;
    bad_tail = UINT64_MAX;
    memcpy((unsigned char *)q + sz - 3 * sizeof(uint64_t), &bad_head, sizeof(bad_head));
    memcpy((unsigned char *)q + sz - 2 * sizeof(uint64_t), &bad_tail, sizeof(bad_tail));
    out = 0x43434343ULL;
    assert(fn_len(q) == cap && fn_free(q) == 0);
    assert(fn_is_full(q) == 1 && fn_is_empty(q) == 0);
    assert(fn_push(q, 1) == -4);
    assert(fn_pop(q, &out) == -4 && out == 0x43434343ULL);
    assert(fn_peek(q, 0, &out) == -4 && out == 0x43434343ULL);
    assert(fn_peek(q, UINT64_MAX, &out) == -4 && out == 0x43434343ULL);
    cases += 5;

    // 14. Direct struct memory tamper: dropped counter saturates on full push
    fn_init(q);
    uint64_t sat_dropped = UINT64_MAX;
    memcpy((unsigned char *)q + sz - sizeof(uint64_t), &sat_dropped, sizeof(sat_dropped));
    for (uint64_t i = 0; i < cap; i++) {
        assert(fn_push(q, i) == 0);
    }
    assert(fn_is_full(q) == 1);
    assert(fn_dropped(q) == UINT64_MAX);
    assert(fn_push(q, 0xDEADULL) == -1);
    assert(fn_dropped(q) == UINT64_MAX);
    assert(fn_pop(q, &out) == 0 && out == 0);
    cases += 2;

    free(q);
    dlclose(handle);
    printf(
        "fmx_spsc C23 ASan+UBSan + freestanding c89/c99/c23 PASS "
        "(cases=%d, wrapped_items=%llu, state_size=%zuB align=%zuB)\n",
        cases, (unsigned long long)(next_in - 1), sz, al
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


def verify_freestanding_stds(fermix1: Path, cc: list[str], work: Path) -> None:
    for std in ("c89", "c99", "c23"):
        stem = f"fmx_spsc_fs_{std}"
        run(
            [
                str(fermix1),
                "emit",
                "--lib",
                "--profile=freestanding",
                f"--c-std={std}",
                str(FMX_SRC),
                str(work / stem),
            ],
            cwd=work,
        )
        c_file = work / f"{stem}.c"
        c_text = c_file.read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c_text):
            raise RuntimeError(f"fmx_spsc ({std}) leaked hosted headers/symbols")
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
                str(c_file),
                "-o",
                str(work / f"{stem}.o"),
            ],
            cwd=work,
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_spsc wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_spsc_") as td:
        work = Path(td)
        diag = work / "fmx_spsc.diag"
        emit_prefix = work / "fmx_spsc_lib"
        so_path = work / "libfmx_spsc.so"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        verify_freestanding_stds(args.fermix1, cc, work)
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
