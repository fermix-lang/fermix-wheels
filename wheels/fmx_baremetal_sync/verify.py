#!/usr/bin/env python3
"""End-to-end verifier for fmx_baremetal_sync (P1 primitives + emit --lib headers)."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_baremetal_sync.fmx"
E2_DOGFOOD_SRC = WHEEL_DIR / "e2_closures_dogfood.fmx"
ASM_IRQ_DOGFOOD_SRC = WHEEL_DIR / "asm_irq_dogfood.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <stdatomic.h>

#include "fmx_baremetal_sync_lib.h"

extern const uint64_t fmx_dogfood_asm_marker;

_Static_assert(sizeof(HwRingDesc) == 11, "HwRingDesc must be 11 bytes packed");
_Static_assert(_Alignof(HwRingDesc) == 1, "HwRingDesc must have alignment 1");
_Static_assert(offsetof(HwRingDesc, tag) == 0, "HwRingDesc.tag offset");
_Static_assert(offsetof(HwRingDesc, addr) == 1, "HwRingDesc.addr offset");
_Static_assert(offsetof(HwRingDesc, flags) == 9, "HwRingDesc.flags offset");
_Static_assert(sizeof(IdtGateDesc) == 16, "IdtGateDesc must be 16 bytes packed");
_Static_assert(_Alignof(IdtGateDesc) == 1, "IdtGateDesc must have alignment 1");
_Static_assert(offsetof(IdtGateDesc, offset_high) == 8, "IdtGateDesc.offset_high offset");
_Static_assert(sizeof(TicketLock) == 64, "TicketLock must be 64-byte cache-line sized");
_Static_assert(_Alignof(TicketLock) == 64, "TicketLock must be 64-byte aligned");
_Static_assert(sizeof(SeqCounter) == 64, "SeqCounter must be 64-byte cache-line sized");

typedef struct HostEnv {
    uint64_t addend;
} HostEnv;

static uint64_t host_add_cb(void *env_raw, uint64_t v) {
    const HostEnv *env = (const HostEnv *)env_raw;
    return v + env->addend;
}

static uint32_t ref_xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static uint32_t ref_bswap32(uint32_t v) {
    return (v >> 24) | ((v >> 8) & 0x0000FF00U) |
           ((v << 8) & 0x00FF0000U) | (v << 24);
}


#define CONTENTION_THREADS 4
#define CONTENTION_ITERS 4000

typedef struct TicketWorkerCtx {
    TicketLock *lock;
    int mode;
    int iters;
    int successes;
} TicketWorkerCtx;

static atomic_int g_ticket_active = 0;
static atomic_int g_ticket_violation = 0;
static atomic_uint_fast64_t g_ticket_ops = 0;

static void ticket_enter_critical(void) {
    int prev = atomic_fetch_add(&g_ticket_active, 1);
    if (prev != 0) {
        atomic_store(&g_ticket_violation, 1);
    }
    if (atomic_load(&g_ticket_active) != 1) {
        atomic_store(&g_ticket_violation, 1);
    }
    atomic_fetch_add(&g_ticket_ops, 1);
    atomic_fetch_sub(&g_ticket_active, 1);
}

static void *ticket_contention_worker(void *raw) {
    TicketWorkerCtx *ctx = (TicketWorkerCtx *)raw;
    if (ctx->mode == 0) {
        for (int i = 0; i < ctx->iters; ++i) {
            Ticket t = sync_ticket_lock_acquire(ctx->lock);
            assert(t == sync_ticket_lock_serving(ctx->lock));
            ticket_enter_critical();
            sync_ticket_lock_release(ctx->lock);
        }
        ctx->successes = ctx->iters;
    } else {
        int attempts = 0;
        while (ctx->successes < ctx->iters && attempts < ctx->iters * 10000) {
            attempts++;
            if (sync_ticket_lock_try_acquire(ctx->lock, 64) == 0) {
                ticket_enter_critical();
                sync_ticket_lock_release(ctx->lock);
                ctx->successes++;
            }
        }
    }
    return NULL;
}

static void run_ticket_contention_test(TicketLock *lock, int mode) {
    sync_ticket_lock_init(lock);
    atomic_store(&g_ticket_active, 0);
    atomic_store(&g_ticket_violation, 0);
    atomic_store(&g_ticket_ops, 0);
    pthread_t th[CONTENTION_THREADS];
    TicketWorkerCtx ctx[CONTENTION_THREADS];
    for (int i = 0; i < CONTENTION_THREADS; ++i) {
        ctx[i].lock = lock;
        ctx[i].mode = mode;
        ctx[i].iters = CONTENTION_ITERS;
        ctx[i].successes = 0;
        assert(pthread_create(&th[i], NULL, ticket_contention_worker, &ctx[i]) == 0);
    }
    for (int i = 0; i < CONTENTION_THREADS; ++i) {
        assert(pthread_join(th[i], NULL) == 0);
        assert(ctx[i].successes == CONTENTION_ITERS);
    }
    assert(atomic_load(&g_ticket_violation) == 0);
    assert(atomic_load(&g_ticket_ops) == (uint64_t)CONTENTION_THREADS * CONTENTION_ITERS);
    assert(sync_ticket_lock_serving(lock) ==
           (Ticket)((uint64_t)CONTENTION_THREADS * CONTENTION_ITERS));
}

int main(void) {
    // 1. @align(64), @packed, @offset_of, @alignof layout verification
    assert(sync_hw_layout_check() == 0);
    size_t lsz = (size_t)sync_ticket_lock_size();
    size_t lal = (size_t)sync_ticket_lock_align();
    size_t ssz = (size_t)sync_seq_counter_size();
    assert(lal == 64);
    assert(lsz == 64);
    assert(ssz == 64);

    // 2. Module-level `static var` under `raw(Mem)` + `@packed` descriptor ring
    sync_global_stats_reset();
    assert(sync_global_stats_record(7) == 7);
    assert(sync_hw_ring_write(2, 0xAB, (PhysAddr)0x0000123456789ABCULL, 0x0F01) == 0);
    assert(sync_hw_ring_write(4, 0xFF, 0, 0) == -3);
    assert(sync_hw_ring_read_addr(2) == (PhysAddr)0x0000123456789ABCULL);
    assert(sync_hw_ring_read_flags(2) == 0x0F01);
    assert(sync_hw_ring_read_addr(0) == 0);
    assert(sync_global_stats_record(0) == 8);

    // 3. Ticket lock acquire / contention try-acquire / release
    TicketLock *lock = (TicketLock *)aligned_alloc(lal, lsz);
    SeqCounter *sc = (SeqCounter *)aligned_alloc(lal, ssz);
    assert(lock != nullptr && sc != nullptr);
    memset(lock, 0xA5, lsz);
    memset(sc, 0x5A, ssz);

    sync_ticket_lock_init(lock);
    assert(sync_ticket_lock_spins(lock) == 0);
    assert(sync_ticket_lock_serving(lock) == 0);
    Ticket t0 = sync_ticket_lock_acquire(lock);
    assert(t0 == 0);
    assert(sync_ticket_lock_try_acquire(lock, 5) == -1);
    assert(sync_ticket_lock_spins(lock) == 5);
    sync_ticket_lock_release(lock);
    assert(sync_ticket_lock_serving(lock) == 1);

    assert(sync_ticket_lock_try_acquire(lock, 4) == 0);
    sync_ticket_lock_release(lock);
    assert(sync_ticket_lock_serving(lock) == 2);

    // 4. Direct `emit --lib` FmxClosure callback (from C) and lifted Fermix closure
    HostEnv env = { .addend = 19 };
    FmxClosure cb = { .fn = (FmxClosureFn)host_add_cb, .env = &env };
    uint64_t c_cb_res = sync_with_ticket_lock(lock, 23, cb);
    assert(c_cb_res == 42);
    assert(sync_ticket_lock_serving(lock) == 3);

    uint64_t fmx_lifted_res = sync_run_scaled_critical(lock, 10, 3, 5);
    assert(fmx_lifted_res == 35);
    assert(sync_ticket_lock_serving(lock) == 4);
    assert(sync_global_stats_record(0) == 10);

    // 5. SeqCounter atomic acquire/release publication + odd-epoch instability rejection
    sync_seq_init(sc, 12345ULL);
    uint64_t val = 0;
    assert(sync_seq_try_read(sc, &val) == 0);
    assert(val == 12345ULL);
    sync_seq_publish(sc, 0xCAFEBABE12345678ULL);
    assert(sync_seq_try_read(sc, &val) == 0);
    assert(val == 0xCAFEBABE12345678ULL);
    sync_seq_force_odd_for_test(sc);
    uint64_t sentinel = 0xDEADBEEFULL;
    assert(sync_seq_try_read(sc, &sentinel) == -2);
    assert(sentinel == 0xDEADBEEFULL);

    // 6. Audited @asm("bswap %0", ...) under raw(Asm) + BareMetal alias
    assert(sync_asm_bswap32(0x12345678U) == 0x78563412U);
    assert(sync_asm_bswap32(0x00000000U) == 0x00000000U);
    assert(sync_asm_bswap32(0xFFFFFFFFU) == 0xFFFFFFFFU);
    assert(sync_asm_bswap32(0xDEADBEEFU) == 0xEFBEADDEU);

    // 7. Top-level @global_asm symbol emitted from pure Fermix
    assert(fmx_dogfood_asm_marker == 0x1122334455667788ULL);

    // 8. Concurrent ticket contention (blocking acquire + CAS try_acquire)
    run_ticket_contention_test(lock, 0);
    run_ticket_contention_test(lock, 1);

    // 9. HW ring slot bounds + full-slot descriptor round-trip + stats wrap
    {
        sync_global_stats_reset();
        for (uint64_t slot = 4; slot <= 7; ++slot) {
            assert(sync_hw_ring_write(slot, 0x5A, 0x1234, 0xABCD) == -3);
            assert(sync_hw_ring_read_addr(slot) == 0);
            assert(sync_hw_ring_read_flags(slot) == 0);
        }
        assert(sync_hw_ring_write(UINT64_MAX, 0, 0, 0) == -3);
        assert(sync_hw_ring_read_addr(UINT64_MAX) == 0);
        assert(sync_hw_ring_read_flags(UINT64_MAX) == 0);
        for (uint64_t slot = 0; slot < 4; ++slot) {
            uint8_t tag = (uint8_t)(0x10 + slot);
            uint64_t addr = 0xA000000000000000ULL + slot * 0x1111ULL;
            uint16_t flags = (uint16_t)(0x1200 + slot);
            assert(sync_hw_ring_write(slot, tag, (PhysAddr)addr, flags) == 0);
            assert(sync_hw_ring_read_addr(slot) == (PhysAddr)addr);
            assert(sync_hw_ring_read_flags(slot) == flags);
        }
        assert(sync_global_stats_record(0) == 4);
        for (uint64_t slot = 0; slot < 4; ++slot) {
            uint64_t addr2 = 0xB000000000000000ULL + slot;
            assert(sync_hw_ring_write(slot, 0xFF, (PhysAddr)addr2, 0xFFFF) == 0);
            assert(sync_hw_ring_read_addr(slot) == (PhysAddr)addr2);
            assert(sync_hw_ring_read_flags(slot) == 0xFFFF);
        }
        assert(sync_global_stats_record(0) == 8);
        sync_global_stats_reset();
        assert(sync_global_stats_record(UINT64_MAX) == UINT64_MAX);
        assert(sync_global_stats_record(2) == 1);
        sync_global_stats_reset();
        assert(sync_global_stats_record(0) == 0);
    }

    // 10. Ticket lock init reset, zero-spin busy, sequential epochs & callbacks
    {
        memset(lock, 0xEE, lsz);
        sync_ticket_lock_init(lock);
        assert(sync_ticket_lock_serving(lock) == 0);
        assert(sync_ticket_lock_spins(lock) == 0);
        assert(sync_ticket_lock_try_acquire(lock, 0) == 0);
        assert(sync_ticket_lock_serving(lock) == 0);
        assert(sync_ticket_lock_spins(lock) == 0);
        sync_ticket_lock_release(lock);
        assert(sync_ticket_lock_serving(lock) == 1);

        // Zero-spin try while held fails without touching contention_spins
        Ticket held = sync_ticket_lock_acquire(lock);
        assert(held == 1);
        assert(sync_ticket_lock_try_acquire(lock, 0) == -1);
        assert(sync_ticket_lock_spins(lock) == 0);
        sync_ticket_lock_release(lock);
        assert(sync_ticket_lock_serving(lock) == 2);

        // 1000 uncontended acquire/release epochs
        for (int i = 0; i < 1000; ++i) {
            Ticket got = sync_ticket_lock_acquire(lock);
            assert(got == (Ticket)(2 + i));
            assert(sync_ticket_lock_serving(lock) == (Ticket)(2 + i));
            sync_ticket_lock_release(lock);
            assert(sync_ticket_lock_serving(lock) == (Ticket)(3 + i));
        }
        assert(sync_ticket_lock_spins(lock) == 0);

        // Boundary callbacks: scale 0, bias wrap, marker stats increment
        uint64_t ops_before = sync_global_stats_record(0);
        assert(sync_run_scaled_critical(lock, UINT64_MAX, 0, 7) == 7);
        assert(sync_global_stats_record(0) == ops_before + 1);
        assert(sync_run_scaled_critical(lock, UINT64_MAX, 2, 3) == 1);
        assert(sync_global_stats_record(0) == ops_before + 2);
        HostEnv env2 = { .addend = 19 };
        FmxClosure cb2 = { .fn = (FmxClosureFn)host_add_cb, .env = &env2 };
        assert(sync_with_ticket_lock(lock, 5, cb2) == 24);
        assert(sync_global_stats_record(0) == ops_before + 3);
    }

    // 11. SeqCounter init epoch reset, repeated publishes, odd-epoch publish
    {
        memset(sc, 0xFF, ssz);
        sync_seq_init(sc, 0);
        uint64_t rv = 99;
        assert(sync_seq_try_read(sc, &rv) == 0);
        assert(rv == 0);
        for (int i = 1; i <= 8; ++i) {
            sync_seq_publish(sc, (uint64_t)i * 1000ULL);
            assert(sync_seq_try_read(sc, &rv) == 0);
            assert(rv == (uint64_t)i * 1000ULL);
        }
        assert(sc->seq == 16);
        sync_seq_force_odd_for_test(sc);
        assert(sync_seq_try_read(sc, &rv) == -2);
        sync_seq_force_odd_for_test(sc);
        assert(sc->seq == 17);
        sync_seq_publish(sc, 0x5555ULL);
        assert((sc->seq & 1) == 1);
        rv = 0x1234;
        assert(sync_seq_try_read(sc, &rv) == -2);
        assert(rv == 0x1234);
        sync_seq_init(sc, 0xFACEULL);
        assert(sc->seq == 0);
        assert(sync_seq_try_read(sc, &rv) == 0);
        assert(rv == 0xFACEULL);
    }

    // 12. Seeded bswap32 differential over edge and random words
    {
        const uint32_t edges[8] = {0U, 1U, 0x80000000U, 0xFFFFFFFFU,
                                   0x12345678U, 0xA5A5A5A5U,
                                   0x0000FF00U, 0xFF0000FFU};
        for (int i = 0; i < 8; ++i) {
            assert(sync_asm_bswap32(edges[i]) == ref_bswap32(edges[i]));
        }
        uint32_t rng = 0xB5A91001U;
        for (int iter = 0; iter < 5000; ++iter) {
            uint32_t v = ref_xorshift32(&rng);
            assert(sync_asm_bswap32(v) == ref_bswap32(v));
            assert(sync_asm_bswap32(ref_bswap32(v)) == v);
        }
    }

    // 13. Seeded single-thread ticket-lock / spin model differential
    {
        memset(lock, 0x33, lsz);
        sync_ticket_lock_init(lock);
        uint64_t m_next = 0, m_serving = 0, m_spins = 0;
        int m_held = 0;
        uint32_t rng = 0x71C4E700U;
        for (int iter = 0; iter < 2000; ++iter) {
            uint32_t op = ref_xorshift32(&rng) % 3U;
            if (m_held == 0 && op == 0) {
                Ticket got = sync_ticket_lock_acquire(lock);
                assert(got == (Ticket)m_next);
                assert(sync_ticket_lock_serving(lock) == (Ticket)m_serving);
                m_next += 1;
                m_held = 1;
            } else if (m_held == 0) {
                uint64_t max_spins = ref_xorshift32(&rng) % 4U;
                int64_t rc = sync_ticket_lock_try_acquire(lock, max_spins);
                assert(rc == 0);
                assert(sync_ticket_lock_spins(lock) == m_spins);
                m_next += 1;
                m_held = 1;
            } else if (op == 1) {
                uint64_t max_spins = ref_xorshift32(&rng) % 6U;
                int64_t rc = sync_ticket_lock_try_acquire(lock, max_spins);
                assert(rc == -1);
                m_spins += max_spins;
                assert(sync_ticket_lock_spins(lock) == m_spins);
            } else {
                sync_ticket_lock_release(lock);
                m_serving += 1;
                assert(sync_ticket_lock_serving(lock) == (Ticket)m_serving);
                m_held = 0;
            }
        }
        if (m_held != 0) {
            sync_ticket_lock_release(lock);
            m_serving += 1;
        }
        assert(sync_ticket_lock_serving(lock) == (Ticket)m_serving);
        assert(sync_ticket_lock_spins(lock) == m_spins);
        assert(sync_ticket_lock_serving(lock) == (Ticket)m_next);
    }

    /* 9. Contention spin cap boundary contract (cap - 1, cap, cap + 1) */
    {
        const uint64_t spin_cap = 1000000000ULL;
        /* Below cap while free: acquires immediately without touching contention_spins */
        sync_ticket_lock_init(lock);
        lock->contention_spins = spin_cap - 1ULL;
        assert(sync_ticket_lock_try_acquire(lock, 16) == 0);
        assert(sync_ticket_lock_spins(lock) == spin_cap - 1ULL);
        sync_ticket_lock_release(lock);

        /* Below cap while held: increments to cap, next spin hits cap and returns ERR_BUSY */
        sync_ticket_lock_init(lock);
        lock->contention_spins = spin_cap - 1ULL;
        (void)sync_ticket_lock_acquire(lock);
        assert(sync_ticket_lock_try_acquire(lock, 16) == -1);
        assert(sync_ticket_lock_spins(lock) == spin_cap + 1ULL);

        /* At cap while held: returns ERR_BUSY immediately after 1 atomic increment */
        lock->contention_spins = spin_cap;
        assert(sync_ticket_lock_try_acquire(lock, 16) == -1);
        assert(sync_ticket_lock_spins(lock) == spin_cap + 1ULL);

        /* Above cap while held: MUST return ERR_BUSY immediately after 1 atomic increment */
        lock->contention_spins = spin_cap + 1ULL;
        assert(sync_ticket_lock_try_acquire(lock, 16) == -1);
        assert(sync_ticket_lock_spins(lock) == spin_cap + 2ULL);
        sync_ticket_lock_release(lock);
    }

    free(lock);
    free(sc);
    printf(
        "[fmx_baremetal_sync] PASS: @align(64) + @packed (11B/16B) + @offset_of/@alignof + "
        "static var + emit --lib FmxClosure/typedefs + @asm + @global_asm + atomics"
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

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        emitted_c = emit_prefix.with_suffix(".c")
        emitted_h = emit_prefix.with_suffix(".h")
        header_text = emitted_h.read_text(encoding="utf-8")

        for required_token in (
            "FMX_CLOSURE_DEFINED",
            "FmxClosure",
            "FMX_PACKED",
            "typedef uint64_t Ticket;",
            "typedef uint64_t Epoch;",
            "typedef uint64_t PhysAddr;",
            "typedef FmxClosure CriticalSectionFn;",
        ):
            if required_token not in header_text:
                raise RuntimeError(
                    f"emit --lib header missing expected token `{required_token}`:\n{header_text}"
                )

        if "lock cmpxchg8b" not in emitted_c.read_text(encoding="utf-8"):
            raise RuntimeError("emit --lib output missing atomic CAS `lock cmpxchg8b`")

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
                "-pthread",
                f"-I{work}",
                f"-I{args.runtime_dir}",
                str(host_c),
                str(emitted_c),
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        lib_out = run([str(host_bin)], cwd=work)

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

        # Also verify @interrupt / @naked / IDT vector-boundary companion dogfood
        irq_diag = work / "asm_irq_dogfood.diag"
        irq_c = work / "asm_irq_dogfood.c"
        irq_bin = work / "asm_irq_dogfood"
        run([str(args.fermix1), "check", str(ASM_IRQ_DOGFOOD_SRC), str(irq_diag)], cwd=work)
        run([str(args.fermix1), "emit", str(ASM_IRQ_DOGFOOD_SRC), str(irq_c)], cwd=work)
        irq_text = irq_c.read_text(encoding="utf-8")
        for required_token in (
            "FMX_INTERRUPT void timer_irq_handler",
            "FMX_NAKED void naked_return",
            '__asm__ __volatile__("ret")',
        ):
            if required_token not in irq_text:
                raise RuntimeError(
                    f"@interrupt/@naked dogfood C missing `{required_token}`:\n{irq_text}"
                )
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
                str(irq_c),
                str(args.runtime_dir / "fermix_std.c"),
                f"-I{args.runtime_dir}",
                "-o",
                str(irq_bin),
            ],
            cwd=work,
        )
        irq_out = run([str(irq_bin)], cwd=work)
        if "asm_irq_dogfood_passed" not in irq_out:
            raise RuntimeError(f"Unexpected @interrupt dogfood output: {irq_out!r}")
        if "__asm__(\".globl fmx_dogfood_asm_marker" not in emitted_c.read_text(encoding="utf-8"):
            raise RuntimeError("emit --lib output missing @global_asm marker")
        print(f"{lib_out} + E2 dogfood + @interrupt/@naked dogfood OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
