#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_pid_fixed."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_pid_fixed.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_pid_fixed_lib.h"

#define Q16(x) ((int32_t)((x) * 65536.0))

static int32_t ref_clamp_i32(int64_t v, int32_t lo, int32_t hi) {
    if (v < (int64_t)lo) {
        return lo;
    }
    if (v > (int64_t)hi) {
        return hi;
    }
    return (int32_t)v;
}

static int32_t ref_sat_add32(int32_t a, int32_t b) {
    return ref_clamp_i32((int64_t)a + (int64_t)b, INT32_MIN, INT32_MAX);
}

static int32_t ref_sat_sub32(int32_t a, int32_t b) {
    return ref_clamp_i32((int64_t)a - (int64_t)b, INT32_MIN, INT32_MAX);
}

static int32_t ref_mul_sat(int32_t a, int32_t b) {
    int64_t prod = (int64_t)a * (int64_t)b;
    return ref_clamp_i32((prod + 32768) >> 16, INT32_MIN, INT32_MAX);
}

static int32_t ref_div_sat(int32_t num, int32_t den) {
    if (den == 0) {
        if (num > 0) {
            return INT32_MAX;
        }
        if (num < 0) {
            return INT32_MIN;
        }
        return 0;
    }
    int64_t scaled = (int64_t)num * 65536;
    return ref_clamp_i32(scaled / (int64_t)den, INT32_MIN, INT32_MAX);
}

static uint32_t ref_xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int32_t ref_pid_step(PidQ16State *sh, int32_t sp, int32_t meas, int32_t manual_out) {
    if (sh->mode == 0) {
        int32_t clamped = ref_clamp_i32(manual_out, sh->out_min, sh->out_max);
        sh->prev_meas = meas;
        sh->last_out = clamped;
        sh->initialized = 1;
        return clamped;
    }
    int32_t err = ref_sat_sub32(sp, meas);
    int32_t p_term = ref_mul_sat(sh->kp, err);
    int32_t d_term = 0;
    if (sh->initialized != 0) {
        int32_t d_meas = ref_sat_sub32(meas, sh->prev_meas);
        int32_t rate = ref_div_sat(d_meas, sh->dt);
        int32_t kd_rate = ref_mul_sat(sh->kd, rate);
        d_term = ref_sat_sub32(0, kd_rate);
    }
    int32_t ki_err = ref_mul_sat(sh->ki, err);
    int32_t i_delta = ref_mul_sat(ki_err, sh->dt);
    int32_t pd = ref_sat_add32(p_term, d_term);
    int32_t pre_u = ref_sat_add32(pd, sh->integrator);
    uint8_t allow_int = 1;
    if (pre_u >= sh->out_max && i_delta > 0) {
        allow_int = 0;
    }
    if (pre_u <= sh->out_min && i_delta < 0) {
        allow_int = 0;
    }
    if (allow_int != 0) {
        int32_t next_i = ref_sat_add32(sh->integrator, i_delta);
        sh->integrator = ref_clamp_i32(next_i, sh->out_min, sh->out_max);
    }
    int32_t raw_u = ref_sat_add32(pd, sh->integrator);
    int32_t u = ref_clamp_i32(raw_u, sh->out_min, sh->out_max);
    sh->prev_meas = meas;
    sh->last_out = u;
    sh->initialized = 1;
    return u;
}

static int64_t ref_pid_set_mode(PidQ16State *sh, uint8_t new_mode, int32_t cur, int32_t man) {
    if (new_mode != 0 && new_mode != 1) {
        return -3;
    }
    int32_t clamped = ref_clamp_i32(man, sh->out_min, sh->out_max);
    if (sh->mode == 0 && new_mode == 1) {
        sh->integrator = clamped;
        sh->prev_meas = cur;
        sh->last_out = clamped;
        sh->initialized = 1;
    } else if (new_mode == 0) {
        sh->last_out = clamped;
    }
    sh->mode = new_mode;
    return 0;
}

static int64_t ref_pid_set_limits(PidQ16State *sh, int32_t lo, int32_t hi) {
    if (lo > hi) {
        return -2;
    }
    sh->out_min = lo;
    sh->out_max = hi;
    sh->integrator = ref_clamp_i32(sh->integrator, lo, hi);
    sh->last_out = ref_clamp_i32(sh->last_out, lo, hi);
    return 0;
}

static void assert_pid_equal(const PidQ16State *a, const PidQ16State *b) {
    assert(a->kp == b->kp);
    assert(a->ki == b->ki);
    assert(a->kd == b->kd);
    assert(a->dt == b->dt);
    assert(a->out_min == b->out_min);
    assert(a->out_max == b->out_max);
    assert(a->integrator == b->integrator);
    assert(a->prev_meas == b->prev_meas);
    assert(a->last_out == b->last_out);
    assert(a->mode == b->mode);
    assert(a->initialized == b->initialized);
}

int main(void) {
    // 1. Q16.16 saturating multiplication edge cases
    assert(pid_q16_mul_sat(Q16(2.5), Q16(4.0)) == Q16(10.0));
    assert(pid_q16_mul_sat(Q16(-1.5), Q16(2.0)) == Q16(-3.0));
    assert(pid_q16_mul_sat(INT32_MAX, Q16(2.0)) == INT32_MAX);
    assert(pid_q16_mul_sat(INT32_MIN, Q16(2.0)) == INT32_MIN);

    // 2. Init parameter validation
    PidQ16State pid;
    assert(pid_q16_init(&pid, Q16(1.0), Q16(0.5), Q16(0.1), 0, Q16(-10.0), Q16(10.0)) == -1);
    assert(pid_q16_init(&pid, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.1), Q16(10.0), Q16(-10.0)) == -2);

    // 3. Derivative-on-measurement: setpoint step causes ZERO derivative kick!
    // kp=1.0, ki=0.0, kd=2.0, dt=0.5, limits=[-100, 100]
    assert(
        pid_q16_init(&pid, Q16(1.0), Q16(0.0), Q16(2.0), Q16(0.5), Q16(-100.0), Q16(100.0)) == 0
    );
    // Step 1: sp=0, meas=0 -> u=0 (initializes prev_meas=0)
    assert(pid_q16_step(&pid, Q16(0.0), Q16(0.0), 0) == 0);
    // Step 2: sudden setpoint jump sp=10.0 while meas stays 0.0 -> only P=10.0, D=0!
    int32_t u_step = pid_q16_step(&pid, Q16(10.0), Q16(0.0), 0);
    assert(u_step == Q16(10.0));
    // Step 3: meas rises 0->2 (d_meas=2, dt=0.5 -> rate=4, D=-8, P=8) -> u=0
    int32_t u_damp = pid_q16_step(&pid, Q16(10.0), Q16(2.0), 0);
    assert(u_damp == Q16(0.0));

    // 4. Anti-windup saturation test
    // kp=2.0, ki=1.0, kd=0.0, dt=1.0, limits=[-10, 10]
    assert(pid_q16_init(&pid, Q16(2.0), Q16(1.0), Q16(0.0), Q16(1.0), Q16(-10.0), Q16(10.0)) == 0);
    // Large persistent error (sp=20, meas=0 -> P=40 >= 10): saturates at 10, I stays 0
    for (int i = 0; i < 20; ++i) {
        int32_t u = pid_q16_step(&pid, Q16(20.0), Q16(0.0), 0);
        assert(u == Q16(10.0));
    }
    assert(pid.integrator == 0); // Anti-windup prevented integrator windup!

    // Once error reverses (sp=0, meas=5 -> err=-5, P=-10), controller responds immediately
    int32_t u_rev = pid_q16_step(&pid, Q16(0.0), Q16(5.0), 0);
    assert(u_rev == Q16(-10.0));

    // 5. Bump-less MANUAL -> AUTO mode switch
    assert(pid_q16_init(&pid, Q16(1.5), Q16(0.5), Q16(1.0), Q16(0.5), Q16(-10.0), Q16(10.0)) == 0);
    assert(pid_q16_set_mode(&pid, 2, Q16(5.0), Q16(3.5)) == -3);
    assert(pid_q16_set_mode(&pid, 0, Q16(5.0), Q16(3.5)) == 0);
    assert(pid_q16_step(&pid, Q16(5.0), Q16(5.0), Q16(3.5)) == Q16(3.5));

    // Switch MANUAL -> AUTO at current_meas=5.0, manual_out=3.5
    assert(pid_q16_set_mode(&pid, 1, Q16(5.0), Q16(3.5)) == 0);
    // First AUTO step at sp=5.0, meas=5.0 -> P=0, D=0, I=3.5 -> exact bumpless output 3.5!
    assert(pid_q16_step(&pid, Q16(5.0), Q16(5.0), 0) == Q16(3.5));

    // 6. Closed-loop first-order plant convergence + bounded batch execution
    // Plant: y[k+1] = y[k] + 0.25 * u[k]
    assert(
        pid_q16_init(&pid, Q16(1.0), Q16(0.5), Q16(0.05), Q16(0.25), Q16(-10.0), Q16(10.0)) == 0
    );
    int32_t y = 0;
    int32_t sp = Q16(4.0);
    for (int k = 0; k < 40; ++k) {
        int32_t u = pid_q16_step(&pid, sp, y, 0);
        y += pid_q16_mul_sat(Q16(0.25), u);
    }
    int32_t final_err = sp - y;
    if (final_err < 0) final_err = -final_err;
    assert(final_err < Q16(0.05));

    // Batch check + length mismatch rejection
    pid_q16_reset(&pid);
    int32_t sps[4] = {Q16(1.0), Q16(1.0), Q16(1.0), Q16(1.0)};
    int32_t ms[4] = {0, 0, 0, 0};
    int32_t os[4] = {0, 0, 0, 0};
    assert(pid_q16_step_batch(&pid, sps, 4, ms, 3, os, 4) == -4);
    assert(pid_q16_step_batch(&pid, sps, 4, ms, 4, os, 4) == 4);
    assert(os[0] > 0 && os[3] > os[0]);

    // 7. pid_q16_mul_sat edge matrix and seeded differential
    {
        const int32_t edges[12] = {0, 1, -1, 65536, -65536, 32768,
                                   -32768, Q16(1.5), Q16(-2.25),
                                   INT32_MAX, INT32_MIN, 12345};
        for (int i = 0; i < 12; ++i) {
            for (int j = 0; j < 12; ++j) {
                assert(pid_q16_mul_sat(edges[i], edges[j]) ==
                       ref_mul_sat(edges[i], edges[j]));
            }
        }
        uint32_t rng = 0x9317D001U;
        for (int iter = 0; iter < 5000; ++iter) {
            int32_t a = (int32_t)ref_xorshift32(&rng);
            int32_t b = (int32_t)ref_xorshift32(&rng);
            assert(pid_q16_mul_sat(a, b) == ref_mul_sat(a, b));
        }
    }

    // 8. Tunings, limits, mode and manual-step parameter gates
    {
        PidQ16State g;
        assert(pid_q16_init(&g, Q16(1.0), 0, 0, 0, Q16(-5.0), Q16(5.0)) == -1);
        assert(pid_q16_init(&g, Q16(1.0), 0, 0, -7, Q16(-5.0), Q16(5.0)) == -1);
        assert(pid_q16_init(&g, Q16(1.0), 0, 0, Q16(1.0), Q16(5.0), Q16(-5.0)) == -2);
        assert(pid_q16_init(&g, Q16(1.0), 0, 0, Q16(1.0), Q16(5.0), Q16(5.0)) == 0);

        assert(pid_q16_set_tunings(&g, Q16(2.0), Q16(3.0), Q16(4.0), 0) == -1);
        assert(pid_q16_set_tunings(&g, Q16(2.0), Q16(3.0), Q16(4.0), -3) == -1);
        assert(g.dt == Q16(1.0));
        assert(pid_q16_set_tunings(&g, Q16(2.0), Q16(3.0), Q16(4.0), Q16(0.25)) == 0);
        assert(g.kp == Q16(2.0) && g.ki == Q16(3.0) && g.kd == Q16(4.0));
        assert(g.dt == Q16(0.25));

        assert(pid_q16_set_limits(&g, Q16(6.0), Q16(1.0)) == -2);
        assert(g.out_min == Q16(5.0) && g.out_max == Q16(5.0));

        // Tightening limits clamps integrator and last_out in-range
        PidQ16State l;
        assert(pid_q16_init(&l, Q16(0.0), Q16(2.0), Q16(0.0), Q16(1.0),
                            Q16(-10.0), Q16(10.0)) == 0);
        assert(pid_q16_step(&l, Q16(3.0), 0, 0) == Q16(6.0));
        assert(l.integrator == Q16(6.0));
        assert(pid_q16_set_limits(&l, Q16(-2.0), Q16(2.0)) == 0);
        assert(l.integrator == Q16(2.0));
        assert(l.last_out == Q16(2.0));

        // Invalid mode leaves state untouched; MANUAL clamps manual_out
        assert(pid_q16_set_mode(&g, 2, 0, 0) == -3);
        assert(pid_q16_set_mode(&g, 255, 0, 0) == -3);
        assert(g.mode == 1);
        assert(pid_q16_set_mode(&g, 0, Q16(1.0), Q16(9.0)) == 0);
        assert(g.mode == 0 && g.last_out == Q16(5.0));
        assert(pid_q16_step(&g, 0, Q16(2.0), Q16(-9.0)) == Q16(5.0));
        assert(g.prev_meas == Q16(2.0) && g.last_out == Q16(5.0));
        assert(g.initialized == 1);
        // MANUAL -> AUTO preloads clamped manual output; AUTO -> AUTO is inert
        assert(pid_q16_set_mode(&g, 1, Q16(2.0), Q16(3.0)) == 0);
        assert(g.integrator == Q16(5.0) && g.prev_meas == Q16(2.0));
        assert(pid_q16_set_mode(&g, 1, Q16(4.0), Q16(-4.0)) == 0);
        assert(g.integrator == Q16(5.0) && g.prev_meas == Q16(2.0));
    }

    // 9. Batch length/size gates and MANUAL-mode batch behavior
    {
        static int32_t bigs[1025];
        static int32_t bigm[1025];
        static int32_t bigo[1025];
        PidQ16State b;
        assert(pid_q16_init(&b, Q16(1.0), Q16(1.0), 0, Q16(1.0),
                            Q16(-10.0), Q16(10.0)) == 0);
        int32_t s4[4] = {Q16(1.0), Q16(2.0), Q16(3.0), Q16(4.0)};
        int32_t m4[4] = {0, 0, 0, 0};
        int32_t o4[4] = {0};
        assert(pid_q16_step_batch(&b, s4, 4, m4, 4, o4, 3) == -4);
        assert(pid_q16_step_batch(&b, s4, 4, m4, 3, o4, 4) == -4);
        assert(pid_q16_step_batch(&b, s4, 3, m4, 4, o4, 4) == -4);
        for (int i = 0; i < 1025; ++i) {
            bigs[i] = i;
            bigm[i] = 0;
            bigo[i] = 0;
        }
        assert(pid_q16_step_batch(&b, bigs, 1025, bigm, 1025, bigo, 1025) == -5);
        assert(pid_q16_step_batch(&b, s4, 0, m4, 0, o4, 0) == 0);
        assert(pid_q16_step_batch(&b, s4, 4, m4, 4, o4, 4) == 4);
        assert(pid_q16_step_batch(&b, bigs, 1024, bigm, 1024, bigo, 1025) == -4);
        assert(pid_q16_step_batch(&b, bigs, 1024, bigm, 1024, bigo, 1024) == 1024);

        PidQ16State man;
        assert(pid_q16_init(&man, Q16(1.0), 0, 0, Q16(1.0),
                            Q16(-4.0), Q16(4.0)) == 0);
        assert(pid_q16_set_mode(&man, 0, 0, Q16(2.5)) == 0);
        int32_t os[4] = {0, 0, 0, 0};
        assert(pid_q16_step_batch(&man, s4, 4, m4, 4, os, 4) == 4);
        for (int i = 0; i < 4; ++i) {
            assert(os[i] == Q16(2.5));
        }
        assert(man.last_out == Q16(2.5));
    }

    // 10. Seeded PID state model differential with mode & limit churn
    {
        uint32_t rng = 0x91DF00D3U;
        for (int cfg = 0; cfg < 24; ++cfg) {
            int32_t kp = (int32_t)(ref_xorshift32(&rng) % (4U * 65536U)) - 2 * 65536;
            int32_t ki = (int32_t)(ref_xorshift32(&rng) % (4U * 65536U)) - 2 * 65536;
            int32_t kd = (int32_t)(ref_xorshift32(&rng) % (4U * 65536U)) - 2 * 65536;
            int32_t dt = (int32_t)(1U + ref_xorshift32(&rng) % (4U * 65536U));
            int32_t span = (int32_t)(1U + ref_xorshift32(&rng) % (12U * 65536U));
            int32_t lo = -(int32_t)(ref_xorshift32(&rng) % (uint32_t)span) - 1;
            int32_t hi = (int32_t)(ref_xorshift32(&rng) % (uint32_t)span) + 1;
            PidQ16State st;
            assert(pid_q16_init(&st, kp, ki, kd, dt, lo, hi) == 0);
            PidQ16State sh = st;
            for (int step = 0; step < 200; ++step) {
                uint32_t op = ref_xorshift32(&rng) % 16U;
                if (op == 0) {
                    uint8_t nm = (uint8_t)(ref_xorshift32(&rng) & 1U);
                    int32_t cur = (int32_t)ref_xorshift32(&rng);
                    int32_t man = (int32_t)ref_xorshift32(&rng);
                    assert(pid_q16_set_mode(&st, nm, cur, man) ==
                           ref_pid_set_mode(&sh, nm, cur, man));
                } else if (op == 1) {
                    int32_t nlo = -(int32_t)(ref_xorshift32(&rng) % 200000U);
                    int32_t nhi = (int32_t)(ref_xorshift32(&rng) % 200000U);
                    assert(pid_q16_set_limits(&st, nlo, nhi) ==
                           ref_pid_set_limits(&sh, nlo, nhi));
                } else if (op == 2) {
                    pid_q16_reset(&st);
                    sh.integrator = 0;
                    sh.prev_meas = 0;
                    sh.last_out = ref_clamp_i32(0, sh.out_min, sh.out_max);
                    sh.initialized = 0;
                } else {
                    int32_t sp, meas;
                    if (ref_xorshift32(&rng) % 10U == 0) {
                        sp = (int32_t)ref_xorshift32(&rng);
                        meas = (int32_t)ref_xorshift32(&rng);
                    } else {
                        sp = (int32_t)(ref_xorshift32(&rng) % (8U * 65536U)) -
                             4 * 65536;
                        meas = (int32_t)(ref_xorshift32(&rng) % (8U * 65536U)) -
                               4 * 65536;
                    }
                    int32_t man = (int32_t)ref_xorshift32(&rng);
                    int32_t got = pid_q16_step(&st, sp, meas, man);
                    int32_t want = ref_pid_step(&sh, sp, meas, man);
                    assert(got == want);
                    assert(got >= st.out_min && got <= st.out_max);
                }
                assert_pid_equal(&st, &sh);
                assert(st.integrator >= st.out_min && st.integrator <= st.out_max);
                assert(st.last_out >= st.out_min && st.last_out <= st.out_max);
            }
        }
    }

    // 11. Batch execution matches step-by-step on identical initial states
    {
        PidQ16State a_batch, a_step;
        assert(pid_q16_init(&a_batch, Q16(1.2), Q16(0.4), Q16(0.08), Q16(0.5),
                            Q16(-8.0), Q16(8.0)) == 0);
        assert(pid_q16_init(&a_step, Q16(1.2), Q16(0.4), Q16(0.08), Q16(0.5),
                            Q16(-8.0), Q16(8.0)) == 0);
        int32_t sps[16];
        int32_t ms[16];
        int32_t outs_batch[16];
        int32_t outs_step[16];
        uint32_t rng = 0xBA7C4001U;
        for (int i = 0; i < 16; ++i) {
            sps[i] = (int32_t)(ref_xorshift32(&rng) % (10U * 65536U)) - 5 * 65536;
            ms[i] = (int32_t)(ref_xorshift32(&rng) % (10U * 65536U)) - 5 * 65536;
        }
        assert(pid_q16_step_batch(&a_batch, sps, 16, ms, 16, outs_batch, 16) == 16);
        for (int i = 0; i < 16; ++i) {
            outs_step[i] = pid_q16_step(&a_step, sps[i], ms[i], a_step.last_out);
        }
        for (int i = 0; i < 16; ++i) {
            assert(outs_batch[i] == outs_step[i]);
        }
        assert_pid_equal(&a_batch, &a_step);
    }

    // 12. C-ABI hardening: NULL out-pointers and corrupted struct state fail closed
    {
        assert(pid_q16_init(NULL, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(-10.0), Q16(10.0)) == -6);
        assert(pid_q16_init(NULL, Q16(1.0), Q16(0.5), Q16(0.1), 0,
                            Q16(-10.0), Q16(10.0)) == -1);
        assert(pid_q16_init(NULL, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(10.0), Q16(-10.0)) == -2);

        pid_q16_reset(NULL);

        PidQ16State bad;
        assert(pid_q16_init(&bad, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(-10.0), Q16(10.0)) == 0);
        assert(pid_q16_step(&bad, Q16(2.0), Q16(1.0), 0) != 0);
        bad.out_min = Q16(10.0);
        bad.out_max = Q16(-10.0);
        PidQ16State bad_before = bad;
        pid_q16_reset(&bad);
        assert_pid_equal(&bad, &bad_before);

        assert(pid_q16_set_tunings(NULL, Q16(2.0), Q16(1.0), Q16(0.5), Q16(0.25)) == -6);
        assert(pid_q16_set_tunings(NULL, Q16(2.0), Q16(1.0), Q16(0.5), 0) == -1);
        assert(pid_q16_set_limits(NULL, Q16(5.0), Q16(1.0)) == -2);
        assert(pid_q16_set_limits(NULL, Q16(-5.0), Q16(5.0)) == -6);

        assert(pid_q16_set_mode(NULL, 1, 0, 0) == -6);
        assert(pid_q16_set_mode(NULL, 7, 0, 0) == -3);

        PidQ16State corrupt;
        assert(pid_q16_init(&corrupt, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(-10.0), Q16(10.0)) == 0);
        corrupt.out_min = Q16(10.0);
        corrupt.out_max = Q16(-10.0);
        PidQ16State corrupt_before = corrupt;
        assert(pid_q16_set_mode(&corrupt, 1, 0, 0) == -2);
        assert(pid_q16_step(&corrupt, Q16(1.0), 0, 0) == 0);
        int32_t cs[2] = {Q16(1.0), Q16(1.0)};
        int32_t cm[2] = {0, 0};
        int32_t co[2] = {0, 0};
        assert(pid_q16_step_batch(&corrupt, cs, 2, cm, 2, co, 2) == -2);
        assert_pid_equal(&corrupt, &corrupt_before);

        assert(pid_q16_init(&corrupt, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(-10.0), Q16(10.0)) == 0);
        corrupt.mode = 7;
        corrupt_before = corrupt;
        assert(pid_q16_set_mode(&corrupt, 1, 0, 0) == -3);
        assert(pid_q16_step(&corrupt, Q16(1.0), 0, 0) == 0);
        assert(pid_q16_step_batch(&corrupt, cs, 2, cm, 2, co, 2) == -3);
        assert_pid_equal(&corrupt, &corrupt_before);

        assert(pid_q16_init(&corrupt, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(-10.0), Q16(10.0)) == 0);
        corrupt.dt = 0;
        corrupt_before = corrupt;
        assert(pid_q16_step(&corrupt, Q16(1.0), 0, 0) == 0);
        assert(pid_q16_step_batch(&corrupt, cs, 2, cm, 2, co, 2) == -1);
        assert_pid_equal(&corrupt, &corrupt_before);

        PidQ16State good;
        assert(pid_q16_init(&good, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(-10.0), Q16(10.0)) == 0);
        assert(pid_q16_step(NULL, Q16(2.0), 0, 0) == 0);
        assert(pid_q16_step_batch(NULL, cs, 2, cm, 2, co, 2) == -6);
        assert(pid_q16_step_batch(NULL, cs, 2, cm, 1, co, 2) == -4);
        int32_t bigs[1025];
        int32_t bigm[1025];
        int32_t bigo[1025];
        for (int i = 0; i < 1025; ++i) {
            bigs[i] = 0;
            bigm[i] = 0;
            bigo[i] = 0;
        }
        assert(pid_q16_step_batch(NULL, bigs, 1025, bigm, 1025, bigo, 1025) == -5);
        assert(pid_q16_step_batch(&good, NULL, 2, cm, 2, co, 2) == -6);
        assert(pid_q16_step_batch(&good, cs, 2, NULL, 2, co, 2) == -6);
        assert(pid_q16_step_batch(&good, cs, 2, cm, 2, NULL, 2) == -6);
        PidQ16State good_before = good;
        assert(pid_q16_step_batch(&good, NULL, 0, NULL, 0, NULL, 0) == 0);
        assert_pid_equal(&good, &good_before);
        assert(pid_q16_step_batch(&good, cs, 2, cm, 2, co, 2) == 2);
        assert(co[0] > 0 && co[1] > co[0]);
    }

    // 13. Explicit step contracts: invalid dt/limits fail closed, and AUTO-mode
    //     saturation/anti-windup boundaries are deterministic and locked.
    {
        // Negative dt fails closed on both step (0) and batch (-1) without mutation
        PidQ16State neg_dt;
        assert(pid_q16_init(&neg_dt, Q16(1.0), Q16(0.5), Q16(0.1), Q16(0.5),
                            Q16(-10.0), Q16(10.0)) == 0);
        assert(pid_q16_step(&neg_dt, Q16(2.0), 0, 0) != 0);
        neg_dt.dt = -1;
        PidQ16State neg_before = neg_dt;
        assert(pid_q16_step(&neg_dt, Q16(2.0), 0, 0) == 0);
        int32_t ns[2] = {Q16(1.0), Q16(1.0)};
        int32_t nm[2] = {0, 0};
        int32_t no[2] = {0, 0};
        assert(pid_q16_step_batch(&neg_dt, ns, 2, nm, 2, no, 2) == -1);
        assert_pid_equal(&neg_dt, &neg_before);

        // err/p_term saturate to i32 per-operation, then clamp to out_max
        PidQ16State satp;
        assert(pid_q16_init(&satp, Q16(1.0), 0, 0, Q16(1.0),
                            INT32_MIN, INT32_MAX) == 0);
        assert(pid_q16_step(&satp, INT32_MAX, INT32_MIN, 0) == INT32_MAX);
        assert(satp.last_out == INT32_MAX && satp.integrator == 0);
        assert(satp.prev_meas == INT32_MIN && satp.initialized == 1);

        // derivative rate/kd_rate saturate to INT32_MIN, negated to INT32_MAX
        PidQ16State satd;
        assert(pid_q16_init(&satd, 0, 0, INT32_MAX, 1,
                            INT32_MIN, INT32_MAX) == 0);
        satd.prev_meas = INT32_MIN;
        satd.initialized = 1;
        assert(pid_q16_step(&satd, 0, INT32_MAX, 0) == -INT32_MAX);
        assert(satd.prev_meas == INT32_MAX && satd.last_out == -INT32_MAX);
        assert(satd.initialized == 1 && satd.integrator == 0);

        // Exact anti-windup boundary: pre_u == out_max with i_delta > 0 freezes I
        PidQ16State aw_hi;
        assert(pid_q16_init(&aw_hi, Q16(1.0), Q16(1.0), 0, Q16(1.0),
                            Q16(-10.0), Q16(10.0)) == 0);
        assert(pid_q16_step(&aw_hi, Q16(10.0), 0, 0) == Q16(10.0));
        assert(aw_hi.integrator == 0 && aw_hi.last_out == Q16(10.0));
        // pre_u == out_min with i_delta < 0 freezes I symmetrically
        PidQ16State aw_lo;
        assert(pid_q16_init(&aw_lo, Q16(1.0), Q16(1.0), 0, Q16(1.0),
                            Q16(-10.0), Q16(10.0)) == 0);
        assert(pid_q16_step(&aw_lo, Q16(-10.0), 0, 0) == Q16(-10.0));
        assert(aw_lo.integrator == 0 && aw_lo.last_out == Q16(-10.0));
        // Boundary with opposite-sign i_delta still integrates (unwinds windup)
        PidQ16State aw_unwind;
        assert(pid_q16_init(&aw_unwind, 0, Q16(1.0), 0, Q16(1.0),
                            Q16(-10.0), Q16(10.0)) == 0);
        aw_unwind.integrator = Q16(10.0);
        aw_unwind.prev_meas = 0;
        aw_unwind.initialized = 1;
        assert(pid_q16_step(&aw_unwind, 0, Q16(1.0), 0) == Q16(9.0));
        assert(aw_unwind.integrator == Q16(9.0) && aw_unwind.last_out == Q16(9.0));

        // Saturation is per-operation: pd = sat_add(p_term, d_term) saturates
        // before pre_u = sat_add(pd, integrator), so INT32_MAX + INT32_MAX then
        // + (-INT32_MAX) yields 0 rather than INT32_MAX.
        PidQ16State perop;
        assert(pid_q16_init(&perop, INT32_MAX, 0, INT32_MAX, Q16(1.0),
                            INT32_MIN, INT32_MAX) == 0);
        perop.integrator = -INT32_MAX;
        perop.prev_meas = INT32_MAX;
        perop.initialized = 1;
        assert(pid_q16_step(&perop, Q16(2.0), -1, 0) == 0);
        assert(perop.last_out == 0 && perop.integrator == -INT32_MAX);
        assert(perop.prev_meas == -1);
    }

    printf(
        "[fmx_pid_fixed] PASS: Q16.16 saturating PID (anti-windup, derivative-on-measurement, "
        "bumpless switch & closed-loop convergence)"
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
    parser = argparse.ArgumentParser(description="Verify fmx_pid_fixed wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_pid_fixed_") as td:
        work = Path(td)
        diag = work / "fmx_pid_fixed.diag"
        emit_prefix = work / "fmx_pid_fixed_lib"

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
