#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_dsp_filter."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_dsp_filter.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>

#include "fmx_dsp_filter_lib.h"

static int64_t ref_sat_add64(int64_t a, int64_t b) {
    if (b > 0 && a > INT64_MAX - b) {
        return INT64_MAX;
    }
    if (b < 0 && a < INT64_MIN - b) {
        return INT64_MIN;
    }
    return a + b;
}

static int64_t ref_sat_mul64(int64_t a, int64_t b) {
    __int128 p = (__int128)a * (__int128)b;
    if (p > (__int128)INT64_MAX) {
        return INT64_MAX;
    }
    if (p < (__int128)INT64_MIN) {
        return INT64_MIN;
    }
    return (int64_t)p;
}

static int16_t ref_clamp16(int64_t v) {
    if (v < -32768) {
        return -32768;
    }
    if (v > 32767) {
        return 32767;
    }
    return (int16_t)v;
}

static int32_t ref_clamp32(int64_t v) {
    if (v < INT32_MIN) {
        return INT32_MIN;
    }
    if (v > INT32_MAX) {
        return INT32_MAX;
    }
    return (int32_t)v;
}

static int16_t ref_q15_round_shift(int64_t acc) {
    return ref_clamp16(ref_sat_add64(acc, 16384) >> 15);
}

static int32_t ref_q31_round_shift(int64_t acc) {
    return ref_clamp32(ref_sat_add64(acc, 1073741824) >> 31);
}

/* Exact wide Q31 step: single rounding and single final saturation. */
static int32_t ref_wide_q31_round_shift(__int128 acc, uint32_t shift) {
    if (shift > 8) {
        shift = 8;
    }
    __int128 scaled = acc * (((__int128)1) << shift);
    __int128 rounded = scaled + (__int128)1073741824;
    __int128 q = rounded >> 31;
    if (q > (__int128)INT32_MAX) {
        return INT32_MAX;
    }
    if (q < (__int128)INT32_MIN) {
        return INT32_MIN;
    }
    return (int32_t)q;
}

static int16_t ref_q15_add(int16_t a, int16_t b) {
    return ref_clamp16((int64_t)a + (int64_t)b);
}

static int32_t ref_q31_add(int32_t a, int32_t b) {
    return ref_clamp32((int64_t)a + (int64_t)b);
}

static int16_t ref_q15_mul(int16_t a, int16_t b) {
    return ref_q15_round_shift(ref_sat_mul64(a, b));
}

static int32_t ref_q31_mul(int32_t a, int32_t b) {
    return ref_q31_round_shift(ref_sat_mul64(a, b));
}

static uint32_t ref_xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static int64_t ref_pow2_scale(uint32_t shift) {
    if (shift > 8) {
        shift = 8;
    }
    return ((int64_t)1) << shift;
}

int main(void) {
    // 1. Q15 / Q31 saturating arithmetic edge cases
    assert(dsp_q15_add_sat(30000, 10000) == 32767);
    assert(dsp_q15_add_sat(-30000, -10000) == -32768);
    assert(dsp_q15_mul_sat(-32768, -32768) == 32767); // -1.0 * -1.0 saturates to +0.99997
    assert(dsp_q15_mul_sat(16384, 16384) == 8192);    // 0.5 * 0.5 == 0.25

    assert(dsp_q31_add_sat(INT32_MAX, 100) == INT32_MAX);
    assert(dsp_q31_add_sat(INT32_MIN, -100) == INT32_MIN);
    assert(dsp_q31_mul_sat(INT32_MIN, INT32_MIN) == INT32_MAX);
    assert(dsp_q31_mul_sat(1073741824, 1073741824) == 536870912); // 0.5 * 0.5 == 0.25

    // 2. Q15 4-tap moving-average FIR impulse response & step response
    FirQ15State fir15;
    int16_t taps15[4] = {8192, 8192, 8192, 8192}; // 0.25 each
    assert(dsp_fir_q15_init(&fir15, taps15, 0) == -1);
    assert(dsp_fir_q15_init(&fir15, taps15, 65) == -1);
    assert(dsp_fir_q15_init(&fir15, taps15, 4) == 0);

    // Impulse of 0.5 (16384) -> outputs 0.125 (4096) for 4 samples then 0
    int16_t imp15[6] = {16384, 0, 0, 0, 0, 0};
    int16_t out15[6] = {0};
    assert(dsp_fir_q15_block(&fir15, imp15, 6, out15, 5) == -2);
    assert(dsp_fir_q15_block(&fir15, imp15, 6, out15, 6) == 6);
    assert(out15[0] == 4096);
    assert(out15[1] == 4096);
    assert(out15[2] == 4096);
    assert(out15[3] == 4096);
    assert(out15[4] == 0);
    assert(out15[5] == 0);

    // Saturation in FIR Q15 (4 taps of +0.75 * +0.75 -> 4 * 0.5625 = 2.25 -> saturates to 32767)
    int16_t sat_taps15[4] = {24576, 24576, 24576, 24576};
    assert(dsp_fir_q15_init(&fir15, sat_taps15, 4) == 0);
    int16_t sat_in15[4] = {24576, 24576, 24576, 24576};
    int16_t sat_out15[4] = {0};
    assert(dsp_fir_q15_block(&fir15, sat_in15, 4, sat_out15, 4) == 4);
    assert(sat_out15[3] == 32767);
    dsp_fir_q15_reset(&fir15);
    assert(dsp_fir_q15_step(&fir15, 0) == 0);

    // 3. Q31 4-tap moving-average FIR impulse response
    FirQ31State fir31;
    int32_t taps31[4] = {536870912, 536870912, 536870912, 536870912}; // 0.25 each
    assert(dsp_fir_q31_init(&fir31, taps31, 4) == 0);
    int32_t imp31[5] = {1073741824, 0, 0, 0, 0}; // 0.5
    int32_t out31[5] = {0};
    assert(dsp_fir_q31_block(&fir31, imp31, 5, out31, 5) == 5);
    for (int i = 0; i < 4; ++i) {
        assert(out31[i] == 268435456); // 0.125
    }
    assert(out31[4] == 0);
    dsp_fir_q31_reset(&fir31);
    assert(dsp_fir_q31_step(&fir31, 0) == 0);

    // 4. Q15 IIR biquad: first-order exponential low-pass y[n] = 0.5*x[n] + 0.5*y[n-1]
    BiquadQ15State bq15;
    assert(dsp_biquad_q15_init(&bq15, 16384, 0, 0, 16384, 0, 9) == -3);
    assert(dsp_biquad_q15_init(&bq15, 16384, 0, 0, 16384, 0, 0) == 0);
    // Step input 16384 (0.5): y = 8192, 12288, 14336, 15360, ...
    int16_t step15[4] = {16384, 16384, 16384, 16384};
    int16_t bq_out15[4] = {0};
    assert(dsp_biquad_q15_block(&bq15, step15, 4, bq_out15, 4) == 4);
    assert(bq_out15[0] == 8192);
    assert(bq_out15[1] == 12288);
    assert(bq_out15[2] == 14336);
    assert(bq_out15[3] == 15360);

    // 5. Q31 IIR biquad with post_shift = 1 (gain x2): y[n] = (0.25*x[n] + 0.25*y[n-1]) * 2
    BiquadQ31State bq31;
    assert(dsp_biquad_q31_init(&bq31, 536870912, 0, 0, 536870912, 0, 1) == 0);
    int32_t step31[4] = {1073741824, 1073741824, 1073741824, 1073741824};
    int32_t bq_out31[4] = {0};
    assert(dsp_biquad_q31_block(&bq31, step31, 4, bq_out31, 4) == 4);
    assert(bq_out31[0] == 536870912);
    assert(bq_out31[1] == 805306368);
    assert(bq_out31[2] == 939524096);
    assert(bq_out31[3] == 1006632960);

    // 6. Seeded saturating Q15/Q31 add/mul differential against C reference
    {
        const int16_t edge15[10] = {0, 1, -1, 16384, -16384, 32767,
                                    -32768, 2, -2, 12345};
        for (int i = 0; i < 10; ++i) {
            for (int j = 0; j < 10; ++j) {
                int16_t a = edge15[i], b = edge15[j];
                assert(dsp_q15_add_sat(a, b) == ref_q15_add(a, b));
                assert(dsp_q15_mul_sat(a, b) == ref_q15_mul(a, b));
            }
        }
        const int32_t edge31[10] = {0, 1, -1, 1073741824, -1073741824,
                                    INT32_MAX, INT32_MIN, 2, -2, 123456789};
        for (int i = 0; i < 10; ++i) {
            for (int j = 0; j < 10; ++j) {
                int32_t a = edge31[i], b = edge31[j];
                assert(dsp_q31_add_sat(a, b) == ref_q31_add(a, b));
                assert(dsp_q31_mul_sat(a, b) == ref_q31_mul(a, b));
            }
        }
        uint32_t rng = 0xD5F11E01U;
        for (int iter = 0; iter < 5000; ++iter) {
            int16_t a = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            int16_t b = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            assert(dsp_q15_add_sat(a, b) == ref_q15_add(a, b));
            assert(dsp_q15_mul_sat(a, b) == ref_q15_mul(a, b));
            int32_t c = (int32_t)ref_xorshift32(&rng);
            int32_t d = (int32_t)ref_xorshift32(&rng);
            assert(dsp_q31_add_sat(c, d) == ref_q31_add(c, d));
            assert(dsp_q31_mul_sat(c, d) == ref_q31_mul(c, d));
        }
    }

    // 7. Init / block / shift parameter gates, reset and zero-tap states
    {
        static int16_t big15_in[1025];
        static int16_t big15_out[1025];
        static int32_t big31_in[1025];
        static int32_t big31_out[1025];
        int16_t taps_fir15[64] = {0};
        int32_t taps_fir31[64] = {0};
        int16_t in15[2] = {1, 2};
        int16_t out15g[2] = {0};
        int32_t in31[2] = {1, 2};
        int32_t out31g[2] = {0};

        FirQ15State f15 = {0};
        assert(dsp_fir_q15_init(&f15, taps_fir15, 0) == -1);
        assert(dsp_fir_q15_init(&f15, taps_fir15, 65) == -1);
        assert(dsp_fir_q15_init(&f15, taps_fir15, 64) == 0);
        assert(dsp_fir_q15_block(&f15, in15, 2, out15g, 0) == -2);
        assert(dsp_fir_q15_block(&f15, big15_in, 1025, big15_out, 1025) == -4);
        assert(dsp_fir_q15_block(&f15, in15, 0, out15g, 0) == 0);
        assert(dsp_fir_q15_block(&f15, in15, 1, out15g, 1) == 1);
        dsp_fir_q15_reset(&f15);
        assert(f15.head == 0);
        for (int i = 0; i < 64; ++i) {
            assert(f15.delay[i] == 0);
        }
        FirQ15State f15z = {0};
        assert(dsp_fir_q15_block(&f15z, in15, 1, out15g, 1) == -1);
        assert(dsp_fir_q15_step(&f15z, 123) == 0);

        FirQ31State f31 = {0};
        assert(dsp_fir_q31_init(&f31, taps_fir31, 0) == -1);
        assert(dsp_fir_q31_init(&f31, taps_fir31, 65) == -1);
        assert(dsp_fir_q31_init(&f31, taps_fir31, 64) == 0);
        assert(dsp_fir_q31_block(&f31, in31, 2, out31g, 0) == -2);
        assert(dsp_fir_q31_block(&f31, big31_in, 1025, big31_out, 1025) == -4);
        assert(dsp_fir_q31_block(&f31, in31, 0, out31g, 0) == 0);
        assert(dsp_fir_q31_block(&f31, in31, 1, out31g, 1) == 1);
        dsp_fir_q31_reset(&f31);
        assert(f31.head == 0);
        for (int i = 0; i < 64; ++i) {
            assert(f31.delay[i] == 0);
        }
        FirQ31State f31z = {0};
        assert(dsp_fir_q31_block(&f31z, in31, 1, out31g, 1) == -1);
        assert(dsp_fir_q31_step(&f31z, 123) == 0);

        BiquadQ15State bq15g = {0};
        assert(dsp_biquad_q15_init(&bq15g, 16384, 0, 0, 0, 0, 9) == -3);
        assert(dsp_biquad_q15_init(&bq15g, 16384, 0, 0, 0, 0, 8) == 0);
        assert(dsp_biquad_q15_block(&bq15g, in15, 2, out15g, 1) == -2);
        assert(dsp_biquad_q15_block(&bq15g, big15_in, 1025, big15_out, 1025) == -4);
        assert(dsp_biquad_q15_block(&bq15g, in15, 0, out15g, 0) == 0);

        BiquadQ31State bq31g = {0};
        assert(dsp_biquad_q31_init(&bq31g, 1073741824, 0, 0, 0, 0, 9) == -3);
        assert(dsp_biquad_q31_init(&bq31g, 1073741824, 0, 0, 0, 0, 8) == 0);
        assert(dsp_biquad_q31_block(&bq31g, in31, 2, out31g, 1) == -2);
        assert(dsp_biquad_q31_block(&bq31g, big31_in, 1025, big31_out, 1025) == -4);
        assert(dsp_biquad_q31_block(&bq31g, in31, 0, out31g, 0) == 0);
    }

    // 8. Seeded FIR Q15 differential against direct-form reference model
    {
        uint32_t rng = 0xF1F15EEDU;
        const size_t tap_choices[6] = {1, 2, 7, 16, 63, 64};
        for (int cfg = 0; cfg < 24; ++cfg) {
            size_t taps = tap_choices[cfg % 6];
            int16_t coeffs[64] = {0};
            for (size_t k = 0; k < taps; ++k) {
                coeffs[k] = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            }
            FirQ15State st = {0};
            assert(dsp_fir_q15_init(&st, coeffs, taps) == 0);
            FirQ15State st_step = {0};
            assert(dsp_fir_q15_init(&st_step, coeffs, taps) == 0);
            int16_t delay[64] = {0};
            size_t head = 0;
            int16_t in[48];
            int16_t out[48] = {0};
            for (int i = 0; i < 48; ++i) {
                in[i] = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            }
            assert(dsp_fir_q15_block(&st, in, 48, out, 48) == 48);
            for (int i = 0; i < 48; ++i) {
                size_t wr = head & 63U;
                delay[wr] = in[i];
                int64_t acc = 0;
                size_t idx = wr;
                for (size_t k = 0; k < taps; ++k) {
                    acc = ref_sat_add64(
                        acc,
                        ref_sat_mul64((int64_t)delay[idx & 63U], (int64_t)coeffs[k]));
                    idx = (idx + 63U) & 63U;
                }
                head = (wr + 1U) & 63U;
                int16_t want = ref_q15_round_shift(acc);
                assert(out[i] == want);
                assert(dsp_fir_q15_step(&st_step, in[i]) == want);
            }
        }
    }

    // 9. Seeded FIR Q31 differential against direct-form reference model
    {
        uint32_t rng = 0xF31F31EDU;
        const size_t tap_choices[6] = {1, 2, 7, 16, 63, 64};
        for (int cfg = 0; cfg < 24; ++cfg) {
            size_t taps = tap_choices[cfg % 6];
            int32_t coeffs[64] = {0};
            for (size_t k = 0; k < taps; ++k) {
                coeffs[k] = (int32_t)ref_xorshift32(&rng);
            }
            FirQ31State st = {0};
            assert(dsp_fir_q31_init(&st, coeffs, taps) == 0);
            FirQ31State st_step = {0};
            assert(dsp_fir_q31_init(&st_step, coeffs, taps) == 0);
            int32_t delay[64] = {0};
            size_t head = 0;
            int32_t in[32];
            int32_t out[32] = {0};
            for (int i = 0; i < 32; ++i) {
                in[i] = (int32_t)ref_xorshift32(&rng);
            }
            assert(dsp_fir_q31_block(&st, in, 32, out, 32) == 32);
            for (int i = 0; i < 32; ++i) {
                size_t wr = head & 63U;
                delay[wr] = in[i];
                __int128 acc = 0;
                size_t idx = wr;
                for (size_t k = 0; k < taps; ++k) {
                    acc += (__int128)delay[idx & 63U] * (__int128)coeffs[k];
                    idx = (idx + 63U) & 63U;
                }
                head = (wr + 1U) & 63U;
                int32_t want = ref_wide_q31_round_shift(acc, 0);
                assert(out[i] == want);
                assert(dsp_fir_q31_step(&st_step, in[i]) == want);
            }
        }
    }

    // 10. Seeded biquad Q15 differential against Direct Form I reference
    {
        uint32_t rng = 0xB1A0D15U;
        for (int cfg = 0; cfg < 32; ++cfg) {
            int16_t b0 = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            int16_t b1 = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            int16_t b2 = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            int16_t a1 = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            int16_t a2 = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            uint16_t shift = (uint16_t)(ref_xorshift32(&rng) % 9U);
            BiquadQ15State st = {0};
            assert(dsp_biquad_q15_init(&st, b0, b1, b2, a1, a2, shift) == 0);
            int16_t x1 = 0, x2 = 0, y1 = 0, y2 = 0;
            int16_t in[32];
            int16_t out[32] = {0};
            for (int i = 0; i < 32; ++i) {
                in[i] = (int16_t)(ref_xorshift32(&rng) & 0xFFFFU);
            }
            assert(dsp_biquad_q15_block(&st, in, 32, out, 32) == 32);
            for (int i = 0; i < 32; ++i) {
                int64_t acc = ref_sat_mul64((int64_t)b0, (int64_t)in[i]);
                acc = ref_sat_add64(acc, ref_sat_mul64((int64_t)b1, (int64_t)x1));
                acc = ref_sat_add64(acc, ref_sat_mul64((int64_t)b2, (int64_t)x2));
                acc = ref_sat_add64(acc, ref_sat_mul64((int64_t)a1, (int64_t)y1));
                acc = ref_sat_add64(acc, ref_sat_mul64((int64_t)a2, (int64_t)y2));
                int64_t scaled = ref_sat_mul64(acc, ref_pow2_scale(shift));
                int16_t y = ref_q15_round_shift(scaled);
                x2 = x1;
                x1 = in[i];
                y2 = y1;
                y1 = y;
                assert(out[i] == y);
            }
        }
    }

    // 11. Seeded biquad Q31 differential against Direct Form I reference
    {
        uint32_t rng = 0xB31A0D31U;
        for (int cfg = 0; cfg < 24; ++cfg) {
            int32_t b0 = (int32_t)ref_xorshift32(&rng);
            int32_t b1 = (int32_t)ref_xorshift32(&rng);
            int32_t b2 = (int32_t)ref_xorshift32(&rng);
            int32_t a1 = (int32_t)ref_xorshift32(&rng);
            int32_t a2 = (int32_t)ref_xorshift32(&rng);
            uint32_t shift = ref_xorshift32(&rng) % 9U;
            BiquadQ31State st = {0};
            assert(dsp_biquad_q31_init(&st, b0, b1, b2, a1, a2, shift) == 0);
            int32_t x1 = 0, x2 = 0, y1 = 0, y2 = 0;
            int32_t in[32];
            int32_t out[32] = {0};
            for (int i = 0; i < 32; ++i) {
                in[i] = (int32_t)ref_xorshift32(&rng);
            }
            assert(dsp_biquad_q31_block(&st, in, 32, out, 32) == 32);
            for (int i = 0; i < 32; ++i) {
                __int128 acc = (__int128)b0 * (__int128)in[i];
                acc += (__int128)b1 * (__int128)x1;
                acc += (__int128)b2 * (__int128)x2;
                acc += (__int128)a1 * (__int128)y1;
                acc += (__int128)a2 * (__int128)y2;
                int32_t y = ref_wide_q31_round_shift(acc, shift);
                x2 = x1;
                x1 = in[i];
                y2 = y1;
                y1 = y;
                assert(out[i] == y);
            }
        }
    }

    // 12. Null pointers, zero caps and corrupted filter state fail closed
    {
        int16_t t15[4] = {8192, 8192, 8192, 8192};
        int32_t t31[4] = {536870912, 536870912, 536870912, 536870912};
        int16_t x15[2] = {100, 200};
        int16_t y15[2] = {0, 0};
        int32_t x31[2] = {100, 200};
        int32_t y31[2] = {0, 0};
        FirQ15State f15 = {0};
        FirQ31State f31 = {0};
        BiquadQ15State b15 = {0};
        BiquadQ31State b31 = {0};

        assert(dsp_fir_q15_init(NULL, t15, 4) == -5);
        assert(dsp_fir_q15_init(NULL, t15, 0) == -1);
        assert(dsp_fir_q15_init(&f15, NULL, 4) == -5);
        assert(dsp_fir_q15_init(&f15, NULL, 0) == -1);
        dsp_fir_q15_reset(NULL);
        assert(dsp_fir_q15_step(NULL, 1) == 0);
        assert(dsp_fir_q15_block(NULL, x15, 2, y15, 2) == -5);
        assert(dsp_fir_q15_block(&f15, NULL, 2, y15, 2) == -5);
        assert(dsp_fir_q15_block(&f15, x15, 2, NULL, 2) == -5);
        assert(dsp_fir_q15_block(&f15, NULL, 0, NULL, 0) == -1);
        assert(dsp_fir_q15_init(&f15, t15, 4) == 0);
        assert(dsp_fir_q15_block(&f15, NULL, 0, NULL, 0) == 0);

        assert(dsp_fir_q31_init(NULL, t31, 4) == -5);
        assert(dsp_fir_q31_init(NULL, t31, 0) == -1);
        assert(dsp_fir_q31_init(&f31, NULL, 4) == -5);
        assert(dsp_fir_q31_init(&f31, NULL, 0) == -1);
        dsp_fir_q31_reset(NULL);
        assert(dsp_fir_q31_step(NULL, 1) == 0);
        assert(dsp_fir_q31_block(NULL, x31, 2, y31, 2) == -5);
        assert(dsp_fir_q31_block(&f31, NULL, 2, y31, 2) == -5);
        assert(dsp_fir_q31_block(&f31, x31, 2, NULL, 2) == -5);
        assert(dsp_fir_q31_init(&f31, t31, 4) == 0);
        assert(dsp_fir_q31_block(&f31, NULL, 0, NULL, 0) == 0);

        assert(dsp_biquad_q15_init(NULL, 16384, 0, 0, 0, 0, 0) == -5);
        assert(dsp_biquad_q15_init(NULL, 16384, 0, 0, 0, 0, 9) == -3);
        assert(dsp_biquad_q15_init(&b15, 16384, 0, 0, 0, 0, 0) == 0);
        assert(dsp_biquad_q15_step(NULL, 1) == 0);
        assert(dsp_biquad_q15_block(NULL, x15, 2, y15, 2) == -5);
        assert(dsp_biquad_q15_block(&b15, NULL, 2, y15, 2) == -5);
        assert(dsp_biquad_q15_block(&b15, x15, 2, NULL, 2) == -5);
        assert(dsp_biquad_q15_block(&b15, NULL, 0, NULL, 0) == 0);
        b15.post_shift = 0xFFFFu;
        assert(dsp_biquad_q15_step(&b15, 0) == 0);

        assert(dsp_biquad_q31_init(NULL, 1073741824, 0, 0, 0, 0, 0) == -5);
        assert(dsp_biquad_q31_init(NULL, 1073741824, 0, 0, 0, 0, 9) == -3);
        assert(dsp_biquad_q31_init(&b31, 1073741824, 0, 0, 0, 0, 0) == 0);
        assert(dsp_biquad_q31_step(NULL, 1) == 0);
        assert(dsp_biquad_q31_block(NULL, x31, 2, y31, 2) == -5);
        assert(dsp_biquad_q31_block(&b31, NULL, 2, y31, 2) == -5);
        assert(dsp_biquad_q31_block(&b31, x31, 2, NULL, 2) == -5);
        assert(dsp_biquad_q31_block(&b31, NULL, 0, NULL, 0) == 0);
    }

    // 13. Q31 wide accumulation: opposite-sign terms cancel exactly and only the
    //     final scaled result saturates to i32.
    {
        // Biquad: 3 * (+2^62) + 2 * -(2^62 - 2^31) = 2^62 + 2^32 -> saturates to INT32_MAX.
        BiquadQ31State bq = {0};
        assert(dsp_biquad_q31_init(&bq, INT32_MIN, INT32_MIN, INT32_MIN,
                                   INT32_MIN, INT32_MIN, 0) == 0);
        bq.x1 = INT32_MIN;
        bq.x2 = INT32_MIN;
        bq.y1 = INT32_MAX;
        bq.y2 = INT32_MAX;
        assert(dsp_biquad_q31_step(&bq, INT32_MIN) == INT32_MAX);
        assert(bq.y1 == INT32_MAX && bq.x1 == INT32_MIN && bq.x2 == INT32_MIN);

        // Same cancellation with post_shift=8 saturates once at the end.
        BiquadQ31State bqs = {0};
        assert(dsp_biquad_q31_init(&bqs, INT32_MIN, INT32_MIN, INT32_MIN,
                                   INT32_MIN, INT32_MIN, 8) == 0);
        bqs.x1 = INT32_MIN;
        bqs.x2 = INT32_MIN;
        bqs.y1 = INT32_MAX;
        bqs.y2 = INT32_MAX;
        assert(dsp_biquad_q31_step(&bqs, INT32_MIN) == INT32_MAX);

        // FIR: 4 * (+2^62) + 4 * -(2^62 - 2^31) = 2^33 -> y = 4 (no mid-sum saturation).
        int32_t coeffs8[8] = {INT32_MIN, INT32_MIN, INT32_MIN, INT32_MIN,
                              INT32_MIN, INT32_MIN, INT32_MIN, INT32_MIN};
        FirQ31State fir = {0};
        assert(dsp_fir_q31_init(&fir, coeffs8, 8) == 0);
        fir.head = 0;
        fir.delay[63] = INT32_MIN;
        fir.delay[62] = INT32_MIN;
        fir.delay[61] = INT32_MIN;
        fir.delay[60] = INT32_MAX;
        fir.delay[59] = INT32_MAX;
        fir.delay[58] = INT32_MAX;
        fir.delay[57] = INT32_MAX;
        assert(dsp_fir_q31_step(&fir, INT32_MIN) == 4);
        assert(fir.head == 1);
    }

    printf(
        "[fmx_dsp_filter] PASS: Q15/Q31 @sat_mul/@sat_add FIR & IIR biquad "
        "(impulse, step, saturation & post_shift gates)"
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
    parser = argparse.ArgumentParser(description="Verify fmx_dsp_filter wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_dsp_filter_") as td:
        work = Path(td)
        diag = work / "fmx_dsp_filter.diag"
        emit_prefix = work / "fmx_dsp_filter_lib"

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
