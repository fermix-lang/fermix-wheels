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
