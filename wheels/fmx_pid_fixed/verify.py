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
