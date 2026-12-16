#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23 + ASan/UBSan verification for fmx_can."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_can.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_can_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    /* 1. Verify CAN-FD DLC-to-length & length-to-DLC tables */
    assert(can_dlc_to_len(8, 0) == 8);
    assert(can_dlc_to_len(9, 1) == 12);
    assert(can_dlc_to_len(12, 1) == 24);
    assert(can_dlc_to_len(15, 1) == 64);
    assert(can_len_to_dlc(64, 1) == 15);
    assert(can_len_to_dlc(12, 0) == 0xFF);

    /* 2. Encode & decode standard CAN 2.0A (11-bit ID 0x123, 8-byte payload) */
    const uint8_t p8[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
    uint8_t wire[80];
    int64_t n = can_encode_frame(0x123U, 0, 0, 0, 0, 0, p8, sizeof(p8), wire, sizeof(wire));
    assert(n == 18);
    CanFrameHeader h = can_decode_frame(wire, (size_t)n);
    assert(h.err == CanError_Ok);
    assert(h.id == 0x123U && h.eff == 0 && h.fdf == 0 && h.dlc == 8 && h.payload_len == 8);

    /* Corrupt 1 bit -> CRC-15 must reject */
    wire[10] ^= 0x01U;
    assert(can_decode_frame(wire, (size_t)n).err == CanError_CrcMismatch);

    /* 3. Encode & decode extended CAN-FD (29-bit ID 0x18DAF110, BRS=1, 64-byte payload) */
    uint8_t p64[64];
    for (size_t i = 0; i < 64; i++) {
        p64[i] = (uint8_t)(i * 3U + 7U);
    }
    int64_t n_fd = can_encode_frame(
        0x18DAF110U, 1, 0, 1, 1, 0, p64, sizeof(p64), wire, sizeof(wire)
    );
    assert(n_fd == 74);
    CanFrameHeader hfd = can_decode_frame(wire, (size_t)n_fd);
    assert(hfd.err == CanError_Ok);
    assert(hfd.id == 0x18DAF110U && hfd.eff == 1 && hfd.fdf == 1 && hfd.brs == 1);
    assert(hfd.dlc == 15 && hfd.payload_len == 64);

    /* 4. Reject invalid 11-bit ID (> 0x7FF) and classic CAN payload > 8 bytes */
    assert(can_encode_frame(0x800U, 0, 0, 0, 0, 0, p8, sizeof(p8), wire, sizeof(wire)) == -1);
    assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, p64, 12, wire, sizeof(wire)) == -2);

    printf("[fmx_can] PASS: CAN 2.0A/B + CAN-FD 64B + CRC-15 corruption rejection\n");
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
    with tempfile.TemporaryDirectory(prefix="fmx_can_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_can_{std}"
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
            c_text = (td / f"{stem}.c").read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(f"fmx_can ({std}) leaked hosted headers/symbols")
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
                str(td / "fmx_can_c99.c"),
                "-o",
                str(exe),
            ],
            td,
        )
        run([str(exe)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
