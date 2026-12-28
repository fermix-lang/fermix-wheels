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

/* Recompute CRC-15 over bytes [0..body_len) and store big-endian at body_len. */
static void fix_crc(uint8_t *w, size_t body_len) {
    uint16_t crc = 0;
    for (size_t bi = 0; bi < body_len; ++bi) {
        uint8_t bv = w[bi];
        for (int bit = 0; bit < 8; ++bit) {
            uint8_t shift = (uint8_t)(7 - bit);
            uint16_t in_bit = (uint16_t)((bv >> shift) & 1U);
            uint16_t crc_msb = (uint16_t)((crc >> 14) & 1U);
            crc = (uint16_t)((crc << 1) & 0x7FFFU);
            if ((crc_msb ^ in_bit) != 0U) {
                crc = (uint16_t)(crc ^ 0x4599U);
            }
        }
    }
    w[body_len] = (uint8_t)((crc >> 8) & 0xFFU);
    w[body_len + 1] = (uint8_t)(crc & 0xFFU);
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

    /* 5. Malformed header gates: reserved bytes/bits and illegal ISO 11898-1 flags */
    uint8_t cwire[80];
    int64_t cn = can_encode_frame(
        0x123U, 0, 0, 0, 0, 0, p8, sizeof(p8), cwire, sizeof(cwire)
    );
    assert(cn == 18);
    assert(can_decode_frame(cwire, (size_t)cn).err == CanError_Ok);

    /* Non-zero reserved byte wire[6] */
    memcpy(wire, cwire, (size_t)cn);
    wire[6] = 0x01U;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_MalformedHeader);

    /* Non-zero reserved byte wire[7] */
    memcpy(wire, cwire, (size_t)cn);
    wire[7] = 0x80U;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_MalformedHeader);

    /* Non-zero reserved bits wire[4] & 0xF8 */
    memcpy(wire, cwire, (size_t)cn);
    wire[4] |= 0x08U;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_MalformedHeader);

    /* Classic CAN frame sets BRS (FD-only flag) */
    memcpy(wire, cwire, (size_t)cn);
    wire[4] |= 0x02U;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_MalformedHeader);

    /* Classic CAN frame sets ESI (FD-only flag) */
    memcpy(wire, cwire, (size_t)cn);
    wire[4] |= 0x04U;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_MalformedHeader);

    /* CAN-FD frame sets RTR (RRS must be dominant): encoder rejects it, and a
       hand-patched wire frame must be rejected by the decoder. */
    uint8_t fwire[80];
    int64_t fn = can_encode_frame(
        0x123U, 0, 0, 1, 0, 0, p8, sizeof(p8), fwire, sizeof(fwire)
    );
    assert(fn == 18);
    fwire[0] |= 0x40U; /* arb word RTR bit */
    fix_crc(fwire, 16);
    assert(can_decode_frame(fwire, (size_t)fn).err == CanError_MalformedHeader);

    /* 6. Malformed-frame corpus: truncation, invalid ids/DLCs, payload overrun */
    {
        uint8_t tiny[10];
        memset(tiny, 0, sizeof(tiny));
        for (size_t len = 0; len < 10; ++len) {
            assert(can_decode_frame(tiny, len).err == CanError_BufferTooSmall);
        }
    }
    /* 11-bit ID above 0x7FF with eff=0 must be InvalidId even with valid CRC */
    memcpy(wire, cwire, (size_t)cn);
    wire[1] |= 0x08U;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_InvalidId);

    /* Classic frame claims DLC 9/16 -> InvalidDlc */
    memcpy(wire, cwire, (size_t)cn);
    wire[5] = 9;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_InvalidDlc);

    memcpy(wire, cwire, (size_t)cn);
    wire[5] = 16;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_InvalidDlc);

    /* Classic frame declares DLC=4 but carries 8 payload bytes -> PayloadTooLong */
    memcpy(wire, cwire, (size_t)cn);
    wire[5] = 4;
    fix_crc(wire, 16);
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_PayloadTooLong);

    /* One trailing byte beyond classic max 8 -> PayloadTooLong */
    memcpy(wire, cwire, (size_t)cn);
    wire[cn] = 0;
    fix_crc(wire, 17);
    assert(can_decode_frame(wire, (size_t)cn + 1).err == CanError_PayloadTooLong);

    /* Bad CRC in either byte */
    memcpy(wire, cwire, (size_t)cn);
    wire[16] ^= 0x80U;
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_CrcMismatch);
    memcpy(wire, cwire, (size_t)cn);
    wire[17] ^= 0x01U;
    assert(can_decode_frame(wire, (size_t)cn).err == CanError_CrcMismatch);

    /* Every truncated prefix of a valid frame (10..17 bytes) must be rejected */
    for (size_t len = 10; len < (size_t)cn; ++len) {
        assert(can_decode_frame(cwire, len).err != CanError_Ok);
    }

    /* CAN-FD header with DLC=8 but 9 payload bytes -> PayloadTooLong */
    uint8_t fd_over[80];
    memset(fd_over, 0, sizeof(fd_over));
    int64_t fd_hdr = can_encode_frame(
        0x123U, 0, 0, 1, 0, 0, p8, sizeof(p8), fd_over, sizeof(fd_over)
    );
    assert(fd_hdr == 18);
    fd_over[18] = 0xAAU;
    fix_crc(fd_over, 17);
    assert(can_decode_frame(fd_over, 19).err == CanError_PayloadTooLong);

    /* Encoding boundary gates */
    uint8_t small_out[10];
    assert(
        can_encode_frame(0x123U, 0, 0, 0, 0, 0, p8, sizeof(p8), small_out, sizeof(small_out))
        == -4
    );
    assert(
        can_encode_frame(0x20000000U, 1, 0, 0, 0, 0, p8, sizeof(p8), wire, sizeof(wire)) == -1
    );
    assert(can_encode_frame(0x7FFU, 0, 0, 0, 0, 0, p8, sizeof(p8), wire, sizeof(wire)) == 18);

    /* Flag gates: illegal ISO 11898-1 combinations and non-boolean flag values
       are rejected with CAN_ERR_INVALID_FLAGS (-6) instead of being masked. */
    assert(can_encode_frame(0x123U, 0, 0, 0, 1, 0, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 0, 0, 0, 1, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 1, 1, 0, 0, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 1, 1, 1, 0, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 2, 0, 0, 0, 0, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 2, 0, 0, 0, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 0, 2, 0, 0, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 0, 1, 0xFF, 0, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 0, 1, 0, 2, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    /* Flags gate runs before id/payload gates; valid flag combinations still encode. */
    assert(can_encode_frame(0x800U, 0, 0, 0, 0, 2, p8, sizeof(p8), wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 0, 0, 1, 0, NULL, 12, wire, sizeof(wire)) == -6);
    assert(can_encode_frame(0x123U, 0, 1, 0, 0, 0, p8, 0, wire, sizeof(wire)) == 10);
    assert(can_decode_frame(wire, 10).err == CanError_Ok);
    assert(
        can_encode_frame(0x18DAF110U, 1, 0, 1, 1, 1, p64, sizeof(p64), wire, sizeof(wire)) == 74
    );
    assert(can_decode_frame(wire, 74).err == CanError_Ok);

    /* Seeded malformed-frame fuzz corpus: decode must always terminate safely,
       and every successful encode must round-trip through decode. */
    uint32_t rng = 0xC0FFEE01U;
    uint8_t fzbuf[80];
    for (int iter = 0; iter < 2000; ++iter) {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        size_t flen = (size_t)(rng % 80U);
        for (size_t i = 0; i < flen; ++i) {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            fzbuf[i] = (uint8_t)(rng & 0xFFU);
        }
        CanFrameHeader fh = can_decode_frame(fzbuf, flen);
        assert((unsigned)fh.err <= (unsigned)CanError_MalformedHeader);
    }
    for (int iter = 0; iter < 500; ++iter) {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        uint32_t fid = (rng & 0x1FFFFFFFU);
        uint8_t feff = (uint8_t)((rng >> 29) & 1U);
        uint8_t ffdf = (uint8_t)((rng >> 28) & 1U);
        uint8_t fbrs = (uint8_t)((rng >> 27) & 1U);
        uint8_t fesi = (uint8_t)((rng >> 26) & 1U);
        uint8_t frtr = (uint8_t)((rng >> 25) & 1U);
        size_t plen = (size_t)((rng >> 8) % 65U);
        for (size_t i = 0; i < plen; ++i) {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            fzbuf[i] = (uint8_t)(rng & 0xFFU);
        }
        int64_t enc = can_encode_frame(
            fid, feff, frtr, ffdf, fbrs, fesi, fzbuf, plen, wire, sizeof(wire)
        );
        if ((ffdf == 0 && (fbrs != 0 || fesi != 0)) || (ffdf != 0 && frtr != 0)) {
            assert(enc == -6);
        } else if (enc > 0) {
            CanFrameHeader rh = can_decode_frame(wire, (size_t)enc);
            assert(rh.err == CanError_Ok);
            assert(rh.id == fid);
            assert(rh.payload_len == plen);
            assert(rh.eff == feff && rh.rtr == frtr && rh.fdf == ffdf);
            assert(rh.brs == fbrs && rh.esi == fesi);
        } else {
            /* With valid flags only the id-range or payload-length gates reject. */
            assert(enc == -1 || enc == -2);
        }
    }

    /* 7. Null pointers and zero-capacity buffers fail closed */
    {
        assert(can_crc15(NULL, 0) == 0);
        assert(can_crc15(NULL, 8) == 0);
        assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, NULL, 8, wire, sizeof(wire)) == -5);
        assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, NULL, 12, wire, sizeof(wire)) == -2);
        assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, NULL, 0, wire, sizeof(wire)) == 10);
        assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, p8, 8, NULL, sizeof(wire)) == -5);
        assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, p8, 8, NULL, 0) == -4);
        assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, p8, 8, wire, 0) == -4);
        assert(can_encode_frame(0x123U, 0, 0, 0, 0, 0, NULL, 8, NULL, 0) == -4);
        assert(can_encode_frame(0x123U, 0, 0, 0, 1, 0, NULL, 8, NULL, 0) == -6);
        assert(can_decode_frame(NULL, 0).err == CanError_BufferTooSmall);
        assert(can_decode_frame(NULL, 10).err == CanError_MalformedHeader);
        assert(can_decode_frame(NULL, 80).err == CanError_MalformedHeader);
    }

    printf("[fmx_can] PASS: CAN 2.0A/B + CAN-FD 64B + CRC-15 + reserved/flags rejection\n");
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
