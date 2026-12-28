#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix RFC 1055 SLIP + COBS codecs."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_slip_cobs.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_slip_cobs_c99.h"

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    uint8_t enc[640];
    uint8_t dec[640];

    /* 1. SLIP RFC 1055 escaping vectors */
    const uint8_t raw1[] = {
        0x00, 0x11, 0xC0, 0x22, 0xDB, 0x33, 0xC0, 0xDB, 0xFF
    };
    const uint8_t exp1[] = {
        0x00, 0x11, 0xDB, 0xDC, 0x22, 0xDB, 0xDD, 0x33,
        0xDB, 0xDC, 0xDB, 0xDD, 0xFF, 0xC0
    };
    int64_t n = slip_encode(enc, sizeof(enc), raw1, sizeof(raw1));
    assert(n == (int64_t)sizeof(exp1));
    assert(memcmp(enc, exp1, sizeof(exp1)) == 0);
    n = slip_decode(dec, sizeof(dec), enc, (size_t)n);
    assert(n == (int64_t)sizeof(raw1));
    assert(memcmp(dec, raw1, sizeof(raw1)) == 0);

    /* Leading END delimiter accepted for back-to-back framing */
    uint8_t framed[640];
    framed[0] = 0xC0;
    memcpy(framed + 1, exp1, sizeof(exp1));
    n = slip_decode(dec, sizeof(dec), framed, sizeof(exp1) + 1);
    assert(n == (int64_t)sizeof(raw1));
    assert(memcmp(dec, raw1, sizeof(raw1)) == 0);

    /* 2. Zero-length SLIP frame */
    n = slip_encode(enc, sizeof(enc), raw1, 0);
    assert(n == 1 && enc[0] == 0xC0);
    n = slip_decode(dec, sizeof(dec), enc, 1);
    assert(n == 0);
    n = slip_decode(dec, sizeof(dec), enc, 0);
    assert(n == -4);

    /* 3. SLIP full 256-byte round-trip + max boundary checks */
    uint8_t all[256];
    for (int i = 0; i < 256; i++) all[i] = (uint8_t)i;
    int64_t elen = slip_encode(enc, sizeof(enc), all, 256);
    assert(elen > 256);
    assert(slip_encode(enc, (size_t)(elen - 1), all, 256) == -1);
    n = slip_decode(dec, sizeof(dec), enc, (size_t)elen);
    assert(n == 256 && memcmp(dec, all, 256) == 0);
    assert(slip_decode(dec, 255, enc, (size_t)elen) == -1);

    /* 4. SLIP adversarial malformed inputs */
    const uint8_t dangling[] = { 'a', 0xDB };
    assert(slip_decode(dec, sizeof(dec), dangling, sizeof(dangling)) == -2);
    const uint8_t bad_esc[] = { 'a', 0xDB, 0x00, 0xC0 };
    assert(slip_decode(dec, sizeof(dec), bad_esc, sizeof(bad_esc)) == -3);
    const uint8_t missing_end[] = { 'a', 'b', 'c' };
    assert(slip_decode(dec, sizeof(dec), missing_end, sizeof(missing_end)) == -4);
    const uint8_t trailing[] = { 'a', 0xC0, 'b' };
    assert(slip_decode(dec, sizeof(dec), trailing, sizeof(trailing)) == -5);
    const uint8_t only_esc_end[] = { 0xDB, 0xC0 };
    assert(slip_decode(dec, sizeof(dec), only_esc_end, sizeof(only_esc_end)) == -3);
    assert(slip_encode(enc, 0, raw1, 0) == -1);

    /* 5. COBS standard vectors + implicit zero boundaries */
    const uint8_t c1_in[] = { 0x00 };
    const uint8_t c1_exp[] = { 0x01, 0x01 };
    n = cobs_encode(enc, sizeof(enc), c1_in, sizeof(c1_in));
    assert(n == 2 && memcmp(enc, c1_exp, 2) == 0);
    n = cobs_decode(dec, sizeof(dec), enc, (size_t)n);
    assert(n == 1 && dec[0] == 0x00);

    const uint8_t c2_in[] = { 0x11, 0x22, 0x00, 0x33 };
    const uint8_t c2_exp[] = { 0x03, 0x11, 0x22, 0x02, 0x33 };
    n = cobs_encode(enc, sizeof(enc), c2_in, sizeof(c2_in));
    assert(n == 5 && memcmp(enc, c2_exp, 5) == 0);
    n = cobs_decode(dec, sizeof(dec), enc, (size_t)n);
    assert(n == 4 && memcmp(dec, c2_in, 4) == 0);

    n = cobs_encode(enc, sizeof(enc), c2_in, 0);
    assert(n == 1 && enc[0] == 0x01);
    n = cobs_decode(dec, sizeof(dec), enc, 1);
    assert(n == 0);

    /* 6. COBS consistent overhead and max block boundary lengths (254/255/508/509) */
    uint8_t nz[600];
    for (size_t i = 0; i < sizeof(nz); i++) nz[i] = (uint8_t)((i % 250) + 1);
    const size_t lens[] = { 1, 2, 253, 254, 255, 256, 507, 508, 509, 600 };
    for (size_t k = 0; k < sizeof(lens) / sizeof(lens[0]); ++k) {
        size_t len = lens[k];
        int64_t clen = cobs_encode(enc, sizeof(enc), nz, len);
        int64_t max_len = (int64_t)len + 1 + (int64_t)((len - 1) / 254);
        assert(clen == max_len);
        int64_t dlen = cobs_decode(dec, sizeof(dec), enc, (size_t)clen);
        assert(dlen == (int64_t)len);
        assert(memcmp(dec, nz, len) == 0);
        assert(cobs_encode(enc, (size_t)(clen - 1), nz, len) == -1);
        assert(cobs_decode(dec, len - 1, enc, (size_t)clen) == -1);
    }

    /* COBS frames with zeros at block boundaries */
    uint8_t zpat[600];
    for (size_t i = 0; i < sizeof(zpat); i++) {
        zpat[i] = (i % 254 == 0) ? 0x00 : (uint8_t)((i % 251) + 1);
    }
    int64_t zl = cobs_encode(enc, sizeof(enc), zpat, sizeof(zpat));
    assert(zl > 0);
    n = cobs_decode(dec, sizeof(dec), enc, (size_t)zl);
    assert(n == (int64_t)sizeof(zpat) && memcmp(dec, zpat, sizeof(zpat)) == 0);

    /* COBS 0x00 immediately after 254-byte and 508-byte non-zero runs */
    {
        uint8_t run[512];
        memset(run, 0x01, sizeof(run));

        /* 254 + 0x00 -> len 257: [0xFF, 0x01*254, 0x01, 0x01] */
        run[254] = 0x00;
        n = cobs_encode(enc, sizeof(enc), run, 255);
        assert(n == 257);
        assert(enc[0] == 0xFF && enc[255] == 0x01 && enc[256] == 0x01);
        n = cobs_decode(dec, sizeof(dec), enc, 257);
        assert(n == 255 && memcmp(dec, run, 255) == 0);
        assert(cobs_encode(enc, 256, run, 255) == -1);

        /* 254 + 0x00 + 0x00 -> len 258: [0xFF, 0x01*254, 0x01, 0x01, 0x01] */
        run[255] = 0x00;
        n = cobs_encode(enc, sizeof(enc), run, 256);
        assert(n == 258);
        assert(enc[0] == 0xFF && enc[255] == 0x01 && enc[256] == 0x01 && enc[257] == 0x01);
        n = cobs_decode(dec, sizeof(dec), enc, 258);
        assert(n == 256 && memcmp(dec, run, 256) == 0);
        assert(cobs_encode(enc, 257, run, 256) == -1);

        /* 254 + 0x00 + 0x41 -> len 258: [0xFF, 0x01*254, 0x01, 0x02, 0x41] */
        run[255] = 0x41;
        n = cobs_encode(enc, sizeof(enc), run, 256);
        assert(n == 258);
        assert(enc[0] == 0xFF && enc[255] == 0x01 && enc[256] == 0x02 && enc[257] == 0x41);
        n = cobs_decode(dec, sizeof(dec), enc, 258);
        assert(n == 256 && memcmp(dec, run, 256) == 0);
        assert(cobs_encode(enc, 257, run, 256) == -1);

        /* 508 + 0x00 -> len 512: [0xFF, 0x01*254, 0xFF, 0x01*254, 0x01, 0x01] */
        memset(run, 0x01, sizeof(run));
        run[508] = 0x00;
        n = cobs_encode(enc, sizeof(enc), run, 509);
        assert(n == 512);
        assert(enc[0] == 0xFF && enc[255] == 0xFF && enc[510] == 0x01 && enc[511] == 0x01);
        n = cobs_decode(dec, sizeof(dec), enc, 512);
        assert(n == 509 && memcmp(dec, run, 509) == 0);
        assert(cobs_encode(enc, 511, run, 509) == -1);

        /* 508 + 0x00 + 0x41 -> len 513: [0xFF, 0x01*254, 0xFF, 0x01*254, 0x01, 0x02, 0x41] */
        run[509] = 0x41;
        n = cobs_encode(enc, sizeof(enc), run, 510);
        assert(n == 513);
        assert(enc[0] == 0xFF && enc[255] == 0xFF &&
               enc[510] == 0x01 && enc[511] == 0x02 && enc[512] == 0x41);
        n = cobs_decode(dec, sizeof(dec), enc, 513);
        assert(n == 510 && memcmp(dec, run, 510) == 0);
        assert(cobs_encode(enc, 512, run, 510) == -1);
    }

    /* 7. COBS adversarial malformed inputs */
    const uint8_t emb_zero[] = { 0x02, 0x41, 0x00 };
    assert(cobs_decode(dec, sizeof(dec), emb_zero, sizeof(emb_zero)) == -2);
    const uint8_t trunc_block[] = { 0x04, 0x41, 0x42 };
    assert(cobs_decode(dec, sizeof(dec), trunc_block, sizeof(trunc_block)) == -3);
    const uint8_t zero_code[] = { 0x00, 0x41 };
    assert(cobs_decode(dec, sizeof(dec), zero_code, sizeof(zero_code)) == -2);
    assert(cobs_decode(dec, sizeof(dec), zero_code, 0) == -3);
    assert(cobs_encode(enc, 0, c2_in, 4) == -1);

    /* 8. Extended malformed corpus for SLIP */
    {
        const uint8_t lone_esc[] = { 0xDB };
        assert(slip_decode(dec, sizeof(dec), lone_esc, 1) == -2);
        const uint8_t lead_esc[] = { 0xC0, 0xDB };
        assert(slip_decode(dec, sizeof(dec), lead_esc, 2) == -2);
        const uint8_t triple_end[] = { 0xC0, 0xC0, 0xC0 };
        assert(slip_decode(dec, sizeof(dec), triple_end, 3) == -5);
        const uint8_t esc_after_end[] = { 'a', 0xC0, 0xDB };
        assert(slip_decode(dec, sizeof(dec), esc_after_end, 3) == -5);
        const uint8_t double_lead_end[] = { 0xC0, 0xC0 };
        assert(slip_decode(dec, sizeof(dec), double_lead_end, 2) == 0);
        const uint8_t esc_invalid_1[] = { 0xDB, 0x00, 0xC0 };
        assert(slip_decode(dec, sizeof(dec), esc_invalid_1, 3) == -3);
        const uint8_t esc_invalid_2[] = { 0xDB, 0xDB, 0xC0 };
        assert(slip_decode(dec, sizeof(dec), esc_invalid_2, 3) == -3);
        const uint8_t esc_invalid_3[] = { 0xDB, 0xFF, 0xC0 };
        assert(slip_decode(dec, sizeof(dec), esc_invalid_3, 3) == -3);
        assert(slip_decode(dec, (size_t)(sizeof(raw1) - 1), exp1, sizeof(exp1)) == -1);
        /* Back-to-back framed stream decodes one frame at a time */
        uint8_t b2b[640];
        b2b[0] = 0xC0;
        memcpy(b2b + 1, exp1, sizeof(exp1));
        memcpy(b2b + 1 + sizeof(exp1), exp1, sizeof(exp1));
        n = slip_decode(dec, sizeof(dec), b2b, 1 + sizeof(exp1));
        assert(n == (int64_t)sizeof(raw1) && memcmp(dec, raw1, sizeof(raw1)) == 0);
    }

    /* 9. Extended malformed corpus for COBS */
    {
        const uint8_t trunc_ff[] = { 0xFF, 0x01, 0x02, 0x03 };
        assert(cobs_decode(dec, sizeof(dec), trunc_ff, sizeof(trunc_ff)) == -3);
        const uint8_t lone_ff[] = { 0xFF };
        assert(cobs_decode(dec, sizeof(dec), lone_ff, 1) == -3);
        const uint8_t lone_02[] = { 0x02 };
        assert(cobs_decode(dec, sizeof(dec), lone_02, 1) == -3);
        const uint8_t trailing_zero_code[] = { 0x01, 0x00 };
        assert(cobs_decode(dec, sizeof(dec), trailing_zero_code, 2) == -2);
        const uint8_t emb_zero_data[] = { 0x02, 0x00 };
        assert(cobs_decode(dec, sizeof(dec), emb_zero_data, 2) == -2);
        const uint8_t zero_mid[] = { 0x01, 0x00, 0x01 };
        assert(cobs_decode(dec, sizeof(dec), zero_mid, 3) == -2);
        const uint8_t valid_enc[] = { 0x02, 0x41 };
        assert(cobs_decode(dec, 0, valid_enc, 2) == -1);
        const uint8_t valid_two[] = { 0x02, 0x41, 0x01 };
        assert(cobs_decode(dec, 1, valid_two, 3) == -1);
    }

    /* 10. Seeded round-trip + mutation fuzz corpus (SLIP and COBS) */
    {
        uint32_t rng = 0xC0FFEE10U;
        uint8_t fraw[300];
        for (int iter = 0; iter < 800; ++iter) {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            size_t flen = (size_t)(rng % 257U);
            for (size_t i = 0; i < flen; ++i) {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                fraw[i] = (uint8_t)(rng & 0xFFU);
            }
            int64_t slen = slip_encode(enc, sizeof(enc), fraw, flen);
            assert(slen >= 1 && slen <= (int64_t)sizeof(enc));
            int64_t sdlen = slip_decode(dec, sizeof(dec), enc, (size_t)slen);
            assert(sdlen == (int64_t)flen);
            if (flen > 0) {
                assert(memcmp(dec, fraw, flen) == 0);
            }
            int64_t clen = cobs_encode(enc, sizeof(enc), fraw, flen);
            assert(clen >= 1 && clen <= (int64_t)sizeof(enc));
            for (int64_t j = 0; j < clen; ++j) {
                assert(enc[j] != 0x00);
            }
            int64_t cdlen = cobs_decode(dec, sizeof(dec), enc, (size_t)clen);
            assert(cdlen == (int64_t)flen);
            if (flen > 0) {
                assert(memcmp(dec, fraw, flen) == 0);
            }
            /* Mutate encoded byte and random output capacity: decoders must
               return a bounded status without OOB/UB under sanitizers. */
            size_t mpos = (size_t)((rng >> 3) % (uint32_t)slen);
            enc[mpos] ^= (uint8_t)((rng & 0x7FU) | 1U);
            int64_t smrc = slip_decode(dec, (size_t)(rng % 641U), enc, (size_t)slen);
            assert(smrc >= -5 && smrc <= (int64_t)sizeof(dec));
            mpos = (size_t)((rng >> 5) % (uint32_t)clen);
            int64_t clen_mut = cobs_encode(enc, sizeof(enc), fraw, flen);
            assert(clen_mut == clen);
            enc[mpos] ^= (uint8_t)((rng & 0x7FU) | 1U);
            int64_t cmrc = cobs_decode(dec, (size_t)(rng % 641U), enc, (size_t)clen);
            assert(cmrc >= -3 && cmrc <= (int64_t)sizeof(dec));
        }
    }

    /* 11. Null pointers and zero-capacity buffers fail closed */
    {
        const uint8_t valid_frame[] = { 'a', 0xC0 };
        const uint8_t valid_cobs[] = { 0x02, 0x41 };

        assert(slip_encode(NULL, 0, NULL, 0) == -1);
        assert(slip_encode(enc, sizeof(enc), NULL, 0) == 1 && enc[0] == 0xC0);
        assert(slip_encode(enc, sizeof(enc), NULL, 4) == -6);
        assert(slip_encode(NULL, sizeof(enc), raw1, sizeof(raw1)) == -6);
        assert(slip_encode(NULL, 0, raw1, sizeof(raw1)) == -1);
        assert(slip_encode(enc, 0, raw1, sizeof(raw1)) == -1);
        assert(slip_decode(NULL, 0, NULL, 0) == -4);
        assert(slip_decode(dec, sizeof(dec), NULL, 4) == -6);
        assert(slip_decode(NULL, sizeof(dec), valid_frame, sizeof(valid_frame)) == -6);
        assert(slip_decode(dec, 0, valid_frame, sizeof(valid_frame)) == -1);
        assert(slip_decode(NULL, 0, valid_frame, sizeof(valid_frame)) == -1);
        assert(cobs_encode(NULL, 0, NULL, 0) == -1);
        assert(cobs_encode(NULL, sizeof(enc), c2_in, sizeof(c2_in)) == -6);
        assert(cobs_encode(enc, sizeof(enc), NULL, 4) == -6);
        assert(cobs_encode(enc, sizeof(enc), NULL, 0) == 1 && enc[0] == 0x01);
        assert(cobs_decode(NULL, 0, NULL, 0) == -3);
        assert(cobs_decode(dec, sizeof(dec), NULL, 4) == -6);
        assert(cobs_decode(NULL, sizeof(dec), valid_cobs, sizeof(valid_cobs)) == -6);
        assert(cobs_decode(dec, 0, valid_cobs, sizeof(valid_cobs)) == -1);
    }

    printf("[fmx_slip_cobs] PASS: RFC 1055 SLIP + COBS vectors/roundtrip + adversarial gates");
    return 0;
}
"""


def run(cmd: list[str], cwd: Path) -> None:
    res = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_slip_cobs wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_slip_cobs_") as td:
        work = Path(td)
        run([str(args.fermix1), "check", str(FMX_SRC)], cwd=work)
        for std in ("c89", "c99", "c23"):
            stem = f"fmx_slip_cobs_{std}"
            run(
                [
                    str(args.fermix1),
                    "emit",
                    "--lib",
                    "--profile=freestanding",
                    f"--c-std={std}",
                    str(FMX_SRC),
                    str(work / stem),
                ],
                cwd=work,
            )
            c_text = (work / f"{stem}.c").read_text(encoding="utf-8")
            if FORBIDDEN_FREESTANDING_RE.search(c_text):
                raise RuntimeError(f"fmx_slip_cobs ({std}) leaked hosted headers/symbols")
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
                    str(work / f"{stem}.c"),
                    "-o",
                    str(work / f"{stem}.o"),
                ],
                cwd=work,
            )

        host_c = work / "host.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        exe = work / "host"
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
                str(host_c),
                str(work / "fmx_slip_cobs_c99.c"),
                "-o",
                str(exe),
            ],
            cwd=work,
        )
        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        res = subprocess.run([str(exe)], cwd=str(work), capture_output=True, text=True, env=env)
        print(res.stdout.strip())
        if res.returncode != 0:
            raise RuntimeError(f"host failed: {res.stderr}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
