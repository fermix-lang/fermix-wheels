#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_axi_stream."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_axi_stream.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_axi_stream_lib.h"

int main(void) {
    // 1. @packed frozen struct layout & offset checks
    assert(axis_beat_size() == 15);
    assert(sizeof(AxisBeat64) == 15);
    assert(axis_frame_hdr_size() == 11);
    assert(sizeof(AxisFrameHeader) == 11);
    assert(axis_beat_flags_offset() == 14);
    assert(offsetof(AxisBeat64, flags) == 14);

    // 2. TKEEP helpers
    assert(axis_tkeep_for_len(0) == 0x00);
    assert(axis_tkeep_for_len(1) == 0x01);
    assert(axis_tkeep_for_len(3) == 0x07);
    assert(axis_tkeep_for_len(8) == 0xFF);
    assert(axis_tkeep_popcount(0x00) == 0);
    assert(axis_tkeep_popcount(0x07) == 3);
    assert(axis_tkeep_popcount(0xFF) == 8);
    assert(axis_tkeep_is_contiguous(0x00) == 1);
    assert(axis_tkeep_is_contiguous(0x0F) == 1);
    assert(axis_tkeep_is_contiguous(0xFF) == 1);
    assert(axis_tkeep_is_contiguous(0x05) == 0);
    assert(axis_tkeep_is_contiguous(0xF0) == 0);

    // 3. Frame pack & unpack round-trip (19 bytes -> 3 beats: 8B + 8B + 3B)
    uint8_t payload[19];
    for (uint8_t i = 0; i < 19; ++i) {
        payload[i] = (uint8_t)(0xA0u + i);
    }
    AxisBeat64 beats[8];
    AxisFrameHeader hdr;
    int64_t nbeats = axis_pack_frame(payload, 19, 3, 7, 0x1234, beats, 8, &hdr);
    assert(nbeats == 3);
    assert(hdr.frame_bytes == 19);
    assert(hdr.beat_count == 3);
    assert(hdr.tid == 3 && hdr.tdest == 7 && hdr.tuser == 0x1234);

    assert(axis_beat_is_valid(&beats[0]) == 1 && axis_beat_is_last(&beats[0]) == 0);
    assert(beats[0].tkeep == 0xFF);
    assert(axis_beat_is_valid(&beats[1]) == 1 && axis_beat_is_last(&beats[1]) == 0);
    assert(beats[1].tkeep == 0xFF);
    assert(axis_beat_is_valid(&beats[2]) == 1 && axis_beat_is_last(&beats[2]) == 1);
    assert(beats[2].tkeep == 0x07);

    uint8_t unpacked[32] = {0};
    uint64_t out_len = 0;
    assert(axis_unpack_frame(beats, 3, unpacked, 32, &out_len) == 3);
    assert(out_len == 19);
    assert(memcmp(payload, unpacked, 19) == 0);

    // 4. Adversarial unpack rejections
    AxisBeat64 bad[4];
    memcpy(bad, beats, sizeof(AxisBeat64) * 3);
    // Missing TLAST (truncated after 2 full beats)
    assert(axis_unpack_frame(beats, 2, unpacked, 32, &out_len) == -5);
    // Non-contiguous TKEEP
    memcpy(bad, beats, sizeof(AxisBeat64) * 3);
    bad[2].tkeep = 0x05;
    assert(axis_unpack_frame(bad, 3, unpacked, 32, &out_len) == -4);
    // Partial TKEEP on non-last beat
    memcpy(bad, beats, sizeof(AxisBeat64) * 3);
    bad[0].tkeep = 0x0F;
    assert(axis_unpack_frame(bad, 3, unpacked, 32, &out_len) == -4);
    // Trailing beat after TLAST
    memcpy(bad, beats, sizeof(AxisBeat64) * 3);
    bad[3] = beats[2];
    assert(axis_unpack_frame(bad, 4, unpacked, 32, &out_len) == -7);
    // Undersized output buffer
    assert(axis_unpack_frame(beats, 3, unpacked, 10, &out_len) == -3);

    // 5. Bounded AxisFifo32 push/pop/full/drain_frame
    AxisFifo32 fifo;
    axis_fifo_init(&fifo);
    assert(axis_fifo_len(&fifo) == 0);
    assert(axis_fifo_free(&fifo) == 32);
    for (int i = 0; i < 3; ++i) {
        assert(axis_fifo_push(&fifo, beats[i]) == 0);
    }
    assert(axis_fifo_len(&fifo) == 3);
    AxisBeat64 drained[8];
    assert(axis_fifo_drain_frame(&fifo, drained, 8) == 3);
    assert(axis_fifo_len(&fifo) == 0);
    assert(axis_unpack_frame(drained, 3, unpacked, 32, &out_len) == 3);
    assert(out_len == 19 && memcmp(payload, unpacked, 19) == 0);

    // Fill to capacity (32) and verify 33rd push drops
    for (int i = 0; i < 32; ++i) {
        assert(axis_fifo_push(&fifo, beats[0]) == 0);
    }
    assert(axis_fifo_push(&fifo, beats[0]) == -1);
    assert(fifo.dropped == 1);

    // 5b. Atomic axis_fifo_drain_frame edge-case & precedence checks
    // ERR_EMPTY (-2) with out_beats.len == 0 leaves queue untouched
    axis_fifo_init(&fifo);
    assert(axis_fifo_drain_frame(&fifo, drained, 0) == -2);
    assert(fifo.head == 0 && fifo.tail == 0 && fifo.count == 0);

    // ERR_MISSING_TLAST (-5) with 2 non-TLAST beats & precedence over out_beats.len == 0
    assert(axis_fifo_push(&fifo, beats[0]) == 0);
    assert(axis_fifo_push(&fifo, beats[1]) == 0);
    assert(axis_fifo_drain_frame(&fifo, drained, 0) == -5);
    assert(fifo.head == 0 && fifo.tail == 2 && fifo.count == 2);
    assert(axis_fifo_drain_frame(&fifo, drained, 8) == -5);
    assert(fifo.head == 0 && fifo.tail == 2 && fifo.count == 2);

    // ERR_BUF_TOO_SMALL (-3) with 3-beat frame into len=2 leaves queue untouched, then len=3 drains
    assert(axis_fifo_push(&fifo, beats[2]) == 0);
    assert(axis_fifo_drain_frame(&fifo, drained, 2) == -3);
    assert(fifo.head == 0 && fifo.tail == 3 && fifo.count == 3);
    assert(axis_fifo_drain_frame(&fifo, drained, 3) == 3);
    assert(fifo.head == 3 && fifo.tail == 3 && fifo.count == 0);
    assert(axis_unpack_frame(drained, 3, unpacked, 32, &out_len) == 3);
    assert(out_len == 19 && memcmp(payload, unpacked, 19) == 0);

    // Ring wrap-around atomicity (head == 30, slots 30, 31, 0)
    axis_fifo_init(&fifo);
    fifo.head = 30;
    fifo.tail = 30;
    fifo.count = 0;
    assert(axis_fifo_push(&fifo, beats[0]) == 0);
    assert(axis_fifo_push(&fifo, beats[1]) == 0);
    assert(fifo.head == 30 && fifo.tail == 0 && fifo.count == 2);
    assert(axis_fifo_drain_frame(&fifo, drained, 0) == -5);
    assert(fifo.head == 30 && fifo.tail == 0 && fifo.count == 2);
    assert(axis_fifo_push(&fifo, beats[2]) == 0);
    assert(fifo.head == 30 && fifo.tail == 1 && fifo.count == 3);
    assert(axis_fifo_drain_frame(&fifo, drained, 2) == -3);
    assert(fifo.head == 30 && fifo.tail == 1 && fifo.count == 3);
    assert(axis_fifo_drain_frame(&fifo, drained, 3) == 3);
    assert(fifo.head == 1 && fifo.tail == 1 && fifo.count == 0);
    assert(axis_unpack_frame(drained, 3, unpacked, 32, &out_len) == 3);
    assert(out_len == 19 && memcmp(payload, unpacked, 19) == 0);

    // Corrupt q.count = 33 returns ERR_FRAME_TOO_LARGE (-8) without mutating q
    axis_fifo_init(&fifo);
    fifo.head = 5;
    fifo.tail = 6;
    fifo.count = 33;
    assert(axis_fifo_drain_frame(&fifo, drained, 8) == -8);
    assert(fifo.head == 5 && fifo.tail == 6 && fifo.count == 33);

    // 6. 2-register AXI4-Stream Skid Buffer backpressure cycle test
    AxisSkidBuf sb;
    axis_skid_init(&sb);
    AxisBeat64 out_b = {0};
    assert(axis_skid_in_ready(&sb) == 1 && axis_skid_out_valid(&sb) == 0);

    // Cycle 1: push beat 0 while downstream stalled (out_ready=0) -> accepted into out_reg
    assert(axis_skid_step(&sb, 1, beats[0], 0, &out_b) == 1);
    assert(axis_skid_in_ready(&sb) == 1 && axis_skid_out_valid(&sb) == 1);

    // Cycle 2: push beat 1 while still stalled -> accepted into skid_reg, now in_ready=0
    assert(axis_skid_step(&sb, 1, beats[1], 0, &out_b) == 1);
    assert(axis_skid_in_ready(&sb) == 0 && axis_skid_out_valid(&sb) == 1);

    // Cycle 3: push beat 2 while full & stalled -> rejected (res=0)
    assert(axis_skid_step(&sb, 1, beats[2], 0, &out_b) == 0);

    // Cycle 4: downstream ready (out_ready=1) -> emits beat 0, promotes beat 1 to out_reg
    assert(axis_skid_step(&sb, 0, beats[2], 1, &out_b) == 2);
    assert(out_b.tdata == beats[0].tdata);
    assert(axis_skid_in_ready(&sb) == 1 && axis_skid_out_valid(&sb) == 1);

    // Cycle 5: simultaneous emit beat 1 + accept beat 2 -> res == 3
    assert(axis_skid_step(&sb, 1, beats[2], 1, &out_b) == 3);
    assert(out_b.tdata == beats[1].tdata);

    // Cycle 6: emit beat 2
    assert(axis_skid_step(&sb, 0, beats[2], 1, &out_b) == 2);
    assert(out_b.tdata == beats[2].tdata && axis_beat_is_last(&out_b) == 1);
    assert(axis_skid_out_valid(&sb) == 0);

    printf(
        "[fmx_axi_stream] PASS: @packed 15B/11B structs, TKEEP/TLAST frame codec, "
        "AxisFifo32 & AxisSkidBuf backpressure gates"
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
    parser = argparse.ArgumentParser(description="Verify fmx_axi_stream wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_axi_stream_") as td:
        work = Path(td)
        diag = work / "fmx_axi_stream.diag"
        emit_prefix = work / "fmx_axi_stream_lib"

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
