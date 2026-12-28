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

    // 7. Exhaustive TKEEP helper corpus over all 256 byte masks
    for (uint32_t m = 0; m < 256; ++m) {
        uint32_t want_pc = 0;
        for (uint32_t b = 0; b < 8; ++b) {
            if (((m >> b) & 1U) != 0U) {
                want_pc++;
            }
        }
        assert(axis_tkeep_popcount((uint8_t)m) == want_pc);
        assert(axis_tkeep_is_contiguous((uint8_t)m) == (((m & (m + 1U)) == 0U) ? 1 : 0));
        if (m < 9U) {
            assert(axis_tkeep_for_len(m) == (uint8_t)((1U << m) - 1U));
        }
    }
    assert(axis_tkeep_for_len(9) == 0xFF);
    assert(axis_tkeep_for_len(1000) == 0xFF);

    // 8. Pack/unpack empty frame, max 512-byte frame & size gates
    {
        uint8_t dummy[1] = { 0 };
        AxisBeat64 eb[64];
        AxisFrameHeader eh;
        int64_t eb_n = axis_pack_frame(dummy, 0, 1, 2, 3, eb, 1, &eh);
        assert(eb_n == 1);
        assert(eh.frame_bytes == 0 && eh.beat_count == 1);
        assert(eb[0].tkeep == 0x00 && axis_beat_is_last(&eb[0]) == 1);
        uint8_t un_empty[1] = { 0 };
        uint64_t elen = 99;
        assert(axis_unpack_frame(eb, 1, un_empty, 1, &elen) == 1);
        assert(elen == 0);

        uint8_t p512[512];
        for (size_t i = 0; i < sizeof(p512); ++i) {
            p512[i] = (uint8_t)(i * 7U + 3U);
        }
        assert(axis_pack_frame(p512, sizeof(p512), 0, 0, 0, eb, 63, &eh) == -3);
        int64_t max_n = axis_pack_frame(p512, sizeof(p512), 0, 0, 0, eb, 64, &eh);
        assert(max_n == 64);
        assert(eh.frame_bytes == 512 && eh.beat_count == 64);
        assert(axis_beat_is_last(&eb[63]) == 1 && eb[63].tkeep == 0xFF);
        uint8_t un512[512];
        uint64_t ulen = 0;
        assert(axis_unpack_frame(eb, 64, un512, 511, &ulen) == -3);
        assert(axis_unpack_frame(eb, 64, un512, 512, &ulen) == 64);
        assert(ulen == 512 && memcmp(p512, un512, 512) == 0);

        uint8_t p513[513];
        memset(p513, 0x55, sizeof(p513));
        assert(axis_pack_frame(p513, sizeof(p513), 0, 0, 0, eb, 64, &eh) == -8);
        assert(axis_unpack_frame(eb, 0, un512, 512, &ulen) == -2);
        assert(axis_unpack_frame(eb, 65, un512, 512, &ulen) == -8);
    }

    // 9. Unpack malformed beat corpus: flags, TKEEP and TLAST violations
    {
        uint8_t out[64] = { 0 };
        uint64_t out_n = 0;
        AxisBeat64 mb[3];
        memcpy(mb, beats, sizeof(AxisBeat64) * 3);

        mb[0].flags = (uint8_t)(mb[0].flags & ~2U);
        assert(axis_unpack_frame(mb, 3, out, sizeof(out), &out_n) == -6);

        memcpy(mb, beats, sizeof(AxisBeat64) * 3);
        mb[0].tkeep = 0xFE;
        assert(axis_unpack_frame(mb, 3, out, sizeof(out), &out_n) == -4);

        memcpy(mb, beats, sizeof(AxisBeat64) * 3);
        mb[0].tkeep = 0x00;
        assert(axis_unpack_frame(mb, 3, out, sizeof(out), &out_n) == -4);

        memcpy(mb, beats, sizeof(AxisBeat64) * 3);
        mb[1].tkeep = 0x80;
        assert(axis_unpack_frame(mb, 3, out, sizeof(out), &out_n) == -4);

        memcpy(mb, beats, sizeof(AxisBeat64) * 3);
        mb[2].tkeep = 0xF0;
        assert(axis_unpack_frame(mb, 3, out, sizeof(out), &out_n) == -4);

        memcpy(mb, beats, sizeof(AxisBeat64) * 3);
        mb[0].flags = (uint8_t)(mb[0].flags | 1U);
        assert(axis_unpack_frame(mb, 3, out, sizeof(out), &out_n) == -7);

        memcpy(mb, beats, sizeof(AxisBeat64) * 3);
        mb[1].flags = (uint8_t)(mb[1].flags | 1U);
        assert(axis_unpack_frame(mb, 3, out, sizeof(out), &out_n) == -7);
    }

    // 10. FIFO wrap-around, corrupt-count and pop-empty corpus
    {
        axis_fifo_init(&fifo);
        AxisBeat64 popped;
        assert(axis_fifo_pop(&fifo, &popped) == -2);
        fifo.count = 33;
        assert(axis_fifo_len(&fifo) == 32);
        assert(axis_fifo_free(&fifo) == 0);
        uint32_t dropped_before = fifo.dropped;
        assert(axis_fifo_push(&fifo, beats[0]) == -1);
        assert(fifo.dropped == dropped_before + 1);
        assert(axis_fifo_drain_frame(&fifo, drained, 8) == -8);
        axis_fifo_init(&fifo);
        for (int i = 0; i < 40; ++i) {
            AxisBeat64 b = beats[i % 3];
            b.tdata = (uint64_t)i;
            assert(axis_fifo_push(&fifo, b) == 0);
            if (i >= 31) {
                assert(axis_fifo_pop(&fifo, &popped) == 0);
                assert(popped.tdata == (uint64_t)(i - 31));
            }
        }
        while (axis_fifo_len(&fifo) > 0) {
            assert(axis_fifo_pop(&fifo, &popped) == 0);
        }
        assert(axis_fifo_pop(&fifo, &popped) == -2);
    }

    // 11. Seeded FIFO random push/pop model differential
    {
        uint32_t rng = 0xC0FFEE11U;
        AxisBeat64 model[32];
        size_t mhead = 0, mtail = 0, mcnt = 0;
        axis_fifo_init(&fifo);
        for (int iter = 0; iter < 3000; ++iter) {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            uint32_t op = rng % 2U;
            if (op == 0) {
                AxisBeat64 b = beats[rng % 3U];
                b.tdata = (uint64_t)iter;
                int64_t rc = axis_fifo_push(&fifo, b);
                if (mcnt == 32) {
                    assert(rc == -1);
                } else {
                    assert(rc == 0);
                    model[mtail] = b;
                    mtail = (mtail + 1) % 32;
                    mcnt++;
                }
            } else {
                AxisBeat64 got;
                int64_t rc = axis_fifo_pop(&fifo, &got);
                if (mcnt == 0) {
                    assert(rc == -2);
                } else {
                    assert(rc == 0);
                    assert(memcmp(&got, &model[mhead], sizeof(AxisBeat64)) == 0);
                    mhead = (mhead + 1) % 32;
                    mcnt--;
                }
            }
            assert(axis_fifo_len(&fifo) == (uint32_t)mcnt);
            assert(fifo.count == (uint32_t)mcnt);
            assert(axis_fifo_free(&fifo) == (uint32_t)(32 - mcnt));
        }
    }

    // 12. Seeded SkidBuffer 2-entry model differential
    {
        uint32_t rng = 0xC0FFEE12U;
        AxisBeat64 model[2];
        size_t mcnt = 0;
        axis_skid_init(&sb);
        AxisBeat64 outb;
        memset(&outb, 0, sizeof(outb));
        uint64_t seq = 1;
        for (int iter = 0; iter < 2000; ++iter) {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            uint8_t in_valid = (uint8_t)(rng & 1U);
            uint8_t out_ready = (uint8_t)((rng >> 1) & 1U);
            AxisBeat64 inb = beats[rng % 3U];
            inb.tdata = seq++;
            int64_t want = 0;
            if (mcnt > 0 && out_ready != 0) {
                want |= 2;
            }
            if (in_valid != 0 && mcnt < 2) {
                want |= 1;
            }
            int64_t res = axis_skid_step(&sb, in_valid, inb, out_ready, &outb);
            assert(res == want);
            if ((res & 2) != 0) {
                assert(memcmp(&outb, &model[0], sizeof(AxisBeat64)) == 0);
                if (mcnt == 2) {
                    model[0] = model[1];
                    mcnt = 1;
                } else {
                    mcnt = 0;
                }
            }
            if ((res & 1) != 0) {
                assert(mcnt < 2);
                model[mcnt++] = inb;
            }
            assert(axis_skid_in_ready(&sb) == (mcnt < 2 ? 1 : 0));
            assert(axis_skid_out_valid(&sb) == (mcnt > 0 ? 1 : 0));
        }
    }

    // 13. Null pointers, zero caps and corrupted descriptors fail closed
    {
        AxisBeat64 nb = beats[0];
        AxisFrameHeader nh = {0};
        uint64_t nlen = 123;
        uint8_t nbuf[32];
        AxisFifo32 nf;
        AxisSkidBuf ns;
        AxisBeat64 popped;

        assert(axis_beat_is_last(NULL) == 0);
        assert(axis_beat_is_valid(NULL) == 0);
        assert(axis_fifo_len(NULL) == 0);
        assert(axis_fifo_free(NULL) == 0);
        assert(axis_skid_in_ready(NULL) == 0);
        assert(axis_skid_out_valid(NULL) == 0);

        // pack: NULL payload with len>0, NULL beat buffer, NULL header
        assert(axis_pack_frame(NULL, 8, 0, 0, 0, beats, 8, &nh) == -9);
        assert(axis_pack_frame(payload, 19, 0, 0, 0, NULL, 8, &nh) == -9);
        assert(axis_pack_frame(payload, 19, 0, 0, 0, beats, 8, NULL) == -9);
        // empty payload with NULL pointer and zero length stays valid
        AxisBeat64 one[1];
        assert(axis_pack_frame(NULL, 0, 0, 0, 0, one, 1, &nh) == 1);
        // undersized beat capacity keeps its dedicated error
        assert(axis_pack_frame(payload, 19, 0, 0, 0, beats, 2, &nh) == -3);

        // unpack: NULL beats, NULL output buffer, NULL out_len
        assert(axis_unpack_frame(NULL, 3, nbuf, sizeof(nbuf), &nlen) == -9);
        assert(axis_unpack_frame(beats, 3, NULL, sizeof(nbuf), &nlen) == -9);
        assert(axis_unpack_frame(beats, 3, nbuf, sizeof(nbuf), NULL) == -9);
        assert(axis_unpack_frame(beats, 3, NULL, 0, &nlen) == -3);
        assert(axis_unpack_frame(beats, 0, NULL, 0, NULL) == -2);
        assert(axis_unpack_frame(beats, 65, NULL, 0, NULL) == -8);

        // FIFO init/push/pop/drain reject NULL state without mutating outputs
        axis_fifo_init(NULL);
        assert(axis_fifo_push(NULL, nb) == -9);
        assert(axis_fifo_pop(NULL, &popped) == -9);
        axis_fifo_init(&nf);
        assert(axis_fifo_pop(&nf, NULL) == -2);
        assert(axis_fifo_push(&nf, nb) == 0);
        uint32_t keep_cnt = nf.count;
        uint32_t keep_tail = nf.tail;
        assert(axis_fifo_pop(&nf, NULL) == -9);
        assert(nf.count == keep_cnt && nf.tail == keep_tail);
        assert(axis_fifo_drain_frame(NULL, drained, 8) == -9);
        assert(axis_fifo_drain_frame(&nf, NULL, 8) == -9);
        assert(nf.count == keep_cnt && nf.tail == keep_tail);
        axis_fifo_init(&nf);
        assert(axis_fifo_drain_frame(&nf, drained, 0) == -2);
        assert(axis_fifo_drain_frame(&nf, NULL, 0) == -2);

        // Skid buffer rejects NULL state / output slot fail closed
        axis_skid_init(NULL);
        assert(axis_skid_step(NULL, 1, nb, 1, &popped) == -9);
        axis_skid_init(&ns);
        assert(axis_skid_step(&ns, 1, nb, 1, NULL) == -9);
        assert(ns.out_valid == 0 && ns.skid_valid == 0);
        // corrupted skid_valid treated as occupied (single-bit semantics, no OOB)
        ns.skid_valid = 0xFF;
        assert(axis_skid_in_ready(&ns) == 0);
        ns.skid_valid = 0;
        ns.out_valid = 0x7F;
        assert(axis_skid_out_valid(&ns) == 1);
    }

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
