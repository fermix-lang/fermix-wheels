#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, verify, and ASan+UBSan check for fmx_dns."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_dns.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")


class DnsPrng:
    """Deterministic xorshift64 PRNG for fixed-seed adversarial corpora."""

    def __init__(self, seed: int) -> None:
        self.state = seed & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        x = self.state
        x ^= (x << 13) & 0xFFFFFFFFFFFFFFFF
        x ^= x >> 7
        x ^= (x << 17) & 0xFFFFFFFFFFFFFFFF
        self.state = x
        return x

    def below(self, n: int) -> int:
        return self.next_u64() % n


def _dns_decode_name(pkt: bytes, start: int) -> tuple[str, int, int, int, int]:
    """Reference DNS name decoder matching the wheel's strict pointer contract."""
    total = len(pkt)
    if start >= total:
        return ("TruncatedName", 0, 0, 0, 0)
    pos = start
    max_target = start
    jumped = 0
    jumps = 0
    next_offset = start
    wire_len = 0
    label_count = 0
    for _ in range(128):
        if pos >= total:
            return ("TruncatedName", 0, 0, 0, 0)
        len_byte = pkt[pos]
        if len_byte == 0:
            if jumped == 0:
                next_offset = pos + 1
            return ("Ok", next_offset, wire_len + 1, label_count, jumps)
        tag = (len_byte >> 6) & 3
        if tag == 3:
            ptr_end = pos + 2
            if ptr_end > total:
                return ("TruncatedName", 0, 0, 0, 0)
            target = ((len_byte & 0x3F) << 8) | pkt[pos + 1]
            if target < 12 or target >= total:
                return ("InvalidPointer", 0, 0, 0, 0)
            if target >= max_target:
                return ("CompressionLoop", 0, 0, 0, 0)
            max_target = target
            if jumped == 0:
                next_offset = ptr_end
                jumped = 1
            jumps += 1
            if jumps > 16:
                return ("CompressionLoop", 0, 0, 0, 0)
            pos = target
        else:
            if tag != 0:
                return ("InvalidPointer", 0, 0, 0, 0)
            label_len = len_byte
            if label_len > 63:
                return ("LabelTooLong", 0, 0, 0, 0)
            label_end = pos + 1 + label_len
            if label_end > total:
                return ("TruncatedName", 0, 0, 0, 0)
            new_wire = wire_len + label_len + 1
            if new_wire > 254:
                return ("NameTooLong", 0, 0, 0, 0)
            wire_len = new_wire
            label_count += 1
            pos = label_end
    return ("CompressionLoop", 0, 0, 0, 0)


def _dns_model_header(pkt: bytes) -> tuple[str, int, int, int, int, int, int, int, int]:
    if len(pkt) < 12:
        return ("TruncatedHeader", 0, 0, 0, 0, 0, 0, 0, 0)
    ident = int.from_bytes(pkt[0:2], "big")
    flags = int.from_bytes(pkt[2:4], "big")
    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0xF
    rcode = flags & 0xF
    counts = [int.from_bytes(pkt[i : i + 2], "big") for i in (4, 6, 8, 10)]
    return ("Ok", ident, flags, qr, opcode, rcode, *counts)


def _dns_model_question(pkt: bytes, off: int) -> tuple[str, int, int, int]:
    err, nxt, _wl, _lc, _j = _dns_decode_name(pkt, off)
    if err != "Ok":
        return (err, 0, 0, 0)
    if nxt + 4 > len(pkt):
        return ("TruncatedQuestion", 0, 0, 0)
    qtype = int.from_bytes(pkt[nxt : nxt + 2], "big")
    qclass = int.from_bytes(pkt[nxt + 2 : nxt + 4], "big")
    return ("Ok", qtype, qclass, nxt + 4)


def _dns_model_rr(pkt: bytes, off: int) -> tuple[str, int, int, int, int, int, int]:
    err, nxt, _wl, _lc, _j = _dns_decode_name(pkt, off)
    if err != "Ok":
        return (err, 0, 0, 0, 0, 0, 0)
    if nxt + 10 > len(pkt):
        return ("TruncatedRr", 0, 0, 0, 0, 0, 0)
    rtype = int.from_bytes(pkt[nxt : nxt + 2], "big")
    rclass = int.from_bytes(pkt[nxt + 2 : nxt + 4], "big")
    ttl = int.from_bytes(pkt[nxt + 4 : nxt + 8], "big")
    rdlen = int.from_bytes(pkt[nxt + 8 : nxt + 10], "big")
    rdata_off = nxt + 10
    rr_end = rdata_off + rdlen
    if rr_end > len(pkt):
        return ("TruncatedRr", 0, 0, 0, 0, 0, 0)
    return ("Ok", rtype, rclass, ttl, rdata_off, rdlen, rr_end)


def _dns_structured_packets() -> list[bytes]:
    hdr = bytes([0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0])
    pkts: list[bytes] = []
    pkts.append(hdr + b"\x00")
    pkts.append(hdr + b"\x03www\x07example\x03com\x00")
    pkts.append(hdr + b"\x3f" + b"a" * 63 + b"\x00")
    pkts.append(hdr + (b"\x3f" + b"a" * 63) * 3 + b"\x00")
    pkts.append(hdr + (b"\x3f" + b"a" * 63) * 4 + b"\x00")
    pkts.append(hdr + b"\x01a" * 127 + b"\x00")
    pkts.append(hdr + b"\x01a" * 128 + b"\x00")

    pkts.append(hdr + b"\x05abc")
    pkts.append(hdr + b"\x40\x00")
    pkts.append(hdr + b"\x80\x00")
    pkts.append(hdr + b"\xc0")
    pkts.append(hdr + b"\xc0\x00")
    pkts.append(hdr + b"\xc0\x0c")
    pkts.append(hdr + b"\xc0\x0e\x00")
    pkts.append(hdr + b"\xc0\xff")
    pkts.append(hdr + b"\x01a\xc0\x0c")

    for nptrs in (16, 17):
        chain = bytearray(hdr)
        chain.append(0x00)
        prev = 12
        for _ in range(nptrs):
            ptr_off = len(chain)
            chain.append(0xC0 | (prev >> 8))
            chain.append(prev & 0xFF)
            prev = ptr_off
        pkts.append(bytes(chain))

    pointing = bytearray(hdr)
    pointing += b"\x03www\x07example\x03com\x00"
    label_name_off = 12
    ptr_off = len(pointing)
    pointing.append(0xC0 | (label_name_off >> 8))
    pointing.append(label_name_off & 0xFF)
    pkts.append(bytes(pointing))

    base_name = b"\x07example\x03com\x00"
    q = base_name + b"\x00\x01\x00\x01"
    pkts.append(hdr + q)
    pkts.append(hdr + q[:-1])
    pkts.append(hdr + q[:9])
    rr = q + b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x0e\x10\x00\x04\x5d\xb8\xd8\x22"
    pkts.append(hdr + rr)
    pkts.append(hdr + rr[:-1])
    pkts.append(hdr + rr[:-4] + b"\x00\x05ab")
    pkts.append(bytes([0xAB, 0xCD, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]) + rr)
    pkts.append(b"\xab\xcd\x81")
    return pkts


def _dns_random_packets() -> list[bytes]:
    prng = DnsPrng(0x159_159_159)
    biased = [0, 1, 2, 3, 4, 11, 12, 13, 14, 63, 64, 128, 192, 200, 255]
    pkts: list[bytes] = []
    fixed_lens = [0, 1, 2, 3, 11, 12, 13, 16, 29, 45, 63]
    for length in fixed_lens:
        pkts.append(bytes((prng.next_u64() & 0xFF) for _ in range(length)))
    for _ in range(53):
        length = prng.below(72)
        pkts.append(bytes(biased[prng.below(len(biased))] for _ in range(length)))
    return pkts


def _dns_diff_statements() -> tuple[bytes, list[str]]:
    packets = _dns_structured_packets() + _dns_random_packets()
    blob = bytearray()
    rows: list[str] = []
    for pkt in packets:
        off = len(blob)
        blob.extend(pkt)
        plen = len(pkt)
        h = _dns_model_header(pkt)
        if h[0] == "Ok":
            _, ident, flags, qr, opcode, rcode, qd, an, ns, ar = h
            rows.append(
                f"    CHECK_HDR({off}, {plen}, DnsError_Ok, {ident}, {flags}, {qr}, "
                f"{opcode}, {rcode}, {qd}, {an}, {ns}, {ar});"
            )
        else:
            rows.append(
                f"    CHECK_HDR({off}, {plen}, DnsError_{h[0]}, 0, 0, 0, 0, 0, 0, 0, 0, 0);"
            )
        name_offsets = {0, 12, plen // 2}
        for start in sorted(name_offsets):
            r = _dns_decode_name(pkt, start)
            if r[0] == "Ok":
                _, nxt, wl, lc, jp = r
                rows.append(
                    f"    CHECK_NAME({off}, {plen}, {start}, DnsError_Ok, {nxt}, {wl}, {lc}, {jp});"
                )
            else:
                rows.append(
                    f"    CHECK_NAME({off}, {plen}, {start}, DnsError_{r[0]}, 0, 0, 0, 0);"
                )
        for probe in (0, 12):
            qm = _dns_model_question(pkt, probe)
            if qm[0] == "Ok":
                _, qt, qc, qn = qm
                rows.append(
                    f"    CHECK_Q({off}, {plen}, {probe}, DnsError_Ok, {qt}, {qc}, {qn});"
                )
            else:
                rows.append(f"    CHECK_Q({off}, {plen}, {probe}, DnsError_{qm[0]}, 0, 0, 0);")
            rm = _dns_model_rr(pkt, probe)
            if rm[0] == "Ok":
                _, rt, rc, ttl, roff, rlen, rn = rm
                rows.append(
                    f"    CHECK_RR({off}, {plen}, {probe}, DnsError_Ok, "
                    f"{rt}, {rc}, {ttl}, {roff}, {rlen}, {rn});"
                )
            else:
                rows.append(
                    f"    CHECK_RR({off}, {plen}, {probe}, DnsError_{rm[0]}, 0, 0, 0, 0, 0, 0);"
                )
    data = bytes(blob) if blob else b"\x00"
    return data, rows


def _render_dns_diff_corpus() -> str:
    data, rows = _dns_diff_statements()
    lines = ["static const uint8_t DNS_DATA[] = {"]
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    lines.extend(
        [
            "",
            "#define CHECK_HDR(OFF, LEN, E, ID, FL, QR, OP, RC, QD, AN, NS, AR) do { \\",
            "    DnsHeader _h = dns_parse_header(DNS_DATA + (OFF), (LEN)); \\",
            "    int _he = (E); \\",
            "    assert((int)_h.err == _he); \\",
            "    if (_he == DnsError_Ok) { \\",
            "        assert(_h.id == (uint16_t)(ID)); \\",
            "        assert(_h.flags == (uint16_t)(FL)); \\",
            "        assert(_h.qr == (uint8_t)(QR)); \\",
            "        assert(_h.opcode == (uint8_t)(OP)); \\",
            "        assert(_h.rcode == (uint8_t)(RC)); \\",
            "        assert(_h.qdcount == (uint16_t)(QD)); \\",
            "        assert(_h.ancount == (uint16_t)(AN)); \\",
            "        assert(_h.nscount == (uint16_t)(NS)); \\",
            "        assert(_h.arcount == (uint16_t)(AR)); \\",
            "    } \\",
            "} while (0)",
            "",
            "#define CHECK_NAME(OFF, LEN, ST, E, NO, WL, LC, JP) do { \\",
            "    DnsNameResult _n = dns_skip_name(DNS_DATA + (OFF), (LEN), (ST)); \\",
            "    int _ne = (E); \\",
            "    assert((int)_n.err == _ne); \\",
            "    if (_ne == DnsError_Ok) { \\",
            "        assert(_n.next_offset == (uint32_t)(NO)); \\",
            "        assert(_n.wire_len == (uint32_t)(WL)); \\",
            "        assert(_n.label_count == (uint16_t)(LC)); \\",
            "        assert(_n.jumps == (uint8_t)(JP)); \\",
            "    } \\",
            "} while (0)",
            "",
            "#define CHECK_Q(OFF, LEN, OF, E, QT, QC, NO) do { \\",
            "    DnsQuestion _q = dns_parse_question(DNS_DATA + (OFF), (LEN), (OF)); \\",
            "    int _qe = (E); \\",
            "    assert((int)_q.err == _qe); \\",
            "    if (_qe == DnsError_Ok) { \\",
            "        assert(_q.qtype == (uint16_t)(QT)); \\",
            "        assert(_q.qclass == (uint16_t)(QC)); \\",
            "        assert(_q.next_offset == (uint32_t)(NO)); \\",
            "    } \\",
            "} while (0)",
            "",
            "#define CHECK_RR(OFF, LEN, OF, E, RT, RC, TTL, RO, RL, NO) do { \\",
            "    DnsRrView _r = dns_parse_rr(DNS_DATA + (OFF), (LEN), (OF)); \\",
            "    int _re = (E); \\",
            "    assert((int)_r.err == _re); \\",
            "    if (_re == DnsError_Ok) { \\",
            "        assert(_r.rtype == (uint16_t)(RT)); \\",
            "        assert(_r.rclass == (uint16_t)(RC)); \\",
            "        assert(_r.ttl == (uint32_t)(TTL)); \\",
            "        assert(_r.rdata_offset == (uint32_t)(RO)); \\",
            "        assert(_r.rdata_len == (uint16_t)(RL)); \\",
            "        assert(_r.next_offset == (uint32_t)(NO)); \\",
            "    } \\",
            "} while (0)",
            "",
            "static void run_dns_differential(void) {",
            *rows,
            '    printf("[dns] deterministic differential corpus: %zu assertions PASS\\n",',
            f"        (size_t){len(rows)});",
            "}",
        ]
    )
    return "\n".join(lines)


HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_dns_c99.h"

static uint8_t *heap_copy(const uint8_t *src, size_t n) {
    uint8_t *p = (uint8_t *)malloc(n);
    assert(p != NULL);
    memcpy(p, src, n);
    return p;
}

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

static uint64_t dns_next_u64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static int dns_name_err_valid(DnsError err) {
    return err == DnsError_Ok || err == DnsError_TruncatedName
        || err == DnsError_CompressionLoop || err == DnsError_InvalidPointer
        || err == DnsError_NameTooLong || err == DnsError_LabelTooLong;
}

static void dns_fuzz_probe(const uint8_t *buf, size_t len, uint32_t off) {
    DnsHeader h1 = dns_parse_header(buf, len);
    DnsHeader h2 = dns_parse_header(buf, len);
    assert(h1.err == h2.err && h1.id == h2.id && h1.flags == h2.flags);
    if (len < 12) {
        assert(h1.err == DnsError_TruncatedHeader);
    } else {
        assert(h1.err == DnsError_Ok);
        assert(h1.qr == h2.qr && h1.opcode == h2.opcode && h1.rcode == h2.rcode);
        assert(h1.qdcount == h2.qdcount && h1.ancount == h2.ancount);
    }

    DnsNameResult n1 = dns_skip_name(buf, len, off);
    DnsNameResult n2 = dns_skip_name(buf, len, off);
    assert(n1.err == n2.err);
    assert(n1.next_offset == n2.next_offset && n1.wire_len == n2.wire_len);
    assert(n1.label_count == n2.label_count && n1.jumps == n2.jumps);
    assert(dns_name_err_valid(n1.err));
    if (n1.err == DnsError_Ok) {
        assert(n1.next_offset <= len);
        assert(n1.next_offset >= 1);
        assert(n1.wire_len <= 255);
        assert(n1.label_count <= 127);
        assert(n1.jumps <= 16);
    }

    DnsQuestion q1 = dns_parse_question(buf, len, off);
    DnsQuestion q2 = dns_parse_question(buf, len, off);
    assert(q1.err == q2.err);
    assert(q1.qtype == q2.qtype && q1.qclass == q2.qclass);
    assert(q1.next_offset == q2.next_offset);
    assert(q1.err != DnsError_TruncatedHeader);
    if (q1.err == DnsError_Ok) {
        assert(q1.next_offset <= len);
    }

    DnsRrView r1 = dns_parse_rr(buf, len, off);
    DnsRrView r2 = dns_parse_rr(buf, len, off);
    assert(r1.err == r2.err);
    assert(r1.rtype == r2.rtype && r1.rclass == r2.rclass && r1.ttl == r2.ttl);
    assert(r1.next_offset == r2.next_offset);
    assert(r1.err != DnsError_TruncatedHeader);
    if (r1.err == DnsError_Ok) {
        assert(r1.next_offset <= len);
        assert(r1.rdata_offset <= len);
        assert(r1.rdata_offset + (uint32_t)r1.rdata_len == r1.next_offset);
    }
}

static void run_dns_fuzz(void) {
    const int fixed_lens[] = {0, 1, 2, 3, 11, 12, 13, 16, 29, 45, 64, 96};
    size_t nfixed = sizeof(fixed_lens) / sizeof(fixed_lens[0]);
    uint64_t state = 0xD15EA5E5D15EA5E5ULL;
    uint8_t buf[128];
    for (int iter = 0; iter < 1200; iter++) {
        size_t len = (iter < (int)nfixed)
            ? (size_t)fixed_lens[iter]
            : (size_t)(dns_next_u64(&state) % 97);
        for (size_t i = 0; i < len; i++) {
            buf[i] = (uint8_t)(dns_next_u64(&state) & 0xFF);
        }
        uint32_t probe = (uint32_t)(dns_next_u64(&state) % (uint64_t)(len + 2));
        dns_fuzz_probe(buf, len, 0);
        dns_fuzz_probe(buf, len, 12);
        dns_fuzz_probe(buf, len, probe);
    }
    printf("[dns] fixed-seed fuzz: 1200 packets x 3 probes PASS\n");
}

/* __DNS_DIFF_CORPUS__ */

int main(void) {
    const uint8_t valid_dns[] = {
        0xAB, 0xCD, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        7,'e','x','a','m','p','l','e', 3,'c','o','m', 0,
        0x00, 0x01, 0x00, 0x01,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x0E, 0x10,
        0x00, 0x04,
        93, 184, 216, 34
    };
    uint8_t *pkt = heap_copy(valid_dns, sizeof(valid_dns));
    DnsHeader h = dns_parse_header(pkt, sizeof(valid_dns));
    assert(h.err == DnsError_Ok && h.id == 0xABCD && h.qr == 1 && h.opcode == 0 && h.rcode == 0);
    assert(h.qdcount == 1 && h.ancount == 1);

    DnsQuestion q = dns_parse_question(pkt, sizeof(valid_dns), 12);
    assert(q.err == DnsError_Ok && q.qtype == 1 && q.qclass == 1 && q.next_offset == 29);

    DnsRrView rr = dns_parse_rr(pkt, sizeof(valid_dns), q.next_offset);
    assert(rr.err == DnsError_Ok && rr.rtype == 1 && rr.ttl == 3600 && rr.rdata_len == 4);
    assert(pkt[rr.rdata_offset] == 93 && pkt[rr.rdata_offset + 3] == 34);
    free(pkt);

    /* Self-referential compression pointer loop */
    const uint8_t poc_self[] = { 0,0,0,0,0,1,0,0,0,0,0,0, 0xC0, 0x0C, 0x00, 0x01 };
    pkt = heap_copy(poc_self, sizeof(poc_self));
    assert(dns_skip_name(pkt, sizeof(poc_self), 12).err == DnsError_CompressionLoop);
    free(pkt);

    /* Mutual 2-node compression cycle (12 -> 14 -> 12) */
    const uint8_t poc_cycle[] = { 0,0,0,0,0,1,0,0,0,0,0,0, 0xC0, 0x0E, 0xC0, 0x0C };
    pkt = heap_copy(poc_cycle, sizeof(poc_cycle));
    assert(dns_skip_name(pkt, sizeof(poc_cycle), 12).err == DnsError_CompressionLoop);
    free(pkt);

    /* Out-of-bounds compression pointer */
    const uint8_t poc_oob[] = { 0,0,0,0,0,1,0,0,0,0,0,0, 0xC0, 0xFF, 0x00, 0x01 };
    pkt = heap_copy(poc_oob, sizeof(poc_oob));
    assert(dns_skip_name(pkt, sizeof(poc_oob), 12).err == DnsError_InvalidPointer);
    free(pkt);

    /* Reserved label type 0x40 */
    const uint8_t poc_reserved[] = { 0,0,0,0,0,1,0,0,0,0,0,0, 0x40, 0x00 };
    pkt = heap_copy(poc_reserved, sizeof(poc_reserved));
    assert(dns_skip_name(pkt, sizeof(poc_reserved), 12).err == DnsError_InvalidPointer);
    free(pkt);

    /* Oversized RR rdlength */
    const uint8_t poc_rr[] = {
        0,0,0,0,0,0,0,1,0,0,0,0, 0,
        0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C,
        0xFF, 0xFF, 1, 2, 3
    };
    pkt = heap_copy(poc_rr, sizeof(poc_rr));
    assert(dns_parse_rr(pkt, sizeof(poc_rr), 12).err == DnsError_TruncatedRr);
    free(pkt);

    /* Pointer into 12-byte DNS header (RFC 1035 §4.1.4) */
    const uint8_t poc_hdr[] = { 0,0,0,0,0,1,0,0,0,0,0,0, 0xC0, 0x00, 0x00, 0x01 };
    pkt = heap_copy(poc_hdr, sizeof(poc_hdr));
    assert(dns_skip_name(pkt, sizeof(poc_hdr), 12).err == DnsError_InvalidPointer);
    free(pkt);

    /* Forward compression pointer to valid root terminator */
    const uint8_t poc_fwd[] = { 0,0,0,0,0,1,0,0,0,0,0,0, 0xC0, 0x0E, 0x00 };
    pkt = heap_copy(poc_fwd, sizeof(poc_fwd));
    assert(dns_skip_name(pkt, sizeof(poc_fwd), 12).err == DnsError_CompressionLoop);
    free(pkt);

    /* Label-bridged compression cycle (12 -> label 'a' -> 14 -> 12) */
    const uint8_t poc_bridge[] = { 0,0,0,0,0,1,0,0,0,0,0,0, 0x01, 'a', 0xC0, 0x0C };
    pkt = heap_copy(poc_bridge, sizeof(poc_bridge));
    assert(dns_skip_name(pkt, sizeof(poc_bridge), 12).err == DnsError_CompressionLoop);
    free(pkt);

    run_dns_fuzz();
    run_dns_differential();

    printf("[fmx_dns] PASS: valid A-record response + 8 adversarial compression/OOB PoCs\n");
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
    with tempfile.TemporaryDirectory(prefix="fmx_dns_") as tmp:
        td = Path(tmp)
        run([args.fermix1, "check", str(FMX_SRC)], td)
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=freestanding",
                "--c-std=c99",
                str(FMX_SRC),
                str(td / "fmx_dns_c99"),
            ],
            td,
        )
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=freestanding",
                "--c-std=c89",
                str(FMX_SRC),
                str(td / "fmx_dns_c89"),
            ],
            td,
        )
        run(
            [
                args.fermix1,
                "emit",
                "--lib",
                "--profile=audit",
                "--c-std=c99",
                str(FMX_SRC),
                str(td / "fmx_dns_audit"),
            ],
            td,
        )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_dns.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_dns.rs")], td)

        c99_text = (td / "fmx_dns_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        lean_text = (td / "fmx_dns.lean").read_text(encoding="utf-8")
        assert "fmx-lean-v1" in lean_text
        rs_text = (td / "fmx_dns.rs").read_text(encoding="utf-8")
        assert 'extern "C"' in rs_text

        run(
            cc
            + [
                "-std=c99",
                "-pedantic",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_dns_c99.c"),
                "-o",
                str(td / "fmx_dns_c99.o"),
            ],
            td,
        )
        run(
            cc
            + [
                "-std=c89",
                "-pedantic",
                "-O2",
                "-ffreestanding",
                "-fno-builtin",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_dns_c89.c"),
                "-o",
                str(td / "fmx_dns_c89.o"),
            ],
            td,
        )
        run(
            cc
            + [
                "-std=c99",
                "-pedantic",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-c",
                str(td / "fmx_dns_audit.c"),
                "-o",
                str(td / "fmx_dns_audit.o"),
            ],
            td,
        )

        host_c = td / "host_dns.c"
        host_c.write_text(
            HOST_C_SOURCE.replace("/* __DNS_DIFF_CORPUS__ */", _render_dns_diff_corpus()),
            encoding="utf-8",
        )
        host_bin = td / "host_dns"
        san_flags = ["-fsanitize=address,undefined"] if os.name != "nt" else []
        run(
            cc
            + [
                "-std=c99",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                *san_flags,
                f"-I{td}",
                str(host_c),
                str(td / "fmx_dns_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
