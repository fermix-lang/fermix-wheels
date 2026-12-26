#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_net_pkt."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_net_pkt.fmx"


class NetPrng:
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

    def byte(self) -> int:
        return self.next_u64() & 0xFF

    def below(self, n: int) -> int:
        return self.next_u64() % n


def _net_u16(buf: bytes, off: int) -> int:
    return (buf[off] << 8) | buf[off + 1]


def _net_u32(buf: bytes, off: int) -> int:
    return int.from_bytes(buf[off : off + 4], "big")


def _net_checksum(data: bytes) -> int:
    """Independent pure-Python RFC 1071 one's-complement checksum."""
    total = 0
    i = 0
    n = len(data)
    while i + 1 < n:
        total += (data[i] << 8) | data[i + 1]
        i += 2
    if i < n:
        total += data[i] << 8
    for _ in range(8):
        carry = total >> 16
        if carry == 0:
            break
        total = (total & 0xFFFF) + carry
    return (~total) & 0xFFFF


def _net_eth_row(pkt: bytes) -> str:
    if len(pkt) < 14:
        return "CHECK_ETH_ERR({off}, {ln}, -1);"
    et = _net_u16(pkt, 12)
    return f"CHECK_ETH_OK({{off}}, {{ln}}, {et}, 14, {len(pkt) - 14});"


def _net_arp_row(pkt: bytes) -> str:
    if len(pkt) < 28:
        return "CHECK_ARP_ERR({off}, {ln}, -1);"
    htype = _net_u16(pkt, 0)
    ptype = _net_u16(pkt, 2)
    hlen = pkt[4]
    plen = pkt[5]
    oper = _net_u16(pkt, 6)
    if hlen != 6 or plen != 4 or htype != 1 or ptype != 0x0800 or oper not in (1, 2):
        return "CHECK_ARP_ERR({off}, {ln}, -5);"
    sha = pkt[8:14]
    tha = pkt[18:24]
    spa = _net_u32(pkt, 14)
    tpa = _net_u32(pkt, 24)
    return (
        f"CHECK_ARP_OK({{off}}, {{ln}}, {htype}, {ptype}, {hlen}, {plen}, {oper}, "
        f"{sha[0]}, {sha[5]}, {tha[0]}, {tha[5]}, {spa}, {tpa});"
    )


def _net_ipv4_row(pkt: bytes) -> str:
    n = len(pkt)
    if n < 20:
        return "CHECK_IPV4_ERR({off}, {ln}, -1);"
    version = pkt[0] >> 4
    ihl = pkt[0] & 0x0F
    if version != 4:
        return "CHECK_IPV4_ERR({off}, {ln}, -2);"
    if ihl < 5:
        return "CHECK_IPV4_ERR({off}, {ln}, -3);"
    hdr_bytes = ihl * 4
    if hdr_bytes > n:
        return "CHECK_IPV4_ERR({off}, {ln}, -1);"
    total_len = _net_u16(pkt, 2)
    if total_len < hdr_bytes or total_len > n:
        return "CHECK_IPV4_ERR({off}, {ln}, -4);"
    dscp = pkt[1]
    ident = _net_u16(pkt, 4)
    flags_frag = _net_u16(pkt, 6)
    ttl = pkt[8]
    protocol = pkt[9]
    hdr_csum = _net_u16(pkt, 10)
    src_ip = _net_u32(pkt, 12)
    dst_ip = _net_u32(pkt, 16)
    payload_len = total_len - hdr_bytes
    return (
        f"CHECK_IPV4_OK({{off}}, {{ln}}, {version}, {ihl}, {dscp}, {protocol}, "
        f"{total_len}, {ident}, {flags_frag}, {ttl}, {hdr_csum}, {src_ip}, {dst_ip}, "
        f"{hdr_bytes}, {payload_len});"
    )


def _net_udp_row(pkt: bytes) -> str:
    n = len(pkt)
    if n < 8:
        return "CHECK_UDP_ERR({off}, {ln}, -1);"
    length = _net_u16(pkt, 4)
    if length < 8 or length > n:
        return "CHECK_UDP_ERR({off}, {ln}, -4);"
    return (
        f"CHECK_UDP_OK({{off}}, {{ln}}, {_net_u16(pkt, 0)}, {_net_u16(pkt, 2)}, "
        f"{length}, {_net_u16(pkt, 6)}, 8, {length - 8});"
    )


def _net_tcp_row(pkt: bytes) -> str:
    n = len(pkt)
    if n < 20:
        return "CHECK_TCP_ERR({off}, {ln}, -1);"
    data_off = (pkt[12] >> 4) & 0x0F
    if data_off < 5:
        return "CHECK_TCP_ERR({off}, {ln}, -3);"
    hdr_bytes = data_off * 4
    if hdr_bytes > n:
        return "CHECK_TCP_ERR({off}, {ln}, -1);"
    return (
        f"CHECK_TCP_OK({{off}}, {{ln}}, {_net_u16(pkt, 0)}, {_net_u16(pkt, 2)}, "
        f"{_net_u32(pkt, 4)}, {_net_u32(pkt, 8)}, {data_off}, {pkt[13]}, "
        f"{_net_u16(pkt, 14)}, {_net_u16(pkt, 16)}, {_net_u16(pkt, 18)}, "
        f"{hdr_bytes}, {n - hdr_bytes});"
    )


def _net_diff_cases() -> list[tuple[str, bytes, str]]:
    cases: list[tuple[str, bytes, str]] = []
    prng = NetPrng(0x159_159)

    csum_specials = [
        b"",
        b"\x00",
        b"\xff",
        b"\xff\xff",
        b"\xff\xff\xff\xff",
        bytes(range(16)),
        bytes([0xFF] * 7),
        bytes([0x00, 0x01, 0xFF, 0xFE, 0x12, 0x34, 0x56]),
        bytes.fromhex("450000730000400040110000c0a80001c0a800c7"),
    ]
    for pkt in csum_specials:
        cases.append(("csum", pkt, f"CHECK_CSUM({{off}}, {{ln}}, {_net_checksum(pkt)});"))
    for _ in range(48):
        length = prng.below(66)
        pkt = bytes(prng.byte() for _ in range(length))
        cases.append(("csum", pkt, f"CHECK_CSUM({{off}}, {{ln}}, {_net_checksum(pkt)});"))

    eth_valid = bytearray(prng.byte() for _ in range(20))
    eth_valid[12] = 0x08
    eth_valid[13] = 0x00
    for cut in range(0, 14):
        cases.append(("eth", bytes(eth_valid[:cut]), _net_eth_row(bytes(eth_valid[:cut]))))
    for _ in range(16):
        length = 14 + prng.below(30)
        pkt = bytes(prng.byte() for _ in range(length))
        cases.append(("eth", pkt, _net_eth_row(pkt)))

    arp_valid = bytearray(28)
    arp_valid[0:2] = b"\x00\x01"
    arp_valid[2:4] = b"\x08\x00"
    arp_valid[4] = 6
    arp_valid[5] = 4
    arp_valid[6:8] = b"\x00\x01"
    for i in range(8, 28):
        arp_valid[i] = prng.byte()
    for cut in range(0, 28, 2):
        cases.append(("arp", bytes(arp_valid[:cut]), _net_arp_row(bytes(arp_valid[:cut]))))
    for oper in (0, 1, 2, 3, 9):
        buf = bytearray(arp_valid)
        buf[6] = 0
        buf[7] = oper
        pkt = bytes(buf)
        cases.append(("arp", pkt, _net_arp_row(pkt)))
    for idx, val in ((0, 0), (1, 6), (2, 0x86), (3, 0xDD), (4, 5), (5, 6)):
        buf = bytearray(arp_valid)
        buf[idx] = val
        pkt = bytes(buf)
        cases.append(("arp", pkt, _net_arp_row(pkt)))
    for _ in range(12):
        buf = bytearray(arp_valid)
        pos = prng.below(28)
        buf[pos] = prng.byte()
        pkt = bytes(buf)
        cases.append(("arp", pkt, _net_arp_row(pkt)))

    for cut in range(0, 20, 2):
        pkt = bytes(arp_valid[:cut]) + b"\x00" * max(0, cut - len(arp_valid))
        cases.append(("ipv4", pkt, _net_ipv4_row(pkt)))
    for ihl in (0, 4, 5, 6, 9, 15):
        length = max(20, ihl * 4 + 4)
        buf = bytearray(prng.byte() for _ in range(length))
        buf[0] = (4 << 4) | ihl
        total = ihl * 4 + 4 if ihl >= 5 else 20
        buf[2] = (total >> 8) & 0xFF
        buf[3] = total & 0xFF
        for variant in (total, ihl * 4, max(0, ihl * 4 - 1), length + 1):
            if variant > 0xFFFF:
                continue
            vb = bytearray(buf)
            vb[2] = (variant >> 8) & 0xFF
            vb[3] = variant & 0xFF
            pkt = bytes(vb)
            cases.append(("ipv4", pkt, _net_ipv4_row(pkt)))
    for version in (0, 6, 15):
        buf = bytearray(20)
        buf[0] = (version << 4) | 5
        buf[2] = 0
        buf[3] = 20
        pkt = bytes(buf)
        cases.append(("ipv4", pkt, _net_ipv4_row(pkt)))
    for _ in range(16):
        length = 20 + prng.below(24)
        buf = bytearray(prng.byte() for _ in range(length))
        buf[0] = (4 << 4) | (5 + prng.below(5))
        total = length - prng.below(6)
        buf[2] = (total >> 8) & 0xFF
        buf[3] = total & 0xFF
        pkt = bytes(buf)
        cases.append(("ipv4", pkt, _net_ipv4_row(pkt)))

    for cut in range(0, 8):
        pkt = bytes(arp_valid[:cut])[:8]
        cases.append(("udp", pkt, _net_udp_row(pkt)))
    for length in (0, 7, 8, 12, 13):
        buf = bytearray(12)
        for i in range(12):
            buf[i] = prng.byte()
        buf[4] = (length >> 8) & 0xFF
        buf[5] = length & 0xFF
        pkt = bytes(buf)
        cases.append(("udp", pkt, _net_udp_row(pkt)))
    for _ in range(12):
        length = 8 + prng.below(16)
        buf = bytearray(prng.byte() for _ in range(length))
        declared = 8 + prng.below(length + 3)
        buf[4] = (declared >> 8) & 0xFF
        buf[5] = declared & 0xFF
        pkt = bytes(buf)
        cases.append(("udp", pkt, _net_udp_row(pkt)))

    for cut in range(0, 20, 2):
        pkt = bytes(arp_valid[:cut])
        cases.append(("tcp", pkt, _net_tcp_row(pkt)))
    for data_off in (0, 4, 5, 6, 10, 15):
        length = max(20, data_off * 4 + 3)
        buf = bytearray(prng.byte() for _ in range(length))
        buf[12] = (data_off << 4) | 0x02
        pkt = bytes(buf)
        cases.append(("tcp", pkt, _net_tcp_row(pkt)))
    for _ in range(16):
        length = 20 + prng.below(24)
        buf = bytearray(prng.byte() for _ in range(length))
        data_off = 5 + prng.below(6)
        buf[12] = (data_off << 4) | (prng.byte() & 0x0F)
        pkt = bytes(buf)
        cases.append(("tcp", pkt, _net_tcp_row(pkt)))

    return cases


def _render_net_diff_corpus() -> str:
    cases = _net_diff_cases()
    blob = bytearray()
    rows: list[str] = []
    for _kind, pkt, template in cases:
        off = len(blob)
        blob.extend(pkt)
        rows.append(template.format(off=off, ln=len(pkt)))
    data = bytes(blob) if blob else b"\x00"
    lines = ["static const uint8_t NET_DATA[] = {"]
    for i in range(0, len(data), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in data[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    lines.extend(
        [
            "",
            "#define CHECK_CSUM(OFF, LEN, EXP) do { \\",
            "    uint16_t _c1 = net_inet_checksum(NET_DATA + (OFF), (LEN)); \\",
            "    uint16_t _c2 = net_inet_checksum(NET_DATA + (OFF), (LEN)); \\",
            "    assert(_c1 == _c2); \\",
            "    assert(_c1 == (uint16_t)(EXP)); \\",
            "} while (0)",
            "#define CHECK_ETH_ERR(OFF, LEN, RC) do { \\",
            "    EthHeader _eh; memset(&_eh, 0, sizeof(_eh)); \\",
            "    assert(net_parse_eth(NET_DATA + (OFF), (LEN), &_eh) == (RC)); \\",
            "} while (0)",
            "#define CHECK_ETH_OK(OFF, LEN, ET, PO, PL) do { \\",
            "    EthHeader _eh; memset(&_eh, 0, sizeof(_eh)); \\",
            "    int64_t _rc = net_parse_eth(NET_DATA + (OFF), (LEN), &_eh); \\",
            "    assert(_rc == 0); \\",
            "    assert(_eh.ethertype == (uint16_t)(ET)); \\",
            "    assert(_eh.payload_off == (uint16_t)(PO)); \\",
            "    assert(_eh.payload_len == (uint32_t)(PL)); \\",
            "} while (0)",
            "#define CHECK_ARP_ERR(OFF, LEN, RC) do { \\",
            "    ArpHeader _ah; memset(&_ah, 0, sizeof(_ah)); \\",
            "    assert(net_parse_arp(NET_DATA + (OFF), (LEN), &_ah) == (RC)); \\",
            "} while (0)",
            "#define CHECK_ARP_OK(OFF, LEN, HT, PT, HL, PL, OP, S0, S5, T0, T5, SPA, TPA) do { \\",
            "    ArpHeader _ah; memset(&_ah, 0, sizeof(_ah)); \\",
            "    int64_t _rc = net_parse_arp(NET_DATA + (OFF), (LEN), &_ah); \\",
            "    assert(_rc == 0); \\",
            "    assert(_ah.htype == (uint16_t)(HT)); \\",
            "    assert(_ah.ptype == (uint16_t)(PT)); \\",
            "    assert(_ah.hlen == (uint8_t)(HL)); \\",
            "    assert(_ah.plen == (uint8_t)(PL)); \\",
            "    assert(_ah.oper == (uint16_t)(OP)); \\",
            "    assert(_ah.sha[0] == (uint8_t)(S0)); \\",
            "    assert(_ah.sha[5] == (uint8_t)(S5)); \\",
            "    assert(_ah.tha[0] == (uint8_t)(T0)); \\",
            "    assert(_ah.tha[5] == (uint8_t)(T5)); \\",
            "    assert(_ah.spa == (uint32_t)(SPA)); \\",
            "    assert(_ah.tpa == (uint32_t)(TPA)); \\",
            "} while (0)",
            "#define CHECK_IPV4_ERR(OFF, LEN, RC) do { \\",
            "    Ipv4Header _ih; memset(&_ih, 0, sizeof(_ih)); \\",
            "    assert(net_parse_ipv4(NET_DATA + (OFF), (LEN), &_ih) == (RC)); \\",
            "} while (0)",
            "#define CHECK_IPV4_OK(OFF, LEN, VER, IHL, DSCP, PROTO, TL, ID, FF, TTL, HC, \\",
            "    SRC, DST, PO, PL) do { \\",
            "    Ipv4Header _ih; memset(&_ih, 0, sizeof(_ih)); \\",
            "    int64_t _rc = net_parse_ipv4(NET_DATA + (OFF), (LEN), &_ih); \\",
            "    assert(_rc == 0); \\",
            "    assert(_ih.version == (uint8_t)(VER)); \\",
            "    assert(_ih.ihl == (uint8_t)(IHL)); \\",
            "    assert(_ih.dscp_ecn == (uint8_t)(DSCP)); \\",
            "    assert(_ih.protocol == (uint8_t)(PROTO)); \\",
            "    assert(_ih.total_len == (uint16_t)(TL)); \\",
            "    assert(_ih.ident == (uint16_t)(ID)); \\",
            "    assert(_ih.flags_frag == (uint16_t)(FF)); \\",
            "    assert(_ih.ttl == (uint8_t)(TTL)); \\",
            "    assert(_ih.reserved == 0); \\",
            "    assert(_ih.hdr_checksum == (uint16_t)(HC)); \\",
            "    assert(_ih.pad == 0); \\",
            "    assert(_ih.src_ip == (uint32_t)(SRC)); \\",
            "    assert(_ih.dst_ip == (uint32_t)(DST)); \\",
            "    assert(_ih.payload_off == (uint32_t)(PO)); \\",
            "    assert(_ih.payload_len == (uint32_t)(PL)); \\",
            "} while (0)",
            "#define CHECK_UDP_ERR(OFF, LEN, RC) do { \\",
            "    UdpHeader _uh; memset(&_uh, 0, sizeof(_uh)); \\",
            "    assert(net_parse_udp(NET_DATA + (OFF), (LEN), &_uh) == (RC)); \\",
            "} while (0)",
            "#define CHECK_UDP_OK(OFF, LEN, SP, DP, LEN2, CS, PO, PL) do { \\",
            "    UdpHeader _uh; memset(&_uh, 0, sizeof(_uh)); \\",
            "    int64_t _rc = net_parse_udp(NET_DATA + (OFF), (LEN), &_uh); \\",
            "    assert(_rc == 0); \\",
            "    assert(_uh.src_port == (uint16_t)(SP)); \\",
            "    assert(_uh.dst_port == (uint16_t)(DP)); \\",
            "    assert(_uh.length == (uint16_t)(LEN2)); \\",
            "    assert(_uh.checksum == (uint16_t)(CS)); \\",
            "    assert(_uh.payload_off == (uint32_t)(PO)); \\",
            "    assert(_uh.payload_len == (uint32_t)(PL)); \\",
            "} while (0)",
            "#define CHECK_TCP_ERR(OFF, LEN, RC) do { \\",
            "    TcpHeader _th; memset(&_th, 0, sizeof(_th)); \\",
            "    assert(net_parse_tcp(NET_DATA + (OFF), (LEN), &_th) == (RC)); \\",
            "} while (0)",
            "#define CHECK_TCP_OK(OFF, LEN, SP, DP, SEQ, ACK, DOFF, FLAGS, WIN, CS, URG, \\",
            "    PO, PL) do { \\",
            "    TcpHeader _th; memset(&_th, 0, sizeof(_th)); \\",
            "    int64_t _rc = net_parse_tcp(NET_DATA + (OFF), (LEN), &_th); \\",
            "    assert(_rc == 0); \\",
            "    assert(_th.src_port == (uint16_t)(SP)); \\",
            "    assert(_th.dst_port == (uint16_t)(DP)); \\",
            "    assert(_th.seq_num == (uint32_t)(SEQ)); \\",
            "    assert(_th.ack_num == (uint32_t)(ACK)); \\",
            "    assert(_th.data_off == (uint8_t)(DOFF)); \\",
            "    assert(_th.flags == (uint8_t)(FLAGS)); \\",
            "    assert(_th.window == (uint16_t)(WIN)); \\",
            "    assert(_th.checksum == (uint16_t)(CS)); \\",
            "    assert(_th.urgent_ptr == (uint16_t)(URG)); \\",
            "    assert(_th.payload_off == (uint32_t)(PO)); \\",
            "    assert(_th.payload_len == (uint32_t)(PL)); \\",
            "} while (0)",
            "",
            "static void run_net_differential(void) {",
            *rows,
            '    printf("[net_pkt] deterministic differential corpus: %zu assertions PASS\\n",',
            f"        (size_t){len(rows)});",
            "}",
        ]
    )
    return "\n".join(lines)


HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_net_pkt_lib.h"

static uint64_t net_next_u64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void net_checksum_identity(const uint8_t *buf, size_t len) {
    uint8_t padded[104];
    memcpy(padded, buf, len);
    size_t plen = len;
    if (plen % 2 == 1) {
        padded[plen] = 0;
        plen++;
    }
    uint16_t c = net_inet_checksum(padded, plen);
    padded[plen] = (uint8_t)(c >> 8);
    padded[plen + 1] = (uint8_t)(c & 0xFF);
    assert(net_inet_checksum(padded, plen + 2) == 0);
}

static void run_net_fuzz(void) {
    uint64_t state = 0xA5A5B6B6C7C7D8D8ULL;
    uint8_t buf[104];
    for (int iter = 0; iter < 1500; iter++) {
        size_t len = (size_t)(net_next_u64(&state) % 97);
        for (size_t i = 0; i < len; i++) {
            buf[i] = (uint8_t)(net_next_u64(&state) & 0xFF);
        }
        net_checksum_identity(buf, len);

        EthHeader e1;
        memset(&e1, 0, sizeof(e1));
        int64_t erc = net_parse_eth(buf, len, &e1);
        assert(erc == (len < 14 ? -1 : 0));
        if (erc == 0) {
            assert(e1.payload_off == 14);
            assert(e1.payload_len == (uint32_t)(len - 14));
        }
        EthHeader e2;
        memset(&e2, 0, sizeof(e2));
        assert(net_parse_eth(buf, len, &e2) == erc);
        assert(memcmp(&e1, &e2, sizeof(e1)) == 0);

        ArpHeader a1;
        memset(&a1, 0, sizeof(a1));
        int64_t arc = net_parse_arp(buf, len, &a1);
        assert(arc == -1 || arc == -5 || arc == 0);
        if (arc == 0) {
            assert(a1.htype == 1 && a1.ptype == 0x0800);
            assert(a1.hlen == 6 && a1.plen == 4);
            assert(a1.oper == 1 || a1.oper == 2);
        }
        ArpHeader a2;
        memset(&a2, 0, sizeof(a2));
        assert(net_parse_arp(buf, len, &a2) == arc);
        assert(memcmp(&a1, &a2, sizeof(a1)) == 0);

        Ipv4Header i1;
        memset(&i1, 0, sizeof(i1));
        int64_t irc = net_parse_ipv4(buf, len, &i1);
        assert(irc == -1 || irc == -2 || irc == -3 || irc == -4 || irc == 0);
        if (irc == 0) {
            assert(i1.version == 4 && i1.ihl >= 5);
            assert(i1.payload_off == (uint32_t)i1.ihl * 4u);
            assert(i1.payload_off + i1.payload_len == i1.total_len);
            assert((size_t)i1.total_len <= len);
        }
        Ipv4Header i2;
        memset(&i2, 0, sizeof(i2));
        assert(net_parse_ipv4(buf, len, &i2) == irc);
        assert(memcmp(&i1, &i2, sizeof(i1)) == 0);

        UdpHeader u1;
        memset(&u1, 0, sizeof(u1));
        int64_t urc = net_parse_udp(buf, len, &u1);
        assert(urc == -1 || urc == -4 || urc == 0);
        if (urc == 0) {
            assert(u1.payload_off == 8);
            assert(u1.payload_off + u1.payload_len == u1.length);
            assert((size_t)u1.length <= len);
        }
        UdpHeader u2;
        memset(&u2, 0, sizeof(u2));
        assert(net_parse_udp(buf, len, &u2) == urc);
        assert(memcmp(&u1, &u2, sizeof(u1)) == 0);

        TcpHeader t1;
        memset(&t1, 0, sizeof(t1));
        int64_t trc = net_parse_tcp(buf, len, &t1);
        assert(trc == -1 || trc == -3 || trc == 0);
        if (trc == 0) {
            assert(t1.data_off >= 5);
            assert(t1.payload_off == (uint32_t)t1.data_off * 4u);
            assert(t1.payload_off + t1.payload_len == (uint32_t)len);
        }
        TcpHeader t2;
        memset(&t2, 0, sizeof(t2));
        assert(net_parse_tcp(buf, len, &t2) == trc);
        assert(memcmp(&t1, &t2, sizeof(t1)) == 0);
    }
    printf("[net_pkt] fixed-seed fuzz + checksum identity: 1500 iterations PASS\n");
}

/* __NET_DIFF_CORPUS__ */

int main(void) {
    // 1. RFC 1071 Internet checksum vector (RFC 1071 §3 / standard IPv4 header)
    const uint8_t ipv4_hdr[20] = {
        0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00,
        0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x01,
        0xc0, 0xa8, 0x00, 0xc7
    };
    uint16_t csum = net_inet_checksum(ipv4_hdr, sizeof(ipv4_hdr));
    assert(csum == 0xb861);

    uint8_t ipv4_with_csum[20];
    memcpy(ipv4_with_csum, ipv4_hdr, 20);
    ipv4_with_csum[10] = (uint8_t)(csum >> 8);
    ipv4_with_csum[11] = (uint8_t)(csum & 0xff);
    assert(net_inet_checksum(ipv4_with_csum, sizeof(ipv4_with_csum)) == 0);

    // Odd-length payload checksum
    const uint8_t odd_buf[3] = {0x01, 0x02, 0x03};
    // Words: 0x0102 + 0x0300 = 0x0402 -> ~0x0402 = 0xFBFD
    assert(net_inet_checksum(odd_buf, sizeof(odd_buf)) == 0xFBFD);

    // 2. Ethernet II + IPv4 + UDP frame
    uint8_t eth_ipv4_udp[14 + 20 + 8 + 4] = {
        // Eth: dst, src, ethertype 0x0800
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x02, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x08, 0x00,
        // IPv4: ver=4, ihl=5, total_len=32, proto=17 (UDP), 10.0.0.1 -> 10.0.0.2
        0x45, 0x00, 0x00, 0x20, 0x12, 0x34, 0x40, 0x00,
        0x40, 0x11, 0x00, 0x00, 0x0a, 0x00, 0x00, 0x01,
        0x0a, 0x00, 0x00, 0x02,
        // UDP: 5353 -> 53, len=12, csum=0xabcd, payload="TEST"
        0x14, 0xe9, 0x00, 0x35, 0x00, 0x0c, 0xab, 0xcd,
        'T', 'E', 'S', 'T'
    };

    EthHeader eth = {0};
    assert(net_parse_eth(eth_ipv4_udp, sizeof(eth_ipv4_udp), &eth) == 0);
    assert(eth.ethertype == 0x0800);
    assert(eth.src_mac[0] == 0x02 && eth.src_mac[5] == 0x55);
    assert(eth.payload_off == 14 && eth.payload_len == 32);
    assert(net_parse_eth(eth_ipv4_udp, 13, &eth) == -1);

    Ipv4Header ip = {0};
    const uint8_t *ip_ptr = eth_ipv4_udp + eth.payload_off;
    assert(net_parse_ipv4(ip_ptr, eth.payload_len, &ip) == 0);
    assert(ip.version == 4 && ip.ihl == 5 && ip.protocol == 17);
    assert(ip.total_len == 32 && ip.src_ip == 0x0a000001U && ip.dst_ip == 0x0a000002U);
    assert(ip.payload_off == 20 && ip.payload_len == 12);

    UdpHeader udp = {0};
    const uint8_t *udp_ptr = ip_ptr + ip.payload_off;
    assert(net_parse_udp(udp_ptr, ip.payload_len, &udp) == 0);
    assert(udp.src_port == 5353 && udp.dst_port == 53 && udp.length == 12);
    assert(udp.payload_off == 8 && udp.payload_len == 4);
    assert(memcmp(udp_ptr + udp.payload_off, "TEST", 4) == 0);

    // 3. ARP frame (Ethernet + IPv4)
    const uint8_t arp_pkt[28] = {
        0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01,
        0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xc0, 0xa8, 0x01, 0x0a,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xc0, 0xa8, 0x01, 0x01
    };
    ArpHeader arp = {0};
    assert(net_parse_arp(arp_pkt, sizeof(arp_pkt), &arp) == 0);
    assert(arp.htype == 1 && arp.ptype == 0x0800 && arp.oper == 1);
    assert(arp.spa == 0xc0a8010aU && arp.tpa == 0xc0a80101U);
    assert(net_parse_arp(arp_pkt, 27, &arp) == -1);

    // ARP reply (oper=2) is accepted; reserved/non-RFC 826 fields are rejected.
    uint8_t arp_reply[28];
    memcpy(arp_reply, arp_pkt, 28);
    arp_reply[7] = 2;
    assert(net_parse_arp(arp_reply, sizeof(arp_reply), &arp) == 0);
    assert(arp.oper == 2);

    uint8_t bad_arp[28];
    memcpy(bad_arp, arp_pkt, 28);
    bad_arp[4] = 5; // hlen != 6
    assert(net_parse_arp(bad_arp, sizeof(bad_arp), &arp) == -5);
    memcpy(bad_arp, arp_pkt, 28);
    bad_arp[5] = 6; // plen != 4
    assert(net_parse_arp(bad_arp, sizeof(bad_arp), &arp) == -5);
    memcpy(bad_arp, arp_pkt, 28);
    bad_arp[1] = 6; // htype=6 (IEEE 802) not Ethernet
    assert(net_parse_arp(bad_arp, sizeof(bad_arp), &arp) == -5);
    memcpy(bad_arp, arp_pkt, 28);
    bad_arp[2] = 0x86;
    bad_arp[3] = 0xdd; // ptype=0x86DD (IPv6)
    assert(net_parse_arp(bad_arp, sizeof(bad_arp), &arp) == -5);
    memcpy(bad_arp, arp_pkt, 28);
    bad_arp[6] = 0;
    bad_arp[7] = 0; // oper=0
    assert(net_parse_arp(bad_arp, sizeof(bad_arp), &arp) == -5);
    memcpy(bad_arp, arp_pkt, 28);
    bad_arp[7] = 3; // RARP request oper=3 rejected
    assert(net_parse_arp(bad_arp, sizeof(bad_arp), &arp) == -5);
    memcpy(bad_arp, arp_pkt, 28);
    bad_arp[7] = 9; // InARP reply oper=9 rejected
    assert(net_parse_arp(bad_arp, sizeof(bad_arp), &arp) == -5);

    // 4. TCP segment with 4-byte options (data_off = 6 -> 24B header) + 3B payload
    const uint8_t tcp_pkt[27] = {
        0x01, 0xbb, 0xc3, 0x50,
        0x11, 0x22, 0x33, 0x44,
        0x55, 0x66, 0x77, 0x88,
        0x60, 0x18, 0x40, 0x00,
        0xde, 0xad, 0x00, 0x00,
        0x02, 0x04, 0x05, 0xb4,
        'O', 'K', '!'
    };
    TcpHeader tcp = {0};
    assert(net_parse_tcp(tcp_pkt, sizeof(tcp_pkt), &tcp) == 0);
    assert(tcp.src_port == 443 && tcp.dst_port == 50000);
    assert(tcp.seq_num == 0x11223344U && tcp.ack_num == 0x55667788U);
    assert(tcp.data_off == 6 && tcp.flags == 0x18);
    assert(tcp.payload_off == 24 && tcp.payload_len == 3);

    // 5. Adversarial bounds / version / IHL rejections
    uint8_t bad_ip[20];
    memcpy(bad_ip, ipv4_hdr, 20);
    bad_ip[0] = 0x65; // IPv6 version in IPv4 parser
    assert(net_parse_ipv4(bad_ip, sizeof(bad_ip), &ip) == -2);

    bad_ip[0] = 0x44; // IHL=4 < 5
    assert(net_parse_ipv4(bad_ip, sizeof(bad_ip), &ip) == -3);

    bad_ip[0] = 0x45;
    bad_ip[2] = 0x00;
    bad_ip[3] = 0x13; // total_len=19 < 20
    assert(net_parse_ipv4(bad_ip, sizeof(bad_ip), &ip) == -4);

    uint8_t bad_udp[8] = {0, 1, 0, 2, 0, 7, 0, 0}; // length=7 < 8
    assert(net_parse_udp(bad_udp, sizeof(bad_udp), &udp) == -4);

    uint8_t bad_tcp[20] = {0};
    bad_tcp[12] = 0x40; // data_off=4 < 5
    assert(net_parse_tcp(bad_tcp, sizeof(bad_tcp), &tcp) == -3);
    bad_tcp[12] = 0x60; // data_off=6 -> 24B > 20B buffer
    assert(net_parse_tcp(bad_tcp, sizeof(bad_tcp), &tcp) == -1);

    run_net_fuzz();
    run_net_differential();

    printf("[fmx_net_pkt] PASS: Eth/ARP/IPv4/UDP/TCP + RFC 1071 + bounds");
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
    parser = argparse.ArgumentParser(description="Verify fmx_net_pkt wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_net_pkt_") as td:
        work = Path(td)
        diag = work / "fmx_net_pkt.diag"
        emit_prefix = work / "fmx_net_pkt_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)

        host_c = work / "host_c.c"
        host_c.write_text(
            HOST_C_SOURCE.replace("/* __NET_DIFF_CORPUS__ */", _render_net_diff_corpus()),
            encoding="utf-8",
        )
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
