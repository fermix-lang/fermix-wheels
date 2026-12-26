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

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_net_pkt_lib.h"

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
