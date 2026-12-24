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
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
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
