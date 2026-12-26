#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, verify, and ASan+UBSan check for fmx_modbus."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_modbus.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_modbus_c99.h"

static void append_crc(uint8_t *buf, uint16_t payload_len) {
    uint16_t crc = modbus_crc16(buf, payload_len, payload_len);
    buf[payload_len] = (uint8_t)(crc & 0xFFu);
    buf[payload_len + 1] = (uint8_t)((crc >> 8) & 0xFFu);
}

void fermix_trap_code(uint32_t code) {
    fprintf(stderr, "fermix_trap_code(%u)\n", code);
    abort();
}

int main(void) {
    /* 1. Standard Modbus RTU Read Holding Registers (slave=1, FC=0x03, addr=0x0000, qty=2) */
    uint8_t fc03[8] = { 0x01, 0x03, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00 };
    append_crc(fc03, 6);
    assert(fc03[6] == 0xC4 && fc03[7] == 0x0B);
    ModbusRtuFrame r = modbus_parse_rtu(fc03, sizeof(fc03));
    assert(r.err == ModbusError_Ok && r.slave_id == 1 && r.func_code == 3 && r.quantity == 2);

    /* 2. Valid Write Multiple Registers (FC 0x10, addr=10, qty=2, 4 data bytes) */
    uint8_t fc10[13] = { 0x02, 0x10, 0x00, 0x0A, 0x00, 0x02, 0x04, 0x12, 0x34, 0x56, 0x78, 0, 0 };
    append_crc(fc10, 11);
    r = modbus_parse_rtu(fc10, sizeof(fc10));
    assert(r.err == ModbusError_Ok && r.func_code == 16 && r.start_addr == 10);
    assert(r.data_offset == 7 && r.data_len == 4);

    /* 3. Exception frame (FC 0x83, exc=0x02 Illegal Data Address) */
    uint8_t exc[5] = { 0x01, 0x83, 0x02, 0, 0 };
    append_crc(exc, 3);
    r = modbus_parse_rtu(exc, sizeof(exc));
    assert(r.err == ModbusError_Ok && r.is_exception == 1);
    assert(r.func_code == 3 && r.exception_code == 2);

    /* 4. Adversarial: corrupted CRC */
    fc03[7] ^= 0x01;
    assert(modbus_parse_rtu(fc03, sizeof(fc03)).err == ModbusError_CrcMismatch);

    /* 5. Adversarial: register address wraparound (0xFFFF + qty=2 overflows u16!) */
    uint8_t wrap_reg[8] = { 0x01, 0x03, 0xFF, 0xFF, 0x00, 0x02, 0, 0 };
    append_crc(wrap_reg, 6);
    assert(modbus_parse_rtu(wrap_reg, sizeof(wrap_reg)).err == ModbusError_RegisterOverflow);

    /* 6. Adversarial: FC 0x10 byte_count spoofing (claims 200 bytes on 13-byte frame) */
    uint8_t spoof[13] = { 0x02, 0x10, 0x00, 0x01, 0x00, 0x02, 0xC8, 1, 2, 3, 4, 0, 0 };
    append_crc(spoof, 11);
    assert(modbus_parse_rtu(spoof, sizeof(spoof)).err == ModbusError_ByteCountMismatch);

    /* 7. Modbus TCP MBAP header valid + bad protocol ID + truncated length */
    const uint8_t tcp_ok[12] = { 0x00, 0x01, 0x00, 0x00, 0x00, 0x06, 0x01, 0x03, 0, 0, 0, 2 };
    ModbusTcpHeader th = modbus_parse_tcp_header(tcp_ok, sizeof(tcp_ok));
    assert(th.err == ModbusError_Ok && th.trans_id == 1 && th.unit_id == 1);
    assert(th.func_code == 3 && th.pdu_len == 5);

    const uint8_t tcp_bad_proto[8] = { 0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x01, 0x03 };
    ModbusTcpHeader bad = modbus_parse_tcp_header(tcp_bad_proto, sizeof(tcp_bad_proto));
    assert(bad.err == ModbusError_BadProtocolId);

    const uint8_t tcp_trunc[8] = { 0x00, 0x01, 0x00, 0x00, 0x00, 0x50, 0x01, 0x03 };
    assert(modbus_parse_tcp_header(tcp_trunc, sizeof(tcp_trunc)).err == ModbusError_FrameTooShort);

    /* 8. Reserved function code base_fc == 0 is rejected (normal and exception) */
    uint8_t rsv_fc0[6] = { 0x01, 0x00, 0x00, 0x00, 0, 0 };
    append_crc(rsv_fc0, 4);
    assert(modbus_parse_rtu(rsv_fc0, sizeof(rsv_fc0)).err == ModbusError_InvalidFuncCode);

    uint8_t rsv_exc0[5] = { 0x01, 0x80, 0x01, 0, 0 };
    append_crc(rsv_exc0, 3);
    assert(modbus_parse_rtu(rsv_exc0, sizeof(rsv_exc0)).err == ModbusError_InvalidFuncCode);

    const uint8_t tcp_rsv_fc0[8] = { 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0x00 };
    assert(
        modbus_parse_tcp_header(tcp_rsv_fc0, sizeof(tcp_rsv_fc0)).err ==
        ModbusError_InvalidFuncCode
    );

    const uint8_t tcp_rsv_exc0[8] = { 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x01, 0x80 };
    assert(
        modbus_parse_tcp_header(tcp_rsv_exc0, sizeof(tcp_rsv_exc0)).err ==
        ModbusError_InvalidFuncCode
    );

    /* 9. Reserved RTU slave address 248..255 rejected; 247 remains valid */
    uint8_t rsv_slave[8] = { 0xF8, 0x03, 0x00, 0x00, 0x00, 0x02, 0, 0 };
    append_crc(rsv_slave, 6);
    assert(modbus_parse_rtu(rsv_slave, sizeof(rsv_slave)).err == ModbusError_InvalidSlaveId);

    uint8_t max_slave[8] = { 0xF7, 0x03, 0x00, 0x00, 0x00, 0x02, 0, 0 };
    append_crc(max_slave, 6);
    r = modbus_parse_rtu(max_slave, sizeof(max_slave));
    assert(r.err == ModbusError_Ok && r.slave_id == 247);

    printf(
        "[fmx_modbus] PASS: RTU CRC-16 + FC03/FC10/Exception + MBAP TCP "
        "+ reserved FC/slave gates\n"
    );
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
    with tempfile.TemporaryDirectory(prefix="fmx_modbus_") as tmp:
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
                str(td / "fmx_modbus_c99"),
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
                str(td / "fmx_modbus_c89"),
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
                str(td / "fmx_modbus_audit"),
            ],
            td,
        )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_modbus.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_modbus.rs")], td)

        c99_text = (td / "fmx_modbus_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        lean_text = (td / "fmx_modbus.lean").read_text(encoding="utf-8")
        assert "fmx-lean-v1" in lean_text
        rs_text = (td / "fmx_modbus.rs").read_text(encoding="utf-8")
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
                str(td / "fmx_modbus_c99.c"),
                "-o",
                str(td / "fmx_modbus_c99.o"),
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
                str(td / "fmx_modbus_c89.c"),
                "-o",
                str(td / "fmx_modbus_c89.o"),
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
                str(td / "fmx_modbus_audit.c"),
                "-o",
                str(td / "fmx_modbus_audit.o"),
            ],
            td,
        )

        host_c = td / "host_modbus.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = td / "host_modbus"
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
                str(td / "fmx_modbus_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
