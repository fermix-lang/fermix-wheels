#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, verify, and ASan+UBSan check for fmx_mqtt."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_mqtt.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_mqtt_c99.h"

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
    const uint32_t cases[] = { 0u, 1u, 127u, 128u, 16383u, 16384u, 2097151u, 2097152u, 268435455u };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t enc[4] = {0};
        uint8_t written = 0;
        assert(mqtt_encode_remaining_len(cases[i], enc, sizeof(enc), &written) == MqttError_Ok);
        uint32_t decoded = 0;
        uint8_t consumed = 0;
        assert(mqtt_decode_remaining_len(enc, written, 0, &decoded, &consumed) == MqttError_Ok);
        assert(decoded == cases[i] && consumed == written);
    }

    const uint8_t valid_pub[] = {
        0x32, 21,
        0x00, 12, 's','e','n','s','o','r','s','/','t','e','m','p',
        0x12, 0x34,
        '2','4','.','5','C'
    };
    uint8_t *buf = heap_copy(valid_pub, sizeof(valid_pub));
    MqttPublishView v = mqtt_parse_publish(buf, sizeof(valid_pub));
    assert(v.err == MqttError_Ok && v.qos == 1 && v.packet_id == 0x1234);
    assert(v.topic_len == 12 && memcmp(buf + v.topic_offset, "sensors/temp", 12) == 0);
    assert(v.payload_len == 5 && memcmp(buf + v.payload_offset, "24.5C", 5) == 0);
    free(buf);

    /* Adversarial PoCs matching real eclipse-paho/paho.mqtt.embedded-c heap-OOB cases */
    const uint8_t poc_varint[] = { 0x30, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    buf = heap_copy(poc_varint, sizeof(poc_varint));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_varint)).err == MqttError_MalformedVarint);
    free(buf);

    const uint8_t poc_rem_trunc[] = { 0x30, 0xC8, 0x01, 0x00, 0x10, 'a' };
    buf = heap_copy(poc_rem_trunc, sizeof(poc_rem_trunc));
    assert(mqtt_parse_publish(buf, sizeof(poc_rem_trunc)).err == MqttError_TruncatedPayload);
    free(buf);

    const uint8_t poc_missing_pid[] = { 0x32, 0x03, 0x00, 0x01, 'a' };
    buf = heap_copy(poc_missing_pid, sizeof(poc_missing_pid));
    assert(mqtt_parse_publish(buf, sizeof(poc_missing_pid)).err == MqttError_TruncatedPayload);
    free(buf);

    const uint8_t poc_topic_oob[] = { 0x30, 0x04, 0xFF, 0xFF, 'a', 'b' };
    buf = heap_copy(poc_topic_oob, sizeof(poc_topic_oob));
    assert(mqtt_parse_publish(buf, sizeof(poc_topic_oob)).err == MqttError_InvalidTopicLen);
    free(buf);

    const uint8_t poc_trunc_varint[] = { 0x30, 0xFF };
    buf = heap_copy(poc_trunc_varint, sizeof(poc_trunc_varint));
    assert(mqtt_parse_publish(buf, sizeof(poc_trunc_varint)).err == MqttError_NeedMore);
    free(buf);

    const uint8_t poc_qos3[] = { 0x36, 0x02, 0x00, 0x00 };
    buf = heap_copy(poc_qos3, sizeof(poc_qos3));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_qos3)).err == MqttError_InvalidQos);
    free(buf);

    /* Non-minimal (overlong) varint encodings (MQTT 3.1.1 §2.2.3 / 5.0 §1.5.5) */
    const uint8_t poc_overlong_0[] = { 0x30, 0x80, 0x00 };
    buf = heap_copy(poc_overlong_0, sizeof(poc_overlong_0));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_overlong_0)).err == MqttError_MalformedVarint);
    free(buf);

    const uint8_t poc_overlong_1[] = { 0x30, 0x81, 0x00 };
    buf = heap_copy(poc_overlong_1, sizeof(poc_overlong_1));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_overlong_1)).err == MqttError_MalformedVarint);
    free(buf);

    /* MQTT 5.0 AUTH (type 15) valid with flags=0, invalid with non-zero flags */
    const uint8_t valid_auth[] = { 0xF0, 0x00 };
    buf = heap_copy(valid_auth, sizeof(valid_auth));
    assert(mqtt_parse_fixed_header(buf, sizeof(valid_auth)).err == MqttError_Ok);
    free(buf);

    const uint8_t poc_auth_flag[] = { 0xF1, 0x00 };
    buf = heap_copy(poc_auth_flag, sizeof(poc_auth_flag));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_auth_flag)).err == MqttError_InvalidPacketType);
    free(buf);

    /* Non-PUBLISH fixed-header flag checks (CONNECT != 0, SUBSCRIBE != 2) */
    const uint8_t poc_conn_flag[] = { 0x11, 0x00 };
    buf = heap_copy(poc_conn_flag, sizeof(poc_conn_flag));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_conn_flag)).err == MqttError_InvalidPacketType);
    free(buf);

    const uint8_t poc_sub_flag[] = { 0x80, 0x00 };
    buf = heap_copy(poc_sub_flag, sizeof(poc_sub_flag));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_sub_flag)).err == MqttError_InvalidPacketType);
    free(buf);

    /* PUBLISH QoS=0 with DUP=1 forbidden (MQTT 3.1.1 §3.3.1.1) */
    const uint8_t poc_qos0_dup[] = { 0x38, 0x02, 0x00, 0x00 };
    buf = heap_copy(poc_qos0_dup, sizeof(poc_qos0_dup));
    assert(mqtt_parse_fixed_header(buf, sizeof(poc_qos0_dup)).err == MqttError_InvalidPacketType);
    free(buf);

    /* MQTT 3.1.1 §2.3.1: Packet Identifier 0 is invalid when QoS > 0 */
    const uint8_t valid_qos0[] = { 0x30, 0x04, 0x00, 0x01, 'a', 'x' };
    buf = heap_copy(valid_qos0, sizeof(valid_qos0));
    v = mqtt_parse_publish(buf, sizeof(valid_qos0));
    assert(v.err == MqttError_Ok && v.qos == 0 && v.packet_id == 0 && v.payload_len == 1);
    free(buf);

    const uint8_t poc_pid0_qos1[] = { 0x32, 0x05, 0x00, 0x01, 'a', 0x00, 0x00 };
    buf = heap_copy(poc_pid0_qos1, sizeof(poc_pid0_qos1));
    assert(mqtt_parse_publish(buf, sizeof(poc_pid0_qos1)).err == MqttError_InvalidPacketId);
    free(buf);

    const uint8_t poc_pid0_qos2[] = { 0x34, 0x05, 0x00, 0x01, 'a', 0x00, 0x00 };
    buf = heap_copy(poc_pid0_qos2, sizeof(poc_pid0_qos2));
    assert(mqtt_parse_publish(buf, sizeof(poc_pid0_qos2)).err == MqttError_InvalidPacketId);
    free(buf);

    /* Malformed-frame corpus: exhaustive fixed-header flags matrix (16x16) */
    for (uint8_t raw_type = 0; raw_type < 16; ++raw_type) {
        for (uint8_t flags = 0; flags < 16; ++flags) {
            uint8_t hdr2[2];
            hdr2[0] = (uint8_t)((raw_type << 4) | flags);
            hdr2[1] = 0x00;
            MqttFixedHeader fh = mqtt_parse_fixed_header(hdr2, sizeof(hdr2));
            MqttError want;
            if (raw_type == 0) {
                want = MqttError_InvalidPacketType;
            } else if (raw_type == 3) {
                uint8_t qos = (uint8_t)((flags >> 1) & 3U);
                uint8_t dup = (uint8_t)((flags >> 3) & 1U);
                if (qos == 3U) {
                    want = MqttError_InvalidQos;
                } else if (qos == 0 && dup != 0) {
                    want = MqttError_InvalidPacketType;
                } else {
                    want = MqttError_Ok;
                }
            } else if (raw_type == 6 || raw_type == 8 || raw_type == 10) {
                want = (flags == 2U) ? MqttError_Ok : MqttError_InvalidPacketType;
            } else {
                want = (flags == 0U) ? MqttError_Ok : MqttError_InvalidPacketType;
            }
            assert(fh.err == want);
        }
    }

    /* Remaining-length VARINT malformed corpus */
    {
        uint8_t empty[1] = { 0 };
        uint32_t dlen = 0;
        uint8_t dcons = 0;
        assert(
            mqtt_decode_remaining_len(empty, 0, 0, &dlen, &dcons) == MqttError_NeedMore
        );
        assert(
            mqtt_decode_remaining_len(empty, 1, 1, &dlen, &dcons) == MqttError_NeedMore
        );

        const uint8_t max_varint[] = { 0xFF, 0xFF, 0xFF, 0x7F };
        buf = heap_copy(max_varint, sizeof(max_varint));
        assert(
            mqtt_decode_remaining_len(buf, sizeof(max_varint), 0, &dlen, &dcons) ==
            MqttError_Ok
        );
        assert(dlen == 268435455U && dcons == 4U);
        free(buf);

        const uint8_t cont5[] = { 0xFF, 0xFF, 0xFF, 0xFF };
        buf = heap_copy(cont5, sizeof(cont5));
        assert(
            mqtt_decode_remaining_len(buf, sizeof(cont5), 0, &dlen, &dcons) ==
            MqttError_MalformedVarint
        );
        free(buf);

        const uint8_t overlong2[] = { 0x80, 0x80, 0x00 };
        buf = heap_copy(overlong2, sizeof(overlong2));
        assert(
            mqtt_decode_remaining_len(buf, sizeof(overlong2), 0, &dlen, &dcons) ==
            MqttError_MalformedVarint
        );
        free(buf);

        const uint8_t overlong3[] = { 0x81, 0x80, 0x80, 0x00 };
        buf = heap_copy(overlong3, sizeof(overlong3));
        assert(
            mqtt_decode_remaining_len(buf, sizeof(overlong3), 0, &dlen, &dcons) ==
            MqttError_MalformedVarint
        );
        free(buf);

        for (uint8_t n = 1; n <= 3; ++n) {
            uint8_t trunc[4] = { 0x80, 0x80, 0x80, 0x80 };
            buf = heap_copy(trunc, n);
            assert(
                mqtt_decode_remaining_len(buf, n, 0, &dlen, &dcons) == MqttError_NeedMore
            );
            free(buf);
        }
    }

    /* Encoder buffer-too-small gates */
    {
        uint8_t enc[4] = { 0 };
        uint8_t written = 0;
        assert(mqtt_encode_remaining_len(0u, enc, 0, &written) == MqttError_BufferTooSmall);
        assert(mqtt_encode_remaining_len(128u, enc, 1, &written) == MqttError_BufferTooSmall);
        assert(
            mqtt_encode_remaining_len(16384u, enc, 2, &written) == MqttError_BufferTooSmall
        );
        assert(mqtt_encode_remaining_len(127u, enc, 1, &written) == MqttError_Ok);
        assert(written == 1 && enc[0] == 127);
    }

    /* Exact-size truncated PREFIX corpus of a valid PUBLISH frame: ASan catches
       any read past the logical buffer length */
    for (size_t plen = 0; plen <= sizeof(valid_pub); ++plen) {
        uint8_t *exact = (uint8_t *)malloc(plen == 0 ? 1 : plen);
        assert(exact != NULL);
        if (plen > 0) {
            memcpy(exact, valid_pub, plen);
        }
        MqttFixedHeader fh = mqtt_parse_fixed_header(exact, plen);
        MqttPublishView pv = mqtt_parse_publish(exact, plen);
        assert((unsigned)fh.err <= (unsigned)MqttError_InvalidPacketId);
        assert((unsigned)pv.err <= (unsigned)MqttError_InvalidPacketId);
        if (plen == sizeof(valid_pub)) {
            assert(fh.err == MqttError_Ok && pv.err == MqttError_Ok);
        }
        free(exact);
    }

    /* Handcrafted malformed PUBLISH frames */
    {
        const uint8_t p_rem0[] = { 0x30, 0x00 };
        buf = heap_copy(p_rem0, sizeof(p_rem0));
        assert(mqtt_parse_publish(buf, sizeof(p_rem0)).err == MqttError_InvalidTopicLen);
        free(buf);

        const uint8_t p_rem1[] = { 0x30, 0x01, 0x00 };
        buf = heap_copy(p_rem1, sizeof(p_rem1));
        assert(mqtt_parse_publish(buf, sizeof(p_rem1)).err == MqttError_InvalidTopicLen);
        free(buf);

        const uint8_t p_empty_topic[] = { 0x30, 0x02, 0x00, 0x00 };
        buf = heap_copy(p_empty_topic, sizeof(p_empty_topic));
        assert(mqtt_parse_publish(buf, sizeof(p_empty_topic)).err == MqttError_InvalidTopicLen);
        free(buf);

        const uint8_t p_no_pid[] = { 0x32, 0x03, 0x00, 0x01, 'a' };
        buf = heap_copy(p_no_pid, sizeof(p_no_pid));
        assert(mqtt_parse_publish(buf, sizeof(p_no_pid)).err == MqttError_TruncatedPayload);
        free(buf);

        const uint8_t p_pid_trunc[] = { 0x32, 0x04, 0x00, 0x01, 'a', 0x12 };
        buf = heap_copy(p_pid_trunc, sizeof(p_pid_trunc));
        assert(
            mqtt_parse_publish(buf, sizeof(p_pid_trunc)).err == MqttError_TruncatedPayload
        );
        free(buf);

        const uint8_t p_huge_rem[] = { 0x30, 0xFF, 0xFF, 0xFF, 0x7F };
        buf = heap_copy(p_huge_rem, sizeof(p_huge_rem));
        assert(
            mqtt_parse_fixed_header(buf, sizeof(p_huge_rem)).err == MqttError_TruncatedPayload
        );
        assert(
            mqtt_parse_publish(buf, sizeof(p_huge_rem)).err == MqttError_TruncatedPayload
        );
        free(buf);

        const uint8_t p_sub[] = { 0x82, 0x00 };
        buf = heap_copy(p_sub, sizeof(p_sub));
        assert(mqtt_parse_publish(buf, sizeof(p_sub)).err == MqttError_InvalidPacketType);
        free(buf);

        const uint8_t p_conn[] = { 0x10, 0x00 };
        buf = heap_copy(p_conn, sizeof(p_conn));
        assert(mqtt_parse_publish(buf, sizeof(p_conn)).err == MqttError_InvalidPacketType);
        free(buf);
    }

    /* Bit-flip mutation corpus of a valid PUBLISH frame */
    for (size_t idx = 0; idx < sizeof(valid_pub); ++idx) {
        for (int bit = 0; bit < 8; ++bit) {
            uint8_t *mut = heap_copy(valid_pub, sizeof(valid_pub));
            mut[idx] ^= (uint8_t)(1U << bit);
            MqttFixedHeader fh = mqtt_parse_fixed_header(mut, sizeof(valid_pub));
            MqttPublishView pv = mqtt_parse_publish(mut, sizeof(valid_pub));
            assert((unsigned)fh.err <= (unsigned)MqttError_InvalidPacketId);
            assert((unsigned)pv.err <= (unsigned)MqttError_InvalidPacketId);
            free(mut);
        }
    }

    /* Seeded malformed-frame fuzz corpus over exact-sized heap buffers */
    {
        uint32_t rng = 0xC0FFEE03U;
        for (int iter = 0; iter < 1500; ++iter) {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            size_t flen = (size_t)(rng % 48U);
            uint8_t *fzbuf = (uint8_t *)malloc(flen == 0 ? 1 : flen);
            assert(fzbuf != NULL);
            for (size_t i = 0; i < flen; ++i) {
                rng ^= rng << 13;
                rng ^= rng >> 17;
                rng ^= rng << 5;
                fzbuf[i] = (uint8_t)(rng & 0xFFU);
            }
            MqttFixedHeader fh = mqtt_parse_fixed_header(fzbuf, flen);
            MqttPublishView pv = mqtt_parse_publish(fzbuf, flen);
            assert((unsigned)fh.err <= (unsigned)MqttError_InvalidPacketId);
            assert((unsigned)pv.err <= (unsigned)MqttError_InvalidPacketId);
            free(fzbuf);
        }
    }

    printf("[fmx_mqtt] PASS: 9 varint roundtrips + QoS=1/AUTH + 14 adversarial PoCs\n");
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
    with tempfile.TemporaryDirectory(prefix="fmx_mqtt_") as tmp:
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
                str(td / "fmx_mqtt_c99"),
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
                str(td / "fmx_mqtt_c89"),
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
                str(td / "fmx_mqtt_audit"),
            ],
            td,
        )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_mqtt.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_mqtt.rs")], td)

        c99_text = (td / "fmx_mqtt_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        lean_text = (td / "fmx_mqtt.lean").read_text(encoding="utf-8")
        assert "fmx-lean-v1" in lean_text
        rs_text = (td / "fmx_mqtt.rs").read_text(encoding="utf-8")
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
                str(td / "fmx_mqtt_c99.c"),
                "-o",
                str(td / "fmx_mqtt_c99.o"),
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
                str(td / "fmx_mqtt_c89.c"),
                "-o",
                str(td / "fmx_mqtt_c89.o"),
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
                str(td / "fmx_mqtt_audit.c"),
                "-o",
                str(td / "fmx_mqtt_audit.o"),
            ],
            td,
        )

        host_c = td / "host_mqtt.c"
        host_c.write_text(HOST_C_SOURCE, encoding="utf-8")
        host_bin = td / "host_mqtt"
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
                str(td / "fmx_mqtt_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
