#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_url."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_url.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_url_lib.h"

static void assert_span(const char *s, size_t off, size_t len, const char *expected) {
    assert(len == strlen(expected));
    assert(memcmp(s + off, expected, len) == 0);
}

int main(void) {
    UrlParts p;

    // 1. Full URL with scheme, host, port, path, query, fragment
    const char *u1 = "https://registry.fermix.dev:8443/v1/wheels?pkg=lz4_block&os=fermix#sha256";
    assert(url_parse((const uint8_t *)u1, strlen(u1), &p) == 0);
    assert_span(u1, p.scheme_off, p.scheme_len, "https");
    assert_span(u1, p.host_off, p.host_len, "registry.fermix.dev");
    assert(p.has_port == 1 && p.port == 8443);
    assert_span(u1, p.path_off, p.path_len, "/v1/wheels");
    assert_span(u1, p.query_off, p.query_len, "pkg=lz4_block&os=fermix");
    assert_span(u1, p.frag_off, p.frag_len, "sha256");

    // 2. IPv6 bracketed host with port & empty query/fragment
    const char *u2 = "http://[2001:db8::1]:8080/api/status";
    assert(url_parse((const uint8_t *)u2, strlen(u2), &p) == 0);
    assert_span(u2, p.scheme_off, p.scheme_len, "http");
    assert_span(u2, p.host_off, p.host_len, "2001:db8::1");
    assert(p.has_port == 1 && p.port == 8080);
    assert_span(u2, p.path_off, p.path_len, "/api/status");
    assert(p.query_len == 0 && p.frag_len == 0);

    // 3. Minimal URL without port/path/query/fragment
    const char *u3 = "git+ssh://github.com";
    assert(url_parse((const uint8_t *)u3, strlen(u3), &p) == 0);
    assert_span(u3, p.scheme_off, p.scheme_len, "git+ssh");
    assert_span(u3, p.host_off, p.host_len, "github.com");
    assert(p.has_port == 0 && p.path_len == 0);

    // 4. Adversarial URL rejections (6 cases)
    const char *bad_space  = "https://example.com/a b";
    const char *bad_scheme = "1http://example.com";
    const char *bad_sep    = "https:/example.com";
    const char *bad_ipv6   = "http://[::1/path";
    const char *bad_port1  = "http://example.com:70000/a";
    const char *bad_port2  = "http://example.com:abc/a";
    assert(url_parse((const uint8_t *)"", 0, &p) == -1);
    assert(url_parse((const uint8_t *)bad_space, strlen(bad_space), &p) == -1);
    assert(url_parse((const uint8_t *)bad_scheme, strlen(bad_scheme), &p) == -2);
    assert(url_parse((const uint8_t *)bad_sep, strlen(bad_sep), &p) == -3);
    assert(url_parse((const uint8_t *)bad_ipv6, strlen(bad_ipv6), &p) == -3);
    assert(url_parse((const uint8_t *)bad_port1, strlen(bad_port1), &p) == -4);
    assert(url_parse((const uint8_t *)bad_port2, strlen(bad_port2), &p) == -4);

    // 4b. RFC 3986 IPv6 / RFC 6874 zone-ID / IPvFuture literal validation
    const char *u_zone = "http://[fe80::1%25eth0]/";
    assert(url_parse((const uint8_t *)u_zone, strlen(u_zone), &p) == 0);
    assert_span(u_zone, p.host_off, p.host_len, "fe80::1%25eth0");
    const char *u_v4map = "https://[::ffff:192.0.2.128]:443/x";
    assert(url_parse((const uint8_t *)u_v4map, strlen(u_v4map), &p) == 0);
    assert_span(u_v4map, p.host_off, p.host_len, "::ffff:192.0.2.128");
    assert(p.has_port == 1 && p.port == 443);
    const char *u_vfuture = "http://[v1.fe80]/";
    assert(url_parse((const uint8_t *)u_vfuture, strlen(u_vfuture), &p) == 0);
    assert_span(u_vfuture, p.host_off, p.host_len, "v1.fe80");
    const char *u_comp = "http://[2001:db8::]/";
    assert(url_parse((const uint8_t *)u_comp, strlen(u_comp), &p) == 0);
    assert_span(u_comp, p.host_off, p.host_len, "2001:db8::");

    const char *bad_lit[] = {
        "http://[not-ipv6]/",
        "http://[a/b?c#d]/",
        "http://[]/",
        "http://[2001:db8:::1]/",
        "http://[1:2:3:4:5:6:7:8:9]/",
        "http://[fe80::1%eth0]/",
        "http://[fe80::1%25]/",
        "http://[v.fe80]/",
        "http://[v1.]/",
        "http://[::ffff:999.0.0.1]/",
        "http://[::ffff:192.168.0]/",
        "http://[::ffff:192.168.01.1]/",
    };
    for (size_t i = 0; i < sizeof(bad_lit) / sizeof(bad_lit[0]); i++) {
        assert(url_parse((const uint8_t *)bad_lit[i], strlen(bad_lit[i]), &p) == -3);
    }

    // 5. Percent-encode & decode round-trip + malformed percent rejections
    const char *raw = "hello world/a+b=c&~._-!";
    uint8_t enc[128];
    uint8_t dec[128];
    int64_t elen = url_percent_encode((const uint8_t *)raw, strlen(raw), enc, sizeof(enc));
    assert(elen == 35);
    assert(memcmp(enc, "hello%20world%2Fa%2Bb%3Dc%26~._-%21", 35) == 0);

    int64_t dlen = url_percent_decode(enc, (size_t)elen, dec, sizeof(dec));
    assert(dlen == (int64_t)strlen(raw));
    assert(memcmp(dec, raw, strlen(raw)) == 0);

    // Malformed % sequences & tiny destination buffer
    const char *bad_pct1 = "abc%2";
    const char *bad_pct2 = "abc%ZZ";
    assert(url_percent_decode((const uint8_t *)bad_pct1, strlen(bad_pct1), dec, sizeof(dec)) == -2);
    assert(url_percent_decode((const uint8_t *)bad_pct2, strlen(bad_pct2), dec, sizeof(dec)) == -2);
    assert(url_percent_encode((const uint8_t *)raw, strlen(raw), enc, 8) == -1);
    assert(url_percent_decode(enc, (size_t)elen, dec, 4) == -1);

    printf(
        "[fmx_url] PASS: RFC 3986 parser (IPv6/port/query/frag) + "
        "percent-codec + 10 adversarial gates"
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
    parser = argparse.ArgumentParser(description="Verify fmx_url wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_url_") as td:
        work = Path(td)
        diag = work / "fmx_url.diag"
        emit_prefix = work / "fmx_url_lib"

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
