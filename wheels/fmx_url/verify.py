#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_url."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
import urllib.parse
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

static uint64_t url_next_u64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static void url_check_parts(const uint8_t *buf, size_t len, int64_t rc, const UrlParts *p) {
    if (rc != 0) {
        assert(rc == -1 || rc == -2 || rc == -3 || rc == -4);
        return;
    }
    assert(p->scheme_len >= 1 && p->scheme_off + p->scheme_len <= len);
    assert(p->host_len >= 1 && p->host_off + p->host_len <= len);
    assert(p->has_port == 0 || p->has_port == 1);
    assert(p->has_port == 0 || (p->port >= 0 && p->port <= 65535));
    assert(p->path_off <= len && p->path_len <= len - p->path_off);
    assert(p->query_off <= len && p->query_len <= len - p->query_off);
    assert(p->frag_off <= len && p->frag_len <= len - p->frag_off);
    // Percent round-trip on every accepted URL.
    uint8_t enc[3 * 128];
    uint8_t dec[128];
    int64_t elen = url_percent_encode(buf, len, enc, sizeof(enc));
    assert(elen >= 0);
    int64_t dlen = url_percent_decode(enc, (size_t)elen, dec, sizeof(dec));
    assert(dlen == (int64_t)len);
    assert(len == 0 || memcmp(dec, buf, len) == 0);
}

static void run_url_truncation_sweep(void) {
    static const char *seeds[] = {
        "https://user@example.com:8443/v1/x?q=1#frag",
        "http://[fe80::1%25eth0]:8080/p?q",
        "http://[::ffff:192.0.2.128]:443",
        "http://[v1.fe80]/",
    };
    size_t checked = 0;
    for (size_t s = 0; s < sizeof(seeds) / sizeof(seeds[0]); s++) {
        size_t full = strlen(seeds[s]);
        for (size_t cut = 0; cut < full; cut++) {
            UrlParts p1;
            UrlParts p2;
            int64_t r1 = url_parse((const uint8_t *)seeds[s], cut, &p1);
            int64_t r2 = url_parse((const uint8_t *)seeds[s], cut, &p2);
            assert(r1 == r2);
            assert(memcmp(&p1, &p2, sizeof(p1)) == 0);
            url_check_parts((const uint8_t *)seeds[s], cut, r1, &p1);
            checked++;
        }
    }
    printf("[url] truncation sweep: %zu strict prefixes PASS\n", checked);
}

static void run_url_fuzz(void) {
    uint64_t state = 0x5EED1234ABCD7788ULL;
    static const char *tokens[] = {
        "http://", "https://", "a1+-.://", "[", "]", ":", "/", "?", "#",
        "::", "%25", "%", "1.2.3.4", "fe80::1", "v1.", "eth0", ".", "@",
    };
    size_t ntokens = sizeof(tokens) / sizeof(tokens[0]);
    for (size_t iter = 0; iter < 1024; iter++) {
        uint8_t buf[96];
        size_t len = 0;
        if ((iter & 3) == 0) {
            len = (size_t)(url_next_u64(&state) % 33);
            for (size_t i = 0; i < len; i++) {
                buf[i] = (uint8_t)(url_next_u64(&state) & 0xFF);
            }
        } else {
            while (len < sizeof(buf)) {
                const char *tok = tokens[url_next_u64(&state) % ntokens];
                size_t tl = strlen(tok);
                if (len + tl > sizeof(buf)) {
                    break;
                }
                memcpy(buf + len, tok, tl);
                len += tl;
                if (len < sizeof(buf) && (url_next_u64(&state) & 3) == 0) {
                    buf[len++] = (uint8_t)(url_next_u64(&state) & 0xFF);
                }
                if ((url_next_u64(&state) & 7) == 0) {
                    break;
                }
            }
        }
        UrlParts p1;
        UrlParts p2;
        int64_t r1 = url_parse(buf, len, &p1);
        int64_t r2 = url_parse(buf, len, &p2);
        assert(r1 == r2);
        assert(memcmp(&p1, &p2, sizeof(p1)) == 0);
        url_check_parts(buf, len, r1, &p1);
    }
    printf("[url] fixed-seed fuzz: 1024 iterations PASS\n");
}

/* __URL_DIFF_CORPUS__ */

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

    // 4c. Non-bracketed reg-name hardening: reject '\', '[', ']'
    const char *bad_regname[] = {
        "http://evil.com\\@trusted.com/",
        "http://a\\b/",
        "http://a[b]/",
        "http://a]b/",
        "http://a\\[b]:80/",
    };
    for (size_t i = 0; i < sizeof(bad_regname) / sizeof(bad_regname[0]); i++) {
        assert(url_parse((const uint8_t *)bad_regname[i], strlen(bad_regname[i]), &p) == -3);
    }
    const char *u_v6_ok = "http://[::1]:8080/x";
    assert(url_parse((const uint8_t *)u_v6_ok, strlen(u_v6_ok), &p) == 0);
    assert_span(u_v6_ok, p.host_off, p.host_len, "::1");
    assert(p.has_port == 1 && p.port == 8080);
    assert_span(u_v6_ok, p.path_off, p.path_len, "/x");
    const char *u_userinfo = "https://user@example.com:8443/v1/x?q=1#frag";
    assert(url_parse((const uint8_t *)u_userinfo, strlen(u_userinfo), &p) == 0);
    assert_span(u_userinfo, p.host_off, p.host_len, "user@example.com");
    assert(p.has_port == 1 && p.port == 8443);
    assert_span(u_userinfo, p.path_off, p.path_len, "/v1/x");
    assert_span(u_userinfo, p.query_off, p.query_len, "q=1");
    assert_span(u_userinfo, p.frag_off, p.frag_len, "frag");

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

    run_url_truncation_sweep();
    run_url_fuzz();
    run_url_differential();
    run_percent_differential();

    printf(
        "[fmx_url] PASS: RFC 3986 parser (IPv6/port/query/frag) + "
        "percent-codec + 10 adversarial gates"
    );
    return 0;
}
"""


class UrlPrng:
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

    def byte(self) -> int:
        return self.next_u64() & 0xFF


_UNRESERVED = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_SUB_DELIM = set(b"!$&'()*+,;=")
_HEX = set(b"0123456789abcdefABCDEF")


def _url_is_alpha(b: int) -> bool:
    return 65 <= b <= 90 or 97 <= b <= 122


def _url_is_digit(b: int) -> bool:
    return 48 <= b <= 57


def _url_is_scheme_char(b: int) -> bool:
    return _url_is_alpha(b) or _url_is_digit(b) or b in (43, 45, 46)


def _url_hex(b: int) -> int:
    if 48 <= b <= 57:
        return b - 48
    if 65 <= b <= 70:
        return b - 55
    if 97 <= b <= 102:
        return b - 87
    return -1


def _url_validate_ipv4(s: bytes, start: int, end: int) -> bool:
    i = start
    for octet in range(4):
        if i >= end:
            return False
        ostart = i
        val = 0
        while i < end and s[i] != 46:
            if not _url_is_digit(s[i]):
                return False
            val = val * 10 + (s[i] - 48)
            if val > 255:
                return False
            i += 1
        if i == ostart or i - ostart > 3:
            return False
        if i - ostart > 1 and s[ostart] == 48:
            return False
        if octet < 3:
            if i >= end or s[i] != 46:
                return False
            i += 1
        elif i != end:
            return False
    return True


def _url_validate_ipv6(s: bytes, start: int, end: int) -> bool:
    if end <= start:
        return False
    i = start
    groups = 0
    has_double = False
    expect_group = True
    while i < end:
        if s[i] == 58:
            if i + 1 < end and s[i + 1] == 58:
                if has_double:
                    return False
                has_double = True
                i += 2
                if i >= end:
                    break
                expect_group = True
                continue
            if expect_group:
                return False
            i += 1
            if i >= end:
                return False
            expect_group = True
            continue
        gstart = i
        has_dot = False
        while i < end and s[i] != 58:
            if s[i] == 46:
                has_dot = True
            i += 1
        glen = i - gstart
        if glen == 0:
            return False
        if has_dot:
            if i != end or not _url_validate_ipv4(s, gstart, i):
                return False
            groups += 2
        else:
            if glen > 4:
                return False
            if any(_url_hex(b) < 0 for b in s[gstart:i]):
                return False
            groups += 1
        expect_group = False
    if expect_group and not has_double:
        return False
    if has_double:
        return groups < 8
    return groups == 8


def _url_validate_zone_id(s: bytes, start: int, end: int) -> bool:
    if end <= start:
        return False
    i = start
    while i < end:
        b = s[i]
        if b in _UNRESERVED:
            i += 1
        elif b == 37:
            if i + 2 >= end:
                return False
            if _url_hex(s[i + 1]) < 0 or _url_hex(s[i + 2]) < 0:
                return False
            i += 3
        else:
            return False
    return True


def _url_validate_ipfuture(s: bytes, start: int, end: int) -> bool:
    i = start + 1
    hs = i
    while i < end and _url_hex(s[i]) >= 0:
        i += 1
    if i == hs or i >= end or s[i] != 46:
        return False
    i += 1
    vs = i
    while i < end:
        b = s[i]
        if b in _UNRESERVED or b in _SUB_DELIM or b == 58:
            i += 1
        else:
            return False
    return i != vs


def _url_validate_ip_literal(s: bytes, start: int, end: int) -> bool:
    if end <= start:
        return False
    if s[start] in (118, 86):
        return _url_validate_ipfuture(s, start, end)
    p = start
    while p < end and s[p] != 37:
        p += 1
    if p < end:
        if p + 2 >= end or s[p + 1] != 50 or s[p + 2] != 53:
            return False
        if not _url_validate_ipv6(s, start, p):
            return False
        if p + 3 >= end:
            return False
        return _url_validate_zone_id(s, p + 3, end)
    return _url_validate_ipv6(s, start, end)


def _url_model(data: bytes) -> dict[str, object] | int:
    """Independent Python reference model of url_parse."""
    n = len(data)
    empty = {
        "scheme": b"",
        "scheme_off": 0,
        "host": b"",
        "host_off": 0,
        "has_port": 0,
        "port": 0,
        "path": b"",
        "path_off": 0,
        "query": b"",
        "query_off": 0,
        "frag": b"",
        "frag_off": 0,
    }
    if n == 0:
        return -1
    if any(b <= 32 or b >= 127 for b in data):
        return -1
    if not _url_is_alpha(data[0]):
        return -2
    pos = 1
    while pos < n and _url_is_scheme_char(data[pos]):
        pos += 1
    if pos + 2 >= n or data[pos : pos + 3] != b"://":
        return -3
    out = dict(empty)
    out["scheme"] = data[:pos]
    out["scheme_off"] = 0
    pos += 3
    if pos >= n:
        return -3
    if data[pos] == 91:
        hstart = pos + 1
        pos = hstart
        while pos < n and data[pos] != 93:
            pos += 1
        if pos >= n or pos == hstart:
            return -3
        if not _url_validate_ip_literal(data, hstart, pos):
            return -3
        out["host"] = data[hstart:pos]
        out["host_off"] = hstart
        pos += 1
    else:
        hstart = pos
        while pos < n and data[pos] not in (58, 47, 63, 35):
            if data[pos] in (92, 91, 93):
                return -3
            pos += 1
        if pos == hstart:
            return -3
        out["host"] = data[hstart:pos]
        out["host_off"] = hstart
    if pos < n and data[pos] == 58:
        pos += 1
        pstart = pos
        pval = 0
        while pos < n and data[pos] not in (47, 63, 35):
            if not _url_is_digit(data[pos]):
                return -4
            pval = pval * 10 + (data[pos] - 48)
            if pval > 65535:
                return -4
            pos += 1
        if pos == pstart:
            return -4
        out["has_port"] = 1
        out["port"] = pval
    if pos < n and data[pos] == 47:
        pstart = pos
        while pos < n and data[pos] not in (63, 35):
            pos += 1
        out["path"] = data[pstart:pos]
        out["path_off"] = pstart
    elif pos < n and data[pos] not in (63, 35):
        return -3
    if pos < n and data[pos] == 63:
        pos += 1
        qstart = pos
        while pos < n and data[pos] != 35:
            pos += 1
        out["query"] = data[qstart:pos]
        out["query_off"] = qstart
    if pos < n and data[pos] == 35:
        pos += 1
        out["frag"] = data[pos:]
        out["frag_off"] = pos
    return out


def _url_diff_cases() -> list[bytes]:
    cases: list[bytes] = []
    seen: set[bytes] = set()

    def add(item: bytes) -> None:
        if item not in seen:
            seen.add(item)
            cases.append(item)

    # Directed URL boundaries: schemes, ports, IPv4-mapped IPv6, zone IDs,
    # IPvFuture, empty components, truncations and malformed literals.
    for item in (
        b"https://example.com",
        b"https://example.com/",
        b"https://example.com/a/b?c=d#e",
        b"https://example.com:0/",
        b"https://example.com:1/",
        b"https://example.com:65535/",
        b"https://example.com:65536/",
        b"https://example.com:/",
        b"https://example.com:65535",
        b"https://example.com:/path",
        b"https://example.com:",
        b"http://[::1]:8080/p?q#f",
        b"http://[::]",
        b"http://[::1]",
        b"http://[1:2:3:4:5:6:7:8]",
        b"http://[1:2:3:4:5:6:7]",
        b"http://[1:2:3:4:5:6:7:8:9]",
        b"http://[::ffff:192.0.2.128]:443/x",
        b"http://[::ffff:192.0.2.128]",
        b"http://[::ffff:192.0.2]",
        b"http://[::ffff:192.0.2.1.2]",
        b"http://[::ffff:01.2.3.4]",
        b"http://[::ffff:192.168.01.1]",
        b"http://[::ffff:999.0.0.1]",
        b"http://[1:2:3:4:5:6:1.2.3.4]",
        b"http://[fe80::1%25eth0]/",
        b"http://[fe80::1%25eth0%20en0]/",
        b"http://[fe80::1%25]/",
        b"http://[fe80::1%eth0]/",
        b"http://[fe80::1%25eth%]/",
        b"http://[fe80::1%2525eth0]/",
        b"http://[fe80::1%25th0]/",
        b"http://[v1.fe80]/",
        b"http://[Vf.a!$&'()*+,;=:]/",
        b"http://[v1.]/",
        b"http://[v.fe80]/",
        b"http://[v]/",
        b"http://[vg.fe80]/",
        b"http://[v1.fe80/x]/",
        b"http://[]/",
        b"http://[",
        b"http://[::1",
        b"http://:80/",
        b"http:///path",
        b"http://?q",
        b"http://#f",
        b"a://h",
        b"a1+-.://h",
        b"1a://h",
        b"://h",
        b"https:/example.com",
        b"https:example.com",
        b"https://",
        b"",
        b"https://h/p?a?b#c#d",
        b"https://h#f?q",
        b"https://h?a=b/c",
        b"https://h/a?b#c",
        b"https://h/a?b#",
        b"https://h?",
        b"https://h#",
        b"https://h?/x",
        b"https://h#/x",
        b"https://h/a b",
        b"https://h/a\tb",
        b"https://h/\x00",
        b"https://h/\x7f",
        b"https://h/\xc3\xa9",
        b"https://h:80:90/",
        b"https://h: 80/",
        b"https://h:+80/",
        b"https://h:0x10/",
        b"http://evil.com\\@trusted.com/",
        b"http://a\\b/",
        b"http://a[b]/",
        b"http://a]b/",
        b"http://a\\[b]:80/",
        b"http://[::1]:8080/x",
        b"https://user@example.com:8443/v1/x?q=1#frag",
    ):
        add(item)

    # Every strict prefix of a valid complex URL.
    seed_url = b"https://user@example.com:8443/v1/x?q=1#frag"
    for cut in range(len(seed_url)):
        add(seed_url[:cut])
    # Truncations of bracketed IPv6 / zone literals.
    for url in (
        b"http://[fe80::1%25eth0]:8080/p?q",
        b"http://[::ffff:192.0.2.128]:443",
        b"http://[v1.fe80]/",
    ):
        for cut in range(len(url)):
            add(url[:cut])

    # Fixed-seed random byte strings biased towards URL syntax and malformed bytes.
    prng = UrlPrng(0x5A17C0DE1234ABCD)
    alphabet = (
        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        b":/?#[]@%.-_+~!$&'()*+,;= \t\x00\x7f\x80\xff"
    )
    for _i in range(160):
        ln = prng.below(48)
        buf = bytearray()
        for _j in range(ln):
            if prng.below(4) == 0:
                buf.append(prng.byte())
            else:
                buf.append(alphabet[prng.below(len(alphabet))])
        add(bytes(buf))

    # Structured random URLs with varied scheme/host/port/path/query/frag.
    schemes = [b"http", b"https", b"git+ssh", b"a1", b"1bad", b"h_t", b""]
    hosts = [b"example.com", b"127.0.0.1", b"::1", b"[::1]", b"[fe80::1%25eth0]", b""]
    for _ in range(80):
        scheme = schemes[prng.below(len(schemes))]
        host = hosts[prng.below(len(hosts))]
        parts = bytearray(scheme + b"://" + host)
        if prng.below(2) == 0:
            parts += b":" + str(prng.below(70000) if prng.below(5) else prng.below(3)).encode()
        if prng.below(2) == 0:
            parts += b"/" + bytes(prng.byte() for _ in range(prng.below(6)))
        if prng.below(2) == 0:
            parts += b"?" + bytes(prng.byte() % 128 for _ in range(prng.below(4)))
        if prng.below(2) == 0:
            parts += b"#" + bytes(prng.byte() % 128 for _ in range(prng.below(4)))
        add(bytes(parts))
    return cases


def _c_byte_array(name: str, payload: bytes) -> str:
    if not payload:
        return f"static const uint8_t {name}[] = {{0}};\n"
    rows = []
    for off in range(0, len(payload), 16):
        rows.append("    " + ", ".join(f"0x{b:02x}" for b in payload[off : off + 16]))
    return f"static const uint8_t {name}[] = {{\n" + ",\n".join(rows) + "\n};\n"


def _render_url_diff_corpus() -> str:
    cases = _url_diff_cases()
    chunks = ["/* Deterministic URL differential corpus vs Python reference model. */\n"]
    for idx, data in enumerate(cases):
        name = f"URL_CASE_{idx}"
        chunks.append(_c_byte_array(name, data))
        chunks.append(f"#define URL_CASE_{idx}_LEN {len(data)}u\n")
    chunks.append("typedef struct { const uint8_t *data; size_t len; int64_t rc;\n")
    chunks.append("  size_t scheme_off, scheme_len, host_off, host_len;\n")
    chunks.append("  int64_t has_port, port;\n")
    chunks.append("  size_t path_off, path_len, query_off, query_len, frag_off, frag_len;\n")
    chunks.append("} UrlDiffCase;\n")
    chunks.append("static const UrlDiffCase URL_DIFF_CASES[] = {\n")
    for idx, data in enumerate(cases):
        model = _url_model(data)
        if isinstance(model, int):
            chunks.append(
                f"  {{URL_CASE_{idx}, URL_CASE_{idx}_LEN, {model}, 0,0,0,0,0,0,0,0,0,0,0,0}},\n"
            )
        else:
            assert model is not None
            scheme = model["scheme"]
            host = model["host"]
            path = model["path"]
            query = model["query"]
            frag = model["frag"]
            assert isinstance(scheme, bytes) and isinstance(host, bytes)
            assert isinstance(path, bytes) and isinstance(query, bytes)
            assert isinstance(frag, bytes)
            chunks.append(
                f"  {{URL_CASE_{idx}, URL_CASE_{idx}_LEN, 0, "
                f"{int(model['scheme_off'])},{len(scheme)}, "
                f"{int(model['host_off'])},{len(host)}, "
                f"{int(model['has_port'])},{int(model['port'])}, "
                f"{int(model['path_off'])},{len(path)}, "
                f"{int(model['query_off'])},{len(query)}, "
                f"{int(model['frag_off'])},{len(frag)}}},\n"
            )
    chunks.append("};\n\n")
    chunks.append(
        """static void run_url_differential(void) {
    size_t n = sizeof(URL_DIFF_CASES) / sizeof(URL_DIFF_CASES[0]);
    for (size_t i = 0; i < n; i++) {
        const UrlDiffCase *c = &URL_DIFF_CASES[i];
        UrlParts p;
        int64_t rc = url_parse(c->data, c->len, &p);
        assert(rc == c->rc);
        if (rc != 0) {
            // Errors may leave partially parsed scheme fields; only rc is contractual.
            continue;
        }
        assert(p.scheme_off == c->scheme_off && p.scheme_len == c->scheme_len);
        assert(p.host_off == c->host_off && p.host_len == c->host_len);
        assert(p.has_port == c->has_port && p.port == c->port);
        assert(p.path_off == c->path_off && p.path_len == c->path_len);
        assert(p.query_off == c->query_off && p.query_len == c->query_len);
        assert(p.frag_off == c->frag_off && p.frag_len == c->frag_len);
        assert(p.scheme_off + p.scheme_len <= c->len);
        assert(p.host_off + p.host_len <= c->len);
        assert(p.path_off + p.path_len <= c->len);
        assert(p.query_off + p.query_len <= c->len);
        assert(p.frag_off + p.frag_len <= c->len);
        // Round-trip: percent-encoding every raw byte is always decodable.
        uint8_t enc[3 * 128];
        uint8_t dec[128];
        int64_t elen = url_percent_encode(c->data, c->len, enc, sizeof(enc));
        assert(elen >= 0);
        int64_t dlen = url_percent_decode(enc, (size_t)elen, dec, sizeof(dec));
        assert(dlen == (int64_t)c->len);
        assert(c->len == 0 || memcmp(dec, c->data, c->len) == 0);
    }
    printf("[url] deterministic differential corpus: %zu cases PASS\\n", n);
}
"""
    )
    return "".join(chunks)


def _render_percent_corpus() -> str:
    # Independent Python urllib.parse differential for percent encode/decode.
    samples: list[tuple[str, bytes]] = []
    for b in range(256):
        samples.append((f"byte_{b:02x}", bytes([b])))
    prng = UrlPrng(0xC0DEC0DE55667788)
    for i in range(48):
        raw = bytes(prng.byte() for _ in range(1 + prng.below(24)))
        samples.append((f"rand_{i}", raw))
    samples.append(("empty", b""))

    header = "/* Percent-codec differential vs Python urllib.parse. */\n"
    arrays: list[str] = []
    for name, raw in samples:
        arr = f"PCT_RAW_{name}"
        exp_enc = urllib.parse.quote_from_bytes(raw, safe="-._~").encode("ascii")
        assert urllib.parse.unquote_to_bytes(exp_enc) == raw
        arrays.append(_c_byte_array(arr, raw))
        arrays.append(_c_byte_array(f"PCT_ENC_{name}", exp_enc))
    body = [
        "typedef struct { const char *name; const uint8_t *raw; size_t raw_len;\n"
        "  const uint8_t *enc; size_t enc_len; } PctCase;\n"
        "static const PctCase PCT_CASES[] = {\n"
    ]
    for name, raw in samples:
        arr = f"PCT_RAW_{name}"
        exp_enc = urllib.parse.quote_from_bytes(raw, safe="-._~").encode("ascii")
        body.append(f'  {{"{name}", {arr}, {len(raw)}u, PCT_ENC_{name}, {len(exp_enc)}u}},\n')
    body.append("};\n\n")
    body.append(
        """static void run_percent_differential(void) {
    size_t n = sizeof(PCT_CASES) / sizeof(PCT_CASES[0]);
    for (size_t i = 0; i < n; i++) {
        const PctCase *c = &PCT_CASES[i];
        uint8_t enc[256];
        uint8_t dec[256];
        int64_t elen = url_percent_encode(c->raw, c->raw_len, enc, sizeof(enc));
        assert(elen == (int64_t)c->enc_len);
        assert(c->enc_len == 0 || memcmp(enc, c->enc, c->enc_len) == 0);
        int64_t dlen = url_percent_decode(c->enc, c->enc_len, dec, sizeof(dec));
        assert(dlen == (int64_t)c->raw_len);
        assert(c->raw_len == 0 || memcmp(dec, c->raw, c->raw_len) == 0);
        // Exact-capacity and one-byte-short capacity gates.
        int64_t elen2 = url_percent_encode(c->raw, c->raw_len, enc, c->enc_len);
        assert(elen2 == (int64_t)c->enc_len);
        if (c->enc_len > 0) {
            assert(url_percent_encode(c->raw, c->raw_len, enc, c->enc_len - 1) == -1);
            assert(url_percent_decode(c->enc, c->enc_len, dec, c->raw_len) ==
                   (int64_t)c->raw_len);
            if (c->raw_len > 0) {
                assert(url_percent_decode(c->enc, c->enc_len, dec, c->raw_len - 1) == -1);
            }
        }
    }
    // Malformed percent sequences (must be rejected with -2 regardless of capacity).
    static const struct { const char *s; size_t len; } BAD_PCT[] = {
        {"%", 1u}, {"%2", 2u}, {"%ZZ", 3u}, {"%2G", 3u}, {"abc%", 4u},
        {"abc%2", 5u}, {"abc%ZZ", 6u}, {"%%34", 4u}, {"%3", 2u}, {"%g0", 3u},
    };
    for (size_t i = 0; i < sizeof(BAD_PCT) / sizeof(BAD_PCT[0]); i++) {
        uint8_t out[16];
        assert(url_percent_decode((const uint8_t *)BAD_PCT[i].s, BAD_PCT[i].len,
                                  out, sizeof(out)) == -2);
    }
    uint8_t tiny[4];
    const char *trunc = "a%41b";
    assert(url_percent_decode((const uint8_t *)trunc, 5, tiny, 2) == -1);
    assert(url_percent_encode((const uint8_t *)" ", 1, tiny, 2) == -1);
    printf("[url] percent-codec differential (urllib.parse): "
           "%zu samples + malformed gates PASS\\n", n);
}
"""
    )
    return header + "".join(arrays) + "".join(body)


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
        host_c.write_text(
            HOST_C_SOURCE.replace(
                "/* __URL_DIFF_CORPUS__ */",
                _render_url_diff_corpus() + "\n" + _render_percent_corpus(),
            ),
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
