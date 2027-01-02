#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix Adversarial HTTP/1.1 Request Parser."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_http1.fmx"

_TCHAR = frozenset(
    b"!#$%&'*+-.^_`|~0123456789"
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)
_KNOWN_NON_CHUNKED_TE = frozenset({b"gzip", b"x-gzip", b"deflate", b"compress", b"x-compress"})
_METHODS = frozenset({b"GET", b"POST", b"PUT", b"DELETE", b"HEAD"})


class HttpPrng:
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


def _http_find_line(raw: bytes, start: int, max_line: int) -> tuple[str, int]:
    total = len(raw)
    i = start
    while i < total:
        if i - start > max_line:
            return ("err", "HeaderTooLarge")
        b = raw[i]
        if b == 0:
            return ("err", "NullByte")
        if b == 13:
            if i + 1 >= total or raw[i + 1] != 10:
                return ("err", "InvalidCrlf")
            return ("ok", i)
        if b == 10:
            return ("err", "InvalidCrlf")
        i += 1
    return ("err", "TruncatedRequest")


def _http_parse_content_length(raw: bytes, start: int, end: int) -> tuple[str, int]:
    s = start
    e = end
    while s < e and raw[s] in (32, 9):
        s += 1
    while e > s and raw[e - 1] in (32, 9):
        e -= 1
    if s >= e:
        return ("err", "InvalidContentLength")
    if raw[s] == 45:
        return ("err", "NegativeContentLength")
    acc = 0
    for ch in raw[s:e]:
        if ch < 48 or ch > 57:
            return ("err", "InvalidContentLength")
        digit = ch - 48
        if acc > (10485760 - digit) // 10:
            return ("err", "InvalidContentLength")
        acc = acc * 10 + digit
    return ("ok", acc)


def _http_parse_te(
    raw: bytes, start: int, end: int, already_chunked: bool
) -> tuple[str, object]:
    if start >= end:
        return ("err", "MalformedHeader")
    seen = already_chunked
    p = start
    while True:
        comma = raw.find(b",", p, end)
        if comma < 0:
            comma = end
            has_more = False
        else:
            has_more = True
        ts = p
        te = comma
        while ts < te and raw[ts] in (32, 9):
            ts += 1
        while te > ts and raw[te - 1] in (32, 9):
            te -= 1
        if te - ts <= 0:
            return ("err", "MalformedHeader")
        token = raw[ts:te]
        for ch in token:
            if ch not in _TCHAR:
                return ("err", "MalformedHeader")
        low = token.lower()
        if low == b"chunked":
            if seen:
                return ("err", "RequestSmuggling")
            seen = True
        elif low in _KNOWN_NON_CHUNKED_TE:
            if seen:
                return ("err", "RequestSmuggling")
        else:
            return ("err", "MalformedHeader")
        if not has_more:
            break
        p = comma + 1
    return ("ok", seen)


def _http_model(raw: bytes) -> tuple[object, ...]:
    """Independent Python reference model of the RFC 9110/9112 parser contract."""
    n = len(raw)
    if n == 0 or n > 8192:
        return ("err", "EmptyInput")
    line = _http_find_line(raw, 0, 4096)
    if line[0] == "err":
        return line
    rl_end = line[1]
    sp1 = raw.find(b" ", 0, rl_end)
    if sp1 < 0:
        if raw[0:rl_end] not in _METHODS:
            return ("err", "InvalidMethod")
        return ("err", "InvalidTarget")
    if raw[0:sp1] not in _METHODS:
        return ("err", "InvalidMethod")

    t_start = sp1 + 1
    sp2 = t_start
    while sp2 < rl_end and raw[sp2] != 32:
        tb = raw[sp2]
        if tb < 33 or tb > 126:
            return ("err", "InvalidTarget")
        sp2 += 1
    t_len = sp2 - t_start
    if t_len <= 0 or raw[t_start] != 47:
        return ("err", "InvalidTarget")
    if sp2 >= rl_end:
        return ("err", "InvalidVersion")
    version = raw[sp2 + 1 : rl_end]
    if version == b"HTTP/1.0":
        minor = 0
    elif version == b"HTTP/1.1":
        minor = 1
    else:
        return ("err", "InvalidVersion")

    pos = rl_end + 2
    header_count = 0
    has_cl = False
    content_length = 0
    has_te = False
    te_chunked = False
    while True:
        line = _http_find_line(raw, pos, 4096)
        if line[0] == "err":
            return line
        line_end = line[1]
        if line_end == pos:
            pos = line_end + 2
            break
        if header_count >= 64:
            return ("err", "TooManyHeaders")
        colon = pos
        while colon < line_end and raw[colon] != 58:
            if raw[colon] not in _TCHAR:
                return ("err", "MalformedHeader")
            colon += 1
        if colon - pos <= 0 or colon >= line_end:
            return ("err", "MalformedHeader")
        val_start = colon + 1
        val_end = line_end
        while val_start < val_end and raw[val_start] in (32, 9):
            val_start += 1
        while val_end > val_start and raw[val_end - 1] in (32, 9):
            val_end -= 1
        for vb in raw[val_start:val_end]:
            if (vb < 32 and vb != 9) or vb == 127:
                return ("err", "MalformedHeader")
        name_lower = raw[pos:colon].lower()
        if name_lower == b"content-length":
            if has_cl:
                return ("err", "DuplicateContentLength")
            parsed = _http_parse_content_length(raw, val_start, val_end)
            if parsed[0] == "err":
                return parsed
            has_cl = True
            content_length = int(parsed[1])
        if name_lower == b"transfer-encoding":
            has_te = True
            if has_cl:
                return ("err", "RequestSmuggling")
            parsed_te = _http_parse_te(raw, val_start, val_end, te_chunked)
            if parsed_te[0] == "err":
                return parsed_te
            te_chunked = bool(parsed_te[1])
        if has_cl and has_te:
            return ("err", "RequestSmuggling")
        header_count += 1
        pos = line_end + 2

    body_len = 0
    if has_cl:
        if n - pos < content_length:
            return ("err", "TruncatedBody")
        body_len = content_length
    return ("ok", te_chunked, has_cl, body_len, header_count, minor)


def _http_diff_cases() -> list[tuple[str, bytes]]:
    cases: list[tuple[str, bytes]] = []
    seen: set[bytes] = set()

    def add(label: str, raw: bytes) -> None:
        if raw and raw not in seen:
            seen.add(raw)
            cases.append((label, raw))

    methods = [b"GET", b"POST", b"PUT", b"DELETE", b"HEAD"]
    versions = [b"HTTP/1.1", b"HTTP/1.0"]
    body_opts = [(None, b""), (b"0", b""), (b"5", b"abcde"), (b"5", b"abc")]
    for method in methods:
        for ver in versions:
            for idx, (cl, body) in enumerate(body_opts):
                headers = b"Host: example.com\r\n"
                if cl is not None:
                    headers += b"Content-Length: " + cl + b"\r\n"
                raw = method + b" /p?q=1#f " + ver + b"\r\n" + headers + b"\r\n" + body
                add(f"base-{method.decode().lower()}-{ver[-3:]}-{idx}", raw)

    te_vals = [
        b"chunked",
        b"CHUNKED",
        b"gzip, chunked",
        b"deflate, chunked",
        b"x-compress, chunked",
        b"gzip",
        b"identity-bogus",
        b"chunked, gzip",
        b"chunked, chunked",
        b"gzip, chunked, deflate",
        b"",
        b" ",
        b", chunked",
        b"chunked,",
        b"gzip,,chunked",
        b"chunk ed",
        b"chunked;q=1",
        b"chunked\t",
    ]
    for i, te in enumerate(te_vals):
        for with_cl in (0, 1):
            headers = b"Host: a\r\nTransfer-Encoding: " + te + b"\r\n"
            if with_cl:
                headers += b"Content-Length: 0\r\n"
            raw = b"POST /u HTTP/1.1\r\n" + headers + b"\r\n"
            add(f"te-{i}-cl{with_cl}", raw)

    cl_vals = [
        b"0",
        b"5",
        b" 5 ",
        b"+5",
        b"-0",
        b"-1",
        b"5a",
        b"",
        b"5, 5",
        b"10485760",
        b"10485761",
        b"999999999999999999999999",
        b"00005",
        b"0x10",
        b"5\t",
        b"-",
        b" -1 ",
    ]
    for i, cl in enumerate(cl_vals):
        raw = b"POST /u HTTP/1.1\r\nHost: a\r\nContent-Length: " + cl + b"\r\n\r\nabcde"
        add(f"cl-{i}", raw)

    defects = [
        b"GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: \x01bad\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: ok\x80high\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: ok\x7fdel\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX: a\nb\r\n\r\n",
        b"GET / HTTP/1.1\r\nX: a\x00b\r\n\r\n",
        b"get / HTTP/1.1\r\n\r\n",
        b"BOGUS\r\n\r\n",
        b"GET\r\n\r\n",
        b"GET  / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1 \r\n\r\n",
        b"GET / HTTP/1.2\r\n\r\n",
        b"GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nabcde",
        b"GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: zz\r\n\r\nabcde",
        b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n"
        b"Transfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        b"GET /a\x7fb HTTP/1.1\r\n\r\n",
        b"GET /a\x80b HTTP/1.1\r\n\r\n",
        b"GET /a?b=c#d HTTP/1.1\r\n\r\n",
        b"DELETE / HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
    ]
    for i, raw in enumerate(defects):
        add(f"defect-{i}", raw)

    for count, label in ((64, "hdr-64"), (65, "hdr-65")):
        raw = b"GET / HTTP/1.1\r\n" + b"X-H: 1\r\n" * count + b"\r\n"
        add(label, raw)

    for content_len, label in ((4091, "hline-4096"), (4092, "hline-4097")):
        raw = b"GET / HTTP/1.1\r\nX-H: " + b"A" * content_len + b"\r\n\r\n"
        add(label, raw)

    base = (
        b"POST /items/42?x=1 HTTP/1.1\r\nHost: a\r\n"
        b"Transfer-Encoding: gzip, chunked\r\n\r\n"
    )
    for cut in range(0, len(base), 5):
        add(f"trunc-{cut}", base[:cut])

    prng = HttpPrng(0x159159)
    methods_pool = [b"GET", b"POST", b"PUT", b"DELETE", b"HEAD"]
    versions_pool = [b"HTTP/1.1", b"HTTP/1.0"]
    target_alpha = b"/abcXYZ019-._~%?=&"
    te_pool = [b"chunked", b"gzip, chunked", b"gzip", b"chunked, gzip", b"identity"]
    for idx in range(120):
        method = methods_pool[prng.below(len(methods_pool))]
        ver = versions_pool[prng.below(2)]
        target = b"/" + bytes(
            target_alpha[prng.below(len(target_alpha))] for _ in range(prng.below(10))
        )
        headers = [b"Host: example.com"]
        if prng.below(2) == 0:
            headers.append(b"Content-Length: " + str(prng.below(9)).encode())
        if prng.below(3) == 0:
            te = te_pool[prng.below(len(te_pool))]
            headers.append(b"Transfer-Encoding: " + te)
        if prng.below(2) == 0:
            vlen = prng.below(5)
            headers.append(
                b"X-Tag: " + bytes(b"abcdefghij"[prng.below(10)] for _ in range(vlen))
            )
        raw = method + b" " + target + b" " + ver + b"\r\n"
        raw += b"\r\n".join(headers) + b"\r\n\r\n"
        if prng.below(5) == 0:
            raw += bytes(b"xyz"[prng.below(3)] for _ in range(prng.below(8)))
        add(f"gen-{idx}", raw)

    mut_base = (
        b"POST /api/v1/items HTTP/1.1\r\nHost: api.local\r\n"
        b"Content-Length: 11\r\n\r\nhello=world"
    )
    mutate_bytes = [0, 1, 10, 13, 32, 58, 65, 127, 128, 255]
    for idx in range(60):
        buf = bytearray(mut_base)
        for _ in range(1 + prng.below(3)):
            pos = prng.below(len(buf))
            buf[pos] = mutate_bytes[prng.below(len(mutate_bytes))]
        if prng.below(4) == 0:
            buf = buf[: prng.below(len(buf) + 1)]
        add(f"mut-{idx}", bytes(buf))

    return cases


def _render_c_byte_array(name: str, blob: bytes) -> str:
    lines = [f"static const uint8_t {name}[] = {{"]
    for i in range(0, len(blob), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in blob[i : i + 16])
        lines.append(f"    {chunk},")
    lines.append("};")
    return "\n".join(lines)


def _build_http_diff_corpus() -> str:
    cases = _http_diff_cases()
    blob = bytearray()
    rows: list[str] = []
    for label, raw in cases:
        offset = len(blob)
        blob.extend(raw)
        expected = _http_model(raw)
        if expected[0] == "err":
            rows.append(
                f'    {{"{label}", {offset}, {len(raw)}, 1, '
                f"(int32_t)HttpErr_Tag_{expected[1]}, 0, 0, 0, 0}},"
            )
        else:
            _, is_chunked, has_cl, body_len, hcount, _minor = expected
            rows.append(
                f'    {{"{label}", {offset}, {len(raw)}, 0, -1, '
                f"{int(bool(is_chunked))}, {int(bool(has_cl))}, "
                f"{int(body_len)}, {int(hcount)}}},"
            )
    blob_bytes = bytes(blob) if blob else b"\x00"
    parts = [
        _render_c_byte_array("HTTP_DATA", blob_bytes),
        "",
        "typedef struct {",
        "    const char *label;",
        "    int32_t offset;",
        "    int32_t len;",
        "    int32_t is_err;",
        "    int32_t err_tag;",
        "    int32_t is_chunked;",
        "    int32_t has_cl;",
        "    int64_t body_len;",
        "    int64_t header_count;",
        "} HttpDiffCase;",
        "",
        "static const HttpDiffCase HTTP_DIFF_CASES[] = {",
        *rows,
        "};",
        "",
        "static void run_http_differential(void) {",
        "    size_t ncases = sizeof(HTTP_DIFF_CASES) / sizeof(HTTP_DIFF_CASES[0]);",
        "    for (size_t i = 0; i < ncases; i++) {",
        "        const HttpDiffCase *c = &HTTP_DIFF_CASES[i];",
        "        const char *raw = (const char *)(HTTP_DATA + (size_t)c->offset);",
        "        HttpRequest *req = alloc_req(raw, (size_t)c->len);",
        "        auto res = http_parse_request(req);",
        "        if (c->is_err) {",
        "            if (res.is_ok || (int32_t)res.u.err.tag != c->err_tag) {",
        "                fprintf(stderr, \"DIFF [%s]: expected err %d, got is_ok=%d tag=%d\\n\",",
        "                    c->label, (int)c->err_tag, (int)res.is_ok,",
        "                    res.is_ok ? -1 : (int)res.u.err.tag);",
        "                abort();",
        "            }",
        "        } else if (!res.is_ok",
        "            || (int32_t)res.u.ok.is_chunked != c->is_chunked",
        "            || (int32_t)res.u.ok.has_content_length != c->has_cl",
        "            || res.u.ok.body_len != c->body_len",
        "            || res.u.ok.header_count != c->header_count) {",
        "            fprintf(stderr, \"DIFF [%s]: ok fields mismatch\\n\", c->label);",
        "            abort();",
        "        }",
        "        free(req);",
        "    }",
        "    printf(\"[http1] deterministic differential corpus: %zu cases PASS\\n\", ncases);",
        "}",
    ]
    return "\n".join(parts)


HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_http1_lib.h"

static HttpRequest *alloc_req(const char *raw, size_t len) {
    assert(len <= 8192);
    HttpRequest *req = (HttpRequest *)calloc(1, sizeof(HttpRequest));
    assert(req != nullptr);
    if (len > 0) {
        memcpy(req->buf, raw, len);
    }
    req->buf_len = (int64_t)len;
    return req;
}

static void expect_ok(
    const char *raw,
    size_t len,
    uint32_t expected_method,
    uint32_t expected_minor,
    int64_t expected_headers,
    int64_t expected_body_len,
    const char *expected_target
) {
    HttpRequest *req = alloc_req(raw, len);
    auto res = http_parse_request(req);
    assert(res.is_ok);
    assert(res.u.ok.method_code == expected_method);
    assert(res.u.ok.version_minor == expected_minor);
    assert(res.u.ok.header_count == expected_headers);
    assert(res.u.ok.body_len == expected_body_len);
    assert((size_t)res.u.ok.target_len == strlen(expected_target));
    assert(memcmp(raw + res.u.ok.target_start, expected_target, (size_t)res.u.ok.target_len) == 0);

    auto mres = http_request_method(req);
    assert(mres.is_ok);
    assert((uint32_t)mres.u.ok == expected_method);
    assert(http_request_header_count(req) == expected_headers);
    free(req);
}

static void expect_err(
    const char *label,
    const char *raw,
    size_t len,
    enum HttpErr_Tag expected_err_tag
) {
    HttpRequest *req = alloc_req(raw, len);
    auto res = http_parse_request(req);
    if (res.is_ok || res.u.err.tag != expected_err_tag) {
        fprintf(
            stderr,
            "FAIL [%s]: got is_err=%d err=%d, expected err=%d\n",
            label,
            (int)(!res.is_ok),
            (int)res.u.err.tag,
            (int)expected_err_tag
        );
        abort();
    }
    free(req);
}

typedef struct {
    int8_t is_ok;
    int32_t err_tag;
    uint32_t method_code;
    uint32_t version_minor;
    int64_t target_start;
    int64_t target_len;
    int64_t header_count;
    int64_t body_len;
    int32_t has_cl;
    int32_t chunked;
} HttpSig;

static uint64_t http_next_u64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static HttpSig parse_sig(const char *raw, size_t len) {
    HttpSig sig;
    memset(&sig, 0, sizeof(sig));
    HttpRequest *req = alloc_req(raw, len);
    auto res = http_parse_request(req);
    if (res.is_ok) {
        sig.is_ok = 1;
        sig.err_tag = -1;
        sig.method_code = res.u.ok.method_code;
        sig.version_minor = res.u.ok.version_minor;
        sig.target_start = res.u.ok.target_start;
        sig.target_len = res.u.ok.target_len;
        sig.header_count = res.u.ok.header_count;
        sig.body_len = res.u.ok.body_len;
        sig.has_cl = res.u.ok.has_content_length ? 1 : 0;
        sig.chunked = res.u.ok.is_chunked ? 1 : 0;
    } else {
        sig.err_tag = (int32_t)res.u.err.tag;
    }
    free(req);
    return sig;
}

static void run_http_truncation_sweep(void) {
    const char *seeds[] = {
        "GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
        "User-Agent: fmx/1.0\r\n\r\n",
        "POST /api/v1/items HTTP/1.1\r\nHost: api.local\r\n"
        "Content-Length: 11\r\n\r\nhello=world",
        "PUT /res/42 HTTP/1.0\r\nContent-Length: 4\r\n\r\nabcd",
        "DELETE /res/42 HTTP/1.1\r\nHost: api.local\r\n\r\n",
        "HEAD /health HTTP/1.1\r\nHost: api.local\r\n\r\n",
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n"
        "Transfer-Encoding: chunked\r\n\r\n",
    };
    size_t nseeds = sizeof(seeds) / sizeof(seeds[0]);
    size_t checked = 0;
    for (size_t s = 0; s < nseeds; s++) {
        size_t full = strlen(seeds[s]);
        HttpSig ok_sig = parse_sig(seeds[s], full);
        assert(ok_sig.is_ok == 1);
        for (size_t n = 0; n < full; n++) {
            HttpSig a = parse_sig(seeds[s], n);
            HttpSig b = parse_sig(seeds[s], n);
            assert(a.is_ok == 0);
            assert(a.err_tag == b.err_tag);
            checked++;
        }
    }
    printf("[http1] truncation sweep: %zu strict prefixes rejected deterministically\n", checked);
}

static void run_http_mutation_fuzz(void) {
    const char *seeds[] = {
        "GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
        "User-Agent: fmx/1.0\r\n\r\n",
        "POST /api/v1/items HTTP/1.1\r\nHost: api.local\r\n"
        "Content-Length: 11\r\n\r\nhello=world",
        "PUT /res/42 HTTP/1.0\r\nContent-Length: 4\r\n\r\nabcd",
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n"
        "Transfer-Encoding: chunked\r\n\r\n",
        "POST /upload HTTP/1.1\r\nHost: a\r\n"
        "Transfer-Encoding: x-gzip, x-compress, compress, chunked\r\n\r\n",
    };
    size_t nseeds = sizeof(seeds) / sizeof(seeds[0]);
    uint64_t state = 0x9E3779B97F4A7C15ULL;
    uint8_t buf[256];
    for (int iter = 0; iter < 800; iter++) {
        const char *base = seeds[(size_t)iter % nseeds];
        size_t blen = strlen(base);
        if (blen > sizeof(buf)) {
            blen = sizeof(buf);
        }
        memcpy(buf, base, blen);
        int nmut = 1 + (int)(http_next_u64(&state) % 4);
        for (int m = 0; m < nmut; m++) {
            size_t pos = (size_t)(http_next_u64(&state) % blen);
            buf[pos] = (uint8_t)(http_next_u64(&state) & 0xFF);
        }
        size_t nlen = blen;
        if (http_next_u64(&state) % 4 == 0) {
            nlen = (size_t)(http_next_u64(&state) % (blen + 1));
        }
        HttpSig a = parse_sig((const char *)buf, nlen);
        HttpSig b = parse_sig((const char *)buf, nlen);
        assert(a.is_ok == b.is_ok);
        assert(a.err_tag == b.err_tag);
        assert(a.method_code == b.method_code && a.version_minor == b.version_minor);
        assert(a.header_count == b.header_count && a.body_len == b.body_len);
        assert(a.has_cl == b.has_cl && a.chunked == b.chunked);
        if (a.is_ok) {
            assert(a.header_count >= 0 && a.header_count <= 64);
            assert(a.target_len > 0 && a.body_len >= 0);
        }

        HttpRequest *req = alloc_req((const char *)buf, nlen);
        (void)http_parse_request(req);
        (void)http_request_method(req);
        int64_t hc = http_request_header_count(req);
        assert(hc >= 0 && hc <= 64);
        for (int64_t hi = -1; hi <= hc + 1; hi++) {
            for (int64_t fi = -1; fi <= 4; fi++) {
                int64_t sp = http_request_header_span(req, hi, fi);
                if (hi < 0 || hi >= hc || fi < 0 || fi >= 4) {
                    assert(sp == -1);
                } else {
                    assert(sp >= 0 && (size_t)sp <= nlen);
                }
            }
        }
        free(req);
    }
    printf("[http1] fixed-seed mutation fuzz: 800 iterations PASS\n");
}

static void run_http_edge_cases(void) {
    const char *e1 = "GET / HTTP/1.1\r\nHost : a\r\n\r\n";
    expect_err("ws-before-colon", e1, strlen(e1), HttpErr_Tag_MalformedHeader);
    const char *e2 = "GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n";
    expect_err("obs-fold-generic", e2, strlen(e2), HttpErr_Tag_MalformedHeader);
    const char *e3 = "GET / HTTP/1.1\r\nHost: a\r\nX: \001bad\r\n\r\n";
    expect_err("ctrl-in-value", e3, strlen(e3), HttpErr_Tag_MalformedHeader);
    const char *e4 = "GET / HTTP/1.1\r\nHost: a\r\nX: \177del\r\n\r\n";
    expect_err("del-in-value", e4, strlen(e4), HttpErr_Tag_MalformedHeader);
    const char *e5 = "GET / HTTP/1.1\r\nHost: a\r\nX: a\rb\r\n\r\n";
    expect_err("cr-in-header", e5, strlen(e5), HttpErr_Tag_InvalidCrlf);
    const char *e6 = "GET / HTTP/1.1\r\nHost: a\r\nX: a\nb\r\n\r\n";
    expect_err("lf-in-header", e6, strlen(e6), HttpErr_Tag_InvalidCrlf);
    const char e7[] = "GET / HTTP/1.1\r\nHost: a\r\nX: a\0b\r\n\r\n";
    expect_err("nul-in-value", e7, sizeof(e7) - 1, HttpErr_Tag_NullByte);
    const char *e8 = "POST /u HTTP/1.1\r\nContent-Length: +5\r\n\r\nabcde";
    expect_err("cl-plus", e8, strlen(e8), HttpErr_Tag_InvalidContentLength);
    const char *e9 = "POST /u HTTP/1.1\r\nContent-Length: \r\n\r\n";
    expect_err("cl-empty", e9, strlen(e9), HttpErr_Tag_InvalidContentLength);
    const char *e10 = "POST /u HTTP/1.1\r\nContent-Length: 5, 5\r\n\r\nabcde";
    expect_err("cl-list", e10, strlen(e10), HttpErr_Tag_InvalidContentLength);
    const char *e11 = "POST /u HTTP/1.1\r\nContent-Length: 10485761\r\n\r\n";
    expect_err("cl-over-max", e11, strlen(e11), HttpErr_Tag_InvalidContentLength);
    const char *e12 = "GET  / HTTP/1.1\r\n\r\n";
    expect_err("double-space-target", e12, strlen(e12), HttpErr_Tag_InvalidTarget);
    const char *e13 = "GET / HTTP/1.1 \r\n\r\n";
    expect_err("version-trailing-space", e13, strlen(e13), HttpErr_Tag_InvalidVersion);
    const char *e14 =
        "GET / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nabcde";
    expect_err("dup-cl-equal", e14, strlen(e14), HttpErr_Tag_DuplicateContentLength);
    const char *e15 = "POST /u HTTP/1.1\r\nContent-Length: 00005\r\n\r\nabcde";
    expect_ok(e15, strlen(e15), HttpMethod_Post, 1, 1, 5, "/u");
    const char *e16 = "GET / HTTP/1.1\r\nHost: a\r\nX: ok\200high\r\n\r\n";
    expect_ok(e16, strlen(e16), HttpMethod_Get, 1, 2, 0, "/");
    printf("[http1] extra edge cases: 16 PASS\n");
}

static void run_http_header_span_bounds_regression(void) {
    const char *raw =
        "GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
        "User-Agent: fmx/1.0\r\n\r\n";
    HttpRequest *req = alloc_req(raw, strlen(raw));
    auto res = http_parse_request(req);
    assert(res.is_ok);
    assert(req->header_count == 2);

    // Valid indices within 0..req.header_count-1 (< MAX_HEADERS) return expected spans.
    assert(http_request_header_span(req, 0, 0) == req->header_spans[0]);
    assert(http_request_header_span(req, 0, 1) == 4);
    assert(http_request_header_span(req, 0, 2) == req->header_spans[2]);
    assert(http_request_header_span(req, 0, 3) == 11);
    assert(http_request_header_span(req, 1, 0) == req->header_spans[4]);
    assert(http_request_header_span(req, 1, 1) == 10);
    assert(http_request_header_span(req, 1, 2) == req->header_spans[6]);
    assert(http_request_header_span(req, 1, 3) == 7);

    // Corrupted header_count = 65 (> MAX_HEADERS = 64): idx = 64 must return -1 without OOB.
    req->header_count = 65;
    assert(http_request_header_span(req, 64, 0) == -1);
    assert(http_request_header_span(req, 64, 3) == -1);
    assert(http_request_header_span(req, 0, 1) == 4);

    // Corrupted header_count = INT64_MAX: idx = 1<<62 must return -1 without i64 overflow UB.
    req->header_count = INT64_MAX;
    assert(http_request_header_span(req, ((int64_t)1) << 62, 0) == -1);
    assert(http_request_header_span(req, 63, 0) == req->header_spans[63 * 4 + 0]);
    free(req);

    printf("[http1] header_span capacity guard regression: PASS\n");
}

/* __HTTP_DIFF_CORPUS__ */

int main(void) {
    // --- 5 Valid HTTP/1.1 & HTTP/1.0 requests ---
    const char *v_get =
        "GET /index.html HTTP/1.1\r\nHost: example.com\r\n"
        "User-Agent: fmx/1.0\r\n\r\n";
    expect_ok(v_get, strlen(v_get), HttpMethod_Get, 1, 2, 0, "/index.html");

    const char *v_post =
        "POST /api/v1/items HTTP/1.1\r\nHost: api.local\r\n"
        "Content-Length: 11\r\n\r\nhello=world";
    expect_ok(v_post, strlen(v_post), HttpMethod_Post, 1, 2, 11, "/api/v1/items");

    const char *v_put = "PUT /res/42 HTTP/1.0\r\nContent-Length: 4\r\n\r\nabcd";
    expect_ok(v_put, strlen(v_put), HttpMethod_Put, 0, 1, 4, "/res/42");

    const char *v_del = "DELETE /res/42 HTTP/1.1\r\nHost: api.local\r\n\r\n";
    expect_ok(v_del, strlen(v_del), HttpMethod_Delete, 1, 1, 0, "/res/42");

    const char *v_head = "HEAD /health HTTP/1.1\r\nHost: api.local\r\n\r\n";
    expect_ok(v_head, strlen(v_head), HttpMethod_Head, 1, 1, 0, "/health");

    // Verify header spans on v_get
    HttpRequest *sreq = alloc_req(v_get, strlen(v_get));
    auto sres = http_parse_request(sreq);
    assert(sres.is_ok);
    int64_t h0_ns = http_request_header_span(sreq, 0, 0);
    int64_t h0_nl = http_request_header_span(sreq, 0, 1);
    int64_t h0_vs = http_request_header_span(sreq, 0, 2);
    int64_t h0_vl = http_request_header_span(sreq, 0, 3);
    assert(h0_nl == 4 && memcmp(v_get + h0_ns, "Host", 4) == 0);
    assert(h0_vl == 11 && memcmp(v_get + h0_vs, "example.com", 11) == 0);
    free(sreq);

    // --- 24 Adversarial & Malformed HTTP/1.1 checks ---
    // 1. Request smuggling: Content-Length + Transfer-Encoding: chunked
    const char *a1 =
        "POST /submit HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n"
        "Transfer-Encoding: chunked\r\n\r\nhello";
    expect_err("smuggling-cl-te", a1, strlen(a1), HttpErr_Tag_RequestSmuggling);

    // 2. Request smuggling reverse order: TE chunked + Content-Length
    const char *a2 =
        "POST /submit HTTP/1.1\r\nTransfer-Encoding: CHUNKED\r\n"
        "Content-Length: 5\r\n\r\nhello";
    expect_err("smuggling-te-cl", a2, strlen(a2), HttpErr_Tag_RequestSmuggling);

    // 3. Duplicate conflicting Content-Length headers
    const char *a3 =
        "POST /submit HTTP/1.1\r\nContent-Length: 5\r\n"
        "Content-Length: 10\r\n\r\nhello";
    expect_err("duplicate-cl", a3, strlen(a3), HttpErr_Tag_DuplicateContentLength);

    // 4. Oversized header (> 4096 bytes)
    char a4[4300];
    memcpy(a4, "GET / HTTP/1.1\r\nX-Big: ", 23);
    memset(a4 + 23, 'A', 4150);
    memcpy(a4 + 23 + 4150, "\r\n\r\n", 4);
    expect_err("oversized-header", a4, 23 + 4150 + 4, HttpErr_Tag_HeaderTooLarge);

    // 5. Too many headers (> 64)
    char a5[2048];
    size_t p5 = 0;
    memcpy(a5 + p5, "GET / HTTP/1.1\r\n", 16);
    p5 += 16;
    for (int i = 0; i < 65; i++) {
        memcpy(a5 + p5, "X-H: 1\r\n", 8);
        p5 += 8;
    }
    memcpy(a5 + p5, "\r\n", 2);
    p5 += 2;
    expect_err("too-many-headers", a5, p5, HttpErr_Tag_TooManyHeaders);

    // 6. Bare \n instead of \r\n
    const char *a6 = "GET / HTTP/1.1\nHost: a\r\n\r\n";
    expect_err("bare-lf", a6, strlen(a6), HttpErr_Tag_InvalidCrlf);

    // 7. Bare \r without \n
    const char *a7 = "GET / HTTP/1.1\rHost: a\r\n\r\n";
    expect_err("bare-cr", a7, strlen(a7), HttpErr_Tag_InvalidCrlf);

    // 8. Malformed HTTP method (lowercase / unknown)
    const char *a8 = "get / HTTP/1.1\r\n\r\n";
    expect_err("lowercase-method", a8, strlen(a8), HttpErr_Tag_InvalidMethod);

    const char *a8b = "TRACE / HTTP/1.1\r\n\r\n";
    expect_err("unknown-method", a8b, strlen(a8b), HttpErr_Tag_InvalidMethod);

    // 9. Malformed HTTP version (HTTP/2.0, HTTP/0.9, missing version)
    const char *a9a = "GET / HTTP/2.0\r\n\r\n";
    expect_err("version-2.0", a9a, strlen(a9a), HttpErr_Tag_InvalidVersion);

    const char *a9b = "GET / HTTP/0.9\r\n\r\n";
    expect_err("version-0.9", a9b, strlen(a9b), HttpErr_Tag_InvalidVersion);

    const char *a9c = "GET /\r\n\r\n";
    expect_err("missing-version", a9c, strlen(a9c), HttpErr_Tag_InvalidVersion);

    // 10. Request target missing leading '/' or containing control chars
    const char *a10a = "GET index.html HTTP/1.1\r\n\r\n";
    expect_err("target-no-slash", a10a, strlen(a10a), HttpErr_Tag_InvalidTarget);

    const char *a10b = "GET /bad\x07path HTTP/1.1\r\n\r\n";
    expect_err("target-ctrl-char", a10b, strlen(a10b), HttpErr_Tag_InvalidTarget);

    // 11. Negative Content-Length
    const char *a11 = "POST /a HTTP/1.1\r\nContent-Length: -5\r\n\r\n";
    expect_err("negative-cl", a11, strlen(a11), HttpErr_Tag_NegativeContentLength);

    // 12. Non-numeric / overflow Content-Length
    const char *a12a = "POST /a HTTP/1.1\r\nContent-Length: 12abc\r\n\r\n";
    expect_err("nonnum-cl", a12a, strlen(a12a), HttpErr_Tag_InvalidContentLength);

    const char *a12b = "POST /a HTTP/1.1\r\nContent-Length: 999999999999999999999\r\n\r\n";
    expect_err("overflow-cl", a12b, strlen(a12b), HttpErr_Tag_InvalidContentLength);

    // 13. Truncated request line (no \r\n)
    const char *a13 = "GET /index.html HTTP/1.1";
    expect_err("truncated-req-line", a13, strlen(a13), HttpErr_Tag_TruncatedRequest);

    // 14. Truncated headers (missing \r\n\r\n)
    const char *a14 = "GET / HTTP/1.1\r\nHost: example.com\r\n";
    expect_err("truncated-headers", a14, strlen(a14), HttpErr_Tag_TruncatedRequest);

    // 15. Truncated body (fewer bytes than Content-Length)
    const char *a15 = "POST /upload HTTP/1.1\r\nContent-Length: 10\r\n\r\nhello";
    expect_err("truncated-body", a15, strlen(a15), HttpErr_Tag_TruncatedBody);

    // 16. Missing colon / empty header name
    const char *a16a = "GET / HTTP/1.1\r\nBadHeaderNoColon\r\n\r\n";
    expect_err("missing-colon", a16a, strlen(a16a), HttpErr_Tag_MalformedHeader);

    const char *a16b = "GET / HTTP/1.1\r\n: value\r\n\r\n";
    expect_err("empty-header-name", a16b, strlen(a16b), HttpErr_Tag_MalformedHeader);

    // 17. Null byte in request line
    const char a17[] = "GET /a\0b HTTP/1.1\r\n\r\n";
    expect_err("null-byte-req", a17, sizeof(a17) - 1, HttpErr_Tag_NullByte);

    // 18. Empty input
    expect_err("empty-input", "", 0, HttpErr_Tag_EmptyInput);

    // --- RFC 9112 §6.3 Transfer-Encoding & CL+TE Smuggling Regressions ---
    // Valid TE cases (checking is_chunked and has_content_length explicitly)
    const char *te_valid_1 =
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n";
    {
        HttpRequest *req = alloc_req(te_valid_1, strlen(te_valid_1));
        auto res = http_parse_request(req);
        assert(res.is_ok && !res.u.ok.has_content_length && res.u.ok.is_chunked);
        free(req);
    }

    const char *te_valid_2 =
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n\r\n";
    {
        HttpRequest *req = alloc_req(te_valid_2, strlen(te_valid_2));
        auto res = http_parse_request(req);
        assert(res.is_ok && !res.u.ok.has_content_length && res.u.ok.is_chunked);
        free(req);
    }

    const char *te_valid_3 =
        "POST /upload HTTP/1.1\r\nHost: a\r\n"
        "Transfer-Encoding: \t gzip \t , \t deflate \t , \t CHUNKED \t \r\n\r\n";
    {
        HttpRequest *req = alloc_req(te_valid_3, strlen(te_valid_3));
        auto res = http_parse_request(req);
        assert(res.is_ok && !res.u.ok.has_content_length && res.u.ok.is_chunked);
        free(req);
    }

    const char *te_valid_4 =
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n"
        "Transfer-Encoding: chunked\r\n\r\n";
    {
        HttpRequest *req = alloc_req(te_valid_4, strlen(te_valid_4));
        auto res = http_parse_request(req);
        assert(res.is_ok && !res.u.ok.has_content_length && res.u.ok.is_chunked);
        assert(res.u.ok.header_count == 3);
        free(req);
    }

    const char *te_valid_5 =
        "POST /upload HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n";
    {
        HttpRequest *req = alloc_req(te_valid_5, strlen(te_valid_5));
        auto res = http_parse_request(req);
        assert(res.is_ok && !res.u.ok.has_content_length && !res.u.ok.is_chunked);
        free(req);
    }

    const char *te_valid_6 =
        "POST /upload HTTP/1.1\r\nHost: a\r\n"
        "Transfer-Encoding: x-gzip, x-compress, compress, chunked\r\n\r\n";
    {
        HttpRequest *req = alloc_req(te_valid_6, strlen(te_valid_6));
        auto res = http_parse_request(req);
        assert(res.is_ok && !res.u.ok.has_content_length && res.u.ok.is_chunked);
        free(req);
    }

    // Adversarial CL+TE and TE parsing smuggling vectors
    const char *te_adv_1 =
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n"
        "Transfer-Encoding: gzip\r\n\r\nhello";
    expect_err("smuggling-cl-te-gzip", te_adv_1, strlen(te_adv_1), HttpErr_Tag_RequestSmuggling);

    const char *te_adv_2 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n"
        "Content-Length: 5\r\n\r\nhello";
    expect_err("smuggling-te-gzip-cl", te_adv_2, strlen(te_adv_2), HttpErr_Tag_RequestSmuggling);

    const char *te_adv_3 =
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n"
        "Transfer-Encoding: notchunked\r\n\r\nhello";
    expect_err(
        "smuggling-cl-te-notchunked", te_adv_3, strlen(te_adv_3), HttpErr_Tag_RequestSmuggling
    );

    const char *te_adv_4 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: notchunked\r\n\r\n";
    expect_err("te-notchunked", te_adv_4, strlen(te_adv_4), HttpErr_Tag_MalformedHeader);

    const char *te_adv_5 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: xchunked\r\n\r\n";
    expect_err("te-xchunked", te_adv_5, strlen(te_adv_5), HttpErr_Tag_MalformedHeader);

    const char *te_adv_6 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunkedx\r\n\r\n";
    expect_err("te-chunkedx", te_adv_6, strlen(te_adv_6), HttpErr_Tag_MalformedHeader);

    const char *te_adv_7 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: x-chunked-ext\r\n\r\n";
    expect_err("te-x-chunked-ext", te_adv_7, strlen(te_adv_7), HttpErr_Tag_MalformedHeader);

    const char *te_adv_8 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: identity\r\n\r\n";
    expect_err("te-unknown-identity", te_adv_8, strlen(te_adv_8), HttpErr_Tag_MalformedHeader);

    const char *te_adv_9 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n";
    expect_err("te-chunked-not-final", te_adv_9, strlen(te_adv_9), HttpErr_Tag_RequestSmuggling);

    const char *te_adv_10 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, chunked\r\n\r\n";
    expect_err("te-duplicate-chunked", te_adv_10, strlen(te_adv_10), HttpErr_Tag_RequestSmuggling);

    const char *te_adv_11 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
        "Transfer-Encoding: gzip\r\n\r\n";
    expect_err(
        "te-multiline-chunked-not-final", te_adv_11, strlen(te_adv_11), HttpErr_Tag_RequestSmuggling
    );

    const char *te_adv_12 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n"
        "Transfer-Encoding: CHUNKED\r\n\r\n";
    expect_err(
        "te-multiline-duplicate-chunked", te_adv_12, strlen(te_adv_12), HttpErr_Tag_RequestSmuggling
    );

    const char *te_adv_13 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \r\n\r\n";
    expect_err("te-empty-value", te_adv_13, strlen(te_adv_13), HttpErr_Tag_MalformedHeader);

    const char *te_adv_14 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: , chunked\r\n\r\n";
    expect_err("te-empty-leading", te_adv_14, strlen(te_adv_14), HttpErr_Tag_MalformedHeader);

    const char *te_adv_15 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, \r\n\r\n";
    expect_err("te-empty-trailing", te_adv_15, strlen(te_adv_15), HttpErr_Tag_MalformedHeader);

    const char *te_adv_16 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, , chunked\r\n\r\n";
    expect_err("te-empty-middle", te_adv_16, strlen(te_adv_16), HttpErr_Tag_MalformedHeader);

    const char *te_adv_17 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunk ed\r\n\r\n";
    expect_err("te-internal-space", te_adv_17, strlen(te_adv_17), HttpErr_Tag_MalformedHeader);

    const char *te_adv_18 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked;q=1\r\n\r\n";
    expect_err("te-param-injection", te_adv_18, strlen(te_adv_18), HttpErr_Tag_MalformedHeader);

    const char *te_adv_19 =
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n"
        " chunked\r\n\r\n";
    expect_err("te-obs-fold", te_adv_19, strlen(te_adv_19), HttpErr_Tag_MalformedHeader);

    run_http_edge_cases();
    run_http_header_span_bounds_regression();
    run_http_truncation_sweep();
    run_http_mutation_fuzz();
    run_http_differential();

    printf(
        "fmx_http1 C23 ASan+UBSan PASS (valid=11, adversarial=43, state_size=%zuB)\n",
        sizeof(HttpRequest)
    );
    return 0;
}
"""


def run(cmd: list[str], cwd: Path, env: dict[str, str] | None = None) -> str:
    res = subprocess.run(cmd, cwd=str(cwd), env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_http1 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_http1_") as td:
        work = Path(td)
        diag = work / "fmx_http1.diag"
        emit_prefix = work / "fmx_http1_lib"
        so_path = work / "libfmx_http1.so"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        emitted_c = emit_prefix.with_suffix(".c")

        run(
            [
                *cc,
                "-shared",
                "-fPIC",
                "-std=c23",
                "-O2",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-fsanitize=address,undefined",
                "-fno-omit-frame-pointer",
                "-DFMX_UNLIKELY(x)=__builtin_expect(!!(x),0)",
                str(emitted_c),
                f"-I{args.runtime_dir}",
                "-o",
                str(so_path),
            ],
            cwd=work,
        )

        host_c = work / "host_c.c"
        host_c.write_text(
            HOST_C_SOURCE.replace("/* __HTTP_DIFF_CORPUS__ */", _build_http_diff_corpus()),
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
                str(host_c),
                f"-I{work}",
                f"-L{work}",
                "-lfmx_http1",
                f"-Wl,-rpath,{work}",
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        env = os.environ.copy()
        env["ASAN_OPTIONS"] = "detect_leaks=1"
        out = run([str(host_bin)], cwd=work, env=env)
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
