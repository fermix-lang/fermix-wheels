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
