#!/usr/bin/env python3
"""End-to-end verification for pure-Fermix Redis RESP2 protocol parser."""

from __future__ import annotations

import argparse
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_resp.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_resp_lib.h"

enum {
    KIND_ERR = 0,
    KIND_SIMPLE_STR = 1,
    KIND_ERROR = 2,
    KIND_INTEGER = 3,
    KIND_BULK_STR = 4,
    KIND_NULL_BULK = 5,
    KIND_ARRAY = 6,
    KIND_NULL_ARRAY = 7
};

enum {
    ERR_OK = 0,
    ERR_INCOMPLETE = 1,
    ERR_INVALID_PREFIX = 2,
    ERR_INVALID_LENGTH = 3,
    ERR_INVALID_INTEGER = 4,
    ERR_MISSING_CRLF = 5,
    ERR_NESTING_TOO_DEEP = 6,
    ERR_TOO_MANY_TOKENS = 7
};

static RespParser *alloc_parser(void) {
    RespParser *p = (RespParser *)calloc(1, sizeof(RespParser));
    assert(p != nullptr);
    resp_parser_reset(p);
    return p;
}

static void feed_bytes(RespParser *p, const char *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        int64_t ok = resp_parser_feed_byte(p, (int64_t)(unsigned char)data[i]);
        assert(ok == 1);
    }
}

static void assert_slice_eq(RespParser *p, int64_t offset, int64_t len, const char *expected) {
    size_t elen = strlen(expected);
    assert((size_t)len == elen);
    for (size_t i = 0; i < elen; i++) {
        int64_t b = resp_parser_get_byte(p, offset + (int64_t)i);
        assert(b == (int64_t)(unsigned char)expected[i]);
    }
}

static void assert_parse_err(const char *input, int64_t expected_err) {
    RespParser *p = alloc_parser();
    feed_bytes(p, input, strlen(input));
    RespTokenInfo r = resp_parser_parse_frame(p);
    assert(r.kind == KIND_ERR);
    assert(r.err_code == expected_err);
    assert(resp_parser_cursor(p) == 0);
    assert(resp_parser_frames_parsed(p) == 0);
    free(p);
}

int main(void) {
    int valid_passed = 0;
    int malformed_passed = 0;

    // 1. SET key value
    {
        RespParser *p = alloc_parser();
        const char *msg = "*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n";
        feed_bytes(p, msg, strlen(msg));
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 3);
        assert(resp_parser_token_count(p) == 4);
        RespTokenInfo t1 = resp_parser_get_token(p, 1);
        RespTokenInfo t2 = resp_parser_get_token(p, 2);
        RespTokenInfo t3 = resp_parser_get_token(p, 3);
        assert(t1.kind == KIND_BULK_STR && t2.kind == KIND_BULK_STR && t3.kind == KIND_BULK_STR);
        assert_slice_eq(p, t1.offset, t1.len, "SET");
        assert_slice_eq(p, t2.offset, t2.len, "key");
        assert_slice_eq(p, t3.offset, t3.len, "value");
        assert(resp_parser_cursor(p) == (int64_t)strlen(msg));
        assert(resp_parser_frames_parsed(p) == 1);
        free(p);
        valid_passed++;
    }

    // 2. GET key
    {
        RespParser *p = alloc_parser();
        const char *msg = "*2\r\n$3\r\nGET\r\n$3\r\nkey\r\n";
        feed_bytes(p, msg, strlen(msg));
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 2);
        assert(resp_parser_token_count(p) == 3);
        RespTokenInfo g1 = resp_parser_get_token(p, 1);
        RespTokenInfo g2 = resp_parser_get_token(p, 2);
        assert_slice_eq(p, g1.offset, g1.len, "GET");
        assert_slice_eq(p, g2.offset, g2.len, "key");
        free(p);
        valid_passed++;
    }

    // 3. MSET k1 v1 k2 v2
    {
        RespParser *p = alloc_parser();
        const char *msg = "*5\r\n$4\r\nMSET\r\n$2\r\nk1\r\n$2\r\nv1\r\n$2\r\nk2\r\n$2\r\nv2\r\n";
        feed_bytes(p, msg, strlen(msg));
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 5);
        assert(resp_parser_token_count(p) == 6);
        const char *expected[5] = {"MSET", "k1", "v1", "k2", "v2"};
        for (int i = 0; i < 5; i++) {
            RespTokenInfo tk = resp_parser_get_token(p, i + 1);
            assert(tk.kind == KIND_BULK_STR && tk.depth == 1);
            assert_slice_eq(p, tk.offset, tk.len, expected[i]);
        }
        free(p);
        valid_passed++;
    }

    // 4. +OK CRLF
    {
        RespParser *p = alloc_parser();
        feed_bytes(p, "+OK\r\n", 5);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_SIMPLE_STR);
        assert_slice_eq(p, r.offset, r.len, "OK");
        free(p);
        valid_passed++;
    }

    // 5. -ERR unknown CRLF
    {
        RespParser *p = alloc_parser();
        const char *msg = "-ERR unknown\r\n";
        feed_bytes(p, msg, strlen(msg));
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ERROR);
        assert_slice_eq(p, r.offset, r.len, "ERR unknown");
        free(p);
        valid_passed++;
    }

    // 6. :1000 CRLF
    {
        RespParser *p = alloc_parser();
        feed_bytes(p, ":1000\r\n", 7);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_INTEGER && r.int_val == 1000);
        free(p);
        valid_passed++;
    }

    // 7. :-42 CRLF
    {
        RespParser *p = alloc_parser();
        feed_bytes(p, ":-42\r\n", 6);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_INTEGER && r.int_val == -42);
        free(p);
        valid_passed++;
    }

    // 8. Null Bulk String ($-1) & Null Array (*-1)
    {
        RespParser *p = alloc_parser();
        feed_bytes(p, "$-1\r\n*-1\r\n", 10);
        RespTokenInfo r1 = resp_parser_parse_frame(p);
        assert(r1.err_code == ERR_OK && r1.kind == KIND_NULL_BULK && r1.int_val == -1);
        RespTokenInfo r2 = resp_parser_parse_frame(p);
        assert(r2.err_code == ERR_OK && r2.kind == KIND_NULL_ARRAY && r2.int_val == -1);
        assert(resp_parser_frames_parsed(p) == 2);
        free(p);
        valid_passed++;
    }

    // 9. Nested array: [[1, +hi], bar]
    {
        RespParser *p = alloc_parser();
        const char *msg = "*2\r\n*2\r\n:1\r\n+hi\r\n$3\r\nbar\r\n";
        feed_bytes(p, msg, strlen(msg));
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 2);
        assert(resp_parser_token_count(p) == 5);
        RespTokenInfo t0 = resp_parser_get_token(p, 0);
        RespTokenInfo t1 = resp_parser_get_token(p, 1);
        RespTokenInfo t2 = resp_parser_get_token(p, 2);
        RespTokenInfo t3 = resp_parser_get_token(p, 3);
        RespTokenInfo t4 = resp_parser_get_token(p, 4);
        assert(t0.kind == KIND_ARRAY && t0.int_val == 2 && t0.depth == 0);
        assert(t1.kind == KIND_ARRAY && t1.int_val == 2 && t1.depth == 1);
        assert(t2.kind == KIND_INTEGER && t2.int_val == 1 && t2.depth == 2);
        assert(t3.kind == KIND_SIMPLE_STR && t3.depth == 2);
        assert_slice_eq(p, t3.offset, t3.len, "hi");
        assert(t4.kind == KIND_BULK_STR && t4.depth == 1);
        assert_slice_eq(p, t4.offset, t4.len, "bar");
        free(p);
        valid_passed++;
    }

    // 10. Streaming half-packet reassembly
    {
        RespParser *p = alloc_parser();
        const char *part1 = "*2\r\n$3\r\nGE";
        const char *part2 = "T\r\n$3\r\nkey\r\n";
        feed_bytes(p, part1, strlen(part1));
        RespTokenInfo r1 = resp_parser_parse_frame(p);
        assert(r1.kind == KIND_ERR && r1.err_code == ERR_INCOMPLETE);
        assert(resp_parser_cursor(p) == 0);
        feed_bytes(p, part2, strlen(part2));
        RespTokenInfo r2 = resp_parser_parse_frame(p);
        assert(r2.err_code == ERR_OK && r2.kind == KIND_ARRAY && r2.int_val == 2);
        RespTokenInfo g1 = resp_parser_get_token(p, 1);
        RespTokenInfo g2 = resp_parser_get_token(p, 2);
        assert_slice_eq(p, g1.offset, g1.len, "GET");
        assert_slice_eq(p, g2.offset, g2.len, "key");
        free(p);
        valid_passed++;
    }

    // Malformed / adversarial test vectors (must all return deterministic ParseErr)
    assert_parse_err("", ERR_INCOMPLETE); malformed_passed++;
    assert_parse_err("+OK", ERR_INCOMPLETE); malformed_passed++;
    assert_parse_err("+OK\r", ERR_INCOMPLETE); malformed_passed++;
    assert_parse_err("*2\r\n$3\r\nGET\r\n", ERR_INCOMPLETE); malformed_passed++;
    assert_parse_err("$5\r\nabc", ERR_INCOMPLETE); malformed_passed++;
    assert_parse_err("$5\r\nabcde\r", ERR_INCOMPLETE); malformed_passed++;
    assert_parse_err("?foo\r\n", ERR_INVALID_PREFIX); malformed_passed++;
    assert_parse_err("$-2\r\n", ERR_INVALID_LENGTH); malformed_passed++;
    assert_parse_err("*-5\r\n", ERR_INVALID_LENGTH); malformed_passed++;
    assert_parse_err(":abc\r\n", ERR_INVALID_INTEGER); malformed_passed++;
    assert_parse_err(":-\r\n", ERR_INVALID_INTEGER); malformed_passed++;
    assert_parse_err(":99999999999999999999999\r\n", ERR_INVALID_INTEGER); malformed_passed++;
    assert_parse_err("$abc\r\n", ERR_INVALID_LENGTH); malformed_passed++;
    assert_parse_err("*xyz\r\n", ERR_INVALID_LENGTH); malformed_passed++;
    assert_parse_err("+OK\n", ERR_MISSING_CRLF); malformed_passed++;
    assert_parse_err("+OK\rX", ERR_MISSING_CRLF); malformed_passed++;
    assert_parse_err("$3\r\nabcXX", ERR_MISSING_CRLF); malformed_passed++;
    {
        // Nesting too deep (18 nested arrays > max depth 16)
        RespParser *p = alloc_parser();
        for (int i = 0; i < 18; i++) {
            feed_bytes(p, "*1\r\n", 4);
        }
        feed_bytes(p, ":1\r\n", 4);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.kind == KIND_ERR && r.err_code == ERR_NESTING_TOO_DEEP);
        free(p);
        malformed_passed++;
    }

    // Token-table boundary: exactly 256 tokens (array + 255 elements) succeeds
    {
        RespParser *p = alloc_parser();
        char msg[1100];
        int off = snprintf(msg, sizeof(msg), "*255\r\n");
        for (int i = 0; i < 255; i++) {
            off += snprintf(msg + off, sizeof(msg) - (size_t)off, ":1\r\n");
        }
        feed_bytes(p, msg, (size_t)off);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 255);
        assert(resp_parser_token_count(p) == 256);
        free(p);
        valid_passed++;
    }

    // Token-table overflow: 257th token must fail deterministically, never be dropped
    {
        RespParser *p = alloc_parser();
        char msg[1100];
        int off = snprintf(msg, sizeof(msg), "*256\r\n");
        for (int i = 0; i < 256; i++) {
            off += snprintf(msg + off, sizeof(msg) - (size_t)off, ":1\r\n");
        }
        feed_bytes(p, msg, (size_t)off);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.kind == KIND_ERR && r.err_code == ERR_TOO_MANY_TOKENS);
        assert(resp_parser_cursor(p) == 0);
        assert(resp_parser_token_count(p) == 0);
        assert(resp_parser_frames_parsed(p) == 0);
        free(p);
        malformed_passed++;
    }

    // INT64_MIN and INT64_MAX exact boundaries (zero signed overflow)
    {
        RespParser *p = alloc_parser();
        const char *m = ":-9223372036854775808\r\n";
        feed_bytes(p, m, strlen(m));
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_INTEGER && r.int_val == INT64_MIN);
        free(p);
        valid_passed++;
    }
    {
        RespParser *p = alloc_parser();
        const char *m = ":9223372036854775807\r\n";
        feed_bytes(p, m, strlen(m));
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_INTEGER && r.int_val == INT64_MAX);
        free(p);
        valid_passed++;
    }
    assert_parse_err(":-9223372036854775809\r\n", ERR_INVALID_INTEGER);
    malformed_passed++;
    assert_parse_err(":9223372036854775808\r\n", ERR_INVALID_INTEGER);
    malformed_passed++;

    // Extended malformed-frame corpus
    assert_parse_err("#\r\n", ERR_INVALID_PREFIX);
    malformed_passed++;
    assert_parse_err("\r\n", ERR_INVALID_PREFIX);
    malformed_passed++;
    assert_parse_err("A\r\n", ERR_INVALID_PREFIX);
    malformed_passed++;
    assert_parse_err("+OK\rX", ERR_MISSING_CRLF);
    malformed_passed++;
    assert_parse_err(":1\n", ERR_MISSING_CRLF);
    malformed_passed++;
    assert_parse_err(":1\rX", ERR_MISSING_CRLF);
    malformed_passed++;
    assert_parse_err(":+1\r\n", ERR_INVALID_INTEGER);
    malformed_passed++;
    assert_parse_err(": 1\r\n", ERR_INVALID_INTEGER);
    malformed_passed++;
    assert_parse_err(":1 \r\n", ERR_INVALID_INTEGER);
    malformed_passed++;
    assert_parse_err(":\r\n", ERR_INVALID_INTEGER);
    malformed_passed++;
    assert_parse_err("$\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("$+1\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("$ 1\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("$1 \r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("$-9223372036854775808\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("$9223372036854775808\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("$9223372036854775807\r\n", ERR_INCOMPLETE);
    malformed_passed++;
    assert_parse_err("*\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("*-2\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("*9223372036854775808\r\n", ERR_INVALID_LENGTH);
    malformed_passed++;
    assert_parse_err("$3\r\nab\r\n", ERR_INCOMPLETE);
    malformed_passed++;
    assert_parse_err("$3\r\nabcd\r\n", ERR_MISSING_CRLF);
    malformed_passed++;
    assert_parse_err("$3\r\nabc\rX", ERR_MISSING_CRLF);
    malformed_passed++;
    assert_parse_err("*1\r\n", ERR_INCOMPLETE);
    malformed_passed++;
    assert_parse_err("*2\r\n:1\r\n", ERR_INCOMPLETE);
    malformed_passed++;
    assert_parse_err("*1\r\n?x\r\n", ERR_INVALID_PREFIX);
    malformed_passed++;
    assert_parse_err("$-1\rX", ERR_MISSING_CRLF);
    malformed_passed++;
    assert_parse_err("*2\r\n$-1\r\n", ERR_INCOMPLETE);
    malformed_passed++;

    // Valid boundary values that must not be rejected
    {
        RespParser *p = alloc_parser();
        feed_bytes(p, ":0\r\n", 4);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_INTEGER && r.int_val == 0);
        resp_parser_reset(p);
        feed_bytes(p, ":-0\r\n", 5);
        r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_INTEGER && r.int_val == 0);
        resp_parser_reset(p);
        feed_bytes(p, "$0\r\n\r\n", 6);
        r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_BULK_STR && r.len == 0);
        resp_parser_reset(p);
        feed_bytes(p, "*0\r\n", 4);
        r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 0);
        assert(resp_parser_token_count(p) == 1);
        resp_parser_reset(p);
        feed_bytes(p, "+\r\n", 3);
        r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_SIMPLE_STR && r.len == 0);
        resp_parser_reset(p);
        feed_bytes(p, "-\r\n", 3);
        r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ERROR && r.len == 0);
        free(p);
        valid_passed++;
    }

    // Nesting depth boundary: depth 16 succeeds, depth 17 is NestingTooDeep
    {
        RespParser *p = alloc_parser();
        for (int i = 0; i < 16; i++) {
            feed_bytes(p, "*1\r\n", 4);
        }
        feed_bytes(p, ":7\r\n", 4);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 1);
        assert(resp_parser_token_count(p) == 17);
        RespTokenInfo deepest = resp_parser_get_token(p, 16);
        assert(deepest.kind == KIND_INTEGER && deepest.int_val == 7 && deepest.depth == 16);
        free(p);
        valid_passed++;
    }
    {
        RespParser *p = alloc_parser();
        for (int i = 0; i < 17; i++) {
            feed_bytes(p, "*1\r\n", 4);
        }
        feed_bytes(p, ":7\r\n", 4);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.kind == KIND_ERR && r.err_code == ERR_NESTING_TOO_DEEP);
        assert(resp_parser_cursor(p) == 0);
        assert(resp_parser_token_count(p) == 0);
        assert(resp_parser_frames_parsed(p) == 0);
        free(p);
        malformed_passed++;
    }

    // Token table capacity boundary: 256 tokens OK, 257th -> TooManyTokens
    {
        RespParser *p = alloc_parser();
        const char *hdr255 = "*255\r\n";
        feed_bytes(p, hdr255, strlen(hdr255));
        for (int i = 0; i < 255; i++) {
            feed_bytes(p, ":1\r\n", 4);
        }
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK && r.kind == KIND_ARRAY && r.int_val == 255);
        assert(resp_parser_token_count(p) == 256);
        free(p);
        valid_passed++;
    }
    {
        RespParser *p = alloc_parser();
        const char *hdr256 = "*256\r\n";
        feed_bytes(p, hdr256, strlen(hdr256));
        for (int i = 0; i < 256; i++) {
            feed_bytes(p, ":1\r\n", 4);
        }
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.kind == KIND_ERR && r.err_code == ERR_TOO_MANY_TOKENS);
        assert(resp_parser_cursor(p) == 0);
        assert(resp_parser_token_count(p) == 0);
        assert(resp_parser_frames_parsed(p) == 0);
        free(p);
        malformed_passed++;
    }

    // Pipelined frames + error recovery state invariants
    {
        RespParser *p = alloc_parser();
        const char *pipe = "+OK\r\n:1\r\n$3\r\nabc\r\n*-1\r\n$-2\r\n";
        feed_bytes(p, pipe, strlen(pipe));
        RespTokenInfo r1 = resp_parser_parse_frame(p);
        RespTokenInfo r2 = resp_parser_parse_frame(p);
        RespTokenInfo r3 = resp_parser_parse_frame(p);
        RespTokenInfo r4 = resp_parser_parse_frame(p);
        assert(r1.err_code == ERR_OK && r1.kind == KIND_SIMPLE_STR);
        assert(r2.err_code == ERR_OK && r2.kind == KIND_INTEGER && r2.int_val == 1);
        assert(r3.err_code == ERR_OK && r3.kind == KIND_BULK_STR && r3.len == 3);
        assert(r4.err_code == ERR_OK && r4.kind == KIND_NULL_ARRAY);
        assert(resp_parser_frames_parsed(p) == 4);
        int64_t cursor_before = resp_parser_cursor(p);
        int64_t tokens_before = resp_parser_token_count(p);
        RespTokenInfo r5 = resp_parser_parse_frame(p);
        assert(r5.kind == KIND_ERR && r5.err_code == ERR_INVALID_LENGTH);
        assert(resp_parser_cursor(p) == cursor_before);
        assert(resp_parser_token_count(p) == tokens_before);
        assert(resp_parser_frames_parsed(p) == 4);
        free(p);
        malformed_passed++;
    }

    // Buffer capacity: 4096 bytes accepted, 4097th feed returns 0 safely
    {
        RespParser *p = alloc_parser();
        for (int i = 0; i < 4096; i++) {
            assert(resp_parser_feed_byte(p, (int64_t)'+') == 1);
        }
        assert(resp_parser_feed_byte(p, (int64_t)'-') == 0);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.kind == KIND_ERR && r.err_code == ERR_INCOMPLETE);
        assert(resp_parser_cursor(p) == 0);
        free(p);
        malformed_passed++;
    }

    // Out-of-range token/byte accessors are checked and side-effect free
    {
        RespParser *p = alloc_parser();
        feed_bytes(p, "+OK\r\n", 5);
        RespTokenInfo r = resp_parser_parse_frame(p);
        assert(r.err_code == ERR_OK);
        RespTokenInfo bad0 = resp_parser_get_token(p, -1);
        RespTokenInfo bad1 = resp_parser_get_token(p, 1);
        assert(bad0.kind == KIND_ERR && bad0.err_code == 3);
        assert(bad1.kind == KIND_ERR && bad1.err_code == 3);
        assert(resp_parser_get_byte(p, -1) == -1);
        assert(resp_parser_get_byte(p, 5) == -1);
        assert(resp_parser_get_byte(p, 0) == '+');
        free(p);
        valid_passed++;
    }

    printf(
        "fmx_resp C23 ASan+UBSan PASS (valid=%d, malformed=%d, state_size=%zuB)\n",
        valid_passed,
        malformed_passed,
        sizeof(RespParser)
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
    parser = argparse.ArgumentParser(description="Verify fmx_resp wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_resp_") as td:
        work = Path(td)
        diag = work / "fmx_resp.diag"
        emit_prefix = work / "fmx_resp_lib"
        so_path = work / "libfmx_resp.so"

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
                "-lfmx_resp",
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
