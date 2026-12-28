#!/usr/bin/env python3
"""End-to-end adversarial verification for pure-Fermix RFC 4648 Base64 codec."""

from __future__ import annotations

import argparse
import base64
import random
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_base64.fmx"


def _c_u8_array(name: str, data: list[int] | bytes) -> str:
    body = ", ".join(f"0x{b:02X}" for b in data) if data else "0"
    return f"static const uint8_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u32_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint32_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u16_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint16_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _base64_diff_header() -> str:
    pool = bytes(random.Random(0x182).randrange(256) for _ in range(257))
    expected_pool: list[str] = []
    offs: list[int] = []
    lens: list[int] = []
    for n in range(258):
        data = bytes(pool[(j + n) % 257] for j in range(n))
        enc = base64.b64encode(data).decode("ascii")
        offs.append(len(expected_pool))
        lens.append(len(enc))
        expected_pool.extend(enc)
    escaped = "".join(ch if ch not in ('"', "\\") else "\\" + ch for ch in expected_pool)
    lines = [
        "#pragma once\n",
        "#define B64_DIFF_CASE_COUNT 258\n",
        _c_u8_array("b64_diff_pool", pool),
        f'static const char b64_diff_expected[{len(expected_pool) + 1}] = "{escaped}";\n',
        _c_u32_array("b64_diff_off", offs),
        _c_u16_array("b64_diff_len", lens),
    ]
    return "".join(lines)

HOST_C_SOURCE = r"""
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "b64_diff_vectors.h"

typedef uint64_t (*fn_u64_t)(void);
typedef void (*fn_init_t)(void *, int64_t, int64_t);
typedef int64_t (*fn_byte_t)(void *, int64_t);
typedef int64_t (*fn_query_t)(void *);
typedef void (*fn_clear_t)(void *);

/* Mirrors the public Base64State C-ABI layout for corrupted-state tests. */
typedef struct RawBase64State {
    int64_t url_safe;
    int64_t padding_flag;
    int64_t acc;
    int64_t bits;
    int64_t quad_pos;
    int64_t pad_seen;
    int64_t finished;
    int64_t err_code;
    uint8_t out_buf[1024];
    int64_t out_len;
} RawBase64State;

static void *must_sym(void *handle, const char *name) {
    void *sym = dlsym(handle, name);
    if (sym == nullptr) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
        exit(1);
    }
    return sym;
}

static int64_t run_encode(
    void *st,
    fn_init_t fn_init_enc,
    fn_byte_t fn_enc_byte,
    fn_query_t fn_enc_fin,
    fn_query_t fn_out_len,
    fn_byte_t fn_out_byte,
    int64_t url_safe,
    int64_t emit_pad,
    const uint8_t *in,
    size_t in_len,
    char *out,
    size_t out_cap
) {
    fn_init_enc(st, url_safe, emit_pad);
    for (size_t i = 0; i < in_len; i++) {
        int64_t rc = fn_enc_byte(st, (int64_t)in[i]);
        if (rc != 0) {
            return rc;
        }
    }
    int64_t rc = fn_enc_fin(st);
    if (rc != 0) {
        return rc;
    }
    int64_t n = fn_out_len(st);
    assert(n >= 0 && (size_t)n < out_cap);
    for (int64_t i = 0; i < n; i++) {
        int64_t b = fn_out_byte(st, i);
        assert(b >= 0 && b <= 255);
        out[i] = (char)b;
    }
    out[n] = '\0';
    return 0;
}

static int64_t run_decode(
    void *st,
    fn_init_t fn_init_dec,
    fn_byte_t fn_dec_byte,
    fn_query_t fn_dec_fin,
    fn_query_t fn_out_len,
    fn_byte_t fn_out_byte,
    int64_t url_safe,
    int64_t req_pad,
    const char *in,
    uint8_t *out,
    size_t out_cap,
    size_t *out_n
) {
    fn_init_dec(st, url_safe, req_pad);
    size_t n = strlen(in);
    for (size_t i = 0; i < n; i++) {
        int64_t rc = fn_dec_byte(st, (int64_t)(unsigned char)in[i]);
        if (rc != 0) {
            return rc;
        }
    }
    int64_t rc = fn_dec_fin(st);
    if (rc != 0) {
        return rc;
    }
    int64_t olen = fn_out_len(st);
    assert(olen >= 0 && (size_t)olen <= out_cap);
    for (int64_t i = 0; i < olen; i++) {
        int64_t b = fn_out_byte(st, i);
        assert(b >= 0 && b <= 255);
        out[i] = (uint8_t)b;
    }
    *out_n = (size_t)olen;
    return 0;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    void *handle = dlopen(argv[1], RTLD_NOW);
    if (handle == nullptr) {
        fprintf(stderr, "dlopen(%s) failed: %s\n", argv[1], dlerror());
        return 1;
    }

    fn_u64_t fn_size = nullptr;
    fn_u64_t fn_align = nullptr;
    fn_init_t fn_init_enc = nullptr;
    fn_init_t fn_init_dec = nullptr;
    fn_byte_t fn_enc_byte = nullptr;
    fn_query_t fn_enc_fin = nullptr;
    fn_byte_t fn_dec_byte = nullptr;
    fn_query_t fn_dec_fin = nullptr;
    fn_query_t fn_out_len = nullptr;
    fn_byte_t fn_out_byte = nullptr;
    fn_clear_t fn_out_clear = nullptr;

    void *s_size = must_sym(handle, "b64_state_size");
    void *s_align = must_sym(handle, "b64_state_align");
    void *s_ie = must_sym(handle, "b64_init_encode");
    void *s_id = must_sym(handle, "b64_init_decode");
    void *s_eb = must_sym(handle, "b64_encode_byte");
    void *s_ef = must_sym(handle, "b64_encode_finish");
    void *s_db = must_sym(handle, "b64_decode_byte");
    void *s_df = must_sym(handle, "b64_decode_finish");
    void *s_ol = must_sym(handle, "b64_out_len");
    void *s_ob = must_sym(handle, "b64_out_byte");
    void *s_oc = must_sym(handle, "b64_out_clear");

    memcpy(&fn_size, &s_size, sizeof(fn_size));
    memcpy(&fn_align, &s_align, sizeof(fn_align));
    memcpy(&fn_init_enc, &s_ie, sizeof(fn_init_enc));
    memcpy(&fn_init_dec, &s_id, sizeof(fn_init_dec));
    memcpy(&fn_enc_byte, &s_eb, sizeof(fn_enc_byte));
    memcpy(&fn_enc_fin, &s_ef, sizeof(fn_enc_fin));
    memcpy(&fn_dec_byte, &s_db, sizeof(fn_dec_byte));
    memcpy(&fn_dec_fin, &s_df, sizeof(fn_dec_fin));
    memcpy(&fn_out_len, &s_ol, sizeof(fn_out_len));
    memcpy(&fn_out_byte, &s_ob, sizeof(fn_out_byte));
    memcpy(&fn_out_clear, &s_oc, sizeof(fn_out_clear));

    size_t sz = (size_t)fn_size();
    size_t al = (size_t)fn_align();
    if (al < 8) {
        al = 8;
    }
    size_t alloc_sz = ((sz + al - 1) / al) * al;
    void *st = aligned_alloc(al, alloc_sz);
    assert(st != nullptr);

    char enc[1024];
    uint8_t dec[1024];
    size_t dec_n = 0;
    int cases = 0;

    // 1. Official RFC 4648 Section 10 test vectors (encode + decode)
    const char *plain[] = {"", "f", "fo", "foo", "foob", "fooba", "foobar"};
    const char *b64[] = {"", "Zg==", "Zm8=", "Zm9v", "Zm9vYg==", "Zm9vYmE=", "Zm9vYmFy"};
    for (size_t i = 0; i < 7; i++) {
        assert(run_encode(st, fn_init_enc, fn_enc_byte, fn_enc_fin, fn_out_len, fn_out_byte,
                          0, 1, (const uint8_t *)plain[i], strlen(plain[i]),
                          enc, sizeof(enc)) == 0);
        assert(strcmp(enc, b64[i]) == 0);
        assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                          0, 1, b64[i], dec, sizeof(dec), &dec_n) == 0);
        assert(dec_n == strlen(plain[i]));
        assert(memcmp(dec, plain[i], dec_n) == 0);
        cases++;
    }

    // 2. Full 256-byte alphabet round-trip in Standard (+/) and URL-safe (-_) modes
    uint8_t all_bytes[256];
    for (int i = 0; i < 256; i++) {
        all_bytes[i] = (uint8_t)i;
    }
    assert(run_encode(st, fn_init_enc, fn_enc_byte, fn_enc_fin, fn_out_len, fn_out_byte,
                      0, 1, all_bytes, 256, enc, sizeof(enc)) == 0);
    assert(strchr(enc, '+') != nullptr && strchr(enc, '/') != nullptr);
    assert(strchr(enc, '-') == nullptr && strchr(enc, '_') == nullptr);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, enc, dec, sizeof(dec), &dec_n) == 0);
    assert(dec_n == 256 && memcmp(dec, all_bytes, 256) == 0);
    cases++;

    assert(run_encode(st, fn_init_enc, fn_enc_byte, fn_enc_fin, fn_out_len, fn_out_byte,
                      1, 0, all_bytes, 256, enc, sizeof(enc)) == 0);
    assert(strchr(enc, '-') != nullptr && strchr(enc, '_') != nullptr);
    assert(strchr(enc, '+') == nullptr && strchr(enc, '/') == nullptr);
    assert(strchr(enc, '=') == nullptr);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      1, 0, enc, dec, sizeof(dec), &dec_n) == 0);
    assert(dec_n == 256 && memcmp(dec, all_bytes, 256) == 0);
    cases++;

    // 3. Adversarial invalid character & alphabet cross-contamination rejections (-2)
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "Zm9!", dec, sizeof(dec), &dec_n) == -2);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "Zm9\n", dec, sizeof(dec), &dec_n) == -2);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AA-_", dec, sizeof(dec), &dec_n) == -2);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      1, 1, "AA+/", dec, sizeof(dec), &dec_n) == -2);
    cases += 4;

    // 4. Adversarial misplaced padding (-3) & data after padding (-4)
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "====", dec, sizeof(dec), &dec_n) == -3);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "A===", dec, sizeof(dec), &dec_n) == -3);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AA==A", dec, sizeof(dec), &dec_n) == -4);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AAA=B", dec, sizeof(dec), &dec_n) == -4);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AA===", dec, sizeof(dec), &dec_n) == -4);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AA=A", dec, sizeof(dec), &dec_n) == -4);
    cases += 6;

    // 5. Adversarial RFC 4648 §3.5 non-canonical non-zero trailing bits (-5)
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AB==", dec, sizeof(dec), &dec_n) == -5);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AAB=", dec, sizeof(dec), &dec_n) == -5);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      1, 0, "AB", dec, sizeof(dec), &dec_n) == -5);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      1, 0, "AAB", dec, sizeof(dec), &dec_n) == -5);
    cases += 4;

    // 6. Adversarial truncated quanta (-6) & missing padding in strict mode (-7)
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "A", dec, sizeof(dec), &dec_n) == -6);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      1, 0, "AAAAA", dec, sizeof(dec), &dec_n) == -6);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "AA=", dec, sizeof(dec), &dec_n) == -6);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "Zg", dec, sizeof(dec), &dec_n) == -7);
    assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                      0, 1, "Zm8", dec, sizeof(dec), &dec_n) == -7);
    cases += 5;

    // 7. Streaming output buffer drain/clear + OOB guard
    fn_out_clear(st);
    assert(fn_out_len(st) == 0);
    assert(fn_out_byte(st, 0) == -1);
    assert(fn_out_byte(st, -1) == -1);
    cases += 2;

    // 8. b64_encode_finish capacity check is atomic (no partial emit/finished)
    assert(sizeof(RawBase64State) == sz);
    RawBase64State *raw = (RawBase64State *)st;

    // bits=4 needs 2 chars with padding; only 1 slot left -> fail atomically
    fn_init_enc(st, 0, 1);
    assert(fn_enc_byte(st, 'f') == 0);
    assert(fn_enc_byte(st, 'o') == 0);
    assert(fn_out_len(st) == 2);
    raw->out_len = 1023;
    raw->out_buf[1023] = 0xAA;
    assert(fn_enc_fin(st) == -1);
    assert(raw->out_len == 1023);
    assert(raw->finished == 0);
    assert(raw->out_buf[1023] == 0xAA);
    cases++;

    // bits=2 needs 3 chars with padding; no slot left -> fail atomically
    fn_init_enc(st, 0, 1);
    assert(fn_enc_byte(st, 'f') == 0);
    assert(fn_out_len(st) == 1);
    raw->out_len = 1024;
    raw->out_buf[1023] = 0xBB;
    assert(fn_enc_fin(st) == -1);
    assert(raw->out_len == 1024);
    assert(raw->finished == 0);
    assert(raw->out_buf[1023] == 0xBB);
    cases++;

    // Exact-fit boundary with padding: 1022 + 2 == 1024 succeeds.
    fn_init_enc(st, 0, 1);
    assert(fn_enc_byte(st, 'f') == 0);
    assert(fn_enc_byte(st, 'o') == 0);
    raw->out_len = 1022;
    raw->out_buf[1022] = 0xCC;
    raw->out_buf[1023] = 0xDD;
    assert(fn_enc_fin(st) == 0);
    assert(raw->out_len == 1024);
    assert(raw->finished == 1);
    assert(raw->out_buf[1022] == '8');
    assert(raw->out_buf[1023] == '=');
    cases++;

    // Exact-fit boundary without padding: 1023 + 1 == 1024 succeeds.
    fn_init_enc(st, 0, 0);
    assert(fn_enc_byte(st, 'f') == 0);
    assert(fn_enc_byte(st, 'o') == 0);
    raw->out_len = 1023;
    raw->out_buf[1023] = 0xEE;
    assert(fn_enc_fin(st) == 0);
    assert(raw->out_len == 1024);
    assert(raw->finished == 1);
    assert(raw->out_buf[1023] == '8');
    cases++;

    // 8b. Seeded 0..257B differential vs Python base64 (Standard + URL-safe)
    uint8_t diff_in[257];
    char exp_buf[512];
    char url_buf[512];
    for (int n = 0; n <= 257; n++) {
        for (int j = 0; j < n; j++) {
            diff_in[j] = b64_diff_pool[(j + n) % 257];
        }
        uint32_t off = b64_diff_off[n];
        uint32_t elen = b64_diff_len[n];
        char *exp = exp_buf;
        for (uint32_t k = 0; k < elen; k++) {
            exp[k] = b64_diff_expected[off + k];
        }
        exp[elen] = '\0';
        assert(run_encode(st, fn_init_enc, fn_enc_byte, fn_enc_fin, fn_out_len, fn_out_byte,
                          0, 1, diff_in, (size_t)n, enc, sizeof(enc)) == 0);
        assert(strlen(enc) == elen && memcmp(enc, exp, elen) == 0);
        assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                          0, 1, exp, dec, sizeof(dec), &dec_n) == 0);
        assert(dec_n == (size_t)n && memcmp(dec, diff_in, dec_n) == 0);

        char *url = url_buf;
        size_t ulen = 0;
        for (uint32_t k = 0; k < elen; k++) {
            char ch = exp[k];
            if (ch == '=') {
                continue;
            }
            if (ch == '+') {
                ch = '-';
            } else if (ch == '/') {
                ch = '_';
            }
            url[ulen++] = ch;
        }
        url[ulen] = '\0';
        assert(run_encode(st, fn_init_enc, fn_enc_byte, fn_enc_fin, fn_out_len, fn_out_byte,
                          1, 0, diff_in, (size_t)n, enc, sizeof(enc)) == 0);
        assert(strlen(enc) == ulen && memcmp(enc, url, ulen) == 0);
        assert(run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin, fn_out_len, fn_out_byte,
                          1, 0, url, dec, sizeof(dec), &dec_n) == 0);
        assert(dec_n == (size_t)n && memcmp(dec, diff_in, dec_n) == 0);
        cases++;
    }

    // 8c. Deterministic bad-padding rejection matrix
    typedef struct {
        const char *in;
        int64_t url_safe;
        int64_t req_pad;
        int64_t expect;
    } BadPadCase;
    const BadPadCase bad_pad[] = {
        {"Zg", 0, 1, -7},
        {"Zg=", 0, 1, -6},
        {"Zg===", 0, 1, -4},
        {"Zg====", 0, 1, -4},
        {"Zm9v=", 0, 1, -3},
        {"Zm9v==", 0, 1, -3},
        {"Zg==Zg==", 0, 1, -4},
        {"=AAA", 0, 1, -3},
        {"AA=A", 0, 1, -4},
        {"AA=", 0, 1, -6},
        {"Zg=", 1, 0, -6},
        {"Zg==-", 1, 0, -4},
    };
    for (size_t i = 0; i < sizeof(bad_pad) / sizeof(bad_pad[0]); i++) {
        int64_t rc = run_decode(st, fn_init_dec, fn_dec_byte, fn_dec_fin,
                                fn_out_len, fn_out_byte, bad_pad[i].url_safe,
                                bad_pad[i].req_pad, bad_pad[i].in,
                                dec, sizeof(dec), &dec_n);
        assert(rc == bad_pad[i].expect);
        cases++;
    }

    // 9. NULL pointers and corrupted struct state fail closed under ASan/UBSan
    assert(fn_out_len(NULL) == -10);
    assert(fn_enc_byte(NULL, 65) == -10);
    assert(fn_enc_fin(NULL) == -10);
    assert(fn_dec_byte(NULL, 65) == -10);
    assert(fn_dec_fin(NULL) == -10);
    assert(fn_out_byte(NULL, 0) == -1);
    fn_init_enc(NULL, 0, 1);
    fn_init_dec(NULL, 0, 1);
    fn_out_clear(NULL);

    fn_init_enc(st, 0, 1);
    raw->bits = 99;
    assert(fn_enc_byte(st, 'f') == -10);
    assert(fn_enc_fin(st) == -10);
    assert(fn_out_len(st) == -10);
    assert(fn_out_byte(st, 0) == -1);

    fn_init_enc(st, 0, 1);
    raw->out_len = -1;
    assert(fn_enc_fin(st) == -10);
    assert(fn_out_len(st) == -10);
    assert(fn_out_byte(st, 0) == -1);

    fn_init_enc(st, 0, 1);
    raw->acc = -5;
    assert(fn_enc_byte(st, 'f') == -10);

    fn_init_enc(st, 0, 1);
    raw->finished = 2;
    assert(fn_enc_byte(st, 'f') == -10);

    fn_init_enc(st, 0, 1);
    raw->err_code = 7;
    assert(fn_enc_byte(st, 'f') == -10);

    fn_init_dec(st, 0, 1);
    raw->quad_pos = 8;
    assert(fn_dec_byte(st, 'A') == -10);
    assert(fn_dec_fin(st) == -10);

    fn_init_dec(st, 0, 1);
    raw->pad_seen = 5;
    assert(fn_dec_byte(st, 'A') == -10);

    fn_init_enc(st, 0, 1);
    raw->out_len = 1024;
    assert(fn_enc_byte(st, 'f') == -1);
    assert(fn_out_byte(st, 1024) == -1);

    free(st);
    dlclose(handle);
    printf(
        "fmx_base64 C23 ASan+UBSan PASS (cases=%d, state_size=%zuB align=%zuB)\n",
        cases, sz, al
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
    parser = argparse.ArgumentParser(description="Verify fmx_base64 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_base64_") as td:
        work = Path(td)
        diag = work / "fmx_base64.diag"
        emit_prefix = work / "fmx_base64_lib"
        so_path = work / "libfmx_base64.so"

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
                str(emitted_c),
                f"-I{args.runtime_dir}",
                "-o",
                str(so_path),
            ],
            cwd=work,
        )

        (work / "b64_diff_vectors.h").write_text(_base64_diff_header(), encoding="utf-8")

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
                str(host_c),
                "-ldl",
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        out = run([str(host_bin), str(so_path)], cwd=work)
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
