#!/usr/bin/env python3
"""End-to-end adversarial verification for pure-Fermix strict RFC 3629 UTF-8 decoder."""

from __future__ import annotations

import argparse
import random
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_utf8.fmx"


def _c_u8_array(name: str, data: list[int] | bytes) -> str:
    body = ", ".join(f"0x{b:02X}" for b in data) if data else "0"
    return f"static const uint8_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u32_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint32_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_u16_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"{v}U" for v in data) if data else "0U"
    return f"static const uint16_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _c_i64_array(name: str, data: list[int]) -> str:
    body = ", ".join(f"INT64_C({v})" for v in data) if data else "0"
    return f"static const int64_t {name}[{max(len(data), 1)}] = {{{body}}};\n"


def _utf8_corpus_header() -> str:
    rng = random.Random(0x182)
    valid_cases: list[tuple[bytes, list[int]]] = []

    boundaries = [0x00, 0x7F, 0x80, 0x7FF, 0x800, 0xD7FF, 0xE000, 0xFFFF, 0x10000, 0x10FFFF]
    for cp in boundaries:
        valid_cases.append((chr(cp).encode("utf-8"), [cp]))
    for start in range(0, 128, 16):
        cps = list(range(start, start + 16))
        valid_cases.append(("".join(chr(c) for c in cps).encode("utf-8"), cps))

    def rand_scalar() -> int:
        while True:
            cp = rng.randrange(0, 0x110000)
            if not 0xD800 <= cp <= 0xDFFF:
                return cp

    for _ in range(12):
        cps = [rand_scalar() for _ in range(rng.randrange(2, 17))]
        valid_cases.append(("".join(chr(c) for c in cps).encode("utf-8"), cps))

    bad_cases: list[tuple[bytes, int]] = []
    for lead in (0xC0, 0xC1):
        for second in (0x80, 0x9F, 0xBF):
            bad_cases.append((bytes([lead, second]), -2))
    for second in (0x80, 0x8F, 0x90, 0x9F):
        bad_cases.append((bytes([0xE0, second, 0x80]), -5))
    for second in range(0x80, 0x90):
        bad_cases.append((bytes([0xF0, second, 0x80, 0x80]), -5))
    for second in (0xA0, 0xA7, 0xAD, 0xB0, 0xBF):
        bad_cases.append((bytes([0xED, second, 0x80]), -6))
    bad_cases.append((bytes([0xED, 0xA0, 0x80, 0xED, 0xB0, 0x80]), -6))
    for second in (0x90, 0x9F, 0xA0, 0xBF):
        bad_cases.append((bytes([0xF4, second, 0x80, 0x80]), -7))
    bad_cases.append((bytes([0xF4, 0xBF, 0xBF, 0xBF]), -7))
    for lead in range(0xF5, 0x100):
        bad_cases.append((bytes([lead]), -3))
    for seq in (b"\xC2\x80", b"\xE2\x82\xAC", b"\xF0\x9F\x9A\x80"):
        for cut in range(1, len(seq)):
            bad_cases.append((seq[:cut], -8))
    for lead in (0xC2, 0xDF, 0xE0, 0xEF, 0xF0, 0xF4):
        bad_cases.append((bytes([lead]), -8))
    bad_cases.append((bytes([0x80]), -1))
    bad_cases.append((bytes([0xBF]), -1))
    bad_cases.append((bytes([0xC2, 0x20]), -4))
    bad_cases.append((bytes([0xE2, 0x82, 0x20]), -4))
    bad_cases.append((bytes([0xF0, 0x9F, 0x9A, 0x20]), -4))

    vbytes: list[int] = []
    vboff: list[int] = []
    vblen: list[int] = []
    vcps: list[int] = []
    vcoff: list[int] = []
    vclen: list[int] = []
    for raw, cps in valid_cases:
        vboff.append(len(vbytes))
        vblen.append(len(raw))
        vbytes.extend(raw)
        vcoff.append(len(vcps))
        vclen.append(len(cps))
        vcps.extend(cps)

    bbytes: list[int] = []
    bboff: list[int] = []
    bblen: list[int] = []
    bexpect: list[int] = []
    for raw, code in bad_cases:
        bboff.append(len(bbytes))
        bblen.append(len(raw))
        bbytes.extend(raw)
        bexpect.append(code)

    header = [
        "#pragma once\n",
        f"#define UTF8_VALID_CASE_COUNT {len(valid_cases)}\n",
        f"#define UTF8_BAD_CASE_COUNT {len(bad_cases)}\n",
        _c_u8_array("utf8_valid_bytes", vbytes),
        _c_u32_array("utf8_valid_boff", vboff),
        _c_u16_array("utf8_valid_blen", vblen),
        _c_i64_array("utf8_valid_cps", vcps),
        _c_u32_array("utf8_valid_coff", vcoff),
        _c_u16_array("utf8_valid_clen", vclen),
        _c_u8_array("utf8_bad_bytes", bbytes),
        _c_u32_array("utf8_bad_boff", bboff),
        _c_u16_array("utf8_bad_blen", bblen),
        _c_i64_array("utf8_bad_expect", bexpect),
    ]
    return "".join(header)

HOST_C_SOURCE = r"""
#include <assert.h>
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "utf8_corpus.h"

typedef uint64_t (*fn_u64_t)(void);
typedef void (*fn_state_t)(void *);
typedef int64_t (*fn_feed_t)(void *, int64_t);
typedef int64_t (*fn_query_t)(void *);

typedef struct RawUtf8Decoder {
    int64_t expected_cont;
    int64_t codepoint;
    int64_t min_cp;
    int64_t last_cp;
    int64_t cp_count;
    int64_t bytes_seen;
    int64_t err_code;
    int64_t err_pos;
} RawUtf8Decoder;

static void *must_sym(void *handle, const char *name) {
    void *sym = dlsym(handle, name);
    if (sym == nullptr) {
        fprintf(stderr, "dlsym(%s) failed: %s\n", name, dlerror());
        exit(1);
    }
    return sym;
}

static int64_t decode_all(
    void *dec,
    fn_state_t fn_reset,
    fn_feed_t fn_feed,
    fn_query_t fn_finish,
    fn_query_t fn_last_cp,
    const uint8_t *bytes,
    size_t n,
    int64_t *out_cps,
    size_t max_cps,
    size_t *out_count
) {
    fn_reset(dec);
    size_t cnt = 0;
    for (size_t i = 0; i < n; i++) {
        int64_t rc = fn_feed(dec, (int64_t)bytes[i]);
        if (rc < 0) {
            *out_count = cnt;
            return rc;
        }
        if (rc == 1) {
            if (out_cps != nullptr && cnt < max_cps) {
                out_cps[cnt] = fn_last_cp(dec);
            }
            cnt++;
        }
    }
    int64_t fin = fn_finish(dec);
    *out_count = cnt;
    return fin;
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
    fn_state_t fn_init = nullptr;
    fn_state_t fn_reset = nullptr;
    fn_feed_t fn_feed = nullptr;
    fn_query_t fn_finish = nullptr;
    fn_query_t fn_last_cp = nullptr;
    fn_query_t fn_cp_count = nullptr;
    fn_query_t fn_bytes = nullptr;
    fn_query_t fn_err_pos = nullptr;

    void *s_size = must_sym(handle, "utf8_state_size");
    void *s_align = must_sym(handle, "utf8_state_align");
    void *s_init = must_sym(handle, "utf8_init");
    void *s_reset = must_sym(handle, "utf8_reset");
    void *s_feed = must_sym(handle, "utf8_feed_byte");
    void *s_fin = must_sym(handle, "utf8_finish");
    void *s_cp = must_sym(handle, "utf8_last_codepoint");
    void *s_cnt = must_sym(handle, "utf8_codepoint_count");
    void *s_bytes = must_sym(handle, "utf8_bytes_processed");
    void *s_epos = must_sym(handle, "utf8_error_pos");

    memcpy(&fn_size, &s_size, sizeof(fn_size));
    memcpy(&fn_align, &s_align, sizeof(fn_align));
    memcpy(&fn_init, &s_init, sizeof(fn_init));
    memcpy(&fn_reset, &s_reset, sizeof(fn_reset));
    memcpy(&fn_feed, &s_feed, sizeof(fn_feed));
    memcpy(&fn_finish, &s_fin, sizeof(fn_finish));
    memcpy(&fn_last_cp, &s_cp, sizeof(fn_last_cp));
    memcpy(&fn_cp_count, &s_cnt, sizeof(fn_cp_count));
    memcpy(&fn_bytes, &s_bytes, sizeof(fn_bytes));
    memcpy(&fn_err_pos, &s_epos, sizeof(fn_err_pos));

    size_t sz = (size_t)fn_size();
    size_t al = (size_t)fn_align();
    if (al < 8) {
        al = 8;
    }
    size_t alloc_sz = ((sz + al - 1) / al) * al;
    void *dec = aligned_alloc(al, alloc_sz);
    assert(dec != nullptr);
    fn_init(dec);

    int64_t cps[32];
    size_t cnt = 0;
    int cases = 0;

    // 1. Valid RFC 3629 boundary codepoints:
    // U+0000, U+007F, U+0080, U+07FF, U+0800, U+D7FF, U+E000, U+FFFF, U+10000, U+10FFFF
    const uint8_t valid_bounds[] = {
        0x00,
        0x7F,
        0xC2, 0x80,
        0xDF, 0xBF,
        0xE0, 0xA0, 0x80,
        0xED, 0x9F, 0xBF,
        0xEE, 0x80, 0x80,
        0xEF, 0xBF, 0xBF,
        0xF0, 0x90, 0x80, 0x80,
        0xF4, 0x8F, 0xBF, 0xBF,
    };
    const int64_t expected_bounds[] = {
        0x0000, 0x007F, 0x0080, 0x07FF, 0x0800, 0xD7FF, 0xE000, 0xFFFF, 0x10000, 0x10FFFF
    };
    assert(decode_all(dec, fn_reset, fn_feed, fn_finish, fn_last_cp,
                      valid_bounds, sizeof(valid_bounds), cps, 32, &cnt) == 0);
    assert(cnt == 10);
    assert(fn_cp_count(dec) == 10);
    assert(fn_bytes(dec) == (int64_t)sizeof(valid_bounds));
    for (size_t i = 0; i < 10; i++) {
        assert(cps[i] == expected_bounds[i]);
    }
    cases += 10;

    // 2. Multilingual string: ASCII + CJK ("中文") + Emoji (U+1F680 🚀)
    const uint8_t multi[] = {
        'O', 'K',
        0xE4, 0xB8, 0xAD,       // U+4E2D '中'
        0xE6, 0x96, 0x87,       // U+6587 '文'
        0xF0, 0x9F, 0x9A, 0x80, // U+1F680 '🚀'
    };
    assert(decode_all(dec, fn_reset, fn_feed, fn_finish, fn_last_cp,
                      multi, sizeof(multi), cps, 32, &cnt) == 0);
    assert(cnt == 5);
    assert(cps[0] == 'O' && cps[1] == 'K' && cps[2] == 0x4E2D);
    assert(cps[3] == 0x6587 && cps[4] == 0x1F680);
    cases++;

#define CHECK_BAD(arr, code) \
    assert(decode_all(dec, fn_reset, fn_feed, fn_finish, fn_last_cp, \
                      (arr), sizeof(arr), nullptr, 0, &cnt) == (code))

    // 3. Adversarial overlong encodings
    const uint8_t ol_2a[] = {0xC0, 0x80};             // overlong NUL
    const uint8_t ol_2b[] = {0xC0, 0xAF};             // overlong '/'
    const uint8_t ol_2c[] = {0xC1, 0xBF};             // overlong U+007F
    const uint8_t ol_3a[] = {0xE0, 0x80, 0x80};       // overlong 3-byte NUL
    const uint8_t ol_3b[] = {0xE0, 0x9F, 0xBF};       // overlong U+07FF
    const uint8_t ol_4a[] = {0xF0, 0x80, 0x80, 0x80}; // overlong 4-byte NUL
    const uint8_t ol_4b[] = {0xF0, 0x8F, 0xBF, 0xBF}; // overlong U+FFFF
    CHECK_BAD(ol_2a, -2);
    CHECK_BAD(ol_2b, -2);
    CHECK_BAD(ol_2c, -2);
    CHECK_BAD(ol_3a, -5);
    assert(fn_err_pos(dec) == 1);
    CHECK_BAD(ol_3b, -5);
    CHECK_BAD(ol_4a, -5);
    CHECK_BAD(ol_4b, -5);
    cases += 7;

    // 4. Adversarial UTF-16 surrogates (U+D800..U+DFFF) & CESU-8 surrogate pair
    const uint8_t sur_lo[] = {0xED, 0xA0, 0x80};      // U+D800
    const uint8_t sur_mid[] = {0xED, 0xAD, 0xBF};     // U+DB7F
    const uint8_t sur_hi[] = {0xED, 0xBF, 0xBF};      // U+DFFF
    const uint8_t cesu8[] = {0xED, 0xA0, 0x80, 0xED, 0xB0, 0x80};
    CHECK_BAD(sur_lo, -6);
    CHECK_BAD(sur_mid, -6);
    CHECK_BAD(sur_hi, -6);
    CHECK_BAD(cesu8, -6);
    cases += 4;

    // 5. Adversarial > U+10FFFF & invalid lead bytes 0xF5..0xFF
    const uint8_t oor_1[] = {0xF4, 0x90, 0x80, 0x80}; // U+110000
    const uint8_t oor_2[] = {0xF4, 0xBF, 0xBF, 0xBF};
    const uint8_t bad_f5[] = {0xF5, 0x80, 0x80, 0x80};
    const uint8_t bad_fe[] = {0xFE};
    const uint8_t bad_ff[] = {0xFF};
    CHECK_BAD(oor_1, -7);
    CHECK_BAD(oor_2, -7);
    CHECK_BAD(bad_f5, -3);
    CHECK_BAD(bad_fe, -3);
    CHECK_BAD(bad_ff, -3);
    cases += 5;

    // 6. Adversarial truncated multibyte sequences
    const uint8_t tr_2[] = {0xC2};
    const uint8_t tr_3a[] = {0xE2};
    const uint8_t tr_3b[] = {0xE2, 0x82};
    const uint8_t tr_4a[] = {0xF0};
    const uint8_t tr_4b[] = {0xF0, 0x9F};
    const uint8_t tr_4c[] = {0xF0, 0x9F, 0x9A};
    CHECK_BAD(tr_2, -8);
    CHECK_BAD(tr_3a, -8);
    CHECK_BAD(tr_3b, -8);
    CHECK_BAD(tr_4a, -8);
    CHECK_BAD(tr_4b, -8);
    CHECK_BAD(tr_4c, -8);
    cases += 6;

    // 7. Unexpected continuation bytes & interrupted multibyte sequences & out-of-range byte args
    const uint8_t lone_cont[] = {0x80};
    const uint8_t mid_cont[] = {'A', 0xBF};
    const uint8_t broken_seq[] = {0xE2, 0x20, 0xAC};
    CHECK_BAD(lone_cont, -1);
    CHECK_BAD(mid_cont, -1);
    assert(fn_err_pos(dec) == 1);
    CHECK_BAD(broken_seq, -4);
    fn_reset(dec);
    assert(fn_feed(dec, -1) == -9);
    fn_reset(dec);
    assert(fn_feed(dec, 256) == -9);
    cases += 5;

    // 8. Deterministic RFC 3629 differential & malformed corpus
    for (int ci = 0; ci < UTF8_VALID_CASE_COUNT; ci++) {
        const uint8_t *bytes = utf8_valid_bytes + utf8_valid_boff[ci];
        size_t blen = (size_t)utf8_valid_blen[ci];
        assert(decode_all(dec, fn_reset, fn_feed, fn_finish, fn_last_cp,
                          bytes, blen, cps, 32, &cnt) == 0);
        assert(cnt == (size_t)utf8_valid_clen[ci]);
        assert(fn_cp_count(dec) == (int64_t)utf8_valid_clen[ci]);
        assert(fn_bytes(dec) == (int64_t)blen);
        for (size_t k = 0; k < cnt; k++) {
            assert(cps[k] == utf8_valid_cps[utf8_valid_coff[ci] + (uint32_t)k]);
        }
        cases++;
    }
    for (int ci = 0; ci < UTF8_BAD_CASE_COUNT; ci++) {
        const uint8_t *bytes = utf8_bad_bytes + utf8_bad_boff[ci];
        size_t blen = (size_t)utf8_bad_blen[ci];
        int64_t rc = decode_all(dec, fn_reset, fn_feed, fn_finish, fn_last_cp,
                                bytes, blen, nullptr, 0, &cnt);
        assert(rc == utf8_bad_expect[ci]);
        cases++;
    }

    // 9. NULL pointers and corrupted struct state fail closed under ASan/UBSan
    fn_init(NULL);
    fn_reset(NULL);
    assert(fn_feed(NULL, 'A') == -10);
    assert(fn_finish(NULL) == -10);
    assert(fn_last_cp(NULL) == -10);
    assert(fn_cp_count(NULL) == -10);
    assert(fn_bytes(NULL) == -10);
    assert(fn_err_pos(NULL) == -10);

    assert(sizeof(RawUtf8Decoder) == sz);
    RawUtf8Decoder *raw = (RawUtf8Decoder *)dec;

    fn_reset(dec);
    raw->expected_cont = 9;
    assert(fn_feed(dec, 'A') == -10);
    assert(fn_finish(dec) == -10);
    assert(fn_last_cp(dec) == -10);
    assert(fn_cp_count(dec) == -10);
    assert(fn_bytes(dec) == -10);
    assert(fn_err_pos(dec) == -10);

    fn_reset(dec);
    raw->min_cp = 999;
    assert(fn_feed(dec, 'A') == -10);

    fn_reset(dec);
    raw->codepoint = -1;
    assert(fn_feed(dec, 'A') == -10);

    fn_reset(dec);
    raw->bytes_seen = INT64_MAX;
    assert(fn_feed(dec, 'A') == -10);

    fn_reset(dec);
    raw->err_code = 5;
    assert(fn_feed(dec, 'A') == -10);

    fn_reset(dec);
    raw->err_pos = -5;
    assert(fn_err_pos(dec) == -10);

    fn_reset(dec);
    raw->last_cp = 0x110000;
    assert(fn_last_cp(dec) == -10);

    free(dec);
    dlclose(handle);
    printf("fmx_utf8 C23 ASan+UBSan PASS (cases=%d, state_size=%zuB align=%zuB)\n", cases, sz, al);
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
    parser = argparse.ArgumentParser(description="Verify fmx_utf8 wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_utf8_") as td:
        work = Path(td)
        diag = work / "fmx_utf8.diag"
        emit_prefix = work / "fmx_utf8_lib"
        so_path = work / "libfmx_utf8.so"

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

        (work / "utf8_corpus.h").write_text(_utf8_corpus_header(), encoding="utf-8")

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
