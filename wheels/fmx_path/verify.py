#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_path."""

from __future__ import annotations

import argparse
import shlex
import subprocess
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_path.fmx"

HOST_C_SOURCE = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fmx_path_lib.h"

int main(void) {
    uint8_t out[128];

    // 1. Normalization of capability-scoped relative paths
    const uint8_t *p1 = (const uint8_t *)"pkg//src/./sub/../main.fmx";
    int64_t n = path_normalize(p1, strlen((const char *)p1), out, sizeof(out));
    assert(n == 16 && memcmp(out, "pkg/src/main.fmx", 16) == 0);
    assert(path_has_traversal(p1, strlen((const char *)p1)) == 0);

    const uint8_t *p2 = (const uint8_t *)"a/b/../..";
    n = path_normalize(p2, strlen((const char *)p2), out, sizeof(out));
    assert(n == 1 && out[0] == '.');
    assert(path_has_traversal(p2, strlen((const char *)p2)) == 0);

    // 2. Traversal, ambient root, NUL byte, and buffer-small rejections
    const uint8_t *esc1 = (const uint8_t *)"../etc/passwd";
    assert(path_has_traversal(esc1, strlen((const char *)esc1)) == 1);
    assert(path_normalize(esc1, strlen((const char *)esc1), out, sizeof(out)) == -3);

    const uint8_t *esc2 = (const uint8_t *)"a/../../b";
    assert(path_has_traversal(esc2, strlen((const char *)esc2)) == 1);
    assert(path_normalize(esc2, strlen((const char *)esc2), out, sizeof(out)) == -3);

    const uint8_t *abs_p = (const uint8_t *)"/etc/passwd";
    assert(path_has_traversal(abs_p, strlen((const char *)abs_p)) == 1);
    assert(path_normalize(abs_p, strlen((const char *)abs_p), out, sizeof(out)) == -2);

    const uint8_t nul_p[5] = {'a', '/', 0, 'b', 'c'};
    assert(path_has_traversal(nul_p, 5) == 1);
    assert(path_normalize(nul_p, 5, out, sizeof(out)) == -1);

    assert(path_normalize(p1, strlen((const char *)p1), out, 4) == -4);

    // 3. dirname, basename, ext
    PathSpan sp = {0};
    const uint8_t *f1 = (const uint8_t *)"dir/sub/archive.tar.gz";
    size_t f1_len = strlen((const char *)f1);
    assert(path_dirname(f1, f1_len, &sp) == 0);
    assert(sp.start == 0 && sp.len == 7 && memcmp(f1 + sp.start, "dir/sub", 7) == 0);

    assert(path_basename(f1, f1_len, &sp) == 0);
    assert(sp.len == 14 && memcmp(f1 + sp.start, "archive.tar.gz", 14) == 0);

    assert(path_ext(f1, f1_len, &sp) == 0);
    assert(sp.len == 2 && memcmp(f1 + sp.start, "gz", 2) == 0);

    // Leading dotfile has no extension
    const uint8_t *dotfile = (const uint8_t *)"home/.bashrc";
    assert(path_ext(dotfile, strlen((const char *)dotfile), &sp) == 0);
    assert(sp.len == 0);

    // NUL rejection in dirname/basename/ext
    assert(path_dirname(nul_p, 5, &sp) == -1);
    assert(path_basename(nul_p, 5, &sp) == -1);
    assert(path_ext(nul_p, 5, &sp) == -1);

    // Absolute paths are rejected by dirname (capability-scoped relative contract)
    sp.start = 123;
    sp.len = 456;
    const uint8_t *abs_dir = (const uint8_t *)"/foo";
    assert(path_dirname(abs_dir, strlen((const char *)abs_dir), &sp) == -2);
    assert(sp.start == 0 && sp.len == 0);
    const uint8_t *root_dir = (const uint8_t *)"/";
    assert(path_dirname(root_dir, strlen((const char *)root_dir), &sp) == -2);
    assert(sp.start == 0 && sp.len == 0);

    // Relative path without slash and empty input stay OK
    const uint8_t *bare = (const uint8_t *)"file.fmx";
    assert(path_dirname(bare, strlen((const char *)bare), &sp) == 0);
    assert(sp.start == 0 && sp.len == 0);
    assert(path_dirname(bare, 0, &sp) == 0);
    assert(sp.start == 0 && sp.len == 0);

    // 4. Null pointers and zero-capacity buffers fail closed
    assert(path_has_traversal(NULL, 3) == 1);
    assert(path_has_traversal(NULL, 0) == 0);
    assert(path_normalize(NULL, 3, out, sizeof(out)) == -6);
    assert(path_normalize((const uint8_t *)"a/b", 3, NULL, 0) == -4);
    assert(path_normalize((const uint8_t *)"a/b", 3, NULL, 16) == -6);
    assert(path_normalize((const uint8_t *)"a/b", 3, out, 0) == -4);
    assert(path_dirname((const uint8_t *)"a/b", 3, NULL) == -6);
    assert(path_basename((const uint8_t *)"a/b", 3, NULL) == -6);
    assert(path_ext((const uint8_t *)"a/b.c", 5, NULL) == -6);
    assert(path_dirname(NULL, 3, &sp) == -6);
    assert(path_basename(NULL, 3, &sp) == -6);
    assert(path_ext(NULL, 3, &sp) == -6);

    // 5. Deterministic traversal / NUL / absolute / slash-flood corpus
    assert(path_has_traversal((const uint8_t *)"", 0) == 0);
    assert(path_normalize((const uint8_t *)"", 0, out, sizeof(out)) == 1 && out[0] == '.');
    assert(path_normalize((const uint8_t *)".", 1, out, sizeof(out)) == 1 && out[0] == '.');
    assert(path_normalize((const uint8_t *)"a/b/../../..", 12, out, sizeof(out)) == -3);
    assert(path_normalize((const uint8_t *)"..", 2, out, sizeof(out)) == -3);
    assert(path_normalize((const uint8_t *)"./../a", 6, out, sizeof(out)) == -3);
    assert(path_normalize((const uint8_t *)"a//../b", 7, out, sizeof(out)) == 1 && out[0] == 'b');
    assert(path_normalize((const uint8_t *)"a///", 4, out, sizeof(out)) == 1 && out[0] == 'a');
    assert(path_normalize((const uint8_t *)"./././a", 7, out, sizeof(out)) == 1 && out[0] == 'a');

    // Slash-flood: 200 surplus slashes per gap collapse without affecting depth or output
    char flood[1024];
    size_t fp = 0;
    flood[fp++] = 'a';
    for (int i = 0; i < 200; i++) {
        flood[fp++] = '/';
    }
    flood[fp++] = 'b';
    for (int i = 0; i < 200; i++) {
        flood[fp++] = '/';
    }
    flood[fp++] = '.';
    for (int i = 0; i < 200; i++) {
        flood[fp++] = '/';
    }
    assert(fp < sizeof(flood));
    assert(path_has_traversal((const uint8_t *)flood, fp) == 0);
    n = path_normalize((const uint8_t *)flood, fp, out, sizeof(out));
    assert(n == 3 && memcmp(out, "a/b", 3) == 0);

    // Segment-depth limit: 64 segments OK, 65 rejected with -5
    char deep[300];
    size_t dp = 0;
    for (int i = 0; i < 64; i++) {
        if (i > 0) {
            deep[dp++] = '/';
        }
        deep[dp++] = 'a';
    }
    size_t deep64_len = dp;
    assert(path_has_traversal((const uint8_t *)deep, deep64_len) == 0);
    n = path_normalize((const uint8_t *)deep, deep64_len, out, sizeof(out));
    assert(n == 127);
    deep[dp++] = '/';
    deep[dp++] = 'b';
    assert(path_normalize((const uint8_t *)deep, dp, out, sizeof(out)) == -5);

    // NUL byte position matrix (leading, middle, trailing)
    static const uint8_t nul_front[4] = {0, 'a', '/', 'b'};
    static const uint8_t nul_mid[4] = {'a', '/', 0, 'b'};
    static const uint8_t nul_end[4] = {'a', '/', 'b', 0};
    for (size_t i = 0; i < 3; i++) {
        const uint8_t *p = i == 0 ? nul_front : (i == 1 ? nul_mid : nul_end);
        assert(path_has_traversal(p, 4) == 1);
        assert(path_normalize(p, 4, out, sizeof(out)) == -1);
        assert(path_dirname(p, 4, &sp) == -1);
        assert(path_basename(p, 4, &sp) == -1);
        assert(path_ext(p, 4, &sp) == -1);
    }

    // Slash-only rows starting with '/' stay rejected as absolute (-2)
    static const char *slash_rows[] = {"/", "//", "///", "/a", "/a/", "///a///"};
    for (size_t i = 0; i < sizeof(slash_rows) / sizeof(slash_rows[0]); i++) {
        size_t sl = strlen(slash_rows[i]);
        assert(path_has_traversal((const uint8_t *)slash_rows[i], sl) == 1);
        assert(path_normalize((const uint8_t *)slash_rows[i], sl, out, sizeof(out)) == -2);
    }

    // 6. Exact-fit output, sentinel preservation & idempotent normalization
    memset(out, 0xA5, sizeof(out));
    n = path_normalize((const uint8_t *)"pkg//src/./sub/../main.fmx", 26, out, 16);
    assert(n == 16 && memcmp(out, "pkg/src/main.fmx", 16) == 0 && out[16] == 0xA5);
    memcpy(out, "\xCC\xCC\xCC\xCC", 4);
    assert(path_normalize((const uint8_t *)"pkg//src/./sub/../main.fmx", 26, out, 15) == -4);
    assert(out[0] == 0xCC);  // rejected before writing

    // dirname/basename/ext on trailing slashes & dotted directories
    const uint8_t *tr = (const uint8_t *)"dir.v2/sub/";
    size_t tr_len = strlen((const char *)tr);
    assert(path_dirname(tr, tr_len, &sp) == 0);
    assert(sp.start == 0 && sp.len == 6 && memcmp(tr, "dir.v2", 6) == 0);
    assert(path_basename(tr, tr_len, &sp) == 0);
    assert(sp.start == 7 && sp.len == 3 && memcmp(tr + sp.start, "sub", 3) == 0);
    assert(path_ext(tr, tr_len, &sp) == 0 && sp.len == 0);
    const uint8_t *dotdir = (const uint8_t *)"dir.v2/file.txt";
    assert(path_ext(dotdir, strlen((const char *)dotdir), &sp) == 0);
    assert(sp.len == 3 && memcmp(dotdir + sp.start, "txt", 3) == 0);
    const uint8_t *twoext = (const uint8_t *)"a.b.c";
    assert(path_ext(twoext, 5, &sp) == 0);
    assert(sp.len == 1 && memcmp(twoext + sp.start, "c", 1) == 0);
    const uint8_t *traildot = (const uint8_t *)"a.";
    assert(path_ext(traildot, 2, &sp) == 0 && sp.len == 0);
    assert(path_basename((const uint8_t *)"a/b///", 6, &sp) == 0);
    assert(sp.start == 2 && sp.len == 1 && ((const uint8_t *)"a/b///")[sp.start] == 'b');

    // Deterministic PRNG segment corpus: every accepted normalize is traversal-free & idempotent
    static const char *tokens[] = {"a", "bb", ".", "..", "", "/", "///", "z9"};
    uint64_t lcg = 0xD1B54A32D192ED03ULL;
    for (int round = 0; round < 128; round++) {
        char raw[512];
        size_t rp = 0;
        lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
        int ntok = (int)((lcg >> 33) % 12ULL) + 1;
        raw[rp++] = 'p';
        for (int t = 0; t < ntok; t++) {
            lcg = lcg * 6364136223846793005ULL + 1442695040888963407ULL;
            const char *tok = tokens[(lcg >> 32) % (sizeof(tokens) / sizeof(tokens[0]))];
            raw[rp++] = '/';
            size_t tl = strlen(tok);
            memcpy(raw + rp, tok, tl);
            rp += tl;
        }
        assert(rp < sizeof(raw));
        if (path_has_traversal((const uint8_t *)raw, rp) != 0) {
            uint8_t sink[256];
            assert(path_normalize((const uint8_t *)raw, rp, sink, sizeof(sink)) == -3);
            continue;
        }
        uint8_t dst1[256];
        uint8_t dst2[256];
        int64_t r1 = path_normalize((const uint8_t *)raw, rp, dst1, sizeof(dst1));
        if (r1 < 0) {
            assert(r1 == -3 || r1 == -4 || r1 == -5);
            continue;
        }
        assert(path_has_traversal(dst1, (size_t)r1) == 0);
        int64_t r2 = path_normalize(dst1, (size_t)r1, dst2, sizeof(dst2));
        assert(r2 == r1 && memcmp(dst1, dst2, (size_t)r1) == 0);
    }

    printf("[fmx_path] PASS: normalize + dirname/basename/ext + traversal/NUL/absolute");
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
    parser = argparse.ArgumentParser(description="Verify fmx_path wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    with tempfile.TemporaryDirectory(prefix="fmx_path_") as td:
        work = Path(td)
        diag = work / "fmx_path.diag"
        emit_prefix = work / "fmx_path_lib"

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
