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
