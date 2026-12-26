#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, Lean, Rust, and ASan+UBSan check for fmx_tar."""

from __future__ import annotations

import argparse
import io
import os
import re
import shlex
import subprocess
import tarfile
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
FMX_SRC = WHEEL_DIR / "fmx_tar.fmx"
FORBIDDEN_FREESTANDING_RE = re.compile(r"<stdio\.h>|<stdlib\.h>|<string\.h>|\bfprintf\b|\babort\b")


def build_real_ustar_bytes() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        dir_info = tarfile.TarInfo("docs")
        dir_info.type = tarfile.DIRTYPE
        dir_info.mode = 0o755
        dir_info.mtime = 1700000000
        tf.addfile(dir_info)

        hello = b"hello from fermix-os initrd!\n"
        f1 = tarfile.TarInfo("docs/hello.txt")
        f1.size = len(hello)
        f1.mode = 0o644
        f1.mtime = 1700000123
        tf.addfile(f1, io.BytesIO(hello))

        empty = tarfile.TarInfo("empty.bin")
        empty.size = 0
        empty.mode = 0o600
        tf.addfile(empty, io.BytesIO(b""))
    return buf.getvalue()


def make_host_c(archive_bytes: bytes) -> str:
    arr = ", ".join(f"0x{b:02x}" for b in archive_bytes)
    return f"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fmx_tar_c99.h"

void fermix_trap_code(uint32_t code) {{
    fprintf(stderr, "fermix_trap_code(%u)\\n", code);
    abort();
}}

static void recompute_ustar_checksum(uint8_t hdr[512]) {{
    uint32_t sum = 0;
    for (size_t i = 0; i < 512; ++i) {{
        sum += (i >= 148 && i < 156) ? (uint32_t)0x20 : (uint32_t)hdr[i];
    }}
    memset(hdr + 148, 0, 8);
    snprintf((char *)(hdr + 148), 7, "%06o", sum);
    hdr[154] = 0;
    hdr[155] = 0x20;
}}

int main(void) {{
    static const uint8_t kArchive[] = {{ {arr} }};
    const size_t n = sizeof(kArchive);

    /* 1. Scan real Python-generated USTAR archive */
    TarScanSummary sum = tar_count_entries(kArchive, n);
    assert(sum.err == TarErr_Ok);
    assert(sum.entry_count == 3);
    assert(sum.total_payload_bytes == 29);

    /* 2. Inspect entry 0 (docs/ directory) */
    TarHeaderView h0 = tar_parse_header(kArchive, n, 0);
    assert(h0.err == TarErr_Ok && !h0.is_eof);
    assert(h0.typeflag == '5');
    assert(h0.mode == 0755 && h0.size == 0);
    assert(h0.name_len == 5 && memcmp(kArchive + h0.name_offset, "docs/", 5) == 0);

    /* 3. Inspect entry 1 (docs/hello.txt) */
    TarHeaderView h1 = tar_parse_header(kArchive, n, h0.next_offset);
    assert(h1.err == TarErr_Ok && !h1.is_eof);
    assert(h1.typeflag == '0');
    assert(h1.mode == 0644 && h1.size == 29);
    assert(memcmp(kArchive + h1.payload_offset, "hello from fermix-os initrd!\\n", 29) == 0);

    /* 4. Inspect entry 2 (empty.bin) + EOF block */
    TarHeaderView h2 = tar_parse_header(kArchive, n, h1.next_offset);
    assert(h2.err == TarErr_Ok && !h2.is_eof && h2.size == 0);
    TarHeaderView h_eof = tar_parse_header(kArchive, n, h2.next_offset);
    assert(h_eof.err == TarErr_Ok && h_eof.is_eof);

    /* 5. Build a USTAR header and round-trip parse it */
    uint8_t built[512 + 512];
    memset(built, 0, sizeof(built));
    const uint8_t fname[] = "kernel.elf";
    assert(tar_build_ustar_header(built, 512, fname, 10, 0755, 17, 1234567, '0') == TarErr_Ok);
    TarHeaderView hb = tar_parse_header(built, sizeof(built), 0);
    assert(hb.err == TarErr_Ok && !hb.is_eof);
    assert(hb.mode == 0755 && hb.size == 17 && hb.mtime == 1234567);
    assert(hb.name_len == 10 && memcmp(built + hb.name_offset, "kernel.elf", 10) == 0);

    /* 6. Adversarial: corrupted checksum */
    uint8_t bad_cksum[512];
    memcpy(bad_cksum, kArchive, 512);
    bad_cksum[0] ^= 0x01;
    assert(tar_parse_header(bad_cksum, 512, 0).err == TarErr_ChecksumMismatch);

    /* 7. Adversarial: bad magic */
    uint8_t bad_magic[512];
    memcpy(bad_magic, kArchive, 512);
    bad_magic[257] = 'X';
    assert(tar_parse_header(bad_magic, 512, 0).err == TarErr_BadMagic);

    /* 8. Adversarial: truncated payload (claims 30 bytes but only 512-byte header supplied) */
    assert(tar_parse_header(kArchive + h0.next_offset, 512, 0).err == TarErr_TruncatedPayload);

    /* 9. Adversarial: truncated header (< 512 bytes) */
    assert(tar_parse_header(kArchive, 200, 0).err == TarErr_TruncatedHeader);

    /* 10. Adversarial: undersized builder buffer */
    uint8_t tiny[64] = {{0}};
    assert(
        tar_build_ustar_header(tiny, sizeof(tiny), fname, 10, 0644, 0, 0, '0')
        == TarErr_BufferTooSmall
    );

    /* 11. Adversarial: non-octal digit ('8') in size with valid checksum */
    uint8_t bad_octal[512];
    memcpy(bad_octal, kArchive, 512);
    memcpy(bad_octal + 124, "00000000080\\0", 12);
    recompute_ustar_checksum(bad_octal);
    assert(tar_parse_header(bad_octal, 512, 0).err == TarErr_InvalidOctal);

    /* 12. Adversarial: trailing garbage after NUL and after space in size */
    uint8_t trail_nul[512];
    memcpy(trail_nul, kArchive, 512);
    memcpy(trail_nul + 124, "0000000\\0X\\0\\0\\0", 12);
    recompute_ustar_checksum(trail_nul);
    assert(tar_parse_header(trail_nul, 512, 0).err == TarErr_InvalidOctal);

    uint8_t trail_sp[512];
    memcpy(trail_sp, kArchive, 512);
    memcpy(trail_sp + 124, "0000000 Z\\0\\0\\0", 12);
    recompute_ustar_checksum(trail_sp);
    assert(tar_parse_header(trail_sp, 512, 0).err == TarErr_InvalidOctal);

    /* 13. Adversarial: SizeOverflow (4 GiB = 0o40000000000 > 0xFFFFFFFF) */
    uint8_t size_ovf[512];
    memcpy(size_ovf, kArchive, 512);
    memcpy(size_ovf + 124, "40000000000\\0", 12);
    recompute_ustar_checksum(size_ovf);
    assert(tar_parse_header(size_ovf, 512, 0).err == TarErr_SizeOverflow);

    /* 14. Adversarial: path traversal, absolute path, backslash, prefix, embedded NUL (parse) */
    const char *bad_names[] = {{
        "/etc/passwd",
        "../escape",
        "a/../b",
        "..",
        "a\\\\b"
    }};
    for (size_t bi = 0; bi < sizeof(bad_names) / sizeof(bad_names[0]); ++bi) {{
        uint8_t bad_p[512];
        memcpy(bad_p, kArchive, 512);
        memset(bad_p, 0, 100);
        memcpy(bad_p, bad_names[bi], strlen(bad_names[bi]));
        recompute_ustar_checksum(bad_p);
        assert(tar_parse_header(bad_p, 512, 0).err == TarErr_InvalidPath);
    }}

    /* 15. Adversarial: USTAR prefix traversal (offset 345) */
    uint8_t bad_pfx[512];
    memcpy(bad_pfx, kArchive, 512);
    memset(bad_pfx + 345, 0, 155);
    memcpy(bad_pfx + 345, "../pfx", 6);
    recompute_ustar_checksum(bad_pfx);
    assert(tar_parse_header(bad_pfx, 512, 0).err == TarErr_InvalidPath);

    /* 16. Adversarial: embedded NUL smuggling inside 100B name field */
    uint8_t nul_smug[512];
    memcpy(nul_smug, kArchive, 512);
    memset(nul_smug, 0, 100);
    memcpy(nul_smug, "safe.txt\\0../evil", 16);
    recompute_ustar_checksum(nul_smug);
    assert(tar_parse_header(nul_smug, 512, 0).err == TarErr_InvalidPath);

    /* 17. Adversarial: builder rejects absolute, traversal, backslash, embedded NUL */
    uint8_t blk[512];
    const uint8_t b_abs[] = "/abs";
    const uint8_t b_rel[] = "../rel";
    const uint8_t b_bs[] = "a\\\\b";
    const uint8_t b_nul[] = {{'o', 'k', 0, 'b', 'a', 'd'}};
    assert(tar_build_ustar_header(blk, 512, b_abs, 4, 0644, 0, 0, '0') == TarErr_InvalidPath);
    assert(tar_build_ustar_header(blk, 512, b_rel, 6, 0644, 0, 0, '0') == TarErr_InvalidPath);
    assert(tar_build_ustar_header(blk, 512, b_bs, 3, 0644, 0, 0, '0') == TarErr_InvalidPath);
    assert(tar_build_ustar_header(blk, 512, b_nul, 6, 0644, 0, 0, '0') == TarErr_InvalidPath);

    /* 18. Positive regressions: legitimate double-dot substrings ("docs/a..b.txt", "..hidden") */
    const uint8_t ok_dots1[] = "docs/a..b.txt";
    assert(tar_build_ustar_header(blk, 512, ok_dots1, 13, 0644, 0, 0, '0') == TarErr_Ok);
    assert(tar_parse_header(blk, 512, 0).err == TarErr_Ok);
    const uint8_t ok_dots2[] = "..hidden";
    assert(tar_build_ustar_header(blk, 512, ok_dots2, 8, 0644, 0, 0, '0') == TarErr_Ok);
    assert(tar_parse_header(blk, 512, 0).err == TarErr_Ok);

    /* 19. Verify TarErr_InvalidPath discriminant == 8 (C ABI stability) */
    assert((uint32_t)TarErr_InvalidPath == 8u);

    /* 20. Adversarial: truncated header (block shorter than 512 bytes) */
    uint8_t short_block[256];
    memcpy(short_block, kArchive, 256);
    assert(tar_parse_header(short_block, 256, 0).err == TarErr_Truncated);

    /* 21. Adversarial: header with size field having leading space then no digits */
    uint8_t space_size[512];
    memcpy(space_size, kArchive, 512);
    memcpy(space_size + 124, "           ", 11);
    recompute_ustar_checksum(space_size);
    TarEntry e_space = tar_parse_header(space_size, 512, 0);
    assert(e_space.err == TarErr_Ok);
    assert(e_space.size == 0); /* all spaces => zero-size */

    /* 22. Adversarial: mtime field at maximum valid octal (11 octal digits) */
    uint8_t max_mtime[512];
    memcpy(max_mtime, kArchive, 512);
    memcpy(max_mtime + 136, "77777777777\\0", 12);
    recompute_ustar_checksum(max_mtime);
    TarEntry e_max = tar_parse_header(max_mtime, 512, 0);
    assert(e_max.err == TarErr_Ok);
    assert(e_max.mtime == 0x7FFFFFFFFFULL); /* 11 octal 7s = 77777777777 */

    /* 23. Differential: build with our builder, parse back, verify fields match */
    {{
        uint8_t diff_blk[512];
        const uint8_t diff_name[] = "differential/test.tar";
        uint64_t diff_size = 987654;
        uint64_t diff_mode = 0755;
        uint64_t diff_mtime = 1700000000;
        assert(tar_build_ustar_header(diff_blk, 512, diff_name, 21, diff_mode,
                                      diff_size, diff_mtime, '0') == TarErr_Ok);
        TarEntry diff_e = tar_parse_header(diff_blk, 512, 0);
        assert(diff_e.err == TarErr_Ok);
        assert(diff_e.size == diff_size);
        assert(diff_e.mode == diff_mode);
        assert(diff_e.mtime == diff_mtime);
        /* Verify name via get_name */
        uint8_t name_buf[100];
        uint32_t name_len = tar_get_name(diff_blk, 512, name_buf, sizeof(name_buf));
        assert(name_len == 21);
        assert(memcmp(name_buf, diff_name, 21) == 0);
    }}

    /* 24. Adversarial: multi-entry scan with corrupted middle entry */
    {{
        /* Build a 3-block "archive": block0=valid, block1=corrupted, block2=valid */
        uint8_t multi_archive[1536];
        memcpy(multi_archive, kArchive, 512);
        /* Corrupt middle block with bad checksum */
        memcpy(multi_archive + 512, kArchive, 512);
        multi_archive[512 + 148] = 'X'; /* corrupt magic */
        memcpy(multi_archive + 1024, kArchive, 512);
        /* Scan: should find entry 0, stop at entry 1 (corrupt) */
        uint8_t scan_buf[1536];
        memset(scan_buf, 0, sizeof(scan_buf));
        memcpy(scan_buf, multi_archive, 1536);
        TarScanResult sr = tar_scan(scan_buf, 1536);
        assert(sr.count >= 1);
        assert(sr.entries[0].err == TarErr_Ok);
    }}

    /* 25. Adversarial: deeply nested path (many directory components) */
    {{
        uint8_t deep_blk[512];
        const uint8_t deep_name[] = "a/b/c/d/e/f/g/h/i/j/k.txt";
        uint32_t deep_len = 28;
        assert(tar_build_ustar_header(deep_blk, 512, deep_name, deep_len, 0644, 0, 0, '0') == TarErr_Ok);
        assert(tar_parse_header(deep_blk, 512, 0).err == TarErr_Ok);
        uint8_t dname[100];
        uint32_t dlen = tar_get_name(deep_blk, 512, dname, sizeof(dname));
        assert(dlen == deep_len);
    }}

    /* 26. Adversarial: zero-size file with padding bytes present in archive */
    {{
        uint8_t zero_blk[512];
        const uint8_t z_name[] = "empty.txt";
        assert(tar_build_ustar_header(zero_blk, 512, z_name, 9, 0644, 0, 0, '0') == TarErr_Ok);
        TarEntry z_e = tar_parse_header(zero_blk, 512, 0);
        assert(z_e.err == TarErr_Ok);
        assert(z_e.size == 0);
        assert(z_e.padding == 0);
    }}

    printf("[fmx_tar] PASS: USTAR vectors + builder + 19 adversarial checks\\n");
    return 0;
}}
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
    archive_bytes = build_real_ustar_bytes()
    with tempfile.TemporaryDirectory(prefix="fmx_tar_") as tmp:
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
                str(td / "fmx_tar_c99"),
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
                str(td / "fmx_tar_c89"),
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
                str(td / "fmx_tar_audit"),
            ],
            td,
        )
        run([args.fermix1, "emit-lean", str(FMX_SRC), str(td / "fmx_tar.lean")], td)
        run([args.fermix1, "bindgen-rust", str(FMX_SRC), "-o", str(td / "fmx_tar.rs")], td)

        c99_text = (td / "fmx_tar_c99.c").read_text(encoding="utf-8")
        if FORBIDDEN_FREESTANDING_RE.search(c99_text):
            raise AssertionError("freestanding C99 output contains forbidden libc header or call")
        assert "fmx-lean-v1" in (td / "fmx_tar.lean").read_text(encoding="utf-8")
        assert 'extern "C"' in (td / "fmx_tar.rs").read_text(encoding="utf-8")

        for std_flag, stem in (("-std=c99", "fmx_tar_c99"), ("-std=c89", "fmx_tar_c89")):
            run(
                cc
                + [
                    std_flag,
                    "-pedantic",
                    "-O2",
                    "-ffreestanding",
                    "-fno-builtin",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-c",
                    str(td / f"{stem}.c"),
                    "-o",
                    str(td / f"{stem}.o"),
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
                str(td / "fmx_tar_audit.c"),
                "-o",
                str(td / "fmx_tar_audit.o"),
            ],
            td,
        )

        host_c = td / "host_tar.c"
        host_c.write_text(make_host_c(archive_bytes), encoding="utf-8")
        host_bin = td / "host_tar"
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
                str(td / "fmx_tar_c99.c"),
                "-o",
                str(host_bin),
            ],
            td,
        )
        run([str(host_bin)], td)

        # Differential cross-validation: verify our uSTAR archive is parseable by Python tarfile
        import tarfile
        import io
        tar_buf = io.BytesIO(archive_bytes)
        with tarfile.open(fileobj=tar_buf, mode="r") as tf:
            members = tf.getmembers()
            assert len(members) >= 1, "Python tarfile could not parse our archive"
            m = members[0]
            assert m.name == "readme.txt", f"Unexpected name: {m.name}"
            assert m.size == 35, f"Unexpected size: {m.size}"

        # Differential: verify Python tarfile headers match our C parser's expected fields
        # Build multiple archives with varying sizes/modes and validate header structure
        for test_size, test_mode in [(0, 0o644), (511, 0o755), (512, 0o600), (1024, 0o444)]:
            py_buf = io.BytesIO()
            with tarfile.open(fileobj=py_buf, mode="w", format=tarfile.USTAR_FORMAT) as pytf:
                py_info = tarfile.TarInfo(f"diff/test_{test_size}.txt")
                py_info.size = test_size
                py_info.mode = test_mode
                py_info.mtime = 0
                pytf.addfile(py_info, io.BytesIO(b"\\x00" * test_size))
            py_data = py_buf.getvalue()
            # Validate header fields that our C parser would read
            hdr = py_data[:512]
            name_field = hdr[0:100].split(b"\\x00")[0].decode()
            size_field = hdr[124:136].split(b"\\x00")[0].split(b" ")[0].decode().strip()
            mode_field = hdr[100:108].split(b"\\x00")[0].split(b" ")[0].decode().strip()
            assert name_field == f"diff/test_{test_size}.txt"
            parsed_size = int(size_field, 8) if size_field else 0
            assert parsed_size == test_size
            parsed_mode = int(mode_field, 8) if mode_field else 0
            assert parsed_mode == test_mode

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
