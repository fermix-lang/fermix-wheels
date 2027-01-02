#!/usr/bin/env python3
"""End-to-end freestanding C89/C99/C23, audit, Lean, Rust, and ASan+UBSan check for fmx_tar."""

from __future__ import annotations

import argparse
import io
import os
import random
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


def fnv1a64(data: bytes) -> int:
    h = 14695981039346656037
    for b in data:
        h ^= b
        h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
    return h


def build_differential_archive() -> tuple[bytes, list[dict[str, object]], int, int]:
    """Deterministic fixed-seed archive cross-checked with Python tarfile and raw fields."""
    rng = random.Random(0xC0FFEE)

    def rbytes(n: int) -> bytes:
        return bytes(rng.randrange(256) for _ in range(n))

    long_path = "/".join(f"seg{i:02d}" for i in range(16)) + "/deep_file.txt"
    assert len(long_path) > 100
    specs: list[tuple[str, bytes, int, int, bytes]] = [
        ("gen0/", tarfile.DIRTYPE, 0o755, 1700100000, b""),
        ("gen1/a.bin", tarfile.REGTYPE, 0o640, 1700100017, bytes([0x00])),
        ("gen2/b.bin", tarfile.REGTYPE, 0o644, 1700100034, rbytes(511)),
        ("gen3/c.bin", tarfile.REGTYPE, 0o600, 1700100051, rbytes(512)),
        ("gen4/d.bin", tarfile.REGTYPE, 0o664, 1700100068, rbytes(513)),
        ("gen5/empty", tarfile.REGTYPE, 0o444, 1700100085, b""),
        (long_path, tarfile.REGTYPE, 0o644, 1700100102, b""),
    ]
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for idx, (path, typ, mode, mtime, payload) in enumerate(specs):
            info = tarfile.TarInfo(path)
            info.type = typ
            info.mode = mode
            info.uid = 1000 + idx
            info.gid = 2000 + idx
            info.mtime = mtime
            info.size = len(payload) if typ == tarfile.REGTYPE else 0
            if typ == tarfile.DIRTYPE:
                tf.addfile(info)
            else:
                tf.addfile(info, io.BytesIO(payload))
    archive = buf.getvalue()

    entries: list[dict[str, object]] = []
    off = 0
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as tf:
        members = tf.getmembers()
        assert len(members) == len(specs)
        for idx, (path, typ, mode, mtime, payload) in enumerate(specs):
            member = members[idx]
            if typ == tarfile.DIRTYPE:
                assert member.name.rstrip("/") == path.rstrip("/"), (member.name, path)
            else:
                assert member.name == path, (member.name, path)
            assert member.type == typ
            assert member.mode == mode
            assert member.uid == 1000 + idx and member.gid == 2000 + idx
            assert member.mtime == mtime
            if typ == tarfile.REGTYPE:
                assert member.size == len(payload)
                extracted = tf.extractfile(member)
                assert extracted is not None
                assert extracted.read() == payload
            else:
                assert member.size == 0

            hdr = archive[off : off + 512]
            assert len(hdr) == 512
            name_raw = hdr[0:100].split(b"\x00", 1)[0]
            prefix_raw = hdr[345:500].split(b"\x00", 1)[0]
            assert name_raw
            raw_path = (prefix_raw + b"/" + name_raw) if prefix_raw else name_raw
            if typ == tarfile.DIRTYPE:
                assert raw_path.decode().rstrip("/") == path.rstrip("/")
            else:
                assert raw_path.decode() == path
            size = len(payload) if typ == tarfile.REGTYPE else 0
            payload_off = off + 512
            next_off = payload_off + ((size + 511) // 512) * 512
            entries.append(
                {
                    "name": name_raw.decode(),
                    "prefix": prefix_raw.decode(),
                    "name_len": len(name_raw),
                    "prefix_len": len(prefix_raw),
                    "mode": mode,
                    "uid": 1000 + idx,
                    "gid": 2000 + idx,
                    "size": size,
                    "mtime": mtime,
                    "typeflag": typ[0],
                    "payload_offset": payload_off,
                    "next_offset": next_off,
                    "payload_hash": fnv1a64(archive[payload_off : payload_off + size]),
                }
            )
            off = next_off
    assert len(archive) >= off + 1024, (off, len(archive))
    assert (len(archive) - off) % 512 == 0
    total_payload = sum(int(e["size"]) for e in entries)
    return archive, entries, off, total_payload


def make_host_c(
    archive_bytes: bytes,
    diff_archive: bytes,
    diff_entries: list[dict[str, object]],
    diff_end: int,
    diff_total_payload: int,
) -> str:
    arr = ", ".join(f"0x{b:02x}" for b in archive_bytes)
    diff_arr = ", ".join(f"0x{b:02x}" for b in diff_archive)
    diff_entry_lines = []
    for e in diff_entries:
        name = str(e["name"])
        prefix = str(e["prefix"])
        diff_entry_lines.append(
            f'        {{ "{name}", "{prefix}", {e["name_len"]}, {e["prefix_len"]}, '
            f'{e["mode"]}, {e["uid"]}, {e["gid"]}, {e["size"]}ULL, {e["mtime"]}ULL, '
            f'0x{e["typeflag"]:02x}, {e["payload_offset"]}, {e["next_offset"]}, '
            f'0x{e["payload_hash"]:016x}ULL }},'
        )
    diff_entries_c = "\n".join(diff_entry_lines)
    size_no_ovf_octal = format(0xFFFFFDFF, "o")
    assert len(size_no_ovf_octal) == 11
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

static uint64_t fnv1a64(const uint8_t *p, size_t n) {{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; ++i) {{
        h ^= (uint64_t)p[i];
        h *= 1099511628211ULL;
    }}
    return h;
}}

static uint8_t next_fuzz_byte(uint64_t *st) {{
    *st ^= *st >> 12;
    *st ^= *st << 25;
    *st ^= *st >> 27;
    return (uint8_t)((*st * 0x2545F4914F6CDD1DULL) >> 56);
}}

static void deterministic_fuzz_tar(const uint8_t *valid, size_t valid_len) {{
    uint64_t st = 0xD1B54A32D192ED03ULL;
    const size_t max_buf = 1120;
    uint8_t *buf = (uint8_t *)malloc(max_buf);
    assert(buf != NULL);
    for (int iter = 0; iter < 256; ++iter) {{
        st ^= st >> 12;
        st ^= st << 25;
        st ^= st >> 27;
        uint64_t w = st * 0x2545F4914F6CDD1DULL;
        size_t len = (size_t)(w % (max_buf + 1));
        for (size_t i = 0; i < len; ++i) {{
            buf[i] = next_fuzz_byte(&st);
        }}
        TarScanSummary s = tar_count_entries(buf, len);
        assert((uint32_t)s.err <= 8u);
        if (s.err == TarErr_Ok) {{
            assert(s.end_offset <= len);
        }}
        TarHeaderView v = tar_parse_header(buf, len, 0);
        assert((uint32_t)v.err <= 8u);
        if (v.err == TarErr_Ok) {{
            assert(v.payload_offset <= len);
            assert(v.next_offset <= len);
            if (v.is_eof) {{
                assert(v.name_len == 0 && v.size == 0);
            }}
        }}
    }}

    uint8_t *mut = (uint8_t *)malloc(valid_len);
    assert(mut != NULL);
    for (int iter = 0; iter < 256; ++iter) {{
        memcpy(mut, valid, valid_len);
        st ^= st >> 12;
        st ^= st << 25;
        st ^= st >> 27;
        uint64_t w = st * 0x2545F4914F6CDD1DULL;
        int flips = 1 + (int)(w % 3u);
        size_t mlen = (size_t)((w >> 8) % (valid_len + 1));
        for (int k = 0; k < flips; ++k) {{
            st ^= st >> 12;
            st ^= st << 25;
            st ^= st >> 27;
            size_t pos = (size_t)((st * 0x2545F4914F6CDD1DULL) % valid_len);
            if (mlen > 0 && pos < mlen) {{
                mut[pos] ^= next_fuzz_byte(&st);
            }}
        }}
        TarScanSummary s = tar_count_entries(mut, mlen);
        assert((uint32_t)s.err <= 8u);
        if (s.err == TarErr_Ok) {{
            assert(s.end_offset <= mlen);
        }}
    }}

    for (size_t off = 0; off <= valid_len + 16; ++off) {{
        TarHeaderView v = tar_parse_header(valid, valid_len, (uint32_t)off);
        assert((uint32_t)v.err <= 8u);
        if (v.err == TarErr_Ok) {{
            assert(v.payload_offset <= valid_len);
            assert(v.next_offset <= valid_len);
        }}
    }}
    free(mut);
    free(buf);
}}

static void emit_entry(
    FILE *f,
    const char *name,
    size_t name_len,
    uint32_t mode,
    uint64_t mtime,
    uint8_t typeflag,
    const uint8_t *payload,
    size_t payload_len
) {{
    uint8_t hdr[512];
    TarErr e = tar_build_ustar_header(
        hdr,
        sizeof(hdr),
        (const uint8_t *)name,
        name_len,
        mode,
        payload_len,
        mtime,
        typeflag
    );
    assert(e == TarErr_Ok);
    assert(fwrite(hdr, 1, 512, f) == 512);
    if (payload_len > 0) {{
        assert(fwrite(payload, 1, payload_len, f) == payload_len);
    }}
    size_t rem = payload_len & 511u;
    size_t pad = rem ? 512u - rem : 0;
    static const uint8_t zeros[512] = {{0}};
    if (pad > 0) {{
        assert(fwrite(zeros, 1, pad, f) == pad);
    }}
}}

static void emit_archive(const char *path) {{
    FILE *f = fopen(path, "wb");
    assert(f != NULL);
    const char *n1 = "alpha.txt";
    const uint8_t p1[] = "fermix\\n";
    emit_entry(f, n1, strlen(n1), 0644, 1700000999, '0', p1, 7);
    uint8_t nested[600];
    for (size_t i = 0; i < sizeof(nested); ++i) {{
        nested[i] = (uint8_t)((i * 37u + 11u) & 0xffu);
    }}
    const char *n2 = "nested/path.bin";
    emit_entry(f, n2, strlen(n2), 0600, 1700001234, '0', nested, sizeof(nested));
    const char *n3 = "emptydir/";
    emit_entry(f, n3, strlen(n3), 0755, 1700002222, '5', NULL, 0);
    static const uint8_t eof_blocks[1024] = {{0}};
    assert(fwrite(eof_blocks, 1, sizeof(eof_blocks), f) == sizeof(eof_blocks));
    assert(fclose(f) == 0);
}}

int main(int argc, char **argv) {{
    if (argc >= 3 && strcmp(argv[1], "--emit-archive") == 0) {{
        emit_archive(argv[2]);
        return 0;
    }}
    (void)argc;
    (void)argv;
    static const uint8_t kArchive[] = {{ {arr} }};
    static const uint8_t kDiffArchive[] = {{ {diff_arr} }};
    typedef struct {{
        const char *name;
        const char *prefix;
        uint32_t name_len;
        uint32_t prefix_len;
        uint32_t mode;
        uint32_t uid;
        uint32_t gid;
        uint64_t size;
        uint64_t mtime;
        uint8_t typeflag;
        uint32_t payload_offset;
        uint32_t next_offset;
        uint64_t payload_hash;
    }} DiffEntry;
    static const DiffEntry kDiffEntries[] = {{
{diff_entries_c}
    }};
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

    /* 20. Differential fixed-seed archive vs Python tarfile metadata/payloads */
    {{
        const size_t dn = sizeof(kDiffArchive);
        const size_t de_count = sizeof(kDiffEntries) / sizeof(kDiffEntries[0]);
        assert(de_count == {len(diff_entries)});
        TarScanSummary dsum = tar_count_entries(kDiffArchive, dn);
        assert(dsum.err == TarErr_Ok);
        assert(dsum.entry_count == de_count);
        assert(dsum.total_payload_bytes == {diff_total_payload}ULL);
        assert(dsum.end_offset == {diff_end}u);
        uint32_t off = 0;
        for (size_t i = 0; i < de_count; ++i) {{
            const DiffEntry *de = &kDiffEntries[i];
            TarHeaderView hv = tar_parse_header(kDiffArchive, dn, off);
            assert(hv.err == TarErr_Ok && !hv.is_eof);
            assert(hv.name_offset == off);
            assert(hv.name_len == de->name_len);
            assert(memcmp(kDiffArchive + hv.name_offset, de->name, de->name_len) == 0);
            assert(hv.prefix_len == de->prefix_len);
            if (de->prefix_len > 0) {{
                assert(
                    memcmp(kDiffArchive + hv.prefix_offset, de->prefix, de->prefix_len) == 0
                );
            }}
            assert(hv.mode == de->mode && hv.uid == de->uid && hv.gid == de->gid);
            assert(hv.size == de->size && hv.mtime == de->mtime);
            assert(hv.typeflag == de->typeflag);
            assert(hv.payload_offset == de->payload_offset);
            assert(hv.next_offset == de->next_offset);
            assert(fnv1a64(kDiffArchive + hv.payload_offset, (size_t)hv.size) == de->payload_hash);
            off = hv.next_offset;
        }}
        assert(off == {diff_end}u);
        TarHeaderView deof = tar_parse_header(kDiffArchive, dn, off);
        assert(deof.err == TarErr_Ok && deof.is_eof && deof.next_offset == off + 512);
    }}

    /* 21. Truncation, offset overflow, EOF, missing-EOF, and error propagation */
    {{
        const size_t trunc_lens[] = {{0, 1, 100, 200, 511}};
        for (size_t ti = 0; ti < sizeof(trunc_lens) / sizeof(trunc_lens[0]); ++ti) {{
            assert(tar_parse_header(kArchive, trunc_lens[ti], 0).err == TarErr_TruncatedHeader);
        }}
        assert(tar_parse_header(kArchive, n, 0xFFFFFFFFu).err == TarErr_TruncatedHeader);
        assert(tar_parse_header(kArchive, n, 0xFFFFFF00u).err == TarErr_TruncatedHeader);
        assert(tar_parse_header(kArchive, n, (uint32_t)(n - 511)).err == TarErr_TruncatedHeader);
        assert(tar_parse_header(kArchive, n, (uint32_t)n).err == TarErr_TruncatedHeader);

        static const uint8_t zeros[1024] = {{0}};
        TarHeaderView ez = tar_parse_header(zeros, sizeof(zeros), 0);
        assert(ez.err == TarErr_Ok && ez.is_eof);
        assert(ez.payload_offset == 512 && ez.next_offset == 512);
        TarScanSummary zsum = tar_count_entries(zeros, sizeof(zeros));
        assert(zsum.err == TarErr_Ok && zsum.entry_count == 0);
        assert(zsum.total_payload_bytes == 0 && zsum.end_offset == 0);
        TarScanSummary zsum_half = tar_count_entries(zeros, 512);
        assert(zsum_half.err == TarErr_Ok && zsum_half.entry_count == 0);
        assert(tar_parse_header(zeros, 512, 512).err == TarErr_TruncatedHeader);

        TarScanSummary no_eof = tar_count_entries(kArchive, h2.next_offset);
        assert(no_eof.err == TarErr_Ok);
        assert(no_eof.entry_count == 3 && no_eof.end_offset == h2.next_offset);
        assert(
            tar_count_entries(kArchive, h2.next_offset + 511).err == TarErr_TruncatedHeader
        );

        uint8_t *mut_arch = (uint8_t *)malloc(n);
        assert(mut_arch != NULL);
        memcpy(mut_arch, kArchive, n);
        mut_arch[h0.next_offset + 1] ^= 0x01;
        assert(tar_count_entries(mut_arch, n).err == TarErr_ChecksumMismatch);
        free(mut_arch);
    }}

    /* 22. Invalid octal fields across mode/uid/gid/mtime/checksum */
    {{
        const size_t octal_offsets[] = {{100, 108, 116, 136}};
        for (size_t oi = 0; oi < sizeof(octal_offsets) / sizeof(octal_offsets[0]); ++oi) {{
            uint8_t bad_field[512];
            memcpy(bad_field, kArchive, 512);
            bad_field[octal_offsets[oi] + 3] = '8';
            recompute_ustar_checksum(bad_field);
            assert(tar_parse_header(bad_field, 512, 0).err == TarErr_InvalidOctal);
        }}
        uint8_t bad_cksum_octal[512];
        memcpy(bad_cksum_octal, kArchive, 512);
        bad_cksum_octal[148] = '9';
        assert(tar_parse_header(bad_cksum_octal, 512, 0).err == TarErr_InvalidOctal);
    }}

    /* 23. Size overflow / near-max size / truncated and exact payload padding */
    {{
        uint8_t size_max[512];
        memcpy(size_max, kArchive, 512);
        memcpy(size_max + 124, "37777777777\\0", 12);
        recompute_ustar_checksum(size_max);
        assert(tar_parse_header(size_max, 512, 0).err == TarErr_TruncatedPayload);

        uint8_t size_edge[512];
        memcpy(size_edge, kArchive, 512);
        memcpy(size_edge + 124, "{size_no_ovf_octal}\\0", 12);
        recompute_ustar_checksum(size_edge);
        assert(tar_parse_header(size_edge, 512, 0).err == TarErr_TruncatedPayload);

        uint8_t pad_trunc[512 + 10];
        memset(pad_trunc, 0, sizeof(pad_trunc));
        memcpy(pad_trunc, kArchive + h0.next_offset, 512);
        memcpy(pad_trunc + 124, "00000000012\\0", 12);
        recompute_ustar_checksum(pad_trunc);
        assert(
            tar_parse_header(pad_trunc, sizeof(pad_trunc), 0).err == TarErr_TruncatedPayload
        );

        uint8_t pad_ok[1024];
        memset(pad_ok, 0, sizeof(pad_ok));
        memcpy(pad_ok, kArchive + h0.next_offset, 512);
        memcpy(pad_ok + 124, "00000000012\\0", 12);
        recompute_ustar_checksum(pad_ok);
        TarHeaderView hp = tar_parse_header(pad_ok, sizeof(pad_ok), 0);
        assert(hp.err == TarErr_Ok && !hp.is_eof && hp.size == 10 && hp.next_offset == 1024);
        TarScanSummary psum = tar_count_entries(pad_ok, sizeof(pad_ok));
        assert(psum.err == TarErr_Ok && psum.entry_count == 1 && psum.end_offset == 1024);
    }}

    /* 24. Magic mutations, 100-byte exact name, empty name, valid/corrupt prefix */
    {{
        const size_t magic_offs[] = {{257, 258, 259, 260, 261}};
        for (size_t mi = 0; mi < sizeof(magic_offs) / sizeof(magic_offs[0]); ++mi) {{
            uint8_t bm[512];
            memcpy(bm, kArchive, 512);
            bm[magic_offs[mi]] = 'X';
            assert(tar_parse_header(bm, 512, 0).err == TarErr_BadMagic);
        }}

        uint8_t exact100[512];
        memcpy(exact100, kArchive, 512);
        memset(exact100, 'x', 100);
        recompute_ustar_checksum(exact100);
        TarHeaderView hx = tar_parse_header(exact100, 512, 0);
        assert(hx.err == TarErr_Ok && !hx.is_eof && hx.name_len == 100);
        for (size_t xi = 0; xi < 100; ++xi) {{
            assert(exact100[hx.name_offset + xi] == 'x');
        }}

        uint8_t empty_name[512];
        memcpy(empty_name, kArchive, 512);
        memset(empty_name, 0, 100);
        recompute_ustar_checksum(empty_name);
        assert(tar_parse_header(empty_name, 512, 0).err == TarErr_InvalidPath);

        uint8_t pfx_ok[512];
        memcpy(pfx_ok, kArchive, 512);
        memset(pfx_ok + 345, 0, 155);
        memcpy(pfx_ok + 345, "docs/sub", 8);
        recompute_ustar_checksum(pfx_ok);
        TarHeaderView pv = tar_parse_header(pfx_ok, 512, 0);
        assert(pv.err == TarErr_Ok && !pv.is_eof);
        assert(pv.prefix_offset == 345 && pv.prefix_len == 8);
        assert(memcmp(pfx_ok + pv.prefix_offset, "docs/sub", 8) == 0);

        uint8_t pfx_nul[512];
        memcpy(pfx_nul, kArchive, 512);
        memset(pfx_nul + 345, 0, 155);
        memcpy(pfx_nul + 345, "ok\\0../x", 7);
        recompute_ustar_checksum(pfx_nul);
        assert(tar_parse_header(pfx_nul, 512, 0).err == TarErr_InvalidPath);
    }}

    /* 25. Builder boundaries, canary guard, exact-100 name, invalid path */
    {{
        uint8_t bcan[512 + 16];
        memset(bcan, 0xA5, sizeof(bcan));
        const uint8_t ok_name[] = "exact100";
        assert(tar_build_ustar_header(bcan, 512, ok_name, 8, 0644, 0, 0, '0') == TarErr_Ok);
        for (size_t g = 512; g < sizeof(bcan); ++g) {{
            assert(bcan[g] == 0xA5);
        }}

        const uint8_t empty_name_arr[1] = {{0}};
        assert(
            tar_build_ustar_header(blk, 512, empty_name_arr, 0, 0644, 0, 0, '0')
            == TarErr_BufferTooSmall
        );
        uint8_t too_long[101];
        memset(too_long, 'a', sizeof(too_long));
        assert(
            tar_build_ustar_header(blk, 512, too_long, 101, 0644, 0, 0, '0')
            == TarErr_BufferTooSmall
        );
        assert(
            tar_build_ustar_header(blk, 511, ok_dots1, 13, 0644, 0, 0, '0')
            == TarErr_BufferTooSmall
        );
        const uint8_t b_dotseg[] = "a/../b";
        const uint8_t b_trailbs[] = "ok\\\\";
        assert(
            tar_build_ustar_header(blk, 512, b_dotseg, 6, 0644, 0, 0, '0')
            == TarErr_InvalidPath
        );
        assert(
            tar_build_ustar_header(blk, 512, b_trailbs, 3, 0644, 0, 0, '0')
            == TarErr_InvalidPath
        );
        uint8_t name100b[100];
        memset(name100b, 'b', sizeof(name100b));
        assert(
            tar_build_ustar_header(blk, 512, name100b, 100, 0644, 0, 1700000000, '0')
            == TarErr_Ok
        );
        TarHeaderView h100b = tar_parse_header(blk, 512, 0);
        assert(h100b.err == TarErr_Ok && h100b.name_len == 100 && h100b.size == 0);
        assert(h100b.mtime == 1700000000);

        /* Octal field overflow boundaries (fail closed with TarErr_SizeOverflow) */
        assert(
            tar_build_ustar_header(blk, 512, ok_name, 8, 07777777u, 0, 0, '0')
            == TarErr_Ok
        );
        assert(
            tar_build_ustar_header(blk, 512, ok_name, 8, 010000000u, 0, 0, '0')
            == TarErr_SizeOverflow
        );
        assert(
            tar_build_ustar_header(blk, 512, ok_name, 8, 0644, 0x1FFFFFFFFULL, 0, '0')
            == TarErr_Ok
        );
        assert(
            tar_build_ustar_header(blk, 512, ok_name, 8, 0644, 0x200000000ULL, 0, '0')
            == TarErr_SizeOverflow
        );
        assert(
            tar_build_ustar_header(blk, 512, ok_name, 8, 0644, 0, 0x1FFFFFFFFULL, '0')
            == TarErr_Ok
        );
        assert(
            tar_build_ustar_header(blk, 512, ok_name, 8, 0644, 0, 0x200000000ULL, '0')
            == TarErr_SizeOverflow
        );
    }}

    /* 26. Adversarial & positive: linkname validation for hardlink ('1') and symlink ('2') */
    {{
        const uint8_t link_types[] = {{'1', '2'}};
        const char *bad_links[] = {{
            "/etc/passwd",
            "../../etc/shadow",
            "a/../../b",
            "dir\\\\file",
            ""
        }};
        const char *ok_links[] = {{
            "lib/foo.so",
            "dir/file..name"
        }};
        for (size_t li = 0; li < sizeof(link_types) / sizeof(link_types[0]); ++li) {{
            uint8_t tf = link_types[li];
            for (size_t bi = 0; bi < sizeof(bad_links) / sizeof(bad_links[0]); ++bi) {{
                uint8_t lh[512];
                memcpy(lh, kArchive, 512);
                lh[156] = tf;
                memset(lh + 157, 0, 100);
                memcpy(lh + 157, bad_links[bi], strlen(bad_links[bi]));
                recompute_ustar_checksum(lh);
                assert(tar_parse_header(lh, 512, 0).err == TarErr_InvalidPath);
            }}

            /* Embedded NUL smuggling in linkname */
            uint8_t lh_nul[512];
            memcpy(lh_nul, kArchive, 512);
            lh_nul[156] = tf;
            memset(lh_nul + 157, 0, 100);
            memcpy(lh_nul + 157, "safe\\0../evil", 12);
            recompute_ustar_checksum(lh_nul);
            assert(tar_parse_header(lh_nul, 512, 0).err == TarErr_InvalidPath);

            for (size_t oi = 0; oi < sizeof(ok_links) / sizeof(ok_links[0]); ++oi) {{
                uint8_t lh_ok[512];
                memcpy(lh_ok, kArchive, 512);
                lh_ok[156] = tf;
                memset(lh_ok + 157, 0, 100);
                memcpy(lh_ok + 157, ok_links[oi], strlen(ok_links[oi]));
                recompute_ustar_checksum(lh_ok);
                TarHeaderView lv = tar_parse_header(lh_ok, 512, 0);
                assert(lv.err == TarErr_Ok && !lv.is_eof && lv.typeflag == tf);
            }}
        }}

        /* Non-link regular file ('0') with empty linkname remains accepted */
        uint8_t reg_empty_link[512];
        memcpy(reg_empty_link, kArchive, 512);
        reg_empty_link[156] = '0';
        memset(reg_empty_link + 157, 0, 100);
        recompute_ustar_checksum(reg_empty_link);
        TarHeaderView rv = tar_parse_header(reg_empty_link, 512, 0);
        assert(rv.err == TarErr_Ok && !rv.is_eof && rv.typeflag == '0');
    }}

    /* 27. Deterministic fixed-seed malformed/mutated fuzz + exhaustive offsets */
    deterministic_fuzz_tar(kArchive, n);
    deterministic_fuzz_tar(kDiffArchive, sizeof(kDiffArchive));

    printf(
        "[fmx_tar] PASS: USTAR vectors + builder + differential stdlib + "
        "27 adversarial/groups + deterministic fuzz\\n"
    );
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
    diff_archive, diff_entries, diff_end, diff_total = build_differential_archive()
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
        host_c.write_text(
            make_host_c(archive_bytes, diff_archive, diff_entries, diff_end, diff_total),
            encoding="utf-8",
        )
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

        emitted = td / "emitted.tar"
        run([str(host_bin), "--emit-archive", str(emitted)], td)
        nested_payload = bytes((i * 37 + 11) & 0xFF for i in range(600))
        with tarfile.open(emitted, mode="r:") as tf:
            members = tf.getmembers()
            assert [m.name for m in members] == ["alpha.txt", "nested/path.bin", "emptydir"]
            assert [m.type for m in members] == [tarfile.REGTYPE, tarfile.REGTYPE, tarfile.DIRTYPE]
            assert [m.mode for m in members] == [0o644, 0o600, 0o755]
            assert [m.uid for m in members] == [0, 0, 0]
            assert [m.gid for m in members] == [0, 0, 0]
            assert [m.mtime for m in members] == [1700000999, 1700001234, 1700002222]
            assert [m.size for m in members] == [7, 600, 0]
            f0 = tf.extractfile(members[0])
            f1 = tf.extractfile(members[1])
            assert f0 is not None and f1 is not None
            assert f0.read() == b"fermix\n"
            assert f1.read() == nested_payload
            assert tf.extractfile(members[2]) is None
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
