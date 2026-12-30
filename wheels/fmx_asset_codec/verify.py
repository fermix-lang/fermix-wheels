#!/usr/bin/env python3
"""End-to-end C23 ASan+UBSan verifier for fmx_asset_codec (40B FMXPKG1, FMXSIG1, cross-dep)."""

from __future__ import annotations

import argparse
import secrets
import shlex
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

WHEEL_DIR = Path(__file__).resolve().parent
REPO_ROOT = WHEEL_DIR.parent.parent
FMX_SRC = WHEEL_DIR / "fmx_asset_codec.fmx"

sys.path.insert(0, str(REPO_ROOT / "scripts"))
import pack_registry as pr  # noqa: E402

FMXENC_MAGIC = b"FMXENC1\x00"
FMXENC_HEADER_STRUCT = struct.Struct("<8sHHI")
FMXENC_ENTRY_STRUCT = struct.Struct("<IIHBB")


def build_fmxenc1_table(entries: list[tuple[int, bytes, int, int]]) -> bytes:
    """Build a sorted FMXENC1 binary encoding/glyph table."""
    sorted_entries = sorted(entries, key=lambda item: item[0])
    count = len(sorted_entries)
    payload_offset = FMXENC_HEADER_STRUCT.size + count * FMXENC_ENTRY_STRUCT.size
    header = FMXENC_HEADER_STRUCT.pack(FMXENC_MAGIC, 1, 8, count)
    index = bytearray()
    payload = bytearray()
    cursor = payload_offset
    for cp, glyph_bytes, advance_x, flags in sorted_entries:
        index.extend(FMXENC_ENTRY_STRUCT.pack(cp, cursor, len(glyph_bytes), advance_x, flags))
        payload.extend(glyph_bytes)
        cursor += len(glyph_bytes)
    return header + bytes(index) + bytes(payload)


def build_legacy_32_32_fmxpkg(path: str, payload: bytes) -> bytes:
    """Build a retired legacy 32B/32B FMXPKG1 container for cross-format rejection tests."""
    hdr = struct.Struct("<8sIIQII")
    toc = struct.Struct("<IIQQII")
    name = path.encode("utf-8") + b"\x00"
    strtab_start = hdr.size + toc.size
    data_start = (strtab_start + len(name) + 7) & ~7
    pad = b"\x00" * (data_start - strtab_start - len(name))
    pay_pad = b"\x00" * (((len(payload) + 7) & ~7) - len(payload))
    total = data_start + len(payload) + len(pay_pad)
    image = bytearray()
    image.extend(hdr.pack(b"FMXPKG1\x00", 1, 0, total, 1, 0))
    image.extend(
        toc.pack(strtab_start, len(path), data_start, len(payload), pr.ieee_crc32(payload), 0)
    )
    image.extend(name + pad + payload + pay_pad)
    struct.pack_into("<I", image, 28, pr.ieee_crc32(bytes(image)))
    return bytes(image)


def build_baremetal_32_64_pkg(magic: bytes, path: str, payload: bytes) -> bytes:
    """Build a bare-metal 32B/64B container (FMXPKG1 or FMXOSIM) for rejection tests."""
    toc = struct.Struct("<IIIHH48s")
    name = path.encode("utf-8")
    data_off = 32 + toc.size
    pay_pad = b"\x00" * (((len(payload) + 7) & ~7) - len(payload))
    total = data_off + len(payload) + len(pay_pad)
    prefix = struct.pack("<8sHHIIII", magic, 1, 0, 1, 32, data_off, total)
    body = toc.pack(
        data_off, len(payload), pr.ieee_crc32(payload), 0, len(name), name.ljust(48, b"\x00")
    )
    body += payload + pay_pad
    crc = pr.ieee_crc32(prefix + body)
    return prefix + struct.pack("<I", crc) + body


HOST_C_SOURCE = r"""
#include <assert.h>
#include <dlfcn.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fmx_asset_codec_lib.h"

_Static_assert(sizeof(FmxPkgHeaderView) == 40, "FMXPKG1 header must be 40 bytes");
_Static_assert(sizeof(FmxPkgTocEntryView) == 40, "FMXPKG1 TOC entry must be 40 bytes");
_Static_assert(sizeof(FmxEncHeaderView) == 16, "FMXENC1 header must be 16 bytes");
_Static_assert(sizeof(FmxEncEntryView) == 12, "FMXENC1 entry must be 12 bytes");

typedef uint64_t (*fn_u64_t)(void);
typedef void (*fn_state_t)(void *);
typedef void (*fn_update_t)(void *, int64_t);
typedef int64_t (*fn_query_t)(void *);

static void *must_sym(void *handle, const char *name) {
    void *sym = dlsym(handle, name);
    assert(sym != nullptr);
    return sym;
}

static void put_u32_le(uint8_t *buf, size_t off, uint32_t v) {
    buf[off] = (uint8_t)(v & 0xFFU);
    buf[off + 1] = (uint8_t)((v >> 8) & 0xFFU);
    buf[off + 2] = (uint8_t)((v >> 16) & 0xFFU);
    buf[off + 3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void fix_pkg_header_crc(uint8_t *buf) {
    put_u32_le(buf, 36, asset_ieee_crc32(buf, 40, 0, 36));
}

static uint32_t crc32_via_dep(void *crc_handle, const uint8_t *buf, size_t len) {
    fn_u64_t fn_size = nullptr;
    fn_u64_t fn_align = nullptr;
    fn_state_t fn_init = nullptr;
    fn_update_t fn_upd = nullptr;
    fn_query_t fn_fin = nullptr;
    void *s_size = must_sym(crc_handle, "crc32_state_size");
    void *s_align = must_sym(crc_handle, "crc32_state_align");
    void *s_init = must_sym(crc_handle, "crc32_init_ieee");
    void *s_upd = must_sym(crc_handle, "crc32_update_byte");
    void *s_fin = must_sym(crc_handle, "crc32_finalize");
    memcpy(&fn_size, &s_size, sizeof(fn_size));
    memcpy(&fn_align, &s_align, sizeof(fn_align));
    memcpy(&fn_init, &s_init, sizeof(fn_init));
    memcpy(&fn_upd, &s_upd, sizeof(fn_upd));
    memcpy(&fn_fin, &s_fin, sizeof(fn_fin));

    size_t sz = (size_t)fn_size();
    size_t al = (size_t)fn_align();
    if (al < 8) al = 8;
    size_t alloc_sz = ((sz + al - 1) / al) * al;
    void *st = aligned_alloc(al, alloc_sz);
    assert(st != nullptr);
    memset(st, 0, alloc_sz);
    fn_init(st);
    for (size_t i = 0; i < len; i++) {
        fn_upd(st, (int64_t)buf[i]);
    }
    uint32_t out = (uint32_t)fn_fin(st);
    free(st);
    return out;
}

static uint8_t *read_file_bytes(const char *path, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    assert(fp != nullptr);
    assert(fseek(fp, 0, SEEK_END) == 0);
    long sz = ftell(fp);
    assert(sz >= 0);
    assert(fseek(fp, 0, SEEK_SET) == 0);
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    assert(buf != nullptr);
    size_t got = fread(buf, 1, (size_t)sz, fp);
    assert(got == (size_t)sz);
    fclose(fp);
    *out_len = (size_t)sz;
    return buf;
}

int main(int argc, char **argv) {
    assert(argc == 6);
    assert(asset_codec_layout_check() == 0);

    // 1. IEEE 802.3 CRC-32 standard vector cross-checked with resolved fmx_crc32 wheel
    const uint8_t *vec = (const uint8_t *)"123456789";
    assert(asset_ieee_crc32(vec, 9, 0, 9) == 0xCBF43926U);
    assert(asset_ieee_crc32(vec, 9, 0, 0) == 0U);
    assert(asset_ieee_crc32(vec, 9, 9, 0) == 0U);
    assert(asset_ieee_crc32(vec, 9, 10, 1) == 0U);                   // off > buf.len
    assert(asset_ieee_crc32(vec, 9, 5, 5) == 0U);                    // size > buf.len - off
    assert(asset_ieee_crc32(vec, 9, UINT64_MAX - 1U, 4U) == 0U);     // off + size u64 wraparound
    assert(asset_ieee_crc32(vec, 9, ((uint64_t)1U << 32), 4U) == 0U); // high-32b offset
    void *crc_handle = dlopen(argv[2], RTLD_NOW);
    assert(crc_handle != nullptr);
    assert(crc32_via_dep(crc_handle, vec, 9) == 0xCBF43926U);

    // 2. Load real signed 40B/40B FMXPKG1 container generated by scripts/pack_registry.py
    size_t pkg_len = 0;
    uint8_t *pkg = read_file_bytes(argv[1], &pkg_len);
    assert(asset_ieee_crc32(pkg, pkg_len, 0, pkg_len) == crc32_via_dep(crc_handle, pkg, pkg_len));

    uint32_t entry_count = 0;
    assert(asset_pkg_validate(pkg, pkg_len, &entry_count) == 0);
    assert(entry_count == 4);

    // 3. O(log N) binary-search lookup including meta/signature.fmxenv (FMXSIG1 80B envelope)
    const char *p_sig = "meta/signature.fmxenv";
    AssetSpan sig_span = {0};
    assert(asset_pkg_lookup(pkg, pkg_len, (const uint8_t *)p_sig, strlen(p_sig), &sig_span) == 0);
    assert((sig_span.offset & 7U) == 0);
    assert(sig_span.size == 80);
    const uint8_t *env = pkg + sig_span.offset;
    uint16_t alg_id = (uint16_t)env[0] | ((uint16_t)env[1] << 8);
    uint16_t sig_len = (uint16_t)env[2] | ((uint16_t)env[3] << 8);
    assert(alg_id == 0x8001U && sig_len == 64U && env[4] == 0x01U && env[5] == 0U);
    assert(env[6] == 0U && env[7] == 0U);

    const char *p_enc = "encoding/glyphs.fmxenc";
    AssetSpan enc_span = {0};
    assert(asset_pkg_lookup(pkg, pkg_len, (const uint8_t *)p_enc, strlen(p_enc), &enc_span) == 0);
    assert((enc_span.offset & 7U) == 0);
    assert(enc_span.size > 16);

    const char *p_loc = "locale/zh_CN.txt";
    AssetSpan loc_span = {0};
    assert(asset_pkg_lookup(pkg, pkg_len, (const uint8_t *)p_loc, strlen(p_loc), &loc_span) == 0);
    assert((loc_span.offset & 7U) == 0);
    assert(loc_span.size > 0);

    const char *p_missing = "fonts/missing.fmxenc";
    AssetSpan missing_span = {0};
    assert(
        asset_pkg_lookup(pkg, pkg_len, (const uint8_t *)p_missing, strlen(p_missing), &missing_span)
        == -6
    );

    // 4. Validate FMXENC1 table directly from zero-copy payload slice inside FMXPKG1
    const uint8_t *enc_ptr = pkg + enc_span.offset;
    size_t enc_len = (size_t)enc_span.size;
    uint32_t glyph_count = 0;
    assert(asset_enc_validate(enc_ptr, enc_len, &glyph_count) == 0);
    assert(glyph_count == 5);

    GlyphView gv = {0};
    assert(asset_enc_lookup(enc_ptr, enc_len, 0x41U, &gv) == 0);
    assert(gv.codepoint == 0x41U && gv.advance_x == 8 && gv.flags == 0 && gv.data_len == 4);
    assert(enc_ptr[gv.data_offset] == 0xAA);

    assert(asset_enc_lookup(enc_ptr, enc_len, 0x4E2DU, &gv) == 0);
    assert(gv.codepoint == 0x4E2DU && gv.advance_x == 16 && gv.flags == 1 && gv.data_len == 8);
    assert(enc_ptr[gv.data_offset] == 0xC1);

    assert(asset_enc_lookup(enc_ptr, enc_len, 0x1F600U, &gv) == 0);
    assert(gv.codepoint == 0x1F600U && gv.advance_x == 16 && gv.flags == 1 && gv.data_len == 4);

    assert(asset_enc_lookup(enc_ptr, enc_len, 0x9999U, &gv) == 1);
    assert(gv.codepoint == 0xFFFDU && gv.flags == 2);

    // 4b. Unsupported FMXENC version (offset 8..9 = 2) must return ERR_VERSION (-3)
    uint8_t *bad_enc = (uint8_t *)malloc(enc_len);
    assert(bad_enc != nullptr);
    memcpy(bad_enc, enc_ptr, enc_len);
    bad_enc[8] = 2;
    bad_enc[9] = 0;
    assert(asset_enc_lookup(bad_enc, enc_len, 0x41U, &gv) == -3);
    free(bad_enc);

    // 5. Stream UTF-8 locale payload directly from FMXPKG1 into FMXENC1 glyph lookup
    const uint8_t *loc_ptr = pkg + loc_span.offset;
    size_t loc_len = (size_t)loc_span.size;
    uint64_t pos = 0;
    Codepoint cp = 0;
    uint64_t next_pos = 0;
    Codepoint expected_cps[4] = { 0x41U, 0x4E2DU, 0x1F600U, 0x3FU };
    int expected_adv[4] = { 8, 16, 16, 8 };
    for (int i = 0; i < 4; i++) {
        assert(asset_utf8_next(loc_ptr, loc_len, pos, &cp, &next_pos) == 0);
        assert(cp == expected_cps[i]);
        int64_t lrc = asset_enc_lookup(enc_ptr, enc_len, cp, &gv);
        assert(lrc == 0 || lrc == 1);
        assert(gv.advance_x == expected_adv[i]);
        pos = next_pos;
    }
    assert(pos == loc_len);
    assert(asset_utf8_next(loc_ptr, loc_len, pos, &cp, &next_pos) == -1);

    // 6. Adversarial UTF-8 rejections
    const uint8_t bad_overlong[2] = { 0xC0, 0x80 };
    const uint8_t bad_surrogate[3] = { 0xED, 0xA0, 0x80 };
    const uint8_t bad_range[4] = { 0xF4, 0x90, 0x80, 0x80 };
    const uint8_t bad_trunc[2] = { 0xE4, 0xB8 };
    assert(asset_utf8_next(bad_overlong, 2, 0, &cp, &next_pos) == -9);
    assert(asset_utf8_next(bad_surrogate, 3, 0, &cp, &next_pos) == -9);
    assert(asset_utf8_next(bad_range, 4, 0, &cp, &next_pos) == -9);
    assert(asset_utf8_next(bad_trunc, 2, 0, &cp, &next_pos) == -9);

    // 7. Adversarial tamper & cross-format rejections (32B/32B, 32B/64B FMXPKG1, FMXOSIM)
    uint8_t *tampered = (uint8_t *)malloc(pkg_len);
    assert(tampered != nullptr);
    memcpy(tampered, pkg, pkg_len);
    tampered[pkg_len - 1] ^= 0x01;
    assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -5);

    memcpy(tampered, pkg, pkg_len);
    tampered[0] = 'X';
    assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -2);

    memcpy(tampered, pkg, pkg_len);
    tampered[12] = 1; // non-zero flags
    assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -10);

    assert(asset_pkg_validate(pkg, 39, &entry_count) == -1);

    for (int i = 3; i <= 5; i++) {
        size_t bad_len = 0;
        uint8_t *bad_buf = read_file_bytes(argv[i], &bad_len);
        assert(asset_pkg_validate(bad_buf, bad_len, &entry_count) < 0);
        free(bad_buf);
    }

    // 8. Deterministic corrupted FMXPKG1 header corpus (bad magic / short / version /
    // reserved / toc_offset / header CRC / extreme counts / truncated payload)
    static const uint8_t bad_magic_bytes[8] = {'X', 'F', 'M', 'X', 'X', 'X', '2', 1};
    for (int i = 0; i < 8; i++) {
        memcpy(tampered, pkg, pkg_len);
        tampered[i] = bad_magic_bytes[i];
        assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -2);
    }
    static const size_t short_pkg_lens[] = {0, 1, 7, 8, 16, 39};
    for (size_t i = 0; i < sizeof(short_pkg_lens) / sizeof(short_pkg_lens[0]); i++) {
        assert(asset_pkg_validate(pkg, short_pkg_lens[i], &entry_count) == -1);
    }
    assert(asset_pkg_validate(pkg, pkg_len - 1, &entry_count) == -4);
    static const uint32_t bad_versions[] = {0, 2, 0xFFFFFFFFU};
    for (size_t i = 0; i < sizeof(bad_versions) / sizeof(bad_versions[0]); i++) {
        memcpy(tampered, pkg, pkg_len);
        put_u32_le(tampered, 8, bad_versions[i]);
        assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -3);
    }
    memcpy(tampered, pkg, pkg_len);
    put_u32_le(tampered, 20, 1);
    assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -10);
    memcpy(tampered, pkg, pkg_len);
    put_u32_le(tampered, 24, 48);
    assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -7);
    memcpy(tampered, pkg, pkg_len);
    put_u32_le(tampered, 36, (uint32_t)(asset_ieee_crc32(pkg, pkg_len, 0, 36) ^ 1U));
    assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -5);

    static const uint32_t bad_entry_counts[] = {0xFFFFFFFFU, 65537U, 65536U, 0};
    for (size_t i = 0; i < sizeof(bad_entry_counts) / sizeof(bad_entry_counts[0]); i++) {
        memcpy(tampered, pkg, pkg_len);
        put_u32_le(tampered, 16, bad_entry_counts[i]);
        fix_pkg_header_crc(tampered);
        assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -7);
    }
    memcpy(tampered, pkg, pkg_len);
    put_u32_le(tampered, 32, 0xFFFFFFFFU);  // strtab_size beyond image
    fix_pkg_header_crc(tampered);
    assert(asset_pkg_validate(tampered, pkg_len, &entry_count) == -7);

    // Truncated payload with intact header CRC still fails bounds checks (-7)
    static const size_t payload_cuts[] = {8, 16, 24, 32, 64};
    for (size_t i = 0; i < sizeof(payload_cuts) / sizeof(payload_cuts[0]); i++) {
        assert(asset_pkg_validate(pkg, pkg_len - payload_cuts[i], &entry_count) == -7);
    }

    // asset_pkg_lookup error propagation for corrupted headers
    AssetSpan err_span = {0};
    assert(asset_pkg_lookup(pkg, 39, (const uint8_t *)p_loc, strlen(p_loc), &err_span) == -1);
    memcpy(tampered, pkg, pkg_len);
    tampered[0] = 'X';
    assert(asset_pkg_lookup(tampered, pkg_len, (const uint8_t *)p_loc, strlen(p_loc), &err_span)
           == -2);
    memcpy(tampered, pkg, pkg_len);
    put_u32_le(tampered, 8, 2);
    assert(
        asset_pkg_lookup(tampered, pkg_len, (const uint8_t *)p_loc, strlen(p_loc), &err_span) == -3
    );
    memcpy(tampered, pkg, pkg_len);
    put_u32_le(tampered, 8, 1);
    put_u32_le(tampered, 12, 1);
    assert(
        asset_pkg_lookup(tampered, pkg_len, (const uint8_t *)p_loc, strlen(p_loc), &err_span) == -10
    );

    // 9. FMXENC1 corrupted magic / version / truncated-payload corpus
    uint8_t *bad_tbl = (uint8_t *)malloc(enc_len);
    assert(bad_tbl != nullptr);
    static const size_t short_tbl_lens[] = {0, 1, 8, 15};
    for (size_t i = 0; i < sizeof(short_tbl_lens) / sizeof(short_tbl_lens[0]); i++) {
        assert(asset_enc_validate(enc_ptr, short_tbl_lens[i], &glyph_count) == -1);
    }
    assert(asset_enc_lookup(enc_ptr, 0, 0x41U, &gv) == -1);
    static const uint8_t bad_enc_magic[8] = {'X', 'F', 'M', 'X', 'X', 'X', '2', 1};
    for (int i = 0; i < 8; i++) {
        memcpy(bad_tbl, enc_ptr, enc_len);
        bad_tbl[i] = bad_enc_magic[i];
        assert(asset_enc_validate(bad_tbl, enc_len, &glyph_count) == -2);
        assert(asset_enc_lookup(bad_tbl, enc_len, 0x41U, &gv) == -2);
    }
    static const uint16_t bad_enc_versions[] = {0, 2, 0xFFFF};
    for (size_t i = 0; i < sizeof(bad_enc_versions) / sizeof(bad_enc_versions[0]); i++) {
        memcpy(bad_tbl, enc_ptr, enc_len);
        bad_tbl[8] = (uint8_t)(bad_enc_versions[i] & 0xFFU);
        bad_tbl[9] = (uint8_t)(bad_enc_versions[i] >> 8);
        assert(asset_enc_validate(bad_tbl, enc_len, &glyph_count) == -3);
        assert(asset_enc_lookup(bad_tbl, enc_len, 0x41U, &gv) == -3);
    }
    // Truncated index / payload, extreme count, OOB data_offset, unsorted codepoints
    assert(asset_enc_validate(enc_ptr, 16, &glyph_count) == -7);
    assert(asset_enc_validate(enc_ptr, enc_len - 8, &glyph_count) == -7);
    assert(asset_enc_validate(enc_ptr, enc_len - 24, &glyph_count) == -7);
    memcpy(bad_tbl, enc_ptr, enc_len);
    put_u32_le(bad_tbl, 12, 0xFFFFFFFFU);
    assert(asset_enc_validate(bad_tbl, enc_len, &glyph_count) == -7);
    assert(asset_enc_lookup(bad_tbl, enc_len, 0x41U, &gv) == -7);
    memcpy(bad_tbl, enc_ptr, enc_len);
    put_u32_le(bad_tbl, 20, (uint32_t)enc_len);  // entry0 data_offset at EOF
    assert(asset_enc_validate(bad_tbl, enc_len, &glyph_count) == -7);
    memcpy(bad_tbl, enc_ptr, enc_len);
    put_u32_le(bad_tbl, 28, 0x3FU);  // entry1 codepoint == entry0 -> unsorted
    assert(asset_enc_validate(bad_tbl, enc_len, &glyph_count) == -8);
    free(bad_tbl);

    dlclose(crc_handle);
    free(tampered);
    free(pkg);
    printf(
        "[fmx_asset_codec] PASS: 40B FMXPKG1 + FMXSIG1 + fmx_crc32 cross-wheel dep + "
        "FMXENC1 + UTF-8 + cross-format rejection gates\n"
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


def _build_crc32_dep_so(
    fermix1: Path,
    runtime_dir: Path,
    cc: list[str],
    work: Path,
    signing_seed: bytes,
    pubkey_hex: str,
) -> Path:
    """Resolve, pack, verify FMXSIG1, extract, and compile the fmx_crc32 dependency."""
    pkgs = pr.discover_fmxpkgs(REPO_ROOT)
    resolution = pr.resolve_dependency_graph(pkgs)
    assert "fmx_crc32" in resolution.closures["fmx_asset_codec"], (
        "Expected fmx_crc32 in fmx_asset_codec dependency closure"
    )
    dist_dir = work / "dep_dist"
    manifest = pr.pack_registry(
        root=REPO_ROOT,
        out_dir=dist_dir,
        wheel_filter="fmx_asset_codec",
        signing_seed=signing_seed,
    )
    errs = pr.verify_dist(dist_dir, expected_pubkey_hex=pubkey_hex)
    assert not errs, f"Signed dependency dist verification failed: {errs}"
    crc_pkg = next(p for p in manifest["packages"] if p["name"] == "fmx_crc32")
    crc_archive = (dist_dir / crc_pkg["artifact"]["filename"]).read_bytes()
    pr.verify_fmxpkg_signature(
        crc_archive,
        expected_pubkey=bytes.fromhex(pubkey_hex),
        has_untrusted_asm=False,
        declared_caps=crc_pkg["capabilities"]["using"],
    )
    crc_src_bytes = pr.lookup_fmxpkg_entry(crc_archive, "fmx_crc32.fmx")
    assert crc_src_bytes is not None, "fmx_crc32.fmx missing from signed dependency archive"
    crc_src = work / "fmx_crc32_dep.fmx"
    crc_src.write_bytes(crc_src_bytes)
    crc_prefix = work / "fmx_crc32_dep_lib"
    crc_so = work / "libfmx_crc32_dep.so"
    run([str(fermix1), "emit", "--lib", str(crc_src), str(crc_prefix)], cwd=work)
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
            str(crc_prefix.with_suffix(".c")),
            f"-I{runtime_dir}",
            "-o",
            str(crc_so),
        ],
        cwd=work,
    )
    return crc_so


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify fmx_asset_codec wheel end-to-end.")
    parser.add_argument("--fermix1", type=Path, required=True)
    parser.add_argument("--runtime-dir", type=Path, required=True)
    parser.add_argument("--cc", type=str, default="gcc")
    args = parser.parse_args()

    cc = shlex.split(args.cc)
    signing_seed = secrets.token_bytes(pr.ED25519_SEED_LEN)
    pubkey = pr.ed25519_public_key(signing_seed)
    pubkey_hex = pubkey.hex()

    with tempfile.TemporaryDirectory(prefix="fmx_asset_codec_") as td:
        work = Path(td)
        diag = work / "fmx_asset_codec.diag"
        emit_prefix = work / "fmx_asset_codec_lib"

        run([str(args.fermix1), "check", str(FMX_SRC), str(diag)], cwd=work)
        run([str(args.fermix1), "emit", "--lib", str(FMX_SRC), str(emit_prefix)], cwd=work)
        emitted_c = emit_prefix.with_suffix(".c")
        emitted_h = emit_prefix.with_suffix(".h")
        header_text = emitted_h.read_text(encoding="utf-8")
        for token in (
            "typedef uint32_t Codepoint;",
            "FMX_PACKED",
            "FmxPkgHeaderView",
            "FmxEncHeaderView",
        ):
            if token not in header_text:
                raise RuntimeError(f"Missing expected header token `{token}`:\n{header_text}")

        crc_so = _build_crc32_dep_so(
            args.fermix1, args.runtime_dir, cc, work, signing_seed, pubkey_hex
        )

        enc_blob = build_fmxenc1_table(
            [
                (0x3F, b"\x11\x22\x33\x44", 8, 0),
                (0x41, b"\xAA\xBB\xCC\xDD", 8, 0),
                (0x4E2D, b"\xC1\xC2\xC3\xC4\xC5\xC6\xC7\xC8", 16, 1),
                (0xFFFD, b"\xFF\x00\xFF\x00", 8, 2),
                (0x1F600, b"\xE1\xE2\xE3\xE4", 16, 1),
            ]
        )
        pkg_bytes, _meta = pr.sign_fmxpkg_entries(
            [
                ("encoding/glyphs.fmxenc", enc_blob),
                ("locale/zh_CN.txt", "A中😀?".encode()),
                ("meta/bundle.txt", b"fermix-os-p2-asset-bundle\n"),
            ],
            signing_seed=signing_seed,
        )
        pr.verify_fmxpkg_signature(pkg_bytes, expected_pubkey=pubkey)
        pkg_path = work / "test_assets.fmxpkg"
        pkg_path.write_bytes(pkg_bytes)

        bad_legacy = work / "legacy_32_32.fmxpkg"
        bad_legacy.write_bytes(build_legacy_32_32_fmxpkg("a.txt", b"hello"))
        bad_bm_pkg = work / "baremetal_32_64.fmxpkg"
        bad_bm_pkg.write_bytes(build_baremetal_32_64_pkg(b"FMXPKG1\x00", "a.txt", b"hello"))
        bad_bm_osim = work / "baremetal_32_64.fmxosim"
        bad_bm_osim.write_bytes(build_baremetal_32_64_pkg(b"FMXOSIM\x00", "a.txt", b"hello"))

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
                str(emitted_c),
                "-ldl",
                "-o",
                str(host_bin),
            ],
            cwd=work,
        )

        out = run(
            [
                str(host_bin),
                str(pkg_path),
                str(crc_so),
                str(bad_legacy),
                str(bad_bm_pkg),
                str(bad_bm_osim),
            ],
            cwd=work,
        )
        print(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
