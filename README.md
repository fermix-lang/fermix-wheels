<h3>English | <a href="README.zh-CN.md">简体中文</a></h3>

# Fermix Wheels (`fermix-lang/fermix-wheels`)

> **Note / 说明** *(last synced at commit `a9b0d55` / 最后同步基线：`a9b0d55`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

[![CI](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml)
[![License: Apache-2.0 WITH LLVM-exception OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20WITH%20LLVM--exception%20OR%20MulanPSL--2.0-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25446058.svg)](https://doi.org/10.5281/zenodo.25446058)

Real-world systems infrastructure wheels written in **100% pure Fermix**, isolated from the compiler repository ([`fermix-lang/fermix`](https://github.com/fermix-lang/fermix)) behind a versioned toolchain contract ([`TOOLCHAIN.toml`](TOOLCHAIN.toml)).

## Why a Dedicated Wheels Repository?

Fermix follows **Wheel-Driven Dogfooding**: every wheel is verified end-to-end under **ISO C23 (ASan + UBSan + TSan)** and zero-Cargo `#![no_std]` `rustc` bindgen checks (when `rustc >= 1.82` is available).

1. **Zero cross-repo glue**: Integrates with `fermix-lang/fermix` solely via the 40-char (SHA-1) or 64-char (SHA-256) commit SHA pinned in [`TOOLCHAIN.toml`](TOOLCHAIN.toml) to bootstrap the zero-Rust Stage-1 `fermix` compiler.
2. **Real consumer discipline**: No compiler internals and no `raw(FFI)` / `extern "C"` bypasses in safe wheel business code.
3. **Clean feedback loop**: Compiler defects exposed here are reduced to minimal `.fmx` repros, fixed in `fermix-lang/fermix`, and adopted by bumping `TOOLCHAIN.toml`.

## Quick Verify

Requires Python 3.11+ and a C23-capable compiler (`gcc`, `clang`, or `zig cc`) — **zero Rust required**.

```bash
# Governance gate & harness unit tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# Validate FMXPKG manifests, dependencies, and deterministic pack roundtrip
python3 scripts/validate_fmxpkg.py

# Bootstrap pinned Stage-1 fermix from TOOLCHAIN.toml and verify all wheels
python3 scripts/verify_wheels.py

# Optional: test against an unpushed local fermix checkout
python3 scripts/verify_wheels.py --fermix-dir ../fermix
```

## Wheel Catalog Summary (62 Pure-Fermix Wheels)

| Category | Wheels |
| --- | --- |
| Checksums / Hashing (4) | [`fmx_crc32`](wheels/fmx_crc32/), [`fmx_sha256`](wheels/fmx_sha256/), [`fmx_xxhash`](wheels/fmx_xxhash/), [`fmx_blake3`](wheels/fmx_blake3/) |
| Cryptography / Auth (6) | [`fmx_hmac_sha256`](wheels/fmx_hmac_sha256/), [`fmx_chacha20_poly1305`](wheels/fmx_chacha20_poly1305/), [`fmx_x25519`](wheels/fmx_x25519/), [`fmx_ed25519`](wheels/fmx_ed25519/), [`fmx_aes_gcm`](wheels/fmx_aes_gcm/), [`fmx_hkdf`](wheels/fmx_hkdf/) |
| Compression / Encoding / Text (10) | [`fmx_lz4`](wheels/fmx_lz4/), [`fmx_lz4_block`](wheels/fmx_lz4_block/), [`fmx_deflate`](wheels/fmx_deflate/), [`fmx_utf8`](wheels/fmx_utf8/), [`fmx_base64`](wheels/fmx_base64/), [`fmx_varint_ring`](wheels/fmx_varint_ring/), [`fmx_str_fmt`](wheels/fmx_str_fmt/), [`fmx_csv`](wheels/fmx_csv/), [`fmx_regex_nfa`](wheels/fmx_regex_nfa/), [`fmx_cli_args`](wheels/fmx_cli_args/) |
| Protocols / Wire Formats (13) | [`fmx_resp`](wheels/fmx_resp/), [`fmx_http1`](wheels/fmx_http1/), [`fmx_json`](wheels/fmx_json/), [`fmx_mqtt`](wheels/fmx_mqtt/), [`fmx_dns`](wheels/fmx_dns/), [`fmx_modbus`](wheels/fmx_modbus/), [`fmx_cbor`](wheels/fmx_cbor/), [`fmx_net_pkt`](wheels/fmx_net_pkt/), [`fmx_url`](wheels/fmx_url/), [`fmx_protobuf_wire`](wheels/fmx_protobuf_wire/), [`fmx_msgpack`](wheels/fmx_msgpack/), [`fmx_slip_cobs`](wheels/fmx_slip_cobs/), [`fmx_ini_toml`](wheels/fmx_ini_toml/) |
| Coreutils / Kernel / ABI (12) | [`fmx_spsc`](wheels/fmx_spsc/), [`fmx_elf64`](wheels/fmx_elf64/), [`fmx_tar`](wheels/fmx_tar/), [`fmx_wc`](wheels/fmx_wc/), [`fmx_grep`](wheels/fmx_grep/), [`fmx_hexdump`](wheels/fmx_hexdump/), [`fmx_can`](wheels/fmx_can/), [`fmx_baremetal_sync`](wheels/fmx_baremetal_sync/), [`fmx_kv_handle`](wheels/fmx_kv_handle/), [`fmx_asset_codec`](wheels/fmx_asset_codec/), [`fmx_path`](wheels/fmx_path/), [`fmx_time`](wheels/fmx_time/) |
| Memory / Collections / Storage (8) | [`fmx_arena_pool`](wheels/fmx_arena_pool/), [`fmx_hashmap`](wheels/fmx_hashmap/), [`fmx_dag_arena`](wheels/fmx_dag_arena/), [`fmx_sort`](wheels/fmx_sort/), [`fmx_bitset`](wheels/fmx_bitset/), [`fmx_bloom_filter`](wheels/fmx_bloom_filter/), [`fmx_interval_tree`](wheels/fmx_interval_tree/), [`fmx_bplus_pager`](wheels/fmx_bplus_pager/) |
| FPGA / DSP / Control (3) | [`fmx_dsp_filter`](wheels/fmx_dsp_filter/), [`fmx_axi_stream`](wheels/fmx_axi_stream/), [`fmx_pid_fixed`](wheels/fmx_pid_fixed/) |
| Formal / Math / VM / Media (6) | [`fmx_lean4_kernel`](wheels/fmx_lean4_kernel/), [`fmx_biguint`](wheels/fmx_biguint/), [`fmx_rv32i_vm`](wheels/fmx_rv32i_vm/), [`fmx_wasm_interp`](wheels/fmx_wasm_interp/), [`fmx_png`](wheels/fmx_png/), [`fmx_ttf`](wheels/fmx_ttf/) |

Each wheel carries a `wheel.toml`, standardized `fmxpkg.toml`, and standalone `verify.py`.

## FMXPKG Package & OS Asset Registry

This repo is a versioned `FMXPKG/1` source consumed by `fermix` and `fermix-os` (schema & CLI details: [docs/FMXPKG.md](docs/FMXPKG.md)):

| Root | Contents |
| --- | --- |
| `wheels/` | 62 pure-Fermix systems libraries / dogfooding wheels |
| `userspace/` | `fermix-os` L1 static ELF64 userspace packages (`fmx_os_wc`, `fmx_os_grep`, `fmx_os_hexdump`, `fmx_os_sha256sum`, `fmx_os_tar`, `fmx_os_base64`, `fmx_os_crc32`) |
| `assets/` | Arch-independent read-only OS asset bundles (`fmx_os_fonts`, `fmx_os_encoding`, `fmx_os_locale`, `fmx_os_desktop`) |

```bash
# Build & verify deterministic signed 40B/40B FMXPKG1 + FMXSIG1 containers
python3 scripts/pack_registry.py --ephemeral-key
python3 scripts/pack_registry.py --verify-dist --pubkey-hex <64-hex>
```

Both `scripts/pack_registry.py` and `scripts/validate_fmxpkg.py` use only the Python standard library.

## Releases & Versioning

- **Repository release tags** use CalVer with a compatibility suffix: **`vYYYY.MM.DD-<compat>`** (first release tag: **`v2026.12.29-abi1`**, matching `tags: ["v*.*.*"]`). Individual `fmxpkg.toml` manifests retain strict SemVer (`package.version`).
- **Release workflow (`.github/workflows/release.yml`)** runs on a daily schedule (`45 20 * * *` UTC), `tags: ["v*.*.*"]`, and `workflow_dispatch`.

## Contributing & Governance

- **AI agents & contributors**: read [AGENTS.md](AGENTS.md) before making changes (hard boundaries, pure-Fermix rules, and local verification gates).
- **Dual-lane PR governance**: human PRs only require a non-empty title and body (formatting hints are advisory); agent/bot PRs enforce strict Conventional Commits, `<details><summary>简体中文</summary>` before `## Summary`, and `## Verification` checklists.
- **Organization governance**: [`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## License & Trademark

Dual-licensed under Apache License, Version 2.0 with LLVM Exceptions ([LICENSE](LICENSE)) or Mulan Permissive Software License, Version 2 ([LICENSE-MULAN](LICENSE-MULAN)).  
Use of the Fermix name and logos is governed by the [Fermix Trademark Policy](https://github.com/fermix-lang/.github/blob/main/TRADEMARK.md).
