<h3>English | <a href="README.zh-CN.md">简体中文</a></h3>

# Fermix Wheels (`fermix-lang/fermix-wheels`)

[![CI](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml)
[![License: Apache-2.0 OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20OR%20MulanPSL--2.0-blue.svg)](LICENSE)

Real-world systems infrastructure wheels written in **100% pure Fermix** — strictly isolated from the compiler repository ([`fermix-lang/fermix`](https://github.com/fermix-lang/fermix)) behind a versioned toolchain contract ([`TOOLCHAIN.toml`](TOOLCHAIN.toml)).

## Why a Dedicated Wheels Repository?

Fermix follows **Wheel-Driven Dogfooding**: instead of relying on toy unit tests, we continuously build dense, real-world systems libraries (checksums, cryptography, compression codecs, binary/text wire protocols, lock-free/ring structures, and resilient ABI gateways) and stress-test them end-to-end under **ISO C23 (ASan + UBSan + TSan)** and **`#![forbid(unsafe_code)]` Rust** hosts.

Keeping wheels in `fermix-lang/fermix-wheels` rather than inside the compiler repository gives three hard engineering boundaries:

1. **Zero cross-repo glue**: `fermix-wheels` integrates with `fermix-lang/fermix` exclusively through the 40-char commit SHA pinned in [`TOOLCHAIN.toml`](TOOLCHAIN.toml) and builds the zero-Rust Stage-1 `fermix1` compiler directly from the auditable ISO C23 seed.
2. **Real consumer discipline**: Every wheel acts as an external Fermix user—no compiler internals, no `raw(FFI)` / `extern "C"` bypasses in safe business code.
3. **Clean compiler feedback loop**: Any compiler bug exposed while building a wheel must be reduced to a minimal `.fmx` reproduction, reported/fixed in `fermix-lang/fermix`, and adopted here by bumping `TOOLCHAIN.toml`.

## Wheel Catalog

| Wheel | Category | Highlights | Verification |
| --- | --- | --- | --- |
| [`wheels/fmx_crc32`](wheels/fmx_crc32/) | Checksums / Integrity | Pure-Fermix IEEE 802.3 CRC-32 & RFC 3720 Castagnoli CRC-32C streaming engine (`resilient` state + `frozen` digest, zero `raw(FFI)`) | `fermix1 check`, `fermix1 emit --lib`, C23 `-Werror` + ASan + UBSan against official IEEE/RFC vectors & multi-chunk streaming |

## Quick Start

Requires Python 3.11+ and a C23-capable compiler (`gcc`, `clang`, or `zig cc`) on `PATH` (or `CC`) — **zero Rust required** to bootstrap `fermix1` and run C23 wheel suites.

```bash
# 1. Governance & harness unit tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 2. Bootstrap pinned Stage-1 fermix1 from TOOLCHAIN.toml and verify all wheels
python3 scripts/verify_wheels.py

# Or test against an unpushed local checkout of fermix-lang/fermix:
python3 scripts/verify_wheels.py --fermix-dir ../fermix
```

## Contributing & Governance

- Operational rules for contributors and AI agents: [AGENTS.md](AGENTS.md)
- Organization governance & community health defaults: [`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE](LICENSE))
- Mulan Permissive Software License, Version 2 ([LICENSE-MULAN](LICENSE-MULAN))
