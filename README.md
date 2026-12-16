<h3>English | <a href="README.zh-CN.md">简体中文</a></h3>

# Fermix Wheels (`fermix-lang/fermix-wheels`)

[![CI](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml)
[![License: Apache-2.0 OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20OR%20MulanPSL--2.0-blue.svg)](LICENSE)

Real-world systems infrastructure wheels written in **100% pure Fermix** — strictly isolated from the compiler repository ([`fermix-lang/fermix`](https://github.com/fermix-lang/fermix)) behind a versioned toolchain contract ([`TOOLCHAIN.toml`](TOOLCHAIN.toml)).

## Why a Dedicated Wheels Repository?

Fermix follows **Wheel-Driven Dogfooding**: instead of relying on toy unit tests, we continuously build dense, real-world systems libraries (checksums, cryptography, compression codecs, binary/text wire protocols, lock-free/ring structures, and resilient ABI gateways) and stress-test them end-to-end under **ISO C23 (ASan + UBSan + TSan)** and **`#![forbid(unsafe_code)]` Rust** hosts.

Keeping wheels in `fermix-lang/fermix-wheels` rather than inside the compiler repository gives three hard engineering boundaries:

1. **Zero cross-repo glue**: `fermix-wheels` integrates with `fermix-lang/fermix` exclusively through the 40-char (SHA-1) or 64-char (SHA-256) commit SHA pinned in [`TOOLCHAIN.toml`](TOOLCHAIN.toml) and builds the zero-Rust Stage-1 `fermix` compiler directly from the auditable ISO C23 seed.
2. **Real consumer discipline**: Every wheel acts as an external Fermix user—no compiler internals, no `raw(FFI)` / `extern "C"` bypasses in safe business code.
3. **Clean compiler feedback loop**: Any compiler bug exposed while building a wheel must be reduced to a minimal `.fmx` reproduction, reported/fixed in `fermix-lang/fermix`, and adopted here by bumping `TOOLCHAIN.toml`.

## Wheel Catalog (42 Wheels)

| Wheel | Category | Highlights | Verification |
| --- | --- | --- | --- |
| [`wheels/fmx_crc32`](wheels/fmx_crc32/) | Checksums / Integrity | Pure-Fermix IEEE 802.3 CRC-32 & RFC 3720 Castagnoli CRC-32C streaming engine (`resilient` state + `frozen` digest, zero `raw(FFI)`) | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan against official IEEE/RFC vectors & multi-chunk streaming |
| [`wheels/fmx_spsc`](wheels/fmx_spsc/) | Queues / Kernel Primitives | Heapless fixed-capacity SPSC ring queue (`CAP = 64`) with power-of-2 bitmask indexing `idx & (CAP - 1)`, monotonic `u64` cursors, and drop accounting for `fermix-os` VirtIO/log buffering | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (22 adversarial cases, 5,450+ multi-wrap items, `UINT64_MAX` cursor wraparound) |
| [`wheels/fmx_elf64`](wheels/fmx_elf64/) | Binary Formats / Kernel | Pure-Fermix ELF64 header & `PT_LOAD` program header parser/validator with strict overflow, alignment congruence, overlap, entry-point, and W^X enforcement for `fermix-os` K8 | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (29 adversarial cases across x86_64/AArch64/RISC-V & malformed ELF rejections) |
| [`wheels/fmx_utf8`](wheels/fmx_utf8/) | Text / Encoding | Strict RFC 3629 UTF-8 streaming validator & Unicode scalar codepoint decoder with immediate error-position reporting | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (38 adversarial cases: overlong encodings, surrogates `U+D800..U+DFFF`, `>U+10FFFF`, truncated sequences) |
| [`wheels/fmx_base64`](wheels/fmx_base64/) | Encoding / Wire Formats | Zero-alloc RFC 4648 Standard (`+/`) & URL-safe (`-_`) Base64 streaming codec with strict padding and canonical trailing-bit verification | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (30 adversarial cases: RFC 4648 §10 vectors, full 256-byte round-trips, non-canonical & padding attacks) |
| [`wheels/fmx_sha256`](wheels/fmx_sha256/) | Cryptography / Integrity | Pure-Fermix FIPS 180-4 SHA-256 streaming hash engine (`resilient` `Sha256State` + `frozen` `Sha256Digest`, zero `raw(FFI)`) | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan against 5 official NIST FIPS 180-4 vectors (including 1,000,000 × `'a'` & multi-block streaming) |
| [`wheels/fmx_lz4`](wheels/fmx_lz4/) | Compression / Codecs | Standard LZ4 Block Format compressor & decompressor with 4K hash table, overlapping RLE match copy, extended 255-byte lengths, and typed `CodecErr` rejection | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (4 KiB RLE, hand-crafted wire block, 64 KiB structured logs >2x ratio, 64 KiB random, 10 corrupt/undersized stream rejections) |
| [`wheels/fmx_resp`](wheels/fmx_resp/) | Protocols / Wire Formats | Pure-Fermix Redis RESP2 streaming protocol parser supporting SimpleString, Error, Integer, BulkString, Nulls, nested Arrays (depth-guarded), and typed `ParseErr` | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (10 valid commands/nested/half-packet streams + 18 malformed/adversarial inputs) |
| [`wheels/fmx_http1`](wheels/fmx_http1/) | Protocols / Security | Adversarial-hardened RFC 9110/9112 HTTP/1.1 request parser with strict CRLF framing, header span indexing, CL/TE smuggling detection, and NUL-byte rejection | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (5 valid HTTP/1.1 & 1.0 requests + 24 adversarial smuggling, overflow, CRLF, and truncation rejections) |
| [`wheels/fmx_varint_ring`](wheels/fmx_varint_ring/) | Encoding / Ring Buffers | Pure-Fermix Protobuf Varint + ZigZag streaming ring buffer (`CAP = 64`) with static-contract bounds, multi-width casts, and typed `CodecErr` results | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (12+ boundary & malformed cases: `i64::MIN/MAX`, `u64::MAX`, overlong/overflow/truncated varints, multi-wraparound & throughput benchmark) |
| [`wheels/fmx_json`](wheels/fmx_json/) | Protocols / Wire Formats | Zero-alloc RFC 8259 streaming JSON lexer & structural validator (`JsonMode` exhaustive `match`, 64-level nesting stack, and zero-copy `[u8]` slice API) | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan (12 valid payloads, exact depth-64 pass / depth-65 reject, 31 adversarial syntax/escape/number rejections) |
| [`wheels/fmx_hmac_sha256`](wheels/fmx_hmac_sha256/) | Cryptography / Auth | Pure-Fermix RFC 2104 / RFC 4231 HMAC-SHA256 streaming MAC engine with arbitrary-length streaming keys (>64 B auto-hash) and constant-time tag verification | `fermix check`, `fermix emit --lib`, C23 `-Werror` + ASan + UBSan against all 7 official RFC 4231 test cases, 64/65-byte key boundaries, and single-bit tamper rejection |
| [`wheels/fmx_mqtt`](wheels/fmx_mqtt/) | Protocols / Embedded | Drop-in freestanding C89/C99/C23 MQTT 3.1.1/5.0 packet codec (`@bf_get` control flags, `loop(max = 4)` + `@checked_*` Remaining Length, `@no_recursion`, zero-copy PUBLISH view) | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (9 varint boundaries + QoS=1 PUBLISH + 6 Paho-class PoCs) |
| [`wheels/fmx_dns`](wheels/fmx_dns/) | Protocols / Embedded | Drop-in freestanding C89/C99/C23 RFC 1035 micro DNS parser (`@bf_get` flags, `loop(max = 128)` bounded compression-pointer loop defense, `@checked_*` RR bounds, `@no_recursion`) | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (valid A-record + 5 compression-loop/OOB PoCs) |
| [`wheels/fmx_modbus`](wheels/fmx_modbus/) | Protocols / Industrial | Drop-in freestanding C89/C99/C23 Modbus RTU & MBAP TCP frame parser (`loop(max = 256)` CRC-16, `@bf_get` exception bit, `@checked_*` register-range overflow guards, `@no_recursion`) | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (RTU CRC-16 + FC03/FC10/Exception + MBAP TCP + 5 PoCs) |
| [`wheels/fmx_cbor`](wheels/fmx_cbor/) | Protocols / Embedded | Drop-in freestanding C89/C99/C23 RFC 8949 CBOR decoder (`@bf_get` major/info bits, `loop(max = 64)` non-recursive 16-level nesting cap, `@checked_*` payload bounds, `@no_recursion`) | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (nested map/array + u64 + 5 depth/overflow PoCs) |
| [`wheels/fmx_tar`](wheels/fmx_tar/) | Archives / Coreutils | Pure-Fermix freestanding C89/C99/C23 POSIX USTAR 512-byte archive reader & header builder with octal overflow guards and checksum verification (for `fermix-os` initrd) | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (Python `tarfile` USTAR vectors + builder round-trip + 5 adversarial PoCs) |
| [`wheels/fmx_wc`](wheels/fmx_wc/) | Coreutils / Text | Pure-Fermix zero-alloc freestanding POSIX `wc` / `head` / `tail` / `cut` streaming counter and zero-copy line/field span engine | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (1-byte chunked UTF-8 `wc` + `head`/`tail`/`cut` boundaries) |
| [`wheels/fmx_grep`](wheels/fmx_grep/) | Coreutils / Search | Pure-Fermix zero-alloc freestanding `grep` line locator (`-i`/`-c`/`-v`) and non-recursive iterative `glob_match` (`fnmatch`) immune to ReDoS | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (CRLF line spans + `-i`/`-v`/`-c` + pathological `a*a*...b` glob) |
| [`wheels/fmx_hexdump`](wheels/fmx_hexdump/) | Coreutils / Binary | Pure-Fermix zero-alloc freestanding canonical `hexdump -C` line formatter and strict hex encoder/decoder | `fermix check`, freestanding C99/C89 `-Werror`, `--profile=audit`, `emit-lean`, `bindgen-rust`, ASan+UBSan (16B/partial `hexdump -C` + hex round-trip + 5 adversarial PoCs) |
| [`wheels/fmx_can`](wheels/fmx_can/) | Embedded / Automotive | Pure-Fermix zero-alloc freestanding ISO 11898-1 CAN 2.0A/B & CAN-FD frame codec (`@bitfield` arbitration word & FD flags, DLC length table, CRC-15 `0x4599`) | `fermix check`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, ASan+UBSan (CAN 2.0A 8B + CAN-FD 64B + CRC-15 single-bit tamper rejection) |
| [`wheels/fmx_chacha20_poly1305`](wheels/fmx_chacha20_poly1305/) | Cryptography / AEAD | Pure-Fermix zero-alloc freestanding RFC 8439 ChaCha20-Poly1305 AEAD (constant-time 20-round ChaCha20 + radix-$2^{26}$ Poly1305 + constant-time tag verify) | `fermix check`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, ASan+UBSan (official RFC 8439 §2.5.2 & §2.8.2 test vectors + tamper rejection) |
| [`wheels/fmx_kv_handle`](wheels/fmx_kv_handle/) | ABI v1.0.1 RC / Resilient | Flagship `"FMX1"` opaque-handle resilient KV store (`resilient struct KvStore` opaque forward decl + `fermix_vwt_t` VWT + fallible `-> i64 ! KvErr` C ABI) | `fermix check`, `export-h` zero private-field leak audit (`FERMIX_VWT_MAGIC`), freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, ASan+UBSan |
| [`wheels/fmx_baremetal_sync`](wheels/fmx_baremetal_sync/) | Bare-Metal / Concurrency | Pure-Fermix `@align(64)` cache-line ticket lock, `SeqCounter`, `@packed` hardware descriptors (`HwRingDesc`/`IdtGateDesc`), `@offset_of`/`@alignof`, `static var` under `raw(Mem)`, audited `@asm`/`@global_asm`, `@interrupt`/`@naked` handlers, `E2` stack closures, `E4` capability aliases, and direct `emit --lib` `FmxClosure` + `type` aliases | `fermix check`, `emit --lib` header audit (`FmxClosure`/`FMX_PACKED`/`typedef`), freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (`@global_asm` marker + 256-entry IDT vector boundary dogfood) |
| [`wheels/fmx_asset_codec`](wheels/fmx_asset_codec/) | Assets / Encoding | Pure-Fermix arch-independent `FMXPKG1` read-only asset bundle verifier (`O(log N)` TOC + IEEE CRC-32) and `FMXENC1` Unicode glyph/encoding table codec + RFC 3629 UTF-8 stepper for `fermix-os#27` | `fermix check`, `emit --lib` header audit, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan against real `pack_registry.py` `FMXPKG1` blobs |
| [`wheels/fmx_str_fmt`](wheels/fmx_str_fmt/) | Text / Formatting | Zero-alloc byte-slice search/trim helpers and overflow-checked decimal/hex integer formatting & parsing (`fmt_u64_dec`, `fmt_i64_dec`, `fmt_u64_hex`, `parse_*`) | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (`INT64_MIN`/`UINT64_MAX` & overflow gates) |
| [`wheels/fmx_arena_pool`](wheels/fmx_arena_pool/) | Memory / Allocators | Zero-heap freestanding aligned `BumpArena` (with scoped `arena_mark`/`arena_restore`) and 64-slot generational `SlabPool` preventing double-free & stale handles | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (alignment, OOM, and generation-bump gates) |
| [`wheels/fmx_hashmap`](wheels/fmx_hashmap/) | Collections / Data Structures | Zero-heap 64-slot open-addressing `HashMap64` with splitmix64 key mixing, tombstone reuse, and FNV-1a 64-bit byte-slice hashing | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (FNV-1a vectors, full/update, tombstone churn) |
| [`wheels/fmx_ini_toml`](wheels/fmx_ini_toml/) | Config / Parsers | Zero-alloc INI & TOML-subset configuration parser (`[section]`, `key = value`, `#`/`;` comments, quoted strings, zero-copy `IniSpan`, typed `bool`/`i64` decoders) | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (section/key lookups + 6 syntax rejections) |
| [`wheels/fmx_net_pkt`](wheels/fmx_net_pkt/) | Networking / Parsers | Zero-alloc freestanding Ethernet II, ARP, IPv4, UDP, and TCP header parsers plus RFC 1071 ones'-complement Internet checksum (`net_inet_checksum`, `net_parse_*`) | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (RFC 1071 vectors + Eth/ARP/IPv4/UDP/TCP bounds) |
| [`wheels/fmx_time`](wheels/fmx_time/) | Time / Calendar | Zero-alloc Howard Hinnant UTC civil-date <-> Unix epoch conversion (leap years 1970–9999, Y2038-safe `i64`) and RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) formatter & parser | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (1970/2000/Y2038/9999 round-trips + Feb 29 guards) |
| [`wheels/fmx_cli_args`](wheels/fmx_cli_args/) | CLI / Parsers | Zero-alloc freestanding command-line byte-stream tokenizer supporting `--key=value`, `--flag`, `-k`, `--` terminator, and single/double-quoted tokens | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (mixed flags/quoted/`--` + unclosed/junk rejections) |
| [`wheels/fmx_sort`](wheels/fmx_sort/) | Algorithms / Sorting | Zero-alloc in-place iterative heapsort (`sort_i64_heap`), insertion sort (`sort_i64_insertion`), `is_sorted_i64`, and binary search (`bsearch_i64`, `lower_bound_i64`, `upper_bound_i64`) | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (`INT64_MIN`/`MAX` + duplicates + 256-item stress) |
| [`wheels/fmx_path`](wheels/fmx_path/) | Filesystem / Paths | Zero-alloc capability-safe path normalization (`path_normalize`, `path_dirname`, `path_basename`, `path_ext`, `path_has_traversal`), rejecting `..` escape, ambient `/`, and NUL bytes | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (normalization + dotfile ext + traversal/NUL gates) |
| [`wheels/fmx_csv`](wheels/fmx_csv/) | Parsers / Data | Zero-alloc RFC 4180 streaming CSV row/field iterator (`csv_next_field`, `csv_unescape_field`) supporting quoted fields, doubled `""` quotes, and CRLF/LF endings | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (multi-row CRLF/LF/embedded newlines + quote/CR rejections) |
| [`wheels/fmx_lz4_block`](wheels/fmx_lz4_block/) | Compression / Codec | Production-grade slice-based freestanding LZ4 Block codec (`lz4_decompress_safe`, `lz4_compress_default`, `lz4_compress_bound`) leveraging `@copy_slice`/`@move_slice`/`@fill_slice` + dominated interval BCE with CVE-2014-4611/CVE-2021-3520 defenses | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (64 KiB logs/random round-trips, RLE/small-offset overlap, 12 CVE/adversarial gates) |
| [`wheels/fmx_xxhash`](wheels/fmx_xxhash/) | Hashing / Checksums | Zero-alloc freestanding XXH32 & XXH64 non-cryptographic checksums (`xxh32`, `xxh64`) leveraging dominated interval BCE over 16B/32B stripe loops | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (Cyan4973 sanity vectors 0..222B + ASCII) |
| [`wheels/fmx_bitset`](wheels/fmx_bitset/) | Collections / Allocators | Zero-alloc slice-backed bitset & bitmap frame allocator (`bitset_clear_all`, `bitset_set_all`, `bitset_popcount`, `bitset_find_first_zero`/`one`, `bitset_set_range`, `bitset_and_into`/`or_into`) using `@fill_slice` + dominated interval BCE | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (bulk fill, SWAR popcount, range/OOB/bitwise gates) |
| [`wheels/fmx_url`](wheels/fmx_url/) | Networking / Parsers | Zero-alloc RFC 3986 URI/URL parser (`url_parse` with IPv6 `[::1]` & port validation) and strict percent-encoder/decoder (`url_percent_encode`, `url_percent_decode` using `@copy_slice`) | `fermix check`, `emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (IPv6/port/query/frag + percent round-trip + 10 adversarial gates) |
| [`wheels/fmx_dsp_filter`](wheels/fmx_dsp_filter/) | FPGA / DSP | Freestanding HLS-compatible Q15/Q31 fixed-point FIR & Direct Form I IIR biquad filter kernels (`dsp_fir_q15_*`, `dsp_fir_q31_*`, `dsp_biquad_q15_*`, `dsp_biquad_q31_*`) using `@sat_mul`/`@sat_add`/`@sat_clamp` and bounded `loop(max = N)` | `fermix check`, `emit --lib`, freestanding C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (impulse/step, saturation & `post_shift` gates) |
| [`wheels/fmx_axi_stream`](wheels/fmx_axi_stream/) | FPGA / Interconnect | Freestanding HLS-compatible AMBA 4 AXI4-Stream `@packed frozen struct` beat/frame codec (`AxisBeat64` 15B, `AxisFrameHeader` 11B), TLAST/TKEEP packing, bounded `AxisFifo32`, and 2-register `AxisSkidBuf` backpressure pipeline | `fermix check`, `emit --lib`, freestanding C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (`@packed` layout, frame round-trip, FIFO drop & skid-buffer cycle gates) |
| [`wheels/fmx_pid_fixed`](wheels/fmx_pid_fixed/) | FPGA / Control | Freestanding HLS-compatible saturating anti-windup Q16.16 fixed-point PID controller (`pid_q16_*`) with conditional integration, derivative-on-measurement, bump-less MANUAL<->AUTO switching, and bounded batch stepping | `fermix check`, `emit --lib`, freestanding C99/C23 LP64 + `-m32` ILP32 `-Werror`, C23 ASan+UBSan (zero derivative kick, anti-windup, bumpless switch & closed-loop convergence) |

## FMXPKG Registry Packaging

Every wheel declares standardized `FMXPKG/1` metadata in `fmxpkg.toml` (`name`, SemVer `version`, `entrypoints`, and `capabilities.using`). Run `scripts/pack_registry.py` to build byte-for-byte deterministic `FMXPKG1` binary containers (8-byte magic `"FMXPKG1\0"`, IEEE CRC-32, 8-byte-aligned payloads, and pre-sorted `O(log N)` TOC compatible with `fermix-os`) alongside `dist/manifest.json` and `dist/SHA256SUMS`:

```bash
python3 scripts/pack_registry.py
python3 scripts/pack_registry.py --verify-dist
```

`--verify-dist` enforces canonical deterministic `manifest.json` ordering, strict `SHA256SUMS` coverage/ordering/path hygiene, capability/`c_stds`/SemVer validation, and byte-level TOC/payload SHA-256/CRC-32 cross-checks.

## Quick Start

Requires Python 3.11+ and a C23-capable compiler (`gcc`, `clang`, or `zig cc`) on `PATH` (or `CC`) — **zero Rust required** to bootstrap `fermix` and run C23 wheel suites.

```bash
# 1. Governance & harness unit tests
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 2. Bootstrap pinned Stage-1 fermix from TOOLCHAIN.toml and verify all wheels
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
