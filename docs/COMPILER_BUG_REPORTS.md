# fermix1 Compiler Bug & Gap Reports (#29 / lane:agent-2)

> **Note / 说明** *(last synced at commit `a9b0d55` / 最后同步基线：`a9b0d55`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

Historical snapshot — toolchain under test during `#29`: `fermix-lang/fermix@bc38c7a33cd621a8a26fc303207d3312b7c76237`
(Stage-1 seed `bootstrap = "seed"`, 45-wheel pass). At `a9b0d55`, `TOOLCHAIN.toml` pins
`fermix-lang/fermix@20355bf0d83a055f09be2f8d7523b577fe1bb98e`; findings below have not been re-verified against that newer pin.

All wheel business logic (`wheels/*/*.fmx`) remains pure Fermix with
`forbid_raw_ffi = true`; no `raw(FFI)`, `using(FFI)`, `extern "C"`, or `as *void`
workaround was introduced for any compiler finding below.

## Summary

| ID | Severity | Area | Status |
| --- | --- | --- | --- |
| OBS-1 | Observation (BCE guard shape) | `@flatten` + bounds-check elimination | Documented minimal repro; migrated wheel uses explicit cursor guard |
| OBS-2 | Environment note (not a compiler bug) | C23 host/bootstrap toolchain | GCC 13.3 lacks `-std=c23`; used clang 17 for local verification |

No miscompilation, wrong-code generation, crash, or ABI-export defect was
observed in this round. The wheels added in W2 pass `fermix check`,
`emit --lib`, freestanding C89/C99/C23 LP64 + `-m32` ILP32 compilation with
`-Wall -Wextra -Werror`, and C23 ASan+UBSan execution.

---

## OBS-1: `@flatten` rejects an equivalent guarded `usize` bounds expression (E6001)

- **Triggering wheel**: `wheels/fmx_xxhash/fmx_xxhash.fmx`
  (`read_u32_le` / `read_u64_le`, hot pure helpers marked `@flatten` during W1).
- **Actual behavior**: `fermix1 check` fails with `E6001`:

  ```text
  line 36: error[E6001] in `read_u32_le`: `@flatten` function `read_u32_le`
  blocked by unguarded or wrapping index interval (Blocker 4: Top interval / bounds trap)
    36 |         let b1: u32 = buf[pos + 1] as u32;
  ```

- **Minimal `.fmx` reproduction**:

  ```fmx
  module bce_repro;

  @no_recursion
  @flatten
  fn read_u32_le(buf: [u8], pos: usize) -> u32 {
      if pos <= buf.len && 4 <= buf.len - pos {
          let b0: u32 = buf[pos] as u32;
          let b1: u32 = buf[pos + 1] as u32;
          let b2: u32 = buf[pos + 2] as u32;
          let b3: u32 = buf[pos + 3] as u32;
          return b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
      }
      return 0;
  }
  ```

  Command: `fermix1 check bce_repro.fmx`.

- **Expected behavior**: The guard `pos <= buf.len && 4 <= buf.len - pos`
  mathematically proves `pos + 3 < buf.len` without wrapping. Equivalent
  explicit cursor guards (`pos + 4 <= buf.len` or
  `pos < buf.len && pos + 4 <= buf.len`) are accepted by the same `@flatten`
  pass. Ideally the BCE pass should normalize subtraction-form guards into the
  same dominated interval as addition-form guards, or emit the diagnostic with
  the suggested normalized guard.
- **Workaround used**: Rewrote the guard as the explicit cursor guard
  `if pos + 4 <= buf.len` (and `pos + 8 <= buf.len` for the 64-bit helper);
  `fermix1 check`, all freestanding C std builds and C23 ASan+UBSan now pass.
  No FFI or semantic weakening was used.

---

## Coverage exercised in this round (W1 + W2)

- **W1 modernization** (C23 ASan+UBSan re-verified per wheel):
  - `fmx_json`: `json_summary(in st: JsonScanner)` zero-copy borrow of the
    624-byte state; `@flatten` hot classifiers.
  - `fmx_varint_ring`: `ring_len` / `ring_free` / `ring_peek_at` migrated to
    `in` borrow; verifier updated to pass `const VarintRing *`.
  - `fmx_axi_stream`: exported read-only beat/FIFO/skid queries migrated to
    `in` borrow (`AxisBeat64` 15B, `AxisFifo32`, `AxisSkidBuf`).
  - `fmx_resp`: removed stale Subagent/bug note; internal token helpers use
    `in` borrow + `@flatten`.
  - `fmx_xxhash`: `@flatten` on hot stripe/round helpers with explicit cursor
    guards (`pos + 4 <= buf.len` / `pos + 8 <= buf.len`).
- **W2 new adversarial wheels** (each pure Fermix, `forbid_raw_ffi = true`):
  - `fmx_protobuf_wire`: 10-byte Varint overlong/10th-byte overflow, truncated
    varint, field-number 0 / >2^29-1, wire 6/7 and group 3/4 rejection,
    length-delimited overflow, fixed32/64 truncation, 256-field step budget.
  - `fmx_msgpack`: big-endian uint/int/float widths, fixint/fixmap/fixarray/
    fixstr, str8/16/32, bin8/16/32, ext/fixext, reserved `0xC1`, oversized
    container counts (>64), 16-level iterative nesting cap, trailing bytes.
  - `fmx_bloom_filter`: FNV-1a + splitmix64 double hashing, `k` range 1..8,
    empty-bitset/size-mismatch gates, duplicate-insert newly-set count,
    union/popcount, slice canary bytes untouched.
- **Cross-language ABI checks**: every wheel emits `--profile=freestanding`
  C89/C99/C23, compiles with `-Wall -Wextra -Werror`, and passes the harness
  LP64 + `-m32` ILP32 header probe.

## OBS-2: GCC 13.3 does not accept `-std=c23` (environment note)

- Local host image ships GCC 13.3.0, which rejects `-std=c23`
  (`unrecognized command-line option '-std=c23'; did you mean '-std=c2x'?`).
- `scripts/bootstrap_compiler.py --cc clang` and
  `scripts/verify_wheels.py --cc clang` were used with Clang 17 (which accepts
  `-std=c23`) to bootstrap `fermix1`, compile C23 artefacts, and run ASan+UBSan.
- Clang 17 also rejects the pre-existing `fmx_cbor` C89 `-pedantic` header probe
  with `-Wc99-extensions` (from system `stdint.h` `INT32_C` empty macro args);
  the full 45-wheel pass used `CC="clang -Wno-c99-extensions"` without changing
  any wheel source to accommodate it.
- This is a host toolchain version constraint, not a `fermix1` compiler defect.
