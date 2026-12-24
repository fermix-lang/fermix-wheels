# Nightly Differential Fuzzing & Tiered Canary Validation

This document covers the off-peak fuzzing pipeline introduced for `#101` and the
canary-tier validation contract for `fermix-wheels` (62 wheels + 7 userspace
packages = 69 packages).

## 1. Nightly Differential Fuzzing

Workflow: [`.github/workflows/nightly-diff-fuzz.yml`](../.github/workflows/nightly-diff-fuzz.yml)
(daily cron `17 3 * * *` UTC and `workflow_dispatch`; does **not** run on daytime PRs).

Harness: [`scripts/nightly_diff_fuzz.py`](../scripts/nightly_diff_fuzz.py)

Every target is compiled to C under `-fsanitize=address,undefined -fno-omit-frame-pointer`
with `fermix_trap_code` wired to `abort()`, and fed a deterministic length-prefixed
batch of seed inputs plus mutated payloads (`truncate`, `bit_flip`, `byte_flip`,
`magic_corrupt`, `oversized_count`, `append_garbage`, `splice_or_zero`).

### Target & Oracle Matrix

| Priority | Wheel | Reference Oracle | Behavior When Oracle Absent |
| --- | --- | --- | --- |
| P1 | `fmx_lean4_kernel` | Real `leanprover/lean4:v4.36.0` (`Lean.readModuleData`) | Skipped honestly; ASan/UBSan crash-freedom + real `m4_lean436_sample.olean` seed still checked |
| P2 | `fmx_deflate` | Python stdlib `zlib` (`wbits=-15`) | Always available |
| P2 | `fmx_png` | Stdlib PNG signature/chunk/CRC-32/`zlib` check + optional `Pillow` | Falls back to stdlib oracle; notes `pillow skipped` |
| P2 | `fmx_ttf` | Optional `fontTools` + ASan/UBSan crash-freedom | Notes `fontTools skipped` |
| P2 | `fmx_wasm_interp` | Optional `wasm-validate` (`wabt`) + timeout-guarded `wasm_exec` | Notes `wasm-validate skipped` |
| P2 | `fmx_rv32i_vm` | Bounded 256-step execution + ASan/UBSan crash-freedom | No external oracle required |

### Bidirectional Semantics (`fmx_lean4_kernel`)

- `kernel_accept && !lean_accept` (`false_accept`): **hard failure** (soundness risk), reproducer saved under `fuzz-out/failures/`.
- `is_seed && !kernel_accept && lean_accept` (`seed_false_reject`): **hard failure**, reproducer saved.
- `!is_seed && !kernel_accept && lean_accept` (`stricter_reject`): counted in `divergences` because `fmx_lean4_kernel` enforces stricter checks (e.g., non-NUL padding in `lean_version`, static arena bounds) than Lean's C++ loader. Pass `--strict-bidirectional` to turn these into hard failures.

### Local Reproduction

```bash
# Corpus + batch codec sanity check (no C compiler needed)
python3 scripts/nightly_diff_fuzz.py --dry-run-corpus --seed 20261224 --iters 50

# Full run with gcc/clang + bootstrapped fermix1
python3 scripts/nightly_diff_fuzz.py --seed 20261224 --iters 200 --out-dir fuzz-out
```

## 2. Tiered Canary Validation

Manifest: [`scripts/canary_wheels.toml`](../scripts/canary_wheels.toml)

`scripts/verify_wheels.py` accepts `--tier {canary,full}` and defaults to
`full` so existing CI behavior remains unchanged unless explicitly opted in.

| Wheel | Domain | Why Selected |
| --- | --- | --- |
| `fmx_lean4_kernel` | `formal` | Largest wheel, Arena, `.olean` validator/decoder, `lib` ABI |
| `fmx_deflate` | `compression` | Core RFC 1951 decompressor used by media/asset codecs |
| `fmx_png` | `media` | Combines CRC-32, zlib/Deflate, and scanline filters |
| `fmx_ttf` | `media` | Binary SFNT table parser with bounds/overflow defense |
| `fmx_wasm_interp` | `vm` | LEB128 decoder, validator, and stack interpreter |
| `fmx_rv32i_vm` | `vm` | RV32I ISA emulator with memory bounds and traps |
| `fmx_sha256` | `crypto` | FIPS 180-4 hash underpinning signatures & userspace |
| `fmx_ed25519` | `crypto` | RFC 8032 signatures & 256-bit arithmetic |
| `fmx_crc32` | `checksums` | Foundational checksum engine across containers & userspace |
| `fmx_asset_codec` | `assets` | Cross-repo `fermix-os` `FMXPKG1`/`FMXENC1` codec (`lib` ABI) |

### PR-Canary vs Nightly-Full Trade-offs

- **PR-canary (`--tier canary`)**: Runs 10 representative wheels (~14% of the 69 packages) covering compiler codegen patterns (Arena, crypto arithmetic, bitwise VMs, binary parsers, `lib` vs `export-h` ABIs). Cuts per-PR C23/ILP32/ASan turnaround sharply while catching most compiler regressions early.
- **Full (`--tier full`, current default)**: Validates all 62 wheels + 7 userspace packages. Recommended for `main` pushes, releases, and compiler `TOOLCHAIN.toml` bumps; PR CI should stay on `full` until measured queue/latency justifies switching routine PRs to `canary` + nightly `full`.
