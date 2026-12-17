# FMXPKG Versioned Package & OS Asset Specification

**English | [简体中文](FMXPKG.zh-CN.md)**

This document defines the versioned `FMXPKG/1` manifest and registry index consumed by
`fermix` and `fermix-os`. All tooling is implemented with the Python standard library only —
zero external Python packages, zero Rust/Cargo, and fully compatible with the pure C runtime
(`runtime/fermix_std.{c,h}`) bootstrapped from `TOOLCHAIN.toml`.

## 1. Repository Layout

| Root | Purpose | Packages |
| --- | --- | --- |
| `wheels/` | Pure-Fermix systems libraries / dogfooding wheels | 59 wheels, each with `wheel.toml` + `fmxpkg.toml` |
| `userspace/` | `fermix-os` L1 static ELF64 userspace software source | First batch of L1 commands |
| `assets/` | Architecture-independent read-only `fermix-os` asset bundles | First batch of font / encoding / locale / desktop bundles |

Every package directory contains `fmxpkg.toml` whose `package.name` equals the directory name.
`scripts/pack_registry.py` discovers `wheels/*/fmxpkg.toml`, `userspace/*/fmxpkg.toml`, and
`assets/*/fmxpkg.toml` and rejects duplicate package names across roots.

## 2. `fmxpkg.toml` Schema (`FMXPKG/1`)

Required core fields are unchanged from the initial registry format:

```toml
[package]
format = "FMXPKG/1"
name = "fmx_os_wc"
version = "0.1.0"                 # strict SemVer
kind = "userspace"                # library | bare-metal | userspace | asset | tool
category = "coreutils"
license = "Apache-2.0 OR MulanPSL-2.0"
description = "..."

[entrypoints]
source = "fmx_os_wc.fmx"          # relative POSIX path inside the package directory
verifier = "verify.py"            # standalone zero-dependency verifier
abi_header = "export-h"           # export-h | lib | none (none only for kind = "asset")

[capabilities]
using = []                        # sorted, deduplicated capability names
forbid_raw_ffi = true
freestanding = true
c_stds = ["c89", "c99", "c23"]    # canonical c89/c99/c23 order

[targets]
platforms = ["fermix-os"]         # target OS / execution platform tokens
arches = ["aarch64", "riscv64", "x86_64"]
abis = ["fmx-abi-1"]              # FMX ABI version tokens
runtime = "fermix_std"            # fermix_std (pure C runtime) | none (data-only asset)

[dependencies]
fmx_cli_args = ">=0.1.0, <0.2.0"
fmx_wc = { version = "^0.1.0", optional = false }

[os]
component = "userspace"           # userspace | asset (must match kind when kind is one of them)
group = "coreutils"
```

### 2.1 Dependency Constraints

- Dependency keys are package names matching `^[a-z][a-z0-9_]*$`; self-dependencies are rejected.
- Constraints support SemVer comparators: `=`, `==`, `!=`, `>`, `>=`, `<`, `<=`, `^` (caret),
  `~` (tilde), partial wildcards such as `1.2.x` / `1.x`, comma-separated AND groups, and
  `||` OR groups. A bare version (`"1.2.3"`) uses caret compatibility semantics.
- Each referenced package must exist in the registry and satisfy the constraint; the resolver
  computes transitive `dependency_closure` and a deterministic `dependency_order`
  (dependencies before dependents) and rejects any dependency cycle.
- `optional = true` dependencies may be absent; when present they are validated and included.

### 2.2 Targets, ABI & Runtime Metadata

- `targets.platforms`, `targets.arches`, and `targets.abis` are normalized into sorted,
  deduplicated tuples in the generated index. `platform` / `arch` / `abi` singular aliases are
  accepted in manifests.
- `targets.runtime = "fermix_std"` declares compatibility with the pure C Stage-1 runtime
  (`runtime/fermix_std.{c,h}`); `"none"` is used for read-only data assets.
- The registry index records the runtime contract and explicitly sets
  `runtime.requires_rust = false`.

## 3. Registry Index & Deterministic Packing

`python3 scripts/pack_registry.py` writes:

- `dist/packages/<name>-<version>.fmxpkg`: byte-for-byte deterministic `FMXPKG1` binary
  containers (32-byte header, IEEE CRC-32, 8-byte-aligned payloads, pre-sorted `O(log N)` TOC).
- `dist/manifest.json`: canonical JSON (`indent=2`, `sort_keys=True`, trailing newline) with:
  - `format = "FMXPKG/1"`, `schema_version = 1`, `repository`, `container`, `toolchain`,
    `runtime`, and `os = {assets: [...], userspace: [...]}`;
  - `dependency_order` and `dependency_closures`;
  - sorted `packages[]` records containing `dependencies`, `dependency_closure`, `targets`,
    optional `os`, `integrity = {algorithm: "sha256", artifact_sha256, content_sha256}`,
    per-file `sha256` / `crc32` / `size_bytes`, and artifact metadata.
- `dist/SHA256SUMS`: sorted lowercase SHA-256 digests covering `manifest.json` and every
  package artifact.

`content_sha256` is the SHA-256 of the canonical file-digest manifest
(`"<file sha256>  <relative path>\n"` lines sorted by UTF-8 path). `verify_dist` verifies:

- `SHA256SUMS` canonical ordering, coverage, path hygiene, and on-disk digests;
- manifest canonical JSON, package ordering, SemVer versions, capabilities, targets/ABI
  metadata, OS metadata, and integrity digests;
- dependency existence, SemVer satisfaction, acyclicity, closures, and topological order;
- byte-level `FMXPKG1` header/TOC/payload CRC-32 and SHA-256 cross-checks.

## 4. OS Userspace Packages & Asset Entries (First Batch)

Userspace L1 packages (`kind = "userspace"`, `targets.runtime = "fermix_std"`):

- `userspace/fmx_os_wc` → depends on `fmx_wc`, `fmx_cli_args`, `fmx_str_fmt`
- `userspace/fmx_os_grep` → depends on `fmx_grep`, `fmx_cli_args`
- `userspace/fmx_os_hexdump` → depends on `fmx_hexdump`, `fmx_cli_args`
- `userspace/fmx_os_sha256sum` → depends on `fmx_sha256`, `fmx_cli_args`, `fmx_str_fmt`

Architecture-independent read-only assets (`kind = "asset"`, `targets.runtime = "none"`,
`arches = ["any"]`):

- `assets/fmx_os_fonts` — font registry + bitmap glyph table
- `assets/fmx_os_encoding` — Unicode encoding/glyph tables
- `assets/fmx_os_locale` — locale message catalogs (`en_US`, `zh_CN`)
- `assets/fmx_os_desktop` — desktop theme/launcher assets depending on fonts, encoding, locale

## 5. Zero-Dependency Validation Commands

```bash
python3 scripts/validate_fmxpkg.py
python3 scripts/validate_fmxpkg.py --dist dist
python3 scripts/pack_registry.py --validate
python3 scripts/pack_registry.py
python3 scripts/pack_registry.py --verify-dist
python3 scripts/pack_registry.py --package fmx_os_desktop
```

`validate_fmxpkg.py` checks manifest schema, pure-Fermix hygiene, absence of Rust/Cargo files,
dependency closure/cycles, target/ABI metadata, and (by default) a two-pass deterministic
packing roundtrip with full SHA-256 verification.
