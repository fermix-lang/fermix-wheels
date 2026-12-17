# FMXPKG 版本化软件包与 OS 资产规范

**简体中文 | [English](FMXPKG.md)**

本文档定义 `fermix` 与 `fermix-os` 消费的版本化 `FMXPKG/1` 清单与注册表索引规范。全部工具脚本仅依赖
Python 标准库，零第三方 Python 依赖、零 Rust/Cargo 依赖，并与从 `TOOLCHAIN.toml` 引导的纯 C
运行时（`runtime/fermix_std.{c,h}`）完全兼容。

## 1. 仓库目录布局

| 根目录 | 用途 | 当前包 |
| --- | --- | --- |
| `wheels/` | 纯 Fermix 系统库与编译器压测轮子 | 59 个轮子，各自包含 `wheel.toml` + `fmxpkg.toml` |
| `userspace/` | `fermix-os` L1 静态 ELF64 用户态软件源 | 首批 L1 命令包 |
| `assets/` | 架构无关的 `fermix-os` 只读资产包 | 首批字体 / 编码 / 区域设置 / 桌面资源包 |

每个包目录必须包含 `fmxpkg.toml`，且 `package.name` 与目录名一致。`scripts/pack_registry.py`
会自动发现 `wheels/*/fmxpkg.toml`、`userspace/*/fmxpkg.toml` 与 `assets/*/fmxpkg.toml`，并拒绝跨根目录的重复包名。

## 2. `fmxpkg.toml` 清单规范（`FMXPKG/1`）

核心字段保持向后兼容：

```toml
[package]
format = "FMXPKG/1"
name = "fmx_os_wc"
version = "0.1.0"                 # 严格语义化版本
kind = "userspace"                # library | bare-metal | userspace | asset | tool
category = "coreutils"
license = "Apache-2.0 OR MulanPSL-2.0"
description = "..."

[entrypoints]
source = "fmx_os_wc.fmx"          # 包目录内相对 POSIX 路径
verifier = "verify.py"            # 可独立运行的零外部依赖校验脚本
abi_header = "export-h"           # export-h | lib | none（none 仅用于 kind = "asset"）

[capabilities]
using = []                        # 排序去重的能力集名称
forbid_raw_ffi = true
freestanding = true
c_stds = ["c89", "c99", "c23"]    # 规范顺序 c89/c99/c23

[targets]
platforms = ["fermix-os"]         # 目标平台/操作系统标识
arches = ["aarch64", "riscv64", "x86_64"]
abis = ["fmx-abi-1"]              # FMX ABI 版本标识
runtime = "fermix_std"            # fermix_std（纯 C 运行时）| none（纯数据资产）

[dependencies]
fmx_cli_args = ">=0.1.0, <0.2.0"
fmx_wc = { version = "^0.1.0", optional = false }

[os]
component = "userspace"           # userspace | asset（当 kind 为二者之一时必须一致）
group = "coreutils"
```

### 2.1 依赖约束

- 依赖键为匹配 `^[a-z][a-z0-9_]*$` 的包名；禁止自依赖。
- 支持 SemVer 比较符：`=`、`==`、`!=`、`>`、`>=`、`<`、`<=`、`^`（兼容范围）、`~`（次版本范围）、
  部分通配符（如 `1.2.x` / `1.x`）、逗号分隔的 AND 组以及 `||` 分割的 OR 组；裸版本号（`"1.2.3"`）
  按 caret 兼容语义处理。
- 所有被依赖包都必须存在于注册表中并满足版本约束；解析器生成传递闭包 `dependency_closure` 与
  确定性拓扑序 `dependency_order`（依赖先于被依赖者），并拒绝任何依赖环。
- `optional = true` 的依赖可以缺失；若存在则照常校验版本约束并纳入依赖图。

### 2.2 目标平台、ABI 与运行时元数据

- `targets.platforms`、`targets.arches`、`targets.abis` 在索引中规范化为排序去重数组；清单中同时
  接受 `platform` / `arch` / `abi` 单数别名。
- `targets.runtime = "fermix_std"` 表示兼容纯 C Stage-1 运行时（`runtime/fermix_std.{c,h}`）；
  `"none"` 用于只读数据资产。
- 注册表索引显式记录运行时契约与 `runtime.requires_rust = false`。

## 3. 注册表索引与确定性打包

运行 `python3 scripts/pack_registry.py` 生成：

- `dist/packages/<name>-<version>.fmxpkg`：字节级确定性的 `FMXPKG1` 二进制容器（32 字节头、
  IEEE CRC-32、8 字节对齐载荷、预排序 `O(log N)` TOC）。
- `dist/manifest.json`：规范确定性 JSON（`indent=2`、`sort_keys=True`、末尾换行），包含：
  - `format = "FMXPKG/1"`、`schema_version = 1`、`repository`、`container`、`toolchain`、
    `runtime` 与 `os = {assets: [...], userspace: [...]}`；
  - `dependency_order` 与 `dependency_closures`；
  - 排序后的 `packages[]` 记录，包含 `dependencies`、`dependency_closure`、`targets`、可选 `os`、
    `integrity = {algorithm: "sha256", artifact_sha256, content_sha256}`、逐文件 `sha256` / `crc32` /
    `size_bytes` 以及容器产物元数据。
- `dist/SHA256SUMS`：覆盖 `manifest.json` 与全部包产物的排序小写 SHA-256 摘要清单。

`content_sha256` 是对规范化文件摘要清单（按 UTF-8 路径排序的 `"<file sha256>  <relative path>\n"`
行拼接）计算的 SHA-256。`verify_dist` 会校验：

- `SHA256SUMS` 的规范排序、覆盖完整性、路径卫生与落盘摘要；
- `manifest.json` 规范 JSON、包排序、SemVer 版本、能力集、目标平台/ABI 元数据、OS 元数据与完整性摘要；
- 依赖存在性、SemVer 约束满足性、无环性、传递闭包与拓扑序；
- `FMXPKG1` 头/TOC/载荷的字节级 CRC-32 与 SHA-256 交叉一致性。

## 4. 首批 fermix-os 用户态软件包与资产条目

L1 用户态软件包元数据（`kind = "userspace"`、`targets.runtime = "fermix_std"`）：

- `userspace/fmx_os_wc` → 依赖 `fmx_wc`、`fmx_cli_args`、`fmx_str_fmt`
- `userspace/fmx_os_grep` → 依赖 `fmx_grep`、`fmx_cli_args`
- `userspace/fmx_os_hexdump` → 依赖 `fmx_hexdump`、`fmx_cli_args`
- `userspace/fmx_os_sha256sum` → 依赖 `fmx_sha256`、`fmx_cli_args`、`fmx_str_fmt`

架构无关只读资产（`kind = "asset"`、`targets.runtime = "none"`、`arches = ["any"]`）：

- `assets/fmx_os_fonts` — 字体注册表与点阵字形表
- `assets/fmx_os_encoding` — Unicode 编码与字形表
- `assets/fmx_os_locale` — 区域设置消息目录（`en_US`、`zh_CN`）
- `assets/fmx_os_desktop` — 桌面主题与启动器资产，依赖字体、编码与区域设置包

## 5. 零外部依赖校验命令

```bash
python3 scripts/validate_fmxpkg.py
python3 scripts/validate_fmxpkg.py --dist dist
python3 scripts/pack_registry.py --validate
python3 scripts/pack_registry.py
python3 scripts/pack_registry.py --verify-dist
python3 scripts/pack_registry.py --package fmx_os_desktop
```

`validate_fmxpkg.py` 会校验清单 schema、纯 Fermix 卫生边界、仓内不存在 Rust/Cargo 文件、
依赖闭包与无环性、目标平台/ABI 元数据，并默认执行两轮确定性打包往返与完整 SHA-256 校验。
