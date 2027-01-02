<h3><a href="README.md">English</a> | 简体中文</h3>

# Fermix 真实系统基建轮子库（`fermix-lang/fermix-wheels`）

> **Note / 说明** *(last synced at commit `061bca5` / 最后同步基线：`061bca5`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

[![CI](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml)
[![License: Apache-2.0 WITH LLVM-exception OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20WITH%20LLVM--exception%20OR%20MulanPSL--2.0-blue.svg)](LICENSE-MULAN)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25446058.svg)](https://doi.org/10.5281/zenodo.25446058)

使用 **100% 纯 Fermix** 编写的真实系统级基础设施轮子库——通过版本化工具链契约（[`TOOLCHAIN.toml`](TOOLCHAIN.toml)）与编译器仓库（[`fermix-lang/fermix`](https://github.com/fermix-lang/fermix)）严格隔离，承担「**以造真实基建检验编译器（Wheel-Driven Dogfooding）**」的端到端压测。

## 为什么要独立拆出轮子仓库？

每个轮子均在 **ISO C23（ASan + UBSan + TSan）** 下端到端验证，并在存在 `rustc >= 1.82` 时通过零 Cargo `#![no_std]` `rustc` 绑定校验。

1. **零跨仓胶水脚本**：仅通过 [`TOOLCHAIN.toml`](TOOLCHAIN.toml) 锁定 `fermix-lang/fermix` 的 40 位（SHA-1）或 64 位（SHA-256）Commit SHA 引导零 Rust Stage-1 `fermix` 编译器。
2. **真实外部用户视角**：业务源码不得依赖编译器内部实现，严禁夹带 `raw(FFI)` / `using(FFI)` / `extern "C"` 绕过安全模型。
3. **反向驱动编译器闭环**：暴露的编译器缺陷须提炼最小 `.fmx` 复现提交回 `fermix-lang/fermix` 修复，随后推进 `TOOLCHAIN.toml` 锁定版本。

## 快速验证

仅需 Python 3.11+ 与支持 ISO C23 的编译器（`gcc`、`clang` 或 `zig cc`），**无需安装 Rust**。

```bash
# 运行治理门禁与脚手架单测
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 校验 FMXPKG 清单、依赖闭包与两轮确定性打包往返
python3 scripts/validate_fmxpkg.py

# 按 TOOLCHAIN.toml 零 Rust 引导 Stage-1 fermix 并验证全部轮子
python3 scripts/verify_wheels.py

# 可选：联调本地尚未合入的 fermix 分支
python3 scripts/verify_wheels.py --fermix-dir ../fermix
```

## 轮子目录总览（62 个纯 Fermix 轮子）

| 类别 | 轮子清单 |
| --- | --- |
| 校验和 / 哈希（4） | [`fmx_crc32`](wheels/fmx_crc32/)、[`fmx_sha256`](wheels/fmx_sha256/)、[`fmx_xxhash`](wheels/fmx_xxhash/)、[`fmx_blake3`](wheels/fmx_blake3/) |
| 密码学 / 认证（6） | [`fmx_hmac_sha256`](wheels/fmx_hmac_sha256/)、[`fmx_chacha20_poly1305`](wheels/fmx_chacha20_poly1305/)、[`fmx_x25519`](wheels/fmx_x25519/)、[`fmx_ed25519`](wheels/fmx_ed25519/)、[`fmx_aes_gcm`](wheels/fmx_aes_gcm/)、[`fmx_hkdf`](wheels/fmx_hkdf/) |
| 压缩 / 编码 / 文本（10） | [`fmx_lz4`](wheels/fmx_lz4/)、[`fmx_lz4_block`](wheels/fmx_lz4_block/)、[`fmx_deflate`](wheels/fmx_deflate/)、[`fmx_utf8`](wheels/fmx_utf8/)、[`fmx_base64`](wheels/fmx_base64/)、[`fmx_varint_ring`](wheels/fmx_varint_ring/)、[`fmx_str_fmt`](wheels/fmx_str_fmt/)、[`fmx_csv`](wheels/fmx_csv/)、[`fmx_regex_nfa`](wheels/fmx_regex_nfa/)、[`fmx_cli_args`](wheels/fmx_cli_args/) |
| 协议 / 线缆格式（13） | [`fmx_resp`](wheels/fmx_resp/)、[`fmx_http1`](wheels/fmx_http1/)、[`fmx_json`](wheels/fmx_json/)、[`fmx_mqtt`](wheels/fmx_mqtt/)、[`fmx_dns`](wheels/fmx_dns/)、[`fmx_modbus`](wheels/fmx_modbus/)、[`fmx_cbor`](wheels/fmx_cbor/)、[`fmx_net_pkt`](wheels/fmx_net_pkt/)、[`fmx_url`](wheels/fmx_url/)、[`fmx_protobuf_wire`](wheels/fmx_protobuf_wire/)、[`fmx_msgpack`](wheels/fmx_msgpack/)、[`fmx_slip_cobs`](wheels/fmx_slip_cobs/)、[`fmx_ini_toml`](wheels/fmx_ini_toml/) |
| 基础工具 / 内核 / ABI（12） | [`fmx_spsc`](wheels/fmx_spsc/)、[`fmx_elf64`](wheels/fmx_elf64/)、[`fmx_tar`](wheels/fmx_tar/)、[`fmx_wc`](wheels/fmx_wc/)、[`fmx_grep`](wheels/fmx_grep/)、[`fmx_hexdump`](wheels/fmx_hexdump/)、[`fmx_can`](wheels/fmx_can/)、[`fmx_baremetal_sync`](wheels/fmx_baremetal_sync/)、[`fmx_kv_handle`](wheels/fmx_kv_handle/)、[`fmx_asset_codec`](wheels/fmx_asset_codec/)、[`fmx_path`](wheels/fmx_path/)、[`fmx_time`](wheels/fmx_time/) |
| 内存 / 集合 / 存储（8） | [`fmx_arena_pool`](wheels/fmx_arena_pool/)、[`fmx_hashmap`](wheels/fmx_hashmap/)、[`fmx_dag_arena`](wheels/fmx_dag_arena/)、[`fmx_sort`](wheels/fmx_sort/)、[`fmx_bitset`](wheels/fmx_bitset/)、[`fmx_bloom_filter`](wheels/fmx_bloom_filter/)、[`fmx_interval_tree`](wheels/fmx_interval_tree/)、[`fmx_bplus_pager`](wheels/fmx_bplus_pager/) |
| FPGA / DSP / 控制（3） | [`fmx_dsp_filter`](wheels/fmx_dsp_filter/)、[`fmx_axi_stream`](wheels/fmx_axi_stream/)、[`fmx_pid_fixed`](wheels/fmx_pid_fixed/) |
| 形式化 / 数学 / 虚拟机 / 媒体（6） | [`fmx_lean4_kernel`](wheels/fmx_lean4_kernel/)、[`fmx_biguint`](wheels/fmx_biguint/)、[`fmx_rv32i_vm`](wheels/fmx_rv32i_vm/)、[`fmx_wasm_interp`](wheels/fmx_wasm_interp/)、[`fmx_png`](wheels/fmx_png/)、[`fmx_ttf`](wheels/fmx_ttf/) |

每个轮子均自带 `wheel.toml`、标准化 `fmxpkg.toml` 与可独立运行的 `verify.py`。

## FMXPKG 版本化软件包与 OS 资产仓库

本仓是供 `fermix` 与 `fermix-os` 直接消费的版本化 `FMXPKG/1` 源（完整规范见 [docs/FMXPKG.zh-CN.md](docs/FMXPKG.zh-CN.md)）：

| 根目录 | 内容 |
| --- | --- |
| `wheels/` | 62 个纯 Fermix 系统库 / 编译器压测轮子 |
| `userspace/` | 7 个 `fermix-os` L1 静态 ELF64 用户态软件包（`fmx_os_wc`、`fmx_os_grep`、`fmx_os_hexdump`、`fmx_os_sha256sum`、`fmx_os_tar`、`fmx_os_base64`、`fmx_os_crc32`） |
| `assets/` | 4 个架构无关的只读 OS 资产包（`fmx_os_fonts`、`fmx_os_encoding`、`fmx_os_locale`、`fmx_os_desktop`） |

```bash
# 生成并校验字节级确定性的签名 40B/40B FMXPKG1 + FMXSIG1 容器
python3 scripts/pack_registry.py --ephemeral-key
python3 scripts/pack_registry.py --verify-dist --pubkey-hex <64-hex>
```

`scripts/pack_registry.py` 与 `scripts/validate_fmxpkg.py` 均仅依赖 Python 标准库。

## 版本与发布

- **仓库发布标签（Release Tags）** 采用 CalVer 加兼容后缀：**`vYYYY.MM.DD-<compat>`**（首个发布标签：**`v2026.12.29-abi1`**，匹配 `tags: ["v*.*.*"]`）。各包清单（`fmxpkg.toml`）仍保持严格 SemVer（`package.version`）。
- **发布工作流（`.github/workflows/release.yml`）** 触发条件为每日定时（`45 20 * * *` UTC）、`tags: ["v*.*.*"]` 与 `workflow_dispatch`。

## 协作与治理

- **AI Agent 与贡献者**：修改前请先阅读 [AGENTS.md](AGENTS.md)（工程红线、纯 Fermix 边界与本地验证命令）。
- **统一严格 PR 治理**：所有 PR（无论人类或 Agent）统一通过 `scripts/verify_governance.py` 强制校验 Conventional Commits、前置 `<details><summary>简体中文</summary>`、英文 `## Summary` 与 `## Verification` 检查清单。
- **组织级治理**：[`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## 开源协议与商标政策

本项目采用 Apache License, Version 2.0（含 LLVM-exception，[LICENSE](LICENSE)）或木兰宽松许可证第 2 版（[LICENSE-MULAN](LICENSE-MULAN)）双协议发布。  
Fermix 名称与标识的使用请遵守 [Fermix 商标政策](https://github.com/fermix-lang/.github/blob/main/TRADEMARK.md)。
