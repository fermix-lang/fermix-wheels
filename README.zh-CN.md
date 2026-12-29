<h3><a href="README.md">English</a> | 简体中文</h3>

# Fermix 真实系统基建轮子库（`fermix-lang/fermix-wheels`）

> **Note / 说明** *(last synced at commit `a9b0d55` / 最后同步基线：`a9b0d55`)*: The implementation covered by this document is evolving rapidly; the source code in this repository is the source of truth.  
> 文件涉及的相关代码正在快速演化中，一切以仓库内的实际代码为准。

[![CI](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml/badge.svg)](https://github.com/fermix-lang/fermix-wheels/actions/workflows/ci.yml)
[![License: Apache-2.0 WITH LLVM-exception OR MulanPSL-2.0](https://img.shields.io/badge/License-Apache--2.0%20WITH%20LLVM--exception%20OR%20MulanPSL--2.0-blue.svg)](LICENSE-MULAN)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25446058.svg)](https://doi.org/10.5281/zenodo.25446058)

使用 **100% 纯 Fermix** 编写的真实系统级基础设施轮子库——通过版本化工具链契约（[`TOOLCHAIN.toml`](TOOLCHAIN.toml)）与编译器本体仓库（[`fermix-lang/fermix`](https://github.com/fermix-lang/fermix)）严格隔离，专职承担「**以造真实基建检验编译器（Wheel-Driven Dogfooding）**」的端到端狗粮压测与生态孵化。

## 为什么要独立拆出轮子仓库？

1. **零跨仓胶水脚本**：本仓仅通过 [`TOOLCHAIN.toml`](TOOLCHAIN.toml) 锁定 `fermix-lang/fermix` 的 40 位（SHA-1）或 64 位（SHA-256）Commit SHA，直接拉取可审计 ISO C23 引导种子构建零 Rust 依赖的 Stage-1 `fermix` 编译器。
2. **站在真实外部用户视角压测**：轮子业务源码不能依赖编译器内部实现，更严禁在业务代码中夹带 `raw(FFI)` / `using(FFI)` / `extern "C"` 或手写内存释放绕过安全模型。
3. **反向驱动编译器闭环**：造轮子暴露出的任何前端、类型/区间证明、代码生成或 ABI 缺陷，严禁静默绕过，必须提炼最小 `.fmx` 复现提交回 `fermix-lang/fermix` 修复，随后推进本仓 `TOOLCHAIN.toml` 锁定版本完成闭环验证。

## 轮子目录（62 个轮子）

| 轮子 | 类别 | 核心特性 | 端到端验证门禁 |
| --- | --- | --- | --- |
| [`wheels/fmx_crc32`](wheels/fmx_crc32/) | 校验和 / 数据完整性 | 纯 Fermix IEEE 802.3 CRC-32 与 RFC 3720 Castagnoli CRC-32C 流式引擎（`resilient` 状态 + `frozen` 摘要，零 `raw(FFI)`） | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan 校验官方 IEEE/RFC 测试向量与分片流式一致性 |
| [`wheels/fmx_spsc`](wheels/fmx_spsc/) | 队列 / 内核原语 | 无堆定长 SPSC 环形队列（`CAP = 64`），采用 2 的幂位掩码索引 `idx & (CAP - 1)` 与单调 `u64` 游标，直接服务 `fermix-os` VirtIO/日志缓冲 | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（22 项对抗用例、5,450+ 跨环回绕校验与 `UINT64_MAX` 游标回绕） |
| [`wheels/fmx_elf64`](wheels/fmx_elf64/) | 二进制格式 / 内核 | 纯 Fermix ELF64 头与 `PT_LOAD` 程序头解析校验器，严格防整数回绕/越界、校验对齐同余、段重叠、入口点与 W^X，服务 `fermix-os` K8 | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（29 项对抗用例，覆盖 x86_64/AArch64/RISC-V 与畸形 ELF 拒绝） |
| [`wheels/fmx_utf8`](wheels/fmx_utf8/) | 文本 / 编码 | 严格 RFC 3629 UTF-8 流式验证与标量码点解码器，精准定位首错字节偏移 | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（38 项对抗用例：过长编码、代理区 `U+D800..U+DFFF`、超 `U+10FFFF` 与截断序列） |
| [`wheels/fmx_base64`](wheels/fmx_base64/) | 编码 / 线缆格式 | 零堆分配 RFC 4648 标准（`+/`）与 URL-safe（`-_`）Base64 流式编解码器，严格校验填充与规范尾位归零 | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（30 项对抗用例：RFC 4648 §10 向量、全 256 字节往返与非规范/填充攻击） |
| [`wheels/fmx_sha256`](wheels/fmx_sha256/) | 密码学 / 数据完整性 | 纯 Fermix FIPS 180-4 SHA-256 流式摘要引擎（`resilient` `Sha256State` + `frozen` `Sha256Digest`，零 `raw(FFI)`） | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan 校验 5 组官方 NIST FIPS 180-4 向量（含百万 `'a'` 与跨块流式复用） |
| [`wheels/fmx_lz4`](wheels/fmx_lz4/) | 压缩 / 编解码器 | 标准 LZ4 Block 格式压缩与解压引擎，支持 4K 哈希表、重叠 RLE 拷贝、255 字节扩展长度与类型化 `CodecErr` 拒绝 | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（4 KiB RLE、手写线缆向量、64 KiB 结构化日志 >2x 压缩比、64 KiB 随机数据与 10 项畸形/截断拒绝） |
| [`wheels/fmx_resp`](wheels/fmx_resp/) | 协议 / 线缆格式 | 纯 Fermix Redis RESP2 流式协议解析器，完整支持 5 类帧、空值、深度受限嵌套数组、半包续传与类型化 `ParseErr` | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（10 项有效命令/嵌套/半包流 + 18 项畸形与深度越界对抗用例） |
| [`wheels/fmx_http1`](wheels/fmx_http1/) | 协议 / 安全 | 抗对抗 RFC 9110/9112 HTTP/1.1 请求解析器，严格校验 CRLF 帧边界、Header Span 索引、CL/TE 请求走私与 NUL 字节拒绝 | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（5 项有效 HTTP/1.1 & 1.0 请求 + 24 项走私、溢出、裸 CR/LF 与截断对抗用例） |
| [`wheels/fmx_varint_ring`](wheels/fmx_varint_ring/) | 编码 / 环形缓冲 | 纯 Fermix Protobuf Varint + ZigZag 流式环形缓冲（`CAP = 64`），结合静态契约边界、多宽整数显式转换与类型化 `CodecErr` | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（12+ 项边界与畸形用例：`i64::MIN/MAX`、`u64::MAX`、超长/溢出/截断 Varint、跨环回绕与吞吐基准） |
| [`wheels/fmx_json`](wheels/fmx_json/) | 协议 / 线缆格式 | 零堆分配 RFC 8259 流式 JSON 词法与结构校验器（`JsonMode` 穷尽 `match`、64 层固定嵌套栈及零拷贝 `[u8]` 切片接口） | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan（12 项合法样例、深度 64/65 精确边界与 31 项畸形语法/转义/数字对抗用例） |
| [`wheels/fmx_hmac_sha256`](wheels/fmx_hmac_sha256/) | 密码学 / 认证 | 纯 Fermix RFC 2104 / RFC 4231 HMAC-SHA256 流式消息认证码引擎（支持 >64 B 超长流式密钥自动散列与恒定时间标签校验） | `fermix check`、`fermix emit --lib`、C23 `-Werror` + ASan + UBSan 校验全部 7 组官方 RFC 4231 向量、64/65 字节密钥边界与单比特篡改拦截 |
| [`wheels/fmx_mqtt`](wheels/fmx_mqtt/) | 协议 / 嵌入式 | 单文件裸机 C89/C99/C23 MQTT 3.1.1/5.0 报文编解码器（`@bf_get` 控制位、`loop(max = 4)` + `@checked_*` 剩余长度、`@no_recursion` 与零拷贝 PUBLISH 视图） | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（9 组边界往返 + QoS=1 PUBLISH + 6 项 Paho 类畸形 PoC） |
| [`wheels/fmx_dns`](wheels/fmx_dns/) | 协议 / 嵌入式 | 单文件裸机 C89/C99/C23 RFC 1035 微型 DNS 解析器（`@bf_get` 头部标志、`loop(max = 128)` 有界压缩指针防环、`@checked_*` RR 边界校验与 `@no_recursion`） | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（合法 A 记录响应 + 5 项压缩环/越界 PoC） |
| [`wheels/fmx_modbus`](wheels/fmx_modbus/) | 协议 / 工控 | 单文件裸机 C89/C99/C23 Modbus RTU 与 MBAP TCP 帧解析器（`loop(max = 256)` CRC-16、`@bf_get` 异常位、`@checked_*` 寄存器回绕防护与 `@no_recursion`） | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（RTU CRC-16 + FC03/FC10/异常帧 + MBAP TCP + 5 项对抗 PoC） |
| [`wheels/fmx_cbor`](wheels/fmx_cbor/) | 协议 / 嵌入式 | 单文件裸机 C89/C99/C23 RFC 8949 CBOR 解码器（`@bf_get` 主类型/附加位、`loop(max = 64)` 非递归 16 层嵌套上限、`@checked_*` 载荷防护与 `@no_recursion`） | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（嵌套 Map/Array + u64 + 5 项深嵌套/长度溢出 PoC） |
| [`wheels/fmx_tar`](wheels/fmx_tar/) | 归档 / 基础工具 | 纯 Fermix 裸机 C89/C99/C23 POSIX USTAR 512 字节归档解析与头构造器，带八进制溢出防护与校验和验证（可直接服务 `fermix-os` initrd） | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（Python `tarfile` 向量 + 构造往返 + 5 项对抗 PoC） |
| [`wheels/fmx_wc`](wheels/fmx_wc/) | 基础工具 / 文本 | 纯 Fermix 零堆裸机 POSIX `wc` / `head` / `tail` / `cut` 流式统计与零拷贝行/字段切片引擎 | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（单字节分片 UTF-8 `wc` + `head`/`tail`/`cut` 边界） |
| [`wheels/fmx_grep`](wheels/fmx_grep/) | 基础工具 / 检索 | 纯 Fermix 零堆裸机 `grep` 行定位器（`-i`/`-c`/`-v`）与非递归迭代 `glob_match`（`fnmatch`，免疫 ReDoS） | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（CRLF 行切片 + `-i`/`-v`/`-c` + 病态 `a*a*...b` 通配） |
| [`wheels/fmx_hexdump`](wheels/fmx_hexdump/) | 基础工具 / 二进制 | 纯 Fermix 零堆裸机标准 `hexdump -C` 十六进制/ASCII 格式化器与严格 Hex 编解码器 | `fermix check`、裸机 C99/C89 `-Werror`、`--profile=audit`、`emit-lean`、`bindgen-rust`、ASan+UBSan（16B/残行 `hexdump -C` + Hex 往返 + 5 项对抗 PoC） |
| [`wheels/fmx_can`](wheels/fmx_can/) | 嵌入式 / 车载总线 | 纯 Fermix 零堆裸机 ISO 11898-1 CAN 2.0A/B 与 CAN-FD 帧编解码器（`@bitfield` 仲裁字与 FD 标志、DLC 长度映射、CRC-15 `0x4599`） | `fermix check`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、ASan+UBSan（CAN 2.0A 8B + CAN-FD 64B + CRC-15 单比特篡改拒绝） |
| [`wheels/fmx_chacha20_poly1305`](wheels/fmx_chacha20_poly1305/) | 密码学 / AEAD | 纯 Fermix 零堆裸机 RFC 8439 ChaCha20-Poly1305 认证加密（常时间 20 轮 ChaCha20 + $2^{26}$ 基 Poly1305 + 常时间标签校验） | `fermix check`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、ASan+UBSan（RFC 8439 §2.5.2 与 §2.8.2 官方向量 + 篡改拒绝） |
| [`wheels/fmx_kv_handle`](wheels/fmx_kv_handle/) | Fermix ABI 1.0.0-beta.2 / 弹性句柄 | 标杆 `"FMX1"` 不透明句柄弹性 KV 存储（`resilient struct KvStore` 不透明前置声明 + `fermix_vwt_t` VWT + 可失败 `-> i64 ! KvErr` C ABI） | `fermix check`、`export-h` 零私有字段泄漏审计（`FERMIX_VWT_MAGIC`）、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、ASan+UBSan |
| [`wheels/fmx_baremetal_sync`](wheels/fmx_baremetal_sync/) | 裸机 / 并发原语 | 纯 Fermix `@align(64)` 缓存行票据锁、`SeqCounter`、`@packed` 硬件描述符（`HwRingDesc`/`IdtGateDesc`）、`@offset_of`/`@alignof`、`raw(Mem)` 下 `static var`、受审计 `@asm`/`@global_asm`、`@interrupt`/`@naked` 处理函数、`E2` 栈闭包、`E4` 能力集别名与 `emit --lib` 原生 `FmxClosure` + 顶层 `type` 别名 | `fermix check`、`emit --lib` 头文件审计（`FmxClosure`/`FMX_PACKED`/`typedef`）、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（`@global_asm` 符号与 256 项 IDT 向量边界 dogfood） |
| [`wheels/fmx_asset_codec`](wheels/fmx_asset_codec/) | 资源包 / 编码表 | 纯 Fermix 架构无关规范 40B/40B `FMXPKG1` + `FMXSIG1` 只读资源包校验器（`O(log N)` TOC + 外部 `strtab` + IEEE CRC-32，依赖 `fmx_crc32`）与 `FMXENC1` Unicode 字形/编码表查找 + 严格 UTF-8 步进器，直接服务 `fermix-os#27` | `fermix check`、`emit --lib` 头文件审计、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan 联合 `pack_registry.py` 签名 40B/40B `FMXPKG1` + `FMXSIG1` 镜像与解包 `fmx_crc32` 依赖验证 |
| [`wheels/fmx_str_fmt`](wheels/fmx_str_fmt/) | 文本 / 格式化 | 零堆分配字节切片检索/裁剪工具及防溢出十进制与十六进制整数格式化/解析器（`fmt_u64_dec`、`fmt_i64_dec`、`fmt_u64_hex`、`parse_*`） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（`INT64_MIN`/`UINT64_MAX` 边界与溢出拦截） |
| [`wheels/fmx_arena_pool`](wheels/fmx_arena_pool/) | 内存 / 分配器 | 零堆裸机对齐 `BumpArena`（支持作用域快照 `arena_mark`/`arena_restore`）与 64 槽世代 `SlabPool`（防双重释放与悬空句柄） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（对齐、OOM 与世代递增校验） |
| [`wheels/fmx_hashmap`](wheels/fmx_hashmap/) | 集合 / 数据结构 | 零堆 64 槽开放定址哈希表 `HashMap64`（splitmix64 混合、墓碑复用与 FNV-1a 64 位字节切片散列） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（FNV-1a 向量、满表更新与墓碑压测） |
| [`wheels/fmx_dag_arena`](wheels/fmx_dag_arena/) | 集合 / 形式化 IR | 零堆 Hash-Consing Arena DAG，带类型 `NodeId` 句柄（`intern` 去重、O(1) 句柄相等与开放定址冲突探测）、显式 `WorkStack` 迭代后序遍历与双向 `PairCache` `(NodeId, NodeId) -> bool` 记忆化缓存，非法句柄与容量耗尽均以类型化 `DagErr` fail-closed 拒绝 | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（去重、强制哈希冲突、12,000 深度无递归遍历、非法句柄/容量耗尽拒绝与 PairCache 命中/未命中不变量） |
| [`wheels/fmx_lean4_kernel`](wheels/fmx_lean4_kernel/) | 形式化 / 验证 | 纯 Fermix 裸机 Lean 4 M0–M4 类型检查内核，含 Hash-Consing 扁平 Arena（32 位 `NameId`/`LevelId`/`ExprId`/`DeclId` 句柄）、宇宙层级 `max`/`imax` 归一化、de Bruijn `instantiate`/`abstract`、WHNF（beta/zeta/delta）、带 `Prop` 证明无关性的 `is_def_eq`、内置 `lean4export` 扁平流解析器、归纳类型/递归子/商类型检查、带稳定 C 导出 ABI 的只读 `.olean` 解析/校验/静态 Arena 解码器与严格 fail-closed 错误码（零 C++ 回退） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror -Wsign-compare`、C23 ASan+UBSan（M0–M4：多态 `id`/`const`/`compose`、`let`/zeta、beta/delta、宇宙归一化、`Prop` 证明无关性、归纳/商/递归子、`.olean` 校验与解码、fail-closed 对抗向量） |
| [`wheels/fmx_ini_toml`](wheels/fmx_ini_toml/) | 配置 / 解析器 | 零堆分配 INI 与 TOML 子集配置解析器（`[section]`、`key = value`、`#`/`;` 注释、引号转义、零拷贝 `IniSpan` 与 `bool`/`i64` 解码） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（段键检索 + 6 类畸形语法拦截） |
| [`wheels/fmx_net_pkt`](wheels/fmx_net_pkt/) | 网络 / 解析器 | 零堆裸机 Ethernet II、ARP、IPv4、UDP 与 TCP 报文头解析器及 RFC 1071 反码校验和（`net_inet_checksum`、`net_parse_*`） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（RFC 1071 向量 + 协议头长度/版本/IHL 边界校验） |
| [`wheels/fmx_time`](wheels/fmx_time/) | 时间 / 日历 | 零堆 Howard Hinnant UTC 公历与 Unix 时间戳互转（覆盖 1970–9999 闰年与 Y2038 安全 `i64`）及 RFC 3339（`YYYY-MM-DDTHH:MM:SSZ`）格式化/解析 | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（1970/2000/Y2038/9999 往返 + 非闰年 2 月 29 日拦截） |
| [`wheels/fmx_cli_args`](wheels/fmx_cli_args/) | 命令行 / 解析器 | 零堆裸机命令行字节流词法器，支持 `--key=value`、`--flag`、`-k`、`--` 终止符及单/双引号参数切片 | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（混合参数/引号/`--` 终止符 + 未闭合引号/尾随垃圾拦截） |
| [`wheels/fmx_sort`](wheels/fmx_sort/) | 算法 / 排序检索 | 零堆原地迭代堆排序（`sort_i64_heap`）、插入排序（`sort_i64_insertion`）、`is_sorted_i64` 与防溢出二分查找（`bsearch_i64`、`lower_bound_i64`、`upper_bound_i64`） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（`INT64_MIN`/`MAX`、重复键与 256 元素压测） |
| [`wheels/fmx_path`](wheels/fmx_path/) | 文件系统 / 路径 | 零堆能力安全路径归一化（`path_normalize`、`path_dirname`、`path_basename`、`path_ext`、`path_has_traversal`），拒绝 `..` 逃逸、环境根目录 `/` 与 NUL 字节 | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（路径归一化、隐藏文件扩展名与越权/NUL 拦截） |
| [`wheels/fmx_csv`](wheels/fmx_csv/) | 解析器 / 数据 | 零堆 RFC 4180 流式 CSV 行/字段迭代器（`csv_next_field`、`csv_unescape_field`），支持引号字段、双引号 `""` 转义与 CRLF/LF 换行 | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（多行 CRLF/LF/嵌换行字段 + 畸形引号/裸 CR 拦截） |
| [`wheels/fmx_lz4_block`](wheels/fmx_lz4_block/) | 压缩 / 编解码 | 生产级切片式纯 Fermix 裸机 LZ4 块编解码器（`lz4_decompress_safe`、`lz4_compress_default`、`lz4_compress_bound`），采用 `@copy_slice`/`@move_slice`/`@fill_slice` 与支配区间 BCE，防御 CVE-2014-4611/CVE-2021-3520 类畸形输入 | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（64 KiB 日志/随机往返、RLE/小偏移重叠与 12 项 CVE 对抗拦截） |
| [`wheels/fmx_xxhash`](wheels/fmx_xxhash/) | 哈希 / 校验和 | 零堆裸机 XXH32 与 XXH64 高速非加密校验和（`xxh32`、`xxh64`），结合支配区间 BCE 优化 16B/32B 分条循环 | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（Cyan4973 0..222B 规范向量 + ASCII） |
| [`wheels/fmx_bitset`](wheels/fmx_bitset/) | 容器 / 分配器 | 零堆切片式位图与页帧位图分配器（`bitset_clear_all`、`bitset_set_all`、`bitset_popcount`、`bitset_find_first_zero`/`one`、`bitset_set_range`、`bitset_and_into`/`or_into`），采用 `@fill_slice` 与支配区间 BCE | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（批量填充、SWAR popcount、区间/越界/按位门禁） |
| [`wheels/fmx_url`](wheels/fmx_url/) | 网络 / 解析器 | 零堆 RFC 3986 URI/URL 解析器（`url_parse`，支持 IPv6 `[::1]` 与端口校验）及严格百分号编解码器（`url_percent_encode`、`url_percent_decode`，采用 `@copy_slice`） | `fermix check`、`emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（IPv6/端口/查询/片段 + 百分号往返 + 10 项对抗拦截） |
| [`wheels/fmx_dsp_filter`](wheels/fmx_dsp_filter/) | FPGA / DSP 信号处理 | 裸机 HLS 兼容 Q15/Q31 定点 FIR 与直接 I 型 IIR 二阶节（Biquad）滤波内核（`dsp_fir_q15_*`、`dsp_fir_q31_*`、`dsp_biquad_q15_*`、`dsp_biquad_q31_*`），采用 `@sat_mul`/`@sat_add`/`@sat_clamp` 与有界 `loop(max = N)` | `fermix check`、`emit --lib`、裸机 C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（冲激/阶跃响应、饱和钳位与 `post_shift` 门禁） |
| [`wheels/fmx_axi_stream`](wheels/fmx_axi_stream/) | FPGA / 互连总线 | 裸机 HLS 兼容 AMBA 4 AXI4-Stream `@packed frozen struct` 拍/帧封装（`AxisBeat64` 15B、`AxisFrameHeader` 11B）、TLAST/TKEEP 字节掩码打包、有界零堆 `AxisFifo32` 与双寄存器 `AxisSkidBuf` 反压流水 | `fermix check`、`emit --lib`、裸机 C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（`@packed` 布局、帧往返、FIFO 溢出与 Skid Buffer 周期门禁） |
| [`wheels/fmx_pid_fixed`](wheels/fmx_pid_fixed/) | FPGA / 实时控制 | 裸机 HLS 兼容饱和抗积分饱和 Q16.16 定点 PID 控制器（`pid_q16_*`），支持条件积分抗饱和、测量值微分（防设定值阶跃微分冲击）、无扰动 MANUAL<->AUTO 切换与有界批量步进 | `fermix check`、`emit --lib`、裸机 C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（零微分冲击、抗饱和、无扰切换与闭环收敛门禁） |
| [`wheels/fmx_protobuf_wire`](wheels/fmx_protobuf_wire/) | 协议 / 二进制 | 纯 Fermix 裸机 Protobuf 线缆格式 Varint/ZigZag/Tag/消息校验器，含 10 字节溢出门禁（按标准 Protobuf 线缆格式有意接受 <=10 字节的非规范 varint）与有界字段扫描 | `fermix check`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（Varint/ZigZag/Tag 向量 + 9 项截断/溢出对抗门禁） |
| [`wheels/fmx_msgpack`](wheels/fmx_msgpack/) | 协议 / 二进制 | 纯 Fermix 裸机 MessagePack 大端解码器与 16 层迭代有界容器校验器，含 0xC1/长度/深度门禁（`MpKind.Str` 强制执行 fail-closed RFC 3629 UTF-8 校验；`MpKind.Bin` 保持原始字节） | `fermix check`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（官方 map/array 向量 + UTF-8 + 长度/深度对抗门禁） |
| [`wheels/fmx_bloom_filter`](wheels/fmx_bloom_filter/) | 集合 / 数据结构 | 纯 Fermix 裸机切片型布隆过滤器，FNV-1a + splitmix64 双重哈希、`k` 限 1..8，含并集与位计数辅助 | `fermix check`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（哈希/插入/查询/并集 + k/空/尺寸/金丝雀门禁） |
| [`wheels/fmx_blake3`](wheels/fmx_blake3/) | 密码学 / 哈希 | 零堆裸机 BLAKE3 哈希、keyed 哈希、derive-key 与流式 XOF，支持 1024 字节分块 Merkle 树归约 | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（官方 BLAKE3 131B 向量 + 单字节流式 + keyed/derive 门禁） |
| [`wheels/fmx_x25519`](wheels/fmx_x25519/) | 密码学 / 密钥协商 | 零堆裸机恒定时间 Curve25519/X25519 Montgomery 阶梯，拒绝全零与低阶公钥 | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（RFC 7748 向量 + 1000 轮迭代 + DH + 弱公钥门禁） |
| [`wheels/fmx_slip_cobs`](wheels/fmx_slip_cobs/) | 协议 / 嵌入式 | 零堆裸机 RFC 1055 SLIP 与 COBS 串口链路帧编解码器，严格拒绝悬挂转义/截断/溢出 | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（SLIP/COBS 向量、254/255 边界与畸形帧） |
| [`wheels/fmx_interval_tree`](wheels/fmx_interval_tree/) | 集合 / 数据结构 | 零堆静态节点池增广红黑区间树，支持合并插入、分裂删除、重叠区间查询与不变量自检 | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（2500 步参考模型等价 + 红黑/max_end/树高不变量） |
| [`wheels/fmx_regex_nfa`](wheels/fmx_regex_nfa/) | 文本 / 解析 | 确定性 Thompson NFA 正则引擎，256 状态固定容量表、迭代调车场编译与 O(N*M) 抗 ReDoS 匹配 | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（字符类/锚点/转义 + 畸形模式 + 病态 ReDoS） |
| [`wheels/fmx_deflate`](wheels/fmx_deflate/) | 压缩 / 编解码 | 零堆裸机 RFC 1951 Deflate 解压器，完整覆盖 stored、fixed Huffman 与 dynamic Huffman 块 | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（zlib stored/fixed/dynamic 向量 + 16 项畸形流拒绝） |
| [`wheels/fmx_ed25519`](wheels/fmx_ed25519/) | 密码学 / 数字签名 | 零堆裸机 RFC 8032 Ed25519 参考/原型级签名与验签（SHA-512 + Edwards25519；不宣称已完成汇编级侧信道审计） | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（RFC 8032 官方向量 + S+L 可锻性、非规范编码与低阶点拒绝） |
| [`wheels/fmx_aes_gcm`](wheels/fmx_aes_gcm/) | 密码学 / AEAD | 零堆裸机 AES-128/256-GCM 认证加密（GHASH + CTR、96 位与任意长度 nonce、常数时间标签校验） | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（NIST SP 800-38D 官方向量 + AAD/Tag/单比特密文篡改拒绝） |
| [`wheels/fmx_hkdf`](wheels/fmx_hkdf/) | 密码学 / 密钥派生 | 零堆裸机 RFC 5869 HKDF-SHA256 提取与扩展（Extract + Expand，严格拒绝 `L > 255 * HashLen`） | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（RFC 5869 SHA-256 用例 1-7 + 8160/8161 长度边界门禁） |
| [`wheels/fmx_bplus_pager`](wheels/fmx_bplus_pager/) | 存储 / 数据库 | 零堆静态页池 B+ 树，带 CRC-32 页校验、节点分裂、点查、范围扫描、删除与不变量自检 | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（200 键分裂/删除/范围 + 600 步模型等价 + CRC 损坏 + 容量不变量） |
| [`wheels/fmx_rv32i_vm`](wheels/fmx_rv32i_vm/) | 虚拟机 / 指令模拟 | 零堆 RISC-V RV32I 基础整数指令集模拟器（全部 37 条核心指令 + FENCE/ECALL/EBREAK、1024 字节定长内存、x0 恒零、严格陷阱） | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（全指令矩阵 + 对齐/越界/非法指令陷阱 + 求和机器码程序） |
| [`wheels/fmx_wasm_interp`](wheels/fmx_wasm_interp/) | 虚拟机 / 沙箱执行 | 零堆 WebAssembly MVP 子集解码与栈式解释器（LEB128、段边界校验、i32/i64 算术、block/loop/if/br） | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（16 个有效程序 + 栈溢出/除零/溢出陷阱 + 18 项畸形模块拒绝） |
| [`wheels/fmx_png`](wheels/fmx_png/) | 媒体 / 图像编解码 | 零堆 PNG 解码器（签名/IHDR/IDAT/IEND + CRC-32、zlib/Deflate 解压、Adler-32、全部 5 种扫描线滤波器） | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（灰度/RGB/GA/RGBA 多滤波器图像 + stored/多 IDAT + 23 项畸形 Chunk/尺寸/截断拒绝） |
| [`wheels/fmx_ttf`](wheels/fmx_ttf/) | 媒体 / 字体 | 零堆 TrueType TTF 字表解析与简单字形轮廓提取（Offset Table、head/maxp/hhea/hmtx/cmap format 4/loca/glyf） | `fermix check`、裸机 C89/C99/C23 `-Werror` + LP64/ILP32、C23 ASan+UBSan（长/短 loca 字体 + cmap/度量/轮廓 + 19 项畸形表偏移拒绝） |
| [`wheels/fmx_biguint`](wheels/fmx_biguint/) | 数学 / 任意精度 | 纯 Fermix 零堆任意精度无符号大整数（`BigUint`，128 个规范小端 `u64` limb，类型化 `BigUintErr`），覆盖 Lean 4 `Nat` 内核算术（`add`/`sub_sat`/`sub_checked`/`mul`/`div_rem`/`pow`/`shl`/`shr`/`cmp`/`beq`/`ble`/`bit_len` 与十进制编解码） | `fermix check`、`fermix emit --lib`、裸机 C89/C99/C23 LP64 + `-m32` ILP32 `-Werror`、C23 ASan+UBSan（`0`/`1`/`u64::MAX`/`2^64`/`2^128+`、多 limb 进位借位链、除零与非法十进制拒绝、`a == q*b+r && r < b` 往返不变量） |

## FMXPKG 版本化软件包与 OS 资产仓库

本仓是可供 `fermix` 与 `fermix-os` 直接消费的版本化 `FMXPKG/1` 软件与只读资产源。每个包在 `fmxpkg.toml` 中声明标准化元数据（`name`、SemVer `version`、`kind`、`entrypoints`、`capabilities.using`），并可按需声明依赖约束（`[dependencies]`）、目标平台/ABI/运行时元数据（`[targets]`）与 OS 组件元数据（`[os]`）：

| 根目录 | 内容 |
| --- | --- |
| `wheels/` | 62 个纯 Fermix 系统库 / 编译器压测轮子 |
| `userspace/` | 首批 `fermix-os` L1 静态 ELF64 用户态软件包（`fmx_os_wc`、`fmx_os_grep`、`fmx_os_hexdump`、`fmx_os_sha256sum`、`fmx_os_tar`、`fmx_os_base64`、`fmx_os_crc32`） |
| `assets/` | 架构无关的只读 OS 资产包（`fmx_os_fonts`、`fmx_os_encoding`、`fmx_os_locale`、`fmx_os_desktop`） |

- SemVer 依赖约束支持 `=`、`==`、`!=`、`>`、`>=`、`<`、`<=`、`^`、`~`、通配符、逗号 AND 与 `||` OR；解析器会拒绝缺失依赖、不满足版本约束与依赖环，并计算确定性传递闭包与拓扑序。
- 目标元数据记录 `platforms`、`arches`、`abis` 与 `runtime`（纯 C 运行时 `runtime/fermix_std.{c,h}` 对应 `fermix_std`，纯数据资产对应 `none`），全程不引入任何 Rust/Cargo 依赖；对启用 `bindgen-rust` 的轮子额外以零 Cargo `#![no_std]` `rustc --crate-type lib --edition 2021 --emit=metadata` 校验生成绑定（`rustc >= 1.82` 时启用）。
- 生成的索引包含逐文件/产物 SHA-256 与 CRC-32 摘要及规范化 `content_sha256` 完整性字段，`dist/SHA256SUMS` 覆盖 `manifest.json` 与全部 `.fmxpkg` 容器。
- 完整规范与使用说明见 [docs/FMXPKG.zh-CN.md](docs/FMXPKG.zh-CN.md)。

```bash
# 校验清单 schema、依赖闭包/无环、目标平台/ABI、纯 Fermix 卫生、无 Rust/Cargo，
# 以及两轮确定性打包与 SHA-256 往返校验
python3 scripts/validate_fmxpkg.py

# 生成字节级确定性的签名 40B/40B FMXPKG1 + FMXSIG1 容器、manifest.json 与 SHA256SUMS
python3 scripts/pack_registry.py --ephemeral-key
python3 scripts/pack_registry.py --verify-dist --pubkey-hex <64-hex>

# 仅做清单/依赖校验，或连同依赖闭包一起打包指定软件包
python3 scripts/pack_registry.py --validate
python3 scripts/pack_registry.py --ephemeral-key --package fmx_os_desktop
```

`--verify-dist` 强制校验 `manifest.json` 的规范确定性排序、`SHA256SUMS` 的完整覆盖/排序/路径卫生、能力集/`c_stds`/SemVer/目标平台/ABI/OS 元数据、依赖闭包与无环性、完整性摘要，以及与 FMXPKG1 容器 TOC/载荷的字节级 SHA-256/CRC-32 交叉一致性。`scripts/pack_registry.py` 与 `scripts/validate_fmxpkg.py` 均仅使用 Python 标准库。

## 快速开始

仅需 Python 3.11+ 与支持 ISO C23 的宿主机编译器（`gcc`、`clang` 或 `zig cc`），**无需安装 Rust** 即可引导 `fermix` 并跑完全部轮子验证：

```bash
# 1. 运行治理门禁与脚手架单测
python3 scripts/verify_governance.py
python3 -m unittest discover -s tests -v

# 2. 按 TOOLCHAIN.toml 零 Rust 引导 Stage-1 fermix 并压测全部轮子
python3 scripts/verify_wheels.py

# 若正在本地联调尚未合入的编译器分支，可直接指定本地 fermix 仓库路径：
python3 scripts/verify_wheels.py --fermix-dir ../fermix
```

## 版本与发布

- **仓库发布标签（Release Tags）** 采用 CalVer 加自由兼容后缀规范：**`vYYYY.MM.DD-<compat>`**（首个发布标签：**`v2026.12.29-abi1`**，匹配 `tags: ["v*.*.*"]` 过滤规则）。各包清单（`fmxpkg.toml`）仍保持严格 SemVer（`package.version`）。
- **发布工作流（`.github/workflows/release.yml`）** 触发条件为每日定时任务（`45 20 * * *` UTC）、`tags: ["v*.*.*"]` 以及 `workflow_dispatch`（与 `#239` 对齐；不再在每次 `push` 到 `main` 时触发）。

## 协作与治理

- 工程红线与 Agent 协作手册：[AGENTS.md](AGENTS.md)
- 组织治理与社区默认规范：[`fermix-lang/.github`](https://github.com/fermix-lang/.github)

## 开源协议

本项目采用双协议发布，使用者可任选其一遵守：

- Apache License, Version 2.0（含 LLVM-exception，[LICENSE](LICENSE)）
- 木兰宽松许可证第 2 版（[LICENSE-MULAN](LICENSE-MULAN)）

## 商标政策

Fermix 名称与标识的使用请遵守 [Fermix 商标政策](https://github.com/fermix-lang/.github/blob/main/TRADEMARK.md)。
