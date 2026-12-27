# AGENTS.md · Fermix Wheels 轮子压测仓执行手册

本手册定义 `fermix-lang/fermix-wheels` 仓库的工程红线与「以造真实基建检验编译器」协作流程；组织级治理见 [fermix-lang/.github/GOVERNANCE.md](https://github.com/fermix-lang/.github/blob/main/GOVERNANCE.md)。

## 1. 六条绝对红线

1. **编译器与轮子严格解耦**：本仓只允许通过 [`TOOLCHAIN.toml`](TOOLCHAIN.toml) 锁定 `fermix-lang/fermix` 的 40 位（SHA-1）或 64 位（SHA-256）完整 Commit SHA 进行集成（本地联调可通过 `--fermix-dir` / `FERMIX_REPO_DIR` 覆盖），严禁把编译器源码或硬编码绝对路径拷贝进本仓。
2. **纯 Fermix 业务边界**：声明 `forbid_raw_ffi = true`（默认强制）的轮子源码（`wheels/*/*.fmx`）严禁出现 `raw(FFI)`、`using(FFI)`、`extern "C"` 或 `as *void`；发现标准库或编译器缺口必须向 `fermix-lang/fermix` 提交最小复现并修复，严禁静默绕过或降级语义掩盖。
3. **真向量 + 消毒器硬验证**：每个轮子必须自带 `wheel.toml` 与可独立运行的 `verify.py`，覆盖官方标准测试向量（RFC / NIST / IEEE / 对抗输入）并通过 ISO C23 `-Wall -Wextra -Werror -fsanitize=address,undefined`（并发轮子加 TSan）验证。
4. **供应链与门禁底线**：GitHub Actions 第三方 Action 必须锁定 40 位（SHA-1）或 64 位（SHA-256）完整 Commit SHA 并声明最小 `permissions:`；禁止根目录 `TODO.md`；保持 `.gitattributes` 统一 `eol=lf`。
5. **分支与 PR 规范**：所有改动必须经独立分支（`feat/*`、`fix/*`、`wheel/*`、`agent/*`）提交 PR，严禁直推或擅自合并 `main`；PR 标题使用英文 Conventional Commits，正文顶部使用 `<details><summary>简体中文</summary>...</details>` 折叠中文摘要置于 `## Summary` 之前。
6. **双语与双协议**：保持 `README.md` / `README.zh-CN.md` 中英双语互链，保留 `LICENSE`（Apache-2.0 WITH LLVM-exception）与 `LICENSE-MULAN`（MulanPSL-2.0）。

## 2. 本地验证命令

```bash
uv run --with ruff ruff check scripts tests wheels
uv run --with mypy mypy scripts tests
python3 scripts/verify_governance.py
python3 scripts/validate_fmxpkg.py --check-pack
python3 -m unittest discover -s tests -v
python3 scripts/verify_wheels.py
```

## 3. 组织级圆桌治理与 Trae 云端入口

- **Doc Tavern 圆桌治理**：文档、门禁、测试与工程治理评审统一遵循组织级 [Doc Tavern 圆桌协议](https://github.com/fermix-lang/.github/blob/main/governance/doc-tavern/README.md)，所有结论须以可复现命令与真实输出为依据。
- **PR 治理门禁**：`scripts/verify_governance.py --pr-only` 仅校验 PR 元数据并透传 `PR_LABELS`，强制要求 `<details><summary>简体中文</summary>...</details>` 折叠区块（置于 `## Summary` 之前，旧的 `## 简体中文` 标题会被拒绝），并执行 `human:fast-track` 与测试命名卫生门禁。
- **Trae 云端会话按需指针**：若当前运行在 Trae 云端环境，开工前请先读取 [`docs/TRAE_CLOUD.md`](docs/TRAE_CLOUD.md)（4-Lane 认领、连续排队、受保护路径边界与云端双层约束；本地桌面端钩子仍保留在 [`scripts/trae_hook_guard.py`](scripts/trae_hook_guard.py)，云端不执行本地 IDE 钩子）。
