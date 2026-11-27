# CURRENT_SLICE · 当前唯一活跃开发切片

- **阶段**：Phase 1 (V0.1) — 单画布手感验证版（Single-Canvas MVP）
- **当前焦点工单**：`WO-001 · 工程脚手架、零外连加固与 Schema 冻结`
- **前置依赖**：无（协作环境与门禁底座已就绪；注意主机需安装 `rustc`/`cargo` 以运行 Tauri 2.0 构建）
- **规格真源**：
  - [Phase 1 (V0.1) 开发工单与接口契约](Phase1-V0.1-开发工单与接口契约.md)
  - [WO-001 数据契约与 Mock 测试套件](../../contracts/WO-001-数据契约与Mock测试套件.md)

## WO-001 核心交付要求
1. 初始化 Tauri 2.0 + Svelte 5 + TypeScript (strict) + Tailwind CSS v4 + Bits UI 工程骨架；
2. 配置 `src-tauri/tauri.conf.json`：默认 `1280x800` / 最小 `960x600`、深色标题栏、CSP 写死 `default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'`；
3. 按 `WO-001` 契约落盘 `schemas/graph.schema.json`、`schemas/fixtures/mock_vault_v01.json`、`schemas/fixtures/mock_import_sample.csv` 并校验引用完整性；
4. 验证 `pnpm tauri dev` 窗口正常启动且前端 `fetch('https://example.com')` 被 CSP 拦截。

## 本期严禁提前偷做
- 不写 Argon2/XChaCha20 隐写加密与指纹解锁（留 V0.5）；
- 不接 Sigma.js WebGL 星图（留 V0.2，顶部星图按钮先置灰标 `V0.2`）；
- 不写本地 MCP Server 与本地扫描器（留 V0.8）；
- 不写 `<300KB` 移动端 HTML 胶囊（留 V1.0）。
