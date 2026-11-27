# Anchor Vault (`mm`) 能力与阶段状态台账

> 规则：只认 `LIVE`（真实入口与验证跑通）、`PARTIAL`、`BLOCKED`、`NOT_STARTED`。严禁 `PASS` 与 `NOT_TESTED` 并存。

| 阶段 | 模块 | 能力摘要 | 当前状态 | 对应工单 | 证据指针 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 1 (V0.1)** | 工程基座 | Tauri 2.0 + Svelte 5 + CSP 零外连 + `schemas/graph.schema.json` + Fixtures | `NOT_STARTED` | `WO-001` | [WO-001 契约](contracts/WO-001-数据契约与Mock测试套件.md) |
| **Phase 1 (V0.1)** | M1 核心 | Rust 内存 `GraphStore` + `VaultStorage` Trait + 多维轴心矩阵投影 + 搜索 | `NOT_STARTED` | `WO-002` | [Phase 1 工单](docs/specs/Phase1-V0.1-开发工单与接口契约.md) |
| **Phase 1 (V0.1)** | M8 / 暂存箱 | 离线 Excel/CSV 与剪贴板解析 + `Staging Inbox` 审批流 | `NOT_STARTED` | `WO-003` | — |
| **Phase 1 (V0.1)** | M1 前端壳 | 44px 单画布极简顶栏（`≤5` 控件）+ `CommandBar` + `MaskMode` | `NOT_STARTED` | `WO-004` | — |
| **Phase 1 (V0.1)** | M1 矩阵 | `MatrixCanvas` 虚拟滚动 + 十字高亮 + `OUT` 沉底折叠 | `NOT_STARTED` | `WO-005` | — |
| **Phase 1 (V0.1)** | M1 抽屉 | `InspectorDrawer` 毛玻璃抽屉 + 空白即隐藏 + 4 跳链式瞬移 | `NOT_STARTED` | `WO-006` | — |
| **Phase 1 (V0.1)** | M8 前端导入 | 全画布拖拽/粘贴导入条 `IngestBar` + 暂存箱 Diff 确认 | `NOT_STARTED` | `WO-007` | — |
| **Phase 1 (V0.1)** | 联调与终审 | Mock 切换真实 Tauri `invoke` + Judge Gate 五项审计全绿 | `NOT_STARTED` | `WO-008` | — |
| **Phase 2 (V0.2)** | M1/M5/M6/M8 | Sigma.js 星图、冲突雷达、申诉工坊、API/MCP 凭据、Proxy/SSH 解析 | `NOT_STARTED` | `WO-010`~`014` | [产品总纲](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) |
| **Phase 3 (V0.5)** | M2/M7 | Argon2id + XChaCha20 + `zeroize` + PNG 隐写/蜜罐卷 + 登录态 `Env Lock` | `NOT_STARTED` | `WO-020`~`023` | [产品总纲](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) |
| **Phase 4 (V0.8)** | M3/M9 | 本地 MCP 7 接口 + JIT + 盲句柄 + 双轨本地扫描 + `<30KB` 伴生插件 | `NOT_STARTED` | `WO-030`~`033` | [产品总纲](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) |
| **Phase 5 (V1.0)** | M4/发布 | `<300KB` 离线 HTML 胶囊 + 公钥回传 + 30 分钟 0 外连抓包审计 | `NOT_STARTED` | `WO-040`~`042` | [产品总纲](agentsplan/AnchorVault-产品总纲-V0.1至V1.0.md) |
