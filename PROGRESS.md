# PROGRESS · Anchor Vault (`mm`) 研发进度看板

> **SSOT**：`D:\Obsidian\程序开发\moneymoney\00_master_outline.md`（v4.4）  
> **归档说明**：原 V2.1 协作底座脚本与历史配置已完整归档于分支 `archive/v2.1-collab-hub`（`5624fa1`）。

---

## 一、历史基座与视觉壳现状（诚实边界）

### 后端基座（已筑底，业务读写待接通）
- [x] **[DONE] CH-02 契约与底层加密骨架**：`schemas/ch02/*.schema.json`、`entities.rs`、`0001_ch02.sql`（7 张 CH-02 基础真相域表，含分组/关联物理子表共 10 表）、`SqlCipherDb`（ADR-001 `bundled-sqlcipher-vendored-openssl`）、`crypto.rs`（`Argon2id`/`HKDF`/`ZeroizeOnDrop`）、`cold.rs`、`fingerprint.rs`、`contract_tests.rs`。
- [ ] **[GAP] 业务空心化与双模型未收口**：`commands_ch02.rs` 查询当前多为 `NotImplemented`；仍遗留 V0.1 `GraphStore` / `hot.rs` / `commands.rs`；`keys.rs` 使用随机 dev key，`lib.rs` 首启仍灌 `mock_vault_v01.json`。

### 视觉轨 S0–S6（2026-11-30 交付：**视觉壳 / Mock 态**）
- [x] **[MOCK_SHELL] S0–S3 视觉壳**：`TopBar`、`BottomBar`、`ViewOverview`、`ViewVault`、`ViewRegister` 组件骨架落位（组件层 **0 处真实 Tauri `invoke`**；`ViewOverview` 卡包仍含 `linear-gradient` 待去渐变；`ViewRegister` `liveOtp` 写死 `'749208'`；`ViewMail` 第五主视图尚未创建）。
- [x] **[MOCK_SHELL] S4 关联图谱**：Canvas 2D + 四滤镜 + 三布局 + Verlet 物理 + 450ms 形变 + Inspector（纯前端 Mock 图数据，换绑尚未写回 SQLCipher `field_history`）。
- [x] **[MOCK_SHELL] S5 底部 IDE 控制台**：三标签（`指令台` 7 态 FSM / `本地工具` / `外部协议`）+ 高度拖拽 `120px–60vh`（内部确定性 Mock 产物与静态提案，未接真实后端与 `staging_proposals`）。
- [x] **[MOCK_SHELL] S6 冷启动/空态/错误态/快捷键**：五步冷启动（含硬编码假 24 词）、四视图空态、顶沿错误条、键位图谱、命令面板、设置抽屉（静态安全绿灯）、锁屏视觉壳（当前任意非空密码即进）。
- [x] **[VERIFIED] S3 注册台 06 账单地址**：在默认 `196px` 控制台高度下 6 块全部可见，非渲染缺陷；详见 [docs/HANDOFF_VISUAL_S4_S6.md](docs/HANDOFF_VISUAL_S4_S6.md)。

---

## 二、v4.4 重制执行路线（当前阶段）

### Phase 0 · 止血与契约统一
- [x] **[DONE] S0-GIT**：建立 `archive/v2.1-collab-hub` 留档分支、加固 `.gitignore` 敏感文件防护、统一全仓 SSOT 文档（消除 v4.0/v4.4、`PlainSandboxStorage` 与 `rusqlite` 口径漂移）、冻结干净源码基线。
- [x] **[DONE] S0-CONTRACT**：已完成 `0002_staging.sql`（`staging_proposals` STRICT 强约束表 + `usage_events.kind`）与对应 JSON Schema、一次性冻结 P1A 写/查询/审单/风险/图谱 DTO 及 P1B 信封/锁屏 DTO（`src-tauri/src/ipc.rs`）与命令映射总表（`schemas/ch02/README.md`）、事务原子并发迁移、拆解 `graph.rs:1022` 10ms 墙钟 flaky 测试。PM 关口已放行 Phase 1A。

### 后续待放行阶段（严禁跨关口抢跑）
- [x] **[DONE] Phase 1A（V0.1 真数据闭环 · `94582cb` 已由 PM 签收放行 Phase 1B）**：`P1A-BE-CORE` + `P1A-FE-STORE` + `P1A-BE-RISK` + `P1A-FE-WIRE` + `P1A-FIX`（`P1A-FIX-BE` ∥ `P1A-FIX-FE`：SQLCipher 7 张 CH-02 基础真相域表 + `staging_proposals` 含 `0003_monotonic_version_audit.sql` 单调版本锁与批次审计、`last4`/冷块共用校验与 `Zeroizing` 解封清零、注册硬拦截与 `password_ref` 提升、前端显露竞态/pending 游标队列/显式边换绑/假入口清零）。
- [x] **[SUBMITTED · AWAITING_V01_JUDGE_GATE] Phase 1B（真安全与 UX 深化 · 已提交并过双主题 CDP，待异构红队 `youzi/gpt-6.2-sol#max` V0.1 终验）**：Step 1（`c2d1001` `vault.envelope` 原子信封/Argon2id/HKDF/真锁屏/开发库接管/退避/`zeroize`/Win32 隐私剪贴板守卫 + `cb367a1` `ViewOverview` 去渐变/宣纸主题/TOTP 微环/资产库星阵热图/历史回滚）+ Step 2（前端无开库冷启动路由/真锁屏擦除/退避倒计时/口令轮换/安全偏好/`vaultStore.privateCopy` 全视图接线 + Release 零 dev 路径扫查 + `1600×1000`/`1280×800` 双主题无头 CDP WCAG AA 与零溢出实测通过）。待 `youzi/gpt-6.2-sol#max` 执行 Phase 1B / V0.1 终验否决门（严禁跨关口抢跑 Phase 2A）。
- [ ] **Phase 2A–2B（邮箱中枢与本地智能）**：独立 `ViewMail.svelte`、独立审计 crate `mail-bridge`、注册台被动验证码条、真实本地 IDE 引擎与 SSH/OAuth 扩展。
- [ ] **Phase 3–4（灾备同步与双向 MCP）**：24 词 BIP-39 复活、多端冲突 Diff、`<300KB` 离线 HTML、受限双向 MCP Server。
