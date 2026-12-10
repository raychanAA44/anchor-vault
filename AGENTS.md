# Anchor Vault (mm) · 开发宪法（v6.0 · SSOT）

> **致所有 Coding Agents**：编写、修改或审查任何代码之前，必须通读并无条件遵守本文件。  
> 唯一权威规格真源（SSOT）位于 `00-AnchorVault现行真源/`，裁决优先级：`SPEC.md (v6.0)` $>$ `ARCHITECTURE.md (v1.1)` $>$ `M01 (v6.0)` / `M02 (v2.0)` / `M05 (v3.0)` $>$ `impl_contracts/`。

---

## 一、产品北极星（不可偏移）

**Anchor Vault** 是一款**纯离线优先（Zero Outbound by Default）**、贴合现代电子消费习惯的个人数字生活与凭据中枢。  
技术栈：`Tauri 2.0 (Rust Edition 2021/2024)` + `Svelte 5 (Runes)` + `TypeScript Strict` + `Tailwind CSS v4` + `SQLCipher (WAL + FTS5)` + `SHA-256 内容寻址加密冷块`。  
主架构：顶栏单一档案作用域切换 + **4 主导航（`首页 / 资产[目录·账本·关联] / 注册 / 邮箱`）** + 全局 **`+ 速录`**（3 步无键盘录入）+ 底部非阻塞数字助手（`⌘J` / `Ctrl+J`，默认收起 `196px`）。

---

## 二、一票否决红线（Hard Vetoes）

### 2.1 安全与网络红线
1. **严格默认零外连（Zero Outbound Network）**
   - `tauri.conf.json` CSP 锁死 `default-src 'self'; connect-src 'none'`；前端 `src/**` 严禁 `fetch`、`XMLHttpRequest`、`WebSocket`、外链 CDN 字体及任何外链图片 URL（36+ 平台 `BrandLogo` 必须走本地内联矢量 SVG）。
   - 所有受控联网统一收口于 `crates/anchor-core/src/net_gate/`（每处须标注 `# ALLOW_V4_NET: <purpose_id>`）或独立审计 `mail-bridge` crate，默认全部关闭。
2. **SQLCipher 单真源 + 冷热物理隔离**
   - 严禁明文 SQLite（禁 `sqlx` / `libsql` / `tauri-plugin-sql`）；仅允许 `rusqlite`（`bundled-sqlcipher` 加密特性）。
   - 敏感原文（密码、完整卡号、CVV、效期、私钥、TOTP Secret、2FA 恢复码、OAuth Token、邮件正文与验证码）零入 FTS5 索引；大体积冷资产存 `SHA-256 + Zstd + XChaCha20-Poly1305` `.avcb` 冷块。
   - Rust 侧持有明文密钥的结构体必须派生 `zeroize::ZeroizeOnDrop`；主口令通过 `Argon2id + HKDF` 四域隔离派生子密钥。
3. **Anti-InfoStealer 与零信任写入闸**
   - 禁止读取 Chrome/Edge 加密 `Cookies` 数据库或强行调用 DPAPI/Keychain 解密第三方浏览器凭据。
   - 任何外部 MCP、本地扫描器与批量导入严禁直写主库，全部进入 `staging_proposals`（`待审变更`）经人工核准落盘。

### 2.2 v6.0 视觉气质、四态生命周期与反巨石铁律
1. **两级聚合类目 + 三层渐进展现（L1/L2/L3）**：基础资料（`个人档案 / 支付方式 / 通讯方式 / 日用凭据`）与 6 大一级聚合服务域（`数字办公 / 消费生活 / 影音娱乐 / 金融支付 / 社交通讯 / 开发运维`）严格隔离，严禁拼接口水类目名。
2. **多态载体分化与四态生命周期**：物理翻转卡严格留给实体器物（支付卡/证件/SIM/恢复板/纯 VPS 节点）；普通互联网账号使用 `ServicePassCard`（`engineering / pass / identity`）。严禁常驻虚线占位框（拖拽靶区仅在拖拽态浮现）。
3. **能力守恒与反巨石并行**：单视图文件严格模块化控体量（如 `ViewVault.svelte < 58 KB`、`ViewRegister.svelte < 52 KB`），**严禁以瘦身为名删减检索、原地编辑、历史回溯、被动 OTP 条或图谱缩放交互**。
4. **定高与合成层性能预算**：顶栏 `44px` / 次栏 `40px` / 行 `32px` / 底栏 `28px`、`0px` 盒模型抖动；仅动画化 `transform` 与 `opacity`，严禁 `transition: all`、`backdrop-blur` 大面积滤镜、`animate-pulse`、Unicode Emoji 与 `snake_case` UI 外泄。

---

## 三、锁死技术栈与禁止依赖

| 维度 | 允许且强制 | 明确禁止 |
| :--- | :--- | :--- |
| 桌面壳与后端 | Tauri 2.0 + Rust (`anchor-core`) | Electron、Node.js/Python Sidecar |
| 前端框架 | Svelte 5 Runes + TypeScript Strict + Tailwind CSS v4 + Bits UI | React、Vue、Svelte 4 `$:`、AntD/MUI/Bootstrap |
| 数据与加密 | `rusqlite (bundled-sqlcipher)`、`argon2`、`chacha20poly1305`、`hkdf`、`sha2`、`zstd`、`zeroize` | 明文 SQLite、明文 `localStorage` 存业务数据 |
| 视觉与隐私 | 深渊墨金 / 报纸×安德森日间版双主题（WCAG AA `>= 4.5:1`）、`masking.ts` 分级露头尾 + `⌘.` 全防窥、纯内联矢量 `BrandLogo` | 彩虹霓虹渐变、重框套重框、正面裸露 16 位明文卡号、外链图标 |

---

## 四、提交前倒置自检清单（Judge Gate）

- [ ] **场景与气质**：无常驻虚线占位框、无重框套重框、无标题回声、无普通账号套银行卡壳；正常关系边保持暖灰/古铜，高饱和朱砂红 `--err` 绝对独占风险/冲突/过期。
- [ ] **单一事实源与安全**：摘要读数与下钻列表严格同源；卡片正面 16 位明文卡号为 `0`；全站唯一 `clipboardLease`；防窥态 `⌘.` 同步回正所有翻开卡。
- [ ] **构建与红线**：`npm run check` 严格 **`0 errors and 0 warnings`**、`npm run build` 通过；Rust 联调阶段 `cargo check && cargo test --workspace` 全绿；静态扫描 `0` Emoji / `0` `transition: all` / `0` `backdrop-blur` / `0` 外链 URL。