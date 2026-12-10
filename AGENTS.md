# Anchor Vault (mm) · 开发宪法（v6.1 · SSOT）

> **致所有 Coding Agents**：编写、修改或审查任何代码之前，必须通读并无条件遵守本文件。
> 唯一权威规格真源（SSOT）位于 `00-AnchorVault现行真源/`，裁决优先级：`SPEC.md (v6.1)` $>$ `ARCHITECTURE.md (v1.2)` $>$ `M01 (v6.1)` / `M02 (v2.1)` / `M05 (v3.1)` $>$ `impl_contracts/`（`M02 v1.2` / `M01 IPC v1.3`）。

---

## 一、产品北极星（不可偏移）

**Anchor Vault** 是一款**纯离线优先（Zero Outbound by Default）**、贴合现代电子消费习惯的个人数字生活与凭据中枢。
技术栈：`Tauri 2.0 (Rust Edition 2021/2024)` + `Svelte 5 (Runes)` + `TypeScript Strict` + `Tailwind CSS v4` + `SQLCipher (WAL + FTS5)` + `SHA-256 内容寻址加密冷块`。
主架构：顶栏单一档案作用域切换 + **4 主导航（`首页 / 资产[目录·账本·关联] / 注册 / 邮箱`）** + 全局 **`+ 速录`**（3 步无键盘录入）+ 一键锁定钮 + 底部非阻塞数字助手（`⌘J` / `Ctrl+J`，默认收起）。

---

## 二、一票否决红线（Hard Vetoes）

### 2.1 安全、加密与网络红线
1. **严格默认零外连**：`tauri.conf.json` CSP 锁死 `default-src 'self'; connect-src 'none'`；前端 `src/**` 严禁 `fetch`、`XMLHttpRequest`、`WebSocket`、外链 CDN 字体及任何外链图片 URL（48 平台 `BrandLogo` 全部走本地内联矢量 SVG）；受控联网统一收口于 `net_gate/`（每处标注 `# ALLOW_V4_NET: <purpose_id>`）或独立审计 `mail-bridge` crate。
2. **SQLCipher 单真源 + 冷热物理隔离**：仅允许 `rusqlite (bundled-sqlcipher)`，严禁明文 SQLite；Argon2id + HKDF 四域隔离；高敏结构体派生 `ZeroizeOnDrop`；**严禁将 `password / cvv / totp_secret / backup_codes / recovery_key_single / payment_pin / essentials.secret_value_enc / 邮件正文与 OTP` 写入 FTS5**。
3. **Anti-InfoStealer 与零信任写入闸**：禁止读取第三方浏览器 `Cookies` 或调用 DPAPI 盗取凭据；外部 MCP、扫描器与批量导入统一落入 `staging_proposals` 经人工核准落盘。
4. **全生命周期防泄密铁律**：
   - 所有锁定触发路径必须收口至唯一 `requestVaultLock()` 总线，同步清空全部敏感状态数组（含 `profiles / essentials / subscriptions / registrationTemplates`）、浮层、Toast 与 `clipboardLease`；
   - 冷启铸造返回 24 词后必须走 Step 1.5 抽查并立即清零内存；
   - 锁屏 HUD 按 `Esc` 先清密码再最小化，绝不绕过锁定；
   - 失焦/切后台激活零模糊纯色隐私幕布；窗口关闭拦截未保存脏态并在退出前强制清零剪贴板。

### 2.2 v6.1 视觉气质、横切面纪律与反巨石铁律
1. **两级聚合类目 + 48 平台 2026 政策底座**：基础资料（4 项）与 6 大一级服务域（23 二级子类）严格隔离，动态消费 `platformRegistry.ts` 与 `platformPolicies.ts`（无密码/短信优先平台不强填假密码、Claude 拦截 VoIP、找回抽屉 5 态分流）。
2. **多态载体与四态生命周期**：物理翻转卡严格守界，普通账号用 `ServicePassCard`；严禁常驻虚线占位框与重黑框套重黑框；`0` 值区块静默隐藏。
3. **横切面开发硬纪律**：新增敏感数组必入 `doResetStore()`；新增模态/抽屉必入 `closeTopmost()` `Esc` 退栈；新增可编辑表单必挂 `registerDirtyGuard()`；新增密码/PIN 输入必联动 `maskingMode === 'full'`。
4. **能力守恒与性能净度**：单文件控体量必须通过模块化拆分实现（禁删功能换字节）；顶栏 `44px` / 次栏 `40px` / 行 `32px` / 底栏 `28px` `0px` 抖动；`0 transition: all`、`0 backdrop-blur`、`0 animate-pulse`、`0 Emoji`、`0 snake_case` UI 外泄。

---

## 三、提交前倒置自检清单（Judge Gate）

- [ ] **契约与范围锁**：数据结构与 `M02 实施契约 v1.2`（`schema_version = 2`）、`M01 IPC 契约 v1.3`（10 项 `IpcErrorCode`）100% 一致；冻结文件 `0 B` 改动。
- [ ] **安全与全生命周期**：正面 16 位明文卡号为 `0`；全站唯一 `clipboardLease`；`L1–L8` 全生命周期闭环（24 词清零、切后台纯色幕布、锁屏全数组擦除、关闭脏态拦截）通过。
- [ ] **构建与静检**：`npm run check`（`0 errors and 0 warnings`）、`npm run build`、`cargo check && cargo test --workspace` 全绿；静态扫描 `0` 红线命中；未在宿主机实测项诚实标 `LOCAL ONLY`。
