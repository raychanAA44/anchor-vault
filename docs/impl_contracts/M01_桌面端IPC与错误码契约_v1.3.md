# M01 实施契约 · 桌面端 Tauri IPC、统一错误码与窗口/剪贴板/全生命周期状态机（v1.3 · 现行生效 · Wave R6 收口定稿 · Schema v12）

> **文档层级**：第三层 · 模块施工技术参照（实施契约层 · 编号 `2 / 3`）
> **归属模块与波次**：`[[M01_桌面端视觉与UX交互规范]] (v6.1)` · **Wave R1 现行生效** · **v1.5 实装定稿 + Wave R6 收口：234 条 `vault_*` IPC（含 `vault_http_acl_upsert/list/delete`）与全部实装事件见 §3.12 / §四 / §八**
> **消费对象**：`commander`、`ux-lead`、`dev-worker`、`ux-worker`、`judge`（前后端调用签名、顶层错误码与仲裁状态机的唯一施工准绳）。
> **实证扶正说明（v1.3 基线）**：本契约命名与枚举已反向对齐云端 `v0.7 R5.3b` 真实前端/后端基线（`vault_*` 命令族、`IpcErrorCode`、`vault://` 事件）；严禁为迁就早期绿地命名而反向重写存量 `vault_*` 接口。v1.5 实装定稿口径（2026-12-17 · HEAD `89ad826`）：`tauri::generate_handler!` 实测 **`214`** 条 `vault_*`（非 `vault_` 前缀 `0` 条）；WO-R6-01A 移除 2 条孤儿 NHI IPC 后为 `212` 条；**现行收口水位（WO-R6-03A · Schema v12）为 `234` 条**（234/234 全部 `vault_*`、零孤儿；单源 TS `src/lib/generated/ipcTypes.ts` + `ipc_typegen_drift` 门禁），完整增量见 §八。

---

## 一、统一返回信封与冻结顶层错误码表

所有 Tauri `invoke` 命令**必须**返回标准 JSON 信封 `CommandResult<T>`（严禁直接抛裸字符串异常）：

```typescript
export type IpcErrorCode =
  | "not_implemented"
  | "invalid_argument"
  | "not_found"
  | "conflict"
  | "crypto_locked"
  | "rate_limited"
  | "validation_failed"
  | "storage"
  | "forbidden"
  | "internal";

export interface IpcError {
  code: IpcErrorCode;
  message: string;
  detail?: string;
}

export type CommandResult<T> =
  | { ok: true; data: T }
  | { ok: false; error: IpcError };
```

### 1.1 顶层 `IpcErrorCode` 细分语义（`detail` 承载，不新增顶层 code）
| `code` | `detail` 细分语义 | 触发场景与前端强制表现 |
| :--- | :--- | :--- |
| `crypto_locked` | `INVALID_PASSWORD` / `BIOMETRIC_CANCELLED` / `META_CORRUPTED` | 锁屏 HUD 触发朱红震荡散脱；校验失败即时反馈 |
| `rate_limited` | `LOCKOUT_COOLDOWN` | 连续输错主密码达 5 次后指数冷却，显示等宽冷却倒计时 |
| `crypto_locked` | `SESSION_IDLE_EXPIRED` / `SYSTEM_SUSPENDED` / `MANUAL_LOCK` | 前端立即清零内存态敏感 Store 并切回锁屏 HUD |
| `validation_failed` | `WEAK_PATTERN_TEMPLATE` / `INVALID_TOTP_BASE32` / `PRIVACY_MASK_BLOCKED` | 表单内侧转朱红 `0px` 抖动 + `11.5px` 单行修复提示 |
| `forbidden` | `DUP_PLATFORM` / `RISK_PROPAGATION` / `CROSS_GROUP_CONFLICT` | 注册台阻断提交，要求完成长按充能/保险栓滑轨生成 `waiver_token` |
| `forbidden` | `NET_DISABLED_BY_DEFAULT` / `PROBE_TIMEOUT` | 顶沿 `38px` 通知条提示开启开关或切手工输入 |


---

## 二、核心共享 TypeScript 类型定义（与 Rust `serde` 严格对齐）

```typescript
export type EntityType =
  | "identity" | "address" | "card" | "phone" | "email"
  | "proxy_node" | "browser_container" | "platform_account"
  | "cloud_account" | "ssh_key";

export type ServiceDomain =
  | "workspace" | "commerce" | "media"
  | "finance" | "social" | "infrastructure";

export type BaseAssetCategory =
  | "profiles" | "payments" | "contacts" | "essentials";

export type LifecycleStatus =
  | "active" | "cooldown" | "appealing" | "banned"
  | "archived" | "migrated" | "deleted_upstream";

export type MaskingMode = "head_tail" | "head_only" | "full";
export type AuthMethod = "password" | "sso" | "phone_otp" | "email_otp" | "passkey";
export type AuthParadigm = "password_first" | "passwordless_code" | "phone_sms_first" | "passkey_default" | "sso_preferred";
export type MfaPolicy = "none" | "optional" | "mandatory";
export type RecoveryArtifactType = "backup_codes_16" | "backup_codes_8" | "recovery_key_28" | "steam_r_code" | "recovery_contact" | "kyc_appeal";
export type CloseAction = "tray" | "lock_quit";

export type RiskTier = "low" | "medium" | "high";

export interface ClipboardLeaseState {
  active: boolean;
  lease_id: string | null;
  source_key: string | null;   // 精确对应触发按钮唯一键，如 "ent_01J...:password"
  ttl_sec: number;             // 总时长（15 / 30 / 60）
  remaining_ms: number;        // 剩余毫秒数（0 时归零）
  expires_at_ms: number | null;
}

export interface RiskEvaluationItem {
  entity_id: string;
  entity_kind: EntityType;
  title: string;
  alias_l0: string;
  risk_score: number;
  tier: RiskTier;
  flags: {
    dup_platform: boolean;
    risk_propagation: boolean;
    cross_group_conflict: boolean;
    implicit_link: boolean;
    new_account_watch_14d: boolean;
  };
  linked_count: number;        // 驱动「联 N」徽标
  same_category_count: number;
  reasons: string[];           // 精炼 2–4 字关键词数组
}

export interface BootState {
  initialized: boolean;        // false → 走 30 秒 3 步冷启快配（含 Step 1.5 24 词封缄）；true → 走锁屏 HUD
  locked: boolean;
  biometric_available: boolean;
  failed_unlock_count: number;
  lockout_remaining_sec: number;
  masking_mode: MaskingMode;
  active_profile_id: string;   // "all" 或 prf_<ulid>
  close_action: CloseAction;
  background_blur_shield: boolean;
  lock_on_minimize: boolean;
  window_mode: "launcher_hud" | "onboarding_full" | "main_vault";
}
```

---

## 三、现行 `vault_*` 命令族基线（共 234 个命令 · Wave R6 收口定稿 · Schema v12，按域分组，最终签名以 `src-tauri/src/ipc.rs` / `src/lib/generated/ipcTypes.ts` 实测为准）

> **实证扶正基线**：本节取代早期「36 个绿地命令」草案。3.1–3.10 为早期 102 条存量命名基线（R6.6 封板时点）；严禁合流时反向重写这些存量接口。经 R1–R4、v1.0 闸口、Wave R5 增量与 Wave R6 收口演进，截至 `89ad826` 实测 `214` 条；WO-R6-01A 移除 2 条孤儿 NHI IPC 后 `212` 条；Wave R6 依次新增 22 条（R6-02A Passkey/CXF 6 条 + R6-02C 离线高 ROI 13 条 + R6-03A `http_acl_rules` 持久化 3 条），**现行 `234` 条**（3.11 硬约束、v1.5 增量 35 条与 Wave R6 收口增量见 §3.12 / §八；单源 TS `src/lib/generated/ipcTypes.ts` + `ipc_typegen_drift` 门禁）。

### 3.1 ① 锁屏/信封/密钥轮换与快照
`vault_probe_envelope`、`vault_forge_master_key`、`vault_unlock`、`vault_unlock_with_recovery`、`vault_lock`、`vault_rotate_passphrase`、`vault_rotate_master_key`、`vault_create_snapshot`、`vault_list_snapshots`、`vault_rollback_snapshot` 等。

### 3.2 ② 安全配置、心跳与隐私剪贴板
`vault_security_status`、`vault_get_security_prefs`、`vault_update_security_prefs`、`vault_touch_activity`、`vault_private_copy`、`vault_reveal_secret`、`vault_seal_secret`。

### 3.3 ③ 实体/分组/边/历史/总览与图谱
`vault_list_entities`、`vault_get_entity`、`vault_upsert_entity`、`vault_delete_entity`、`vault_restore_entity`、`vault_list_groups`、`vault_upsert_group`、`vault_query_edges`、`vault_upsert_edge`、`vault_rebind_edge`、`vault_list_field_history`、`vault_rollback_field`、`vault_get_overview_snapshot`、`vault_get_graph_projection`。

### 3.4 ④ 注册台、风控排雷与习惯公式
`vault_preflight_score`、`vault_get_risk_propagation`、`vault_address_fingerprint`、`vault_save_registration_draft`、`vault_commit_registration`、`vault_generate_pattern_password`、`vault_check_password_collision`、`vault_list_password_patterns`、`vault_upsert_password_pattern`。

### 3.5 ⑤ 导入、粘贴编译与待审变更
`vault_import_probe_file`、`vault_import_preview`、`vault_import_commit`、`vault_import_rollback_batch`、`vault_compile_paste`、`vault_commit_paste_slot`、`vault_list_staging_proposals`、`vault_create_staging_proposal`、`vault_resolve_staging_proposal`。

### 3.6 ⑥ 邮箱中枢
`vault_get_mail_hub_snapshot`、`vault_list_mail_channels`、`vault_upsert_mail_channel`、`vault_sync_mail_channel`、`vault_mail_oauth_*`、`vault_get_mail_sanitized_body`、`vault_get_active_mail_otp`、`vault_discover_unmanaged_accounts`、`vault_mail_fetch_remote_images` 等。

### 3.7 ⑦ 控制台与本地工具
`vault_run_local_tool`、`vault_probe_ollama`、`vault_run_console_command`。

### 3.8 ⑧ SSH、白名单扫描与粉碎
`vault_generate_ssh_key`、`vault_ssh_sign`、`vault_scan_whitelist`、`vault_stage_scanned_files`、`vault_execute_shred`。

### 3.9 ⑨ 加密备份、多端增量同步与离线胶囊
`vault_export_avbackup`、`vault_restore_avbackup`、`vault_export_offline_capsule`、`vault_sync_*`、`vault_run_cold_gc`。

### 3.10 ⑩ v6.0 / v6.1 架构增量命令族（对应前端 R6.1–R6.6，后端联调新增落盘）
* **档案、日用凭据与冷启快配**：`vault_list_profiles`、`vault_upsert_profile`、`vault_list_essentials`、`vault_upsert_essential`、`vault_delete_essential`、`vault_complete_quick_setup`；
* **3 步速录、原地编辑与 5 态找回包**：`vault_quick_add_account`、`vault_update_entity_field`（自动压栈 `field_history`）、`vault_toggle_backup_code_used`、`vault_update_recovery_key_single`（写入 `field_history`）、`vault_set_lifecycle_status`；
* **订阅账本与邮箱原子桥接**：`vault_list_subscriptions`、`vault_upsert_subscription`、`vault_delete_subscription`、`vault_sync_mail_billing_and_create_account`（单事务建精简壳 + 写订阅账单并返回 Undo 句柄）、`vault_set_custom_fx_rates`；
* **注册模板与 2026 政策防撞**：`vault_list_registration_templates`、`vault_save_registration_template`、`vault_delete_registration_template`、`vault_check_registration_collisions`（含全生命周期查重、VoIP 虚拟号硬阻断、KYC 提醒与 SSO 传导）；
* **分级掩码、双态体检与全生命周期原生桥**：`vault_set_masking_mode`（`head_tail | head_only | full`）、`vault_run_security_audit`（输出 `signal` + `items[]`）、`vault_upsert_custom_registry_item`、`vault_unlock_with_biometric`（Touch ID / Windows Hello 真机桥）、`vault_clear_clipboard_now`（锁屏/关闭瞬间即时清零 OS 剪贴板）；`vault_update_security_prefs` 增量承接 `close_action`、`background_blur_shield` 与 `lock_on_minimize`。

### 3.11 命令族硬约束（沿用原钢线）
* 严禁前端通过 `localStorage` 持久化业务数据；严禁 Wave R1 暴露邮箱拉取（R2）或外部 MCP（R4）命令。
* 参数结构与返回类型以 `src/lib/types.ts` 为唯一准绳；本节仅登记命令域与命名，不重新发明签名。
* 顶层错误一律使用 `IpcErrorCode`；细分语义经 `IpcError.detail` 透传，严禁新增顶层 code 破坏前后端对账。

### 3.12 v1.5（Wave R5）与 Wave R6 收口实装增量命令族（现存 55 条：R5 33 条 + R6 22 条）

> 以下原 35 条 R5 增量中现存 33 条为 `commands_ch02::vault_*`，已在 `src-tauri/src/lib.rs` 的 `tauri::generate_handler!` 实装注册（R6-01A 移除 2 条孤儿 NHI IPC），与存量共同构成 `212` 条。
> **Wave R6 收口增量（22 条，现行合计 `234` 条 `vault_*`，234/234 零孤儿）**：
> * **R6-02A 原生 Passkey / FIDO CXF v1.0（6 条）**：`vault_passkey_create`、`vault_passkey_list`、`vault_passkey_sign_assertion`、`vault_passkey_delete`、`vault_cxf_export`、`vault_cxf_import`；
> * **R6-02C 离线高 ROI（13 条）**：`vault_shamir_split`、`vault_shamir_recover`、`vault_travel_set_group_safe`、`vault_travel_activate`、`vault_share_group_create`、`vault_share_group_rotate_key`、`vault_spend_guard_get_limits`、`vault_spend_guard_set_limits`、`vault_spend_guard_submit`、`vault_spend_guard_resolve`、`vault_privacy_strip_image_metadata`、`vault_privacy_apply_watermark`、`vault_privacy_decode_sd_jwt`；
> * **R6-03A `http_acl_rules` 持久化（3 条）**：`vault_http_acl_upsert`、`vault_http_acl_list`、`vault_http_acl_delete`（详见 §8.6）。
> 签名以 `src-tauri/src/ipc.rs` / `src/lib/generated/ipcTypes.ts` 为准；TS 单源由 `scripts/gen-ipc-types.ps1` 重生成，`cargo test --test ipc_typegen_drift --offline` 校验 `EXPECTED_COMMAND_COUNT = 234`。

* **R5-1 信任底座 / 离线急救卡 / 云目录同步 / MCP 边界（7 条，R6-01A 移除 2 条孤儿 NHI IPC）**：`vault_audit_chain_status`、`vault_audit_chain_list`、`vault_export_emergency_kit_pdf`、`vault_confirm_emergency_kit_verified`、`vault_emergency_kit_status`、`vault_sync_dir_status`、`vault_mcp_bind_client_boundary`；
* **R5-2 Quick Access / 浏览器伴生桥接 / Agentic Autofill（12 条）**：`vault_quick_access_state`、`vault_quick_access_show`、`vault_quick_access_hide`、`vault_quick_access_search`、`vault_quick_access_copy`、`vault_quick_access_totp_preview`、`vault_quick_access_set_hotkey`、`vault_browser_bridge_status`、`vault_browser_bridge_register`、`vault_browser_bridge_open_extension_dir`、`vault_agentic_autofill_list`、`vault_agentic_autofill_resolve`；
* **R5-3 Secretless Coding Shield / 配置接管 / 零落盘 DLP（9 条）**：`vault_coding_shield_detect`、`vault_coding_shield_install`、`vault_coding_shield_uninstall`、`vault_coding_shield_scan_configs`、`vault_coding_shield_stage_takeover`、`vault_coding_shield_apply_takeover`、`vault_coding_shield_rollback_takeover`、`vault_coding_shield_scan_dlp`、`vault_coding_shield_sync_agents_md`；
* **R5-4 NHI 治理台账 / 第 7 维体检 / 零停机轮换（5 条）**：`vault_nhi_ledger_list`、`vault_nhi_detail`、`vault_nhi_audit_check`、`vault_nhi_rotation_playbook`、`vault_nhi_rotate_secret`。

---

## 四、后端推送事件总线契约（`vault://` Events）

| 事件名 | Payload 精确结构 | 前端强制响应行为 |
| :--- | :--- | :--- |
| `vault://locked`（已落地） | `{ reason: 'manual' \| 'idle' \| 'suspend', locked_at: number }` | 立即清零所有 Svelte 敏感 `$state`、关闭所有浮卡/抽屉、切换锁屏 HUD |
| `vault://unlocked`（已实装） | `{ method: 'passphrase' \| 'recovery' \| 'biometric' }` | 解除锁屏态并触发会话状态刷新 |
| `vault://mail-otp`（已落地） | `{ entity_id: string, otp: string, received_at: number }` | 注册台被动 OTP 条行内直拷，零明文入 FTS5 |
| `vault://clipboard-lease-changed`（已实装） | `ClipboardLeaseState` | 同步驱动全局唯一 `SecretActionPill` 倒计时槽位；旧按钮瞬间复位 |
| `vault://privacy-mask-changed`（已实装） | `{ enabled: boolean, mode?: string, masking_mode?: string }` | 全画布即时切 `alias_l0` / 掩码；开启态拒绝明文显露并高亮顶沿防窥微标 |
| `vault://tray-restore`（已实装） | 无业务载荷（`()`） | 锁定态恢复锁屏 HUD 视图 |
| `vault://mcp-status-changed`（已实装） | `McpHostStatusDto` | 刷新外部 MCP 宿主/租约/待授权状态 |
| `vault://mcp-auth-requested`（已实装） | `McpAuthRequestedEvent` | 升起 `NoticeBar` 审批条，人工三键授权后方可继续 |
| `vault://staging-count-changed`（前端拉取刷新，Rust 未主动推送） | `{ pending_count: number }` | `pending_count == 0` 彻底隐藏底栏 `待审变更` 徽标；`> 0` 亮起精确计数 |
| `vault://usage-telemetry-pulse`（前端拉取刷新，Rust 未主动推送） | `{ day_utc: string, delta: number, entity_id: string }` | 实时驱动总览 60 日声呐脉冲针与快捷访问活跃重排 |
| `vault://audit-integrity-alert`（R5-1 已实装 · 新增） | `AuditIntegrityAlertDto { status: 'ok' \| 'broken' \| 'empty', checked_count: number, broken_at_seq?: number, broken_event_id?: string, reason_code?: 'hash_mismatch' \| 'prev_hash_gap' \| 'missing_genesis', human_reason?: string, recommended_actions: string[], verified_at_ms: number }` | 审计链断裂立即呈现高危告警并引导复核/导出诊断，禁止假装绿灯 |
| `vault://emergency-kit-progress`（R5-1 已实装 · 新增） | `{ stage: string, percent: number }`（如 `writing_atomic` 80） | 急救卡 PDF 导出进度反馈，原子写完成后确认 |
| `vault://agentic-autofill-requested`（R5-2 已实装 · 新增） | `AgenticAutofillApprovalDto`（`request_id`、`real_domain`、`client_id`/`client_name`、`matched_entity_id`/`matched_account_label`、`fill_fields`、`requires_reauth`、`raw_request_detail`） | `NoticeBar` 展示真实域名高亮与审批按钮；高敏强制 `vault_verify_reauth`；严禁展示明文密料 |
| `vault://native-wake-requested`（R5-2 已实装 · 新增） | `{ reason: string, occurred_at_ms: number }` | 伴生扩展 `wake_desktop` 触发主窗显示/取消最小化/置焦 |
| `vault://quick-access-state-changed`（R5-2 已实装 · 新增） | 字符串或 `{ event?: string, reason?: string }`：`shown` / `hidden` / `copied` / `hotkey_updated` / `hotkey_conflict` / `hotkey_toggled` | 速录浮窗与主窗同步刷新状态；热键冲突诚实提示 |
| `vault://ui-prefs-request`（R5-1 已实装 · 前端跨窗） | 无 payload | 速录浮窗启动时请求主窗下发主题/语言偏好 |
| `vault://ui-prefs-changed`（R5-1 已实装 · 前端跨窗） | `{ theme: Theme, lang: Lang }` | 主窗广播主题/语言，速录浮窗即时应用，消除双窗主题漂移 |

---

## 五、四大关键仲裁状态机（施工级规则 · v1.3）

### 5.1 锁屏 HUD ↔ 主金库窗口变身与托盘/关闭状态机
```text
[COLD_START]
   ├─ initialized == false ──► [ONBOARDING_FULL (1440×900)]
   │                              └─ Step 1 铸造 ─► Step 1.5 (24 词抄写 + 3 词抽查 + 清零) ─► Step 2/3 ─► [MAIN_VAULT]
   └─ initialized == true  ──► [LAUNCHER_HUD (680×420 透明无边框置顶 · 含最小化钮 + 生物识别)]
                                   ├─ Esc (有输入) ──► 清空密码输入保持锁定
                                   ├─ Esc (空输入) / 最小化钮 ──► minimizeWindow() 保持锁定（严禁绕锁）
                                   └─ 解锁成功 (口令 / 生物识别) ──► HUD 淡出 ──► [MAIN_VAULT (1440×900)]
                                                                                     │
         ┌───────────────────────────────────────────────────────────────────────────┼──────────────────────────────┐
         ▼ (blur / visibility hidden)                                                ▼ (顶栏/⌘L/设置/休眠/最小化锁)  ▼ (onCloseRequested)
[切后台纯色隐私幕布 (0 blur) + 翻卡回正]                                     [唯一 requestVaultLock() 总线]   [检查 registerDirtyGuard]
  └─ 重获焦点 → 0ms 退去并 touchActivity()                                    ├─ zeroize + 清全量 v6.1 数组    ├─ 有未保存 → 弹出原位拦截确认
                                                                              ├─ 清 clipboardLease + OS 剪贴板  └─ 放行 → 先清剪贴板：
                                                                              ├─ 关全部浮层/Toast                 · tray → hideWindowToTray()
                                                                              └─ unmaximize → [LAUNCHER_HUD]      · lock_quit → 落锁擦除 + destroy()
```

### 5.2 分级露头尾（`head_tail`）× 公共全防窥（`full` / `⌘.`）× 剪贴板单租约仲裁表
| 当前状态 | 默认展示口径（`masking.ts`） | 点击「隐私复制」 / 「按住显露」 | 系统联动动作 |
| :--- | :--- | :--- | :--- |
| **私人常态（`head_tail`）** | `<= 6` 位/CVV/PIN 全掩码；卡面仅露末四位 `•••• •••• •••• 4821`；`7–9` 位露首位；`>= 10` 位露首尾 | 允许调用 `vault_private_copy`（抢占单租约并写防历史剪贴板）与 `vault_reveal_secret`（5s 自动复掩） | 记录 `usage_events` 衰减脉冲 |
| **公共全防窥（`full` / `⌘.`）** | 全站高敏值降级为纯圆点；注册/速录表单密码与 PIN 框强转为 `type="password"` | **物理阻断**，返回 `validation_failed`（`detail: PRIVACY_MASK_BLOCKED`） | 同步广播强制回正所有已翻开实体卡，置灰禁用表单显露与复制钮，严禁写明文进剪贴板或 DOM |
| **锁屏 / 关闭退出瞬间** | 卸载主视图切回 HUD 或销毁 | 不可调用（`crypto_locked`） | 后端立即调用 `vault_clear_clipboard_now` 清空系统剪贴板、清零内存 DEK/全量前端数组并归零 `clipboardLease` |

---

## 六、黑盒验收断言矩阵（v1.3 · 全部对齐真实 `vault_*` 命名、10 项错误码与 `L1–L8`）

| 断言编号 | 对齐对抗项 | 确定性黑盒测试断言（前后端联调与 `judge` 门禁） |
| :--- | :---: | :--- |
| **`IPC-01`** | `ADV-01` | 默认设置下调用 IP 探测命令必须返回 `forbidden`（`detail: NET_DISABLED_BY_DEFAULT`）；前端静态扫描零 `fetch(` / `XMLHttpRequest` / 外链图片 URL。 |
| **`IPC-02`** | `ADV-05` | 在 200ms 内连续对 3 个不同实体调用 `vault_private_copy`，校验单租约仅最新 `source_key` 激活，前 2 枚按钮同步复位，锁屏瞬间剪贴板内容为空字符串。 |
| **`IPC-03`** | `M01` | 调用 `vault_set_masking_mode("full")` 后，`vault_private_copy` 与 `vault_reveal_secret` 均在 Rust 层返回 `PRIVACY_MASK_BLOCKED`；已翻面实体卡 `cardFlippedAfterMask === 0`；表单密码框 `type === "password"` 且显露/复制禁用。 |
| **`IPC-04`** | `M01` | 未解锁态调用除 `vault_probe_envelope` / `vault_unlock*` / `vault_forge_master_key` 外的任意业务命令，全部返回 `crypto_locked`。 |
| **`IPC-05`** | `M01` | 调用 `vault_commit_registration` 包含阻断级撞车/过期卡/跨档案/VoIP 冲突且未传 `waiver_tokens`（或 `hold_ms < 650`）时，Rust 层直接返回 `forbidden`。 |
| **`IPC-06`** | `M01` | `vault_get_entity` 返回体严禁包含明文 `password` / `cvv` / `totp_secret` / `private_key` / `backup_codes` / `recovery_key_single` / `payment_pin`（只允许分级脱敏值或 `has_value` 标记）。 |
| **`IPC-07`** | `M01` | 窗口最大化态执行 `vault_lock`，在 Win11/macOS 均先解除最大化再切回 `680×420` HUD，解锁回主窗零白闪、零残影。 |
| **`IPC-08`** | `ADV-06` | 全站实测顶栏 `44px` / 次栏 `40px` / 行 `32px` / 底栏 `28px` 零抖动；`vault_update_entity_field` 与 `vault_update_recovery_key_single` 保存后 `field_history` 精准 `+1` 且布局位移 `0px`。 |
| **`IPC-09`** | `M01` | 汇总指标与下钻列表严守单一事实源；`conflict_count == 0` 时零风险连线；账本 `数字办公` 下钻芯片数严格等于付费订阅数；邮箱左栏 `待审漏录` 与右栏识别数完全一致。 |
| **`IPC-10`** | `M01` | `vault_create_staging_proposal` 后待审计数 `+1` 且 `entities` 行数零变化；`discard` 后主表仍零变化。 |
| **`IPC-11`** | `M01` | 任意命令异常均返回标准 `CommandResult`，`code` 严格属于冻结的 **10 个 `IpcErrorCode`** 之一，严禁裸 Rust panic 或含明文错误串。 |
| **`IPC-12`** | `ADV-06` | `npm run check`（`0E/0W`）、`npm run build` 与 `cargo test --workspace` 全绿；静态扫描 `0` Emoji、`0` `transition: all`、`0` `backdrop-blur`、`0` 外链 URL。 |
| **`IPC-13`** | `M01 v6.1` | 首页与资产页 `head_tail` 私人常态下，支付卡正面明文 16 位卡号匹配数为 `0`（仅露末四位 `•••• •••• •••• 4821`），PIN/CVV 全掩码。 |
| **`IPC-14`** | `M01 v6.1` | `vault_toggle_backup_code_used` 实时更新 16/8 槽剩余计数并持久化 `used_at`；`vault_quick_add_account` 绑定 SSO 父账号后同步在图谱生成蓝虚线依赖边。 |
| **`IPC-15`** | `M01 v6.1` | `vault_sync_mail_billing_and_create_account` 原子写入后，月均支出、账本环图、30 天续费流、左栏 `待审漏录`（`2→1`）与右栏底沿 `关联资产`（`0→1`）同步共振；执行 Undo 后全部 100% 回滚复原。 |
| **`IPC-16`** | `R6.6 L1/L4` | 冷启 `vault_forge_master_key` 返回 24 词后强制完成 3 词抽查且前端内存立即清零（`len === 0`）；从顶栏或设置页任一路径锁屏均清空 `profiles / essentials / subscriptions / registrationTemplates`、全部浮层/Toast 与剪贴板租约。 |
| **`IPC-17`** | `R6.6 L3/L5` | 窗口 `blur / hidden` 瞬间激活零模糊纯色隐私幕布（`data-privacy-curtain="active"`）并回正翻卡；锁屏 HUD 态按 `Esc` 先清密码再最小化，绝不绕过锁定态。 |
| **`IPC-18`** | `R6.6 L7/L8` | 存在未保存脏态（速录/原地编辑/注册草稿）时关闭窗口必触发原位拦截确认；`close_action = 'tray'` 隐藏至托盘、`lock_quit` 落锁擦除并销毁，两条路径退出前均先行清零剪贴板。 |

---

## 七、实证扶正补充（v1.3.1 · 2026-12-13 对齐主仓 `0f6bc84` · 历史基线，最新 v1.5 口径见第八节）

1. **命令族总量**：`src-tauri/src/lib.rs` 实际注册 **`157` 条 `vault_*` 命令**，其中 3.10 节所列 **25 条 v6.0/v6.1 增量命令 25/25 全部就位**，并新增 Wave R2–R4 邮箱、同步、外向 MCP 与 R4-4 探测/搜索命令（`vault_net_probe_*`、`vault_inward_search_*`）。
2. **事件总线实测增量**：Rust 端除 `vault://locked`、`vault://mail-otp`、`vault://clipboard-lease-changed`、`vault://privacy-mask-changed` 外，已新增发射 `vault://mcp-status-changed`、`vault://mcp-auth-requested`、`vault://tray-restore`；`vault://staging-count-changed` 与 `vault://usage-telemetry-pulse` 当前由前端按需拉取刷新，暂未由 Rust 主动推送。
3. **生物识别安全降级口径**：`vault_unlock_with_biometric`（`commands/v6.rs:1598`）当前返回 `not_implemented`（`BiometricStatus::DisabledNoDpapi`），属已知安全降级边界。
4. **R4-4 前端接线**：`src/lib/ipc/r4NetBridge.ts` 的 6 条命令由 **Slice R4-4-UI** 工单负责接入 `IdeConsole` 外部协议面板（`NetSandboxPanel.svelte`）后进入真机 GUI 签收。

---

## 八、v1.5（Wave R5）实装定稿增量（2026-12-17 · HEAD `89ad826`）

> **状态**：Wave R5 前后端全部合龙封板（`adab542` → `89ad826`）且 Wave R6 收口已落地（Passkey/CXF、离线高 ROI、`http_acl_rules` 持久化与 163 条 Coding Shield 规则）；**现行 `234` 条 `vault_*` IPC（234/234，零孤儿）**，顶层 `IpcErrorCode` 仍冻结为原 10 项，`CommandResult<T>` 信封不变。Wave R7 能力不在本契约实装范围。

### 8.1 `vault_*` 实装命令总数与统计口径（逐项核验）
- **统计口径**：读取 `src-tauri/src/lib.rs` 的 `tauri::generate_handler![...]` 全量注册项（`src-tauri/src/lib.rs:953-1168`，每项 `commands_ch02::vault_*`；`commands_ch02.rs` 为 `pub use crate::commands::*;` 薄门面）。
- **实测结果（WO-R6-03A 收口 · 现行）**：注册项 **`234`** 条，去重后 **`234`** 条；**全部为 `vault_*` 前缀（234/234）**，**非 `vault_` 前缀命令 0 条**；TS 单源 `src/lib/generated/ipcTypes.ts` 与 `ipc_typegen_drift`（`EXPECTED_COMMAND_COUNT = 234`）逐字节一致。历史基线：`89ad826` 为 `214` 条、WO-R6-01A 收敛为 `212` 条、§七记录的 `157` 为 `0f6bc84` 历史基线，均不再作为当前口径。
- **Wave R5 增量**：`35` 条（R5-1 9 / R5-2 12 / R5-3 9 / R5-4 5）；R5 未删除任何既有注册项；WO-R6-01A 移除 R5-1 2 条孤儿 NHI IPC 后现存 `33` 条。§3.12 已逐条列名。
- **Wave R6 增量**：`22` 条（R6-02A Passkey/CXF `6` 条 + R6-02C 离线高 ROI `13` 条 + R6-03A HTTP ACL 持久化 `3` 条），`212 + 22 = 234`（零孤儿）。
- **其余非 R5 增量（23 条，`0f6bc84` 之后、Wave R5 之前的 R4 后期与 v1.0 闸口实装）**：`vault_ai_delete_provider`、`vault_ai_list_providers`、`vault_ai_list_sessions`、`vault_ai_list_traces`、`vault_ai_test_provider`、`vault_ai_upsert_provider`、`vault_biometric_status`、`vault_disable_biometric`、`vault_enroll_biometric`、`vault_import_day1_diagnosis`、`vault_mcp_diagnose`、`vault_mcp_list_leases`、`vault_mcp_revoke_all_leases`、`vault_mcp_revoke_lease`、`vault_policy_apply_diff`、`vault_policy_export_pack`、`vault_policy_get`、`vault_policy_import_pack`、`vault_policy_list`、`vault_policy_list_impacted`、`vault_policy_set_user_override`、`vault_sidecar_health`、`vault_verify_reauth`。

### 8.2 R5-1 信任底座 IPC（`adab542` / `751ac23` / `899efa5`）
- `vault_audit_chain_status` / `vault_audit_chain_list`：返回哈希链自检状态与最近 N 条审计记录（仅非敏摘要）；开库自动校验全链，异常通过 `vault://audit-integrity-alert` 推送。
- **废弃（R6-01A）**：`vault_machine_identity_upsert` / `vault_machine_identity_list` 已从 `commands/security.rs` 与 `tauri::generate_handler!` 移除（前端 `src/` 0 调用，统一改用 `vault_nhi_*` 族）。
- **口径更新（R6-01A / R6-03A）**：`tauri::generate_handler!` 注册命令数由 `214` 精准收敛为 `212`（`212/212` 全部 `vault_*`，非 `vault_` 前缀 `0`）；Wave R6 收口后现行 **`234`** 条（`234/234` 全部 `vault_*`，零孤儿）。
- `vault_export_emergency_kit_pdf`、`vault_confirm_emergency_kit_verified`、`vault_emergency_kit_status`：纯 Rust 内存渲染的离线单页矢量 PDF 急救卡（A4/Letter、内建 ISO/IEC 18004 QR 编码器 V1–V15、24 词编号网格）；强制锁屏阻断 + `full` 防窥阻断 + 二次人类再验（`vault_verify_reauth`）+ 无系统临时明文文件，导出写入审计链并推送 `vault://emergency-kit-progress`。
- `vault_sync_dir_status`：零网络只读探测本地云盘目录同步通道（`CloudDirSyncStatusDto`：`health_state` 为 `idle`/`dir_offline`/`permission_denied`/`partial_fragments_waiting`/`tampered_fragment_skipped`，含 `pending_conflict_count`/`skipped_partial_count`/`quarantined_peer_count`/`human_notice`）；配合云盘目录同步抗半写残片与受控云重解析点白名单。
- `vault_mcp_bind_client_boundary`：请求 `BindMcpClientBoundaryRequest { client_id, bound_profile_id, bound_project_scope }` → 返回 `McpSessionBoundary` 并持久化白名单快照；金库锁定时拒绝。

### 8.3 R5-2 Quick Access / 浏览器伴生桥接 / Agentic Autofill IPC（`a5b140b` / `e141dd2` / `b163e09`）
- **Quick Access 浮窗（7 条）**：独立 webview 窗口 label `quick-access`，`src/main.ts` 通过 `?mode=quick-access` 挂载 `QuickAccessApp.svelte`；默认热键 `Ctrl+Shift+Space`，默认列表上限 `5`，复制走统一剪贴板租约（`QUICK_ACCESS_CLIPBOARD_TTL_SECS = 30`）。`vault_quick_access_state/show/hide/search/copy/totp_preview/set_hotkey`；锁屏、全防窥（`full`）与窗口失焦硬关闭/恢复前景窗口；TOTP 仅返回脱敏预览；每次展示/隐藏/复制/热键变更发 `vault://quick-access-state-changed`。
- **伴生桥接（3 条）**：`vault_browser_bridge_status` 返回三段/四态红绿灯（ready/locked/masked/offline 等后端体检状态）；`vault_browser_bridge_register` 一键写 Native Messaging Manifest + HKCU Chrome/Edge 注册表；`vault_browser_bridge_open_extension_dir`。主进程解锁驻留时监听 `\\.\pipe\anchor-vault-native`（Unix UDS），`--native-messaging-host` 转发请求，桌面离线时 `status_probe`/`ping` 明确返回 `desktop_offline`、`wake_desktop` 尝试唤醒并推 `vault://native-wake-requested`。完整帧协议见 `M03` §8.1。
- **Agentic Autofill（2 条）**：`vault_agentic_autofill_list` 列出待审批 `AgenticAutofillApprovalDto`；`vault_agentic_autofill_resolve` 由人类审批/拒绝（高敏 `requires_reauth` 须先过 `vault_verify_reauth`）。外部代理仅通过 MCP 工具 `vault.browser_autofill` 发起；Rust 强校验真实浏览器 `BrowserPageProbe`（`actual_url`/`actual_host`/`is_https`/`is_top_frame`/`has_hidden_trap_fields`/一次性 60s `page_nonce`）与金库实体 eTLD+1；跨站、HTTP、隐藏陷阱表单、重放/过期 nonce、跨档案（受 `McpSessionBoundary` 约束）全部硬拒。批准后一次性载荷经伴生扩展 `bridge:inject_fill` 注入页面并清零，MCP 侧仅回非敏 `AgenticAutofillResultDto { filled, domain_etld1, fields_filled, message }`，Agent 零明文。

### 8.4 R5-3 Secretless Coding Shield IPC（`16f4aa5` / `eee3d28` / `196b341`）
- `vault_coding_shield_detect`：探测 7 类 AI 编码工具（`claude_code` / `cursor` / `windsurf` / `opencode` / `codex` / `cline` / `vscode_copilot`），逐工具返回实装状态、诚实能力分层（`NativeRuntimeHook`：Claude Code/Cursor 支持原生 `PreToolUse` Hook；`TakeoverAndGuidance`：WindSurf/OpenCode/Codex/Cline/VS Code Copilot 仅配置接管 + AGENTS.md 指引）、`config_zero_plaintext` 等。
- `vault_coding_shield_install` / `uninstall`：安装或卸载零明文护盾（运行时 Hook / 加密备份 / 指引）；`vault_coding_shield_scan_configs` 扫描第三方明文配置；`vault_coding_shield_stage_takeover` 生成提案入 `staging_proposals`（`source = coding_shield`，`StagingSource::CodingShield`）待人工审批；`vault_coding_shield_apply_takeover` 把 `mcp.json` 等明文 Key 改写为 `anchor-mcp-bridge --inject-env <ENV=av://...>` 包装调用（密钥入金库密文、配置仅留 `av://` 指针，自动登记 NHI 台账），改写前把原文件原文写入加密冷备份（`_meta` 仅存 `vault://_meta/...` 引用元信息，无明文 `.bak`）；`vault_coding_shield_rollback_takeover` 从加密备份字节级还原并写审计链；`vault_coding_shield_scan_dlp` 零落盘 DLP 巡检（仅返回 `file_path`/`line_number`/`source_kind`/`pattern_kind`/`fingerprint_prefix`/`short_fingerprint`/`match_status`/`next_action` 等非敏索引，绝不返回明文片段）；`vault_coding_shield_sync_agents_md` 生成并同步零明文 `AGENTS.md` 规范（含本机 `anchor-mcp-bridge --stdio` / `--inject-env` 示例）。
- 运行时 CLI 口径（`anchor-mcp-bridge`，替代早期预留的 `protect-agent` / `--scan-transcripts` 命名）：`--coding-guard` 评估编码工具 `PreToolUse` Hook 事件 JSON（`evaluate_coding_guard_event` → `CodingGuardDecision`）；`--inject-env KEY=av://entity_id/field ... -- <cmd> [args...]` 盲注入密料进子进程环境且不落盘/不回显；`--scan <dir> [--json]` 与 `--doctor` 沿用 R4-15；DLP 巡检验收以 `vault_coding_shield_scan_dlp` 为准。完整协议见 `M03` §8.2。

### 8.5 R5-4 NHI 治理 / MCP 2026-07-28 IPC（`dd9b520` / `30b5122` / `89ad826`）
- `vault_nhi_ledger_list` / `vault_nhi_detail`：一等 NHI 台账列表与明细（归属实体、签发源、`declared_scopes` vs `observed_scopes`、到期/最近观测、受影响项目、近 30 天真实使用观测，数据源严格为 `usage_events` 与 `audit_chain_events`，不编造指标）。
- `vault_nhi_audit_check`：确定性第 7 维体检（权限漂移、僵尸凭据 60 天无调用、14 天内到期、孤儿归属等），每条告警带 16-hex 非敏快照指纹；接入 `vault_run_security_audit` 第 7 维（`core::nhi::audit_nhi_for_local_engine`）。
- `vault_nhi_rotation_playbook`：返回轮换剧本（推荐最小权限范围、受影响项目/配置是否需改动、`NhiRotationStepDto[]` 4 步：签发最小权限新密钥 → 金库原地加密替换 → 指针侧零改配置切换 → 吊销旧密钥并核验审计留痕）。
- `vault_nhi_rotate_secret`：原地加密替换密料（`av://` 指针保持不变、零配置改动无感切换）、更新观测/到期并收紧声明范围、追加防篡改审计链并自动消除对应告警，返回 `RotateNhiSecretResultDto`（含新指纹前缀、`zero_config_change_count`、`audit_seq`/`audit_entry_hash`、`resolved_risk_flags`）。
- **MCP `2026-07-28` 安全治理**：协议版本常量 `MCP_PROTOCOL_VERSION = "2026-07-28"`；`initialize` 响应携带 `securityGovernance { spec: "2026-07-28", tokenPassthroughForbidden: true, sessionIsolation: "per_client_per_handle" }`；禁止上游令牌透传（拒绝受禁键与 `Authorization: Bearer ...`，返回 `forbidden` + detail `MCP_TOKEN_PASSTHROUGH_FORBIDDEN`）；工具声明 `annotations` 四维（`readOnlyHint`/`destructiveHint`/`idempotentHint`/`openWorldHint`）；`coding_shield/resolve_env` 专用解析且 Coding Shield 专用客户端仅允许 `initialize` / `ping` / `coding_shield/resolve_env`；每客户端每句柄会话隔离与 `McpSessionBoundary` 强绑。
- **生物识别状态口径（v1.0 闸口实装，v1.5 复用）**：`BiometricStatus = 'available_enrolled' | 'available_not_enrolled' | 'hardware_unavailable' | 'disabled_no_dpapi'`（`BiometricStatusDto`）；`vault_enroll_biometric` / `vault_disable_biometric` / `vault_biometric_status` / `vault_verify_reauth` 已实装，Windows Hello 经 `UserConsentVerifier` + CNG/TPM KSP；无硬件宿主机仅诚实降级，不再一律 `not_implemented`（§七第 3 点已为历史基线）。

### 8.6 Wave R6 收口增量（`234` 条 `vault_*` · Schema v12 · WO-R6-02A/02C/03A）

- **Passkey / FIDO CXF（6 条）**：`vault_passkey_create`、`vault_passkey_list`、`vault_passkey_sign_assertion`、`vault_passkey_delete`、`vault_cxf_export`、`vault_cxf_import`；Passkey 私钥严格封装落 `.avcb`（`blob_kind = 6`，零入 FTS5），`0011_passkeys_and_http_acl.sql` 已实装封板。
- **离线高 ROI（13 条）**：`vault_shamir_split` / `vault_shamir_recover`、`vault_travel_set_group_safe` / `vault_travel_activate`、`vault_share_group_create` / `vault_share_group_rotate_key`、`vault_spend_guard_get_limits` / `vault_spend_guard_set_limits` / `vault_spend_guard_submit` / `vault_spend_guard_resolve`、`vault_privacy_strip_image_metadata` / `vault_privacy_apply_watermark` / `vault_privacy_decode_sd_jwt`；`0012_share_travel_spend_guard.sql` 已实装封板（`LATEST_SCHEMA_VERSION = 12`）。
- **HTTP ACL 持久化（3 条 · WO-R6-03A）**：
  - `vault_http_acl_upsert(UpsertHttpAclRuleRequest) -> HttpAclRuleDto`：需解锁态且非全防窥（`PRIVACY_MASK_BLOCKED`）；强校验 `client_id`、方法白名单（`GET/HEAD/POST/PUT/PATCH/DELETE` 大写去重，空列表回退 `GET/HEAD`）与路径前缀（`/` 开头且防 `..`/`%2e`/`%2f`/`\`/控制字符），按 `id` 更新或 `(client_id, entity_id)` 唯一收敛；写入 `http_acl_rules` 并同事务追加 `audit_chain_events(action_kind = "http_acl_upsert")`，零明文凭据。
  - `vault_http_acl_list(Option<ListHttpAclRulesQuery>) -> Vec<HttpAclRuleDto>`：需解锁态；支持按 `client_id` / `entity_id` 过滤列出持久化规则。
  - `vault_http_acl_delete(DeleteHttpAclRuleRequest) -> DeleteHttpAclRuleResponse`：需解锁态且非全防窥；同事务严格「先写 `audit_chain_events(action_kind = "http_acl_delete")`、后删 `http_acl_rules` 行」，响应带 `audit_seq` / `audit_entry_hash`。
  - **DB 映射与查表优先级**：`approval_mode` 严格映射 `each ↔ EachWrite`、`auto_readonly ↔ ReadOnlyAuto`（强制只读，写方法即使列入白名单也绝不自动放行）、`session ↔ EachAll`（任意方法均需本次显式审批；非法值写入拒绝、读取回退 `EachWrite`）。`VaultRuntimeMcpProvider::resolve_http_acl_policy(client_id, entity_id)` 按 **精确 `(client_id, entity_id)` > 精确 `(client_id, None)` > 通配 `("*", entity_id)` > 通配 `("*", None)`** 查表，命中即组装 `HttpProxyAclPolicy` 并强制绑定实体域名白名单；未命中回退 `extract_http_acl_policy(&attributes)`（既有 Mock/兼容路径 100% 保绿）。
- **安全与性能基线**：`exec.http` 三维 ACL（域名 + 方法 + 路径前缀 + 写审批）接入 `http_acl_rules` 持久化（`ADV-20`）；Coding Shield **163 条规则** + `.avignore` + `prompt-submit`；`# ALLOW_V4_NET:` 仍精确守恒 **`11/11`**；`packages/browser-bridge` 体积红线 **`25,888 B / 30,720 B`**。
