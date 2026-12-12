# M04 数字助手与双向 MCP 协同引擎实施规范（v1.0）

> 适用范围：Anchor Vault 桌面端底部数字助手控制台（`IdeConsole.svelte`）、Rust 本地确定性规则引擎（`src-tauri/src/core/local_engine/`）、强制脱敏气闸（`airlock.rs`）与双向 MCP 协同架构边界。  
> 状态：**Wave R2 (V0.9) 现行基线定稿** · 严格区分 Wave R2 已生效能力与 Wave R4 远期冻结边界。

---

## 1. 波次物理边界：Wave R2（现行生效）vs Wave R4（远期冻结）

为防止功能偷跑与安全边界模糊，本模块按两阶段物理隔离交付：

| 能力域 | Wave R2（V0.9 · 本波次生效） | Wave R4（V1.x · 远期冻结，严禁偷跑） |
| --- | --- | --- |
| 控制台外壳 | 底部 `⌘J` 抽屉（`IdeConsole.svelte`）与 `Esc` 逐层退栈（`App.svelte::closeTopmost`） | 独立外部进程守护面板 |
| 指令台状态机 | 显式 7 态 FSM（`IDLE -> INTENT_ROUTING -> TOOL_RUNNING -> SYNTHESIS -> ARTIFACT_READY -> ARTIFACT_PREVIEW -> COMMITTED`） | 多 Agent 远程编排 |
| 本地推理与探活 | `local_engine` 0-LLM 规则引擎 + `127.0.0.1:11434` 静态 `GET /api/tags` 探活（`<=500ms`，标注 `# ALLOW_V4_NET: local_ollama_loopback_probe`） | 云端 BYOK 推理直连 |
| 脱敏气闸 | 独立 Rust 模块 `src-tauri/src/core/local_engine/airlock.rs`，所有控制台入参/槽位/报文预览 100% 强制经 `airlock::sanitize_outbound` | 跨设备联邦脱敏同步 |
| 报文检视与撤销 | 24px 透明脱敏气闸条、外发报文检视窗（展示脱敏总数、分类徽标与 `MAIL_OTP` 拦截态）、`⌘Z` 注入撤销（`undoConsoleInjection`） | — |
| 本地工具（0-LLM） | `/audit` 六维体检、`/risk` 风险传导、`/history` 七表寻迹、`/mail-scan` 待审提案、`/ip` 纯本地 IP/代理体检 | 联网 IP/政策沙盒 |
| 外部协议（MCP） | **仅保留本地审单队列与诚实降级提示**（明确提示外部监听默认关闭、Wave R4 未启用，严禁伪造连接或占位欺骗） | 外部 MCP Server（stdio / SSE JSON-RPC）、信任客户端白名单、单队列写提案、`av exec` 60s 盲句柄、`mail_messages` 对外部 MCP 零权限隔离 |

---

## 2. 强制脱敏气闸（`airlock.rs`）拦截清单与数据结构

所有进入控制台推理、诊断或外发报文预览的文本与表单槽位，必须单口通过 `src-tauri/src/core/local_engine/airlock.rs` 的 `sanitize_outbound`，严禁任何旁路。

### 2.1 静态规则强制拦截清单

| 类别标识（`categories`） | 覆盖形态 | 替换占位符 |
| --- | --- | --- |
| `pem_key` | `-----BEGIN ...-----END ...` 整块私钥（支持多块） | `[REDACTED:PEM_KEY]` |
| `pan` | 13–19 位银行卡号（含空格/短横线分组形态） | `[REDACTED:PAN]` |
| `recovery_key` | Apple 28 位单串恢复密钥（`XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX` 等分组形态）、Steam `R` 恢复码（`R\d{5}`）、`recovery_key_single` / `backup_codes` 键值对 | `[REDACTED:RECOVERY_KEY]` |
| `cvv_pin` | `cvv` / `cvc` / `payment_pin` / `pin` 键值对 | `[REDACTED:SECRET]` |
| `password` | `password` / `passwd` / `pwd` / `passphrase` / `密码` 键值对（含 `is` / `是` / `为` / `用` 自然语言连接词） | `[REDACTED:SECRET]` |
| `totp` | `totp` / `totp_secret` 键值对 | `[REDACTED:SECRET]` |
| `oauth_token` | `oauth_token` / `access_token` / `refresh_token` / `token` 键值对 | `[REDACTED:SECRET]` |
| `secret` | `secret` / `private key` / `私钥` / `credential` / `凭据` 键值对 | `[REDACTED:SECRET]` |

### 2.2 动态活跃密料拦截清单（闭环 `ADV-08`）

1. **当前活跃 `mail_otp` 实时黑名单**：
   - 在每次执行 `run_console_command` 时，通过 `airlock::collect_active_mail_otps(session, now_ms)` 仅在内存中瞬时读取未过期的 `mail_messages.verification_code_ref_json` 冷块明文（经 `ColdStore::open_salted_otp` 解出），全程以 `Zeroizing<String>` 持有，函数返回即自动清零；
   - **严禁落盘、严禁写入日志、严禁进入 FTS5 索引**；
   - 凡在输入文本或槽位中命中任意活跃 `mail_otp` 精确子串，立即硬替换为 `[REDACTED:MAIL_OTP]`，并置 `blocked_otp = true`、记录分类 `mail_otp`。
2. **上下文高敏字段明文黑名单**：
   - 支持调用方传入当前上下文高敏字段明文切片（`context_secrets`），凡命中精确子串一律硬替换为 `[REDACTED:SECRET]` 并记录分类 `context_secret`。

### 2.3 确定性审计返回结构

```rust
pub struct AirlockSanitizeResult {
    pub sanitized_text: String,
    pub redacted_count: u32,
    pub categories: Vec<String>,
    pub blocked_otp: bool,
}
```

- `sanitized_text` 与 `categories` 中**严禁回显任何被拦截的原文片段**；
- `airgap_payload_preview` 将 `airlock` 审计摘要（`redacted_count` / `categories` / `blocked_otp`）置于 JSON 头部并与脱敏后的 `prompt` / `slots` 一并输出给前端检视窗，不改动冻结的 `ConsoleRunResponse` 顶层字段契约。

---

## 3. `ADV-08` 验收断言（零明文穿透红线）

1. **静态密料断言**：包含密码、16 位分组银行卡号、CVV、`payment_pin`、PEM 私钥、TOTP Secret、`backup_codes`、`recovery_key_single`、Apple 28 位恢复密钥、Steam `R` 码与 OAuth Token 的混合文本，经 `airlock::sanitize_outbound` 后 `sanitized_text` 与 `categories` 中**零明文残留**，`redacted_count` 与实际拦截数严格一致；
2. **动态 `mail_otp` 断言**：即使输入文本中不包含“验证码 / otp”关键字（例如裸串 `"帮我记一下 739104"`），只要 `739104` 处于当前活跃 `mail_otp` 槽内，`sanitize_outbound` 必须将其替换为 `[REDACTED:MAIL_OTP]`，且 `blocked_otp == true`、`categories` 含 `"mail_otp"`；
3. **正常文本零误杀断言**：空字符串或普通业务指令（如 `"帮我检查 Cloudflare 分组邮箱状态"`）经 `airlock::sanitize_outbound` 后原文保持不变，`redacted_count == 0`、`blocked_otp == false`、`categories.is_empty()`；
4. **前端闭环断言**：`IdeConsole.svelte` 报文检视区与 24px 气闸条清晰回显脱敏计数、分类标签与 `MAIL_OTP 已拦截` 徽标；`⌘Z` 撤销注入与 `Esc` 逐层退栈无回归。

---

## 4. Wave R4-2 外向 MCP Server 内核、`mail_messages` 零权限硬墙与 `av exec` 60s 盲句柄（已实装）

### 4.1 传输隔离与宿主生命周期（`core/mcp_server/mod.rs` + `main.rs` + `lib.rs` + `runtime.rs`）
- **零网络监听**：仅支持本地 `stdio`（显式 `--mcp-server [--vault-dir <path>]` CLI 入口）与进程内受控调用，**零 TCP / 零 UDP / 零 HTTP / 零 SSE 端口监听**，全仓 `# ALLOW_V4_NET:` 保持 `7/7`。
- **默认关闭与显式白名单**：宿主默认 `enabled = false`（未启用一律返 `Forbidden` / `MCP_HOST_DISABLED`）；客户端必须登记 `(client_id, handshake_token)` 并在 `initialize` 经常量时间校验通过（未登记返 `Forbidden` / `MCP_CLIENT_NOT_WHITELISTED`）；列表接口仅暴露 SHA-256 指纹前缀，绝不回显明文令牌。
- **双门控与锁屏即时销毁**：启用宿主、批准授权及执行盲句柄均受 `VaultRuntime` 解锁态（`crypto_locked`）与 `V6MaskingMode::Full`（`validation_failed` + `PRIVACY_MASK_BLOCKED`）强拦截；停服无条件放行；`VaultRuntime::lock()` 在释放 `self.state.lock()` 之后立即调用 `stop_global_mcp_server()` 停服并清空全部挂起授权与活跃 60s 盲句柄。

### 4.2 5 工具白名单、单队列写提案与 `mail_messages` 零权限硬墙（`core/mcp_server/protocol.rs`）
- **JSON-RPC 2.0 帧约束**：单行/单帧硬上限 `128 KiB`，未知工具返回 `-32601` / `Forbidden`。
- **唯一开放的 5 个白名单工具**：
  1. `vault.list_entities_summary`：只读非敏实体摘要，排除 `mail_messages` 与任何密料字段；
  2. `vault.get_entity_metadata`：单实体非敏结构化摘要，剥离全部 `SecretRef` / `ColdBlobRef` 字段并递归经 `airlock::sanitize_outbound(..., &active_mail_otps, &[])` 清洗；
  3. `vault.check_risk_propagation`：复用 `core::risk::compute_risk_propagation`；
  4. `vault.propose_change`：经模块级串行 `Mutex` 单队列调用 `core::staging::create_staging_proposal`（强制 `source = StagingSource::Mcp`），绝不直写 `entities` / `entity_edges` / `subscriptions`；
  5. `vault.request_blind_handle`：写入挂起人工授权队列并返回 `pending_approval`，绝不直接签发盲句柄或返回密料。
- **`mail_messages` 零权限硬墙**：工具名、参数键或参数值命中 `mail_messages` / `mail_channels` / `mail_message` / `mail_otp` / `verification_code` / `raw_mime` / `raw_eml`，或目标实体为 `Mailbox`，直接拦截返回 `IpcErrorCode::Forbidden`（`detail: "MCP_MAIL_ZERO_PERMISSION"`）。

### 4.3 `av exec` 60s 一次性盲句柄与防回显泄密（`core/mcp_server/blind_exec.rs`）
- **句柄形态与单次消费**：256-bit `getrandom` 不透明令牌 `avh_<64hex>`，强绑定 `(client_id, entity_id, secret_kind, env_var_name, allowed_program, expires_at_ms)`；TTL 硬上限 `60s`（`MAX_BLIND_HANDLE_TTL_SECS = 60`）；仅白名单 `SecretKind`（`Password` / `ApiKey` / `OauthToken`）；`env_var_name` 限 `[A-Z][A-Z0-9_]{1,63}` 且禁止系统关键变量；校验后立即原子移除防重放。
- **零 Shell 注入与回显二次抹除**：严禁 `cmd` / `powershell` / `pwsh` / `sh` / `bash` / `zsh` / `wsl` 等 Shell 解释器，直走 `std::process::Command::new(program).args(args)`；密料以 `Zeroizing<String>` 瞬时注入单一环境变量；硬超时 `<= 30s`、单流输出上限 `<= 256 KiB`；子进程 `stdout`/`stderr` 在返回前强制以当前注入密料作为 `context_secrets` 经 `airlock::sanitize_outbound` 清洗，故意打印环境变量亦仅回显 `[REDACTED:SECRET]`。

### 4.4 预留给 Slice R4-3 前端的 6 条加性 IPC 与 2 项事件载荷（`commands/mcp.rs` + `ipc.rs`）
- **加性 IPC 命令**：`vault_mcp_status`、`vault_mcp_set_enabled`、`vault_mcp_manage_whitelist`、`vault_mcp_list_pending_auth`、`vault_mcp_resolve_auth`、`vault_mcp_exec_blind_handle`。
- **事件载荷**：
  - `vault://mcp-auth-requested`：`{ request_id, client_name, action_summary, target_entity_label, expires_at_ms }`（供 R4-3 38px 顶沿授权条消费）；
  - `vault://mcp-status-changed`：`McpHostStatusDto`（供 R4-3 `McpHostPanel.svelte` 实时刷新）。
