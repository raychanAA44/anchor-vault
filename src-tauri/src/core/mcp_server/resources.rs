//! Wave R4-9 · MCP 自发现资源（`resources/list`、`resources/read`）与标准工作流模板（`prompts/list`、`prompts/get`）。
//!
//! 暴露只读非敏资源：
//! - `av://schema/entities`：Anchor Vault 实体类型与关系边 Schema 声明
//! - `av://vault/overview`：金库资产聚合概览（不含任何密料）
//! - `av://env/bindings`：实体环境变量与绑定域名摘要（仅元信息，零密料）
//!
//! 暴露 4 个标准工作流 Prompt：
//! - `onboard-project-secrets`
//! - `register-and-backfill`
//! - `rotate-leaked-credential`
//! - `audit-vault-and-billing`

use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::core::mcp_server::protocol::{
    mcp_cache_meta, McpVaultProvider, MCP_RESOURCES_LIST_CACHE_TTL_MS,
    MCP_RESOURCE_READ_CACHE_TTL_MS,
};
use crate::ipc::IpcError;
use crate::local_engine::airlock;

pub fn list_resources() -> Value {
    json!({
        "resources": [
            {
                "uri": "av://schema/entities",
                "name": "Entity & Edge Schema",
                "description": "Anchor Vault 实体类型、状态与关系边只读 Schema",
                "mimeType": "application/json"
            },
            {
                "uri": "av://vault/overview",
                "name": "Vault Overview",
                "description": "金库非敏资产概览与健康计数（零密料）",
                "mimeType": "application/json"
            },
            {
                "uri": "av://env/bindings",
                "name": "Environment & Domain Bindings",
                "description": "实体可注入环境变量名与域锁定白名单摘要（零密料）",
                "mimeType": "application/json"
            },
            {
                "uri": "av://policies/summary",
                "name": "Platform Policies Summary",
                "description": "内置与已更新的平台安全/轮换/注册政策摘要（官方层 + 用户覆写层合并视图，零密料）",
                "mimeType": "application/json"
            }
        ],
        "_meta": mcp_cache_meta(MCP_RESOURCES_LIST_CACHE_TTL_MS)
    })
}

pub fn read_resource<P: McpVaultProvider>(
    uri: &str,
    provider: &P,
    active_otps: &[Zeroizing<String>],
) -> Result<Value, IpcError> {
    let mut payload = match uri.trim() {
        "av://schema/entities" => json!({
            "schema_version": "v9",
            "entity_types": [
                "platform_account",
                "email",
                "phone",
                "bank_card",
                "address",
                "identity",
                "proxy",
                "ssh_key",
                "api_credential",
                "container_env"
            ],
            "secret_kinds_for_blind_exec": ["password", "api_key", "oauth_token"],
            "edge_kinds": [
                "uses_email",
                "uses_phone",
                "uses_card",
                "uses_proxy",
                "depends_on",
                "authenticates"
            ],
            "hard_walls": [
                "mail_messages zero-permission isolation",
                "all writes must go through staging_proposals (source=mcp)"
            ]
        }),
        "av://vault/overview" => provider.vault_overview()?,
        "av://env/bindings" => provider.env_bindings_summary()?,
        "av://policies/summary" => provider.policies_summary(crate::mail::parser::now_millis())?,
        _ => {
            // SEP-2164：未知或越界资源统一返回 JSON-RPC -32602（Invalid params），
            // 且消息不回显任何实体/档案存在性线索。
            return Err(IpcError::invalid_argument(
                "未知或不受支持的 MCP 资源 URI（或超出当前会话边界）".to_string(),
            ));
        }
    };

    sanitize_json_strings(&mut payload, active_otps);
    let clean = serde_json::to_string_pretty(&payload)
        .map_err(|e| IpcError::storage(format!("序列化 MCP 资源失败: {e}")))?;

    Ok(json!({
        "contents": [
            {
                "uri": uri.trim(),
                "mimeType": "application/json",
                "text": clean
            }
        ],
        "_meta": mcp_cache_meta(MCP_RESOURCE_READ_CACHE_TTL_MS)
    }))
}

fn sanitize_json_strings(node: &mut Value, active_otps: &[Zeroizing<String>]) {
    match node {
        Value::String(s) => {
            let air = airlock::sanitize_outbound(s, active_otps, &[] as &[&str]);
            if air.redacted_count > 0 || air.blocked_otp {
                *s = air.sanitized_text;
            }
        }
        Value::Array(items) => {
            for item in items {
                sanitize_json_strings(item, active_otps);
            }
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                sanitize_json_strings(v, active_otps);
            }
        }
        _ => {}
    }
}

pub fn list_prompts() -> Value {
    json!({
        "prompts": [
            {
                "name": "onboard-project-secrets",
                "description": "引导项目接入 Anchor Vault 盲句柄与域锁定代理（零 .env 明文落��）",
                "arguments": [
                    { "name": "project_name", "description": "目标项目名称", "required": false }
                ]
            },
            {
                "name": "register-and-backfill",
                "description": "执行 session.register 四阶段自动化注册、单次接码与加密补档闭环",
                "arguments": [
                    { "name": "platform_domain", "description": "目标注册平台域名", "required": true }
                ]
            },
            {
                "name": "rotate-leaked-credential",
                "description": "针对疑似泄露凭据执行风险传导排查、轮换与提案落库",
                "arguments": [
                    { "name": "entity_id", "description": "待轮换实体 ID", "required": true }
                ]
            },
            {
                "name": "audit-vault-and-billing",
                "description": "全库只读安全态势、跨组隔离与订阅账单到期巡检",
                "arguments": []
            }
        ]
    })
}

pub fn get_prompt(name: &str, args: &Value) -> Result<Value, IpcError> {
    let trimmed = name.trim();
    let (description, text) = match trimmed {
        "onboard-project-secrets" => {
            let project = args
                .get("project_name")
                .and_then(|v| v.as_str())
                .unwrap_or("current-project");
            (
                "项目密料零明文接入工作流",
                format!(
                    "为项目 `{project}` 接入 Anchor Vault：\n\
                     1. 读取 `av://env/bindings` 与 `vault.list_entities_summary` 确认目标凭据实体 ID；\n\
                     2. 对 CLI 场景调用 `vault.request_blind_handle` + `exec.cli` 瞬时注入单一环境变量；\n\
                     3. 对 HTTPS API 场景调用 `exec.http` 走域锁定代理；\n\
                     4. 严禁将任何明文 Key 写入 `.env` 或提交至 Git。"
                ),
            )
        }
        "register-and-backfill" => {
            let domain = args
                .get("platform_domain")
                .and_then(|v| v.as_str())
                .unwrap_or("example.com");
            (
                "自动化注册与补档事务闭环",
                format!(
                    "对 `{domain}` 执行 `session.register` 四阶段事务：\n\
                     1. `action=prepare` 生成全新专属强密码并预占加密草稿实体；\n\
                     2. 若涉及银行卡/手机等高敏字段，见 `requires_human_handover=true` 立即交由人工填写；\n\
                     3. `action=wait_otp` 定向提取会话启动后来自 `{domain}` 的单次 6 位 OTP 或验证链接；\n\
                     4. `action=backfill` 回填账号 ID、TOTP 种子、恢复码与到期日并提交 `StagingSource::Mcp` 提案；失败时务必执行 `action=abort`。"
                ),
            )
        }
        "rotate-leaked-credential" => {
            let entity_id = args
                .get("entity_id")
                .and_then(|v| v.as_str())
                .unwrap_or("<entity_id>");
            (
                "疑似泄露凭据应急轮换工作流",
                format!(
                    "对实体 `{entity_id}` 执行应急轮换：\n\
                     1. 调用 `vault.check_risk_propagation` 识别所有受影响的下游平台与依赖边；\n\
                     2. 调用 `control.lease` 核查并回收相关活跃租约；\n\
                     3. 在目标平台重置密料后，通过 `vault.propose_change` 提交加密更新提案等待桌面端审批。"
                ),
            )
        }
        "audit-vault-and-billing" => (
            "金库安全态势与账单巡检工作流",
            "执行全库只读巡检：\n\
             1. 读取 `av://vault/overview` 与 `vault.list_entities_summary`；\n\
             2. 对核心邮箱/身份/支付实体逐一调用 `vault.check_risk_propagation`；\n\
             3. 汇总即将到期订阅、孤儿凭据与跨组复用风险，严禁输出任何明文密料。"
                .to_string(),
        ),
        other => {
            return Err(IpcError::not_found(format!(
                "未知的 MCP Prompt 模板: {other}"
            )));
        }
    };

    Ok(json!({
        "description": description,
        "messages": [
            {
                "role": "user",
                "content": {
                    "type": "text",
                    "text": text
                }
            }
        ]
    }))
}
