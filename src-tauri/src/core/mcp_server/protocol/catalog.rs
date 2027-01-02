//! MCP 工具目录、客户端 Profile 裁剪与 `mail_messages` 零权限硬墙校验。

use sha2::{Digest, Sha256};

use super::*;

/// SEP-2106 · 所有工具 `inputSchema` 统一声明 JSON Schema 2020-12 方言。
pub const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

const MAIL_ZERO_PERMISSION_TOKENS: &[&str] = &[
    "mail_messages",
    "mail_channels",
    "mail_message",
    "mail_otp",
    "verification_code",
    "raw_mime",
    "raw_eml",
];

/// 检查任意文本是否触及 `mail_messages` / `mail_otp` 等零权限禁区。
pub fn contains_mail_zero_permission_token(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    MAIL_ZERO_PERMISSION_TOKENS
        .iter()
        .any(|tok| lower.contains(tok))
}

/// 递归检查工具名与参数对象，命中邮件零权限禁区直接返回 `Forbidden(MCP_MAIL_ZERO_PERMISSION)`。
pub fn assert_no_mail_zero_permission(tool_name: &str, args: &Value) -> Result<(), IpcError> {
    if contains_mail_zero_permission_token(tool_name) || json_contains_mail_forbidden(args) {
        return Err(IpcError {
            code: IpcErrorCode::Forbidden,
            message: "外部 MCP 对 mail_messages、mail_channels 与动态 mail_otp 零权限隔离".to_string(),
            detail: Some("MCP_MAIL_ZERO_PERMISSION".to_string()),
        });
    }
    Ok(())
}

fn json_contains_mail_forbidden(node: &Value) -> bool {
    match node {
        Value::String(s) => contains_mail_zero_permission_token(s),
        Value::Array(arr) => arr.iter().any(json_contains_mail_forbidden),
        Value::Object(map) => map
            .iter()
            .any(|(k, v)| contains_mail_zero_permission_token(k) || json_contains_mail_forbidden(v)),
        _ => false,
    }
}

fn profile_rank(profile: McpClientProfile) -> u8 {
    match profile {
        McpClientProfile::ReadonlyAudit => 0,
        McpClientProfile::DevBlindExec => 1,
        McpClientProfile::AdminCurator => 2,
    }
}

pub(super) fn effective_client_profile(
    session_profile: McpClientProfile,
    active_profile: McpClientProfile,
) -> McpClientProfile {
    if profile_rank(session_profile) <= profile_rank(active_profile) {
        session_profile
    } else {
        active_profile
    }
}

/// Profile 位掩码：工具元数据表 `allowed_profiles` 的唯一语义来源。
pub(crate) const MCP_PROFILE_BIT_READONLY: u8 = 1;
pub(crate) const MCP_PROFILE_BIT_DEV: u8 = 2;
pub(crate) const MCP_PROFILE_BIT_ADMIN: u8 = 4;

const ALL_PROFILES: u8 =
    MCP_PROFILE_BIT_READONLY | MCP_PROFILE_BIT_DEV | MCP_PROFILE_BIT_ADMIN;
const DEV_AND_ADMIN: u8 = MCP_PROFILE_BIT_DEV | MCP_PROFILE_BIT_ADMIN;
const ADMIN_ONLY: u8 = MCP_PROFILE_BIT_ADMIN;

fn profile_bit(profile: McpClientProfile) -> u8 {
    match profile {
        McpClientProfile::ReadonlyAudit => MCP_PROFILE_BIT_READONLY,
        McpClientProfile::DevBlindExec => MCP_PROFILE_BIT_DEV,
        McpClientProfile::AdminCurator => MCP_PROFILE_BIT_ADMIN,
    }
}

/// WO-AG-01 · 工具单源元数据：Profile 白名单、兼容纪元弃用替代项与 2026-07-28 默认隐藏策略。
#[derive(Debug, Clone, Copy)]
pub(crate) struct McpToolMetadata {
    pub name: &'static str,
    pub allowed_profiles: u8,
    pub deprecated_replacement: Option<&'static str>,
    pub hidden_in_2026_07_28: bool,
}

const fn tool(
    name: &'static str,
    allowed_profiles: u8,
    deprecated_replacement: Option<&'static str>,
) -> McpToolMetadata {
    McpToolMetadata {
        name,
        allowed_profiles,
        deprecated_replacement,
        hidden_in_2026_07_28: deprecated_replacement.is_some(),
    }
}

/// 20 工具单源元数据表（顺序即目录投影顺序）。5 个 legacy v1 工具弃用并在 2026-07-28 默认隐藏。
pub(crate) static MCP_TOOL_METADATA: &[McpToolMetadata] = &[
    tool("vault.list_entities_summary", ALL_PROFILES, Some("vault.query")),
    tool("vault.get_entity_metadata", ALL_PROFILES, Some("vault.query")),
    tool("vault.check_risk_propagation", ALL_PROFILES, Some("vault.query")),
    tool("vault.propose_change", DEV_AND_ADMIN, Some("vault.stage")),
    tool("vault.request_blind_handle", DEV_AND_ADMIN, Some("exec.cli")),
    tool("vault.query", ALL_PROFILES, None),
    tool("vault.compile", ALL_PROFILES, None),
    tool("vault.scan", DEV_AND_ADMIN, None),
    tool("vault.probe", DEV_AND_ADMIN, None),
    tool("vault.stage", DEV_AND_ADMIN, None),
    tool("exec.cli", DEV_AND_ADMIN, None),
    tool("exec.http", DEV_AND_ADMIN, None),
    tool("auth.ephemeral", DEV_AND_ADMIN, None),
    tool("control.lease", DEV_AND_ADMIN, None),
    tool("vault.browser_autofill", DEV_AND_ADMIN, None),
    tool("session.register", ADMIN_ONLY, None),
    tool("payment.spend_request", DEV_AND_ADMIN, None),
    tool("policy.query", ALL_PROFILES, None),
    tool("control.provider", ALL_PROFILES, None),
    tool("control.capabilities", ALL_PROFILES, None),
];

pub(crate) fn tool_metadata(name: &str) -> Option<&'static McpToolMetadata> {
    MCP_TOOL_METADATA.iter().find(|meta| meta.name == name)
}

pub(crate) fn is_known_tool(name: &str) -> bool {
    tool_metadata(name).is_some()
}

pub(crate) fn is_tool_allowed_for_profile(tool_name: &str, profile: McpClientProfile) -> bool {
    tool_metadata(tool_name)
        .map(|meta| meta.allowed_profiles & profile_bit(profile) != 0)
        .unwrap_or(false)
}

/// 弃用提示后缀（目录 `description` 追加带前导空格的版本；`deprecationNotice` 字段使用无前导空格版本）。
pub(crate) fn deprecation_notice(tool_name: &str) -> Option<String> {
    tool_metadata(tool_name)
        .and_then(|meta| meta.deprecated_replacement)
        .map(|replacement| format!("[DEPRECATED; removal >= 12 months; use {replacement}]"))
}

pub(crate) fn mcp_tools_catalog(profile: McpClientProfile) -> Value {
    let mut tools = vec![
        json!({
            "name": "vault.list_entities_summary",
            "description": "只读列出非敏实体摘要（零密料、排除 mail_messages）",
            "annotations": {
                "title": "List Vault Entities Summary",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": { "limit": { "type": "integer", "minimum": 1, "maximum": 200 } }
            }
        }),
        json!({
            "name": "vault.get_entity_metadata",
            "description": "只读获取单实体脱敏元数据（经 airlock 过滤动态 OTP 与静态密料）",
            "annotations": {
                "title": "Get Entity Metadata",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id"],
                "properties": { "entity_id": { "type": "string" } }
            }
        }),
        json!({
            "name": "vault.check_risk_propagation",
            "description": "只读分析单实体关联风险传导报告",
            "annotations": {
                "title": "Check Risk Propagation",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id"],
                "properties": { "entity_id": { "type": "string" } }
            }
        }),
    ];

    if matches!(
        profile,
        McpClientProfile::DevBlindExec | McpClientProfile::AdminCurator
    ) {
        // WO-AG-01：单源投影，DevBlindExec 与 AdminCurator 同等呈现 vault.propose_change。
        tools.push(json!({
                "name": "vault.propose_change",
                "description": "单队列提交变更提案至 staging_proposals（source=mcp），严禁直写主表",
                "annotations": {
                    "title": "Propose Vault Change",
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": false
                },
                "inputSchema": {
                    "type": "object",
                    "required": ["proposal"],
                    "properties": { "proposal": { "type": "object" } }
                }
        }));
        tools.push(json!({
            "name": "vault.request_blind_handle",
            "description": "申请 60s 一次性 av exec 盲句柄（挂起等待桌面端人工审批）",
            "annotations": {
                "title": "Request 60s Blind Exec Handle",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id", "secret_kind", "env_var_name", "allowed_program"],
                "properties": {
                    "entity_id": { "type": "string" },
                    "secret_kind": { "type": "string", "enum": ["password", "api_key", "oauth_token"] },
                    "env_var_name": { "type": "string" },
                    "allowed_program": { "type": "string" },
                    "action_summary": { "type": "string" },
                    "args": {
                        "type": "array",
                        "items": { "type": "string" },
                        "maxItems": 128,
                        "description": "目标程序完整 argv 参数（用于签发绑定规范化 argv SHA-256 的 session 租约）"
                    },
                    "approval_tier": {
                        "type": "string",
                        "enum": ["session", "each"],
                        "default": "each",
                        "description": "standing 对盲执行禁止；session 需绑定完整 argv SHA-256 哈希"
                    },
                    "wait_for_approval": { "type": "boolean" },
                    "wait_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 }
                }
            }
        }));
    }

    tools.push(json!({
        "name": "vault.query",
        "description": "统一多维只读查询（entities / topology / audit / billing / recovery / rotation_impact / overview / env_bindings / risk_propagation / nhi_drift，零密料；nhi_drift 只读返回会话档案边界内的机器身份到期、14 天临期、Scope 漂移与高危权限摘要）",
        "annotations": {
            "title": "Unified Vault Query",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": { "type": "string", "enum": ["entities", "topology", "audit", "billing", "recovery", "rotation_impact", "overview", "env_bindings", "risk_propagation", "nhi_drift"] },
                "entity_id": { "type": "string" },
                "query": { "type": "string" },
                "entity_type": { "type": "string" },
                "tag": { "type": "string" },
                "status": { "type": "string" },
                "depth": { "type": "integer", "minimum": 1, "maximum": 2 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
            }
        }
    }));

    tools.push(json!({
        "name": "vault.compile",
        "description": "编译零明文多语言接入代码片段、.anchorvault.json 指针模板与应急轮换清单；rotation_playbook 按 entity_id 生成零明文分步剧本（双阶段重叠指引，仅展示不自动改密/不自动轮换）",
        "annotations": {
            "title": "Compile Zero-Plaintext Snippets",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": { "type": "string", "enum": ["node", "python", "rust", "go", "shell", "docker_compose", "anchorvault_json", "rotation_checklist", "rotation_playbook", "agents_md"] },
                "entity_id": { "type": "string" },
                "entity_ids": { "type": "array", "items": { "type": "string" } },
                "project_name": { "type": "string" }
            }
        }
    }));

    if matches!(
        profile,
        McpClientProfile::DevBlindExec | McpClientProfile::AdminCurator
    ) {
        tools.push(json!({
            "name": "vault.scan",
            "description": "白名单项目密钥扫描与 .anchorvault.json 差异检查，或 Airlock 脱敏文本解析（严禁浏览器/系统目录）",
            "annotations": {
                "title": "Scan Project Secrets or Parse Text",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["project_secrets", "parse_text"] },
                    "path": { "type": "string" },
                    "root_ids": { "type": "array", "items": { "type": "string" } },
                    "text": { "type": "string" }
                }
            }
        }));
        tools.push(json!({
            "name": "vault.probe",
            "description": "网络健康探测、AI Provider 连通性测试或域锁定只读凭据探活（零新增网络出口）",
            "annotations": {
                "title": "Probe Network, AI Provider, or Credential Health",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["network_health", "ai_provider", "credential_health"] },
                    "url": { "type": "string" },
                    "provider_id": { "type": "string" },
                    "entity_id": { "type": "string" },
                    "secret_kind": { "type": "string", "enum": ["password", "api_key", "oauth_token"] },
                    "method": { "type": "string", "enum": ["GET", "HEAD"] },
                    "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 15000 }
                }
            }
        }));
        tools.push(json!({
            "name": "vault.stage",
            "description": "逐次幂等暂存变更提案（支持 request_key 逐次请求键并兼容 idempotency_key 别名，静态常量键/过短键拒绝；可选 expected_etag 乐观并发锁在暂存与提交双端校验，过期返回 STALE_ENTITY_ETAG）。永久锁死 each 档位（standing/session 一律拒绝）。",
            "annotations": {
                "title": "Idempotent Stage Proposal",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["proposal"],
                "properties": {
                    "request_key": {
                        "type": "string",
                        "minLength": 8,
                        "maxLength": 128,
                        "description": "逐次请求幂等键（按 client_id + request_key 去重；禁止 default/static/global/const/retry 等静态常量键）"
                    },
                    "idempotency_key": { "type": "string", "description": "request_key 兼容别名" },
                    "expected_etag": {
                        "type": "string",
                        "maxLength": 128,
                        "description": "目标实体乐观并发锁 ETag（staging::entity_etag）；人类原地编辑导致版本漂移即返回 STALE_ENTITY_ETAG"
                    },
                    "source": { "type": "string", "enum": ["mcp", "ide"] },
                    "approval_tier": {
                        "type": "string",
                        "enum": ["each"],
                        "default": "each",
                        "description": "写提案永久锁死 each 档位"
                    },
                    "proposal": { "type": "object" }
                }
            }
        }));
        tools.push(json!({
            "name": "exec.cli",
            "description": "消费已批准 60s 盲句柄执行受控子进程（4 编码反回显清洗 + 锁屏强杀），或凭绑定规范化 argv 全参数数组 SHA-256 的 session 租约免重复审批执行；standing 一律拒绝。",
            "annotations": {
                "title": "Execute Blind CLI",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["program"],
                "properties": {
                    "handle_token": { "type": "string", "description": "已批准 60s 一次性盲句柄；与 session 租约二选一" },
                    "program": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" }, "maxItems": 128 },
                    "entity_id": { "type": "string", "description": "session 租约路径所需凭据实体" },
                    "secret_kind": { "type": "string", "enum": ["password", "api_key", "oauth_token"] },
                    "env_var_name": { "type": "string", "description": "session 租约路径注入环境变量名" },
                    "approval_tier": {
                        "type": "string",
                        "enum": ["session", "each"],
                        "default": "each",
                        "description": "session 需绑定规范化 argv SHA-256；standing 禁止"
                    },
                    "timeout_secs": { "type": "integer", "minimum": 1, "maximum": 30 }
                }
            }
        }));
        tools.push(json!({
            "name": "exec.http",
            "description": "域锁定 HTTPS 凭据注入代理（反 SSRF、禁 3xx、256 KiB 上限与 4 编码反回显）。强制三维 ACL：域名白名单 + 方法白名单（默认唯读 GET/HEAD）+ 路径前缀段边界匹配；三档正交审批：standing（仅只读方法，写方法策略一律 STANDING_FORBIDDEN_FOR_MUTATION）/ session（绑定 client/host/method/path_prefix SHA-256 会话租约）/ each（写方法每次显式审批 explicit_write_approved=true）。",
            "annotations": {
                "title": "Domain-Locked HTTP Proxy (Method/Path ACL)",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["entity_id", "secret_kind", "url"],
                "properties": {
                    "entity_id": { "type": "string" },
                    "secret_kind": { "type": "string", "enum": ["password", "api_key", "oauth_token"] },
                    "method": {
                        "type": "string",
                        "enum": ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"],
                        "default": "GET",
                        "description": "默认唯读 GET/HEAD；写方法需实体 http_acl 显式授权且本次 explicit_write_approved=true"
                    },
                    "url": { "type": "string" },
                    "header_name": { "type": "string" },
                    "header_prefix": { "type": "string" },
                    "body": { "type": "string" },
                    "explicit_write_approved": {
                        "type": "boolean",
                        "default": false,
                        "description": "写方法或 Each 档位的本次显式单次人工审批标记；缺省 false 一律硬拒"
                    },
                    "approval_tier": {
                        "type": "string",
                        "enum": ["standing", "session", "each"],
                        "default": "each",
                        "description": "standing 仅允许只读 GET/HEAD 且策略无写方法；session 需绑定 (host, method, path_prefix) 会话租约；each 每次显式审批"
                    }
                }
            }
        }));
        tools.push(json!({
            "name": "auth.ephemeral",
            "description": "签发受限瞬时凭证（L3 仅返回当前 30s 6 位 TOTP 绝不暴露种子；L2 返回内存 dev_env 租约）",
            "annotations": {
                "title": "Issue Ephemeral Auth",
                "readOnlyHint": true,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["kind"],
                "properties": {
                    "kind": { "type": "string", "enum": ["totp", "dev_env"] },
                    "entity_id": { "type": "string" },
                    "scope": { "type": "string" },
                    "ttl_secs": { "type": "integer", "minimum": 30, "maximum": 3600 }
                }
            }
        }));
        tools.push(json!({
            "name": "control.lease",
            "description": "多客户端隔离租约管理（issue / verify / list / revoke）",
            "annotations": {
                "title": "Manage Client Scoped Lease",
                "readOnlyHint": false,
                "destructiveHint": false,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["issue", "verify", "list", "revoke"] },
                    "lease_id": { "type": "string" },
                    "scope": { "type": "string" },
                    "delivery_level": { "type": "string", "enum": ["L1", "L2", "L3", "dev_env"] },
                    "ttl_secs": { "type": "integer", "minimum": 30, "maximum": 3600 }
                }
            }
        }));
        tools.push(json!({
            "name": "vault.browser_autofill",
            "description": "零暴露 AI 浏览器代登：经桌面端人工显式审批与真域名防钓鱼核验后，由伴生扩展直接填入浏览器，AI 永不接触明文凭据",
            "annotations": {
                "title": "Zero-Exposure Browser Autofill",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["target_url"],
                "properties": {
                    "target_url": { "type": "string" },
                    "intent": { "type": "string", "enum": ["login", "username_only", "password_only", "totp_only"] },
                    "entity_id": { "type": "string" },
                    "wait_timeout_secs": { "type": "integer", "minimum": 1, "maximum": 120 }
                }
            }
        }));
    }

    if matches!(
        profile,
        McpClientProfile::DevBlindExec | McpClientProfile::AdminCurator
    ) {
        if profile == McpClientProfile::AdminCurator {
        tools.push(json!({
            "name": "session.register",
            "description": "四阶段自动化注册与补档事务机（prepare / wait_otp / backfill / abort）",
            "annotations": {
                "title": "Automated Registration Session",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": true
            },
            "inputSchema": {
                "type": "object",
                "required": ["action"],
                "properties": {
                    "action": { "type": "string", "enum": ["prepare", "wait_otp", "backfill", "abort"] },
                    "session_id": { "type": "string" },
                    "platform_name": { "type": "string" },
                    "platform_domain": { "type": "string" },
                    "email_entity_id": { "type": "string" },
                    "burn_on_miss": { "type": "boolean" },
                    "account_handle": { "type": "string" },
                    "totp_secret": { "type": "string" },
                    "recovery_codes": { "type": "string" },
                    "api_key": { "type": "string" },
                    "expires_at": { "type": "string" },
                    "notes": { "type": "string" }
                }
            }
        }));
        }
        tools.push(json!({
            "name": "payment.spend_request",
            "description": "消费事前限额审批与非敏授权回执/待核销账单草稿（不含自动支付或自动填卡执行）。提交 Spend Guard 轨 B 待审批支付请求（each 档位永久锁死，standing/session 降级一律拒绝）。金额必须双栏一致：amount_major（十进制主单位字符串）无浮点定点换算为 amount_minor（最小货币单位整数），同时传入不一致返回 AMOUNT_UNIT_MISMATCH；JPY/KRW/VND 等 0 位小数币种传入小数硬拒。",
            "annotations": {
                "title": "Submit Spend Guard Request",
                "readOnlyHint": false,
                "destructiveHint": true,
                "idempotentHint": false,
                "openWorldHint": false
            },
            "inputSchema": {
                "type": "object",
                "required": ["idempotency_key", "merchant_name", "merchant_origin", "currency"],
                "properties": {
                    "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "merchant_name": { "type": "string", "minLength": 1, "maxLength": 200 },
                    "merchant_origin": { "type": "string", "description": "公网 https:// Origin（拒绝私有域/IP/路径/查询串）" },
                    "currency": { "type": "string", "minLength": 3, "maxLength": 3, "description": "ISO-4217 三位字母代码" },
                    "amount_major": {
                        "type": ["string", "number"],
                        "description": "十进制主单位金额（如 USD \"12.34\"）；0 位小数币种禁止小数；与 amount_minor 同时传入时须精确一致"
                    },
                    "amount_minor": { "type": "integer", "minimum": 1, "description": "最小货币单位整数金额（如 USD 1234 = \"12.34\"）" },
                    "payment_entity_id": { "type": "string" },
                    "recurring_interval": { "type": "string", "enum": ["one_time", "daily", "weekly", "monthly", "quarterly", "yearly"] },
                    "execution_mode": { "type": "string", "enum": ["browser_autofill"], "default": "browser_autofill", "description": "仅轨 B browser_autofill；virtual_card 一律拒绝" },
                    "actor_id": { "type": "string" },
                    "expires_at": { "type": "integer" },
                    "approval_tier": { "type": "string", "enum": ["each"], "default": "each", "description": "永久锁死 each（standing/session 降级一律返回 STANDING_FORBIDDEN_FOR_MUTATION / EACH_APPROVAL_REQUIRED）" }
                }
            }
        }));
    }

    tools.push(json!({
        "name": "policy.query",
        "description": "查询平台安全/轮换/注册政策合并视图（list/get/list_impacted/refresh_diff/set_user_override），官方事实与用户覆写物理分层",
        "annotations": {
            "title": "Query or Update Platform Policies",
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": true
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["list", "get", "list_impacted", "refresh_diff", "set_user_override"]
                },
                "platform_id": { "type": "string" },
                "domain": { "type": "string" },
                "overrides": { "type": "object" },
                "merge": { "type": "boolean" },
                "candidates": { "type": "array" }
            }
        }
    }));

    tools.push(json!({
        "name": "control.provider",
        "description": "查询 AI Provider 状态、今日 Token 预算余量与最近 ai_traces；仅 admin_curator 可切换默认 Provider",
        "annotations": {
            "title": "Inspect or Switch AI Provider",
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": { "type": "string", "enum": ["list", "status", "set_default"] },
                "provider_id": { "type": "string" },
                "trace_limit": { "type": "integer", "minimum": 1, "maximum": 50 }
            }
        }
    }));

    tools.push(json!({
        "name": "control.capabilities",
        "description": "查询当前客户端有效 Profile、可用工具集、交付等级与宿主控制面状态",
        "annotations": {
            "title": "Inspect Client Capabilities",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false
        },
        "inputSchema": {
            "type": "object",
            "properties": {}
        }
    }));

    // SEP-2106：逐个工具补 `$schema`，既有四维 annotations 原样保留。
    for tool in tools.iter_mut() {
        if let Some(schema) = tool.get_mut("inputSchema").and_then(Value::as_object_mut) {
            schema.insert(
                "$schema".to_string(),
                Value::String(JSON_SCHEMA_DRAFT_2020_12.to_string()),
            );
        }
    }

    // WO-AG-01 · 单源收口：Profile 白名单与弃用后缀全部由 MCP_TOOL_METADATA 派生。
    tools.retain(|tool| {
        tool.get("name")
            .and_then(Value::as_str)
            .map(|name| is_tool_allowed_for_profile(name, profile))
            .unwrap_or(false)
    });
    for tool in tools.iter_mut() {
        let Some(name) = tool.get("name").and_then(Value::as_str).map(str::to_string) else {
            continue;
        };
        let Some(replacement) = tool_metadata(&name).and_then(|meta| meta.deprecated_replacement)
        else {
            continue;
        };
        let suffix = format!(" [DEPRECATED; removal >= 12 months; use {replacement}]");
        if let Some(description) = tool.get("description").and_then(Value::as_str) {
            let marked = format!("{description}{suffix}");
            if let Some(obj) = tool.as_object_mut() {
                obj.insert("description".to_string(), Value::String(marked));
            }
        }
    }

    json!({ "tools": tools })
}

/// 纪元投影：`hide_deprecated = true` 时（2026-07-28 默认）剔除弃用 legacy v1 工具；
/// 兼容纪元（2025-11-25 / 2024-11-05）或显式 opt-in 时展示全部（带 `[DEPRECATED ...]` 后缀）。
pub(crate) fn mcp_tools_catalog_for_era(profile: McpClientProfile, hide_deprecated: bool) -> Value {
    let mut catalog = mcp_tools_catalog(profile);
    if hide_deprecated {
        if let Some(tools) = catalog.get_mut("tools").and_then(Value::as_array_mut) {
            tools.retain(|tool| {
                tool.get("name")
                    .and_then(Value::as_str)
                    .and_then(tool_metadata)
                    .map(|meta| !meta.hidden_in_2026_07_28)
                    .unwrap_or(false)
            });
        }
    }
    catalog
}

/// 规范 JSON（对象键字典序）序列化，作为 `catalog_sha256` 的确定性指纹输入。
fn canonical_json_string(value: &Value) -> String {
    fn write_canonical(value: &Value, out: &mut String) {
        match value {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Number(n) => out.push_str(&n.to_string()),
            Value::String(s) => {
                out.push_str(&Value::String(s.clone()).to_string());
            }
            Value::Array(items) => {
                out.push('[');
                for (idx, item) in items.iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    write_canonical(item, out);
                }
                out.push(']');
            }
            Value::Object(map) => {
                out.push('{');
                let mut keys: Vec<&String> = map.keys().collect();
                keys.sort();
                for (idx, key) in keys.into_iter().enumerate() {
                    if idx > 0 {
                        out.push(',');
                    }
                    out.push_str(&Value::String(key.clone()).to_string());
                    out.push(':');
                    if let Some(child) = map.get(key.as_str()) {
                        write_canonical(child, out);
                    }
                }
                out.push('}');
            }
        }
    }
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// 确定性 `catalog_sha256`（64 位小写 hex）：对指定 Profile 可见工具目录做规范 JSON SHA-256，
/// 供 2026-07-28 客户端跨工具防投毒钉选（pin）使用。
pub(super) fn mcp_catalog_sha256(profile: McpClientProfile) -> String {
    let catalog = mcp_tools_catalog(profile);
    let canonical = canonical_json_string(&catalog);
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}
