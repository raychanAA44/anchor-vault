//! Wave R5-2 · Req 3: Agentic Autofill 零暴露 AI 浏览器代登（S2 · 对齐 ADV-11）
//!
//! 核心不变量：
//! 1. 外部浏览器 AI 代理永不接触任何密码、TOTP 密钥或动态验证码明文（泄露字节数严格为 0）。
//! 2. 双边防钓鱼 + 防注入交叉核验：
//!    - 必须存在来自真实浏览器伴生扩展的 `BrowserPageProbe`（真实 URL、is_https、is_top_frame、
//!      has_hidden_trap_fields、一次性 60s TTL `page_nonce`）；
//!    - 严禁仅凭 AI 自报域名放行；强制核验 `agent_domain`、真实标签页 eTLD+1 与金库匹配实体 eTLD+1 一致；
//!    - 严禁在 HTTP 非加密页、隐藏 iframe/陷阱表单、或重放/过期 nonce 下放行。
//! 3. 100% 人类审批权锁定：无任何自动批准通道；高敏平台强制 `requires_reauth = true`（`vault_verify_reauth`）。
//! 4. 严格受 R5-1 `McpSessionBoundary` 约束：跨档案账号不可见、不可代填。

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::commands_ch02::{current_masking_mode, V6MaskingMode};
use crate::core::audit_chain;
use crate::core::entities::{EntityAttributes, ServiceType};
use crate::core::mcp_server::McpSessionBoundary;
use crate::core::native_messaging::{domains_match, extract_etld1, normalize_domain};
use crate::core::policy_engine;
use crate::core::storage::sqlcipher::{repo, SqlCipherDb};
use crate::core::totp;
use crate::ipc::{IpcError, IpcErrorCode};
use crate::runtime::VaultRuntime;

pub const EVENT_AGENTIC_AUTOFILL_REQUESTED: &str = "vault://agentic-autofill-requested";
pub const PAGE_PROBE_TTL_MS: i64 = 60_000;
/// 键控探针池容量上限（RD-R5.5-04）：超出时淘汰 `captured_at_ms` 最旧条目。
pub const PAGE_PROBE_POOL_MAX: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutofillIntent {
    Credentials,
    Totp,
    CredentialsAndTotp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AutofillBlockReason {
    DomainMismatch,
    InsecureHttp,
    UnauthorizedAgent,
    HiddenFormOrIframe,
    SandboxedNullOrigin,
    ReplayOrExpiredNonce,
    PrivacyMaskBlocked,
    VaultLocked,
}

impl AutofillBlockReason {
    pub fn user_message(self) -> &'static str {
        match self {
            Self::DomainMismatch => "目标网页域名与该账号绑定域名不一致，已自动拦截以防钓鱼",
            Self::InsecureHttp => "当前网页未使用加密连接（HTTPS），已拦截密码填充",
            Self::UnauthorizedAgent => "该 AI 代理未获得当前账号的代填授权，已拒绝请求",
            Self::HiddenFormOrIframe => "检测到异常隐藏表单字段，已暂停自动填充",
            Self::SandboxedNullOrigin => "检测到沙盒空来源、非安全上下文或非顶层页面，已拒绝自动填充",
            Self::ReplayOrExpiredNonce => "页面防重放令牌已失效或被重放，已拦截自动填充",
            Self::PrivacyMaskBlocked => "公共防窥保护中，已暂停代填放行",
            Self::VaultLocked => "金库已锁定，已拦截自动填充",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainHighlightDto {
    pub full_host: String,
    pub subdomain_prefix: String,
    pub etld1: String,
    pub is_punycode: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning_label: Option<String>,
}

pub fn split_domain_for_ui(host: &str) -> DomainHighlightDto {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let etld1 = extract_etld1(&clean);
    let subdomain_prefix = if clean.len() > etld1.len() && clean.ends_with(&etld1) {
        clean[..clean.len() - etld1.len()].to_string()
    } else {
        String::new()
    };
    let is_punycode = clean.split('.').any(|l| l.starts_with("xn--"));
    DomainHighlightDto {
        full_host: clean,
        subdomain_prefix,
        etld1,
        is_punycode,
        warning_label: if is_punycode {
            Some("请注意核对真实域名".to_string())
        } else {
            None
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPageProbe {
    pub page_nonce: String,
    pub actual_url: String,
    pub actual_host: String,
    pub is_https: bool,
    pub is_top_frame: bool,
    /// CVE-2025-65203 沙盒空来源 / 非安全上下文标记：缺失时默认 Fail-Closed 为 true。
    #[serde(default = "probe_sandboxed_default_true")]
    pub is_sandboxed_null_origin: bool,
    pub has_hidden_trap_fields: bool,
    pub captured_at_ms: i64,
}

fn probe_sandboxed_default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgenticAutofillRawDetailDto {
    pub target_url: String,
    pub requested_at_ms: i64,
    pub client_id: String,
    pub scope_summary: String,
    pub intent: AutofillIntent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgenticAutofillApprovalDto {
    pub request_id: String,
    pub real_domain: DomainHighlightDto,
    pub client_id: String,
    pub client_name: String,
    pub matched_entity_id: String,
    pub matched_account_label: String,
    pub fill_fields: Vec<String>,
    pub requires_reauth: bool,
    pub raw_request_detail: AgenticAutofillRawDetailDto,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgenticAutofillResultDto {
    pub filled: bool,
    pub domain_etld1: String,
    pub fields_filled: Vec<String>,
    pub message: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct PendingBrowserFill {
    pub request_id: String,
    pub page_nonce: String,
    pub domain: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_code: Option<String>,
}

impl std::fmt::Debug for PendingBrowserFill {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingBrowserFill")
            .field("request_id", &self.request_id)
            .field("domain", &self.domain)
            .field("password", &"<redacted>")
            .field("totp_code", &"<redacted>")
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct PendingAutofillContext {
    pub approval: AgenticAutofillApprovalDto,
    pub entity_id: String,
    pub page_nonce: String,
    pub intent: AutofillIntent,
}
#[derive(Default)]
struct AutofillRuntimeStore {
    /// RD-R5.5-04 键控探针池：键为 `(etld1, page_nonce)`，多标签页探针互不覆盖。
    page_probes: HashMap<(String, String), BrowserPageProbe>,
    consumed_nonces: HashSet<String>,
    pending_contexts: HashMap<String, PendingAutofillContext>,
    waiters: HashMap<String, std::sync::mpsc::Sender<Result<AgenticAutofillResultDto, IpcError>>>,
    approved_fills: VecDeque<PendingBrowserFill>,
}

static AUTOFILL_STORE: OnceLock<Mutex<AutofillRuntimeStore>> = OnceLock::new();
static AUTOFILL_NOTIFY: OnceLock<(Mutex<u64>, Condvar)> = OnceLock::new();

fn store() -> &'static Mutex<AutofillRuntimeStore> {
    AUTOFILL_STORE.get_or_init(|| Mutex::new(AutofillRuntimeStore::default()))
}

fn notify_store() -> &'static (Mutex<u64>, Condvar) {
    AUTOFILL_NOTIFY.get_or_init(|| (Mutex::new(0), Condvar::new()))
}

fn signal_autofill_change() {
    let (lock, cvar) = notify_store();
    if let Ok(mut seq) = lock.lock() {
        *seq = seq.wrapping_add(1);
        cvar.notify_all();
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

pub fn on_vault_locked_or_full_mask() {
    if let Ok(mut guard) = store().lock() {
        guard.page_probes.clear();
        guard.pending_contexts.clear();
        for (_, tx) in guard.waiters.drain() {
            let _ = tx.send(Err(IpcError::crypto_locked(
                AutofillBlockReason::VaultLocked.user_message(),
            )));
        }
        guard.approved_fills.clear();
    }
    signal_autofill_change();
}

/// 探针池键：`(etld1, page_nonce)`。`actual_host` 先规范化再归约 eTLD+1，
/// 与 `prepare_agentic_autofill` 按 `agent_host` 的 eTLD+1 筛选口径一致。
fn probe_pool_key(probe: &BrowserPageProbe) -> (String, String) {
    let host = normalize_domain(&probe.actual_host)
        .unwrap_or_else(|| probe.actual_host.trim().to_ascii_lowercase());
    (extract_etld1(&host), probe.page_nonce.clone())
}

pub fn record_page_probe(probe: BrowserPageProbe) {
    if let Ok(mut guard) = store().lock() {
        if guard.consumed_nonces.len() > 512 {
            guard.consumed_nonces.clear();
        }
        // 先按 TTL 淘汰过期项；仍达容量上限时驱逐最旧条目（同键覆写不触发驱逐）。
        let now = now_ms();
        guard
            .page_probes
            .retain(|_, p| now - p.captured_at_ms <= PAGE_PROBE_TTL_MS);
        let key = probe_pool_key(&probe);
        if !guard.page_probes.contains_key(&key) {
            while guard.page_probes.len() >= PAGE_PROBE_POOL_MAX {
                let oldest = guard
                    .page_probes
                    .iter()
                    .min_by_key(|(_, p)| p.captured_at_ms)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        guard.page_probes.remove(&k);
                    }
                    None => break,
                }
            }
        }
        guard.page_probes.insert(key, probe);
    }
}

/// 按域精准出队（RD-R5.5-04）：仅弹出与调用方域名（host 或 eTLD+1）匹配的载荷，
/// 未匹配项留在队列供对应标签页领取，杜绝多标签页抢单丢包。
pub fn take_approved_fill_for_browser(domain_etld1: &str) -> Option<PendingBrowserFill> {
    let mut guard = store().lock().ok()?;
    let idx = guard
        .approved_fills
        .iter()
        .position(|f| domains_match(&f.domain, domain_etld1))?;
    guard.approved_fills.remove(idx)
}

/// 事件驱动长轮询：若有待填充载荷则立即返回，否则在 `Condvar` 上阻塞等待批准事件（最长 25s）。
/// 被别域批准唤醒时继续等待直至本域载荷到达或超时（不误取别域载荷）。
pub fn wait_approved_fill_for_browser(
    domain_etld1: &str,
    timeout_ms: u64,
) -> Option<PendingBrowserFill> {
    if let Some(fill) = take_approved_fill_for_browser(domain_etld1) {
        return Some(fill);
    }
    let clamped = timeout_ms.min(25_000);
    if clamped == 0 {
        return None;
    }
    let deadline = Instant::now() + Duration::from_millis(clamped);
    let (lock, cvar) = notify_store();
    let mut seq = match lock.lock() {
        Ok(g) => g,
        Err(_) => return take_approved_fill_for_browser(domain_etld1),
    };
    loop {
        if let Some(fill) = take_approved_fill_for_browser(domain_etld1) {
            return Some(fill);
        }
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return None;
        };
        if remaining.is_zero() {
            return None;
        }
        let (next_seq, wait_res) = match cvar.wait_timeout(seq, remaining) {
            Ok(pair) => pair,
            Err(poisoned) => poisoned.into_inner(),
        };
        seq = next_seq;
        if let Some(fill) = take_approved_fill_for_browser(domain_etld1) {
            return Some(fill);
        }
        if wait_res.timed_out() {
            return None;
        }
    }
}

pub fn list_pending_autofills() -> Vec<AgenticAutofillApprovalDto> {
    store()
        .lock()
        .map(|g| g.pending_contexts.values().map(|c| c.approval.clone()).collect())
        .unwrap_or_default()
}

pub fn get_pending_autofill(request_id: &str) -> Option<AgenticAutofillApprovalDto> {
    store()
        .lock()
        .ok()
        .and_then(|g| g.pending_contexts.get(request_id).map(|c| c.approval.clone()))
}

fn block_with_audit(
    runtime: &VaultRuntime,
    client_id: &str,
    target_host: &str,
    reason: AutofillBlockReason,
) -> IpcError {
    if !runtime.is_locked() {
        let _ = runtime.with_session(|session| {
            let _ = audit_chain::append_audit_event(
                session.db.conn(),
                "agentic_autofill_blocked",
                client_id,
                None,
                &serde_json::json!({
                    "reason": reason,
                    "target_host": target_host,
                    "message": reason.user_message(),
                }),
                now_ms(),
            );
            Ok(())
        });
    }
    IpcError::new(IpcErrorCode::Forbidden, reason.user_message())
}

fn policy_mfa_is_high_risk(official_fact_json: &str) -> bool {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(official_fact_json) else {
        return false;
    };
    let Some(mfa) = value.get("mfa_policy").and_then(serde_json::Value::as_str) else {
        return false;
    };
    mfa.starts_with("mandatory") || mfa.starts_with("recommended_totp")
}

/// 高危判定单真源（RD-R5.5-04，替代原两处 8 子串硬编码表）：
/// 1. 实体服务域（`entities.service_domain`，大小写不敏感）命中
///    `finance` / `cloud` / `infrastructure` / `dev_ops`；
/// 2. 实体类型：`CloudAccount`，或 `PlatformAccount` 的 `service_type` 属
///    金融 / 云 / 基础设施 / DevOps / AI 类；
/// 3. `platform_policies` 政策驱动：命中基线政策且 `mfa_policy` 为
///    `mandatory*` / `recommended_totp*`（含按政策域名 eTLD+1 归约命中，如 `aws.amazon.com`）；
/// 4. 金融域兜底：eTLD+1 首标签的整词（`-`/`_` 分隔）命中银行/支付类词元
///    （覆盖未填 `service_domain` 的 `chase.com` 等），普通域（`example.org`）返回 `false`。
pub(crate) fn is_high_risk_entity_or_domain(
    db: &SqlCipherDb,
    service_domain: Option<&str>,
    attrs: &EntityAttributes,
    etld1: &str,
) -> bool {
    if let Some(sd) = service_domain {
        match sd.trim().to_ascii_lowercase().as_str() {
            "finance" | "cloud" | "infrastructure" | "dev_ops" => return true,
            _ => {}
        }
    }
    match attrs {
        EntityAttributes::CloudAccount(_) => return true,
        EntityAttributes::PlatformAccount(acct)
            if matches!(
                acct.service_type,
                ServiceType::FinancePayments
                    | ServiceType::CloudServers
                    | ServiceType::AiCompute
                    | ServiceType::DevOps
                    | ServiceType::NetworkProxies
            ) =>
        {
            return true;
        }
        _ => {}
    }

    let _ = policy_engine::ensure_baseline_seeded(db, now_ms());
    let mut policy_high_risk = false;
    if let Ok(Some(rec)) = repo::platform_policy::find_policy_by_query(db, etld1) {
        policy_high_risk = policy_mfa_is_high_risk(&rec.official_fact_json);
    }
    if !policy_high_risk {
        // `find_policy_by_query` 按完整 host 后缀匹配；按 eTLD+1 补查政策域名，
        // 使 `aws.amazon.com` 等子域政策能以 `amazon.com` 命中。
        if let Ok(records) = repo::platform_policy::list_policies(db) {
            for rec in &records {
                let Ok(domains) = serde_json::from_str::<Vec<String>>(&rec.domains_json) else {
                    continue;
                };
                if domains.iter().any(|d| extract_etld1(d) == etld1)
                    && policy_mfa_is_high_risk(&rec.official_fact_json)
                {
                    policy_high_risk = true;
                    break;
                }
            }
        }
    }
    if policy_high_risk {
        return true;
    }

    domain_token_fallback(&etld1.to_ascii_lowercase())
}

/// 金融/支付域整词兜底（排除末尾 TLD 标签）：词元整词命中，或词元以高危词尾收尾
/// （`mybank` 以 `bank` 收尾）；`payroll` 既非整词 `pay` 也不以 `pay` 收尾，不误判；
/// 普通域 `notes.example.org` 全不命中。
fn domain_token_fallback(lower_etld1: &str) -> bool {
    const HIGH_RISK_TOKENS: &[&str] = &[
        "bank",
        "pay",
        "finance",
        "stripe",
        "paypal",
        "chase",
        "apple",
        "wellsfargo",
        "citibank",
        "hsbc",
        "barclays",
    ];
    let labels: Vec<&str> = lower_etld1.split('.').collect();
    let host_labels = if labels.len() > 1 {
        &labels[..labels.len() - 1]
    } else {
        &labels[..]
    };
    host_labels.iter().any(|label| {
        label.split(['-', '_']).any(|token| {
            HIGH_RISK_TOKENS
                .iter()
                .any(|risk| token == *risk || token.ends_with(risk))
        })
    })
}

/// 域名统一高危判定（无 DB 场景）：基线政策域名 eTLD+1 归约命中（`mfa_policy`
/// 为 `mandatory*` / `recommended_totp*`）或金融整词兜底命中。
/// 供 trait 默认实现（无实体/DB 上下文的提供方）与实体单真源共享同一口径。
pub(crate) fn is_high_risk_domain_unified(etld1: &str) -> bool {
    let lower = etld1.to_ascii_lowercase();
    for rec in policy_engine::builtin_baseline_seeds(now_ms()) {
        if !policy_mfa_is_high_risk(&rec.official_fact_json) {
            continue;
        }
        let Ok(domains) = serde_json::from_str::<Vec<String>>(&rec.domains_json) else {
            continue;
        };
        if domains.iter().any(|d| extract_etld1(d) == lower) {
            return true;
        }
    }
    domain_token_fallback(&lower)
}

/// 双边防钓鱼 + 防注入交叉核验：
/// 校验通过后生成 `AgenticAutofillApprovalDto` 并进入人类审批队列，绝不返回任何明文密料。
pub fn prepare_agentic_autofill(
    runtime: &VaultRuntime,
    client_id: &str,
    client_name: &str,
    boundary: &McpSessionBoundary,
    agent_target_url_or_domain: &str,
    intent: AutofillIntent,
    account_hint: Option<&str>,
    override_probe: Option<BrowserPageProbe>,
) -> Result<AgenticAutofillApprovalDto, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(AutofillBlockReason::VaultLocked.user_message()));
    }
    if current_masking_mode() == V6MaskingMode::Full {
        return Err(block_with_audit(
            runtime,
            client_id,
            agent_target_url_or_domain,
            AutofillBlockReason::PrivacyMaskBlocked,
        ));
    }

    let agent_host = normalize_domain(agent_target_url_or_domain).ok_or_else(|| {
        block_with_audit(
            runtime,
            client_id,
            agent_target_url_or_domain,
            AutofillBlockReason::DomainMismatch,
        )
    })?;

    let probe = {
        let mut guard = store()
            .lock()
            .map_err(|_| IpcError::storage("autofill store poisoned"))?;
        let candidate = if let Some(p) = override_probe {
            p
        } else {
            // RD-R5.5-04：按 agent 目标 eTLD+1 在键控探针池中选取同域、未过期、
            // 未消费的最新探针并消费移除；绝不误取其他标签页域的探针。
            let agent_etld1 = extract_etld1(&agent_host);
            let ts0 = now_ms();
            let mut candidates: Vec<((String, String), i64)> = guard
                .page_probes
                .iter()
                .filter(|((etld1, nonce), p)| {
                    etld1 == &agent_etld1
                        && !nonce.trim().is_empty()
                        && ts0 - p.captured_at_ms <= PAGE_PROBE_TTL_MS
                })
                .map(|(k, p)| (k.clone(), p.captured_at_ms))
                .collect();
            candidates.sort_by(|a, b| b.1.cmp(&a.1));
            let mut picked = None;
            for (key, _) in candidates {
                if guard.consumed_nonces.contains(&key.1) {
                    continue;
                }
                picked = guard.page_probes.remove(&key);
                break;
            }
            picked.ok_or_else(|| {
                IpcError::new(IpcErrorCode::Forbidden, AutofillBlockReason::ReplayOrExpiredNonce.user_message())
            })?
        };
        let ts = now_ms();
        if candidate.page_nonce.trim().is_empty()
            || guard.consumed_nonces.contains(&candidate.page_nonce)
            || ts - candidate.captured_at_ms > PAGE_PROBE_TTL_MS
        {
            return Err(block_with_audit(
                runtime,
                client_id,
                &agent_host,
                AutofillBlockReason::ReplayOrExpiredNonce,
            ));
        }
        guard.consumed_nonces.insert(candidate.page_nonce.clone());
        candidate
    };

    if probe.is_sandboxed_null_origin {
        let mut err = block_with_audit(
            runtime,
            client_id,
            &probe.actual_host,
            AutofillBlockReason::SandboxedNullOrigin,
        );
        err.detail = Some("SANDBOXED_NULL_ORIGIN_FORBIDDEN".to_string());
        return Err(err);
    }
    if !probe.is_https {
        let mut err = block_with_audit(
            runtime,
            client_id,
            &probe.actual_host,
            AutofillBlockReason::InsecureHttp,
        );
        err.detail = Some("SANDBOXED_NULL_ORIGIN_FORBIDDEN".to_string());
        return Err(err);
    }
    if !probe.is_top_frame || probe.has_hidden_trap_fields {
        let mut err = block_with_audit(
            runtime,
            client_id,
            &probe.actual_host,
            AutofillBlockReason::HiddenFormOrIframe,
        );
        err.detail = Some(
            if !probe.is_top_frame {
                "SANDBOXED_NULL_ORIGIN_FORBIDDEN"
            } else {
                "HIDDEN_TRAP_FIELDS_FORBIDDEN"
            }
            .to_string(),
        );
        return Err(err);
    }

    let real_host = normalize_domain(&probe.actual_host).ok_or_else(|| {
        block_with_audit(
            runtime,
            client_id,
            &probe.actual_host,
            AutofillBlockReason::DomainMismatch,
        )
    })?;
    if !domains_match(&agent_host, &real_host) {
        return Err(block_with_audit(
            runtime,
            client_id,
            &real_host,
            AutofillBlockReason::DomainMismatch,
        ));
    }

    let hint_lower = account_hint.map(|s| s.trim().to_ascii_lowercase());
    let bound_profile = boundary.bound_profile_id.as_deref();

    let (matched_id, matched_label, has_pw, has_totp, cross_profile_blocked, matched_high_risk) =
        runtime.with_session(|session| {
            let mut stmt = session
                .db
                .conn()
                .prepare(
                    "SELECT id, display_name, attributes_json, service_domain
                     FROM entities
                     WHERE archived_at IS NULL
                       AND COALESCE(lifecycle_status, 'active') NOT IN ('archived', 'deleted_upstream')
                       AND entity_type IN ('platform_account', 'cloud_account')
                     ORDER BY updated_at DESC;",
                )
                .map_err(|e| IpcError::storage(format!("查询代填候选账号失败: {e}")))?;

            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                })
                .map_err(|e| IpcError::storage(format!("读取代填候选账号失败: {e}")))?;

            let mut any_domain_match_blocked_by_boundary = false;
            for row in rows.flatten() {
                let (eid, display_name, attrs_json, entity_service_domain) = row;
                let Ok(attrs) = serde_json::from_str::<EntityAttributes>(&attrs_json) else {
                    continue;
                };
                let (cand_host, label, has_pw, has_totp) = match &attrs {
                    EntityAttributes::PlatformAccount(acct) => {
                        let Some(h) = acct.login_url.as_deref().and_then(normalize_domain) else {
                            continue;
                        };
                        (
                            h,
                            acct.handle.clone().unwrap_or_else(|| display_name.clone()),
                            acct.password_ref.is_some(),
                            acct.totp_secret_ref.is_some(),
                        )
                    }
                    EntityAttributes::CloudAccount(cloud) => {
                        let Some(h) = normalize_domain(&cloud.console_url) else {
                            continue;
                        };
                        (
                            h,
                            cloud.account_id.clone().unwrap_or_else(|| display_name.clone()),
                            cloud.root_credential_ref.is_some(),
                            false,
                        )
                    }
                    _ => continue,
                };

                if !domains_match(&cand_host, &real_host) {
                    continue;
                }

                // R5-1 会话强隔离：检查档案边界（group_ids）
                if let Some(req_profile) = bound_profile {
                    let detail = repo::get_entity(&session.db, &eid)?;
                    if !detail.entity.group_ids.iter().any(|g| g == req_profile) {
                        any_domain_match_blocked_by_boundary = true;
                        continue;
                    }
                }

                if let Some(ref h) = hint_lower {
                    if !h.is_empty()
                        && !label.to_ascii_lowercase().contains(h)
                        && !display_name.to_ascii_lowercase().contains(h)
                    {
                        continue;
                    }
                }

                let matched_high_risk = is_high_risk_entity_or_domain(
                    &session.db,
                    entity_service_domain.as_deref(),
                    &attrs,
                    &extract_etld1(&real_host),
                );
                return Ok((Some(eid), label, has_pw, has_totp, false, matched_high_risk));
            }
            Ok((None, String::new(), false, false, any_domain_match_blocked_by_boundary, false))
        })?;

    let matched_entity_id = match matched_id {
        Some(id) => id,
        None => {
            if cross_profile_blocked {
                return Err(block_with_audit(
                    runtime,
                    client_id,
                    &real_host,
                    AutofillBlockReason::UnauthorizedAgent,
                ));
            }
            return Err(IpcError::not_found(format!(
                "未找到与 {real_host} 匹配的可用账号"
            )));
        }
    };

    let mut fill_fields = Vec::new();
    match intent {
        AutofillIntent::Credentials => {
            if has_pw {
                fill_fields.push("账号".to_string());
                fill_fields.push("密码".to_string());
            }
        }
        AutofillIntent::Totp => {
            if has_totp {
                fill_fields.push("动态验证码".to_string());
            }
        }
        AutofillIntent::CredentialsAndTotp => {
            if has_pw {
                fill_fields.push("账号".to_string());
                fill_fields.push("密码".to_string());
            }
            if has_totp {
                fill_fields.push("动态验证码".to_string());
            }
        }
    }
    if fill_fields.is_empty() {
        return Err(IpcError::not_found("匹配账号缺少所请求的凭据或动态验证码字段"));
    }

    let real_domain = split_domain_for_ui(&real_host);
    let requires_reauth = real_domain.is_punycode || matched_high_risk;
    let ts = now_ms();
    let request_id = format!("af_{ts}_{}", &probe.page_nonce.chars().take(8).collect::<String>());
    let scope_summary = match &boundary.bound_profile_id {
        Some(p) => format!("仅限绑定档案 {p}"),
        None => "当前已解锁金库作用域".to_string(),
    };

    let approval = AgenticAutofillApprovalDto {
        request_id: request_id.clone(),
        real_domain,
        client_id: client_id.to_string(),
        client_name: client_name.to_string(),
        matched_entity_id: matched_entity_id.clone(),
        matched_account_label: matched_label,
        fill_fields,
        requires_reauth,
        raw_request_detail: AgenticAutofillRawDetailDto {
            target_url: probe.actual_url,
            requested_at_ms: ts,
            client_id: client_id.to_string(),
            scope_summary,
            intent,
        },
    };

    if let Ok(mut guard) = store().lock() {
        guard.pending_contexts.insert(
            request_id,
            PendingAutofillContext {
                approval: approval.clone(),
                entity_id: matched_entity_id,
                page_nonce: probe.page_nonce,
                intent,
            },
        );
    }

    Ok(approval)
}

pub fn prepare_agentic_autofill_with_waiter(
    runtime: &VaultRuntime,
    client_id: &str,
    client_name: &str,
    target_url: &str,
    intent: AutofillIntent,
    entity_id_hint: Option<&str>,
    boundary: &McpSessionBoundary,
    page_probe_override: Option<BrowserPageProbe>,
) -> Result<
    (
        AgenticAutofillApprovalDto,
        std::sync::mpsc::Receiver<Result<AgenticAutofillResultDto, IpcError>>,
    ),
    IpcError,
> {
    let approval = prepare_agentic_autofill(
        runtime,
        client_id,
        client_name,
        boundary,
        target_url,
        intent,
        entity_id_hint,
        page_probe_override,
    )?;
    let (tx, rx) = std::sync::mpsc::channel();
    if let Ok(mut guard) = store().lock() {
        guard.waiters.insert(approval.request_id.clone(), tx);
    }
    Ok((approval, rx))
}

/// 人类在桌面端审批批准后执行：仅向浏览器伴生通道入队一次性填充载荷，向 AI 返回零明文回执。
pub fn execute_approved_autofill(
    runtime: &VaultRuntime,
    request_id: &str,
) -> Result<AgenticAutofillResultDto, IpcError> {
    if runtime.is_locked() {
        return Err(IpcError::crypto_locked(AutofillBlockReason::VaultLocked.user_message()));
    }
    if current_masking_mode() == V6MaskingMode::Full {
        return Err(IpcError::new(
            IpcErrorCode::Forbidden,
            AutofillBlockReason::PrivacyMaskBlocked.user_message(),
        ));
    }

    let ctx = store()
        .lock()
        .map_err(|_| IpcError::storage("autofill store poisoned"))?
        .pending_contexts
        .remove(request_id)
        .ok_or_else(|| IpcError::not_found("未找到待审批的代登请求或已失效"))?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    let (username, password, totp_code, fields_filled) = runtime.with_session(|session| {
        let detail = repo::get_entity(&session.db, &ctx.entity_id)?;
        let (username, pw_ref, totp_ref) = match &detail.entity.attributes {
            EntityAttributes::PlatformAccount(acct) => (
                acct.handle.clone(),
                acct.password_ref.as_ref(),
                acct.totp_secret_ref.as_ref(),
            ),
            EntityAttributes::CloudAccount(cloud) => (
                cloud.account_id.clone(),
                cloud.root_credential_ref.as_ref(),
                None,
            ),
            _ => return Err(IpcError::validation_failed("不支持的实体类型")),
        };

        let mut fields = Vec::new();
        let mut pw_val = None;
        let mut totp_val = None;

        if matches!(
            ctx.intent,
            AutofillIntent::Credentials | AutofillIntent::CredentialsAndTotp
        ) {
            if let Some(pr) = pw_ref {
                let raw = Zeroizing::new(session.cold.get(&pr.cold_blob_id).map_err(IpcError::storage)?);
                let s = String::from_utf8(raw.to_vec())
                    .map_err(|_| IpcError::storage("密码冷块非 UTF-8"))?;
                pw_val = Some(s);
                if username.is_some() {
                    fields.push("username".to_string());
                }
                fields.push("password".to_string());
            }
        }
        if matches!(
            ctx.intent,
            AutofillIntent::Totp | AutofillIntent::CredentialsAndTotp
        ) {
            if let Some(tr) = totp_ref {
                let raw = Zeroizing::new(session.cold.get(&tr.cold_blob_id).map_err(IpcError::storage)?);
                let sec = Zeroizing::new(
                    String::from_utf8(raw.to_vec())
                        .map_err(|_| IpcError::storage("TOTP 冷块非 UTF-8"))?,
                );
                let code = totp::derive_totp_sha1_6(&sec, now_secs)?;
                totp_val = Some(code.to_string());
                fields.push("totp".to_string());
            }
        }

        let _ = audit_chain::append_audit_event(
            session.db.conn(),
            "agentic_autofill_approved",
            &ctx.approval.client_id,
            Some(&ctx.entity_id),
            &serde_json::json!({
                "request_id": ctx.approval.request_id,
                "domain_etld1": ctx.approval.real_domain.etld1,
                "fields_filled": fields,
                "zero_secret_exposure": true,
            }),
            now_ms(),
        );

        Ok((username, pw_val, totp_val, fields))
    })?;

    if let Ok(mut guard) = store().lock() {
        guard.approved_fills.push_back(PendingBrowserFill {
            request_id: ctx.approval.request_id.clone(),
            page_nonce: ctx.page_nonce,
            domain: ctx.approval.real_domain.full_host.clone(),
            username,
            password,
            totp_code,
        });
    }
    signal_autofill_change();

    let result = AgenticAutofillResultDto {
        filled: true,
        domain_etld1: ctx.approval.real_domain.etld1,
        fields_filled,
        message: "已安全直填至目标网页（AI 未接触密料）".to_string(),
    };
    if let Ok(mut guard) = store().lock() {
        if let Some(tx) = guard.waiters.remove(request_id) {
            let _ = tx.send(Ok(result.clone()));
        }
    }
    Ok(result)
}

pub fn reject_autofill(runtime: &VaultRuntime, request_id: &str, reason: Option<&str>) {
    if let Ok(mut guard) = store().lock() {
        if let Some(tx) = guard.waiters.remove(request_id) {
            let _ = tx.send(Err(IpcError::new(
                IpcErrorCode::Forbidden,
                reason.unwrap_or("用户拒绝了本次 AI 浏览器代登请求"),
            )));
        }
        if let Some(ctx) = guard.pending_contexts.remove(request_id) {
            if !runtime.is_locked() {
                let _ = runtime.with_session(|session| {
                    let _ = audit_chain::append_audit_event(
                        session.db.conn(),
                        "agentic_autofill_denied",
                        &ctx.approval.client_id,
                        Some(&ctx.entity_id),
                        &serde_json::json!({
                            "request_id": request_id,
                            "domain_etld1": ctx.approval.real_domain.etld1,
                            "reason": reason.unwrap_or("human_denied"),
                        }),
                        now_ms(),
                    );
                    Ok(())
                });
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands_ch02::{set_masking_mode_inner, V6MaskingMode};
    use crate::core::entities::{ChangeSource, PlatformAccountAttributes, SecretKind, SecretRef};
    use crate::core::storage::keys::VaultKeys;
    use crate::ipc::UpsertEntityRequest;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn temp_vault_dir() -> TempDirGuard {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "av_af_test_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, AtomicOrdering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDirGuard(dir)
    }

    fn seed_account(
        rt: &VaultRuntime,
        title: &str,
        url: &str,
        user: &str,
        pw: &str,
        totp: Option<&str>,
        group_ids: Vec<String>,
    ) -> String {
        rt.with_session(|s| {
            let pw_blob = s.cold.put(pw.as_bytes(), Some("text/plain")).unwrap();
            let totp_ref = totp.map(|sec| {
                let tb = s.cold.put(sec.as_bytes(), Some("text/plain")).unwrap();
                SecretRef {
                    kind: SecretKind::TotpSecret,
                    cold_blob_id: tb.blob_id,
                    hint: None,
                }
            });
            let acct: PlatformAccountAttributes = serde_json::from_value(serde_json::json!({
                "platform_name": title,
                "service_type": "social_custom",
                "login_url": url,
                "handle": user,
                "password_ref": {
                    "kind": "password",
                    "cold_blob_id": pw_blob.blob_id,
                    "hint": null
                },
                "totp_secret_ref": totp_ref
            }))
            .unwrap();
            let entity = repo::upsert_entity(
                &s.db,
                &s.cold,
                &UpsertEntityRequest {
                    id: None,
                    display_name: title.to_string(),
                    region_code: None,
                    group_ids,
                    status: None,
                    tags: Vec::new(),
                    attributes: EntityAttributes::PlatformAccount(acct),
                    change_source: Some(ChangeSource::ManualEdit),
                    note: None,
                },
            )?;
            Ok(entity.id)
        })
        .unwrap()
    }

    fn make_probe(nonce: &str, url: &str, host: &str, https: bool, top: bool, trap: bool) -> BrowserPageProbe {
        BrowserPageProbe {
            page_nonce: nonce.to_string(),
            actual_url: url.to_string(),
            actual_host: host.to_string(),
            is_https: https,
            is_top_frame: top,
            is_sandboxed_null_origin: false,
            has_hidden_trap_fields: trap,
            captured_at_ms: now_ms(),
        }
    }

    #[test]
    fn adv11_punycode_and_etld1_split_for_approval_card() {
        let normal = split_domain_for_ui("login.bank-example.com");
        assert_eq!(normal.subdomain_prefix, "login.");
        assert_eq!(normal.etld1, "bank-example.com");
        assert!(!normal.is_punycode);
        assert!(normal.warning_label.is_none());

        let puny = split_domain_for_ui("auth.xn--bcher-kva.example");
        assert!(puny.is_punycode);
        assert_eq!(puny.warning_label.as_deref(), Some("请注意核对真实域名"));
    }

    #[test]
    fn adv11_zero_secret_exposure_in_ai_response_and_audit_log() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();

        let _id = seed_account(
            &rt,
            "Bank Example",
            "https://login.bank-example.com/signin",
            "alice@bank-example.com",
            "UltraSecretBankPass#2026",
            Some("JBSWY3DPEHPK3PXP"),
            Vec::new(),
        );

        let probe = make_probe(
            "nonce-ok-1",
            "https://login.bank-example.com/signin",
            "login.bank-example.com",
            true,
            true,
            false,
        );
        let approval = prepare_agentic_autofill(
            &rt,
            "browser_agent_1",
            "Claude Browser",
            &McpSessionBoundary::default(),
            "https://login.bank-example.com",
            AutofillIntent::CredentialsAndTotp,
            None,
            Some(probe),
        )
        .expect("valid dual verification");

        assert!(approval.requires_reauth);
        assert_eq!(approval.real_domain.subdomain_prefix, "login.");
        assert_eq!(approval.real_domain.etld1, "bank-example.com");
        let approval_json = serde_json::to_string(&approval).unwrap();
        assert!(!approval_json.contains("UltraSecretBankPass#2026"));
        assert!(!approval_json.contains("JBSWY3DPEHPK3PXP"));

        let ai_receipt = execute_approved_autofill(&rt, &approval.request_id).unwrap();
        assert!(ai_receipt.filled);
        let receipt_json = serde_json::to_string(&ai_receipt).unwrap();
        assert!(!receipt_json.contains("UltraSecretBankPass#2026"));
        assert!(!receipt_json.contains("JBSWY3DPEHPK3PXP"));

        let browser_fill =
            take_approved_fill_for_browser("bank-example.com").expect("queued for browser");
        assert_eq!(browser_fill.password.as_deref(), Some("UltraSecretBankPass#2026"));
        assert_eq!(browser_fill.totp_code.as_deref().map(str::len), Some(6));
    }

    #[test]
    fn adv11_blocks_domain_spoofing_http_hidden_iframe_and_nonce_replay() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();

        seed_account(
            &rt,
            "Stripe",
            "https://dashboard.stripe.com",
            "ops@acme.io",
            "StripePass#1",
            None,
            Vec::new(),
        );

        // 1. 域名不一致（AI 声称 stripe.com，真实标签页是 evil-stripe.com）
        let spoof_probe = make_probe("nonce-spoof", "https://evil-stripe.com", "evil-stripe.com", true, true, false);
        let err = prepare_agentic_autofill(
            &rt, "ag1", "Agent", &McpSessionBoundary::default(), "stripe.com",
            AutofillIntent::Credentials, None, Some(spoof_probe),
        ).unwrap_err();
        assert_eq!(err.message, AutofillBlockReason::DomainMismatch.user_message());

        // 2. HTTP 非加密页拦截
        let http_probe = make_probe("nonce-http", "http://dashboard.stripe.com", "dashboard.stripe.com", false, true, false);
        let err = prepare_agentic_autofill(
            &rt, "ag1", "Agent", &McpSessionBoundary::default(), "dashboard.stripe.com",
            AutofillIntent::Credentials, None, Some(http_probe),
        ).unwrap_err();
        assert_eq!(err.message, AutofillBlockReason::InsecureHttp.user_message());

        // 3. 隐藏内嵌页 / 陷阱表单拦截
        let iframe_probe = make_probe("nonce-iframe", "https://dashboard.stripe.com", "dashboard.stripe.com", true, false, true);
        let err = prepare_agentic_autofill(
            &rt, "ag1", "Agent", &McpSessionBoundary::default(), "dashboard.stripe.com",
            AutofillIntent::Credentials, None, Some(iframe_probe),
        ).unwrap_err();
        assert_eq!(err.message, AutofillBlockReason::HiddenFormOrIframe.user_message());

        // 4. 一次性 nonce 重放拦截
        let valid_probe = make_probe("nonce-once", "https://dashboard.stripe.com", "dashboard.stripe.com", true, true, false);
        let _ok = prepare_agentic_autofill(
            &rt, "ag1", "Agent", &McpSessionBoundary::default(), "dashboard.stripe.com",
            AutofillIntent::Credentials, None, Some(valid_probe.clone()),
        ).unwrap();
        let replay_err = prepare_agentic_autofill(
            &rt, "ag1", "Agent", &McpSessionBoundary::default(), "dashboard.stripe.com",
            AutofillIntent::Credentials, None, Some(valid_probe),
        ).unwrap_err();
        assert_eq!(replay_err.message, AutofillBlockReason::ReplayOrExpiredNonce.user_message());
    }

    #[test]
    fn adv20_sandboxed_null_origin_and_hidden_trap_fields_fail_closed_with_audit() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();
        seed_account(
            &rt,
            "P0-01 Bank",
            "https://login.p0-01-sandbox.example/signin",
            "u@p0-01-sandbox.example",
            "P0-Sandbox-Secret#1",
            None,
            Vec::new(),
        );

        let mut sandboxed = make_probe(
            "nonce-adv20-sb",
            "https://login.p0-01-sandbox.example",
            "login.p0-01-sandbox.example",
            true,
            true,
            false,
        );
        sandboxed.is_sandboxed_null_origin = true;
        for probe_case in [
            sandboxed,
            make_probe("nonce-adv20-http", "http://login.p0-01-sandbox.example", "login.p0-01-sandbox.example", false, true, false),
            make_probe("nonce-adv20-frame", "https://login.p0-01-sandbox.example", "login.p0-01-sandbox.example", true, false, false),
        ] {
            let err = prepare_agentic_autofill(
                &rt,
                "adv20",
                "Agent",
                &McpSessionBoundary::default(),
                "p0-01-sandbox.example",
                AutofillIntent::Credentials,
                None,
                Some(probe_case),
            )
            .unwrap_err();
            assert_eq!(err.code, IpcErrorCode::Forbidden);
            assert_eq!(err.detail.as_deref(), Some("SANDBOXED_NULL_ORIGIN_FORBIDDEN"));
            assert!(!err.message.contains("P0-Sandbox-Secret#1"));
        }
        assert!(take_approved_fill_for_browser("p0-01-sandbox.example").is_none());

        let trap = make_probe(
            "nonce-adv20-trap",
            "https://login.p0-01-sandbox.example",
            "login.p0-01-sandbox.example",
            true,
            true,
            true,
        );
        let err = prepare_agentic_autofill(
            &rt,
            "adv20",
            "Agent",
            &McpSessionBoundary::default(),
            "p0-01-sandbox.example",
            AutofillIntent::Credentials,
            None,
            Some(trap),
        )
        .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(err.detail.as_deref(), Some("HIDDEN_TRAP_FIELDS_FORBIDDEN"));
        assert!(!err.message.contains("P0-Sandbox-Secret#1"));
        assert!(take_approved_fill_for_browser("p0-01-sandbox.example").is_none());

        let events = rt
            .with_session(|s| crate::core::audit_chain::list_audit_chain_events(s.db.conn(), 200))
            .unwrap();
        assert!(events.iter().any(|e| e.action_kind == "agentic_autofill_blocked"
            && e.summary_json.contains("sandboxed_null_origin")
            && !e.summary_json.contains("P0-Sandbox-Secret#1")));
        assert!(events.iter().any(|e| e.action_kind == "agentic_autofill_blocked"
            && e.summary_json.contains("hidden_form_or_iframe")
            && !e.summary_json.contains("P0-Sandbox-Secret#1")));
    }

    #[test]
    fn adv11_enforces_mcp_session_boundary_against_cross_profile_exfiltration() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();

        seed_account(
            &rt,
            "GitHub Work",
            "https://github.com",
            "work@corp.io",
            "WorkSecret!1",
            None,
            vec!["grp_work".to_string()],
        );

        let boundary = McpSessionBoundary {
            bound_profile_id: Some("grp_personal".to_string()),
            bound_project_scope: None,
        };
        let probe = make_probe("nonce-boundary", "https://github.com", "github.com", true, true, false);
        let err = prepare_agentic_autofill(
            &rt, "ag1", "Agent", &boundary, "github.com",
            AutofillIntent::Credentials, None, Some(probe),
        ).unwrap_err();
        assert_eq!(err.message, AutofillBlockReason::UnauthorizedAgent.user_message());
    }

    #[test]
    fn adv11_three_intents_and_long_poll_condvar_wakeup() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        while take_approved_fill_for_browser("gitlab.com").is_some() {}
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();
        seed_account(
            &rt,
            "GitLab",
            "https://gitlab.com",
            "dev@gitlab.example",
            "GitLabPass#99",
            Some("JBSWY3DPEHPK3PXP"),
            Vec::new(),
        );

        // 1. Credentials only
        let p1 = make_probe("nonce-c1", "https://gitlab.com/users/sign_in", "gitlab.com", true, true, false);
        let a1 = prepare_agentic_autofill(&rt, "ag1", "Agent", &McpSessionBoundary::default(), "gitlab.com", AutofillIntent::Credentials, None, Some(p1)).unwrap();
        execute_approved_autofill(&rt, &a1.request_id).unwrap();
        let f1 = wait_approved_fill_for_browser("gitlab.com", 500).expect("credentials fill");
        assert_eq!(f1.username.as_deref(), Some("dev@gitlab.example"));
        assert_eq!(f1.password.as_deref(), Some("GitLabPass#99"));
        assert!(f1.totp_code.is_none());

        // 2. Totp only
        let p2 = make_probe("nonce-t2", "https://gitlab.com/users/two_factor", "gitlab.com", true, true, false);
        let a2 = prepare_agentic_autofill(&rt, "ag1", "Agent", &McpSessionBoundary::default(), "gitlab.com", AutofillIntent::Totp, None, Some(p2)).unwrap();
        execute_approved_autofill(&rt, &a2.request_id).unwrap();
        let f2 = wait_approved_fill_for_browser("gitlab.com", 500).expect("totp-only fill");
        assert!(f2.password.is_none());
        assert_eq!(f2.totp_code.as_deref().map(str::len), Some(6));

        // 3. CredentialsAndTotp via Condvar wakeup from another thread (< 500ms)
        let p3 = make_probe("nonce-ct3", "https://gitlab.com/users/sign_in", "gitlab.com", true, true, false);
        let a3 = prepare_agentic_autofill(&rt, "ag1", "Agent", &McpSessionBoundary::default(), "gitlab.com", AutofillIntent::CredentialsAndTotp, None, Some(p3)).unwrap();
        let req_id = a3.request_id.clone();
        let started = Instant::now();
        let waiter = std::thread::spawn(move || wait_approved_fill_for_browser("gitlab.com", 5_000));
        std::thread::sleep(Duration::from_millis(60));
        execute_approved_autofill(&rt, &req_id).unwrap();
        let f3 = waiter.join().unwrap().expect("condvar woken fill");
        assert!(started.elapsed() < Duration::from_millis(1_000));
        assert_eq!(f3.username.as_deref(), Some("dev@gitlab.example"));
        assert_eq!(f3.password.as_deref(), Some("GitLabPass#99"));
        assert_eq!(f3.totp_code.as_deref().map(str::len), Some(6));
    }

    #[test]
    fn rd5504_probe_pool_capacity_evicts_oldest_and_ttl_rejects_expired() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        let base = now_ms();
        // 直接向探针池注入 32 条同域探针（时间戳递增），再经正常入口录入第 33 条，
        // 应淘汰最旧一条（poolcap-0），池内其余条目不受影响。
        {
            let mut guard = store().lock().unwrap();
            for i in 0..PAGE_PROBE_POOL_MAX {
                let nonce = format!("poolcap-{i}");
                guard.page_probes.insert(
                    ("poolcap.dev".to_string(), nonce.clone()),
                    BrowserPageProbe {
                        page_nonce: nonce,
                        actual_url: "https://x.poolcap.dev/login".to_string(),
                        actual_host: "x.poolcap.dev".to_string(),
                        is_https: true,
                        is_top_frame: true,
                        is_sandboxed_null_origin: false, has_hidden_trap_fields: false,
                        captured_at_ms: base - 30_000 + (i as i64) * 100,
                    },
                );
            }
        }
        record_page_probe(BrowserPageProbe {
            page_nonce: "poolcap-new".to_string(),
            actual_url: "https://x.poolcap.dev/login".to_string(),
            actual_host: "x.poolcap.dev".to_string(),
            is_https: true,
            is_top_frame: true,
            is_sandboxed_null_origin: false, has_hidden_trap_fields: false,
            captured_at_ms: base,
        });
        {
            let guard = store().lock().unwrap();
            assert!(
                !guard
                    .page_probes
                    .contains_key(&("poolcap.dev".to_string(), "poolcap-0".to_string())),
                "容量上限应淘汰最旧探针 poolcap-0"
            );
            assert!(
                guard
                    .page_probes
                    .contains_key(&("poolcap.dev".to_string(), "poolcap-new".to_string())),
                "新探针应已入池"
            );
            assert!(
                guard
                    .page_probes
                    .contains_key(&("poolcap.dev".to_string(), "poolcap-31".to_string())),
                "非最旧探针应保留"
            );
        }

        // TTL：过期探针经 prepare(None) 应被拒绝（ReplayOrExpiredNonce），
        // 同域新鲜探针应可正常消费。使用独占 eTLD+1 避免与其他并行测试的全局池串扰。
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();
        seed_account(
            &rt,
            "TTL Probe",
            "https://login.ttlprobe.dev/signin",
            "ttl@ttlprobe.dev",
            "TtlPass#77",
            None,
            Vec::new(),
        );
        record_page_probe(BrowserPageProbe {
            page_nonce: "poolttl-expired".to_string(),
            actual_url: "https://login.ttlprobe.dev/signin".to_string(),
            actual_host: "login.ttlprobe.dev".to_string(),
            is_https: true,
            is_top_frame: true,
            is_sandboxed_null_origin: false, has_hidden_trap_fields: false,
            captured_at_ms: now_ms() - PAGE_PROBE_TTL_MS - 1_000,
        });
        let err = prepare_agentic_autofill(
            &rt,
            "ag1",
            "Agent",
            &McpSessionBoundary::default(),
            "login.ttlprobe.dev",
            AutofillIntent::Credentials,
            None,
            None,
        )
        .expect_err("过期探针必须被拒绝");
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert_eq!(
            err.message,
            AutofillBlockReason::ReplayOrExpiredNonce.user_message()
        );

        record_page_probe(make_probe(
            "poolttl-fresh",
            "https://login.ttlprobe.dev/signin",
            "login.ttlprobe.dev",
            true,
            true,
            false,
        ));
        let approval = prepare_agentic_autofill(
            &rt,
            "ag1",
            "Agent",
            &McpSessionBoundary::default(),
            "login.ttlprobe.dev",
            AutofillIntent::Credentials,
            None,
            None,
        )
        .expect("新鲜同域探针应被消费并放行");
        assert_eq!(approval.matched_account_label, "ttl@ttlprobe.dev");
        assert!(!approval.requires_reauth);
    }

    #[test]
    fn rd5504_dual_tab_long_poll_per_domain_no_cross_delivery() {
        // 标签页 A（alpha-site.com）与 B（beta-site.org）并发长轮询：
        // 顺序批准 B 再批准 A，断言各自仅拿到本域载荷（零错配、零丢包）。
        let waiter_a =
            std::thread::spawn(|| wait_approved_fill_for_browser("alpha-site.com", 5_000));
        let waiter_b =
            std::thread::spawn(|| wait_approved_fill_for_browser("beta-site.org", 5_000));
        std::thread::sleep(Duration::from_millis(150));

        let push = |request_id: &str, nonce: &str, domain: &str, user: &str, pass: &str| {
            if let Ok(mut guard) = store().lock() {
                guard.approved_fills.push_back(PendingBrowserFill {
                    request_id: request_id.to_string(),
                    page_nonce: nonce.to_string(),
                    domain: domain.to_string(),
                    username: Some(user.to_string()),
                    password: Some(pass.to_string()),
                    totp_code: None,
                });
            }
            signal_autofill_change();
        };
        // 先批准 B（别域），再批准 A：A 的 waiter 被唤醒后不得误取 B 的载荷。
        push("rd5504-req-b", "rd5504-nonce-b", "auth.beta-site.org", "b-user", "B-pass-1");
        std::thread::sleep(Duration::from_millis(80));
        push("rd5504-req-a", "rd5504-nonce-a", "login.alpha-site.com", "a-user", "A-pass-1");

        let fill_b = waiter_b.join().unwrap().expect("B 应拿到本域载荷");
        let fill_a = waiter_a.join().unwrap().expect("A 应拿到本域载荷");
        assert_eq!(fill_b.domain, "auth.beta-site.org");
        assert_eq!(fill_b.username.as_deref(), Some("b-user"));
        assert_eq!(fill_b.password.as_deref(), Some("B-pass-1"));
        assert_eq!(fill_a.domain, "login.alpha-site.com");
        assert_eq!(fill_a.username.as_deref(), Some("a-user"));
        assert_eq!(fill_a.password.as_deref(), Some("A-pass-1"));
        assert!(
            take_approved_fill_for_browser("alpha-site.com").is_none(),
            "A 的载荷被取出后不应残留错配载荷"
        );
        assert!(
            take_approved_fill_for_browser("beta-site.org").is_none(),
            "B 的载荷被取出后不应残留错配载荷"
        );
    }

    #[test]
    fn rd5504_high_risk_policy_and_service_domain_matrix() {
        let _ = set_masking_mode_inner(V6MaskingMode::Balanced);
        let dir = temp_vault_dir();
        let keys = VaultKeys::load_or_create_dev(&dir.0).unwrap();
        let rt = VaultRuntime::open_dev(&dir.0, keys).unwrap();

        let platform_acct =
            |service_type: &str| -> EntityAttributes {
                serde_json::from_value(serde_json::json!({
                    "kind": "platform_account",
                    "platform_name": "Matrix",
                    "service_type": service_type,
                    "login_url": "https://login.example.org",
                    "handle": "matrix-user"
                }))
                .unwrap()
            };
        let social = platform_acct("social_custom");
        let finance_type = platform_acct("finance_payments");
        let ai_type = platform_acct("ai_compute");
        let cloud_acct: EntityAttributes = serde_json::from_value(serde_json::json!({
            "kind": "cloud_account",
            "console_url": "https://console.example.org"
        }))
        .unwrap();

        let results: Vec<(&str, bool)> = rt
            .with_session(|session| {
                let cases: Vec<(&str, Option<&str>, &EntityAttributes, &str, bool)> = vec![
                    ("chase-fallback", None, &social, "chase.com", true),
                    ("openai-policy", None, &social, "openai.com", true),
                    ("aws-policy-etld1", None, &social, "amazon.com", true),
                    ("notes-ordinary", None, &social, "example.org", false),
                    ("sd-finance", Some("finance"), &social, "example.org", true),
                    ("sd-cloud", Some("Cloud"), &social, "example.org", true),
                    ("sd-infra", Some("infrastructure"), &social, "example.org", true),
                    ("sd-devops", Some("dev_ops"), &social, "example.org", true),
                    ("sd-media", Some("media"), &social, "example.org", false),
                    ("type-finance", None, &finance_type, "example.org", true),
                    ("type-ai", None, &ai_type, "example.org", true),
                    ("type-cloud-account", None, &cloud_acct, "example.org", true),
                ];
                Ok(cases
                    .iter()
                    .map(|(name, sd, attrs, etld1, _)| {
                        (
                            *name,
                            is_high_risk_entity_or_domain(&session.db, *sd, attrs, etld1),
                        )
                    })
                    .collect::<Vec<_>>()
                    .into_iter()
                    .zip(cases.iter().map(|c| c.4))
                    .map(|((name, got), expected)| {
                        assert_eq!(got, expected, "high-risk case {name}");
                        (name, got)
                    })
                    .collect())
            })
            .unwrap();
        assert_eq!(results.len(), 12);
        assert!(results.iter().filter(|(_, high)| *high).count() >= 10);

        // 端到端 prepare：chase.com（无 service_domain、social_custom）与 openai.com
        // （平台政策）应 requires_reauth=true；普通 notes.example.org 应为 false。
        seed_account(
            &rt,
            "Chase",
            "https://www.chase.com/signin",
            "chase-user",
            "ChasePass#11",
            Some("JBSWY3DPEHPK3PXP"),
            Vec::new(),
        );
        seed_account(
            &rt,
            "OpenAI Matrix",
            "https://platform.openai.com/login",
            "oai-user",
            "OaiPass#11",
            Some("JBSWY3DPEHPK3PXP"),
            Vec::new(),
        );
        seed_account(
            &rt,
            "Notes",
            "https://notes.example.org/login",
            "notes-user",
            "NotesPass#11",
            Some("JBSWY3DPEHPK3PXP"),
            Vec::new(),
        );

        let chase_probe = make_probe(
            "rd5504-chase-1",
            "https://www.chase.com/signin",
            "www.chase.com",
            true,
            true,
            false,
        );
        let chase_approval = prepare_agentic_autofill(
            &rt,
            "ag1",
            "Agent",
            &McpSessionBoundary::default(),
            "www.chase.com",
            AutofillIntent::CredentialsAndTotp,
            None,
            Some(chase_probe),
        )
        .unwrap();
        assert!(chase_approval.requires_reauth, "chase.com 应强制二次核验");

        let oai_probe = make_probe(
            "rd5504-openai-1",
            "https://platform.openai.com/login",
            "platform.openai.com",
            true,
            true,
            false,
        );
        let oai_approval = prepare_agentic_autofill(
            &rt,
            "ag1",
            "Agent",
            &McpSessionBoundary::default(),
            "platform.openai.com",
            AutofillIntent::CredentialsAndTotp,
            None,
            Some(oai_probe),
        )
        .unwrap();
        assert!(oai_approval.requires_reauth, "openai.com（平台政策）应强制二次核验");

        let notes_probe = make_probe(
            "rd5504-notes-1",
            "https://notes.example.org/login",
            "notes.example.org",
            true,
            true,
            false,
        );
        let notes_approval = prepare_agentic_autofill(
            &rt,
            "ag1",
            "Agent",
            &McpSessionBoundary::default(),
            "notes.example.org",
            AutofillIntent::CredentialsAndTotp,
            None,
            Some(notes_probe),
        )
        .unwrap();
        assert!(!notes_approval.requires_reauth, "普通域不应强制二次核验");
    }
}