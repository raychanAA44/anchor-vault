//! Phase 2B · `⌘V` 全局粘贴编译器。
//!
//! 红线：
//! * 编译阶段只识别格式与 TTL，**绝不写入 `ColdStore`**；原始粘贴文本只进入
//!   `VaultRuntime` 的 120 秒内存瞬态槽（绑定 `session_epoch`、单次消费、锁屏清零）。
//! * 所有错误 / Debug / 摘要均不得回显粘贴原文或密钥值。
//! * 提交阶段才把原始字节封入加密冷块，并按目标实体类型写 `SecretRef` /
//!   `ColdBlobRef`；未知格式不产生任何提案或实体。

use std::collections::BTreeSet;

use crate::core::entities::{
    BrowserContainerAttributes, CloudAccountAttributes, ColdBlobRef,
    CookieTtlSummary as EntityCookieTtlSummary, ContainerKind, ContainerStatus, EmailAttributes,
    EntityAttributes, EntityType, SecretKind, SecretRef, ServiceType, SshKeyAttributes,
};
use crate::core::ssh_workshop;
use crate::core::staging;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::{repo, SqlCipherDb};
use crate::ipc::{
    CommitPasteSlotRequest, CommitPasteSlotResponse, CompilePasteRequest, CompilePasteResponse,
    CookieTtlSummary, MutationDomain, MutationReceipt, PasteExtractedField, PasteFormatKind,
    PastePrefillHint, StagingAction, StagingEntityItem, StagingPayload, StagingSource,
};
use crate::ipc::IpcError;
use crate::runtime::PasteTransientSlot;
use zeroize::Zeroizing;

pub const MAX_PASTE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
struct Analysis {
    format: PasteFormatKind,
    confidence: u8,
    summary: String,
    fields: Vec<PasteExtractedField>,
    cookie_ttl: Option<CookieTtlSummary>,
    suggested_entity_type: Option<EntityType>,
    suggested_display_name: Option<String>,
    secret_kind: SecretKind,
    email: Option<String>,
    prefill: Option<PastePrefillHint>,
}

pub fn current_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

pub fn format_key(format: PasteFormatKind) -> &'static str {
    match format {
        PasteFormatKind::MailOnboarding => "mail_onboarding",
        PasteFormatKind::VpsSsh => "vps_ssh",
        PasteFormatKind::EnvSecrets => "env_secrets",
        PasteFormatKind::JsonCredentials => "json_credentials",
        PasteFormatKind::PlaywrightStorageState => "playwright_storage_state",
        PasteFormatKind::Unknown => "unknown",
    }
}

pub fn parse_format_key(raw: &str) -> Option<PasteFormatKind> {
    Some(match raw.trim() {
        "mail_onboarding" => PasteFormatKind::MailOnboarding,
        "vps_ssh" => PasteFormatKind::VpsSsh,
        "env_secrets" => PasteFormatKind::EnvSecrets,
        "json_credentials" => PasteFormatKind::JsonCredentials,
        "playwright_storage_state" => PasteFormatKind::PlaywrightStorageState,
        "unknown" => PasteFormatKind::Unknown,
        _ => return None,
    })
}

fn mask(_value: &str) -> String {
    "••••••".to_string()
}

fn field(key: &str, label: &str, value: &str, sensitive: bool) -> PasteExtractedField {
    PasteExtractedField {
        key: key.to_string(),
        label: label.to_string(),
        masked_value: if sensitive { mask(value) } else { value.to_string() },
        sensitive,
    }
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "secret",
        "api_key",
        "apikey",
        "token",
        "password",
        "passwd",
        "private_key",
        "client_secret",
        "access_key",
        "credential",
        "authorization",
    ]
    .iter()
    .any(|token| lower.contains(token))
}

fn value_is_placeholder(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("${")
        || lower.starts_with('<')
        || lower.starts_with("your_")
        || lower.starts_with("your-")
        || lower == "changeme"
        || lower == "change_me"
        || lower == "example"
        || lower == "placeholder"
        || lower.starts_with("xxxx")
        || lower.starts_with("****")
        || trimmed.starts_with("••")
}

fn parse_env_entries(text: &str) -> Vec<(String, String)> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_start_matches("export ").trim();
        if key.is_empty() || key.chars().count() > 128 {
            continue;
        }
        entries.push((
            key.to_string(),
            value
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .to_string(),
        ));
    }
    entries
}

fn collect_json_keys(value: &serde_json::Value, out: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, child) in map {
                if is_sensitive_key_name(key)
                    || matches!(key.as_str(), "type" | "client_email" | "project_id")
                {
                    out.insert(key.clone());
                }
                collect_json_keys(child, out);
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_json_keys(item, out);
            }
        }
        _ => {}
    }
}

fn json_looks_like_credentials(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => {
            if map
                .get("type")
                .and_then(|item| item.as_str())
                .is_some_and(|kind| kind == "service_account")
            {
                return true;
            }
            if map.contains_key("mcpServers") || map.contains_key("private_key") {
                return true;
            }
            map.iter().any(|(key, child)| {
                is_sensitive_key_name(key)
                    || matches!(
                        child,
                        serde_json::Value::Object(_) | serde_json::Value::Array(_)
                    ) && json_looks_like_credentials(child)
            })
        }
        serde_json::Value::Array(items) => items.iter().any(json_looks_like_credentials),
        _ => false,
    }
}

fn analyze_storage_state(value: &serde_json::Value, now: i64) -> Option<CookieTtlSummary> {
    let cookies = value.get("cookies")?.as_array()?;
    let mut summary = CookieTtlSummary {
        total_cookies: cookies.len() as u32,
        valid_persistent_count: 0,
        session_only_count: 0,
        expired_count: 0,
        expiring_soon_count: 0,
        soonest_expires_at_secs: None,
        domains: Vec::new(),
    };
    let mut domains = BTreeSet::new();
    for cookie in cookies {
        let expires = cookie
            .get("expires")
            .and_then(|item| item.as_f64().or_else(|| item.as_i64().map(|v| v as f64)));
        let soon_cutoff = now.saturating_add(7 * 86_400) as f64;
        match expires {
            // Playwright 会话 Cookie 约定：-1（以及 <= 0）严格归入 session-only。
            Some(value) if value <= 0.0 => summary.session_only_count += 1,
            Some(value) if value <= now as f64 => summary.expired_count += 1,
            Some(value) => {
                summary.valid_persistent_count += 1;
                if value <= soon_cutoff {
                    summary.expiring_soon_count += 1;
                }
                let expires_at = value.floor() as i64;
                summary.soonest_expires_at_secs = Some(
                    summary
                        .soonest_expires_at_secs
                        .map_or(expires_at, |current| current.min(expires_at)),
                );
            }
            None => summary.session_only_count += 1,
        }
        if let Some(domain) = cookie
            .get("domain")
            .and_then(|item| item.as_str())
            .map(str::trim)
            .filter(|domain| !domain.is_empty())
        {
            domains.insert(domain.to_string());
        }
    }
    summary.domains = domains.into_iter().collect();
    Some(summary)
}

fn analyze_storage_state_paste(value: &serde_json::Value, now: i64) -> Analysis {
    let cookie_ttl = analyze_storage_state(value, now);
    let total = cookie_ttl.as_ref().map(|item| item.total_cookies).unwrap_or(0);
    let origins = value
        .get("origins")
        .and_then(|item| item.as_array())
        .map(Vec::len)
        .unwrap_or(0);
    let mut fields = vec![
        field("cookies", "Cookies", &format!("{total}"), false),
        field("origins", "Origins", &format!("{origins}"), false),
    ];
    if let Some(ttl) = &cookie_ttl {
        fields.push(field(
            "valid_persistent_count",
            "有效持久 Cookie",
            &ttl.valid_persistent_count.to_string(),
            false,
        ));
        fields.push(field(
            "session_only_count",
            "会话 Cookie",
            &ttl.session_only_count.to_string(),
            false,
        ));
        fields.push(field(
            "expired_count",
            "已过期 Cookie",
            &ttl.expired_count.to_string(),
            false,
        ));
    }
    let display_name = cookie_ttl
        .as_ref()
        .and_then(|ttl| ttl.domains.first())
        .map(|domain| format!("Playwright · {domain}"))
        .unwrap_or_else(|| "Playwright storageState".to_string());
    let prefill = storage_state_prefill(cookie_ttl.as_ref());
    Analysis {
        format: PasteFormatKind::PlaywrightStorageState,
        confidence: 96,
        summary: format!(
            "Playwright storageState：{total} 块 Cookie，origins={origins}"
        ),
        fields,
        cookie_ttl,
        suggested_entity_type: Some(EntityType::BrowserContainer),
        suggested_display_name: Some(display_name),
        secret_kind: SecretKind::SessionState,
        email: None,
        prefill: Some(prefill),
    }
}

fn analyze_json_credentials(value: &serde_json::Value) -> Analysis {
    let mut keys = BTreeSet::new();
    collect_json_keys(value, &mut keys);
    let keys: Vec<String> = keys.into_iter().collect();
    let fields: Vec<PasteExtractedField> = keys
        .iter()
        .map(|key| field(key, key, "••••••", true))
        .collect();
    let email = value
        .get("client_email")
        .and_then(|item| item.as_str())
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_string);
    Analysis {
        format: PasteFormatKind::JsonCredentials,
        confidence: 92,
        summary: format!("JSON 凭据：{} 个敏感字段", keys.len()),
        fields,
        cookie_ttl: None,
        suggested_entity_type: Some(EntityType::CloudAccount),
        suggested_display_name: Some(
            email
                .clone()
                .unwrap_or_else(|| "JSON Credential".to_string()),
        ),
        secret_kind: SecretKind::ApiKey,
        email,
        prefill: Some(json_prefill(value)),
    }
}

fn analyze_env(text: &str) -> Option<Analysis> {
    let entries = parse_env_entries(text);
    let mut secret_keys = Vec::new();
    let mut fields = Vec::new();
    for (key, value) in &entries {
        if is_sensitive_key_name(key) && !value_is_placeholder(value) {
            secret_keys.push(key.clone());
            fields.push(field(key, key, value, true));
        }
    }
    if secret_keys.is_empty() {
        return None;
    }
    secret_keys.sort();
    secret_keys.dedup();
    Some(Analysis {
        format: PasteFormatKind::EnvSecrets,
        confidence: 90,
        summary: format!(".env 敏感变量：{}", secret_keys.join(", ")),
        fields,
        cookie_ttl: None,
        suggested_entity_type: Some(EntityType::CloudAccount),
        suggested_display_name: Some(".env Secrets".to_string()),
        secret_kind: SecretKind::ApiKey,
        email: None,
        prefill: Some(env_prefill(&entries)),
    })
}

fn looks_like_email(value: &str) -> bool {
    let value = value.trim();
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && domain.contains('.') && !domain.chars().any(char::is_whitespace)
}

fn find_email(text: &str) -> Option<String> {
    text.split(|ch: char| {
        ch.is_whitespace()
            || matches!(ch, ',' | ';' | '"' | '\'' | '<' | '>' | '(' | ')' | '[' | ']')
    })
    .map(|token| {
        token.trim_matches(|ch: char| {
            !(ch.is_ascii_alphanumeric() || matches!(ch, '@' | '.' | '_' | '-' | '+'))
        })
    })
    .find(|token| looks_like_email(token))
    .map(str::to_string)
}

fn normalize_domain(raw: &str) -> String {
    raw.trim()
        .trim_matches('.')
        .trim_start_matches("www.")
        .to_ascii_lowercase()
}

fn domain_from_email(email: &str) -> Option<String> {
    let (_, domain) = email.trim().split_once('@')?;
    let normalized = normalize_domain(domain);
    (!normalized.is_empty()).then_some(normalized)
}

fn domain_from_url(raw: &str) -> Option<String> {
    let rest = raw.trim().split("://").nth(1).unwrap_or(raw);
    let host = rest
        .split('/')
        .next()?
        .split('?')
        .next()?
        .split('@')
        .last()?
        .split(':')
        .next()?;
    let normalized = normalize_domain(host);
    (!normalized.is_empty()).then_some(normalized)
}

fn beautify_token(value: &str) -> String {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
        None => String::new(),
    }
}

fn platform_from_domain(domain: &str) -> Option<String> {
    let normalized = normalize_domain(domain);
    if normalized.is_empty() {
        return None;
    }
    let parts: Vec<&str> = normalized
        .split('.')
        .filter(|part| !part.is_empty())
        .collect();
    let main = if parts.len() >= 2 {
        parts[parts.len() - 2]
    } else {
        parts.first().copied().unwrap_or("")
    };
    (!main.is_empty()).then(|| beautify_token(main))
}

fn infer_platform_name(raw: &str) -> Option<&'static str> {
    let lower = raw.to_ascii_lowercase();
    [
        ("openai", "OpenAI"),
        ("anthropic", "Anthropic"),
        ("claude", "Anthropic"),
        ("cloudflare", "Cloudflare"),
        ("aws", "AWS"),
        ("amazon", "AWS"),
        ("google", "Google Cloud"),
        ("gcp", "Google Cloud"),
        ("azure", "Azure"),
        ("hetzner", "Hetzner"),
        ("digitalocean", "DigitalOcean"),
        ("digital_ocean", "DigitalOcean"),
        ("vultr", "Vultr"),
        ("linode", "Linode"),
        ("oracle", "Oracle Cloud"),
        ("github", "GitHub"),
        ("gitlab", "GitLab"),
    ]
    .into_iter()
    .find_map(|(needle, name)| lower.contains(needle).then_some(name))
}

fn safe_login_url(value: &str) -> Option<String> {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return None;
    }
    let authority = lower
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split('/').next())
        .unwrap_or("");
    if authority.contains('@') {
        return None;
    }
    if ["token=", "key=", "secret=", "password=", "sig="]
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return None;
    }
    Some(trimmed.to_string())
}

fn labeled_value(text: &str, labels: &[&str]) -> Option<String> {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        for label in labels {
            let needle = label.to_ascii_lowercase();
            let Some(position) = lower.find(&needle) else {
                continue;
            };
            let before_ok = position == 0
                || !line[..position]
                    .chars()
                    .next_back()
                    .is_some_and(|ch| ch.is_ascii_alphanumeric());
            let after_index = position + needle.len();
            let after_ok = line[after_index..]
                .chars()
                .next()
                .map_or(true, |ch| {
                    ch == ':' || ch == '=' || ch == '"' || ch == '\'' || ch.is_whitespace()
                });
            if !before_ok || !after_ok {
                continue;
            }
            let rest = line[after_index..].trim_start_matches(|ch: char| {
                ch == ':' || ch == '=' || ch == ' ' || ch == '\t' || ch == '"'
            });
            let value = rest
                .split(|ch: char| {
                    ch.is_whitespace() || ch == ',' || ch == ';' || ch == '"' || ch == '\''
                })
                .next()
                .unwrap_or("")
                .trim();
            if !value.is_empty() && !value_is_placeholder(value) {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn split_host_port(raw: &str) -> (String, Option<u16>) {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if !host.is_empty() && !host.contains(':') {
            if let Ok(parsed) = port.parse::<u16>() {
                return (host.to_string(), Some(parsed));
            }
        }
    }
    (trimmed.to_string(), None)
}

fn mail_prefill(text: &str, email: &str) -> PastePrefillHint {
    let mut host = labeled_value(
        text,
        &["imap host", "imap_host", "smtp host", "smtp_host", "host", "server"],
    );
    let mut port = labeled_value(
        text,
        &["imap port", "imap_port", "smtp port", "smtp_port", "port"],
    )
    .and_then(|value| value.parse::<u16>().ok());
    if let Some(raw_host) = host.take() {
        let (normalized_host, embedded_port) = split_host_port(&raw_host);
        host = Some(normalized_host);
        if port.is_none() {
            port = embedded_port;
        }
    }
    let domain = domain_from_email(email);
    let platform_name = host
        .as_deref()
        .and_then(infer_platform_name)
        .map(str::to_string)
        .or_else(|| domain.as_deref().and_then(platform_from_domain));
    let username = labeled_value(text, &["username", "user", "login", "account"])
        .or_else(|| email.split_once('@').map(|(local, _)| local.to_string()));
    PastePrefillHint {
        platform_name,
        account_identifier: None,
        email_address: Some(email.to_string()),
        host,
        port,
        username,
        otp_hint: None,
        service_type: Some(ServiceType::Subscriptions),
        login_url: None,
        domain,
    }
}

fn vps_prefill(
    host: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    text: &str,
) -> PastePrefillHint {
    let account_identifier = match (&user, &host) {
        (Some(user), Some(host)) => Some(format!("{user}@{host}")),
        (None, Some(host)) => Some(host.clone()),
        _ => None,
    };
    let platform_name = infer_platform_name(text)
        .map(str::to_string)
        .or_else(|| {
            host.as_deref()
                .and_then(infer_platform_name)
                .map(str::to_string)
        })
        .or_else(|| host.is_some().then(|| "VPS".to_string()));
    PastePrefillHint {
        platform_name,
        account_identifier,
        email_address: None,
        host: host.clone(),
        port: host.as_ref().and(port.or(Some(22))),
        username: user,
        otp_hint: None,
        service_type: Some(ServiceType::CloudServers),
        login_url: None,
        domain: None,
    }
}

fn json_prefill(value: &serde_json::Value) -> PastePrefillHint {
    let email_address = value
        .get("client_email")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|email| !email.is_empty())
        .map(str::to_string);
    let account_identifier = value
        .get("project_id")
        .and_then(serde_json::Value::as_str)
        .or_else(|| value.get("client_id").and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|identifier| !identifier.is_empty())
        .map(str::to_string);
    let type_hint = value
        .get("type")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    let domain = email_address
        .as_deref()
        .and_then(domain_from_email)
        .or_else(|| {
            value
                .get("auth_uri")
                .and_then(serde_json::Value::as_str)
                .and_then(domain_from_url)
        })
        .or_else(|| {
            value
                .get("token_uri")
                .and_then(serde_json::Value::as_str)
                .and_then(domain_from_url)
        });
    let platform_name = if type_hint.eq_ignore_ascii_case("service_account") {
        Some("Google Cloud".to_string())
    } else {
        infer_platform_name(type_hint)
            .or_else(|| domain.as_deref().and_then(infer_platform_name))
            .map(str::to_string)
            .or_else(|| domain.as_deref().and_then(platform_from_domain))
    };
    PastePrefillHint {
        platform_name,
        account_identifier,
        email_address,
        host: None,
        port: None,
        username: None,
        otp_hint: None,
        service_type: Some(ServiceType::CloudServers),
        login_url: None,
        domain,
    }
}

fn storage_state_prefill(ttl: Option<&CookieTtlSummary>) -> PastePrefillHint {
    let domain = ttl.and_then(|ttl| {
        ttl.domains
            .iter()
            .map(|domain| normalize_domain(domain))
            .find(|domain| !domain.is_empty())
    });
    PastePrefillHint {
        platform_name: domain.as_deref().and_then(platform_from_domain),
        account_identifier: None,
        email_address: None,
        host: None,
        port: None,
        username: None,
        otp_hint: None,
        service_type: Some(ServiceType::SocialCustom),
        login_url: domain.as_ref().map(|domain| format!("https://{domain}")),
        domain,
    }
}

fn env_prefill(entries: &[(String, String)]) -> PastePrefillHint {
    let mut hint = PastePrefillHint::default();
    let mut inferred_platform = None;
    let mut ai_like = false;
    for (key, value) in entries {
        let upper = key.to_ascii_uppercase();
        if let Some(name) = infer_platform_name(&upper) {
            inferred_platform.get_or_insert_with(|| name.to_string());
            ai_like = true;
        }
        if is_sensitive_key_name(key) {
            continue;
        }
        let trimmed = value.trim();
        if trimmed.is_empty() || value_is_placeholder(trimmed) {
            continue;
        }
        if matches!(
            upper.as_str(),
            "APP_NAME" | "APP" | "SERVICE" | "SERVICE_NAME" | "PLATFORM" | "PLATFORM_NAME"
        ) {
            hint.platform_name.get_or_insert_with(|| trimmed.to_string());
        } else if upper == "HOST" || upper.ends_with("_HOST") {
            hint.host.get_or_insert_with(|| trimmed.to_string());
        } else if upper == "DOMAIN" || upper.ends_with("_DOMAIN") {
            hint.domain.get_or_insert_with(|| normalize_domain(trimmed));
        } else if matches!(
            upper.as_str(),
            "URL" | "LOGIN_URL" | "APP_URL" | "BASE_URL" | "WEBSITE" | "SITE_URL" | "HOMEPAGE"
        ) {
            if hint.login_url.is_none() {
                if let Some(url) = safe_login_url(trimmed) {
                    hint.login_url = Some(url);
                }
            }
        } else if matches!(upper.as_str(), "USER" | "USERNAME" | "LOGIN" | "LOGIN_NAME")
            || upper.ends_with("_USER")
            || upper.ends_with("_USERNAME")
        {
            hint.username.get_or_insert_with(|| trimmed.to_string());
        } else if matches!(upper.as_str(), "EMAIL" | "EMAIL_ADDRESS" | "MAIL")
            || upper.ends_with("_EMAIL")
        {
            if looks_like_email(trimmed) {
                hint.email_address.get_or_insert_with(|| trimmed.to_string());
            }
        } else if matches!(upper.as_str(), "PROJECT_ID" | "ACCOUNT_ID") {
            hint.account_identifier
                .get_or_insert_with(|| trimmed.to_string());
        }
    }
    if hint.platform_name.is_none() {
        hint.platform_name = inferred_platform;
    }
    if hint.domain.is_none() {
        hint.domain = hint
            .email_address
            .as_deref()
            .and_then(domain_from_email);
    }
    hint.service_type = Some(if ai_like {
        ServiceType::AiCompute
    } else {
        ServiceType::CloudServers
    });
    hint
}

/// 无密 Cookie TTL 摘要：仅保留计数与最早到期毫秒，不落域名/名称/值。
pub fn entity_cookie_ttl_summary(summary: &CookieTtlSummary) -> EntityCookieTtlSummary {
    EntityCookieTtlSummary {
        domain_count: summary.domains.len() as u32,
        cookie_count: summary.total_cookies,
        expired_count: summary.expired_count,
        expiring_soon_count: summary.expiring_soon_count,
        session_only_count: summary.session_only_count,
        earliest_expires_at: summary
            .soonest_expires_at_secs
            .map(|seconds| seconds.saturating_mul(1000)),
    }
}

fn analyze_mail_onboarding(text: &str) -> Option<Analysis> {
    let lower = text.to_ascii_lowercase();
    let has_mail_protocol = lower.contains("imap")
        || lower.contains("smtp")
        || lower.contains("pop3")
        || lower.contains("auth code")
        || lower.contains("授权码");
    let email = find_email(text);
    if !has_mail_protocol || email.is_none() {
        return None;
    }
    let email = email.unwrap();
    let mut fields = vec![field("email", "邮箱", &email, false)];
    for (label, markers) in [
        ("IMAP Host", ["imap", "imap_host"]),
        ("SMTP Host", ["smtp", "smtp_host"]),
    ] {
        if markers.iter().any(|marker| lower.contains(marker)) {
            fields.push(field(
                &label.to_ascii_lowercase().replace(' ', "_"),
                label,
                "••••••",
                true,
            ));
        }
    }
    if lower.contains("password") || lower.contains("passwd") || lower.contains("授权码") {
        fields.push(field("password", "密码 / 授权码", "••••••", true));
    }
    let prefill = mail_prefill(text, &email);
    Some(Analysis {
        format: PasteFormatKind::MailOnboarding,
        confidence: 86,
        summary: format!("邮箱接入信息：{email}"),
        fields,
        cookie_ttl: None,
        suggested_entity_type: Some(EntityType::Email),
        suggested_display_name: Some(email.clone()),
        secret_kind: SecretKind::Password,
        email: Some(email),
        prefill: Some(prefill),
    })
}

fn analyze_ssh(text: &str) -> Option<Analysis> {
    let lower = text.to_ascii_lowercase();
    let pure_key = lower.contains("-----begin openssh private key-----")
        || lower.contains("-----begin rsa private key-----")
        || lower.contains("-----begin private key-----");
    let ssh_command = lower
        .lines()
        .find(|line| line.trim_start().starts_with("ssh ") || line.contains(" ssh "));
    let has_conn_fields = lower.contains("host:")
        || lower.contains("hostname:")
        || lower.contains("server:")
        || lower.contains("ssh_user")
        || lower.contains("\"host\"");
    if !pure_key && ssh_command.is_none() && !(has_conn_fields && lower.contains("ssh")) {
        return None;
    }

    let mut host = None;
    let mut user = None;
    let mut port = None;
    if let Some(line) = ssh_command {
        let mut tokens = line.split_whitespace();
        // 跳过命令前缀，只从真正的 `ssh` 可执行名之后解析连接参数。
        for token in tokens.by_ref() {
            if token == "ssh" {
                break;
            }
        }
        while let Some(token) = tokens.next() {
            match token {
                "-p" | "-P" => {
                    port = tokens.next().and_then(|value| value.parse::<u16>().ok());
                }
                "-i" => {
                    let _ = tokens.next();
                }
                value if value.starts_with('-') => {}
                value if value.contains('@') => {
                    let (left, right) = value.split_once('@').unwrap_or(("", value));
                    if !right.is_empty() {
                        user = Some(left.to_string());
                        host = Some(right.to_string());
                    }
                }
                value if host.is_none() && !value.is_empty() => {
                    host = Some(value.to_string());
                }
                _ => {}
            }
        }
    }
    if host.is_none() {
        for line in text.lines() {
            let line = line.trim();
            let lower_line = line.to_ascii_lowercase();
            if let Some(value) = lower_line
                .strip_prefix("host:")
                .or_else(|| lower_line.strip_prefix("hostname:"))
                .or_else(|| lower_line.strip_prefix("server:"))
            {
                host = Some(line[line.len() - value.len()..].trim().to_string());
            } else if let Some(value) = lower_line.strip_prefix("user:") {
                user = Some(line[line.len() - value.len()..].trim().to_string());
            } else if let Some(value) = lower_line.strip_prefix("port:") {
                port = value.trim().parse::<u16>().ok();
            }
        }
    }

    let mut fields = Vec::new();
    if let Some(host) = &host {
        fields.push(field("host", "Host", host, false));
    }
    if let Some(user) = &user {
        fields.push(field("user", "User", user, false));
    }
    if let Some(port) = port {
        fields.push(field("port", "Port", &port.to_string(), false));
    }
    fields.push(field("auth", "认证材料", "••••••", true));
    let prefill = vps_prefill(host.clone(), user.clone(), port, text);

    Some(Analysis {
        format: PasteFormatKind::VpsSsh,
        confidence: if ssh_command.is_some() { 88 } else { 78 },
        summary: match &host {
            Some(host) => format!("VPS SSH：{host}"),
            None => "VPS SSH 连接材料".to_string(),
        },
        fields,
        cookie_ttl: None,
        suggested_entity_type: Some(if pure_key {
            EntityType::SshKey
        } else {
            EntityType::CloudAccount
        }),
        suggested_display_name: Some(host.clone().unwrap_or_else(|| "VPS SSH".to_string())),
        secret_kind: if pure_key {
            SecretKind::PrivateKey
        } else {
            SecretKind::Password
        },
        email: None,
        prefill: Some(prefill),
    })
}

fn analyze_text(text: &str, now: i64) -> Analysis {
    let trimmed = text.trim();
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if value
            .get("cookies")
            .is_some_and(serde_json::Value::is_array)
        {
            return analyze_storage_state_paste(&value, now);
        }
        if json_looks_like_credentials(&value) {
            return analyze_json_credentials(&value);
        }
    }
    if let Some(analysis) = analyze_env(trimmed) {
        return analysis;
    }
    if let Some(analysis) = analyze_mail_onboarding(trimmed) {
        return analysis;
    }
    if let Some(analysis) = analyze_ssh(trimmed) {
        return analysis;
    }
    Analysis {
        format: PasteFormatKind::Unknown,
        confidence: 0,
        summary: "未识别的粘贴格式；未写入冷块、未生成提案".to_string(),
        fields: Vec::new(),
        cookie_ttl: None,
        suggested_entity_type: None,
        suggested_display_name: None,
        secret_kind: SecretKind::ApiKey,
        email: None,
        prefill: None,
    }
}

/// 编译 `⌘V` 文本：只做识别与掩码，绝不触达磁盘。
pub fn compile_text(raw: &str, now_secs: Option<i64>) -> Result<AnalysisOutcome, IpcError> {
    if raw.len() > MAX_PASTE_BYTES {
        return Err(IpcError::invalid_argument(format!(
            "粘贴内容不得超过 {} 字节",
            MAX_PASTE_BYTES
        )));
    }
    if raw.trim().is_empty() {
        return Err(IpcError::invalid_argument("粘贴内容为空"));
    }
    let analysis = analyze_text(raw, now_secs.unwrap_or_else(current_unix_secs));
    Ok(AnalysisOutcome(analysis))
}

/// 对命令层暴露的编译结果（不包含原文）。
pub struct AnalysisOutcome(Analysis);

impl AnalysisOutcome {
    pub fn to_response(&self, session_epoch: u64, slot_id: Option<String>, slot_expires_at: Option<i64>) -> CompilePasteResponse {
        CompilePasteResponse {
            session_epoch,
            format: self.0.format,
            confidence: self.0.confidence,
            summary: self.0.summary.clone(),
            slot_id,
            slot_expires_at,
            fields: self.0.fields.clone(),
            cookie_ttl: self.0.cookie_ttl.clone(),
            suggested_entity_type: self.0.suggested_entity_type.clone(),
            suggested_display_name: self.0.suggested_display_name.clone(),
            prefill: self.0.prefill.clone(),
        }
    }

    pub fn format(&self) -> PasteFormatKind {
        self.0.format
    }

    #[cfg(test)]
    pub fn secret_kind(&self) -> SecretKind {
        self.0.secret_kind.clone()
    }

    #[cfg(test)]
    pub fn suggested_entity_type(&self) -> Option<EntityType> {
        self.0.suggested_entity_type.clone()
    }
}

fn cloud_export_format(format: PasteFormatKind) -> crate::core::entities::CloudApiExportFormat {
    use crate::core::entities::CloudApiExportFormat;
    match format {
        PasteFormatKind::EnvSecrets => CloudApiExportFormat::Env,
        PasteFormatKind::JsonCredentials => CloudApiExportFormat::Json,
        _ => CloudApiExportFormat::Raw,
    }
}

fn secret_ref(kind: SecretKind, blob: &ColdBlobRef, hint: Option<String>) -> SecretRef {
    SecretRef {
        kind,
        cold_blob_id: blob.blob_id.clone(),
        hint,
    }
}

fn apply_to_entity(
    attributes: &mut EntityAttributes,
    secret: &SecretRef,
    blob: &ColdBlobRef,
    format: PasteFormatKind,
    cookie_ttl: Option<&EntityCookieTtlSummary>,
) -> Result<(), IpcError> {
    let session_secret = SecretRef {
        kind: SecretKind::SessionState,
        cold_blob_id: secret.cold_blob_id.clone(),
        hint: secret.hint.clone(),
    };
    match attributes {
        EntityAttributes::Email(email) => {
            email.session_state_ref = Some(session_secret);
            Ok(())
        }
        EntityAttributes::BrowserContainer(container) => {
            container.session_state_ref = Some(session_secret);
            if let Some(summary) = cookie_ttl {
                container.cookie_ttl_summary = Some(summary.clone());
            }
            Ok(())
        }
        EntityAttributes::PlatformAccount(platform) => {
            platform.session_state_ref = Some(session_secret);
            if let Some(summary) = cookie_ttl {
                platform.cookie_ttl_summary = Some(summary.clone());
            }
            Ok(())
        }
        EntityAttributes::SshKey(key) => {
            if secret.kind != SecretKind::PrivateKey {
                return Err(IpcError::validation_failed(
                    "SSH 密钥实体只接受私钥粘贴内容",
                ));
            }
            key.private_key_ref = Some(secret.clone());
            Ok(())
        }
        EntityAttributes::CloudAccount(cloud) => {
            cloud.api_export_ref = Some(blob.clone());
            cloud.api_export_format = Some(cloud_export_format(format));
            Ok(())
        }
        _ => Err(IpcError::invalid_argument(
            "目标实体类型不支持粘贴槽位密料写入",
        )),
    }
}

fn build_staging_attributes(
    analysis: &Analysis,
    blob: &ColdBlobRef,
    label: &str,
    raw: &[u8],
) -> Result<(EntityType, EntityAttributes), IpcError> {
    let secret = secret_ref(analysis.secret_kind.clone(), blob, Some(label.to_string()));
    match analysis.suggested_entity_type {
        Some(EntityType::BrowserContainer) => Ok((
            EntityType::BrowserContainer,
            EntityAttributes::BrowserContainer(BrowserContainerAttributes {
                label: label.to_string(),
                container_kind: Some(ContainerKind::Other),
                profile_hint: None,
                fingerprint_hash: None,
                group_id: None,
                status: Some(ContainerStatus::Active),
                session_state_ref: Some(secret),
                cookie_ttl_summary: analysis
                    .cookie_ttl
                    .as_ref()
                    .map(entity_cookie_ttl_summary),
                notes: Some("Phase 2B 粘贴编译器导入的 Playwright storageState".to_string()),
            }),
        )),
        Some(EntityType::CloudAccount) => Ok((
            EntityType::CloudAccount,
            EntityAttributes::CloudAccount(CloudAccountAttributes {
                console_url: "https://local.paste.compile".to_string(),
                account_id: None,
                tenancy_id: None,
                root_credential_ref: None,
                iam_credential_refs: Vec::new(),
                mfa_recovery_refs: Vec::new(),
                api_export_format: Some(cloud_export_format(analysis.format)),
                api_export_ref: Some(blob.clone()),
                servers: Vec::new(),
                notes: Some("Phase 2B 粘贴编译器导入的云/API 凭据导出".to_string()),
            }),
        )),
        Some(EntityType::Email) => Ok((
            EntityType::Email,
            EntityAttributes::Email(EmailAttributes {
                address: analysis
                    .email
                    .clone()
                    .unwrap_or_else(|| "unknown@local.paste".to_string()),
                provider: None,
                login_method: None,
                recovery_email: None,
                recovery_phone: None,
                totp_secret_ref: None,
                backup_codes_ref: None,
                session_state_ref: Some(SecretRef {
                    kind: SecretKind::SessionState,
                    cold_blob_id: secret.cold_blob_id,
                    hint: secret.hint,
                }),
                owner_identity_id: None,
                mail_channel: None,
                notes: Some("Phase 2B 粘贴编译器导入的邮箱接入材料".to_string()),
            }),
        )),
        Some(EntityType::SshKey) => {
            let (algorithm, public_key, fingerprint) =
                ssh_workshop::inspect_private_key(raw).map_err(|_| {
                    IpcError::validation_failed("粘贴内容不是可解析的 OpenSSH 私钥")
                })?;
            Ok((
                EntityType::SshKey,
                EntityAttributes::SshKey(SshKeyAttributes {
                    algorithm,
                    public_key,
                    fingerprint,
                    private_key_ref: Some(secret),
                    comment: None,
                    created_at: None,
                }),
            ))
        }
        _ => Err(IpcError::invalid_argument("未知粘贴格式不得生成暂存提案")),
    }
}

fn new_item_id() -> Result<String, IpcError> {
    let bytes = crate::core::crypto::random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("item_{}", crate::core::crypto::hex_encode(&bytes)))
}

/// 消费已由运行时单次取出的槽位并完成封块 / 实体更新 / 提案创建。
///
/// 兼容旧命令层调用签名；需要事务内密码 HMAC 复核时走
/// [`commit_slot_with_pwd_hmac`]。
pub fn commit_slot(
    db: &SqlCipherDb,
    cold: &ColdStore,
    slot: PasteTransientSlot,
    request: &CommitPasteSlotRequest,
) -> Result<CommitPasteSlotResponse, IpcError> {
    commit_slot_with_pwd_hmac(db, cold, slot, request, None)
}

pub fn commit_slot_with_pwd_hmac(
    db: &SqlCipherDb,
    cold: &ColdStore,
    slot: PasteTransientSlot,
    request: &CommitPasteSlotRequest,
    pwd_key: Option<&repo::PwdHmacKey>,
) -> Result<CommitPasteSlotResponse, IpcError> {
    let format = parse_format_key(&slot.format_kind).ok_or_else(|| {
        IpcError::validation_failed("粘贴槽位格式标记损坏，已拒绝提交")
    })?;
    if format == PasteFormatKind::Unknown {
        return Err(IpcError::invalid_argument(
            "未知格式的粘贴槽位不得提交",
        ));
    }
    let raw_text = std::str::from_utf8(slot.payload_bytes.as_slice())
        .map_err(|_| IpcError::validation_failed("粘贴槽位不是有效 UTF-8 文本"))?;
    let analysis = analyze_text(raw_text, current_unix_secs());
    if analysis.format != format {
        return Err(IpcError::validation_failed(
            "粘贴槽位格式与内容识别结果不一致，已拒绝提交",
        ));
    }

    let blob = cold
        .put(slot.payload_bytes.as_slice(), Some("application/octet-stream"))
        .map_err(IpcError::storage)?;
    let label = request
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
        .or_else(|| analysis.suggested_display_name.clone())
        .unwrap_or_else(|| "粘贴导入".to_string());
    let secret = secret_ref(analysis.secret_kind.clone(), &blob, Some(label.clone()));

    let entity_ttl = analysis
        .cookie_ttl
        .as_ref()
        .map(entity_cookie_ttl_summary);

    if let Some(target_entity_id) = request
        .target_entity_id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let detail = repo::get_entity(db, target_entity_id)?;
        let expected_revision = staging::entity_revision(db.conn(), target_entity_id)?;
        let mut entity = detail.entity;
        // `Email.mail_channel` 是只读投影；实体写入口禁止把它带回 attributes。
        // 清空投影不会删除真实 `mail_channels` 行，写入后回读会重新注入。
        if let EntityAttributes::Email(email) = &mut entity.attributes {
            email.mail_channel = None;
        }
        apply_to_entity(
            &mut entity.attributes,
            &secret,
            &blob,
            format,
            entity_ttl.as_ref(),
        )?;
        let display_name = request
            .display_name
            .clone()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| entity.display_name.clone());

        if request.create_staging_proposal {
            let item = StagingEntityItem {
                item_id: new_item_id()?,
                action: StagingAction::Update,
                target_entity_id: Some(target_entity_id.to_string()),
                expected_target_revision: Some(expected_revision.clone()),
                entity_type: entity.entity_type.clone(),
                display_name: Some(display_name),
                region_code: entity.region_code.clone(),
                group_ids: entity.group_ids.clone(),
                status: Some(entity.status.clone()),
                tags: entity.tags.clone(),
                attributes: Some(entity.attributes.clone()),
                field_patches: Vec::new(),
                cold_blob_refs: Vec::new(),
            };
            let proposal = staging::create_staging_proposal(
                db,
                cold,
                &crate::ipc::CreateStagingProposalRequest {
                    source: StagingSource::Parser,
                    actor: crate::core::entities::Actor::Agent,
                    target_entity_id: Some(target_entity_id.to_string()),
                    expected_target_revision: Some(expected_revision),
                    action: StagingAction::Update,
                    payload: StagingPayload {
                        entity_items: vec![item],
                        edge_items: Vec::new(),
                        note: Some("Phase 2B 粘贴槽位更新提案".to_string()),
                    },
                    diff_summary: None,
                },
            )?;
            let revision = repo::next_mutation_revision(db)?;
            return Ok(CommitPasteSlotResponse {
                proposal: Some(proposal),
                updated_entity: None,
                sealed_blob_ids: vec![blob.blob_id],
                receipt: Some(MutationReceipt {
                    revision,
                    domains: vec![MutationDomain::Staging],
                    affected_entity_ids: vec![target_entity_id.to_string()],
                    primary_entity_id: Some(target_entity_id.to_string()),
                    summary: Some("已生成待审更新提案，未直接改写主库".to_string()),
                }),
            });
        }

        let applied_cookie_ttl = match &entity.attributes {
            EntityAttributes::BrowserContainer(attrs) => attrs.cookie_ttl_summary.is_some(),
            EntityAttributes::PlatformAccount(attrs) => attrs.cookie_ttl_summary.is_some(),
            _ => false,
        };
        let upsert = crate::ipc::UpsertEntityRequest {
            id: Some(entity.id.clone()),
            display_name,
            region_code: entity.region_code,
            group_ids: entity.group_ids,
            status: Some(entity.status),
            tags: entity.tags,
            attributes: entity.attributes,
            change_source: Some(crate::core::entities::ChangeSource::ManualEdit),
            note: Some("Phase 2B 粘贴槽位提交".to_string()),
        };
        let updated = match pwd_key {
            Some(key) => repo::upsert_entity_with_pwd_hmac(db, cold, &upsert, key)?,
            None => repo::upsert_entity(db, cold, &upsert)?,
        };
        let revision = repo::next_mutation_revision(db)?;
        let mut domains = vec![
            MutationDomain::Entities,
            MutationDomain::Overview,
            MutationDomain::Graph,
            MutationDomain::Risk,
        ];
        if applied_cookie_ttl {
            domains.push(MutationDomain::CookieTtl);
        }
        return Ok(CommitPasteSlotResponse {
            proposal: None,
            updated_entity: Some(updated),
            sealed_blob_ids: vec![blob.blob_id],
            receipt: Some(MutationReceipt {
                revision,
                domains,
                affected_entity_ids: vec![target_entity_id.to_string()],
                primary_entity_id: Some(target_entity_id.to_string()),
                summary: Some("粘贴槽位已直接写入实体".to_string()),
            }),
        });
    }

    if !request.create_staging_proposal {
        return Err(IpcError::invalid_argument(
            "必须指定 target_entity_id 或 create_staging_proposal=true",
        ));
    }

    let (entity_type, attributes) = build_staging_attributes(&analysis, &blob, &label, &slot.payload_bytes)?;
    let item = StagingEntityItem {
        item_id: new_item_id()?,
        action: StagingAction::Create,
        target_entity_id: None,
        expected_target_revision: None,
        entity_type,
        display_name: Some(label),
        region_code: None,
        group_ids: request.group_id.clone().into_iter().collect(),
        status: None,
        tags: Vec::new(),
        attributes: Some(attributes),
        field_patches: Vec::new(),
        cold_blob_refs: Vec::new(),
    };
    let proposal = staging::create_staging_proposal(
        db,
        cold,
        &crate::ipc::CreateStagingProposalRequest {
            source: StagingSource::Parser,
            actor: crate::core::entities::Actor::Agent,
            target_entity_id: None,
            expected_target_revision: None,
            action: StagingAction::Create,
            payload: StagingPayload {
                entity_items: vec![item],
                edge_items: Vec::new(),
                note: Some("Phase 2B 全局粘贴编译器".to_string()),
            },
            diff_summary: None,
        },
    )?;

    let revision = repo::next_mutation_revision(db)?;
    Ok(CommitPasteSlotResponse {
        proposal: Some(proposal),
        updated_entity: None,
        sealed_blob_ids: vec![blob.blob_id],
        receipt: Some(MutationReceipt {
            revision,
            domains: vec![MutationDomain::Staging],
            affected_entity_ids: Vec::new(),
            primary_entity_id: None,
            summary: Some("已创建待审暂存提案".to_string()),
        }),
    })
}

// 供命令层复用：避免把 `CompilePasteResponse` 的构造细节散落到 commands。
pub fn compile_request(
    request: &CompilePasteRequest,
) -> Result<(AnalysisOutcome, Zeroizing<Vec<u8>>), IpcError> {
    let outcome = compile_text(
        &request.raw_text,
        request.now_secs,
    )?;
    let bytes = Zeroizing::new(request.raw_text.as_bytes().to_vec());
    Ok((outcome, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{
        PlatformAccountAttributes, PlatformAccountStatus, SshAlgorithm,
    };
    use crate::core::storage::keys::VaultKeys;
    use crate::runtime::VaultRuntime;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anchor-vault-paste-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn recognizes_all_five_formats() {
        let storage = r#"{"cookies":[{"name":"sid","value":"secret","domain":".example.com","expires":-1}],"origins":[]}"#;
        let json = r#"{"type":"service_account","project_id":"demo","private_key":"-----BEGIN PRIVATE KEY-----","client_email":"svc@example.com"}"#;
        let env = "API_KEY=real-secret-value\nTOKEN=another-real-token\n";
        let vps = "ssh -p 2222 root@203.0.113.10";
        let mail = "Email: me@example.com\nIMAP host: imap.example.com\nSMTP host: smtp.example.com\nPassword: real-pass";

        assert_eq!(
            compile_text(storage, Some(1_760_000_000)).unwrap().format(),
            PasteFormatKind::PlaywrightStorageState
        );
        assert_eq!(
            compile_text(json, None).unwrap().format(),
            PasteFormatKind::JsonCredentials
        );
        assert_eq!(
            compile_text(env, None).unwrap().format(),
            PasteFormatKind::EnvSecrets
        );
        assert_eq!(
            compile_text(vps, None).unwrap().format(),
            PasteFormatKind::VpsSsh
        );
        assert_eq!(
            compile_text(mail, None).unwrap().format(),
            PasteFormatKind::MailOnboarding
        );
        assert_eq!(
            compile_text("just some random text", None).unwrap().format(),
            PasteFormatKind::Unknown
        );
        let bare = compile_text("ssh 198.51.100.7", None).unwrap();
        assert_eq!(bare.format(), PasteFormatKind::VpsSsh);
        assert!(bare
            .to_response(1, None, None)
            .summary
            .contains("198.51.100.7"));
    }

    #[test]
    fn rejects_oversize_and_empty_without_cold_writes() {
        let dir = temp_dir("oversize");
        let cold = ColdStore::new(&dir, [9u8; 32]).unwrap();
        let oversized = "a".repeat(MAX_PASTE_BYTES + 1);
        assert!(compile_text(&oversized, None).is_err());
        assert!(compile_text("   ", None).is_err());
        assert_eq!(
            std::fs::read_dir(dir.join("cold")).unwrap().count(),
            0,
            "编译阶段必须 0 冷块写入"
        );
        let _ = std::fs::remove_dir_all(&dir);
        let _ = &cold;
    }

    #[test]
    fn storage_state_cookie_ttl_distinguishes_session_expired_and_persistent() {
        let now = 1_760_000_000i64;
        let value = serde_json::json!({
            "cookies": [
                {"domain": ".a.com", "expires": -1.0},
                {"domain": ".a.com", "expires": 0},
                {"domain": ".b.com", "expires": now as f64 - 10.0},
                {"domain": ".c.com", "expires": now as f64 + 60.0 * 60.0 * 24.0},
                {"domain": ".d.com", "expires": now as f64 + 60.0 * 60.0 * 24.0 * 7.0}
            ],
            "origins": []
        });
        let summary = analyze_storage_state(&value, now).unwrap();
        assert_eq!(summary.total_cookies, 5);
        assert_eq!(summary.session_only_count, 2);
        assert_eq!(summary.expired_count, 1);
        assert_eq!(summary.valid_persistent_count, 2);
        assert_eq!(
            summary.soonest_expires_at_secs,
            Some(now + 60 * 60 * 24)
        );
        assert_eq!(summary.domains, vec![".a.com", ".b.com", ".c.com", ".d.com"]);
    }

    #[test]
    fn compile_response_never_leaks_raw_secret_values() {
        let env = "API_KEY=real-secret-value\n";
        let outcome = compile_text(env, None).unwrap();
        let response = outcome.to_response(1, None, None);
        let serialized = serde_json::to_string(&response).unwrap();
        assert!(!serialized.contains("real-secret-value"));
        assert!(serialized.contains("••••••"));
    }

    #[test]
    fn transient_slot_expiry_epoch_and_replay_fail_closed() {
        let dir = temp_dir("slot");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now = 1_760_000_000_000i64;

        runtime
            .put_paste_slot(
                "slot_ok".to_string(),
                format_key(PasteFormatKind::EnvSecrets).to_string(),
                b"API_KEY=real".to_vec(),
                now,
            )
            .unwrap();
        assert!(runtime
            .take_paste_slot("slot_ok", now + 121_000)
            .is_err());

        runtime
            .put_paste_slot(
                "slot_replay".to_string(),
                format_key(PasteFormatKind::EnvSecrets).to_string(),
                b"API_KEY=real".to_vec(),
                now,
            )
            .unwrap();
        assert!(runtime.take_paste_slot("slot_replay", now + 1_000).is_ok());
        assert!(runtime
            .take_paste_slot("slot_replay", now + 1_000)
            .is_err());

        runtime
            .put_paste_slot(
                "slot_lock".to_string(),
                format_key(PasteFormatKind::EnvSecrets).to_string(),
                b"API_KEY=real".to_vec(),
                now,
            )
            .unwrap();
        runtime.lock();
        assert!(runtime.take_paste_slot("slot_lock", now + 1_000).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_slot_seals_blob_only_after_take_and_second_take_fails() {
        let dir = temp_dir("commit");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let now = 1_760_000_000_000i64;
        runtime
            .put_paste_slot(
                "slot_commit".to_string(),
                format_key(PasteFormatKind::EnvSecrets).to_string(),
                b"API_KEY=real".to_vec(),
                now,
            )
            .unwrap();
        let slot = runtime.take_paste_slot("slot_commit", now + 1_000).unwrap();
        let response = runtime
            .with_session(|session| {
                commit_slot(
                    &session.db,
                    &session.cold,
                    slot,
                    &CommitPasteSlotRequest {
                        slot_id: "slot_commit".to_string(),
                        target_entity_id: None,
                        group_id: None,
                        display_name: Some("env import".to_string()),
                        create_staging_proposal: true,
                    },
                )
            })
            .unwrap();
        assert_eq!(response.sealed_blob_ids.len(), 1);
        assert!(response.proposal.is_some());
        assert!(runtime
            .take_paste_slot("slot_commit", now + 1_000)
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_slot_updates_existing_email_session_state_ref() {
        let dir = temp_dir("commit-email");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let email_id = runtime
            .with_session(|session| {
                let entity = repo::upsert_entity(
                    &session.db,
                    &session.cold,
                    &crate::ipc::UpsertEntityRequest {
                        id: None,
                        display_name: "mail@example.com".to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: Vec::new(),
                        attributes: EntityAttributes::Email(EmailAttributes {
                            address: "mail@example.com".to_string(),
                            provider: None,
                            login_method: None,
                            recovery_email: None,
                            recovery_phone: None,
                            totp_secret_ref: None,
                            backup_codes_ref: None,
                            session_state_ref: None,
                            owner_identity_id: None,
                            mail_channel: None,
                            notes: None,
                        }),
                        change_source: Some(crate::core::entities::ChangeSource::ManualEdit),
                        note: None,
                    },
                )?;
                Ok(entity.id)
            })
            .unwrap();
        let now = 1_760_000_000_000i64;
        runtime
            .put_paste_slot(
                "slot_email".to_string(),
                format_key(PasteFormatKind::EnvSecrets).to_string(),
                b"API_KEY=real".to_vec(),
                now,
            )
            .unwrap();
        let slot = runtime.take_paste_slot("slot_email", now + 1_000).unwrap();
        let response = runtime
            .with_session(|session| {
                commit_slot(
                    &session.db,
                    &session.cold,
                    slot,
                    &CommitPasteSlotRequest {
                        slot_id: "slot_email".to_string(),
                        target_entity_id: Some(email_id.clone()),
                        group_id: None,
                        display_name: None,
                        create_staging_proposal: false,
                    },
                )
            })
            .unwrap();
        let updated = response.updated_entity.expect("must update existing email");
        let EntityAttributes::Email(email) = &updated.attributes else {
            panic!("entity type changed");
        };
        let pointer = email.session_state_ref.as_ref().expect("session state ref");
        let bytes = runtime
            .with_session(|session| {
                session
                    .cold
                    .get(&pointer.cold_blob_id)
                    .map_err(IpcError::storage)
            })
            .unwrap();
        assert_eq!(bytes, b"API_KEY=real");
        assert_eq!(response.sealed_blob_ids, vec![pointer.cold_blob_id.clone()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pure_openssh_key_paste_suggests_ssh_key() {
        let generated = ssh_workshop::generate_keypair(SshAlgorithm::Ed25519, None).unwrap();
        let text = String::from_utf8(generated.private_key_pem.to_vec()).unwrap();
        let outcome = compile_text(&text, None).unwrap();
        assert_eq!(outcome.format(), PasteFormatKind::VpsSsh);
        assert_eq!(outcome.suggested_entity_type(), Some(EntityType::SshKey));
        assert_eq!(outcome.secret_kind(), SecretKind::PrivateKey);
    }

    #[test]
    fn prefill_covers_all_five_formats_without_echoing_secrets() {
        let mail_text = "Email: ops@example.com\nIMAP host: imap.example.com\nIMAP port: 993\nPassword: myhostsecret";
        let mail = compile_text(mail_text, None).unwrap().to_response(1, None, None);
        let mail_prefill = mail.prefill.as_ref().expect("mail prefill");
        assert_eq!(mail_prefill.email_address.as_deref(), Some("ops@example.com"));
        assert_eq!(mail_prefill.host.as_deref(), Some("imap.example.com"));
        assert_eq!(mail_prefill.port, Some(993));
        assert_eq!(mail_prefill.domain.as_deref(), Some("example.com"));
        assert_eq!(
            mail_prefill.service_type,
            Some(ServiceType::Subscriptions)
        );
        assert!(!serde_json::to_string(&mail)
            .unwrap()
            .contains("myhostsecret"));

        let vps = compile_text("ssh -p 2222 root@203.0.113.10", None)
            .unwrap()
            .to_response(1, None, None);
        let vps_prefill = vps.prefill.as_ref().expect("vps prefill");
        assert_eq!(vps_prefill.host.as_deref(), Some("203.0.113.10"));
        assert_eq!(vps_prefill.port, Some(2222));
        assert_eq!(vps_prefill.username.as_deref(), Some("root"));
        assert_eq!(
            vps_prefill.account_identifier.as_deref(),
            Some("root@203.0.113.10")
        );
        assert_eq!(vps_prefill.service_type, Some(ServiceType::CloudServers));

        let env_text = "OPENAI_API_KEY=sk-real-secret\nLOGIN_URL=https://app.example.com/login\nUSER=ops\nDATABASE_URL=https://dbuser:dbpass@db.example.com/main\n";
        let env = compile_text(env_text, None).unwrap().to_response(1, None, None);
        let env_prefill = env.prefill.as_ref().expect("env prefill");
        assert_eq!(env_prefill.platform_name.as_deref(), Some("OpenAI"));
        assert_eq!(
            env_prefill.login_url.as_deref(),
            Some("https://app.example.com/login")
        );
        assert_eq!(env_prefill.username.as_deref(), Some("ops"));
        assert_eq!(env_prefill.service_type, Some(ServiceType::AiCompute));
        let env_json = serde_json::to_string(&env).unwrap();
        assert!(!env_json.contains("sk-real-secret"));
        assert!(!env_json.contains("dbpass"));

        let json_text = r#"{"type":"service_account","project_id":"demo-project","client_email":"svc@example.com","private_key":"-----BEGIN PRIVATE KEY-----real"}"#;
        let json = compile_text(json_text, None).unwrap().to_response(1, None, None);
        let json_prefill = json.prefill.as_ref().expect("json prefill");
        assert_eq!(json_prefill.email_address.as_deref(), Some("svc@example.com"));
        assert_eq!(
            json_prefill.account_identifier.as_deref(),
            Some("demo-project")
        );
        assert_eq!(
            json_prefill.platform_name.as_deref(),
            Some("Google Cloud")
        );
        assert_eq!(json_prefill.domain.as_deref(), Some("example.com"));
        assert_eq!(
            json_prefill.service_type,
            Some(ServiceType::CloudServers)
        );
        assert!(!serde_json::to_string(&json)
            .unwrap()
            .contains("BEGIN PRIVATE KEY"));

        let now = current_unix_secs();
        let storage_text = serde_json::json!({
            "cookies": [
                {"name": "sid", "value": "cookie-secret", "domain": ".example.com", "expires": now as f64 + 30.0 * 86400.0},
                {"name": "soon", "value": "soon-secret", "domain": ".example.com", "expires": now as f64 + 3600.0}
            ],
            "origins": []
        })
        .to_string();
        let storage = compile_text(&storage_text, None)
            .unwrap()
            .to_response(1, None, None);
        let storage_prefill = storage.prefill.as_ref().expect("storage prefill");
        assert_eq!(storage_prefill.domain.as_deref(), Some("example.com"));
        assert_eq!(
            storage_prefill.login_url.as_deref(),
            Some("https://example.com")
        );
        assert_eq!(
            storage_prefill.service_type,
            Some(ServiceType::SocialCustom)
        );
        assert!(!serde_json::to_string(&storage)
            .unwrap()
            .contains("cookie-secret"));

        assert!(compile_text("hello world", None)
            .unwrap()
            .to_response(1, None, None)
            .prefill
            .is_none());
    }

    fn playwright_slot(slot_id: &str) -> PasteTransientSlot {
        let now = current_unix_secs();
        let payload = serde_json::json!({
            "cookies": [
                {"name": "sid", "value": "cookie-secret", "domain": ".example.com", "expires": now as f64 + 30.0 * 86400.0},
                {"name": "soon", "value": "soon-secret", "domain": ".example.com", "expires": now as f64 + 3600.0}
            ],
            "origins": []
        })
        .to_string();
        PasteTransientSlot {
            slot_id: slot_id.to_string(),
            format_kind: format_key(PasteFormatKind::PlaywrightStorageState).to_string(),
            payload_bytes: Zeroizing::new(payload.into_bytes()),
            session_epoch: 1,
            created_at: 0,
            expires_at: 0,
        }
    }

    #[test]
    fn commit_slot_directly_updates_browser_container_session_and_cookie_ttl() {
        let dir = temp_dir("commit-browser-ttl");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = runtime
            .with_session(|session| {
                repo::upsert_entity(
                    &session.db,
                    &session.cold,
                    &crate::ipc::UpsertEntityRequest {
                        id: None,
                        display_name: "Chrome Import".to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: Vec::new(),
                        attributes: EntityAttributes::BrowserContainer(
                            BrowserContainerAttributes {
                                label: "Chrome Import".to_string(),
                                container_kind: Some(ContainerKind::ChromeProfile),
                                profile_hint: None,
                                fingerprint_hash: None,
                                group_id: None,
                                status: Some(ContainerStatus::Active),
                                session_state_ref: None,
                                cookie_ttl_summary: None,
                                notes: None,
                            },
                        ),
                        change_source: Some(crate::core::entities::ChangeSource::ManualEdit),
                        note: None,
                    },
                )
                .map(|entity| entity.id)
                .map_err(IpcError::from)
            })
            .unwrap();
        let response = runtime
            .with_session(|session| {
                commit_slot(
                    &session.db,
                    &session.cold,
                    playwright_slot("slot_browser_ttl"),
                    &CommitPasteSlotRequest {
                        slot_id: "slot_browser_ttl".to_string(),
                        target_entity_id: Some(entity_id.clone()),
                        group_id: None,
                        display_name: None,
                        create_staging_proposal: false,
                    },
                )
            })
            .unwrap();
        let updated = response.updated_entity.expect("direct update entity");
        let EntityAttributes::BrowserContainer(browser) = &updated.attributes else {
            panic!("entity type changed");
        };
        assert!(browser.session_state_ref.is_some());
        let summary = browser
            .cookie_ttl_summary
            .as_ref()
            .expect("cookie ttl summary");
        assert_eq!(summary.cookie_count, 2);
        assert_eq!(summary.domain_count, 1);
        assert_eq!(summary.expiring_soon_count, 1);
        assert!(summary.earliest_expires_at.is_some());
        let receipt = response.receipt.expect("mutation receipt");
        assert!(receipt.revision >= 1);
        assert!(receipt.domains.contains(&MutationDomain::Entities));
        assert!(receipt.domains.contains(&MutationDomain::Overview));
        assert!(receipt.domains.contains(&MutationDomain::Graph));
        assert!(receipt.domains.contains(&MutationDomain::Risk));
        assert!(receipt.domains.contains(&MutationDomain::CookieTtl));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_slot_creates_update_proposal_with_cookie_ttl_only() {
        let dir = temp_dir("commit-platform-proposal");
        let keys = VaultKeys::load_or_create_dev(&dir).unwrap();
        let runtime = VaultRuntime::open_dev(&dir, keys).unwrap();
        let entity_id = runtime
            .with_session(|session| {
                repo::upsert_entity(
                    &session.db,
                    &session.cold,
                    &crate::ipc::UpsertEntityRequest {
                        id: None,
                        display_name: "Acme Portal".to_string(),
                        region_code: None,
                        group_ids: Vec::new(),
                        status: None,
                        tags: Vec::new(),
                        attributes: EntityAttributes::PlatformAccount(
                            PlatformAccountAttributes {
                                platform_name: "Acme".to_string(),
                                service_type: ServiceType::Subscriptions,
                                login_url: None,
                                login_method: None,
                                primary_email_id: None,
                                handle: None,
                                password_ref: None,
                                password_hint: None,
                                totp_secret_ref: None,
                                backup_codes_ref: None,
                                security_questions: Vec::new(),
                                registration_identity_id: None,
                                registration_address_snapshot: None,
                                registration_postal_code: None,
                                registration_ip_snapshot_id: None,
                                registered_at: None,
                                container_id: None,
                                status: Some(PlatformAccountStatus::Active),
                                subscription: None,
                                session_state_ref: None,
                                cookie_ttl_summary: None,
                                notes: None,
                            },
                        ),
                        change_source: Some(crate::core::entities::ChangeSource::ManualEdit),
                        note: None,
                    },
                )
                .map(|entity| entity.id)
                .map_err(IpcError::from)
            })
            .unwrap();
        let response = runtime
            .with_session(|session| {
                commit_slot(
                    &session.db,
                    &session.cold,
                    playwright_slot("slot_platform_proposal"),
                    &CommitPasteSlotRequest {
                        slot_id: "slot_platform_proposal".to_string(),
                        target_entity_id: Some(entity_id.clone()),
                        group_id: None,
                        display_name: None,
                        create_staging_proposal: true,
                    },
                )
            })
            .unwrap();
        assert!(response.updated_entity.is_none());
        let proposal = response.proposal.expect("update proposal");
        assert_eq!(proposal.action, StagingAction::Update);
        assert_eq!(
            proposal.target_entity_id.as_deref(),
            Some(entity_id.as_str())
        );
        let item = proposal
            .payload
            .entity_items
            .first()
            .expect("update entity item");
        assert_eq!(item.action, StagingAction::Update);
        assert!(item.expected_target_revision.is_some());
        let Some(EntityAttributes::PlatformAccount(platform)) = &item.attributes else {
            panic!("proposal attributes must be platform account");
        };
        assert!(platform.session_state_ref.is_some());
        let summary = platform
            .cookie_ttl_summary
            .as_ref()
            .expect("proposal cookie ttl");
        assert_eq!(summary.cookie_count, 2);
        assert!(response
            .receipt
            .expect("staging receipt")
            .domains
            .contains(&MutationDomain::Staging));

        // 提案路径不得直接改写主库。
        let current = runtime
            .with_session(|session| {
                repo::get_entity(&session.db, &entity_id).map_err(IpcError::from)
            })
            .unwrap();
        let EntityAttributes::PlatformAccount(platform) = current.entity.attributes else {
            panic!("entity type changed");
        };
        assert!(platform.session_state_ref.is_none());
        assert!(platform.cookie_ttl_summary.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
