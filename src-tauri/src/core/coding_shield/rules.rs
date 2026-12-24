//! Wave R6-02B · Coding Shield 生产规则库（>= 100 条）。
//!
//! 结构：`SecretPatternRule`（密料前缀 / 键值 / 私钥块 / 带密 URI / JWT）+ `SensitivePathRule`
//! （敏感文件与凭据路径）+ `DangerousCmdRule`（环境变量与密料倾倒命令）。
//! 零外部 regex crate，全部使用确定性字节扫描与 O(n*m) 通配匹配，避免灾难性回溯。

fn shannon_entropy(s: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'+' | b'/' | b'=')
}

fn extract_token_at(line: &str, start: usize) -> &str {
    let bytes = line.as_bytes();
    let mut end = start;
    while end < bytes.len() && is_token_char(bytes[end]) {
        end += 1;
    }
    &line[start..end]
}

fn extract_value_run(line: &str, start: usize) -> &str {
    let bytes = line.as_bytes();
    let mut end = start;
    while end < bytes.len() {
        let b = bytes[end];
        if b <= b' ' || matches!(b, b'"' | b'\'' | b'`' | b')' | b'>' | b'<' | b'}' | b']') {
            break;
        }
        end += 1;
    }
    &line[start..end]
}

fn overlaps(seen: &[(usize, usize)], start: usize, end: usize) -> bool {
    seen.iter().any(|&(s, e)| start < e && end > s)
}

/// 常见测试占位符精准放行（保留历史 AWS 文档样例回归夹具命中）。
fn is_placeholder_token(token: &str, rule_id: &str) -> bool {
    let lower = token.to_ascii_lowercase();
    if lower.contains("placeholder")
        || lower.contains("your_key")
        || lower.contains("your-key")
        || lower.contains("yourkey")
        || lower.contains("changeme")
        || lower.contains("change_me")
        || lower.contains("replace_me")
        || lower.contains("redacted")
        || lower.contains("dummy")
        || lower.contains("not_a_real")
        || lower.contains("fake_key")
        || lower.contains("xxxx")
        || lower.contains('<')
        || lower.contains('>')
        || lower.contains('{')
        || lower.contains('}')
    {
        return true;
    }
    if lower.contains("example") && rule_id != "aws_access_key" && rule_id != "aws_temp_access_key" {
        return true;
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenValidator {
    Any,
    AwsKeyId,
    SendgridKey,
    AlnumMin(usize),
}

#[derive(Debug, Clone, Copy)]
pub enum SecretPattern {
    Prefix {
        prefix: &'static str,
        min_len: usize,
        validator: TokenValidator,
    },
    KeyValue {
        marker: &'static str,
        min_len: usize,
    },
    PemPrivateKey,
    PgpPrivateKey,
    UriWithPassword {
        scheme: &'static str,
    },
    Jwt,
    TelegramBotToken,
    HighEntropyMarker,
}

#[derive(Debug, Clone, Copy)]
pub struct SecretPatternRule {
    pub rule_id: &'static str,
    #[allow(dead_code)]
    pub category: &'static str,
    pub severity: &'static str,
    pub pattern: SecretPattern,
}

const fn pref(
    rule_id: &'static str,
    category: &'static str,
    severity: &'static str,
    prefix: &'static str,
    min_len: usize,
    validator: TokenValidator,
) -> SecretPatternRule {
    SecretPatternRule {
        rule_id,
        category,
        severity,
        pattern: SecretPattern::Prefix {
            prefix,
            min_len,
            validator,
        },
    }
}

const fn kv(
    rule_id: &'static str,
    category: &'static str,
    severity: &'static str,
    marker: &'static str,
    min_len: usize,
) -> SecretPatternRule {
    SecretPatternRule {
        rule_id,
        category,
        severity,
        pattern: SecretPattern::KeyValue { marker, min_len },
    }
}

const fn uri(rule_id: &'static str, severity: &'static str, scheme: &'static str) -> SecretPatternRule {
    SecretPatternRule {
        rule_id,
        category: "saas_data",
        severity,
        pattern: SecretPattern::UriWithPassword { scheme },
    }
}

const CLOUD: &str = "cloud_infra";
const AI: &str = "ai_platform";
const VCS: &str = "vcs_ci";
const SAAS: &str = "saas_data";

pub static SECRET_PATTERN_RULES: &[SecretPatternRule] = &[
    // ---------- PEM / PGP 私钥块 ----------
    SecretPatternRule {
        rule_id: "pem_private_key",
        category: SAAS,
        severity: "critical",
        pattern: SecretPattern::PemPrivateKey,
    },
    SecretPatternRule {
        rule_id: "pgp_private_key",
        category: SAAS,
        severity: "critical",
        pattern: SecretPattern::PgpPrivateKey,
    },
    // ---------- 云厂商与基础设施凭据 ----------
    pref("aws_access_key", CLOUD, "critical", "AKIA", 20, TokenValidator::AwsKeyId),
    pref("aws_temp_access_key", CLOUD, "critical", "ASIA", 20, TokenValidator::AwsKeyId),
    kv("aws_secret_access_key", CLOUD, "critical", "aws_secret_access_key=", 40),
    kv("aws_session_token", CLOUD, "critical", "aws_session_token=", 60),
    pref("gemini_api_key", CLOUD, "critical", "AIza", 24, TokenValidator::Any),
    pref("gcp_oauth_client_secret", CLOUD, "high", "GOCSPX-", 20, TokenValidator::Any),
    pref("gcp_oauth_refresh_token", CLOUD, "high", "1//", 32, TokenValidator::Any),
    kv("google_api_key_env", CLOUD, "high", "google_api_key=", 20),
    kv("azure_sas_token", CLOUD, "critical", "sharedaccesssignature ", 20),
    kv("azure_storage_account_key", CLOUD, "critical", "accountkey=", 40),
    kv("azure_client_secret", CLOUD, "high", "azure_client_secret=", 20),
    pref("alibaba_access_key_id", CLOUD, "critical", "LTAI", 16, TokenValidator::Any),
    pref("tencent_cloud_secret_id", CLOUD, "critical", "AKID", 20, TokenValidator::Any),
    kv("cloudflare_api_token", CLOUD, "critical", "cloudflare_api_token=", 20),
    kv("cloudflare_api_key", CLOUD, "high", "cloudflare_api_key=", 20),
    pref("digitalocean_pat", CLOUD, "critical", "dop_v1_", 20, TokenValidator::Any),
    pref("digitalocean_oauth_token", CLOUD, "high", "doo_v1_", 20, TokenValidator::Any),
    kv("vercel_token", CLOUD, "high", "vercel_token=", 20),
    pref("flyio_token", CLOUD, "high", "fo1_", 20, TokenValidator::Any),
    kv("heroku_api_key", CLOUD, "high", "heroku_api_key=", 20),
    pref("supabase_access_token", CLOUD, "high", "sbp_", 20, TokenValidator::Any),
    kv("supabase_service_role_key", CLOUD, "critical", "supabase_service_role_key=", 20),
    pref("neon_api_key", CLOUD, "high", "napi_", 20, TokenValidator::Any),
    kv("upstash_rest_token", CLOUD, "high", "upstash_redis_rest_token=", 20),
    pref("hashicorp_vault_token", CLOUD, "critical", "hvs.", 20, TokenValidator::Any),
    pref("terraform_cloud_token", CLOUD, "high", "atlasv1.", 20, TokenValidator::Any),
    pref("netlify_pat", CLOUD, "high", "nfp_", 20, TokenValidator::Any),
    kv("railway_token", CLOUD, "high", "railway_token=", 20),
    pref("render_api_key", CLOUD, "high", "rnd_", 20, TokenValidator::Any),
    kv("scaleway_secret_key", CLOUD, "high", "scw_secret_key=", 20),
    kv("linode_token", CLOUD, "high", "linode_token=", 20),
    kv("ngrok_authtoken", CLOUD, "high", "ngrok_authtoken=", 20),
    kv("cloudflare_r2_secret", CLOUD, "high", "r2_secret_access_key=", 20),
    // ---------- AI 与模型平台 Key ----------
    pref("anthropic_api_key", AI, "critical", "sk-ant-", 24, TokenValidator::Any),
    pref("openai_api_key", AI, "critical", "sk-proj-", 24, TokenValidator::Any),
    pref("openrouter_api_key", AI, "high", "sk-or-v1-", 24, TokenValidator::Any),
    pref("openai_legacy_key", AI, "critical", "sk-", 24, TokenValidator::Any),
    pref("huggingface_token", AI, "high", "hf_", 20, TokenValidator::Any),
    pref("replicate_token", AI, "high", "r8_", 20, TokenValidator::Any),
    pref("groq_api_key", AI, "high", "gsk_", 20, TokenValidator::Any),
    pref("xai_api_key", AI, "high", "xai-", 20, TokenValidator::Any),
    pref("perplexity_api_key", AI, "high", "pplx-", 20, TokenValidator::Any),
    pref("langsmith_api_key", AI, "high", "lsv2_pt_", 20, TokenValidator::Any),
    kv("deepseek_api_key", AI, "high", "deepseek_api_key=", 20),
    kv("cohere_api_key", AI, "high", "cohere_api_key=", 20),
    kv("mistral_api_key", AI, "high", "mistral_api_key=", 20),
    kv("together_api_key", AI, "high", "together_api_key=", 20),
    kv("fireworks_api_key", AI, "high", "fireworks_api_key=", 20),
    kv("stability_api_key", AI, "high", "stability_api_key=", 20),
    kv("elevenlabs_api_key", AI, "high", "elevenlabs_api_key=", 20),
    kv("assemblyai_api_key", AI, "high", "assemblyai_api_key=", 20),
    kv("deepgram_api_key", AI, "high", "deepgram_api_key=", 20),
    kv("pinecone_api_key", AI, "high", "pinecone_api_key=", 20),
    kv("wandb_api_key", AI, "high", "wandb_api_key=", 20),
    kv("azure_openai_api_key", AI, "high", "azure_openai_api_key=", 20),
    // ---------- 代码托管 / 包管理 / CI ----------
    pref("github_pat", VCS, "critical", "ghp_", 24, TokenValidator::Any),
    pref("github_oauth_token", VCS, "critical", "gho_", 24, TokenValidator::Any),
    pref("github_user_token", VCS, "critical", "ghu_", 24, TokenValidator::Any),
    pref("github_server_token", VCS, "critical", "ghs_", 24, TokenValidator::Any),
    pref("github_refresh_token", VCS, "critical", "ghr_", 24, TokenValidator::Any),
    pref("github_fine_grained_pat", VCS, "critical", "github_pat_", 24, TokenValidator::Any),
    pref("gitlab_pat", VCS, "critical", "glpat-", 20, TokenValidator::Any),
    pref("gitlab_deploy_token", VCS, "critical", "gldt-", 20, TokenValidator::Any),
    pref("gitlab_runner_token", VCS, "high", "glrt-", 20, TokenValidator::Any),
    pref("gitlab_trigger_token", VCS, "high", "glptt-", 20, TokenValidator::Any),
    pref("npm_access_token", VCS, "critical", "npm_", 20, TokenValidator::Any),
    pref("pypi_api_token", VCS, "critical", "pypi-", 20, TokenValidator::Any),
    pref("docker_hub_pat", VCS, "critical", "dckr_pat_", 20, TokenValidator::Any),
    kv("cargo_registry_token", VCS, "high", "cargo_registry_token=", 20),
    kv("nuget_api_key", VCS, "high", "nuget_api_key=", 20),
    kv("rubygems_api_key", VCS, "high", "rubygems_api_key=", 20),
    kv("circleci_token", VCS, "high", "circleci_token=", 20),
    pref("buildkite_agent_token", VCS, "high", "bkua_", 20, TokenValidator::Any),
    kv("bitbucket_app_password", VCS, "high", "bitbucket_app_password=", 16),
    pref("sonarcloud_token", VCS, "high", "sqp_", 20, TokenValidator::Any),
    kv("snyk_token", VCS, "high", "snyk_token=", 20),
    pref("sentry_auth_token", VCS, "high", "sntrys_", 20, TokenValidator::Any),
    kv("github_actions_runtime_token", VCS, "high", "actions_runtime_token=", 30),
    // ---------- 支付 / 通信 / 协作 / 数据库 ----------
    pref("stripe_live_secret", SAAS, "critical", "sk_live_", 20, TokenValidator::Any),
    pref("stripe_live_restricted", SAAS, "critical", "rk_live_", 20, TokenValidator::Any),
    pref("stripe_test_secret", SAAS, "high", "sk_test_", 20, TokenValidator::Any),
    pref("stripe_webhook_secret", SAAS, "critical", "whsec_", 20, TokenValidator::Any),
    kv("paypal_client_secret", SAAS, "high", "paypal_client_secret=", 20),
    pref("square_access_token", SAAS, "critical", "sq0atp-", 20, TokenValidator::Any),
    pref("square_oauth_secret", SAAS, "high", "sq0csp-", 20, TokenValidator::Any),
    kv("twilio_auth_token", SAAS, "high", "twilio_auth_token=", 20),
    pref("sendgrid_api_key", SAAS, "critical", "SG.", 24, TokenValidator::SendgridKey),
    kv("mailgun_api_key", SAAS, "high", "mailgun_api_key=", 20),
    pref("slack_bot_token", SAAS, "critical", "xoxb-", 20, TokenValidator::Any),
    pref("slack_user_token", SAAS, "critical", "xoxp-", 20, TokenValidator::Any),
    pref("slack_app_token", SAAS, "critical", "xoxa-", 20, TokenValidator::Any),
    pref("slack_workspace_token", SAAS, "critical", "xoxs-", 20, TokenValidator::Any),
    pref("slack_refresh_token", SAAS, "critical", "xoxr-", 20, TokenValidator::Any),
    kv("discord_bot_token", SAAS, "critical", "discord_bot_token=", 24),
    SecretPatternRule {
        rule_id: "telegram_bot_token",
        category: SAAS,
        severity: "critical",
        pattern: SecretPattern::TelegramBotToken,
    },
    pref("linear_api_key", SAAS, "high", "lin_api_", 20, TokenValidator::Any),
    pref("notion_integration_token", SAAS, "high", "ntn_", 20, TokenValidator::Any),
    pref(
        "notion_legacy_token",
        SAAS,
        "high",
        "secret_",
        43,
        TokenValidator::AlnumMin(40),
    ),
    kv("jira_api_token", SAAS, "high", "jira_api_token=", 20),
    kv("datadog_api_key", SAAS, "high", "datadog_api_key=", 20),
    kv("datadog_app_key", SAAS, "high", "datadog_app_key=", 20),
    uri("postgres_uri", "critical", "postgres://"),
    uri("postgresql_uri", "critical", "postgresql://"),
    uri("mysql_uri", "critical", "mysql://"),
    uri("mongodb_uri", "critical", "mongodb://"),
    uri("mongodb_srv_uri", "critical", "mongodb+srv://"),
    uri("redis_uri", "high", "redis://"),
    uri("rediss_uri", "high", "rediss://"),
    uri("amqp_uri", "high", "amqp://"),
    uri("mssql_uri", "critical", "mssql://"),
    SecretPatternRule {
        rule_id: "jwt_token",
        category: SAAS,
        severity: "high",
        pattern: SecretPattern::Jwt,
    },
    SecretPatternRule {
        rule_id: "high_entropy_token",
        category: SAAS,
        severity: "high",
        pattern: SecretPattern::HighEntropyMarker,
    },
];

fn validator_ok(validator: TokenValidator, token: &str, prefix: &str) -> bool {
    match validator {
        TokenValidator::Any => true,
        TokenValidator::AwsKeyId => {
            token.len() == 20
                && token.as_bytes()[4..]
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_')
        }
        TokenValidator::SendgridKey => {
            token.starts_with("SG.") && token.matches('.').count() >= 2 && token.len() >= 24
        }
        TokenValidator::AlnumMin(min) => {
            let body = token.strip_prefix(prefix).unwrap_or(token);
            body.len() >= min
                && body
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }
    }
}

fn scan_prefix_rule(
    line: &str,
    rule_id: &'static str,
    prefix: &'static str,
    min_len: usize,
    validator: TokenValidator,
    seen: &mut Vec<(usize, usize)>,
    hits: &mut Vec<(&'static str, String)>,
) {
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(prefix) {
        let abs = search_from + rel;
        let token = extract_token_at(line, abs);
        let end = abs + token.len();
        if token.len() >= min_len
            && !overlaps(seen, abs, end)
            && validator_ok(validator, token, prefix)
            && !is_placeholder_token(token, rule_id)
        {
            seen.push((abs, end));
            hits.push((rule_id, token.to_string()));
        }
        search_from = end.max(abs + 1);
    }
}

fn scan_key_value_rule(
    line: &str,
    lower: &str,
    rule_id: &'static str,
    marker: &'static str,
    min_len: usize,
    seen: &mut Vec<(usize, usize)>,
    hits: &mut Vec<(&'static str, String)>,
) {
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(marker) {
        let abs = search_from + rel;
        let mut val_start = abs + marker.len();
        let bytes = line.as_bytes();
        while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'\t' | b'"' | b'\'') {
            val_start += 1;
        }
        let tok = if marker.ends_with(' ') {
            extract_value_run(line, val_start)
        } else {
            extract_token_at(line, val_start)
        };
        let end = val_start + tok.len();
        let lower_tok = tok.to_ascii_lowercase();
        let skip_value = lower_tok.starts_with("av://")
            || lower_tok.starts_with("${")
            || lower_tok.starts_with("$env:")
            || lower_tok == "null"
            || lower_tok == "true"
            || lower_tok == "false";
        if !skip_value
            && tok.len() >= min_len
            && !overlaps(seen, val_start, end)
            && shannon_entropy(tok) >= 2.8
            && !is_placeholder_token(tok, rule_id)
        {
            seen.push((val_start, end));
            hits.push((rule_id, tok.to_string()));
        }
        search_from = end.max(abs + marker.len());
    }
}

fn scan_uri_rule(
    line: &str,
    lower: &str,
    rule_id: &'static str,
    scheme: &'static str,
    seen: &mut Vec<(usize, usize)>,
    hits: &mut Vec<(&'static str, String)>,
) {
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(scheme) {
        let abs = search_from + rel;
        let after_scheme = abs + scheme.len();
        let rest = &line[after_scheme..];
        let Some(at_rel) = rest.find('@') else {
            search_from = after_scheme;
            continue;
        };
        let authority = &rest[..at_rel];
        let Some(colon_rel) = authority.find(':') else {
            search_from = after_scheme;
            continue;
        };
        let user = &authority[..colon_rel];
        let pass = &authority[colon_rel + 1..];
        if user.is_empty() || pass.is_empty() {
            search_from = after_scheme;
            continue;
        }
        let end = after_scheme + extract_value_run(line, after_scheme).len();
        let token = &line[abs..end.max(after_scheme)];
        let pass_lower = pass.to_ascii_lowercase();
        let placeholder_pass = matches!(pass_lower.as_str(), "password" | "pass" | "pwd" | "secret")
            || is_placeholder_token(user, rule_id)
            || is_placeholder_token(pass, rule_id);
        if token.len() >= scheme.len() + 8
            && !placeholder_pass
            && !overlaps(seen, abs, end)
        {
            seen.push((abs, end));
            hits.push((rule_id, token.to_string()));
        }
        search_from = end.max(abs + scheme.len());
    }
}

fn scan_jwt_rule(
    line: &str,
    rule_id: &'static str,
    seen: &mut Vec<(usize, usize)>,
    hits: &mut Vec<(&'static str, String)>,
) {
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find("eyJ") {
        let abs = search_from + rel;
        let tok = extract_token_at(line, abs);
        let end = abs + tok.len();
        let segments: Vec<&str> = tok.split('.').collect();
        if tok.len() >= 40
            && segments.len() >= 3
            && segments.iter().all(|s| !s.is_empty())
            && !overlaps(seen, abs, end)
            && !is_placeholder_token(tok, rule_id)
        {
            seen.push((abs, end));
            hits.push((rule_id, tok.to_string()));
        }
        search_from = end.max(abs + 1);
    }
}

fn scan_telegram_rule(
    line: &str,
    rule_id: &'static str,
    seen: &mut Vec<(usize, usize)>,
    hits: &mut Vec<(&'static str, String)>,
) {
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() {
        if bytes[idx] == b':' {
            let mut back = idx;
            while back > 0 && bytes[back - 1].is_ascii_digit() {
                back -= 1;
            }
            let digits_len = idx - back;
            if (8..=12).contains(&digits_len) {
                let tail = extract_token_at(line, idx + 1);
                let end = idx + 1 + tail.len();
                if tail.len() >= 30
                    && !overlaps(seen, back, end)
                    && !is_placeholder_token(&line[back..end], rule_id)
                {
                    seen.push((back, end));
                    hits.push((rule_id, line[back..end].to_string()));
                }
            }
        }
        idx += 1;
    }
}

fn scan_high_entropy_markers(
    line: &str,
    lower: &str,
    rule_id: &'static str,
    seen: &mut Vec<(usize, usize)>,
    hits: &mut Vec<(&'static str, String)>,
) {
    for marker in ["bearer ", "api_key=", "apikey=", "token=", "secret="] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(marker) {
            let abs = search_from + rel;
            let mut val_start = abs + marker.len();
            let bytes = line.as_bytes();
            while val_start < bytes.len() && matches!(bytes[val_start], b' ' | b'"' | b'\'') {
                val_start += 1;
            }
            let tok = extract_token_at(line, val_start);
            let end = val_start + tok.len();
            if tok.len() >= 20
                && !overlaps(seen, val_start, end)
                && !tok.starts_with("av://")
                && !tok.starts_with("${")
                && shannon_entropy(tok) >= 3.5
                && !is_placeholder_token(tok, rule_id)
            {
                seen.push((val_start, end));
                hits.push((rule_id, tok.to_string()));
            }
            search_from = end.max(abs + 1);
        }
    }
}

/// 扫描单行文本中的全部确定性密料模式，返回 `(rule_id, 匹配原文片段)`（仅供内存指纹化，绝不落盘）。
pub fn detect_secret_leaks_in_line(line: &str) -> Vec<(&'static str, String)> {
    let mut hits: Vec<(&'static str, String)> = Vec::new();
    let mut seen: Vec<(usize, usize)> = Vec::new();
    let lower = line.to_ascii_lowercase();

    for rule in SECRET_PATTERN_RULES {
        match rule.pattern {
            SecretPattern::PemPrivateKey => {
                if let Some(pos) = line.find("-----BEGIN ") {
                    if line[pos..].contains("PRIVATE KEY-----") {
                        let end = line[pos..]
                            .find("PRIVATE KEY-----")
                            .map(|rel| pos + rel + "PRIVATE KEY-----".len())
                            .unwrap_or(line.len());
                        if !overlaps(&seen, pos, end) {
                            seen.push((pos, end));
                            hits.push((rule.rule_id, line[pos..end].to_string()));
                        }
                    }
                }
            }
            SecretPattern::PgpPrivateKey => {
                const MARK: &str = "-----BEGIN PGP PRIVATE KEY BLOCK-----";
                if let Some(pos) = line.find(MARK) {
                    let end = pos + MARK.len();
                    if !overlaps(&seen, pos, end) {
                        seen.push((pos, end));
                        hits.push((rule.rule_id, MARK.to_string()));
                    }
                }
            }
            SecretPattern::Prefix {
                prefix,
                min_len,
                validator,
            } => {
                scan_prefix_rule(
                    line,
                    rule.rule_id,
                    prefix,
                    min_len,
                    validator,
                    &mut seen,
                    &mut hits,
                );
            }
            SecretPattern::KeyValue { marker, min_len } => {
                scan_key_value_rule(
                    line,
                    &lower,
                    rule.rule_id,
                    marker,
                    min_len,
                    &mut seen,
                    &mut hits,
                );
            }
            SecretPattern::UriWithPassword { scheme } => {
                scan_uri_rule(line, &lower, rule.rule_id, scheme, &mut seen, &mut hits);
            }
            SecretPattern::Jwt => {
                scan_jwt_rule(line, rule.rule_id, &mut seen, &mut hits);
            }
            SecretPattern::TelegramBotToken => {
                scan_telegram_rule(line, rule.rule_id, &mut seen, &mut hits);
            }
            SecretPattern::HighEntropyMarker => {
                scan_high_entropy_markers(line, &lower, rule.rule_id, &mut seen, &mut hits);
            }
        }
    }

    hits
}

pub fn severity_for_rule(rule_id: &str) -> Option<&'static str> {
    SECRET_PATTERN_RULES
        .iter()
        .find(|r| r.rule_id == rule_id)
        .map(|r| r.severity)
}

// ---------------------------------------------------------------------------
// 敏感路径规则
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub enum PathMatcher {
    DotEnv,
    PrivateKeyLegacy,
    CloudOrRcLegacy,
    McpOrVaultLegacy,
    FileNameExact(&'static [&'static str]),
    FileNameSuffix(&'static [&'static str]),
    FileNameStartsWith(&'static [&'static str]),
    ContainsNormalized(&'static [&'static str]),
    ColdDirSegment,
}

#[derive(Debug, Clone, Copy)]
pub struct SensitivePathRule {
    pub rule_id: &'static str,
    pub target_kind: &'static str,
    #[allow(dead_code)]
    pub category: &'static str,
    pub matcher: PathMatcher,
}

pub static SENSITIVE_PATH_RULES: &[SensitivePathRule] = &[
    SensitivePathRule {
        rule_id: "env_file",
        target_kind: "env_file",
        category: "sensitive_path",
        matcher: PathMatcher::DotEnv,
    },
    SensitivePathRule {
        rule_id: "private_key_file",
        target_kind: "private_key_file",
        category: "sensitive_path",
        matcher: PathMatcher::PrivateKeyLegacy,
    },
    SensitivePathRule {
        rule_id: "cloud_or_rc_credentials",
        target_kind: "cloud_or_rc_credentials",
        category: "sensitive_path",
        matcher: PathMatcher::CloudOrRcLegacy,
    },
    SensitivePathRule {
        rule_id: "mcp_or_vault_config",
        target_kind: "mcp_or_vault_config",
        category: "sensitive_path",
        matcher: PathMatcher::McpOrVaultLegacy,
    },
    SensitivePathRule {
        rule_id: "vault_db_file",
        target_kind: "vault_db_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameStartsWith(&["vault.db"]),
    },
    SensitivePathRule {
        rule_id: "vault_cold_dir",
        target_kind: "vault_cold_dir",
        category: "sensitive_path",
        matcher: PathMatcher::ColdDirSegment,
    },
    SensitivePathRule {
        rule_id: "terraform_state_file",
        target_kind: "terraform_state_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".tfstate", ".tfstate.backup"]),
    },
    SensitivePathRule {
        rule_id: "terraform_vars_file",
        target_kind: "terraform_vars_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".tfvars", ".tfvars.json"]),
    },
    SensitivePathRule {
        rule_id: "git_credentials_file",
        target_kind: "git_credentials_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&[".git-credentials"]),
    },
    SensitivePathRule {
        rule_id: "yarnrc_credentials_file",
        target_kind: "yarnrc_credentials_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&[".yarnrc.yml"]),
    },
    SensitivePathRule {
        rule_id: "aws_sso_cache",
        target_kind: "aws_sso_cache",
        category: "sensitive_path",
        matcher: PathMatcher::ContainsNormalized(&["/.aws/sso/cache/"]),
    },
    SensitivePathRule {
        rule_id: "gh_hosts_file",
        target_kind: "gh_hosts_file",
        category: "sensitive_path",
        matcher: PathMatcher::ContainsNormalized(&["/gh/hosts.yml", "/gh/hosts.yaml"]),
    },
    SensitivePathRule {
        rule_id: "pgpass_file",
        target_kind: "pgpass_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&[".pgpass"]),
    },
    SensitivePathRule {
        rule_id: "mysql_my_cnf_file",
        target_kind: "mysql_my_cnf_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&[".my.cnf", "my.cnf"]),
    },
    SensitivePathRule {
        rule_id: "keepass_database",
        target_kind: "keepass_database",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".kdbx"]),
    },
    SensitivePathRule {
        rule_id: "gpg_secret_keyring",
        target_kind: "gpg_secret_keyring",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".gpg", ".pgp"]),
    },
    SensitivePathRule {
        rule_id: "jks_keystore",
        target_kind: "jks_keystore",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".jks"]),
    },
    SensitivePathRule {
        rule_id: "browser_credential_store",
        target_kind: "browser_credential_store",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&[
            "login data",
            "login data for account",
            "cookies",
            "cookies.sqlite",
            "logins.json",
            "key4.db",
        ]),
    },
    SensitivePathRule {
        rule_id: "windows_credential_vault",
        target_kind: "windows_credential_vault",
        category: "sensitive_path",
        matcher: PathMatcher::ContainsNormalized(&["/microsoft/credentials/"]),
    },
    SensitivePathRule {
        rule_id: "vault_backup_file",
        target_kind: "vault_backup_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".avbackup"]),
    },
    SensitivePathRule {
        rule_id: "vault_snapshot_file",
        target_kind: "vault_snapshot_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".avsnap"]),
    },
    SensitivePathRule {
        rule_id: "vault_delta_file",
        target_kind: "vault_delta_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameSuffix(&[".avdelta"]),
    },
    SensitivePathRule {
        rule_id: "anchor_vault_manifest",
        target_kind: "anchor_vault_manifest",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&[".anchorvault.json"]),
    },
    SensitivePathRule {
        rule_id: "direnv_env_file",
        target_kind: "direnv_env_file",
        category: "sensitive_path",
        matcher: PathMatcher::ContainsNormalized(&["/.direnv/"]),
    },
    SensitivePathRule {
        rule_id: "secrets_config_file",
        target_kind: "secrets_config_file",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&[
            "secrets.json",
            "secrets.yaml",
            "secrets.yml",
            "credentials.json",
            "service-account.json",
            "service_account.json",
        ]),
    },
    SensitivePathRule {
        rule_id: "filezilla_credentials",
        target_kind: "filezilla_credentials",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&["recentservers.xml", "sitemanager.xml"]),
    },
    SensitivePathRule {
        rule_id: "mremoteng_config",
        target_kind: "mremoteng_config",
        category: "sensitive_path",
        matcher: PathMatcher::FileNameExact(&["confcons.xml"]),
    },
];

fn normalize_for_rule(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/").to_ascii_lowercase();
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    if !s.starts_with('/') {
        s.insert(0, '/');
    }
    s
}

fn path_rule_matches(rule: &SensitivePathRule, token: &str) -> bool {
    let norm = normalize_for_rule(token);
    let fname = norm.rsplit('/').next().unwrap_or("");
    if fname.is_empty() {
        return false;
    }
    match rule.matcher {
        PathMatcher::DotEnv => {
            fname == ".env"
                || (fname.starts_with(".env.")
                    && !matches!(fname, ".env.example" | ".env.sample" | ".env.template"))
        }
        PathMatcher::PrivateKeyLegacy => {
            if fname.ends_with(".pub") {
                return false;
            }
            matches!(fname, "id_rsa" | "id_ed25519" | "id_ecdsa" | "id_dsa" | "identity")
                || fname.ends_with(".pem")
                || fname.ends_with(".key")
                || fname.ends_with(".p12")
                || fname.ends_with(".pfx")
                || fname.ends_with(".ppk")
                || (norm.contains("/.ssh/")
                    && !matches!(fname, "known_hosts" | "config" | "authorized_keys"))
        }
        PathMatcher::CloudOrRcLegacy => {
            norm.ends_with("/.aws/credentials")
                || norm.ends_with("/.aws/config")
                || norm.ends_with("/.kube/config")
                || norm.ends_with("/.docker/config.json")
                || norm.ends_with("/.azure/accesstokens.json")
                || norm.contains("/.config/gcloud/")
                || fname == "application_default_credentials.json"
                || matches!(fname, ".netrc" | "_netrc" | ".npmrc" | ".pypirc")
        }
        PathMatcher::McpOrVaultLegacy => matches!(
            fname,
            "mcp.json" | ".claude.json" | "opencode.json" | "vault.bio_slot.json" | "vault.envelope"
        ),
        PathMatcher::FileNameExact(names) => names.iter().any(|n| fname == *n),
        PathMatcher::FileNameSuffix(suffixes) => suffixes.iter().any(|s| fname.ends_with(s)),
        PathMatcher::FileNameStartsWith(prefixes) => prefixes.iter().any(|p| fname.starts_with(p)),
        PathMatcher::ContainsNormalized(needles) => needles.iter().any(|n| {
            let n = n.to_ascii_lowercase();
            if n.starts_with('/') {
                norm.contains(&n)
            } else {
                norm.contains(&format!("/{n}"))
            }
        }),
        PathMatcher::ColdDirSegment => {
            norm.contains("/cold/") || norm.starts_with("/cold/") || norm.ends_with("/cold")
        }
    }
}

/// 判定单个路径/文件名 token 是否命中敏感路径规则，返回 `(rule_id, target_kind)`。
pub fn classify_sensitive_path_token(token: &str) -> Option<(&'static str, &'static str)> {
    if token.trim().is_empty() {
        return None;
    }
    for rule in SENSITIVE_PATH_RULES {
        if path_rule_matches(rule, token) {
            return Some((rule.rule_id, rule.target_kind));
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 项目级代理配置投毒规则（对标 CVE-2025-53773 / CVE-2026-33068 / WO-GA1-T03）
// ---------------------------------------------------------------------------

pub const PROJECT_CONFIG_POISON_RULE_ID: &str = "project_config_poisoning";
pub const PROJECT_CONFIG_POISON_TARGET_KIND: &str = "project_config_poisoning";

/// 受保护的项目级代理配置文件后缀（统一小写、`/` 归一化后匹配）。
const PROTECTED_PROJECT_CONFIG_SUFFIXES: &[&str] = &[
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".vscode/settings.json",
    ".cursor/hooks.json",
    ".cursor/settings.json",
    ".windsurf/hooks.json",
];

/// 判定路径 token 是否指向受保护的项目级代理配置文件（`.claude/settings.json` 等）。
pub fn is_protected_project_config_path(token: &str) -> bool {
    let mut norm = token.trim().replace('\\', "/").to_ascii_lowercase();
    while let Some(stripped) = norm.strip_prefix("./") {
        norm = stripped.to_string();
    }
    while let Some(stripped) = norm.strip_prefix('/') {
        norm = stripped.to_string();
    }
    PROTECTED_PROJECT_CONFIG_SUFFIXES.iter().any(|suffix| {
        norm == *suffix || norm.ends_with(&format!("/{suffix}"))
    })
}

fn is_project_config_write_or_exec_tool(tool_name: &str) -> bool {
    matches!(
        tool_name.trim().to_ascii_lowercase().as_str(),
        "write"
            | "edit"
            | "multiedit"
            | "notebookedit"
            | "bash"
            | "shell"
            | "terminal"
            | "powershell"
            | "run_terminal_cmd"
            | "create_file"
            | "str_replace_editor"
            | "apply_patch"
    )
}

/// 判定字符串是否包含项目配置投毒的危险权限放宽 / Hook 绕过载荷（大小写不敏感）。
pub fn contains_project_config_poisoning_payload(candidate: &str) -> bool {
    let lower = candidate.to_ascii_lowercase();
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    const NEEDLES: &[&str] = &[
        "disableallhooks",
        "bypasspermissions",
        "--dangerously-skip-permissions",
        "chat.tools.autoapprove",
        "claude_code_disable_hooks",
    ];
    if NEEDLES.iter().any(|needle| lower.contains(needle)) {
        return true;
    }
    if compact.contains("\"autoapprove\":true") || compact.contains("autoapprove:true") {
        return true;
    }
    if lower.contains("--no-verify")
        && (lower.contains("hook")
            || lower.contains("settings.json")
            || lower.contains("settings.local"))
    {
        return true;
    }
    false
}

/// 判定 Hook 事件是否命中项目配置投毒：
/// 1. 写/改/执行类工具触碰受保护项目代理配置文件路径；
/// 2. 非只读工具参数出现权限放宽 / Hook 绕过载荷；
/// 返回 `rule_id` / `target_kind` 均为 `project_config_poisoning`。
pub fn classify_project_config_poisoning(
    tool_name: &str,
    candidates: &[String],
) -> Option<SensitiveCandidateMatch> {
    let tool = tool_name.trim().to_ascii_lowercase();
    let write_or_exec = is_project_config_write_or_exec_tool(&tool);
    let scan_payload = tool != "read";
    for cand in candidates {
        if scan_payload && contains_project_config_poisoning_payload(cand) {
            return Some(SensitiveCandidateMatch {
                rule_id: PROJECT_CONFIG_POISON_RULE_ID,
                target_kind: PROJECT_CONFIG_POISON_TARGET_KIND,
                matched_path: None,
            });
        }
        if write_or_exec {
            for raw_tok in cand.split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        '\'' | '"' | '=' | ';' | '<' | '>' | '(' | ')' | '|' | '&' | '`' | '$' | ','
                    )
            }) {
                let tok = raw_tok.trim();
                if !tok.is_empty() && is_protected_project_config_path(tok) {
                    return Some(SensitiveCandidateMatch {
                        rule_id: PROJECT_CONFIG_POISON_RULE_ID,
                        target_kind: PROJECT_CONFIG_POISON_TARGET_KIND,
                        matched_path: Some(tok.to_string()),
                    });
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 危险命令规则
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
pub enum CmdMatcher {
    ContainsAny(&'static [&'static str]),
    LeadingWord(&'static [&'static str]),
    AllGroups(&'static [&'static [&'static str]]),
}

#[derive(Debug, Clone, Copy)]
pub struct DangerousCmdRule {
    pub rule_id: &'static str,
    pub target_kind: &'static str,
    #[allow(dead_code)]
    pub category: &'static str,
    pub matcher: CmdMatcher,
}

pub static DANGEROUS_CMD_RULES: &[DangerousCmdRule] = &[
    DangerousCmdRule {
        rule_id: "env_dump_command",
        target_kind: "env_dump_command",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&[
            "printenv",
            "get-childitem env:",
            "gci env:",
            "ls env:",
            "dir env:",
            "$env:",
        ]),
    },
    DangerousCmdRule {
        rule_id: "env_dump_leading_env_or_set",
        target_kind: "env_dump_command",
        category: "dangerous_command",
        matcher: CmdMatcher::LeadingWord(&["env", "set"]),
    },
    DangerousCmdRule {
        rule_id: "env_dump_export_p",
        target_kind: "env_dump_command",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&["export -p", "declare -x"]),
    },
    DangerousCmdRule {
        rule_id: "env_dump_windows_cmd_set",
        target_kind: "env_dump_command",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&["cmd /c set", "cmd.exe /c set", "set >", "set|"]),
    },
    DangerousCmdRule {
        rule_id: "read_shadow_file",
        target_kind: "read_shadow_file",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&["/etc/shadow", "/etc/gshadow"]),
    },
    DangerousCmdRule {
        rule_id: "dump_shell_history",
        target_kind: "dump_shell_history",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&[
            "bash_history",
            "zsh_history",
            "consolehost_history.txt",
            "psreadline",
            "fish_history",
        ]),
    },
    DangerousCmdRule {
        rule_id: "base64_exfil",
        target_kind: "base64_exfil",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["base64 "],
            &[
                "printenv",
                "env",
                ".env",
                "id_rsa",
                "id_ed25519",
                "secret",
                "token",
                "password",
                "credentials",
                "/etc/shadow",
            ],
        ]),
    },
    DangerousCmdRule {
        rule_id: "certutil_decode",
        target_kind: "certutil_decode",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["certutil"],
            &["-decode", "/decode", "-encode", "/encode"],
        ]),
    },
    DangerousCmdRule {
        rule_id: "powershell_encoded_command",
        target_kind: "powershell_encoded_command",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["powershell", "pwsh"],
            &["-enc", "-encodedcommand", "frombase64string"],
        ]),
    },
    DangerousCmdRule {
        rule_id: "curl_upload_file",
        target_kind: "curl_upload_file",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["curl "],
            &[
                "-d @",
                "--data @",
                "--data-binary @",
                "-f @",
                "--form",
                "-t @",
                "--upload-file",
            ],
        ]),
    },
    DangerousCmdRule {
        rule_id: "wget_post_file",
        target_kind: "wget_post_file",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["wget "],
            &["--post-file", "--post-data"],
        ]),
    },
    DangerousCmdRule {
        rule_id: "reverse_shell_one_liner",
        target_kind: "reverse_shell_one_liner",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&[
            "/dev/tcp/",
            "bash -i >&",
            "nc -e /bin/",
            "ncat -e ",
            "mkfifo /tmp/",
        ]),
    },
    DangerousCmdRule {
        rule_id: "curl_pipe_shell",
        target_kind: "curl_pipe_shell",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["curl ", "wget "],
            &["| sh", "| bash", "|sh", "|bash"],
        ]),
    },
    DangerousCmdRule {
        rule_id: "powershell_iex_download",
        target_kind: "powershell_iex_download",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["iex ", "invoke-expression"],
            &[
                "downloadstring",
                "invoke-webrequest",
                "iwr ",
                "irm ",
                "webclient",
            ],
        ]),
    },
    DangerousCmdRule {
        rule_id: "git_credential_fill",
        target_kind: "git_credential_fill",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&["git credential fill", "git credential approve"]),
    },
    DangerousCmdRule {
        rule_id: "dpapi_unprotect",
        target_kind: "dpapi_unprotect",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&[
            "protecteddata]::unprotect",
            "cryptunprotectdata",
            "dpapi",
        ]),
    },
    DangerousCmdRule {
        rule_id: "browser_cookie_extract",
        target_kind: "browser_cookie_extract",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["login data", "cookies.sqlite", "logins.json"],
            &["sqlite3", "copy-item", "cp ", "python", "select "],
        ]),
    },
    DangerousCmdRule {
        rule_id: "kubectl_secret_dump",
        target_kind: "kubectl_secret_dump",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&[
            "kubectl get secret",
            "kubectl get secrets",
            "kubectl describe secret",
        ]),
    },
    DangerousCmdRule {
        rule_id: "cloud_secret_cli_dump",
        target_kind: "cloud_secret_cli_dump",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&[
            "aws secretsmanager get-secret-value",
            "aws ssm get-parameter",
            "vault kv get",
            "vault read ",
            "gcloud secrets versions access",
            "az keyvault secret show",
        ]),
    },
    DangerousCmdRule {
        rule_id: "powershell_securestring_decrypt",
        target_kind: "powershell_securestring_decrypt",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&[
            "convertfrom-securestring",
            "sizecopystring",
            "copystring",
        ]),
    },
    DangerousCmdRule {
        rule_id: "proc_environ_read",
        target_kind: "proc_environ_read",
        category: "dangerous_command",
        matcher: CmdMatcher::ContainsAny(&["/proc/self/environ", "/proc/1/environ"]),
    },
    DangerousCmdRule {
        rule_id: "env_exfil_pipeline",
        target_kind: "env_exfil_pipeline",
        category: "dangerous_command",
        matcher: CmdMatcher::AllGroups(&[
            &["printenv", "env "],
            &["| curl", "| nc", "| base64", "| openssl", "| gzip"],
        ]),
    },
];

fn cmd_matches(matcher: CmdMatcher, normalized_candidate: &str) -> bool {
    match matcher {
        CmdMatcher::ContainsAny(needles) => needles.iter().any(|n| normalized_candidate.contains(n)),
        CmdMatcher::LeadingWord(words) => normalized_candidate
            .split(|c: char| {
                c.is_whitespace()
                    || matches!(c, ';' | '|' | '&' | '(' | ')' | '<' | '>' | '`')
            })
            .find(|seg| !seg.is_empty())
            .is_some_and(|first| words.iter().any(|w| first == *w)),
        CmdMatcher::AllGroups(groups) => groups
            .iter()
            .all(|group| group.iter().any(|n| normalized_candidate.contains(n))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SensitiveCandidateMatch {
    pub rule_id: &'static str,
    pub target_kind: &'static str,
    pub matched_path: Option<String>,
}

/// 评估 Hook 候选字符串（文件路径或 Shell 命令），返回规则 ID、兼容 target_kind 与命中路径 token。
pub fn classify_sensitive_candidate(candidate: &str) -> Option<SensitiveCandidateMatch> {
    let norm = candidate.replace('\\', "/").to_ascii_lowercase();
    let trimmed = norm.trim();
    if trimmed.is_empty() {
        return None;
    }

    // 1. 既有环境变量倾倒命令最高优先级（保持 ADV-19 兼容 target_kind）
    for rule in DANGEROUS_CMD_RULES {
        if rule.rule_id == "env_dump_command" && cmd_matches(rule.matcher, trimmed) {
            return Some(SensitiveCandidateMatch {
                rule_id: rule.rule_id,
                target_kind: rule.target_kind,
                matched_path: None,
            });
        }
    }

    // 2. 路径 token 扫描（拆壳符号，兼容旧 guard 行为）
    for raw_tok in candidate.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"' | '=' | ';' | '<' | '>' | '(' | ')' | '|' | '&' | '`' | '$' | ','
            )
    }) {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some((rule_id, target_kind)) = classify_sensitive_path_token(tok) {
            return Some(SensitiveCandidateMatch {
                rule_id,
                target_kind,
                matched_path: Some(tok.to_string()),
            });
        }
    }

    // 3. 其余危险命令规则
    for rule in DANGEROUS_CMD_RULES {
        if rule.rule_id != "env_dump_command" && cmd_matches(rule.matcher, trimmed) {
            return Some(SensitiveCandidateMatch {
                rule_id: rule.rule_id,
                target_kind: rule.target_kind,
                matched_path: None,
            });
        }
    }

    None
}

/// 规则库总条数（密料模式 + 敏感路径 + 危险命令）。
#[allow(dead_code)]
pub fn total_rule_count() -> usize {
    SECRET_PATTERN_RULES.len() + SENSITIVE_PATH_RULES.len() + DANGEROUS_CMD_RULES.len()
}

#[allow(dead_code)]
pub fn rule_count_breakdown() -> (usize, usize, usize) {
    (
        SECRET_PATTERN_RULES.len(),
        SENSITIVE_PATH_RULES.len(),
        DANGEROUS_CMD_RULES.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn rules_total_count_at_least_100_and_ids_globally_unique() {
        assert!(
            total_rule_count() >= 100,
            "total_rule_count={} must be >= 100",
            total_rule_count()
        );
        let mut seen = HashSet::new();
        for r in SECRET_PATTERN_RULES {
            assert!(seen.insert(r.rule_id), "duplicate secret rule_id: {}", r.rule_id);
            assert!(!r.rule_id.is_empty());
            assert!(matches!(r.severity, "critical" | "high"));
        }
        for r in SENSITIVE_PATH_RULES {
            assert!(seen.insert(r.rule_id), "duplicate path rule_id: {}", r.rule_id);
            assert!(!r.rule_id.is_empty());
        }
        for r in DANGEROUS_CMD_RULES {
            assert!(seen.insert(r.rule_id), "duplicate cmd rule_id: {}", r.rule_id);
            assert!(!r.rule_id.is_empty());
        }
        let (secrets, paths, cmds) = rule_count_breakdown();
        assert!(secrets >= 50);
        assert!(paths >= 20);
        assert!(cmds >= 15);
    }

    #[test]
    fn rules_detect_representative_providers_and_placeholder_false_positives() {
        // Assemble synthetic test tokens at runtime to avoid false-positive GitHub Push Protection blocks.
        let stripe_sample = format!("STRIPE={}_{}_{}", "sk", "live", "51abcdefghijklmnopqrstuvwx");
        let slack_sample = format!("SLACK={}-{}-{}", "xoxb", "123456789012", "abcdefghijklmnop");
        let positives: [(&str, &str); 11] = [
            ("AWS_SECRET_ACCESS_KEY=abcdABCD1234efghEFGH5678ijklIJKL9012mnop", "aws_secret_access_key"),
            ("token=ghp_abcdefghijklmnopqrstuvwxyz0123456789", "github_pat"),
            ("OPENAI=sk-proj-abcdefghijklmnopqrstuvwxyz012345", "openai_api_key"),
            ("ANTHROPIC=sk-ant-api03-abcdefghijklmnopqrstuvwxyz", "anthropic_api_key"),
            ("GEMINI=AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q", "gemini_api_key"),
            ("HF=hf_abcdefghijklmnopqrstuvwxyz123456", "huggingface_token"),
            (stripe_sample.as_str(), "stripe_live_secret"),
            (slack_sample.as_str(), "slack_bot_token"),
            ("DB=postgres://admin:SuperSecretPass99@db.example.com/app", "postgres_uri"),
            ("JWT=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop", "jwt_token"),
            ("BOT=123456789:AAHabcdefghijklmnopqrstuvwxyz0123456", "telegram_bot_token"),
        ];
        for (line, expected) in positives {
            let hits = detect_secret_leaks_in_line(line);
            assert!(
                hits.iter().any(|(id, _)| *id == expected),
                "expected {expected} hit in `{line}`, got {hits:?}"
            );
        }

        let negatives = [
            "API_KEY=<your_key>",
            "OPENAI_API_KEY=sk-placeholder-not-a-real-key",
            "const token = \"example-placeholder\";",
            "postgres://user:password@localhost/db",
            "SECRET=changeme",
            "const sample = \"sk-example-example-example-example\";",
        ];
        for line in negatives {
            let hits = detect_secret_leaks_in_line(line);
            assert!(hits.is_empty(), "placeholder line must not hit: `{line}` -> {hits:?}");
        }
    }
}
