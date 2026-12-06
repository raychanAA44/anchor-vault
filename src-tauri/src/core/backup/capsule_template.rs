//! 离线 HTML 胶囊外壳（接入 `packages/mobile-capsule-ui/dist/capsule-shell.html`）。
//!
//! 安全不变量：
//! * CSP 锁死 `default-src 'none'` / `connect-src 'none'` / `img-src 'none'`；
//! * 唯一可执行内联脚本与内联样式均以 `'sha256-...'` 精确放行，严禁 `'unsafe-inline'`；
//! * 载荷 JSON 位于 `type="application/json"` 的非执行脚本中，且全文件仅一个
//!   `__AV_CAPSULE_PAYLOAD__` 占位符；
//! * 编译期嵌入空壳体积必须严格 `< 90_000` B，为密文载荷留出充足空间以保证实产 `< 300_000` B。

use sha2::{Digest, Sha256};

use crate::core::storage::envelope::base64_encode;

pub const CAPSULE_PAYLOAD_MARKER: &str = "__AV_CAPSULE_PAYLOAD__";
pub const CAPSULE_SHELL_MAX_BYTES: usize = 90_000;

pub const CAPSULE_SHELL_HTML: &str =
    include_str!("../../../../packages/mobile-capsule-ui/dist/capsule-shell.html");

/// Base64(SHA-256(UTF-8))，CSP 与固定向量测试共用。
pub fn inline_sha256_base64(content: &str) -> String {
    let digest = Sha256::digest(content.as_bytes());
    base64_encode(digest.as_slice())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InlineScript {
    pub attributes: String,
    pub content: String,
    pub executable: bool,
}

fn find_case_insensitive(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    haystack
        .get(from..)
        .and_then(|slice| slice.to_ascii_lowercase().find(needle))
        .map(|offset| from + offset)
}

pub fn extract_csp(html: &str) -> Result<String, String> {
    let mut cursor = 0usize;
    while let Some(start) = find_case_insensitive(html, "<meta", cursor) {
        let tag_end = html[start..]
            .find('>')
            .map(|offset| start + offset)
            .ok_or_else(|| "CSP meta 标签未闭合".to_string())?;
        let tag = &html[start..tag_end];
        if find_case_insensitive(tag, "http-equiv", 0).is_some() {
            let lower = tag.to_ascii_lowercase();
            if let Some(eq) = lower.find("http-equiv") {
                let rest = &tag[eq..];
                if let Some(quote) = rest.find('"') {
                    let value = &rest[quote + 1..];
                    if let Some(end) = value.find('"') {
                        let equiv = value[..end].trim();
                        if equiv.eq_ignore_ascii_case("Content-Security-Policy") {
                            let content_at = find_case_insensitive(tag, "content=", 0)
                                .ok_or_else(|| "CSP meta 缺少 content".to_string())?;
                            let after = &tag[content_at + "content=".len()..];
                            let quote = after
                                .find('"')
                                .ok_or_else(|| "CSP content 未使用双引号".to_string())?;
                            let body = &after[quote + 1..];
                            let end = body
                                .find('"')
                                .ok_or_else(|| "CSP content 未闭合".to_string())?;
                            return Ok(body[..end].to_string());
                        }
                    }
                }
            }
        }
        cursor = tag_end + 1;
    }
    Err("未找到 Content-Security-Policy meta".to_string())
}

pub fn extract_inline_scripts(html: &str) -> Result<Vec<InlineScript>, String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(start) = find_case_insensitive(html, "<script", cursor) {
        let open_end = html[start..]
            .find('>')
            .map(|offset| start + offset)
            .ok_or_else(|| "script 开始标签未闭合".to_string())?;
        let attributes = html[start + "<script".len()..open_end].trim().to_string();
        let close = find_case_insensitive(html, "</script", open_end)
            .ok_or_else(|| "script 缺少结束标签".to_string())?;
        let content = html[open_end + 1..close].to_string();
        let lower = attributes.to_ascii_lowercase();
        let has_src = lower.split_whitespace().any(|token| token.starts_with("src="));
        if has_src {
            return Err("胶囊外壳禁止任何外部 script src".to_string());
        }
        let payload = lower.contains("type=\"application/json\"")
            || lower.contains("type='application/json'");
        out.push(InlineScript {
            attributes,
            content,
            executable: !payload,
        });
        cursor = close + "</script".len();
    }
    Ok(out)
}

pub fn extract_inline_styles(html: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(start) = find_case_insensitive(html, "<style", cursor) {
        let open_end = html[start..]
            .find('>')
            .map(|offset| start + offset)
            .ok_or_else(|| "style 开始标签未闭合".to_string())?;
        let close = find_case_insensitive(html, "</style", open_end)
            .ok_or_else(|| "style 缺少结束标签".to_string())?;
        out.push(html[open_end + 1..close].to_string());
        cursor = close + "</style".len();
    }
    Ok(out)
}

pub fn csp_directive_hashes(csp: &str, directive: &str) -> Result<Vec<String>, String> {
    for part in csp.split(';') {
        let mut tokens = part.split_whitespace();
        let Some(name) = tokens.next() else { continue };
        if !name.eq_ignore_ascii_case(directive) {
            continue;
        }
        let mut hashes = Vec::new();
        for token in tokens {
            let trimmed = token.trim_matches('\'');
            if let Some(value) = trimmed.strip_prefix("sha256-") {
                hashes.push(format!("sha256-{value}"));
            }
        }
        return Ok(hashes);
    }
    Err(format!("CSP 缺少 {directive} 指令"))
}

/// 模板自检：拒绝 `'unsafe-inline'`，校验体积，并保证 CSP 哈希与实际内联内容逐一相符。
pub fn verify_template(html: &str) -> Result<(), String> {
    if html.len() >= CAPSULE_SHELL_MAX_BYTES {
        return Err(format!(
            "胶囊空壳体积 {} 字节超出 {} 字节上限",
            html.len(),
            CAPSULE_SHELL_MAX_BYTES
        ));
    }
    let csp = extract_csp(html)?;
    if csp.to_ascii_lowercase().contains("'unsafe-inline'") {
        return Err("CSP 禁止出现 'unsafe-inline'".to_string());
    }
    for required in ["default-src 'none'", "connect-src 'none'", "img-src 'none'"] {
        if !csp.contains(required) {
            return Err(format!("CSP 缺少硬锁指令: {required}"));
        }
    }

    let scripts = extract_inline_scripts(html)?;
    let executable: Vec<String> = scripts
        .iter()
        .filter(|script| script.executable)
        .map(|script| script.content.clone())
        .collect();
    if executable.len() != 1 {
        return Err(format!(
            "必须恰好有一个可执行内联脚本，实际 {} 个",
            executable.len()
        ));
    }
    let mut actual_script_hashes: Vec<String> = executable
        .iter()
        .map(|content| format!("sha256-{}", inline_sha256_base64(content)))
        .collect();
    actual_script_hashes.sort();
    let mut csp_script_hashes = csp_directive_hashes(&csp, "script-src")?;
    csp_script_hashes.sort();
    if actual_script_hashes != csp_script_hashes {
        return Err("CSP script-src 哈希与可执行内联脚本不一致".to_string());
    }

    let styles = extract_inline_styles(html)?;
    let mut actual_style_hashes: Vec<String> = styles
        .iter()
        .map(|content| format!("sha256-{}", inline_sha256_base64(content)))
        .collect();
    actual_style_hashes.sort();
    let mut csp_style_hashes = csp_directive_hashes(&csp, "style-src")?;
    csp_style_hashes.sort();
    if actual_style_hashes != csp_style_hashes {
        return Err("CSP style-src 哈希与内联样式不一致".to_string());
    }

    let marker_count = html.matches(CAPSULE_PAYLOAD_MARKER).count();
    if marker_count != 1 {
        return Err(format!(
            "载荷占位符必须恰好出现一次，实际 {marker_count} 次"
        ));
    }
    let payload_scripts = scripts
        .iter()
        .filter(|script| !script.executable)
        .count();
    if payload_scripts != 1 {
        return Err(format!(
            "必须恰好有一个 application/json 载荷脚本，实际 {payload_scripts} 个"
        ));
    }
    Ok(())
}

/// 校验内嵌胶囊模板并返回唯一可执行 `<script>` 的 `sha256-...` 摘要。
pub fn capsule_script_sha256(html: &str) -> Result<String, String> {
    verify_template(html)?;
    let scripts = extract_inline_scripts(html)?;
    let executable = scripts
        .into_iter()
        .find(|script| script.executable)
        .ok_or_else(|| "缺少可执行内联脚本".to_string())?;
    Ok(format!("sha256-{}", inline_sha256_base64(&executable.content)))
}
