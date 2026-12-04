//! 离线 HTML 白名单清洗与危险资源确定性计数。
//!
//! 2A 红线：远端图片 100% 封锁；`sanitized_html` 不得包含任何可导航的外部 URL。
//! 清洗顺序：
//! 1. 预扫描统计 `<script>/<img>/<iframe>/<form>/<object>/<embed>/<link>/<meta>`、
//!    CSS `url(...)`、`on*` 事件属性与外链 `<a href>`；
//! 2. 将 `<a href>` 改写为 `[link: domain]`，剥离危险元素；
//! 3. 交给 `ammonia` 严格白名单（无 `src`、无 `href`、无 `style`）。

use std::collections::{HashMap, HashSet};

use crate::core::entities::MailRiskFlag;
use crate::ipc::MailBlockedResource;

#[derive(Clone, PartialEq, Eq)]
pub struct SanitizedContent {
    pub html: String,
    pub plain_text: String,
    pub blocked_items: Vec<MailBlockedResource>,
    pub blocked_resource_count: u32,
    pub risk_flags: Vec<MailRiskFlag>,
}

fn find_ci(haystack: &str, needle: &str, from: usize) -> Option<usize> {
    if from > haystack.len() {
        return None;
    }
    haystack[from..]
        .to_ascii_lowercase()
        .find(&needle.to_ascii_lowercase())
        .map(|offset| from + offset)
}

fn tag_name(lower: &str, start: usize) -> (String, usize) {
    let bytes = lower.as_bytes();
    let mut cursor = start + 1;
    if cursor < bytes.len() && bytes[cursor] == b'/' {
        cursor += 1;
    }
    let name_start = cursor;
    while cursor < bytes.len()
        && (bytes[cursor].is_ascii_alphanumeric() || matches!(bytes[cursor], b'-' | b'_' | b':'))
    {
        cursor += 1;
    }
    (lower[name_start..cursor].to_string(), cursor)
}

fn tag_end(html: &str, from: usize) -> Option<usize> {
    let bytes = html.as_bytes();
    let mut cursor = from;
    let mut quote: Option<u8> = None;
    while cursor < bytes.len() {
        let byte = bytes[cursor];
        match quote {
            Some(active) if byte == active => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => return Some(cursor),
            None => {}
        }
        cursor += 1;
    }
    None
}

fn attr_value(attrs: &str, name: &str) -> Option<String> {
    let lower = attrs.to_ascii_lowercase();
    let mut search_from = 0;
    while let Some(offset) = lower[search_from..].find(name) {
        let start = search_from + offset;
        let before_ok = start == 0
            || !lower.as_bytes()[start - 1].is_ascii_alphanumeric()
                && lower.as_bytes()[start - 1] != b'-';
        let after = start + name.len();
        let mut cursor = after;
        while lower
            .as_bytes()
            .get(cursor)
            .map(|byte| byte.is_ascii_whitespace())
            .unwrap_or(false)
        {
            cursor += 1;
        }
        if before_ok && lower.as_bytes().get(cursor) == Some(&b'=') {
            cursor += 1;
            while lower
                .as_bytes()
                .get(cursor)
                .map(|byte| byte.is_ascii_whitespace())
                .unwrap_or(false)
            {
                cursor += 1;
            }
            let bytes = attrs.as_bytes();
            if let Some(quote @ (b'"' | b'\'')) = bytes.get(cursor).copied() {
                let value_start = cursor + 1;
                if let Some(end) = attrs[value_start..].find(quote as char) {
                    return Some(attrs[value_start..value_start + end].to_string());
                }
                return None;
            }
            let value_start = cursor;
            while bytes
                .get(cursor)
                .map(|byte| !byte.is_ascii_whitespace() && *byte != b'>')
                .unwrap_or(false)
            {
                cursor += 1;
            }
            return Some(attrs[value_start..cursor].to_string());
        }
        search_from = start + name.len();
    }
    None
}

fn count_event_attrs(attrs: &str) -> u32 {
    let lower = attrs.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut count = 0;
    let mut cursor = 0;
    while cursor + 2 < bytes.len() {
        let is_start =
            cursor == 0 || !bytes[cursor - 1].is_ascii_alphanumeric() && bytes[cursor - 1] != b'-';
        if is_start
            && bytes[cursor] == b'o'
            && bytes[cursor + 1] == b'n'
            && bytes[cursor + 2].is_ascii_alphanumeric()
        {
            let mut end = cursor + 2;
            while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                end += 1;
            }
            let mut after = end;
            while after < bytes.len() && bytes[after].is_ascii_whitespace() {
                after += 1;
            }
            if bytes.get(after) == Some(&b'=') {
                count += 1;
            }
        }
        cursor += 1;
    }
    count
}

fn url_domain(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(rest) = lower.strip_prefix("https://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("http://") {
        rest
    } else if let Some(rest) = lower.strip_prefix("//") {
        rest
    } else {
        return None;
    };
    let host = rest
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .split('@')
        .next_back()
        .unwrap_or("");
    let host = host.split(':').next().unwrap_or("");
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn count_css_urls(html: &str) -> u32 {
    let lower = html.to_ascii_lowercase();
    let mut count = 0;
    let mut from = 0;
    while let Some(offset) = lower[from..].find("url(") {
        count += 1;
        from += offset + 4;
    }
    count
}

fn strip_element(html: &str, tag: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let open = format!("<{tag}");
    let close = format!("</{tag}");
    let mut cursor = 0;
    while let Some(offset) = find_ci(html, &open, cursor) {
        // 标签名边界：避免把 <link> 当成 <li>。
        let name_end = offset + open.len();
        let boundary_ok = html
            .as_bytes()
            .get(name_end)
            .map(|byte| byte.is_ascii_whitespace() || *byte == b'>' || *byte == b'/')
            .unwrap_or(false);
        if !boundary_ok {
            out.push_str(&html[cursor..name_end]);
            cursor = name_end;
            continue;
        }
        out.push_str(&html[cursor..offset]);
        let Some(tag_close) = tag_end(html, name_end) else {
            return out;
        };
        if let Some(close_offset) = find_ci(html, &close, tag_close) {
            let after_close = find_ci(html, ">", close_offset)
                .map(|pos| pos + 1)
                .unwrap_or(html.len());
            cursor = after_close;
        } else {
            // 未闭合：剥离到文末，避免残留脚本内容。
            return out;
        }
    }
    out.push_str(&html[cursor..]);
    out
}

fn rewrite_anchors(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0;
    while let Some(offset) = find_ci(html, "<a", cursor) {
        let name_end = offset + 2;
        let boundary_ok = html
            .as_bytes()
            .get(name_end)
            .map(|byte| byte.is_ascii_whitespace() || *byte == b'>')
            .unwrap_or(false);
        if !boundary_ok {
            out.push_str(&html[cursor..name_end]);
            cursor = name_end;
            continue;
        }
        out.push_str(&html[cursor..offset]);
        let Some(tag_close) = tag_end(html, name_end) else {
            out.push_str(&html[offset..]);
            return out;
        };
        let attrs = &html[name_end..tag_close];
        let inner_start = tag_close + 1;
        let Some(close_offset) = find_ci(html, "</a", inner_start) else {
            out.push_str(&html[inner_start..]);
            return out;
        };
        let inner = &html[inner_start..close_offset];
        let after_close = find_ci(html, ">", close_offset)
            .map(|pos| pos + 1)
            .unwrap_or(html.len());
        let href = attr_value(attrs, "href");
        match href.as_deref().and_then(url_domain) {
            Some(domain) => out.push_str(&format!("[link: {domain}]")),
            None if href.is_some() => out.push_str("[link: redacted]"),
            None => out.push_str(inner),
        }
        cursor = after_close;
    }
    out.push_str(&html[cursor..]);
    out
}

fn strip_void_tags(html: &str, tags: &[&str]) -> String {
    let mut current = html.to_string();
    for tag in tags {
        let mut out = String::with_capacity(current.len());
        let mut cursor = 0;
        let needle = format!("<{tag}");
        while let Some(offset) = find_ci(&current, &needle, cursor) {
            let name_end = offset + needle.len();
            let boundary_ok = current
                .as_bytes()
                .get(name_end)
                .map(|byte| byte.is_ascii_whitespace() || *byte == b'>' || *byte == b'/')
                .unwrap_or(false);
            if !boundary_ok {
                out.push_str(&current[cursor..name_end]);
                cursor = name_end;
                continue;
            }
            out.push_str(&current[cursor..offset]);
            match tag_end(&current, name_end) {
                Some(end) => cursor = end + 1,
                None => {
                    cursor = current.len();
                    break;
                }
            }
        }
        out.push_str(&current[cursor..]);
        current = out;
    }
    current
}

fn plain_text_from_html(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn sanitize_html(raw_html: &str) -> SanitizedContent {
    let mut counts: HashMap<&'static str, u32> = HashMap::new();
    let mut external_links = 0u32;
    let mut tracking_pixels = 0u32;
    let mut relative_images = 0u32;

    let mut cursor = 0;
    while let Some(offset) = find_ci(raw_html, "<", cursor) {
        let closing = raw_html.as_bytes().get(offset + 1) == Some(&b'/');
        let (name, name_end) = tag_name(&raw_html.to_ascii_lowercase(), offset);
        let Some(end) = tag_end(raw_html, name_end) else {
            break;
        };
        let attrs = &raw_html[name_end..end];
        if !closing {
            match name.as_str() {
                "script" => *counts.entry("script").or_default() += 1,
                "iframe" => *counts.entry("iframe").or_default() += 1,
                "form" => *counts.entry("form").or_default() += 1,
                "object" => *counts.entry("object").or_default() += 1,
                "embed" => *counts.entry("embed").or_default() += 1,
                "link" => *counts.entry("link").or_default() += 1,
                "meta" => *counts.entry("meta").or_default() += 1,
                "img" => {
                    if attr_value(attrs, "src").is_some() {
                        let width =
                            attr_value(attrs, "width").and_then(|value| value.parse::<u32>().ok());
                        let height =
                            attr_value(attrs, "height").and_then(|value| value.parse::<u32>().ok());
                        if width == Some(1) && height == Some(1) {
                            tracking_pixels += 1;
                            *counts.entry("tracking_pixel").or_default() += 1;
                        } else if attr_value(attrs, "src")
                            .map(|src| {
                                let lower = src.trim().to_ascii_lowercase();
                                lower.starts_with("http://")
                                    || lower.starts_with("https://")
                                    || lower.starts_with("//")
                            })
                            .unwrap_or(false)
                        {
                            *counts.entry("remote_image").or_default() += 1;
                        } else {
                            relative_images += 1;
                            *counts.entry("relative_image").or_default() += 1;
                        }
                    }
                }
                "a" => {
                    if let Some(href) = attr_value(attrs, "href") {
                        let lower = href.trim().to_ascii_lowercase();
                        if lower.starts_with("http://")
                            || lower.starts_with("https://")
                            || lower.starts_with("//")
                        {
                            external_links += 1;
                            *counts.entry("external_link").or_default() += 1;
                        }
                    }
                }
                _ => {}
            }
            let events = count_event_attrs(attrs);
            if events > 0 {
                *counts.entry("event_handler").or_default() += events;
            }
        }
        cursor = end + 1;
    }

    let css_urls = count_css_urls(raw_html);
    if css_urls > 0 {
        *counts.entry("css_url").or_default() += css_urls;
    }

    let mut blocked_items: Vec<MailBlockedResource> = counts
        .iter()
        .map(|(kind, count)| MailBlockedResource {
            kind: (*kind).to_string(),
            count: *count,
        })
        .collect();
    blocked_items.sort_by(|a, b| a.kind.cmp(&b.kind));
    let blocked_resource_count = blocked_items.iter().map(|item| item.count).sum();

    let mut risk_flags = Vec::new();
    if tracking_pixels > 0 {
        risk_flags.push(MailRiskFlag::TrackingPixel);
    }
    if counts.get("remote_image").copied().unwrap_or(0) + relative_images + tracking_pixels > 0 {
        risk_flags.push(MailRiskFlag::RemoteImage);
    }
    if external_links > 0
        || counts.get("iframe").copied().unwrap_or(0) > 0
        || counts.get("form").copied().unwrap_or(0) > 0
    {
        risk_flags.push(MailRiskFlag::SuspiciousLink);
    }

    let mut rewritten = strip_element(raw_html, "script");
    rewritten = strip_element(&rewritten, "style");
    rewritten = strip_element(&rewritten, "iframe");
    rewritten = strip_element(&rewritten, "object");
    rewritten = strip_element(&rewritten, "form");
    rewritten = rewrite_anchors(&rewritten);
    rewritten = strip_void_tags(
        &rewritten,
        &[
            "img", "link", "meta", "embed", "input", "button", "textarea", "select", "option",
        ],
    );

    let mut tags: HashSet<&str> = HashSet::new();
    for tag in [
        "p",
        "br",
        "div",
        "span",
        "strong",
        "b",
        "em",
        "i",
        "u",
        "s",
        "ul",
        "ol",
        "li",
        "blockquote",
        "pre",
        "code",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "hr",
        "table",
        "thead",
        "tbody",
        "tr",
        "td",
        "th",
        "caption",
        "dl",
        "dt",
        "dd",
        "a",
        "small",
        "sub",
        "sup",
        "mark",
        "figure",
        "figcaption",
    ] {
        tags.insert(tag);
    }
    let mut tag_attrs: HashMap<&str, HashSet<&str>> = HashMap::new();
    tag_attrs.insert("td", ["colspan", "rowspan"].into_iter().collect());
    tag_attrs.insert("th", ["colspan", "rowspan"].into_iter().collect());
    tag_attrs.insert("a", ["title"].into_iter().collect());

    let mut builder = ammonia::Builder::default();
    builder
        .tags(tags)
        .tag_attributes(tag_attrs)
        .generic_attributes(HashSet::new())
        .url_schemes(HashSet::new())
        .link_rel(None);
    let html = builder.clean(&rewritten).to_string();
    let plain_text = plain_text_from_html(&html);

    SanitizedContent {
        html,
        plain_text,
        blocked_items,
        blocked_resource_count,
        risk_flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count_of(items: &[MailBlockedResource], kind: &str) -> u32 {
        items
            .iter()
            .find(|item| item.kind == kind)
            .map(|item| item.count)
            .unwrap_or(0)
    }

    #[test]
    fn malicious_html_is_stripped_and_counted_exactly() {
        let html = r#"<html><head><style>body{background:url(https://evil.example/bg.png)}</style>
            <link rel="stylesheet" href="https://evil.example/x.css"><meta http-equiv="refresh" content="0;url=https://evil.example">
            </head><body onload="steal()">
            <script>alert('x')</script>
            <img src="https://track.example/pixel.png" width="1" height="1">
            <img src="/relative.png">
            <iframe src="https://evil.example/frame"></iframe>
            <form action="https://evil.example/post"><input name="q"></form>
            <object data="https://evil.example/o"></object>
            <embed src="https://evil.example/e">
            <a href="https://evil.example/verify?token=secret">Verify now</a>
            <p>Hello <b>world</b></p></body></html>"#;

        let result = sanitize_html(html);
        assert_eq!(count_of(&result.blocked_items, "script"), 1);
        assert_eq!(count_of(&result.blocked_items, "tracking_pixel"), 1);
        assert_eq!(count_of(&result.blocked_items, "relative_image"), 1);
        assert_eq!(count_of(&result.blocked_items, "iframe"), 1);
        assert_eq!(count_of(&result.blocked_items, "form"), 1);
        assert_eq!(count_of(&result.blocked_items, "object"), 1);
        assert_eq!(count_of(&result.blocked_items, "embed"), 1);
        assert_eq!(count_of(&result.blocked_items, "link"), 1);
        assert_eq!(count_of(&result.blocked_items, "meta"), 1);
        assert_eq!(count_of(&result.blocked_items, "css_url"), 1);
        assert_eq!(count_of(&result.blocked_items, "external_link"), 1);
        assert_eq!(count_of(&result.blocked_items, "event_handler"), 1);
        assert_eq!(result.blocked_resource_count, 12);

        assert!(!result.html.contains("<script"));
        assert!(!result.html.contains("<img"));
        assert!(!result.html.contains("<iframe"));
        assert!(!result.html.contains("<form"));
        assert!(!result.html.contains("href="));
        assert!(!result.html.contains("src="));
        assert!(!result.html.contains("style="));
        assert!(!result.html.contains("onload"));
        assert!(!result.html.contains("https://"));
        assert!(
            result.html.contains("[link: evil.example]"),
            "html={}",
            result.html
        );
        assert!(result.html.contains("Hello"));
        assert!(result.risk_flags.contains(&MailRiskFlag::TrackingPixel));
        assert!(result.risk_flags.contains(&MailRiskFlag::RemoteImage));
        assert!(result.risk_flags.contains(&MailRiskFlag::SuspiciousLink));
    }

    #[test]
    fn plain_text_has_no_markup_or_remote_urls() {
        let result = sanitize_html("<p>a &lt; b</p><img src=\"https://x.example/i.png\">");
        assert!(!result.plain_text.contains('<'));
        assert!(!result.plain_text.contains("https://"));
        assert_eq!(result.blocked_resource_count, 1);
    }
}
