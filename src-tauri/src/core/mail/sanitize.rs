//! 离线 HTML 白名单清洗与危险资源确定性计数。
//!
//! 2A 红线：远端图片 100% 封锁；`sanitized_html` 不得包含任何可导航的外部 URL。
//! 清洗顺序：
//! 1. 预扫描统计 `<script>/<img>/<iframe>/<form>/<object>/<embed>/<link>/<meta>`、
//!    CSS `url(...)`、`on*` 事件属性与外链 `<a href>`；
//! 2. 将 `<a href>` 改写为 `[link: domain]`，剥离危险元素；
//! 3. 交给 `ammonia` 严格白名单（无 `src`、无 `href`、无 `style`）。

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use html5ever::tendril::{StrTendril, TendrilSink};
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode};
use html5ever::{Attribute, LocalName, Namespace, QualName};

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

/// Ordered external `https://` image URLs, indexed by `data-av-img-slot`.
const MAX_REMOTE_IMAGE_SLOTS: usize = 64;

fn escape_html_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            ch if ch.is_control() => {}
            _ => out.push(ch),
        }
    }
    out
}

/// Final DOM-informed pass: allow only external https images, strip their
/// `src` (zero outbound loading), assign deterministic slot ids, and collect
/// the ordered URL list for opt-in remote image fetch.
fn rewrite_images_with_slots(html: &str) -> (String, Vec<String>) {
    let mut out = String::with_capacity(html.len());
    let mut urls: Vec<String> = Vec::new();
    let mut cursor = 0usize;
    while let Some(offset) = find_ci(html, "<img", cursor) {
        let name_end = offset + 4;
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
        let Some(end) = tag_end(html, name_end) else {
            cursor = html.len();
            break;
        };
        let tag = &html[offset..end + 1];
        let attrs = &tag[4..tag.len().saturating_sub(1)];
        let src = attr_value(attrs, "src").unwrap_or_default();
        let src = src.trim().trim_matches(['"', '\'']).trim();
        let valid = src
            .get(..8)
            .map(|prefix| prefix.eq_ignore_ascii_case("https://"))
            .unwrap_or(false)
            && !src.as_bytes().iter().any(|byte| {
                byte.is_ascii_control()
                    || byte.is_ascii_whitespace()
                    || matches!(*byte, b'"' | b'\'' | b'<' | b'>')
            });
        if valid {
            if urls.len() >= MAX_REMOTE_IMAGE_SLOTS {
                cursor = end + 1;
                continue;
            }
            let slot = urls.len();
            urls.push(src.to_string());
            out.push_str(&format!("<img data-av-img-slot=\"{slot}\""));
            if let Some(alt) = attr_value(attrs, "alt") {
                out.push_str(" alt=\"");
                out.push_str(&escape_html_attr(alt.trim()));
                out.push('"');
            }
            for dimension in ["width", "height"] {
                if let Some(value) = attr_value(attrs, dimension) {
                    if let Ok(parsed) = value.trim().parse::<u32>() {
                        out.push_str(&format!(" {dimension}=\"{parsed}\""));
                    }
                }
            }
            out.push('>');
        }
        cursor = end + 1;
    }
    out.push_str(&html[cursor..]);
    (out, urls)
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

/// 统计 CSS 文本中真实的 `url(...)` 函数数量。
///
/// 跳过注释与字符串字面量，并要求 `url` 前不是标识符字符，避免把
/// `myurl(` 或说明文字误计为远程资源。
fn count_css_urls(css: &str) -> u32 {
    let bytes = css.as_bytes();
    let mut cursor = 0usize;
    let mut count = 0u32;
    while cursor < bytes.len() {
        if bytes[cursor] == b'/' && bytes.get(cursor + 1) == Some(&b'*') {
            cursor += 2;
            while cursor + 1 < bytes.len()
                && !(bytes[cursor] == b'*' && bytes[cursor + 1] == b'/')
            {
                cursor += 1;
            }
            cursor = (cursor + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[cursor], b'"' | b'\'') {
            let quote = bytes[cursor];
            cursor += 1;
            while cursor < bytes.len() {
                if bytes[cursor] == b'\\' {
                    cursor = (cursor + 2).min(bytes.len());
                    continue;
                }
                if bytes[cursor] == quote {
                    cursor += 1;
                    break;
                }
                cursor += 1;
            }
            continue;
        }
        if cursor + 3 <= bytes.len()
            && bytes[cursor].eq_ignore_ascii_case(&b'u')
            && bytes[cursor + 1].eq_ignore_ascii_case(&b'r')
            && bytes[cursor + 2].eq_ignore_ascii_case(&b'l')
            && (cursor == 0
                || !bytes[cursor - 1].is_ascii_alphanumeric()
                    && !matches!(bytes[cursor - 1], b'_' | b'-'))
        {
            let mut open = cursor + 3;
            while open < bytes.len() && bytes[open].is_ascii_whitespace() {
                open += 1;
            }
            if bytes.get(open) == Some(&b'(') {
                let mut end = open + 1;
                let mut quote: Option<u8> = None;
                while end < bytes.len() {
                    let byte = bytes[end];
                    if let Some(q) = quote {
                        if byte == q {
                            quote = None;
                        }
                    } else if matches!(byte, b'"' | b'\'') {
                        quote = Some(byte);
                    } else if byte == b')' {
                        break;
                    }
                    end += 1;
                }
                let target = css[open + 1..end].trim();
                if !target.is_empty() {
                    count = count.saturating_add(1);
                }
                cursor = (end + 1).min(bytes.len());
                continue;
            }
        }
        cursor += 1;
    }
    count
}

#[derive(Debug)]
struct DomElemName(std::rc::Rc<QualName>);

impl html5ever::tree_builder::ElemName for DomElemName {
    fn ns(&self) -> &Namespace {
        &self.0.ns
    }

    fn local_name(&self) -> &LocalName {
        &self.0.local
    }
}

#[derive(Default)]
struct DomNode {
    name: Option<std::rc::Rc<QualName>>,
    attrs: Vec<Attribute>,
    text: Option<String>,
    children: Vec<DomHandle>,
    parent: Option<std::rc::Weak<RefCell<DomNode>>>,
}

type DomHandle = std::rc::Rc<RefCell<DomNode>>;

struct DomSink {
    document: DomHandle,
}

impl DomSink {
    fn new() -> Self {
        Self {
            document: std::rc::Rc::new(RefCell::new(DomNode::default())),
        }
    }
}

impl html5ever::tree_builder::TreeSink for DomSink {
    type Handle = DomHandle;
    type Output = Self;
    type ElemName<'a>
        = DomElemName
    where
        Self: 'a;

    fn finish(self) -> Self::Output {
        self
    }

    fn parse_error(&self, _msg: std::borrow::Cow<'static, str>) {}

    fn get_document(&self) -> Self::Handle {
        self.document.clone()
    }

    fn elem_name<'a>(&'a self, target: &'a Self::Handle) -> Self::ElemName<'a> {
        DomElemName(
            target
                .borrow()
                .name
                .clone()
                .expect("elem_name called on non-element"),
        )
    }

    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        _flags: ElementFlags,
    ) -> Self::Handle {
        std::rc::Rc::new(RefCell::new(DomNode {
            name: Some(std::rc::Rc::new(name)),
            attrs,
            ..DomNode::default()
        }))
    }

    fn create_comment(&self, _text: StrTendril) -> Self::Handle {
        std::rc::Rc::new(RefCell::new(DomNode::default()))
    }

    fn create_pi(&self, _target: StrTendril, _data: StrTendril) -> Self::Handle {
        std::rc::Rc::new(RefCell::new(DomNode::default()))
    }

    fn append(&self, parent: &Self::Handle, child: NodeOrText<Self::Handle>) {
        let mut parent_node = parent.borrow_mut();
        match child {
            NodeOrText::AppendNode(node) => {
                detach_node(&node);
                node.borrow_mut().parent = Some(std::rc::Rc::downgrade(parent));
                parent_node.children.push(node);
            }
            NodeOrText::AppendText(text) => {
                if let Some(last) = parent_node.children.last() {
                    let mut last_node = last.borrow_mut();
                    if last_node.name.is_none() {
                        last_node
                            .text
                            .get_or_insert_with(String::new)
                            .push_str(&text);
                        return;
                    }
                }
                parent_node.children.push(std::rc::Rc::new(RefCell::new(
                    DomNode {
                        text: Some(text.to_string()),
                        parent: Some(std::rc::Rc::downgrade(parent)),
                        ..DomNode::default()
                    },
                )));
            }
        }
    }

    fn append_based_on_parent_node(
        &self,
        element: &Self::Handle,
        prev_element: &Self::Handle,
        child: NodeOrText<Self::Handle>,
    ) {
        let has_parent = element.borrow().parent.is_some();
        if has_parent {
            self.append(element, child);
        } else {
            self.append(prev_element, child);
        }
    }

    fn append_before_sibling(
        &self,
        sibling: &Self::Handle,
        new_node: NodeOrText<Self::Handle>,
    ) {
        let Some(parent) = sibling
            .borrow()
            .parent
            .as_ref()
            .and_then(std::rc::Weak::upgrade)
        else {
            return;
        };
        let position = {
            let parent_node = parent.borrow();
            parent_node
                .children
                .iter()
                .position(|child| std::rc::Rc::ptr_eq(child, sibling))
                .unwrap_or(parent_node.children.len())
        };
        match new_node {
            NodeOrText::AppendNode(node) => {
                // 先脱离旧父节点，避免与下方 parent 的可变借用重叠（恶意嵌套可触发）。
                detach_node(&node);
                node.borrow_mut().parent = Some(std::rc::Rc::downgrade(&parent));
                parent.borrow_mut().children.insert(position, node);
            }
            NodeOrText::AppendText(text) => {
                let mut parent_node = parent.borrow_mut();
                if position > 0 {
                    let previous = parent_node.children[position - 1].clone();
                    let mut previous_node = previous.borrow_mut();
                    if previous_node.name.is_none() {
                        previous_node
                            .text
                            .get_or_insert_with(String::new)
                            .push_str(&text);
                        return;
                    }
                }
                parent_node.children.insert(
                    position,
                    std::rc::Rc::new(RefCell::new(DomNode {
                        text: Some(text.to_string()),
                        parent: Some(std::rc::Rc::downgrade(&parent)),
                        ..DomNode::default()
                    })),
                );
            }
        }
    }

    fn append_doctype_to_document(
        &self,
        _name: StrTendril,
        _public_id: StrTendril,
        _system_id: StrTendril,
    ) {
    }

    fn add_attrs_if_missing(&self, target: &Self::Handle, attrs: Vec<Attribute>) {
        let mut node = target.borrow_mut();
        for attr in attrs {
            if !node
                .attrs
                .iter()
                .any(|existing| existing.name == attr.name)
            {
                node.attrs.push(attr);
            }
        }
    }

    fn remove_from_parent(&self, target: &Self::Handle) {
        detach_node(target);
    }

    fn reparent_children(&self, node: &Self::Handle, new_parent: &Self::Handle) {
        let children: Vec<DomHandle> = node.borrow_mut().children.drain(..).collect();
        let mut parent_node = new_parent.borrow_mut();
        for child in children {
            child.borrow_mut().parent = Some(std::rc::Rc::downgrade(new_parent));
            parent_node.children.push(child);
        }
    }

    fn same_node(&self, x: &Self::Handle, y: &Self::Handle) -> bool {
        std::rc::Rc::ptr_eq(x, y)
    }

    fn set_quirks_mode(&self, _mode: QuirksMode) {}

    fn get_template_contents(&self, target: &Self::Handle) -> Self::Handle {
        target.clone()
    }

    fn is_mathml_annotation_xml_integration_point(&self, _handle: &Self::Handle) -> bool {
        false
    }
}

fn detach_node(node: &DomHandle) {
    let Some(parent) = node
        .borrow()
        .parent
        .as_ref()
        .and_then(std::rc::Weak::upgrade)
    else {
        return;
    };
    parent
        .borrow_mut()
        .children
        .retain(|child| !std::rc::Rc::ptr_eq(child, node));
    node.borrow_mut().parent = None;
}

#[derive(Default)]
struct DomStats {
    counts: HashMap<&'static str, u32>,
    external_links: u32,
    tracking_pixels: u32,
    relative_images: u32,
}

impl DomStats {
    fn bump(&mut self, kind: &'static str) {
        *self.counts.entry(kind).or_default() += 1;
    }
}

fn dom_attr<'a>(node: &'a DomNode, name: &str) -> Option<&'a str> {
    node.attrs
        .iter()
        .find(|attr| (&*attr.name.local).eq_ignore_ascii_case(name))
        .map(|attr| attr.value.as_ref())
}

fn dangerous_url(value: &str) -> bool {
    let lower = value.trim_start().to_ascii_lowercase();
    lower.starts_with("javascript:")
        || lower.starts_with("vbscript:")
        || lower.starts_with("data:text/html")
        || lower.starts_with("file:")
}

fn is_remote_url(value: &str) -> bool {
    let lower = value.trim().to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://") || lower.starts_with("//")
}

fn collect_dom_stats(root: &DomHandle) -> DomStats {
    let mut stats = DomStats::default();
    let mut stack = vec![root.clone()];
    while let Some(handle) = stack.pop() {
        let node = handle.borrow();
        if let Some(name) = &node.name {
            let tag = (&*name.local).to_ascii_lowercase();
            match tag.as_str() {
                "script" => stats.bump("script"),
                "iframe" => stats.bump("iframe"),
                "form" => stats.bump("form"),
                "object" => stats.bump("object"),
                "embed" => stats.bump("embed"),
                "link" => stats.bump("link"),
                "meta" => stats.bump("meta"),
                "img" => {
                    if let Some(src) = dom_attr(&node, "src") {
                        let width = dom_attr(&node, "width")
                            .and_then(|value| value.trim().parse::<u32>().ok());
                        let height = dom_attr(&node, "height")
                            .and_then(|value| value.trim().parse::<u32>().ok());
                        if width == Some(1) && height == Some(1) {
                            stats.tracking_pixels = stats.tracking_pixels.saturating_add(1);
                            stats.bump("tracking_pixel");
                        } else if is_remote_url(src) {
                            stats.bump("remote_image");
                        } else {
                            stats.relative_images = stats.relative_images.saturating_add(1);
                            stats.bump("relative_image");
                        }
                    }
                }
                "a" => {
                    if let Some(href) = dom_attr(&node, "href") {
                        if is_remote_url(href) {
                            stats.external_links = stats.external_links.saturating_add(1);
                            stats.bump("external_link");
                        }
                    }
                }
                "style" => {
                    let mut css = String::new();
                    for child in &node.children {
                        if let Some(text) = &child.borrow().text {
                            css.push_str(text);
                        }
                    }
                    let urls = count_css_urls(&css);
                    if urls > 0 {
                        *stats.counts.entry("css_url").or_default() += urls;
                    }
                }
                _ => {}
            }

            for attr in &node.attrs {
                let attr_name = (&*attr.name.local).to_ascii_lowercase();
                if attr_name.len() > 2
                    && attr_name.starts_with("on")
                    && attr_name.as_bytes()[2].is_ascii_alphanumeric()
                {
                    stats.bump("event_handler");
                }
                if attr_name == "style" {
                    let urls = count_css_urls(attr.value.as_ref());
                    if urls > 0 {
                        *stats.counts.entry("css_url").or_default() += urls;
                    }
                }
                if matches!(
                    attr_name.as_str(),
                    "href" | "src" | "action" | "formaction" | "data" | "poster" | "background"
                ) && dangerous_url(attr.value.as_ref())
                {
                    stats.bump("dangerous_protocol");
                }
            }
        }
        for child in &node.children {
            stack.push(child.clone());
        }
    }
    stats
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

#[allow(dead_code)]
pub fn sanitize_html(raw_html: &str) -> SanitizedContent {
    sanitize_html_with_slots(raw_html).0
}

pub fn sanitize_html_with_slots(
    raw_html: &str,
) -> (SanitizedContent, Vec<String>, String) {
    // 关键：先按 HTML5 规范构建真实 DOM，再遍历元素/属性/文本统计。
    // 文本里的 `&lt;img ...&gt;`、脚本内容里的假标签、畸形嵌套都不会被误计。
    let dom = html5ever::parse_document(DomSink::new(), Default::default()).one(raw_html.to_string());
    let stats = collect_dom_stats(&dom.document);
    let counts = stats.counts;
    let external_links = stats.external_links;
    let tracking_pixels = stats.tracking_pixels;
    let relative_images = stats.relative_images;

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
            "link", "meta", "embed", "input", "button", "textarea", "select", "option",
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
        "img",
    ] {
        tags.insert(tag);
    }
    let mut tag_attrs: HashMap<&str, HashSet<&str>> = HashMap::new();
    tag_attrs.insert("td", ["colspan", "rowspan"].into_iter().collect());
    tag_attrs.insert(
        "img",
        ["src", "alt", "width", "height"].into_iter().collect(),
    );
    tag_attrs.insert("th", ["colspan", "rowspan"].into_iter().collect());
    tag_attrs.insert("a", ["title"].into_iter().collect());

    let mut builder = ammonia::Builder::default();
    builder
        .tags(tags)
        .tag_attributes(tag_attrs)
        .generic_attributes(HashSet::new())
        .url_schemes(["https"].into_iter().collect())
        .link_rel(None);
    let cleaned = builder.clean(&rewritten).to_string();
    let (html, remote_image_urls) = rewrite_images_with_slots(&cleaned);
    let plain_text = plain_text_from_html(&html);
    let sanitized_html_sha256 = crate::core::crypto::sha256_hex(html.as_bytes());

    (
        SanitizedContent {
            html,
            plain_text,
            blocked_items,
            blocked_resource_count,
            risk_flags,
        },
        remote_image_urls,
        sanitized_html_sha256,
    )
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

        let (result, remote_image_urls, _) = sanitize_html_with_slots(html);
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
        assert!(result.html.contains("<img data-av-img-slot=\"0\""));
        assert!(!result.html.contains("<iframe"));
        assert!(!result.html.contains("<form"));
        assert!(!result.html.contains("href="));
        assert!(!result.html.contains("src="));
        assert!(!result.html.contains("style="));
        assert!(!result.html.contains("onload"));
        assert!(!result.html.contains("https://"));
        assert_eq!(remote_image_urls.len(), 1);
        assert_eq!(
            remote_image_urls[0],
            "https://track.example/pixel.png"
        );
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

    #[test]
    fn html5_dom_counts_only_real_elements_attributes_and_css() {
        let html = r#"<div>
            <p>Literal text: &lt;img src="https://fake.example/text.png"&gt;</p>
            <script>var fake = '<img src="https://fake.example/script.png">';</script>
            <img src="https://track.example/pixel.png" width="1" height="1">
            <style>
                /* url(https://comment.example/ignored.png) */
                .bg { background: url("https://css.example/real.png"); }
            </style>
            <div style="background-image:url(https://inline.example/real.png)" onclick="steal()"></div>
            <a href="javascript:alert(1)">bad</a>
        </div>"#;
        let result = sanitize_html(html);

        assert_eq!(count_of(&result.blocked_items, "script"), 1);
        assert_eq!(count_of(&result.blocked_items, "tracking_pixel"), 1);
        assert_eq!(count_of(&result.blocked_items, "remote_image"), 0);
        assert_eq!(count_of(&result.blocked_items, "css_url"), 2);
        assert_eq!(count_of(&result.blocked_items, "event_handler"), 1);
        assert_eq!(count_of(&result.blocked_items, "dangerous_protocol"), 1);
        assert_eq!(count_of(&result.blocked_items, "external_link"), 0);
        assert_eq!(result.blocked_resource_count, 6);
        assert!(!result.html.contains("javascript:"));
    }

    #[test]
    fn style_raw_text_cannot_smuggle_elements() {
        let result = sanitize_html(
            "<style><img src=\"https://evil.example/pixel.png\"></style><p>safe</p>",
        );
        assert_eq!(count_of(&result.blocked_items, "remote_image"), 0);
        assert_eq!(count_of(&result.blocked_items, "tracking_pixel"), 0);
        assert_eq!(result.blocked_resource_count, 0);
        assert!(result.html.contains("safe"));
    }

    #[test]
    fn attacker_slot_attrs_and_data_src_are_replaced_not_trusted() {
        let (result, remote_image_urls, sanitized_html_sha256) = sanitize_html_with_slots(
            "<img id=\"x\" name=\"y\" srcset=\"https://evil.example/2x.png\" \
             data-av-img-slot=\"99\" src=\"data:image/png;base64,AAAA\">\
             <img src=\"https://cdn.example/a.png\" alt=\"A &amp; B\" width=\"32\" height=\"16\">\
             <img src=\"http://plain.example/insecure.png\">\
             <img src=\"https://cdn.example/b.png\">",
        );
        assert!(!result.html.contains("id="));
        assert!(!result.html.contains("name="));
        assert!(!result.html.contains("srcset="));
        assert!(!result.html.contains("data:image"));
        assert!(!result.html.contains("http://plain.example"));
        assert_eq!(
            remote_image_urls,
            vec![
                "https://cdn.example/a.png".to_string(),
                "https://cdn.example/b.png".to_string()
            ]
        );
        assert!(result
            .html
            .contains("<img data-av-img-slot=\"0\" alt=\"A &amp; B\" width=\"32\" height=\"16\">"));
        assert!(result.html.contains("<img data-av-img-slot=\"1\">"));
        assert!(!result.html.contains("data-av-img-slot=\"99\""));
        assert_eq!(sanitized_html_sha256.len(), 64);
        assert!(sanitized_html_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()));
        assert_eq!(
            sanitized_html_sha256,
            crate::core::crypto::sha256_hex(result.html.as_bytes())
        );
    }
}
