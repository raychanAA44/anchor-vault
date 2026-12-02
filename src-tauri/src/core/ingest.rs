//! WO-003 纯离线导入解析器：Excel/CSV 表格与剪贴板文本 → 暂存提案。
//!
//! 零网络：表格仅用 `calamine`（xlsx/xls/xlsb/ods）与 `csv` 两个本地解析库；
//! 粘贴解析只用标准库字符扫描，不引入正则引擎。
//! 本模块只生成 `MutationProposal`，绝不触碰 `GraphStore` 与 `VaultStorage`。
//!
//! V0.1 冻结夹具：生产启动路径不引用本模块，仅保留表格/粘贴确定性解析回归。

#![allow(dead_code)] // 冻结测试夹具：保留表格/粘贴确定性解析回归，生产启动路径不引用。

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use calamine::{open_workbook_auto, Data, Reader};

use crate::core::graph::GraphStore;
use crate::core::models::{
    AccountMeta, AccountStatus, MutationProposal, NodeType, ProposalSource, SuggestedColumnKind,
    TablePreview, VaultEdge, VaultNode,
};

/// 预览样例行上限。
const SAMPLE_ROWS: usize = 5;
/// 主轴列缺失时的兜底提示。
const EMAIL_KEYWORDS: [&str; 3] = ["邮箱", "email", "mail"];

// --- 表格读取 ---

/// 归一化后的原始表格：表头、嗅探建议（按列索引）与数据行。
struct TableData {
    headers: Vec<String>,
    suggested: Vec<SuggestedColumnKind>,
    rows: Vec<Vec<String>>,
}

/// 预览表格：表头、前 5 行样例、数据行总数与列类型推荐。
pub fn preview_table(file_path: &Path) -> Result<TablePreview, String> {
    let table = read_table(file_path)?;
    let suggested_mapping = table
        .headers
        .iter()
        .zip(table.suggested.iter())
        .map(|(header, kind)| (header.clone(), *kind))
        .collect();
    Ok(TablePreview {
        headers: table.headers.clone(),
        sample_rows: table.rows.iter().take(SAMPLE_ROWS).cloned().collect(),
        total_rows: table.rows.len(),
        suggested_mapping,
    })
}

fn read_table(path: &Path) -> Result<TableData, String> {
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut rows = match extension.as_str() {
        "csv" => read_csv_rows(path)?,
        "xlsx" | "xls" | "xlsm" | "xlsb" | "ods" => read_workbook_rows(path)?,
        _ => {
            return Err(format!(
                "unsupported table extension for {}: expected csv/xlsx/xls",
                path.display()
            ))
        }
    };
    normalize_table(&mut rows)
}

fn read_csv_rows(path: &Path) -> Result<Vec<Vec<String>>, String> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_path(path)
        .map_err(|err| format!("failed to open csv {}: {err}", path.display()))?;
    let mut rows = Vec::new();
    for record in reader.records() {
        let record =
            record.map_err(|err| format!("failed to read csv {}: {err}", path.display()))?;
        rows.push(record.iter().map(|cell| cell.trim().to_string()).collect());
    }
    Ok(rows)
}

fn read_workbook_rows(path: &Path) -> Result<Vec<Vec<String>>, String> {
    let mut workbook = open_workbook_auto(path)
        .map_err(|err| format!("failed to open workbook {}: {err}", path.display()))?;
    let mut last_error: Option<String> = None;
    for name in workbook.sheet_names() {
        match workbook.worksheet_range(&name) {
            Ok(range) => {
                let rows: Vec<Vec<String>> = range
                    .rows()
                    .map(|row| row.iter().map(cell_to_string).collect())
                    .collect();
                if rows
                    .iter()
                    .any(|row| row.iter().any(|cell| !cell.is_empty()))
                {
                    return Ok(rows);
                }
            }
            Err(err) => {
                last_error = Some(format!(
                    "failed to read sheet {name} in {}: {err}",
                    path.display()
                ))
            }
        }
    }
    Err(last_error
        .unwrap_or_else(|| format!("workbook {} has no non-empty worksheet", path.display())))
}

fn cell_to_string(cell: &Data) -> String {
    match cell {
        Data::Empty => String::new(),
        Data::String(text) => text.trim().to_string(),
        Data::Int(value) => value.to_string(),
        Data::Float(value) => {
            if value.fract() == 0.0 && value.abs() < 1e15 {
                format!("{}", *value as i64)
            } else {
                format!("{value}")
            }
        }
        Data::Bool(value) => value.to_string(),
        other => other.to_string().trim().to_string(),
    }
}

/// 去空行、修剪尾部空列、表头去重（空表头生成占位列名并建议忽略）。
fn normalize_table(rows: &mut Vec<Vec<String>>) -> Result<TableData, String> {
    rows.retain(|row| row.iter().any(|cell| !cell.trim().is_empty()));
    if rows.is_empty() {
        return Err("table is empty".to_string());
    }
    let width = rows.iter().map(Vec::len).max().unwrap_or(0);
    if width == 0 {
        return Err("table is empty".to_string());
    }

    let mut headers = Vec::with_capacity(width);
    let mut suggested = Vec::with_capacity(width);
    let mut seen: HashSet<String> = HashSet::new();
    for index in 0..width {
        let raw = rows[0]
            .get(index)
            .map(|cell| cell.trim().trim_start_matches('\u{feff}').to_string())
            .unwrap_or_default();
        suggested.push(sniff_header(&raw));
        let mut header = if raw.is_empty() {
            format!("列{}", index + 1)
        } else {
            raw
        };
        if !seen.insert(header.clone()) {
            let mut suffix = 2usize;
            while !seen.insert(format!("{header} #{suffix}")) {
                suffix += 1;
            }
            header = format!("{header} #{suffix}");
        }
        headers.push(header);
    }

    let mut data = Vec::with_capacity(rows.len().saturating_sub(1));
    for row in rows.iter().skip(1) {
        let mut cells: Vec<String> = (0..width)
            .map(|index| {
                row.get(index)
                    .map(|cell| cell.trim().to_string())
                    .unwrap_or_default()
            })
            .collect();
        while cells.last().is_some_and(|cell| cell.is_empty()) {
            cells.pop();
        }
        if cells.is_empty() {
            continue;
        }
        data.push(cells);
    }

    Ok(TableData {
        headers,
        suggested,
        rows: data,
    })
}

fn sniff_header(header: &str) -> SuggestedColumnKind {
    let lower = header.trim().to_lowercase();
    if lower.is_empty() {
        return SuggestedColumnKind::Ignore;
    }
    if EMAIL_KEYWORDS
        .into_iter()
        .any(|keyword| lower.contains(keyword))
    {
        SuggestedColumnKind::Email
    } else if ["user", "使用者", "谁在用", "owner"]
        .into_iter()
        .any(|keyword| lower.contains(keyword))
    {
        SuggestedColumnKind::User
    } else if ["银行卡", "card", "卡"]
        .into_iter()
        .any(|keyword| lower.contains(keyword))
    {
        SuggestedColumnKind::Card
    } else {
        SuggestedColumnKind::Platform
    }
}

fn kind_from_mapping(value: &str) -> SuggestedColumnKind {
    match value.trim().to_lowercase().as_str() {
        "email" => SuggestedColumnKind::Email,
        "user" => SuggestedColumnKind::User,
        "card" => SuggestedColumnKind::Card,
        "platform" => SuggestedColumnKind::Platform,
        _ => SuggestedColumnKind::Ignore,
    }
}

fn cell<'a>(row: &'a [String], index: usize) -> &'a str {
    row.get(index).map(String::as_str).unwrap_or_default()
}

// --- 表格 → 提案 ---

/// 按用户确认的列映射批量生成节点与交叉边提案（含 OUT 自动识别）。
pub fn build_table_proposal(
    file_path: &Path,
    mapping: &HashMap<String, String>,
    existing: &GraphStore,
) -> Result<MutationProposal, String> {
    let table = read_table(file_path)?;
    if table.rows.is_empty() {
        return Err("table has no data rows".to_string());
    }

    let kinds: Vec<SuggestedColumnKind> = table
        .headers
        .iter()
        .zip(table.suggested.iter())
        .map(|(header, sniffed)| {
            mapping
                .get(header)
                .map(|value| kind_from_mapping(value))
                .unwrap_or(*sniffed)
        })
        .collect();

    let email_columns: Vec<usize> = columns_of(&kinds, SuggestedColumnKind::Email);
    let Some(&email_column) = email_columns.first() else {
        return Err("table mapping requires one email column".to_string());
    };
    let user_column = columns_of(&kinds, SuggestedColumnKind::User)
        .first()
        .copied();
    let card_columns = columns_of(&kinds, SuggestedColumnKind::Card);
    let platform_columns = columns_of(&kinds, SuggestedColumnKind::Platform);

    let mut builder = ProposalBuilder::new(existing);
    if platform_columns.is_empty() {
        builder
            .warnings
            .push("表格映射中没有 platform 列，本次仅导入轴心资产节点".to_string());
    }
    let mut out_rows = 0usize;

    for (index, row) in table.rows.iter().enumerate() {
        let raw_email = cell(row, email_column);
        if raw_email.is_empty() {
            continue;
        }
        let (clean_email, hub_out) = strip_out_suffix(raw_email);
        if clean_email.is_empty() {
            continue;
        }
        if hub_out {
            out_rows += 1;
            builder.warnings.push(format!(
                "第 {} 行邮箱 `{}` 含 OUT 尾缀，已剥离为 `{}` 并置为 out",
                index + 2,
                raw_email,
                clean_email
            ));
        }
        let hub_status = if hub_out {
            AccountStatus::Out
        } else {
            AccountStatus::Active
        };
        let hub_id = builder.node(NodeType::Email, &clean_email, hub_status);

        let mut linked: Vec<String> = Vec::new();
        if let Some(column) = user_column {
            let name = cell(row, column);
            if !name.is_empty() {
                let id = builder.node(NodeType::Person, name, AccountStatus::Active);
                push_unique(&mut linked, id);
            }
        }
        for &column in &card_columns {
            let card = cell(row, column);
            if !card.is_empty() {
                let id = builder.node(NodeType::Card, card, AccountStatus::Active);
                push_unique(&mut linked, id);
            }
        }

        for &column in &platform_columns {
            let text = cell(row, column);
            if text.is_empty() {
                continue;
            }
            let header = table.headers[column].as_str();
            let platform_id = builder.node(NodeType::Platform, header, AccountStatus::Active);
            let status = if hub_out {
                AccountStatus::Out
            } else {
                status_from_cell(text)
            };
            if status != AccountStatus::Active {
                builder.warnings.push(format!(
                    "第 {} 行 `{}` 标记为 {}",
                    index + 2,
                    header,
                    status_label(status)
                ));
            }
            builder.edge(
                &hub_id,
                &platform_id,
                status,
                Some(text.to_string()),
                &linked,
            );
        }
    }

    if builder.is_empty() {
        return Err("no importable rows found in table".to_string());
    }
    let summary = format!(
        "表格导入 · {} 行 · 新增节点 {} / 更新节点 {} / 新增边 {} / 更新边 {} / OUT 行 {}",
        table.rows.len(),
        builder.add_nodes.len(),
        builder.update_nodes.len(),
        builder.add_edges.len(),
        builder.update_edges.len(),
        out_rows
    );
    Ok(builder.finish(ProposalSource::ExcelImport, summary))
}

fn columns_of(kinds: &[SuggestedColumnKind], target: SuggestedColumnKind) -> Vec<usize> {
    kinds
        .iter()
        .enumerate()
        .filter(|(_, kind)| **kind == target)
        .map(|(index, _)| index)
        .collect()
}

fn push_unique(list: &mut Vec<String>, value: String) {
    if !list.iter().any(|item| item == &value) {
        list.push(value);
    }
}

/// 剥离邮箱末尾的 `OUT` 尾缀（大小写不敏感，允许 `xxx OUT` / `xxxOUT`）。
fn strip_out_suffix(raw: &str) -> (String, bool) {
    let trimmed = raw.trim();
    if trimmed.len() > 3 {
        if let Some(tail) = trimmed.get(trimmed.len() - 3..) {
            if tail.eq_ignore_ascii_case("out") {
                let head = trimmed[..trimmed.len() - 3].trim_end();
                if !head.is_empty() {
                    return (head.to_string(), true);
                }
            }
        }
    }
    (trimmed.to_string(), false)
}

/// 单元格备注 → 账号状态。
fn status_from_cell(text: &str) -> AccountStatus {
    let lower = text.to_lowercase();
    if lower.contains("申诉") || lower.contains("case-") {
        AccountStatus::Appealing
    } else if lower.contains("冷却") {
        AccountStatus::Cooldown
    } else if lower.contains("封禁") || lower.contains("停用") || lower.contains("out") {
        AccountStatus::Out
    } else {
        AccountStatus::Active
    }
}

fn status_label(status: AccountStatus) -> &'static str {
    match status {
        AccountStatus::Active => "active",
        AccountStatus::Cooldown => "cooldown",
        AccountStatus::Appealing => "appealing",
        AccountStatus::Out => "out",
        AccountStatus::Migrated => "migrated",
    }
}

// --- 提案累积器 ---

struct ProposalBuilder {
    existing_nodes: HashMap<(NodeType, String), VaultNode>,
    existing_edges: HashMap<(String, String), VaultEdge>,
    used_ids: HashSet<String>,
    staged_nodes: HashMap<(NodeType, String), String>,
    staged_edges: HashMap<(String, String), usize>,
    add_nodes: Vec<VaultNode>,
    update_nodes: Vec<VaultNode>,
    add_edges: Vec<VaultEdge>,
    update_edges: Vec<VaultEdge>,
    warnings: Vec<String>,
}

impl ProposalBuilder {
    fn new(existing: &GraphStore) -> Self {
        let doc = existing.to_doc();
        let mut existing_nodes = HashMap::new();
        let mut used_ids = HashSet::new();
        for node in doc.nodes {
            existing_nodes.insert(
                (node.node_type, node.label.trim().to_lowercase()),
                node.clone(),
            );
            used_ids.insert(node.id.clone());
        }
        let mut existing_edges = HashMap::new();
        for edge in doc.edges {
            existing_edges.insert(
                (edge.source_hub_id.clone(), edge.platform_id.clone()),
                edge.clone(),
            );
            used_ids.insert(edge.id.clone());
        }
        Self {
            existing_nodes,
            existing_edges,
            used_ids,
            staged_nodes: HashMap::new(),
            staged_edges: HashMap::new(),
            add_nodes: Vec::new(),
            update_nodes: Vec::new(),
            add_edges: Vec::new(),
            update_edges: Vec::new(),
            warnings: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.add_nodes.is_empty()
            && self.update_nodes.is_empty()
            && self.add_edges.is_empty()
            && self.update_edges.is_empty()
    }

    /// 落定节点 ID：已存在同 label 则复用其 ID，否则生成不冲突的规范 ID。
    fn node(&mut self, node_type: NodeType, label: &str, status: AccountStatus) -> String {
        let label = label.trim();
        let key = (node_type, label.to_lowercase());
        if let Some(existing) = self.existing_nodes.get(&key) {
            let mut merged = existing.clone();
            merged.status = existing.status.keep_worst(status);
            let id = merged.id.clone();
            if &merged != existing {
                self.stage_update_node(merged);
            }
            return id;
        }
        if let Some(id) = self.staged_nodes.get(&key) {
            let id = id.clone();
            if let Some(node) = self.add_nodes.iter_mut().find(|node| node.id == id) {
                node.status = node.status.keep_worst(status);
            }
            return id;
        }
        let id = self.reserve(unique_node_id(node_type, label));
        let node = VaultNode {
            id: id.clone(),
            node_type,
            label: label.to_string(),
            alias_l0: alias_l0(node_type, label),
            status,
            isolation_group: None,
            region_tag: None,
            attrs: HashMap::new(),
            cold_ref: None,
        };
        self.staged_nodes.insert(key, id.clone());
        self.add_nodes.push(node);
        id
    }

    /// 落定边：已存在同 (hub, platform) 则合并进 update，否则新建。
    fn edge(
        &mut self,
        hub_id: &str,
        platform_id: &str,
        status: AccountStatus,
        notes: Option<String>,
        linked: &[String],
    ) {
        let key = (hub_id.to_string(), platform_id.to_string());
        if let Some(existing) = self.existing_edges.get(&key) {
            let mut merged = existing.clone();
            merged.status = existing.status.keep_worst(status);
            for asset in linked {
                if !merged.linked_asset_ids.iter().any(|item| item == asset) {
                    merged.linked_asset_ids.push(asset.clone());
                }
            }
            if merged.account_meta.notes.is_none() {
                merged.account_meta.notes = notes;
            }
            if &merged != existing {
                self.stage_update_edge(merged);
            }
            return;
        }
        if let Some(&index) = self.staged_edges.get(&key) {
            let edge = &mut self.add_edges[index];
            edge.status = edge.status.keep_worst(status);
            for asset in linked {
                if !edge.linked_asset_ids.iter().any(|item| item == asset) {
                    edge.linked_asset_ids.push(asset.clone());
                }
            }
            if edge.account_meta.notes.is_none() {
                edge.account_meta.notes = notes;
            }
            return;
        }
        let id = self.reserve(unique_edge_id(hub_id, platform_id));
        let edge = VaultEdge {
            id,
            source_hub_id: hub_id.to_string(),
            platform_id: platform_id.to_string(),
            linked_asset_ids: linked.to_vec(),
            status,
            account_meta: AccountMeta {
                notes,
                ..Default::default()
            },
            incidents: Vec::new(),
            runtime_secrets: Vec::new(),
            session_binding: None,
        };
        self.staged_edges.insert(key, self.add_edges.len());
        self.add_edges.push(edge);
    }

    fn stage_update_node(&mut self, node: VaultNode) {
        if let Some(slot) = self.update_nodes.iter_mut().find(|item| item.id == node.id) {
            *slot = node;
        } else {
            self.update_nodes.push(node);
        }
    }

    fn stage_update_edge(&mut self, edge: VaultEdge) {
        if let Some(slot) = self.update_edges.iter_mut().find(|item| item.id == edge.id) {
            *slot = edge;
        } else {
            self.update_edges.push(edge);
        }
    }

    fn reserve(&mut self, base: String) -> String {
        let mut candidate = base.clone();
        let mut suffix = 2usize;
        while self.used_ids.contains(&candidate) {
            candidate = format!("{base}_{suffix}");
            suffix += 1;
        }
        self.used_ids.insert(candidate.clone());
        candidate
    }

    fn finish(self, source: ProposalSource, summary: String) -> MutationProposal {
        MutationProposal {
            id: next_proposal_id(),
            source,
            summary,
            created_at: unix_millis(),
            add_nodes: self.add_nodes,
            update_nodes: self.update_nodes,
            add_edges: self.add_edges,
            update_edges: self.update_edges,
            warnings: self.warnings,
        }
    }
}

// --- 剪贴板 → 提案 ---

/// 从乱序粘贴文本中提取邮箱、手机号、银行卡与 IPv4，生成候选节点提案。
pub fn build_paste_proposal(
    raw_text: &str,
    existing: &GraphStore,
) -> Result<MutationProposal, String> {
    let trimmed = raw_text.trim();
    if trimmed.is_empty() {
        return Err("paste text is empty".to_string());
    }
    let chars: Vec<char> = trimmed.chars().collect();
    let mut taken = vec![false; chars.len()];
    let mut builder = ProposalBuilder::new(existing);

    // 1) 邮箱：以 `@` 为中心向两侧扩展。
    for at in 0..chars.len() {
        if chars[at] != '@' || taken[at] {
            continue;
        }
        let mut start = at;
        while start > 0 && is_email_local(chars[start - 1]) {
            start -= 1;
        }
        let mut end = at + 1;
        while end < chars.len() && is_email_domain(chars[end]) {
            end += 1;
        }
        let candidate: String = chars[start..end].iter().collect();
        if let Some(email) = normalize_email(&candidate) {
            for flag in &mut taken[start..end] {
                *flag = true;
            }
            builder.node(NodeType::Email, &email, AccountStatus::Active);
        }
    }

    // 2) 带 `+` 的国际号码：贪婪吃 digits/space/-/().
    let mut index = 0;
    while index < chars.len() {
        let is_plus_phone = chars[index] == '+'
            && !taken[index]
            && chars
                .get(index + 1)
                .is_some_and(|next| next.is_ascii_digit());
        if !is_plus_phone {
            index += 1;
            continue;
        }
        let mut cursor = index + 1;
        let mut digits = String::new();
        while cursor < chars.len() && matches!(chars[cursor], '0'..='9' | ' ' | '-' | '(' | ')') {
            if chars[cursor].is_ascii_digit() {
                digits.push(chars[cursor]);
            }
            cursor += 1;
        }
        if (7..=15).contains(&digits.len()) {
            let label = normalize_phone(&chars[index..cursor]);
            for flag in &mut taken[index..cursor] {
                *flag = true;
            }
            builder.node(NodeType::Phone, &label, AccountStatus::Active);
        }
        index = cursor.max(index + 1);
    }

    // 3) 脱敏卡尾号：`*4829` / `Visa *4829`。
    for star in 0..chars.len() {
        if chars[star] != '*' || taken[star] {
            continue;
        }
        let tail: String = chars[star + 1..]
            .iter()
            .take_while(|ch| ch.is_ascii_digit())
            .collect();
        if tail.len() != 4 {
            continue;
        }
        let after = star + 5;
        if chars.get(after).is_some_and(|ch| ch.is_ascii_digit()) {
            continue;
        }
        let mut brand_start = star;
        while brand_start > 0 && chars[brand_start - 1] == ' ' {
            brand_start -= 1;
        }
        let brand_end = brand_start;
        while brand_start > 0 && chars[brand_start - 1].is_ascii_alphabetic() {
            brand_start -= 1;
        }
        let brand: String = chars[brand_start..brand_end].iter().collect();
        let label = if brand.is_empty() {
            format!("*{tail}")
        } else {
            format!("{brand} *{tail}")
        };
        for flag in &mut taken[star..=star + 4] {
            *flag = true;
        }
        builder
            .warnings
            .push(format!("银行卡 `{label}` 仅为脱敏尾号，无法还原完整卡号"));
        builder.node(NodeType::Card, &label, AccountStatus::Active);
    }

    // 4) 纯数字组：IPv4 / 16 位卡 / 11 位手机。
    let mut index = 0;
    while index < chars.len() {
        if taken[index] || !chars[index].is_ascii_digit() {
            index += 1;
            continue;
        }
        let (groups, separators, end) = collect_number(&chars, index, &taken);
        if groups.is_empty() {
            index += 1;
            continue;
        }
        let digits: String = groups.concat();
        let dotted_quad = groups.len() == 4
            && separators.iter().all(|sep| *sep == '.')
            && groups
                .iter()
                .all(|group| group.len() <= 3 && group.parse::<u8>().is_ok());
        if dotted_quad {
            for flag in &mut taken[index..end] {
                *flag = true;
            }
            builder.node(NodeType::Proxy, &groups.join("."), AccountStatus::Active);
        } else if digits.len() == 16 {
            for flag in &mut taken[index..end] {
                *flag = true;
            }
            builder.node(NodeType::Card, &digits, AccountStatus::Active);
        } else if digits.len() == 11
            || (digits.len() >= 7 && digits.len() <= 15 && groups.len() <= 2)
        {
            for flag in &mut taken[index..end] {
                *flag = true;
            }
            builder.node(NodeType::Phone, &digits, AccountStatus::Active);
        }
        index = end.max(index + 1);
    }

    if builder.add_nodes.is_empty() && builder.update_nodes.is_empty() {
        return Err("no recognizable asset found in paste text".to_string());
    }
    let mut emails = 0usize;
    let mut phones = 0usize;
    let mut cards = 0usize;
    let mut ips = 0usize;
    for node in &builder.add_nodes {
        match node.node_type {
            NodeType::Email => emails += 1,
            NodeType::Phone => phones += 1,
            NodeType::Card => cards += 1,
            NodeType::Proxy => ips += 1,
            _ => {}
        }
    }
    let summary = format!(
        "剪贴板解析 · 邮箱 {emails} / 手机 {phones} / 银行卡 {cards} / IPv4 {ips} · 新增节点 {}",
        builder.add_nodes.len()
    );
    Ok(builder.finish(ProposalSource::SmartPaste, summary))
}

fn is_email_local(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '%' | '+' | '-')
}

fn is_email_domain(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-')
}

fn normalize_email(candidate: &str) -> Option<String> {
    let trimmed = candidate.trim_matches(|ch: char| matches!(ch, '.' | '-' | '_'));
    let (local, domain) = trimmed.split_once('@')?;
    if local.is_empty() || domain.contains('@') {
        return None;
    }
    let (_, tld) = domain.rsplit_once('.')?;
    if tld.len() < 2 || !tld.chars().all(|ch| ch.is_ascii_alphabetic()) {
        return None;
    }
    Some(format!(
        "{}@{}",
        local.to_lowercase(),
        domain.to_lowercase()
    ))
}

fn normalize_phone(chars: &[char]) -> String {
    let raw: String = chars.iter().collect();
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed
        .trim_matches(|ch: char| matches!(ch, ' ' | '-' | '(' | ')'))
        .to_string()
}

/// 收集被空格/短横/点分隔的数字组，返回（数字组，分隔符，结束索引）。
fn collect_number(chars: &[char], start: usize, taken: &[bool]) -> (Vec<String>, Vec<char>, usize) {
    let mut groups: Vec<String> = Vec::new();
    let mut separators: Vec<char> = Vec::new();
    let mut index = start;
    loop {
        let mut group = String::new();
        while index < chars.len() && chars[index].is_ascii_digit() && !taken[index] {
            group.push(chars[index]);
            index += 1;
        }
        if group.is_empty() {
            break;
        }
        groups.push(group);

        let mut cursor = index;
        let mut separator: Option<char> = None;
        while cursor < chars.len() && matches!(chars[cursor], ' ' | '-' | '.') {
            if chars[cursor] != ' ' {
                if separator.is_some() {
                    break;
                }
                separator = Some(chars[cursor]);
            }
            cursor += 1;
        }
        let continues = cursor > index
            && cursor - index == 1
            && cursor < chars.len()
            && chars[cursor].is_ascii_digit()
            && !taken[cursor];
        if !continues {
            break;
        }
        separators.push(separator.unwrap_or(' '));
        index = cursor;
    }
    (groups, separators, index)
}

// --- 规范 ID 与脱敏别名 ---

fn unique_node_id(node_type: NodeType, label: &str) -> String {
    format!("node_{}_{}", node_prefix(node_type), canonical_slug(label))
}

pub(crate) fn unique_edge_id(hub_id: &str, platform_id: &str) -> String {
    format!(
        "edge_{}_{}",
        hub_id.trim_start_matches("node_"),
        platform_id.trim_start_matches("node_")
    )
}

fn node_prefix(node_type: NodeType) -> &'static str {
    match node_type {
        NodeType::Email => "email",
        NodeType::Phone => "phone",
        NodeType::Card => "card",
        NodeType::Identity => "id",
        NodeType::Proxy => "proxy",
        NodeType::Server => "server",
        NodeType::SshKey => "ssh",
        NodeType::Person => "person",
        NodeType::Platform => "plat",
    }
}

/// `^node_[a-z0-9_]+$` 可用的稳定 slug；纯非 ASCII 标签退化为 FNV-1a 十六进制。
fn canonical_slug(label: &str) -> String {
    let mut slug = String::new();
    let mut pending_separator = false;
    for ch in label.chars() {
        if ch.is_ascii_alphanumeric() {
            if pending_separator && !slug.is_empty() {
                slug.push('_');
            }
            pending_separator = false;
            slug.push(ch.to_ascii_lowercase());
        } else {
            pending_separator = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    if slug.is_empty() {
        format!("{:016x}", fnv1a(label))
    } else {
        slug
    }
}

fn fnv1a(text: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in text.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// 冷启动可展示的脱敏别名（`alias_l0`），绝不泄露完整明文。
fn alias_l0(node_type: NodeType, label: &str) -> String {
    match node_type {
        NodeType::Email => mask_email(label),
        NodeType::Card => mask_card(label),
        NodeType::Phone => mask_phone(label),
        NodeType::Person => mask_person(label),
        NodeType::Proxy => mask_ip(label),
        _ => label.to_string(),
    }
}

fn first_char(text: &str) -> String {
    text.chars()
        .next()
        .map(|ch| ch.to_string())
        .unwrap_or_default()
}

fn mask_email(label: &str) -> String {
    match label.split_once('@') {
        Some((local, domain)) => {
            let domain_mask = match domain.rsplit_once('.') {
                Some((head, tld)) => format!("{}***.{tld}", first_char(head)),
                None => format!("{}***", first_char(domain)),
            };
            format!("{}***@{domain_mask}", first_char(local))
        }
        None => format!("{}***", first_char(label)),
    }
}

fn mask_card(label: &str) -> String {
    let digits: String = label.chars().filter(|ch| ch.is_ascii_digit()).collect();
    let brand: String = label
        .chars()
        .take_while(|ch| ch.is_ascii_alphabetic())
        .collect();
    let brand = if brand.is_empty() {
        "Card".to_string()
    } else {
        brand
    };
    if digits.len() >= 4 {
        format!("{brand} *{}", &digits[digits.len() - 4..])
    } else {
        format!("{brand} ****")
    }
}

fn mask_phone(label: &str) -> String {
    let digits: String = label.chars().filter(|ch| ch.is_ascii_digit()).collect();
    let tail = if digits.len() > 4 {
        &digits[digits.len() - 4..]
    } else {
        digits.as_str()
    };
    let country: String = label
        .chars()
        .skip_while(|ch| *ch != '+')
        .skip(1)
        .take_while(|ch| ch.is_ascii_digit())
        .collect();
    if country.is_empty() {
        format!("***-{tail}")
    } else {
        format!("+{country} ***-{tail}")
    }
}

fn mask_person(label: &str) -> String {
    format!("{}**", first_char(label))
}

fn mask_ip(label: &str) -> String {
    let octets: Vec<&str> = label.split('.').collect();
    if octets.len() == 4 {
        format!("{}.{}.*.*", octets[0], octets[1])
    } else {
        label.to_string()
    }
}

// --- 时间与提案 ID ---

fn unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as i64)
        .unwrap_or_default()
}

fn next_proposal_id() -> String {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    format!("proposal_{}_{seq}", unix_millis())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::storage::PlainSandboxStorage;
    use std::fs;
    use std::path::PathBuf;

    const IMPORT_CSV: &str = include_str!("../../../schemas/fixtures/mock_import_sample.csv");
    const VAULT_FIXTURE: &str = include_str!("../../../schemas/fixtures/mock_vault_v01.json");

    fn temp_table(content: &str, extension: &str) -> PathBuf {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after epoch")
            .as_nanos();
        let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("anchor_vault_ingest_{stamp}_{seq}.{extension}"));
        fs::write(&path, content.as_bytes()).expect("temp table should be writable");
        path
    }

    fn empty_store() -> GraphStore {
        GraphStore::from_doc(PlainSandboxStorage::empty_document())
    }

    fn fixture_store() -> GraphStore {
        GraphStore::from_doc(
            serde_json::from_str(VAULT_FIXTURE).expect("mock_vault_v01.json must deserialize"),
        )
    }

    fn fixture_mapping() -> HashMap<String, String> {
        [
            ("邮箱", "email"),
            ("USER", "user"),
            ("微软", "platform"),
            ("AWS", "platform"),
            ("MUSE", "platform"),
            ("GOOGLE", "platform"),
            ("银行卡", "card"),
        ]
        .into_iter()
        .map(|(header, kind)| (header.to_string(), kind.to_string()))
        .collect()
    }

    #[test]
    fn preview_reads_fixture_mapping_and_counts_rows() {
        let path = temp_table(IMPORT_CSV, "csv");
        let preview = preview_table(&path).expect("fixture preview must succeed");
        fs::remove_file(&path).ok();

        assert_eq!(preview.total_rows, 10);
        assert_eq!(
            preview.headers,
            vec!["邮箱", "USER", "微软", "AWS", "MUSE", "GOOGLE", "银行卡"]
        );
        assert_eq!(preview.sample_rows.len(), SAMPLE_ROWS);
        assert_eq!(
            preview.suggested_mapping["邮箱"],
            SuggestedColumnKind::Email
        );
        assert_eq!(preview.suggested_mapping["USER"], SuggestedColumnKind::User);
        assert_eq!(
            preview.suggested_mapping["银行卡"],
            SuggestedColumnKind::Card
        );
        for platform in ["微软", "AWS", "MUSE", "GOOGLE"] {
            assert_eq!(
                preview.suggested_mapping[platform],
                SuggestedColumnKind::Platform,
                "{platform} 应推荐为 platform 列"
            );
        }
    }

    #[test]
    fn table_proposal_flags_out_rows_before_any_commit() {
        let path = temp_table(IMPORT_CSV, "csv");
        let store = empty_store();
        let proposal = build_table_proposal(&path, &fixture_mapping(), &store)
            .expect("fixture proposal must succeed");
        fs::remove_file(&path).ok();

        // 暂存前主库必须零变更。
        assert_eq!(store.node_count(), 0);
        assert_eq!(store.edge_count(), 0);
        assert_eq!(proposal.source, ProposalSource::ExcelImport);

        let out_nodes: Vec<&VaultNode> = proposal
            .add_nodes
            .iter()
            .filter(|node| node.node_type == NodeType::Email && node.status == AccountStatus::Out)
            .collect();
        assert_eq!(out_nodes.len(), 2, "应识别 2 条 OUT 邮箱");
        let out_labels: Vec<&str> = out_nodes.iter().map(|node| node.label.as_str()).collect();
        assert!(out_labels.contains(&"wearsyouloverray"));
        assert!(out_labels.contains(&"wearsyourlovework"));
        assert!(proposal
            .warnings
            .iter()
            .any(|warning| warning.contains("OUT") && warning.contains("wearsyouloverray")));

        // OUT 行的平台边必须同步为 out，普通行的备注映射为对应状态。
        let out_hub = out_nodes
            .iter()
            .find(|node| node.label == "wearsyouloverray")
            .expect("OUT hub must exist");
        let out_edges: Vec<&VaultEdge> = proposal
            .add_edges
            .iter()
            .filter(|edge| edge.source_hub_id == out_hub.id)
            .collect();
        assert!(!out_edges.is_empty());
        assert!(out_edges
            .iter()
            .all(|edge| edge.status == AccountStatus::Out));

        let appealing = proposal.add_edges.iter().any(|edge| {
            edge.status == AccountStatus::Appealing
                && edge
                    .account_meta
                    .notes
                    .as_deref()
                    .is_some_and(|notes| notes.contains("CASE-"))
        });
        assert!(appealing, "`申诉中(CASE-...)` 应映射为 appealing");
        let cooling = proposal
            .add_edges
            .iter()
            .any(|edge| edge.status == AccountStatus::Cooldown);
        assert!(cooling, "`冷却中` 应映射为 cooldown");

        // 使用者与银行卡必须成为 person / card 节点并挂到边上。
        assert!(proposal
            .add_nodes
            .iter()
            .any(|node| node.node_type == NodeType::Person && node.label == "Jinnan"));
        assert!(proposal
            .add_nodes
            .iter()
            .any(|node| { node.node_type == NodeType::Card && node.label == "Visa *4829" }));
        assert!(proposal.add_edges.iter().any(|edge| edge
            .linked_asset_ids
            .iter()
            .any(|asset| asset.starts_with("node_card_"))));
    }

    #[test]
    fn table_proposal_reuses_existing_labels_without_shadow_ids() {
        let path = temp_table(IMPORT_CSV, "csv");
        let store = fixture_store();
        let nodes_before = store.node_count();
        let edges_before = store.edge_count();
        let proposal = build_table_proposal(&path, &fixture_mapping(), &store)
            .expect("fixture proposal against seeded vault must succeed");
        fs::remove_file(&path).ok();

        assert_eq!(store.node_count(), nodes_before, "暂存不得改动主库节点");
        assert_eq!(store.edge_count(), edges_before, "暂存不得改动主库边");
        assert!(
            !proposal
                .add_nodes
                .iter()
                .chain(proposal.update_nodes.iter())
                .any(|node| node.id == "node_email_01"),
            "已存在的 node_email_01 不允许被新节点抢占"
        );
        assert!(
            proposal
                .update_edges
                .iter()
                .chain(proposal.add_edges.iter())
                .all(|edge| !edge.linked_asset_ids.is_empty()),
            "边必须携带使用者/银行卡资产"
        );
    }

    #[test]
    fn fifty_row_batch_marks_every_out_suffix() {
        let mut csv = String::from("邮箱,USER,微软,AWS,银行卡\n");
        for index in 0..50 {
            let suffix = if index % 5 == 0 { " OUT" } else { "" };
            csv.push_str(&format!(
                "batch{index}@example.com{suffix},Ops-{:02},已注册,,Visa *{:04}\n",
                index % 7,
                index
            ));
        }
        let path = temp_table(&csv, "csv");
        let preview = preview_table(&path).expect("50 行预览必须成功");
        assert_eq!(preview.total_rows, 50);
        let store = empty_store();
        let proposal =
            build_table_proposal(&path, &HashMap::new(), &store).expect("50 行提案必须成功");
        fs::remove_file(&path).ok();

        let out_count = proposal
            .add_nodes
            .iter()
            .filter(|node| node.node_type == NodeType::Email && node.status == AccountStatus::Out)
            .count();
        assert_eq!(out_count, 10);
        assert_eq!(store.node_count(), 0);
        assert!(proposal.summary.contains("OUT 行 10"));
    }

    #[test]
    fn workbook_error_path_returns_err_instead_of_panicking() {
        let missing = std::env::temp_dir().join("anchor_vault_missing_workbook.xlsx");
        let err = preview_table(&missing).expect_err("不存在的 xlsx 必须返回 Err");
        assert!(err.contains("workbook"), "unexpected error: {err}");

        let wrong_extension = temp_table("x", "pdf");
        let err = preview_table(&wrong_extension).expect_err("非表格扩展名必须返回 Err");
        assert!(err.contains("unsupported table extension"));
        fs::remove_file(&wrong_extension).ok();
    }

    #[test]
    fn paste_extracts_mixed_assets() {
        let raw = "remark: 198.51.100.24 -> +1 (415) 555-8821 | Visa *4829\n\
                   primary Foo.Bar+X@Example.COM\n\
                   13812345678  4829 1234 5678 9012";
        let store = empty_store();
        let proposal = build_paste_proposal(raw, &store).expect("paste proposal must succeed");

        let labels = |node_type: NodeType| -> Vec<String> {
            proposal
                .add_nodes
                .iter()
                .filter(|node| node.node_type == node_type)
                .map(|node| node.label.clone())
                .collect()
        };
        assert_eq!(labels(NodeType::Email), vec!["foo.bar+x@example.com"]);
        assert_eq!(labels(NodeType::Proxy), vec!["198.51.100.24"]);
        assert!(labels(NodeType::Phone).contains(&"+1 (415) 555-8821".to_string()));
        assert!(labels(NodeType::Phone).contains(&"13812345678".to_string()));
        let cards = labels(NodeType::Card);
        assert!(cards.contains(&"Visa *4829".to_string()));
        assert!(cards.contains(&"4829123456789012".to_string()));
        assert!(proposal.source == ProposalSource::SmartPaste);
        assert!(proposal
            .warnings
            .iter()
            .any(|warning| warning.contains("Visa *4829")));
        assert!(proposal.add_edges.is_empty(), "粘贴提案只产出候选节点");
    }

    #[test]
    fn paste_rejects_empty_text() {
        let store = empty_store();
        assert!(build_paste_proposal("   \n\t ", &store).is_err());
        assert!(build_paste_proposal("no assets here", &store).is_err());
    }

    #[test]
    fn canonical_ids_satisfy_graph_id_contract() {
        assert_eq!(
            unique_node_id(NodeType::Email, "Wears-QQ@Example.com"),
            "node_email_wears_qq_example_com"
        );
        let chinese = canonical_slug("微软");
        assert!(chinese.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(
            unique_edge_id("node_email_a_b", "node_plat_aws"),
            "edge_email_a_b_plat_aws"
        );
    }
}
