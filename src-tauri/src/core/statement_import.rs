//! Wave V26-04 · 纯离线 OFX 1.x (SGML) / OFX 2.x (XML) / 银行与卡账单 CSV 解析器。
//!
//! 严守只读边界：本模块只做纯内存解析、周期扣费聚类与待核销账单交叉匹配，
//! 绝不写 `subscriptions` / `entities` / `spend_reconciliation_bills`；落库由用户确认后经既有 IPC 完成。

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::core::spend_guard;
use crate::ipc::{IpcError, IpcErrorCode};

pub const MAX_STATEMENT_BYTES: usize = 8 * 1024 * 1024;

pub const SUPPORTED_STATEMENT_CURRENCIES: &[&str] = &[
    "CNY", "USD", "JPY", "EUR", "HKD", "GBP", "SGD", "AUD", "CAD", "CHF", "KRW", "TWD",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedStatementTx {
    pub date: String,
    pub amount_minor: i64,
    pub currency: String,
    pub description: String,
    pub merchant_normalized: String,
    pub fit_id: Option<String>,
    pub tx_type: Option<String>,
    pub matched_bill_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementRecurringCandidate {
    pub merchant: String,
    pub amount_minor: i64,
    pub currency: String,
    pub occurrence_count: u32,
    pub inferred_cycle: String,
    pub median_interval_days: u32,
    pub first_date: String,
    pub last_date: String,
    pub matched_bill_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedStatement {
    pub format: String,
    pub default_currency: Option<String>,
    pub totals_by_currency: BTreeMap<String, i64>,
    pub transactions: Vec<ParsedStatementTx>,
    pub recurring_candidates: Vec<StatementRecurringCandidate>,
    pub skipped_duplicates: u32,
    pub skipped_rows: u32,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBillRef {
    pub bill_id: String,
    pub merchant_name: String,
    pub amount_minor: i64,
    pub currency: String,
}

fn stmt_error(message: impl Into<String>, detail: impl Into<String>) -> IpcError {
    IpcError {
        code: IpcErrorCode::ValidationFailed,
        message: message.into(),
        detail: Some(detail.into()),
    }
}

fn normalize_currency(raw: &str) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    let code = match upper.as_str() {
        "RMB" | "CNH" => "CNY",
        "NTD" => "TWD",
        other => other,
    };
    if SUPPORTED_STATEMENT_CURRENCIES.contains(&code) {
        Some(code.to_string())
    } else {
        None
    }
}

fn header_currency_hint(raw: &str) -> Option<String> {
    let upper = raw.to_ascii_uppercase();
    let chars: Vec<char> = upper.chars().collect();
    let mut idx = 0usize;
    while idx < chars.len() {
        if chars[idx].is_ascii_alphabetic() {
            let start = idx;
            while idx < chars.len() && chars[idx].is_ascii_alphabetic() {
                idx += 1;
            }
            if idx - start == 3 {
                let token: String = chars[start..idx].iter().collect();
                if let Some(code) = normalize_currency(&token) {
                    return Some(code);
                }
            }
        } else {
            idx += 1;
        }
    }
    None
}

fn detect_header_currency(header_line: &str) -> Option<String> {
    if let Some(code) = header_currency_hint(header_line) {
        return Some(code);
    }
    amount_cell_currency(header_line, None, true)
}

fn amount_cell_currency(
    raw: &str,
    context_currency: Option<&str>,
    chinese_header: bool,
) -> Option<String> {
    let upper = raw.trim().to_ascii_uppercase();
    if upper.is_empty() {
        return None;
    }
    for (symbol, code) in [
        ("JP¥", "JPY"),
        ("JP￥", "JPY"),
        ("HK$", "HKD"),
        ("HK＄", "HKD"),
        ("NT$", "TWD"),
        ("NT＄", "TWD"),
        ("US$", "USD"),
        ("US＄", "USD"),
        ("S$", "SGD"),
        ("S＄", "SGD"),
        ("A$", "AUD"),
        ("A＄", "AUD"),
        ("C$", "CAD"),
        ("C＄", "CAD"),
    ] {
        if upper.contains(symbol) {
            return Some(code.to_string());
        }
    }
    if let Some(code) = header_currency_hint(raw) {
        return Some(code);
    }
    if upper.contains('£') {
        return Some("GBP".to_string());
    }
    if upper.contains('€') {
        return Some("EUR".to_string());
    }
    if upper.contains('₩') {
        return Some("KRW".to_string());
    }
    if upper.contains('$') || upper.contains('＄') {
        return Some("USD".to_string());
    }
    if upper.contains('¥') || upper.contains('￥') {
        if context_currency == Some("JPY") {
            return Some("JPY".to_string());
        }
        if context_currency == Some("CNY") || chinese_header {
            return Some("CNY".to_string());
        }
        return None;
    }
    if upper.contains('元') || upper.contains('圆') || upper.contains('圓') {
        return Some("CNY".to_string());
    }
    None
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

fn build_date(year: i32, month: u32, day: u32) -> Option<(i32, u32, u32)> {
    if !(1900..=2200).contains(&year) || month == 0 || month > 12 || day == 0 {
        return None;
    }
    if day > days_in_month(year, month) {
        return None;
    }
    Some((year, month, day))
}

pub fn normalize_date(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    // OFX DTPOSTED: YYYYMMDD[HHMMSS...]
    let digit_prefix: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digit_prefix.len() >= 8 && s.len() >= 8 {
        let y = digit_prefix[0..4].parse::<i32>().ok()?;
        let m = digit_prefix[4..6].parse::<u32>().ok()?;
        let d = digit_prefix[6..8].parse::<u32>().ok()?;
        if let Some((yy, mm, dd)) = build_date(y, m, d) {
            return Some(format!("{yy:04}-{mm:02}-{dd:02}"));
        }
    }
    let date_part = s.split_whitespace().next().unwrap_or(s);
    if date_part.contains('年') {
        let cleaned = date_part
            .replace('年', "-")
            .replace('月', "-")
            .replace('日', "");
        return normalize_separated_date(&cleaned);
    }
    normalize_separated_date(date_part)
}

fn normalize_separated_date(raw: &str) -> Option<String> {
    let parts: Vec<&str> = raw
        .split(|c: char| c == '-' || c == '/' || c == '.')
        .filter(|p| !p.trim().is_empty())
        .collect();
    if parts.len() < 3 {
        return None;
    }
    let a = parts[0].trim().parse::<i32>().ok()?;
    let b = parts[1].trim().parse::<i32>().ok()?;
    let c = parts[2].trim().parse::<i32>().ok()?;
    let (year, month, day) = if parts[0].trim().len() == 4 {
        (a, b as u32, c as u32)
    } else if parts[2].trim().len() == 4 {
        if a <= 12 {
            (c, a as u32, b as u32)
        } else {
            (c, b as u32, a as u32)
        }
    } else {
        return None;
    };
    let (yy, mm, dd) = build_date(year, month, day)?;
    Some(format!("{yy:04}-{mm:02}-{dd:02}"))
}

fn date_to_days(date: &str) -> Option<i64> {
    let mut parts = date.split('-');
    let y = parts.next()?.parse::<i64>().ok()?;
    let m = parts.next()?.parse::<i64>().ok()?;
    let d = parts.next()?.parse::<i64>().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y_adj = if m <= 2 { y - 1 } else { y };
    let era = if y_adj >= 0 { y_adj } else { y_adj - 399 } / 400;
    let yoe = y_adj - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

fn parse_signed_amount_minor(raw: &str, currency: &str) -> Option<i64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    let negative = trimmed.contains('-')
        || (trimmed.starts_with('(') && trimmed.ends_with(')'))
        || lower.contains("(debit)");
    let cleaned: String = trimmed
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if cleaned.is_empty() || cleaned == "." {
        return None;
    }
    let minor = spend_guard::parse_amount_major_to_minor(currency, &cleaned).ok()?;
    Some(if negative { -minor } else { minor })
}

pub fn normalize_merchant(raw: &str) -> String {
    let lower = raw.trim().to_lowercase();
    let mut cleaned = String::new();
    for ch in lower.chars() {
        if ch.is_alphanumeric() {
            cleaned.push(ch);
        } else if !cleaned.is_empty() && !cleaned.ends_with(' ') {
            cleaned.push(' ');
        }
    }
    let tokens: Vec<&str> = cleaned
        .split_whitespace()
        .filter(|t| {
            !matches!(
                *t,
                "inc" | "llc" | "ltd" | "co" | "corp" | "limited" | "company" | "gmbh" | "plc" | "pte" | "the"
            )
        })
        .collect();
    tokens.join(" ")
}

fn find_tag_value(block: &str, tag: &str) -> Option<String> {
    let upper = block.to_ascii_uppercase();
    let open = format!("<{}>", tag.to_ascii_uppercase());
    let pos = upper.find(&open)?;
    let start = pos + open.len();
    let after = &block[start..];
    let end = after.find('<').unwrap_or(after.len());
    let raw = after[..end].trim();
    if raw.is_empty() {
        None
    } else {
        Some(raw.to_string())
    }
}

fn ofx_transaction_blocks(text: &str) -> Vec<&str> {
    let upper = text.to_ascii_uppercase();
    let open_tag = "<STMTTRN>";
    let close_tag = "</STMTTRN>";
    let mut blocks = Vec::new();
    let mut cursor = 0usize;
    while let Some(rel) = upper[cursor..].find(open_tag) {
        let start = cursor + rel + open_tag.len();
        let tail = &upper[start..];
        let close_rel = tail.find(close_tag);
        let next_rel = tail.find(open_tag);
        let end_rel = match (close_rel, next_rel) {
            (Some(c), Some(n)) if n < c => n,
            (Some(c), _) => c,
            (None, Some(n)) => n,
            (None, None) => tail.len(),
        };
        blocks.push(&text[start..start + end_rel]);
        cursor = start + end_rel;
        if close_rel == Some(end_rel) {
            cursor += close_tag.len();
        } else if end_rel == 0 {
            cursor += 1;
        }
    }
    blocks
}

fn parse_ofx(text: &str, currency_hint: Option<&str>) -> Result<ParsedStatement, IpcError> {
    let upper = text.to_ascii_uppercase();
    let default_currency = match find_tag_value(text, "CURDEF") {
        Some(raw) => Some(normalize_currency(&raw).ok_or_else(|| {
            stmt_error(
                format!("OFX 币种不受支持: {raw}"),
                "STATEMENT_CURRENCY_UNSUPPORTED",
            )
        })?),
        None => currency_hint.and_then(normalize_currency),
    };
    let fallback_currency = default_currency
        .clone()
        .or_else(|| currency_hint.and_then(normalize_currency))
        .unwrap_or_else(|| "CNY".to_string());

    let mut transactions = Vec::new();
    let mut skipped_rows: u32 = 0;
    let mut warnings: Vec<String> = Vec::new();
    let mut push_warn = |msg: String| {
        skipped_rows = skipped_rows.saturating_add(1);
        if warnings.len() < 8 {
            warnings.push(msg);
        }
    };
    for (block_idx, block) in ofx_transaction_blocks(text).into_iter().enumerate() {
        let pos = block_idx + 1;
        let Some(date_raw) = find_tag_value(block, "DTPOSTED") else {
            push_warn(format!("OFX #{pos}: 缺少交易日期"));
            continue;
        };
        let Some(date) = normalize_date(&date_raw) else {
            push_warn(format!("OFX #{pos}: 交易日期无效"));
            continue;
        };
        let Some(amount_raw) = find_tag_value(block, "TRNAMT") else {
            push_warn(format!("OFX #{pos}: 缺少交易金额"));
            continue;
        };
        let tx_currency = match find_tag_value(block, "CURSYM") {
            Some(raw) => normalize_currency(&raw).ok_or_else(|| {
                stmt_error(
                    format!("OFX 交易币种不受支持: {raw}"),
                    "STATEMENT_CURRENCY_UNSUPPORTED",
                )
            })?,
            None => fallback_currency.clone(),
        };
        let Some(amount_minor) = parse_signed_amount_minor(&amount_raw, &tx_currency) else {
            push_warn(format!("OFX #{pos}: 交易金额无效"));
            continue;
        };
        let name = find_tag_value(block, "NAME").unwrap_or_default();
        let memo = find_tag_value(block, "MEMO").unwrap_or_default();
        let mut description = name;
        if !memo.trim().is_empty() {
            if description.trim().is_empty() {
                description = memo;
            } else if !description.contains(memo.trim()) {
                description.push(' ');
                description.push_str(memo.trim());
            }
        }
        let description = description.trim().to_string();
        if description.is_empty() && find_tag_value(block, "FITID").is_none() {
            push_warn(format!("OFX #{pos}: 缺少摘要与交易编号"));
            continue;
        }
        let merchant_source = if description.is_empty() {
            find_tag_value(block, "FITID").unwrap_or_default()
        } else {
            description.clone()
        };
        transactions.push(ParsedStatementTx {
            date,
            amount_minor,
            currency: tx_currency,
            description,
            merchant_normalized: normalize_merchant(&merchant_source),
            fit_id: find_tag_value(block, "FITID"),
            tx_type: find_tag_value(block, "TRNTYPE"),
            matched_bill_id: None,
        });
    }
    let _ = upper;
    Ok(ParsedStatement {
        format: "ofx".to_string(),
        default_currency,
        totals_by_currency: BTreeMap::new(),
        transactions,
        recurring_candidates: Vec::new(),
        skipped_duplicates: 0,
        skipped_rows,
        warnings,
    })
}

fn detect_delimiter(text: &str) -> u8 {
    let mut best = (b',', 0usize);
    for candidate in [b',', b';', b'\t'] {
        let mut count = 0usize;
        let mut in_quotes = false;
        let mut inspected = 0usize;
        for ch in text.chars() {
            if ch == '"' {
                in_quotes = !in_quotes;
            } else if !in_quotes && ch == candidate as char {
                count += 1;
            }
            if ch == '\n' {
                inspected += 1;
                if inspected >= 25 {
                    break;
                }
            }
        }
        if count > best.1 {
            best = (candidate, count);
        }
    }
    best.0
}

fn norm_header(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('\u{feff}')
        .to_lowercase()
        .replace([' ', '\u{3000}'], "")
}

struct CsvColumns {
    date: usize,
    amount: usize,
    desc: Option<usize>,
    currency: Option<usize>,
    direction: Option<usize>,
    fit_id: Option<usize>,
    amount_is_expense: bool,
    amount_is_income: bool,
    amount_header_currency: Option<String>,
}

fn parse_csv_header(fields: &[&str]) -> Option<CsvColumns> {
    let mut date = None;
    let mut amount = None;
    let mut desc = None;
    let mut currency = None;
    let mut direction = None;
    let mut fit_id = None;
    let mut amount_is_expense = false;
    let mut amount_is_income = false;
    let mut amount_header_currency = None;
    for (idx, raw) in fields.iter().enumerate() {
        let h = norm_header(raw);
        if h.is_empty() {
            continue;
        }
        if direction.is_none()
            && matches!(
                h.as_str(),
                "收/支" | "收支" | "方向" | "资金方向" | "借贷" | "借贷方向" | "dr/cr" | "dr_cr"
            )
        {
            direction = Some(idx);
            continue;
        }
        if date.is_none()
            && (h.contains("日期")
                || h.contains("date")
                || h.contains("时间")
                || h == "记账日"
                || h == "记账日期")
        {
            date = Some(idx);
            continue;
        }
        if desc.is_none()
            && (h.contains("商户")
                || h.contains("交易对方")
                || h.contains("对方")
                || h.contains("商品名称")
                || h.contains("商品说明")
                || h.contains("description")
                || h.contains("merchant")
                || h.contains("payee")
                || h.contains("memo")
                || h.contains("摘要")
                || h.contains("details"))
        {
            desc = Some(idx);
            continue;
        }
        if amount.is_none()
            && (h.contains("金额")
                || h.contains("amount")
                || h == "支出"
                || h == "收入"
                || h.contains("debit")
                || h.contains("credit")
                || h.contains("spent")
                || h.contains("outflow")
                || h.contains("expense"))
        {
            amount = Some(idx);
            amount_is_expense = h.contains("支出")
                || h.contains("debit")
                || h.contains("spent")
                || h.contains("outflow")
                || h.contains("expense");
            amount_is_income = h.contains("收入") || h.contains("credit");
            amount_header_currency = header_currency_hint(raw);
            continue;
        }
        if currency.is_none() && (h.contains("币种") || h.contains("currency") || h == "货币") {
            currency = Some(idx);
            continue;
        }
        if fit_id.is_none()
            && (h.contains("交易号")
                || h.contains("流水号")
                || h.contains("fitid")
                || h.contains("transactionid")
                || h.contains("订单号"))
        {
            fit_id = Some(idx);
        }
    }
    Some(CsvColumns {
        date: date?,
        amount: amount?,
        desc,
        currency,
        direction,
        fit_id,
        amount_is_expense,
        amount_is_income,
        amount_header_currency,
    })
}

fn parse_csv(text: &str, currency_hint: Option<&str>) -> Result<ParsedStatement, IpcError> {
    let delimiter = detect_delimiter(text);
    let mut reader = csv::ReaderBuilder::new()
        .delimiter(delimiter)
        .has_headers(false)
        .flexible(true)
        .from_reader(text.as_bytes());
    let mut columns: Option<CsvColumns> = None;
    let mut header_line = String::new();
    let mut records = Vec::new();
    for record in reader.records() {
        let record = record.map_err(|err| {
            stmt_error(
                format!("CSV 读取失败: {err}"),
                "STATEMENT_PARSE_FAILED",
            )
        })?;
        let fields: Vec<String> = record.iter().map(|s| s.trim().to_string()).collect();
        if fields.iter().all(|f| f.is_empty()) {
            continue;
        }
        if columns.is_none() {
            let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
            if let Some(cols) = parse_csv_header(&refs) {
                header_line = fields.join(" ");
                columns = Some(cols);
                continue;
            }
            continue;
        }
        records.push(fields);
    }
    let columns = columns.ok_or_else(|| {
        stmt_error(
            "CSV 未找到可识别的账单表头（需含日期/金额/交易对方列）",
            "STATEMENT_HEADER_NOT_FOUND",
        )
    })?;
    let header_currency = detect_header_currency(&header_line);
    let hint_currency = currency_hint.and_then(normalize_currency);
    let chinese_header = header_line
        .chars()
        .any(|ch| ('\u{4e00}'..='\u{9fff}').contains(&ch));

    let mut transactions = Vec::new();
    let mut skipped_rows: u32 = 0;
    let mut warnings: Vec<String> = Vec::new();
    let mut push_warn = |msg: String| {
        skipped_rows = skipped_rows.saturating_add(1);
        if warnings.len() < 8 {
            warnings.push(msg);
        }
    };
    for (row_idx, fields) in records.into_iter().enumerate() {
        let row_no = row_idx + 2;
        let get = |idx: Option<usize>| -> &str {
            idx.and_then(|i| fields.get(i))
                .map(|s| s.trim())
                .unwrap_or("")
        };
        let Some(date) = normalize_date(get(Some(columns.date))) else {
            push_warn(format!("CSV 第 {row_no} 行: 交易日期无效"));
            continue;
        };
        let amount_raw = get(Some(columns.amount));
        if amount_raw.is_empty() {
            push_warn(format!("CSV 第 {row_no} 行: 缺少金额"));
            continue;
        }
        let context_currency = columns
            .amount_header_currency
            .as_deref()
            .or(header_currency.as_deref())
            .or(hint_currency.as_deref());
        let currency = match get(columns.currency) {
            "" => {
                if let Some(code) = amount_cell_currency(amount_raw, context_currency, chinese_header) {
                    code
                } else if let Some(code) = columns.amount_header_currency.clone() {
                    code
                } else if let Some(code) = header_currency.clone() {
                    code
                } else if let Some(code) = hint_currency.clone() {
                    code
                } else {
                    return Err(stmt_error(
                        "CSV 未提供币种：请在金额或表头标注币种，或显式选择默认币种",
                        "STATEMENT_CURRENCY_REQUIRED",
                    ));
                }
            }
            raw => normalize_currency(raw).ok_or_else(|| {
                stmt_error(
                    format!("CSV 币种不受支持: {raw}"),
                    "STATEMENT_CURRENCY_UNSUPPORTED",
                )
            })?,
        };
        let Some(parsed_amount) = parse_signed_amount_minor(amount_raw, &currency) else {
            push_warn(format!("CSV 第 {row_no} 行: 金额格式无效"));
            continue;
        };
        let direction_raw = get(columns.direction);
        let direction_lower = direction_raw.to_lowercase();
        let amount_minor = if !direction_raw.is_empty()
            && (direction_lower.contains("支出")
                || direction_lower.contains("expense")
                || direction_lower.contains("debit")
                || direction_lower.contains("out")
                || direction_lower.contains("借")
                || direction_lower == "dr")
        {
            -parsed_amount.abs()
        } else if !direction_raw.is_empty()
            && (direction_lower.contains("收入")
                || direction_lower.contains("income")
                || direction_lower.contains("credit")
                || direction_lower.contains("in")
                || direction_lower.contains("贷")
                || direction_lower == "cr")
        {
            parsed_amount.abs()
        } else if columns.amount_is_expense {
            -parsed_amount.abs()
        } else if columns.amount_is_income {
            parsed_amount.abs()
        } else {
            parsed_amount
        };
        let description = get(columns.desc).to_string();
        let fit_id = match get(columns.fit_id) {
            "" => None,
            raw => Some(raw.to_string()),
        };
        transactions.push(ParsedStatementTx {
            date,
            amount_minor,
            currency,
            merchant_normalized: normalize_merchant(&description),
            description,
            fit_id,
            tx_type: if direction_raw.is_empty() {
                None
            } else {
                Some(direction_raw.to_string())
            },
            matched_bill_id: None,
        });
    }
    Ok(ParsedStatement {
        format: "csv".to_string(),
        default_currency: currency_hint.and_then(normalize_currency),
        totals_by_currency: BTreeMap::new(),
        transactions,
        recurring_candidates: Vec::new(),
        skipped_duplicates: 0,
        skipped_rows,
        warnings,
    })
}

fn merchant_hit(tx: &ParsedStatementTx, bill_merchant_norm: &str) -> bool {
    if bill_merchant_norm.is_empty() {
        return false;
    }
    let tx_norm = if tx.merchant_normalized.is_empty() {
        normalize_merchant(&tx.description)
    } else {
        tx.merchant_normalized.clone()
    };
    if tx_norm.is_empty() {
        return false;
    }
    if tx_norm.contains(bill_merchant_norm) {
        return true;
    }
    if tx_norm.len() >= 2 && bill_merchant_norm.contains(&tx_norm) {
        return true;
    }
    normalize_merchant(&tx.description).contains(bill_merchant_norm)
}

fn match_pending_bills(transactions: &mut [ParsedStatementTx], bills: &[PendingBillRef]) {
    for tx in transactions.iter_mut() {
        if tx.matched_bill_id.is_some() {
            continue;
        }
        let amount_abs = tx.amount_minor.abs();
        for bill in bills {
            let bill_currency = bill.currency.trim().to_ascii_uppercase();
            if bill_currency != tx.currency {
                continue;
            }
            if bill.amount_minor.abs() != amount_abs {
                continue;
            }
            let bill_norm = normalize_merchant(&bill.merchant_name);
            if merchant_hit(tx, &bill_norm) {
                tx.matched_bill_id = Some(bill.bill_id.clone());
                break;
            }
        }
    }
}

fn compute_totals(transactions: &[ParsedStatementTx]) -> BTreeMap<String, i64> {
    let mut has_negative: HashMap<String, bool> = HashMap::new();
    for tx in transactions {
        if tx.amount_minor < 0 {
            has_negative.insert(tx.currency.clone(), true);
        }
    }
    let mut totals: BTreeMap<String, i64> = BTreeMap::new();
    for tx in transactions {
        let outflow = if tx.amount_minor < 0 {
            -tx.amount_minor
        } else if !has_negative.get(&tx.currency).copied().unwrap_or(false) {
            tx.amount_minor
        } else {
            0
        };
        if outflow > 0 {
            *totals.entry(tx.currency.clone()).or_insert(0) += outflow;
        }
    }
    totals
}

fn detect_recurring(transactions: &[ParsedStatementTx]) -> Vec<StatementRecurringCandidate> {
    let mut has_negative: HashMap<String, bool> = HashMap::new();
    for tx in transactions {
        if tx.amount_minor < 0 {
            has_negative.insert(tx.currency.clone(), true);
        }
    }
    let mut groups: BTreeMap<(String, String), Vec<&ParsedStatementTx>> = BTreeMap::new();
    for tx in transactions {
        let charge = if has_negative.get(&tx.currency).copied().unwrap_or(false) {
            tx.amount_minor < 0
        } else {
            tx.amount_minor > 0
        };
        if !charge {
            continue;
        }
        let merchant = if tx.merchant_normalized.is_empty() {
            normalize_merchant(&tx.description)
        } else {
            tx.merchant_normalized.clone()
        };
        if merchant.is_empty() {
            continue;
        }
        groups
            .entry((merchant, tx.currency.clone()))
            .or_default()
            .push(tx);
    }

    let mut candidates = Vec::new();
    for ((merchant_norm, currency), list) in groups {
        if list.len() < 2 {
            continue;
        }
        let mut items = list;
        items.sort_by_key(|tx| tx.amount_minor.abs());
        let mut idx = 0usize;
        while idx < items.len() {
            let anchor = items[idx].amount_minor.abs().max(1);
            let mut cluster = vec![items[idx]];
            let mut j = idx + 1;
            while j < items.len() {
                let amount = items[j].amount_minor.abs();
                let ratio = (amount - anchor).abs() as f64 / anchor as f64;
                if ratio <= 0.05 {
                    cluster.push(items[j]);
                    j += 1;
                } else {
                    break;
                }
            }
            if cluster.len() >= 2 {
                let mut dated: Vec<(i64, String)> = cluster
                    .iter()
                    .filter_map(|tx| date_to_days(&tx.date).map(|d| (d, tx.date.clone())))
                    .collect();
                dated.sort_by_key(|(d, _)| *d);
                dated.dedup_by_key(|(d, _)| *d);
                if dated.len() >= 2 {
                    let mut intervals: Vec<i64> = dated
                        .windows(2)
                        .map(|w| w[1].0 - w[0].0)
                        .filter(|d| *d > 0)
                        .collect();
                    intervals.sort_unstable();
                    let median_opt = if intervals.is_empty() {
                        None
                    } else if intervals.len() % 2 == 0 {
                        let mid = intervals.len() / 2;
                        Some((intervals[mid - 1] + intervals[mid]) / 2)
                    } else {
                        Some(intervals[intervals.len() / 2])
                    };
                    if let Some(median) = median_opt {
                        let inferred_cycle = match median {
                            25..=35 => Some("monthly"),
                            80..=100 => Some("quarterly"),
                            350..=380 => Some("yearly"),
                            _ => None,
                        };
                        if let Some(cycle) = inferred_cycle {
                            let sum: i64 = cluster.iter().map(|t| t.amount_minor.abs()).sum();
                            let amount_minor = (sum / cluster.len() as i64).max(1);
                            let first_date = dated.first().map(|(_, s)| s.clone()).unwrap_or_default();
                            let last_date = dated.last().map(|(_, s)| s.clone()).unwrap_or_default();
                            let display = cluster
                                .iter()
                                .find_map(|t| {
                                    let trimmed = t.description.trim();
                                    if trimmed.is_empty() { None } else { Some(trimmed.to_string()) }
                                })
                                .unwrap_or_else(|| merchant_norm.clone());
                            let matched_bill_id = cluster
                                .iter()
                                .find_map(|t| t.matched_bill_id.clone());
                            candidates.push(StatementRecurringCandidate {
                                merchant: display,
                                amount_minor,
                                currency: currency.clone(),
                                occurrence_count: cluster.len() as u32,
                                inferred_cycle: cycle.to_string(),
                                median_interval_days: median.max(0) as u32,
                                first_date,
                                last_date,
                                matched_bill_id,
                            });
                        }
                    }
                }
            }
            idx = j.max(idx + 1);
        }
    }
    candidates.sort_by(|a, b| {
        b.occurrence_count
            .cmp(&a.occurrence_count)
            .then_with(|| a.merchant.cmp(&b.merchant))
    });
    candidates
}

/// 解析对账单字节流（UTF-8 / UTF-8 BOM）并完成待核销账单匹配与周期扣费聚类；纯只读零副作用。
fn deduplicate_transactions(transactions: &mut Vec<ParsedStatementTx>) -> u32 {
    let mut seen_fit_ids: HashSet<String> = HashSet::new();
    let mut skipped: u32 = 0;
    transactions.retain(|tx| {
        if let Some(fit) = tx.fit_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let key = format!("{}|{}", tx.currency, fit);
            if !seen_fit_ids.insert(key) {
                skipped = skipped.saturating_add(1);
                return false;
            }
        }
        true
    });
    skipped
}

pub fn parse_statement_with_bills(
    content: &[u8],
    bills: &[PendingBillRef],
    currency_hint: Option<&str>,
) -> Result<ParsedStatement, IpcError> {
    if content.len() > MAX_STATEMENT_BYTES {
        return Err(stmt_error(
            format!(
                "对账单载荷超过最大允许大小 ({} > {MAX_STATEMENT_BYTES} 字节)",
                content.len()
            ),
            format!(
                "STATEMENT_PAYLOAD_TOO_LARGE; field=content; max_bytes={MAX_STATEMENT_BYTES}"
            ),
        ));
    }
    let bytes = content.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(content);
    let text = std::str::from_utf8(bytes).map_err(|_| {
        stmt_error(
            "对账单仅支持 UTF-8 编码",
            "STATEMENT_ENCODING_INVALID",
        )
    })?;
    let trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(stmt_error("对账单内容为空", "STATEMENT_EMPTY"));
    }
    let probe: String = trimmed.chars().take(4096).collect::<String>().to_ascii_uppercase();
    let is_ofx = probe.contains("<OFX")
        || probe.contains("OFXHEADER")
        || probe.contains("<STMTTRN>")
        || probe.contains("<CURDEF>");
    let mut parsed = if is_ofx {
        parse_ofx(text, currency_hint)?
    } else if probe.contains(',') || probe.contains(';') || probe.contains('\t') {
        parse_csv(text, currency_hint)?
    } else {
        return Err(stmt_error(
            "无法识别对账单格式（仅支持 OFX/QFX/CSV）",
            "STATEMENT_FORMAT_UNSUPPORTED",
        ));
    };
    if parsed.transactions.is_empty() {
        return Err(stmt_error(
            "对账单未解析到任何有效交易记录",
            "STATEMENT_NO_TRANSACTIONS",
        ));
    }
    parsed.skipped_duplicates = deduplicate_transactions(&mut parsed.transactions);
    if parsed.skipped_duplicates > 0 && parsed.warnings.len() < 8 {
        parsed.warnings.push(format!("已自动去重 {} 笔重复 FITID 交易", parsed.skipped_duplicates));
    }
    match_pending_bills(&mut parsed.transactions, bills);
    parsed.totals_by_currency = compute_totals(&parsed.transactions);
    parsed.recurring_candidates = detect_recurring(&parsed.transactions);
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ofx_1x_sample() -> &'static str {
        "OFXHEADER:100\nDATA:OFXSGML\nVERSION:102\nSECURITY:NONE\nENCODING:USASCII\n\n\
<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>USD\n<BANKTRANLIST>\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260115220000.000[-5:EST]<TRNAMT>-15.99<FITID>FIT001<NAME>NETFLIX.COM<MEMO>Monthly plan</STMTTRN>\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260214220000.000[-5:EST]<TRNAMT>-15.99<FITID>FIT002<NAME>NETFLIX.COM<MEMO>Monthly plan</STMTTRN>\n\
<STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260316220000.000[-5:EST]<TRNAMT>-15.99<FITID>FIT003<NAME>NETFLIX.COM<MEMO>Monthly plan</STMTTRN>\n\
<STMTTRN><TRNTYPE>CREDIT<DTPOSTED>20260320<TRNAMT>1200.00<FITID>FIT004<NAME>PAYROLL</STMTTRN>\n\
</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>"
    }

    #[test]
    fn ofx_1x_sgml_parses_signed_amounts_recurring_and_bill_match() {
        let bills = vec![PendingBillRef {
            bill_id: "bill_netflix".to_string(),
            merchant_name: "Netflix".to_string(),
            amount_minor: 1599,
            currency: "USD".to_string(),
        }];
        let parsed = parse_statement_with_bills(ofx_1x_sample().as_bytes(), &bills, None).unwrap();
        assert_eq!(parsed.format, "ofx");
        assert_eq!(parsed.default_currency.as_deref(), Some("USD"));
        assert_eq!(parsed.transactions.len(), 4);
        assert_eq!(parsed.transactions[0].date, "2026-01-15");
        assert_eq!(parsed.transactions[0].amount_minor, -1599);
        assert_eq!(parsed.transactions[0].currency, "USD");
        assert!(parsed.transactions[0].description.contains("NETFLIX"));
        assert_eq!(parsed.transactions[0].matched_bill_id.as_deref(), Some("bill_netflix"));
        assert_eq!(parsed.transactions[3].amount_minor, 120000);
        assert_eq!(parsed.transactions[3].tx_type.as_deref(), Some("CREDIT"));
        assert_eq!(parsed.totals_by_currency.get("USD"), Some(&4797));
        assert_eq!(parsed.recurring_candidates.len(), 1);
        let cand = &parsed.recurring_candidates[0];
        assert_eq!(cand.inferred_cycle, "monthly");
        assert_eq!(cand.amount_minor, 1599);
        assert_eq!(cand.occurrence_count, 3);
        assert_eq!(cand.median_interval_days, 30);
        assert_eq!(cand.matched_bill_id.as_deref(), Some("bill_netflix"));
    }

    #[test]
    fn ofx_2x_xml_parses_jpy_and_krw_zero_decimal_amounts() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<OFX><BANKMSGSRSV1><STMTTRNRS><STMTRS><CURDEF>JPY</CURDEF><BANKTRANLIST>\n\
<STMTTRN><TRNTYPE>DEBIT</TRNTYPE><DTPOSTED>20260401</DTPOSTED><TRNAMT>-1280</TRNAMT><FITID>J1</FITID><NAME>YouTube Premium JP</NAME></STMTTRN>\n\
<STMTTRN><TRNTYPE>DEBIT</TRNTYPE><DTPOSTED>20260501</DTPOSTED><TRNAMT>-1280</TRNAMT><FITID>J2</FITID><NAME>YouTube Premium JP</NAME></STMTTRN>\n\
<STMTTRN><TRNTYPE>DEBIT</TRNTYPE><DTPOSTED>20260415</DTPOSTED><TRNAMT>-15000</TRNAMT><FITID>K1</FITID><NAME>KR Store</NAME><CURRENCY><CURSYM>KRW</CURSYM></CURRENCY></STMTTRN>\n\
</BANKTRANLIST></STMTRS></STMTTRNRS></BANKMSGSRSV1></OFX>";
        let parsed = parse_statement_with_bills(xml.as_bytes(), &[], None).unwrap();
        assert_eq!(parsed.transactions.len(), 3);
        assert_eq!(parsed.transactions[0].amount_minor, -1280);
        assert_eq!(parsed.transactions[0].currency, "JPY");
        assert_eq!(parsed.transactions[2].amount_minor, -15000);
        assert_eq!(parsed.transactions[2].currency, "KRW");
        assert_eq!(parsed.totals_by_currency.get("JPY"), Some(&2560));
        assert_eq!(parsed.totals_by_currency.get("KRW"), Some(&15000));
        assert_eq!(parsed.recurring_candidates.len(), 1);
        assert_eq!(parsed.recurring_candidates[0].inferred_cycle, "monthly");
    }

    #[test]
    fn alipay_style_csv_with_preamble_cjk_headers_and_directions() {
        let csv = "支付宝交易记录明细查询\n账号:[demo@example.com]\n\
交易号,交易创建时间,交易对方,商品名称,金额（元）,收/支,交易状态\n\
\"T001\",\"2026-01-18 10:20:00\",\"爱奇艺\",\"会员按月续费\",\"25.00\",\"支出\",\"交易成功\"\n\
\"T002\",\"2026-02-18 09:10:00\",\"爱奇艺\",\"会员按月续费\",\"25.00\",\"支出\",\"交易成功\"\n\
\"T003\",\"2026-02-20 12:00:00\",\"工资\",\"二月工资\",\"9000.00\",\"收入\",\"交易成功\"\n\
\"T004\",\"2026-03-18 11:00:00\",\"爱奇艺\",\"会员按月续费\",\"25.00\",\"支出\",\"交易成功\"\n";
        let bills = vec![PendingBillRef {
            bill_id: "bill_iqiyi".to_string(),
            merchant_name: "爱奇艺".to_string(),
            amount_minor: 2500,
            currency: "CNY".to_string(),
        }];
        let parsed = parse_statement_with_bills(csv.as_bytes(), &bills, Some("CNY")).unwrap();
        assert_eq!(parsed.format, "csv");
        assert_eq!(parsed.transactions.len(), 4);
        assert_eq!(parsed.transactions[0].amount_minor, -2500);
        assert_eq!(parsed.transactions[0].currency, "CNY");
        assert_eq!(parsed.transactions[0].merchant_normalized, "爱奇艺");
        assert_eq!(parsed.transactions[2].amount_minor, 900000);
        assert_eq!(parsed.transactions[0].matched_bill_id.as_deref(), Some("bill_iqiyi"));
        assert_eq!(parsed.totals_by_currency.get("CNY"), Some(&7500));
        let cand = parsed.recurring_candidates.first().expect("recurring candidate");
        assert_eq!(cand.inferred_cycle, "monthly");
        assert_eq!(cand.occurrence_count, 3);
        assert_eq!(cand.amount_minor, 2500);
    }

    #[test]
    fn csv_handles_semicolon_tab_and_quoted_commas_and_quarterly_yearly() {
        let csv = "Date;Description;Amount;Currency\n\
2026-01-01;\"Acme, Inc. Cloud\";-99.00;SGD\n\
2026-04-01;\"Acme, Inc. Cloud\";-99.00;SGD\n\
2026-07-01;\"Acme, Inc. Cloud\";-99.00;SGD\n";
        let parsed = parse_statement_with_bills(csv.as_bytes(), &[], None).unwrap();
        assert_eq!(parsed.transactions.len(), 3);
        assert_eq!(parsed.transactions[0].amount_minor, -9900);
        assert_eq!(parsed.transactions[0].currency, "SGD");
        assert_eq!(parsed.transactions[0].merchant_normalized, "acme cloud");
        assert_eq!(parsed.recurring_candidates[0].inferred_cycle, "quarterly");
        assert_eq!(parsed.recurring_candidates[0].median_interval_days, 90);

        let yearly = "Date\tMerchant\tAmount\tCurrency\n\
2025-03-05\tDomain Renewal Co\t120.00\tCAD\n\
2026-03-05\tDomain Renewal Co\t120.00\tCAD\n";
        let parsed_year = parse_statement_with_bills(yearly.as_bytes(), &[], None).unwrap();
        assert_eq!(parsed_year.transactions.len(), 2);
        assert_eq!(parsed_year.recurring_candidates[0].inferred_cycle, "yearly");
        assert_eq!(parsed_year.recurring_candidates[0].median_interval_days, 365);
    }

    #[test]
    fn utf8_bom_is_stripped_and_oversize_unknown_are_rejected() {
        let mut with_bom = vec![0xEF, 0xBB, 0xBF];
        with_bom.extend_from_slice(ofx_1x_sample().as_bytes());
        let parsed = parse_statement_with_bills(&with_bom, &[], None).unwrap();
        assert_eq!(parsed.transactions.len(), 4);

        let huge = vec![b'a'; MAX_STATEMENT_BYTES + 1];
        let err = parse_statement_with_bills(&huge, &[], None).unwrap_err();
        assert!(err
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("STATEMENT_PAYLOAD_TOO_LARGE"));

        let err2 = parse_statement_with_bills(b"just plain text no structure", &[], None)
            .unwrap_err();
        assert!(err2
            .detail
            .as_deref()
            .unwrap_or("")
            .contains("STATEMENT_FORMAT_UNSUPPORTED"));
    }

    #[test]
    fn csv_currency_symbols_and_header_iso_codes_are_inferred() {
        let dollar = "Date,Description,Amount\n2026-01-02,NETFLIX,$15.99\n";
        let parsed = parse_statement_with_bills(dollar.as_bytes(), &[], None).unwrap();
        assert_eq!(parsed.transactions[0].currency, "USD");
        assert_eq!(parsed.transactions[0].amount_minor, 1599);

        for (csv, expected) in [
            ("Date,Description,Amount\n2026-01-02,Shop,12.34 USD\n", "USD"),
            ("Date,Description,Amount\n2026-01-02,Shop,JP¥1200\n", "JPY"),
            ("Date,Description,Amount\n2026-01-02,Shop,HK$12.34\n", "HKD"),
            ("Date,Description,Amount\n2026-01-02,Shop,S$12.34\n", "SGD"),
            ("Date,Description,Amount\n2026-01-02,Shop,A$12.34\n", "AUD"),
            ("Date,Description,Amount\n2026-01-02,Shop,C$12.34\n", "CAD"),
            ("Date,Description,Amount\n2026-01-02,Shop,NT$120\n", "TWD"),
            ("Date,Description,Amount\n2026-01-02,Shop,£12.34\n", "GBP"),
            ("Date,Description,Amount\n2026-01-02,Shop,€12.34\n", "EUR"),
            ("Date,Description,Amount\n2026-01-02,Shop,₩15000\n", "KRW"),
            ("Date,Description,Amount\n2026-01-02,Shop,12.34 CHF\n", "CHF"),
            ("Date,Description,Amount\n2026-01-02,Shop,12.34 RMB\n", "CNY"),
            ("Date,Description,Amount (USD)\n2026-01-02,Shop,12.34\n", "USD"),
            ("Date,Description,金额(JPY)\n2026-01-02,Shop,¥1200\n", "JPY"),
            ("Date,Description,Amount (JP¥)\n2026-01-02,Shop,1200\n", "JPY"),
            ("交易日期,商户,金额\n2026-01-02,商店,¥1200\n", "CNY"),
            ("交易日期,商户,金额（元）\n2026-01-02,商店,12.34\n", "CNY"),
        ] {
            let parsed = parse_statement_with_bills(csv.as_bytes(), &[], None)
                .unwrap_or_else(|err| panic!("csv={csv} err={err:?}"));
            assert_eq!(
                parsed.transactions[0].currency, expected,
                "csv={csv} currency={}",
                parsed.transactions[0].currency
            );
        }
    }

    #[test]
    fn csv_without_currency_signal_requires_explicit_hint() {
        let csv = "Date,Description,Amount\n2026-01-02,Shop,12.34\n";
        let err = parse_statement_with_bills(csv.as_bytes(), &[], None).unwrap_err();
        assert_eq!(err.detail.as_deref(), Some("STATEMENT_CURRENCY_REQUIRED"));
        let ok = parse_statement_with_bills(csv.as_bytes(), &[], Some("EUR")).unwrap();
        assert_eq!(ok.transactions[0].currency, "EUR");
        assert_eq!(ok.transactions[0].amount_minor, 1234);

        let unknown_col = "Date,Description,Amount,Currency\n2026-01-02,Shop,12.34,XXX\n";
        let err = parse_statement_with_bills(unknown_col.as_bytes(), &[], None).unwrap_err();
        assert_eq!(
            err.detail.as_deref(),
            Some("STATEMENT_CURRENCY_UNSUPPORTED")
        );
    }

    #[test]
    fn csv_ambiguous_yen_symbol_requires_chinese_header_or_hint() {
        let english_yen = "Date,Description,Amount\n2026-01-02,Shop,¥1200\n";
        let err = parse_statement_with_bills(english_yen.as_bytes(), &[], None).unwrap_err();
        assert_eq!(err.detail.as_deref(), Some("STATEMENT_CURRENCY_REQUIRED"));

        let jpy = parse_statement_with_bills(english_yen.as_bytes(), &[], Some("JPY")).unwrap();
        assert_eq!(jpy.transactions[0].currency, "JPY");
        assert_eq!(jpy.transactions[0].amount_minor, 1200);

        let cny = parse_statement_with_bills(english_yen.as_bytes(), &[], Some("CNY")).unwrap();
        assert_eq!(cny.transactions[0].currency, "CNY");
        assert_eq!(cny.transactions[0].amount_minor, 120_000);
    }

    #[test]
    fn aud_v26_50_51_deduplicates_fit_id_and_reports_skipped_bad_rows() {
        let ofx = "OFXHEADER:100\n<OFX><CURDEF>USD<BANKTRANLIST><STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260115<TRNAMT>-15.99<FITID>DUP01<NAME>NETFLIX</STMTTRN><STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20260115<TRNAMT>-15.99<FITID>DUP01<NAME>NETFLIX</STMTTRN><STMTTRN><TRNTYPE>DEBIT<DTPOSTED>20261399<TRNAMT>-9.99<FITID>BAD01<NAME>BROKEN</STMTTRN></BANKTRANLIST></OFX>";
        let parsed = parse_statement_with_bills(ofx.as_bytes(), &[], None).expect("parse");
        assert_eq!(parsed.transactions.len(), 1);
        assert_eq!(parsed.skipped_duplicates, 1);
        assert_eq!(parsed.skipped_rows, 1);
        assert!(!parsed.warnings.is_empty());
        assert_eq!(parsed.totals_by_currency.get("USD"), Some(&1599));
    }
}
