use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};

use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::core::audit_chain;
use crate::core::crypto::{self, PwdHmacKey};
use crate::core::storage::cold::ColdStore;
use crate::core::storage::envelope;
use crate::ipc::IpcError;

use super::{short_secret_fingerprint, CodingHostPaths};

const MAX_DLP_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DLP_DEPTH: usize = 8;
const MAX_DLP_FILES: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpFindingDto {
    pub finding_id: String,
    pub severity: String,
    pub file_path: String,
    pub line_number: usize,
    pub source_tool: String,
    pub source_kind: String,
    pub secret_kind: String,
    pub pattern_kind: String,
    pub observed_at_ms: i64,
    pub fingerprint_prefix: String,
    pub short_fingerprint: String,
    /// `"managed_rotate_recommended"` | `"unmanaged_orphan_leak"`
    pub match_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_entity_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_entity_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_entity_title: Option<String>,
    /// `"rotate_in_vault"` | `"investigate_and_revoke"`
    pub next_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DlpScanReportDto {
    pub scanned_files_count: usize,
    pub total_findings_count: usize,
    pub managed_match_count: usize,
    pub orphan_leak_count: usize,
    pub elapsed_ms: u64,
    pub findings: Vec<DlpFindingDto>,
    pub audit_seq: u64,
}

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

fn detect_leaked_patterns_in_line(line: &str) -> Vec<(&'static str, String)> {
    let mut hits: Vec<(&'static str, String)> = Vec::new();
    let mut seen_ranges: Vec<(usize, usize)> = Vec::new();

    // 1. 私钥头（仅指纹化整行头标记，绝不留存明文）
    if let Some(pos) = line.find("-----BEGIN ") {
        if line[pos..].contains("PRIVATE KEY-----") {
            let end = line[pos..]
                .find("PRIVATE KEY-----")
                .map(|rel| pos + rel + "PRIVATE KEY-----".len())
                .unwrap_or(line.len());
            seen_ranges.push((pos, end));
            hits.push(("pem_private_key", line[pos..end].to_string()));
        }
    }

    // 2. 确定性云服务 / 大模型前缀
    let prefixes: &[(&str, &str, usize)] = &[
        ("sk-ant-", "anthropic_api_key", 24),
        ("sk-proj-", "openai_api_key", 24),
        ("sk-", "openai_api_key", 24),
        ("AIza", "gemini_api_key", 24),
        ("AKIA", "aws_access_key", 20),
        ("ghp_", "github_pat", 24),
        ("github_pat_", "github_pat", 24),
        ("glpat-", "gitlab_pat", 20),
        ("xoxb-", "slack_token", 20),
        ("xoxp-", "slack_token", 20),
        ("xoxa-", "slack_token", 20),
    ];

    for &(prefix, kind, min_len) in prefixes {
        let mut search_from = 0usize;
        while let Some(rel) = line[search_from..].find(prefix) {
            let abs = search_from + rel;
            let tok = extract_token_at(line, abs);
            let end = abs + tok.len();
            let overlaps = seen_ranges.iter().any(|&(s, e)| abs < e && end > s);
            if !overlaps && tok.len() >= min_len {
                if kind == "aws_access_key"
                    && !(tok.len() == 20 && tok[4..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
                {
                    search_from = end.max(abs + 1);
                    continue;
                }
                seen_ranges.push((abs, end));
                hits.push((kind, tok.to_string()));
            }
            search_from = end.max(abs + 1);
        }
    }

    // 3. 高熵 Bearer / 环境变量赋值令牌
    let lower = line.to_ascii_lowercase();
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
            let overlaps = seen_ranges.iter().any(|&(s, e)| val_start < e && end > s);
            if !overlaps
                && tok.len() >= 20
                && !tok.starts_with("av://")
                && !tok.starts_with("${")
                && shannon_entropy(tok) >= 3.5
            {
                seen_ranges.push((val_start, end));
                hits.push(("high_entropy_token", tok.to_string()));
            }
            search_from = end.max(abs + 1);
        }
    }

    hits
}

fn collect_vault_secret_fingerprints(
    conn: &Connection,
    cold: &ColdStore,
    pwd_hmac: &PwdHmacKey,
) -> HashMap<String, (String, String)> {
    let mut map = HashMap::new();
    let Ok(mut stmt) =
        conn.prepare("SELECT id, display_name, attributes_json FROM entities WHERE archived_at IS NULL;")
    else {
        return map;
    };
    let Ok(rows) = stmt.query_map([], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, String>(1)?,
            row.get::<_, String>(2)?,
        ))
    }) else {
        return map;
    };

    for row in rows.flatten() {
        let (entity_id, display_name, attrs_json) = row;
        let Ok(val) = serde_json::from_str::<Value>(&attrs_json) else {
            continue;
        };
        for field in ["password_ref", "root_credential_ref", "private_key_ref"] {
            if let Some(blob_id) = val
                .get(field)
                .and_then(|r| r.get("cold_blob_id"))
                .and_then(|b| b.as_str())
            {
                if let Ok(bytes) = cold.get(blob_id) {
                    if let Ok(secret) = String::from_utf8(bytes) {
                        let z = Zeroizing::new(secret);
                        let fp = short_secret_fingerprint(pwd_hmac, z.trim());
                        map.insert(fp, (entity_id.clone(), display_name.clone()));
                    }
                }
            }
        }
    }
    map
}

fn collect_files_recursive(
    root: &Path,
    source_kind: &'static str,
    depth: usize,
    out: &mut Vec<(&'static str, PathBuf)>,
) {
    if out.len() >= MAX_DLP_FILES || depth > MAX_DLP_DEPTH || !root.exists() {
        return;
    }
    if root.is_file() {
        out.push((source_kind, root.to_path_buf()));
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= MAX_DLP_FILES {
            break;
        }
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, source_kind, depth + 1, out);
        } else if path.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if matches!(
                ext.as_str(),
                "" | "txt" | "log" | "jsonl" | "json" | "md" | "history" | "zsh_history" | "bash_history"
            ) || path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("_history") || n.ends_with(".jsonl"))
            {
                out.push((source_kind, path));
            }
        }
    }
}

pub fn scan_transcript_and_shell_dlp(
    conn: &Connection,
    cold: &ColdStore,
    pwd_hmac: &PwdHmacKey,
    paths: &CodingHostPaths,
    extra_paths: &[PathBuf],
) -> Result<DlpScanReportDto, IpcError> {
    let started = Instant::now();
    let entity_fp_map = collect_vault_secret_fingerprints(conn, cold, pwd_hmac);

    let mut targets: Vec<(&'static str, PathBuf)> = Vec::new();
    for (source_kind, root) in paths.dlp_history_roots() {
        collect_files_recursive(&root, source_kind, 0, &mut targets);
    }
    for extra in extra_paths {
        collect_files_recursive(extra, "custom_history", 0, &mut targets);
    }

    let mut seen_paths = HashSet::new();
    targets.retain(|(_, p)| seen_paths.insert(p.clone()));

    let mut findings = Vec::new();
    let mut scanned_files_count = 0usize;

    for (source_kind, path) in targets {
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > MAX_DLP_FILE_BYTES {
            continue;
        }
        let observed_at_ms = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or_else(envelope::now_millis);

        let Ok(file) = File::open(&path) else {
            continue;
        };
        scanned_files_count += 1;
        let mut reader = BufReader::new(file);
        let mut line = String::new();
        let mut line_no = 0usize;

        loop {
            line.clear();
            let Ok(read_bytes) = reader.read_line(&mut line) else {
                break;
            };
            if read_bytes == 0 {
                break;
            }
            line_no += 1;
            let hits = detect_leaked_patterns_in_line(&line);
            for (pattern_kind, raw_secret) in hits {
                let z = Zeroizing::new(raw_secret);
                let fp = short_secret_fingerprint(pwd_hmac, z.trim());
                drop(z); // 立即销毁原始匹配片段，零明文留存

                let path_str = path.to_string_lossy().to_string();
                let finding_id = format!(
                    "dlp_{}",
                    &crypto::sha256_hex(
                        format!("{path_str}:{line_no}:{pattern_kind}:{fp}").as_bytes()
                    )[..16]
                );

                let (match_status, matched_entity_id, matched_entity_title, next_action) =
                    if let Some((eid, title)) = entity_fp_map.get(&fp) {
                        (
                            "managed_rotate_recommended".to_string(),
                            Some(eid.clone()),
                            Some(title.clone()),
                            "rotate_in_vault".to_string(),
                        )
                    } else {
                        (
                            "unmanaged_orphan_leak".to_string(),
                            None,
                            None,
                            "investigate_and_revoke".to_string(),
                        )
                    };

                let severity = match pattern_kind {
                    "pem_private_key"
                    | "aws_access_key"
                    | "openai_api_key"
                    | "anthropic_api_key"
                    | "gemini_api_key"
                    | "github_pat" => "critical",
                    _ => "high",
                };
                let fingerprint_prefix = fp.chars().take(12).collect::<String>();

                findings.push(DlpFindingDto {
                    finding_id,
                    severity: severity.to_string(),
                    file_path: path_str,
                    line_number: line_no,
                    source_tool: source_kind.to_string(),
                    source_kind: source_kind.to_string(),
                    secret_kind: pattern_kind.to_string(),
                    pattern_kind: pattern_kind.to_string(),
                    observed_at_ms,
                    fingerprint_prefix,
                    short_fingerprint: fp,
                    match_status,
                    matched_entity_id,
                    matched_entity_name: matched_entity_title.clone(),
                    matched_entity_title,
                    next_action,
                });
            }
        }
    }

    findings.sort_by(|a, b| {
        let sev_rank = |s: &str| match s {
            "critical" => 0u8,
            "high" => 1u8,
            _ => 2u8,
        };
        sev_rank(&a.severity)
            .cmp(&sev_rank(&b.severity))
            .then_with(|| {
                b.matched_entity_id
                    .is_some()
                    .cmp(&a.matched_entity_id.is_some())
            })
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line_number.cmp(&b.line_number))
    });

    let managed_match_count = findings
        .iter()
        .filter(|f| f.match_status == "managed_rotate_recommended")
        .count();
    let orphan_leak_count = findings.len().saturating_sub(managed_match_count);
    let elapsed_ms = started.elapsed().as_millis() as u64;

    let audit = audit_chain::append_audit_event(
        conn,
        "dlp_history_scan",
        "human",
        None,
        &json!({
            "scanned_files_count": scanned_files_count,
            "total_findings_count": findings.len(),
            "managed_match_count": managed_match_count,
            "orphan_leak_count": orphan_leak_count,
            "elapsed_ms": elapsed_ms,
        }),
        envelope::now_millis(),
    )?;

    Ok(DlpScanReportDto {
        scanned_files_count,
        total_findings_count: findings.len(),
        managed_match_count,
        orphan_leak_count,
        elapsed_ms,
        findings,
        audit_seq: audit.seq,
    })
}
