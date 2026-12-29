//! Wave V26-03 · Git `pre-commit` 离线密钥拦截纯核（零 Tauri / 零 SQLCipher / 零网络 / 零明文输出）。

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::avignore::{normalize_rel_path, AvIgnore};
use crate::rules;

pub const GIT_HOOK_BEGIN_MARKER: &str = "# ANCHOR_VAULT_GIT_PRE_COMMIT_BEGIN";
pub const GIT_HOOK_END_MARKER: &str = "# ANCHOR_VAULT_GIT_PRE_COMMIT_END";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitPreCommitFinding {
    pub file_path: String,
    pub line_number: usize,
    pub rule_id: String,
    /// `"sensitive_filename"` | `"secret_leak"`
    pub kind: String,
    pub short_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GitPreCommitReport {
    pub scanned_files: usize,
    pub scanned_added_lines: usize,
    pub findings: Vec<GitPreCommitFinding>,
}

impl GitPreCommitReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

fn short_fingerprint(parts: &[&str]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for part in parts {
        for byte in part.as_bytes() {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{:012x}", hash & 0xffff_ffff_ffff)
}

fn parse_diff_git_path(line: &str) -> Option<String> {
    let rest = line.strip_prefix("diff --git ")?;
    let idx = rest.rfind(" b/")?;
    let path = rest[idx + 3..].trim().trim_matches('"');
    if path.is_empty() {
        None
    } else {
        Some(path.replace('\\', "/"))
    }
}

fn parse_plus_plus_path(rest: &str) -> Option<String> {
    let raw = rest.trim();
    if raw == "/dev/null" {
        return None;
    }
    let raw = raw.trim_matches('"');
    let raw = raw.strip_prefix("b/").unwrap_or(raw);
    if raw.is_empty() {
        None
    } else {
        Some(raw.replace('\\', "/"))
    }
}

fn parse_hunk_new_start(header: &str) -> Option<usize> {
    let rest = header.strip_prefix("@@")?;
    let end = rest.find("@@")?;
    let inner = &rest[..end];
    let plus = inner.split_whitespace().find(|tok| tok.starts_with('+'))?;
    let start = plus[1..].split(',').next()?;
    start.parse::<usize>().ok()
}

fn file_suppressed(ignore: &AvIgnore, path: &str, rule_id: &str) -> bool {
    let rel = match ignore.base_dir.as_deref() {
        Some(base) => AvIgnore::relative_path(base, Path::new(path)),
        None => normalize_rel_path(path),
    };
    ignore.is_suppressed(&rel, rule_id)
}

/// 纯 Rust 离线扫描暂存区 Diff 与敏感文件名清单，返回脱敏报告（零明文）。
pub fn scan_staged_git_diff(
    diff_text: &str,
    staged_files: &[String],
    ignore: &AvIgnore,
) -> GitPreCommitReport {
    let mut findings: Vec<GitPreCommitFinding> = Vec::new();
    let mut seen_keys: std::collections::HashSet<(String, usize, String, String)> =
        std::collections::HashSet::new();

    for staged in staged_files {
        let path = staged.trim().replace('\\', "/");
        if path.is_empty() {
            continue;
        }
        if let Some(matched) = rules::classify_sensitive_candidate(&path) {
            if file_suppressed(ignore, &path, matched.rule_id) {
                continue;
            }
            let fp = short_fingerprint(&[&path, &matched.rule_id, "sensitive_filename"]);
            let key = (path.clone(), 0, matched.rule_id.to_string(), "sensitive_filename".to_string());
            if seen_keys.insert(key) {
                findings.push(GitPreCommitFinding {
                    file_path: path,
                    line_number: 0,
                    rule_id: matched.rule_id.to_string(),
                    kind: "sensitive_filename".to_string(),
                    short_fingerprint: fp,
                });
            }
        }
    }

    let mut current_file: Option<String> = None;
    let mut in_hunk = false;
    let mut new_line_no: usize = 0;
    let mut scanned_added_lines: usize = 0;

    for raw in diff_text.lines() {
        let line = raw.trim_end_matches('\r');
        if line.starts_with("diff --git ") {
            in_hunk = false;
            current_file = parse_diff_git_path(line);
            continue;
        }
        if !in_hunk {
            if let Some(rest) = line.strip_prefix("+++ ") {
                current_file = parse_plus_plus_path(rest);
                continue;
            }
            if line.starts_with("@@ ") {
                if let Some(start) = parse_hunk_new_start(line) {
                    new_line_no = start;
                    in_hunk = true;
                }
                continue;
            }
            continue;
        }
        if line.starts_with("@@ ") {
            if let Some(start) = parse_hunk_new_start(line) {
                new_line_no = start;
            }
            continue;
        }
        if let Some(content) = line.strip_prefix('+') {
            scanned_added_lines += 1;
            if let Some(file_path) = current_file.as_deref() {
                for (rule_id, _matched) in rules::detect_secret_leaks_in_line(content) {
                    if file_suppressed(ignore, file_path, rule_id) {
                        continue;
                    }
                    let fp = short_fingerprint(&[
                        file_path,
                        &new_line_no.to_string(),
                        rule_id,
                        "secret_leak",
                    ]);
                    let key = (
                        file_path.to_string(),
                        new_line_no,
                        rule_id.to_string(),
                        "secret_leak".to_string(),
                    );
                    if seen_keys.insert(key) {
                        findings.push(GitPreCommitFinding {
                            file_path: file_path.to_string(),
                            line_number: new_line_no,
                            rule_id: rule_id.to_string(),
                            kind: "secret_leak".to_string(),
                            short_fingerprint: fp,
                        });
                    }
                }
            }
            new_line_no += 1;
        } else if line.starts_with(' ') {
            new_line_no += 1;
        } else if line.starts_with('-') || line.starts_with('\\') {
            // 删除行与 "\ No newline at end of file" 不推进新文件行号
        } else {
            in_hunk = false;
        }
    }

    findings.sort_by(|a, b| {
        a.file_path
            .cmp(&b.file_path)
            .then(a.line_number.cmp(&b.line_number))
            .then(a.rule_id.cmp(&b.rule_id))
            .then(a.kind.cmp(&b.kind))
    });

    GitPreCommitReport {
        scanned_files: staged_files.len(),
        scanned_added_lines,
        findings,
    }
}

fn shell_single_quote(raw: &str) -> String {
    format!("'{}'", raw.replace('\'', "'\\''"))
}

fn render_hook_block(bridge_bin: &Path) -> String {
    let quoted = shell_single_quote(&bridge_bin.to_string_lossy());
    format!(
        "{GIT_HOOK_BEGIN_MARKER}\n\
# Managed by Anchor Vault Coding Shield — offline staged-secret pre-commit guard.\n\
ANCHOR_VAULT_BRIDGE={quoted}\n\
if [ ! -f \"$ANCHOR_VAULT_BRIDGE\" ] || [ ! -x \"$ANCHOR_VAULT_BRIDGE\" ]; then\n\
  echo \"Anchor Vault pre-commit guard binary missing; commit blocked (Fail-Closed). Run --install-git-hook --uninstall to remove.\" >&2\n\
  exit 2\n\
fi\n\
\"$ANCHOR_VAULT_BRIDGE\" --git-pre-commit\n\
anchor_vault_status=$?\n\
if [ \"$anchor_vault_status\" -ne 0 ]; then\n\
  exit \"$anchor_vault_status\"\n\
fi\n\
{GIT_HOOK_END_MARKER}\n"
    )
}

fn strip_hook_block(existing: &str) -> Option<String> {
    let begin = existing.find(GIT_HOOK_BEGIN_MARKER)?;
    let after_begin = begin + GIT_HOOK_BEGIN_MARKER.len();
    let end_rel = existing[after_begin..].find(GIT_HOOK_END_MARKER)?;
    let mut remove_end = after_begin + end_rel + GIT_HOOK_END_MARKER.len();
    if existing[remove_end..].starts_with("\r\n") {
        remove_end += 2;
    } else if existing[remove_end..].starts_with('\n') {
        remove_end += 1;
    }
    Some(format!("{}{}", &existing[..begin], &existing[remove_end..]))
}

/// 幂等拼装 pre-commit 钩子围栏段，无损保留用户原有脚本内容。
pub fn render_installed_pre_commit_hook(existing: Option<&str>, bridge_bin: &Path) -> String {
    let block_lf = render_hook_block(bridge_bin);
    match existing {
        Some(raw) if !raw.is_empty() => {
            let base = strip_hook_block(raw).unwrap_or_else(|| raw.to_string());
            let eol = if base.contains("\r\n") { "\r\n" } else { "\n" };
            let block = if eol == "\r\n" {
                block_lf.replace('\n', "\r\n")
            } else {
                block_lf
            };
            if base.starts_with("#!") {
                if let Some(nl) = base.find('\n') {
                    let split = nl + 1;
                    return format!("{}{}{}", &base[..split], block, &base[split..]);
                }
                return format!("{base}\n{block}");
            }
            format!("{block}{base}")
        }
        _ => format!("#!/bin/sh\n{block_lf}"),
    }
}

/// 卸载围栏段；若剩余内容为空或仅剩自动生成的无内容 shebang，返回 `None` 供调用方删除文件。
pub fn remove_installed_pre_commit_hook(existing: &str) -> Option<String> {
    let stripped = strip_hook_block(existing)?;
    if stripped.is_empty() || stripped == "#!/bin/sh\n" {
        return None;
    }
    Some(stripped)
}

#[cfg(test)]
mod git_hook_tests {
    use super::*;

    #[test]
    fn scan_detects_added_secret_lines_and_sensitive_filenames_without_plaintext() {
        let secret = "sk-proj-GitHookLeakSecret9988776655";
        let diff = format!(
            "diff --git a/src/config.rs b/src/config.rs\nindex 1111111..2222222 100644\n--- a/src/config.rs\n+++ b/src/config.rs\n@@ -1,2 +1,4 @@\n pub fn main() {{}}\n+let leaked = \"{secret}\";\n+let clean = 1;\n"
        );
        let staged = vec!["src/config.rs".to_string(), "fixtures/.env".to_string()];
        let ignore = AvIgnore::parse("");
        let report = scan_staged_git_diff(&diff, &staged, &ignore);
        assert_eq!(report.scanned_added_lines, 2);
        assert_eq!(report.findings.len(), 2, "findings={report:?}");
        let secret_hit = report
            .findings
            .iter()
            .find(|f| f.kind == "secret_leak")
            .expect("secret leak finding");
        assert_eq!(secret_hit.file_path, "src/config.rs");
        assert_eq!(secret_hit.line_number, 2);
        assert_eq!(secret_hit.rule_id, "openai_api_key");
        assert_eq!(secret_hit.short_fingerprint.len(), 12);
        let env_hit = report
            .findings
            .iter()
            .find(|f| f.kind == "sensitive_filename")
            .expect("sensitive filename finding");
        assert_eq!(env_hit.file_path, "fixtures/.env");
        assert_eq!(env_hit.rule_id, "env_file");
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains(secret), "report must not echo secret");
    }

    #[test]
    fn scan_respects_avignore_for_non_core_rules_but_not_prem_markers() {
        let aws_key = "AKIAIOSFODNN7REALKEY";
        let diff = format!(
            "diff --git a/fixtures/sample.txt b/fixtures/sample.txt\n+++ b/fixtures/sample.txt\n@@ -0,0 +1 @@\n+{aws_key}\ndiff --git a/fixtures/key.pem b/fixtures/key.pem\n+++ b/fixtures/key.pem\n@@ -0,0 +1 @@\n+-----BEGIN RSA PRIVATE KEY-----\n"
        );
        let staged = vec![
            "fixtures/sample.txt".to_string(),
            "fixtures/key.pem".to_string(),
        ];
        let ignore = AvIgnore::parse("fixtures/ rule:aws_access_key\n");
        let report = scan_staged_git_diff(&diff, &staged, &ignore);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.file_path == "fixtures/sample.txt"),
            "aws key in ignored fixture must be suppressed: {report:?}"
        );
        assert!(
            report.findings.iter().any(|f| f.rule_id == "pem_private_key"),
            "PEM private key must never be suppressed: {report:?}"
        );
    }

    #[test]
    fn install_and_uninstall_hook_is_idempotent_and_preserves_user_script() {
        let bridge = Path::new("/opt/anchor/anchor-mcp-bridge");
        let original = "#!/bin/sh\necho user-pre-commit\n";
        let once = render_installed_pre_commit_hook(Some(original), bridge);
        let twice = render_installed_pre_commit_hook(Some(&once), bridge);
        assert_eq!(once, twice, "render must be idempotent");
        assert_eq!(once.matches(GIT_HOOK_BEGIN_MARKER).count(), 1);
        assert_eq!(once.matches(GIT_HOOK_END_MARKER).count(), 1);
        assert!(once.contains("echo user-pre-commit"));
        assert!(once.contains("--git-pre-commit"));

        let restored = remove_installed_pre_commit_hook(&once).expect("remaining user script");
        assert!(restored.contains("echo user-pre-commit"));
        assert!(!restored.contains(GIT_HOOK_BEGIN_MARKER));
        let clean_removed = remove_installed_pre_commit_hook(
            &render_installed_pre_commit_hook(None, bridge),
        );
        assert!(clean_removed.is_none(), "auto-created hook should be deleted");
    }

    #[test]
    fn hook_guard_precedes_user_exit_and_fails_closed_when_bridge_unavailable() {
        let bridge = Path::new("/opt/anchor/anchor-mcp-bridge");
        let original = "#!/bin/sh\necho legacy\nexit 0\n";
        let installed = render_installed_pre_commit_hook(Some(original), bridge);
        let begin = installed.find(GIT_HOOK_BEGIN_MARKER).expect("begin");
        let exit_pos = installed.find("exit 0").expect("legacy exit");
        assert!(begin < exit_pos, "guard fence must run before user body");
        assert!(installed.contains("commit blocked (Fail-Closed)"));
        assert!(installed.contains("exit 2"));
        assert_eq!(
            remove_installed_pre_commit_hook(&installed).as_deref(),
            Some(original)
        );
    }

    #[test]
    fn hook_roundtrip_preserves_crlf_and_missing_trailing_newline() {
        let bridge = Path::new("/opt/anchor/anchor-mcp-bridge");
        for original in [
            "#!/bin/sh\r\necho crlf\r\n",
            "#!/bin/sh\necho no-trailing-newline",
            "#!/bin/sh\r\necho crlf-no-trailing",
            "#!/bin/sh\r\n",
            "echo no-shebang-crlf\r\n",
            "echo no-shebang-no-newline",
        ] {
            let installed = render_installed_pre_commit_hook(Some(original), bridge);
            let again = render_installed_pre_commit_hook(Some(&installed), bridge);
            assert_eq!(installed, again, "idempotent for {original:?}");
            assert!(installed.contains(GIT_HOOK_BEGIN_MARKER));
            let restored = remove_installed_pre_commit_hook(&installed).expect("restored");
            assert_eq!(restored, original, "byte-exact roundtrip for {original:?}");
        }
    }
}
