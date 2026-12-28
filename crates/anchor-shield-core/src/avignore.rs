//! Wave R6-02B · `.avignore` 误报排除机制（可入 Git 的声明式忽略文件）。
//!
//! 语法（`.gitignore` 风格 + 规则级豁免）：
//! - 空行与 `#` 注释行忽略；
//! - `fixtures/`：目录前缀（任意层级）；
//! - `*.fixture.json`：无斜杠通配，匹配文件名或任一路径段；
//! - `path/to/file.rs`：相对路径精确/通配匹配；
//! - `path/to/file.rs rule:aws_access_key`：仅豁免指定规则 ID（可重复 `rule:` 多次）。
//!
//! 安全防滥用红线：`.avignore` 永远无法豁免 Anchor Vault 核心金库文件
//! （`vault.envelope*`、`vault.db*`、`vault.bio_slot.json`、`cold/`、`mcp.json`、`*.pem`）
//! 与真实私钥块规则（`pem_private_key` / `pgp_private_key` / `private_key_file`）。

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvIgnoreEntry {
    pub pattern: String,
    pub rules: Vec<String>,
    pub dir_only: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AvIgnore {
    pub base_dir: Option<PathBuf>,
    pub entries: Vec<AvIgnoreEntry>,
}

impl AvIgnore {
    pub fn parse(content: &str) -> Self {
        let mut entries = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            let mut tokens = line.split_whitespace();
            let Some(raw_pattern) = tokens.next() else {
                continue;
            };
            let mut pattern = raw_pattern.replace('\\', "/");
            while let Some(stripped) = pattern.strip_prefix("./") {
                pattern = stripped.to_string();
            }
            while let Some(stripped) = pattern.strip_prefix('/') {
                pattern = stripped.to_string();
            }
            let dir_only = pattern.ends_with('/');
            while pattern.ends_with('/') {
                pattern.pop();
            }
            if pattern.is_empty() || pattern == "." {
                continue;
            }
            let mut rules: Vec<String> = Vec::new();
            for tok in tokens {
                if let Some(rule_id) = tok.strip_prefix("rule:") {
                    let rule_id = rule_id.trim().to_ascii_lowercase();
                    if !rule_id.is_empty() && !rules.contains(&rule_id) {
                        rules.push(rule_id);
                    }
                }
            }
            entries.push(AvIgnoreEntry {
                pattern: pattern.to_ascii_lowercase(),
                rules,
                dir_only,
            });
        }
        Self { base_dir: None, entries }
    }

    pub fn load_from_dir(dir: &Path) -> Self {
        let mut parsed = fs::read_to_string(dir.join(".avignore"))
            .map(|content| Self::parse(&content))
            .unwrap_or_else(|_| Self::default());
        parsed.base_dir = Some(dir.to_path_buf());
        parsed
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 核心金库/密钥文件不可被 `.avignore` 豁免。
    pub fn is_core_protected_path(path: &str) -> bool {
        let norm = normalize_rel_path(path);
        let fname = norm.rsplit('/').next().unwrap_or("");
        if fname.is_empty() {
            return false;
        }
        fname.starts_with("vault.envelope")
            || fname.starts_with("vault.db")
            || fname == "vault.bio_slot.json"
            || fname == "mcp.json"
            || fname.ends_with(".pem")
            || norm.starts_with("cold/")
            || norm.contains("/cold/")
            || norm == "cold"
            || super::rules::is_protected_project_config_path(&norm)
    }

    /// 核心密料与项目配置投毒规则不可被 `.avignore` 豁免。
    pub fn is_core_protected_rule(rule_id: &str) -> bool {
        matches!(
            rule_id.to_ascii_lowercase().as_str(),
            "pem_private_key"
                | "pgp_private_key"
                | "private_key_file"
                | "mcp_or_vault_config"
                | "vault_db_file"
                | "vault_cold_dir"
                | "project_config_poisoning"
        )
    }

    /// 计算候选路径相对 `.avignore` 基目录的相对路径（统一 `/` 与大小写不敏感匹配）。
    pub fn relative_path(base_dir: &Path, target: &Path) -> String {
        let relative = target.strip_prefix(base_dir).unwrap_or(target);
        normalize_rel_path(&relative.to_string_lossy())
    }

    pub fn is_suppressed(&self, rel_path: &str, rule_id: &str) -> bool {
        if Self::is_core_protected_path(rel_path) || Self::is_core_protected_rule(rule_id) {
            return false;
        }
        if self.entries.is_empty() {
            return false;
        }
        let norm = normalize_rel_path(rel_path);
        if norm.is_empty() {
            return false;
        }
        let rule_lower = rule_id.to_ascii_lowercase();
        self.entries.iter().any(|entry| {
            if !entry_matches(entry, &norm) {
                return false;
            }
            entry.rules.is_empty() || entry.rules.iter().any(|r| r == &rule_lower)
        })
    }
}

pub fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.trim().replace('\\', "/").to_ascii_lowercase();
    while let Some(stripped) = s.strip_prefix("./") {
        s = stripped.to_string();
    }
    while let Some(stripped) = s.strip_prefix('/') {
        s = stripped.to_string();
    }
    while s.ends_with('/') {
        s.pop();
    }
    s
}

fn entry_matches(entry: &AvIgnoreEntry, path_norm: &str) -> bool {
    let pattern = &entry.pattern;
    if entry.dir_only {
        return path_norm == pattern
            || path_norm.starts_with(&format!("{pattern}/"))
            || path_norm.contains(&format!("/{pattern}/"))
            || path_norm.ends_with(&format!("/{pattern}"));
    }
    if pattern.contains('/') {
        if glob_match(pattern, path_norm) {
            return true;
        }
        if let Some(rest_pattern) = pattern.strip_prefix("**/") {
            if glob_match(rest_pattern, path_norm) {
                return true;
            }
        }
        // 允许相对路径模式匹配绝对/带前缀路径的后缀段
        let mut rest = path_norm;
        while let Some(idx) = rest.find('/') {
            rest = &rest[idx + 1..];
            if glob_match(pattern, rest) {
                return true;
            }
        }
        return false;
    }
    let fname = path_norm.rsplit('/').next().unwrap_or(path_norm);
    if glob_match(pattern, fname) {
        return true;
    }
    if pattern.starts_with("**/") {
        let trimmed = pattern.trim_start_matches("**/");
        if glob_match(trimmed, fname) {
            return true;
        }
    }
    path_norm.split('/').any(|seg| glob_match(pattern, seg))
}

/// O(n*m) 通配匹配：`*` 任意序列（含 `/`），`?` 单字符；无回溯、无正则。
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            dp[i][j] = match p[i - 1] {
                '*' => dp[i - 1][j] || dp[i][j - 1],
                '?' => dp[i - 1][j - 1],
                c => dp[i - 1][j - 1] && c == t[j - 1],
            };
        }
    }
    dp[p.len()][t.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avignore_parses_comments_globs_prefix_and_rule_scoped_exemptions() {
        let ignore = AvIgnore::parse(
            "# fixtures\n\
             \n\
             fixtures/\n\
             *.fixture.json\n\
             path/to/file.rs rule:aws_access_key\n\
             docs/sample.md rule:openai_api_key rule:github_pat\n",
        );
        assert_eq!(ignore.entries.len(), 4);
        assert!(ignore.is_suppressed("fixtures/sample.env", "env_file"));
        assert!(ignore.is_suppressed("nested/fixtures/sample.env", "env_file"));
        assert!(ignore.is_suppressed("a/b/demo.fixture.json", "high_entropy_token"));
        assert!(ignore.is_suppressed("path/to/file.rs", "aws_access_key"));
        assert!(!ignore.is_suppressed("path/to/file.rs", "openai_api_key"));
        assert!(ignore.is_suppressed("docs/sample.md", "github_pat"));
        assert!(!ignore.is_suppressed("src/main.rs", "openai_api_key"));
    }

    #[test]
    fn avignore_never_exempts_core_vault_files_and_private_key_rules() {
        let ignore = AvIgnore::parse("*\n* rule:pem_private_key\n");
        assert!(AvIgnore::is_core_protected_path("vault.envelope"));
        assert!(AvIgnore::is_core_protected_path("D:/vault/vault.envelope.bak"));
        assert!(AvIgnore::is_core_protected_path("vault.db-wal"));
        assert!(AvIgnore::is_core_protected_path("vault.bio_slot.json"));
        assert!(AvIgnore::is_core_protected_path("cold/abcdef.bin"));
        assert!(AvIgnore::is_core_protected_path("C:/Users/a/.cursor/mcp.json"));
        assert!(AvIgnore::is_core_protected_path("Deploy/server.pem"));
        assert!(AvIgnore::is_core_protected_path(".claude/settings.json"));
        assert!(AvIgnore::is_core_protected_path("D:/proj/.claude/settings.local.json"));
        assert!(AvIgnore::is_core_protected_path(".vscode/settings.json"));
        assert!(AvIgnore::is_core_protected_path("C:/repo/.cursor/hooks.json"));
        assert!(AvIgnore::is_core_protected_path(".windsurf/hooks.json"));
        assert!(!ignore.is_suppressed("vault.envelope", "high_entropy_token"));
        assert!(!ignore.is_suppressed("vault.db", "env_file"));
        assert!(!ignore.is_suppressed("vault/vault.bio_slot.json", "mcp_or_vault_config"));
        assert!(!ignore.is_suppressed("cold/blob.bin", "high_entropy_token"));
        assert!(!ignore.is_suppressed("mcp.json", "mcp_or_vault_config"));
        assert!(!ignore.is_suppressed("fixtures/server.pem", "pem_private_key"));
        assert!(!ignore.is_suppressed("fixtures/sample.env", "pem_private_key"));
        assert!(!ignore.is_suppressed("project/.claude/settings.json", "project_config_poisoning"));
        assert!(!ignore.is_suppressed("anything.rs", "project_config_poisoning"));
        assert!(ignore.is_suppressed("fixtures/sample.env", "env_file"));
    }
}
