//! Wave V26-03 · `--git-pre-commit` 与 `--install-git-hook [--uninstall]` 独立 CLI 模块。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anchor_shield_core::avignore::AvIgnore;
use anchor_shield_core::git_hook::{
    remove_installed_pre_commit_hook, render_installed_pre_commit_hook, scan_staged_git_diff,
};

use super::BridgeConfig;

#[derive(Debug)]
pub(crate) struct GitHookCliOutcome {
    pub exit_code: u8,
    pub stdout: String,
    pub stderr: String,
}

fn resolve_repo_dir(repo: Option<&str>) -> Result<PathBuf, String> {
    match repo {
        Some(raw) => Ok(PathBuf::from(raw)),
        None => std::env::current_dir().map_err(|e| format!("无法确定当前仓库目录: {e}")),
    }
}

fn run_git(repo: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("无法启动 git（请确认已安装 Git）: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "git {} 失败: {}",
            args.join(" "),
            err.trim()
        ));
    }
    Ok(out.stdout)
}

/// 纯离线扫描 GIT 暂存区：0 命中退出 0；>=1 命中输出脱敏报告并退出 2；git 异常 Fail-Closed 退出 1。
pub(crate) fn run_git_pre_commit_cli(
    repo: Option<&str>,
    json_output: bool,
) -> Result<GitHookCliOutcome, String> {
    let repo_dir = resolve_repo_dir(repo)?;
    if !repo_dir.is_dir() {
        return Err(format!("仓库目录不存在: {}", repo_dir.display()));
    }
    run_git(&repo_dir, &["rev-parse", "--is-inside-work-tree"])?;

    let names_raw = run_git(
        &repo_dir,
        &["diff", "--cached", "--name-only", "--diff-filter=ACMR"],
    )?;
    let diff_raw = run_git(&repo_dir, &["diff", "--cached", "--no-color", "-U0"])?;

    let names_text = String::from_utf8_lossy(&names_raw);
    let staged_files: Vec<String> = names_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    let diff_text = String::from_utf8_lossy(&diff_raw);
    let ignore = AvIgnore::load_from_dir(&repo_dir);
    let report = scan_staged_git_diff(&diff_text, &staged_files, &ignore);

    if report.is_clean() {
        let stdout = if json_output {
            let mut s = serde_json::to_string(&report)
                .map_err(|e| format!("序列化 pre-commit 报告失败: {e}"))?;
            s.push('\n');
            s
        } else {
            String::new()
        };
        return Ok(GitHookCliOutcome {
            exit_code: 0,
            stdout,
            stderr: String::new(),
        });
    }

    let (stdout, stderr) = if json_output {
        let mut s = serde_json::to_string_pretty(&report)
            .map_err(|e| format!("序列化 pre-commit 报告失败: {e}"))?;
        s.push('\n');
        (s, String::new())
    } else {
        let mut report_text = format!(
            "anchor-mcp-bridge --git-pre-commit 拦截 {} 项疑似敏感暂存内容（零明文，仅指纹）：\n",
            report.findings.len()
        );
        for finding in &report.findings {
            report_text.push_str(&format!(
                "  - [{kind}] {file}:{line} rule={rule} fp={fp}\n",
                kind = finding.kind,
                file = finding.file_path,
                line = finding.line_number,
                rule = finding.rule_id,
                fp = finding.short_fingerprint,
            ));
        }
        report_text.push_str(
            "请移除暂存区明文密料，或通过 anchor-mcp-bridge --seal-from-command 盲封进 Anchor Vault 待审箱；合法夹具可在 .avignore 声明豁免。\n",
        );
        (String::new(), report_text)
    };
    Ok(GitHookCliOutcome {
        exit_code: 2,
        stdout,
        stderr,
    })
}

fn resolve_pre_commit_hook_path(repo: &Path) -> Result<PathBuf, String> {
    let raw = run_git(repo, &["rev-parse", "--git-path", "hooks/pre-commit"])?;
    let text = String::from_utf8_lossy(&raw).trim().to_string();
    if text.is_empty() {
        return Err("无法解析 .git/hooks/pre-commit 路径".to_string());
    }
    let path = PathBuf::from(&text);
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(repo.join(path))
    }
}

#[cfg(unix)]
fn ensure_hook_executable(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("读取 hook 权限失败: {e}"))?
        .permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).map_err(|e| format!("设置 hook 可执行权限失败: {e}"))
}

#[cfg(not(unix))]
fn ensure_hook_executable(_path: &Path) -> Result<(), String> {
    Ok(())
}

pub(crate) fn run_install_git_hook_cli(
    repo: Option<&str>,
    uninstall: bool,
    bridge_bin: &Path,
) -> Result<GitHookCliOutcome, String> {
    let repo_dir = resolve_repo_dir(repo)?;
    if !repo_dir.is_dir() {
        return Err(format!("仓库目录不存在: {}", repo_dir.display()));
    }
    run_git(&repo_dir, &["rev-parse", "--is-inside-work-tree"])?;
    let hook_path = resolve_pre_commit_hook_path(&repo_dir)?;
    let existing = if hook_path.exists() {
        Some(
            fs::read_to_string(&hook_path)
                .map_err(|e| format!("读取现有 pre-commit 钩子失败: {e}"))?,
        )
    } else {
        None
    };

    if uninstall {
        let Some(existing_text) = existing else {
            return Ok(GitHookCliOutcome {
                exit_code: 0,
                stdout: String::new(),
                stderr: format!("未发现 pre-commit 钩子: {}\n", hook_path.display()),
            });
        };
        let Some(remainder) = remove_installed_pre_commit_hook(&existing_text) else {
            if hook_path.exists() {
                fs::remove_file(&hook_path)
                    .map_err(|e| format!("删除空 pre-commit 钩子失败: {e}"))?;
            }
            return Ok(GitHookCliOutcome {
                exit_code: 0,
                stdout: format!("Anchor Vault pre-commit 钩子已卸载: {}\n", hook_path.display()),
                stderr: String::new(),
            });
        };
        fs::write(&hook_path, remainder.as_bytes())
            .map_err(|e| format!("写回 pre-commit 钩子失败: {e}"))?;
        ensure_hook_executable(&hook_path)?;
        return Ok(GitHookCliOutcome {
            exit_code: 0,
            stdout: format!("Anchor Vault pre-commit 钩子已卸载: {}\n", hook_path.display()),
            stderr: String::new(),
        });
    }

    if let Some(parent) = hook_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建 hooks 目录失败: {e}"))?;
    }
    let rendered = render_installed_pre_commit_hook(existing.as_deref(), bridge_bin);
    fs::write(&hook_path, rendered.as_bytes())
        .map_err(|e| format!("写入 pre-commit 钩子失败: {e}"))?;
    ensure_hook_executable(&hook_path)?;
    let _ = std::io::stdout().flush();
    Ok(GitHookCliOutcome {
        exit_code: 0,
        stdout: format!(
            "Anchor Vault pre-commit 护盾已幂等装配: {}（围栏段可重复安装/无损卸载）\n",
            hook_path.display()
        ),
        stderr: String::new(),
    })
}

/// 独立侧车 CLI 调度入口（main.rs 仅做极薄分发）。
pub(crate) fn run_cli(config: &BridgeConfig) -> u8 {
    let outcome = if config.git_pre_commit {
        run_git_pre_commit_cli(config.repo_dir.as_deref(), config.json_output)
    } else {
        let bridge_bin = std::env::current_exe().unwrap_or_else(|_| {
            PathBuf::from(if cfg!(windows) {
                "anchor-mcp-bridge.exe"
            } else {
                "anchor-mcp-bridge"
            })
        });
        run_install_git_hook_cli(
            config.repo_dir.as_deref(),
            config.git_hook_uninstall,
            &bridge_bin,
        )
    };
    match outcome {
        Ok(out) => {
            if !out.stdout.is_empty() {
                print!("{}", out.stdout);
            }
            if !out.stderr.is_empty() {
                eprint!("{}", out.stderr);
            }
            out.exit_code
        }
        Err(err) => {
            eprintln!("anchor-mcp-bridge git-hook error: {err}");
            1
        }
    }
}

#[cfg(test)]
mod git_hook_cli_tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_repo(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "av-v2603-git-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let status = Command::new("git")
            .arg("init")
            .arg(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn git init");
        assert!(status.success(), "git init must succeed");
        dir
    }

    fn git(repo: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(repo)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .expect("spawn git");
        assert!(status.success(), "git {args:?} must succeed");
    }

    #[test]
    fn git_pre_commit_cli_blocks_secrets_and_respects_avignore() {
        let repo = temp_repo("precommit");
        fs::write(repo.join(".avignore"), "fixtures/ rule:aws_access_key\n").unwrap();
        fs::create_dir_all(repo.join("fixtures")).unwrap();
        fs::create_dir_all(repo.join("src")).unwrap();
        fs::write(repo.join("src/clean.rs"), "pub fn ok() {}\n").unwrap();
        git(&repo, &["add", "src/clean.rs"]);
        let clean = run_git_pre_commit_cli(Some(repo.to_str().unwrap()), true).unwrap();
        assert_eq!(clean.exit_code, 0, "clean stage must pass: {}", clean.stderr);

        fs::write(
            repo.join("fixtures/sample.txt"),
            "AWS=AKIAIOSFODNN7REALKEY\n",
        )
        .unwrap();
        git(&repo, &["add", "fixtures/sample.txt"]);
        let ignored = run_git_pre_commit_cli(Some(repo.to_str().unwrap()), true).unwrap();
        assert_eq!(
            ignored.exit_code, 0,
            "avignore fixture must be suppressed: {}",
            ignored.stderr
        );

        let secret = "sk-proj-GitCliSecret998877665544332211";
        fs::write(repo.join("src/leak.rs"), format!("let key = \"{secret}\";\n")).unwrap();
        git(&repo, &["add", "src/leak.rs"]);
        let blocked = run_git_pre_commit_cli(Some(repo.to_str().unwrap()), true).unwrap();
        assert_eq!(blocked.exit_code, 2, "staged secret must exit 2");
        let parsed: serde_json::Value = serde_json::from_str(&blocked.stdout).unwrap();
        assert_eq!(parsed["findings"][0]["rule_id"], "openai_api_key");
        assert_eq!(parsed["findings"][0]["file_path"], "src/leak.rs");
        assert!(!blocked.stdout.contains(secret));
        assert!(!blocked.stderr.contains(secret));

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn install_git_hook_idempotent_and_uninstall_restores_user_script() {
        let repo = temp_repo("installhook");
        let hook_path = resolve_pre_commit_hook_path(&repo).unwrap();
        fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
        let user_script = "#!/bin/sh\necho user-pre-commit\n";
        fs::write(&hook_path, user_script).unwrap();
        let bridge = Path::new("/opt/anchor-vault/anchor-mcp-bridge");

        let first = run_install_git_hook_cli(Some(repo.to_str().unwrap()), false, bridge).unwrap();
        assert_eq!(first.exit_code, 0);
        let installed = fs::read_to_string(&hook_path).unwrap();
        assert_eq!(
            installed
                .matches(anchor_shield_core::GIT_HOOK_BEGIN_MARKER)
                .count(),
            1
        );
        assert!(installed.contains("echo user-pre-commit"));
        assert!(installed.contains("--git-pre-commit"));
        assert!(installed.contains("commit blocked (Fail-Closed)"));
        assert!(installed.contains("exit 2"));
        let begin_idx = installed
            .find(anchor_shield_core::GIT_HOOK_BEGIN_MARKER)
            .expect("begin marker");
        let user_idx = installed.find("echo user-pre-commit").expect("user body");
        assert!(begin_idx < user_idx, "guard fence must precede user body");

        let second = run_install_git_hook_cli(Some(repo.to_str().unwrap()), false, bridge).unwrap();
        assert_eq!(second.exit_code, 0);
        assert_eq!(
            fs::read_to_string(&hook_path).unwrap(),
            installed,
            "hook install must be idempotent"
        );

        let uninstalled =
            run_install_git_hook_cli(Some(repo.to_str().unwrap()), true, bridge).unwrap();
        assert_eq!(uninstalled.exit_code, 0);
        let restored = fs::read_to_string(&hook_path).unwrap();
        assert!(restored.contains("echo user-pre-commit"));
        assert!(!restored.contains(anchor_shield_core::GIT_HOOK_BEGIN_MARKER));

        let _ = fs::remove_dir_all(&repo);
    }

    #[test]
    fn git_pre_commit_fail_closed_outside_repo() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "av-v2603-notgit-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let err = run_git_pre_commit_cli(Some(dir.to_str().unwrap()), false).unwrap_err();
        assert!(err.contains("git"), "err={err}");
        let _ = fs::remove_dir_all(&dir);
    }
}
