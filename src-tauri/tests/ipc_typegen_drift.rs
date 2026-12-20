//! WO-R6-01B · Rust 单源 IPC TypeScript 类型漂移门禁。
//!
//! 断言 `src/lib/generated/ipcTypes.ts`：
//! 1. 覆盖 `src-tauri/src/ipc.rs` 全部公开 `pub struct` / `pub enum` DTO；
//! 2. 精确覆盖 `src-tauri/src/lib.rs` `tauri::generate_handler!` 全部 212 条 `vault_*` 命令
//!    （`VaultIpcCommand` 联合类型与 `VAULT_IPC_COMMANDS` 常量一致）；
//! 3. 与 `scripts/gen_ipc_types.py` 的重新生成结果逐字节一致（调用 `--check`）。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const EXPECTED_COMMAND_COUNT: usize = 212;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("src-tauri must have a repository parent")
        .to_path_buf()
}

fn read_text(rel: &str) -> String {
    let path = repo_root().join(rel);
    fs::read_to_string(&path).unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn parse_ipc_dto_names(ipc_rs: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in ipc_rs.lines() {
        for kw in ["pub struct ", "pub enum "] {
            if let Some(rest) = line.strip_prefix(kw) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                assert!(!name.is_empty(), "malformed DTO declaration: {line}");
                names.push(name);
            }
        }
    }
    names
}

fn parse_ts_exports(ts: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for line in ts.lines() {
        for prefix in ["export interface ", "export type ", "export const "] {
            if let Some(rest) = line.strip_prefix(prefix) {
                let name: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if !name.is_empty() {
                    names.insert(name);
                }
            }
        }
    }
    names
}

fn parse_generate_handler_commands(lib_rs: &str) -> Vec<String> {
    let marker = "tauri::generate_handler!";
    let marker_pos = lib_rs
        .find(marker)
        .expect("tauri::generate_handler! not found in lib.rs");
    let bytes = lib_rs.as_bytes();
    let open = marker_pos
        + lib_rs[marker_pos..]
            .find('[')
            .expect("generate_handler! must contain '['");
    let mut depth = 0usize;
    let mut close = None;
    for (k, b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(k);
                    break;
                }
            }
            _ => {}
        }
    }
    let close = close.expect("unterminated generate_handler![...]");
    let body = &lib_rs[open + 1..close];
    let mut commands = Vec::new();
    for entry in body.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let cmd = entry
            .rsplit("::")
            .next()
            .expect("handler entry must be a path")
            .trim();
        assert!(
            cmd.starts_with("vault_"),
            "non vault_* IPC handler registered: {entry}"
        );
        commands.push(cmd.to_string());
    }
    commands
}

fn quoted_strings(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let end = after.find('"').expect("unterminated string literal");
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out
}

fn parse_ts_commands(ts: &str) -> (Vec<String>, Vec<String>) {
    let const_pos = ts
        .find("export const VAULT_IPC_COMMANDS = [")
        .expect("VAULT_IPC_COMMANDS const not found in ipcTypes.ts");
    let const_body_start = const_pos + "export const VAULT_IPC_COMMANDS = [".len();
    let const_end = ts[const_body_start..]
        .find("] as const;")
        .expect("VAULT_IPC_COMMANDS must end with '] as const;'");
    let const_cmds = quoted_strings(&ts[const_body_start..const_body_start + const_end]);

    let union_pos = ts
        .find("export type VaultIpcCommand =")
        .expect("VaultIpcCommand union not found in ipcTypes.ts");
    let union_start = union_pos + "export type VaultIpcCommand =".len();
    let union_end = ts[union_start..]
        .find(';')
        .expect("VaultIpcCommand union must end with ';'");
    let union_cmds = quoted_strings(&ts[union_start..union_start + union_end]);
    (const_cmds, union_cmds)
}

fn run_generator_check() -> Result<(), String> {
    let root = repo_root();
    let script = root.join("scripts").join("gen_ipc_types.py");
    assert!(
        script.is_file(),
        "generator script missing: {}",
        script.display()
    );
    let attempts: [(&str, &[&str]); 2] = [
        ("python", &["-X", "utf8"]),
        ("py", &["-3", "-X", "utf8"]),
    ];
    let mut last_err = String::new();
    for (program, prefix_args) in attempts {
        let mut cmd = Command::new(program);
        cmd.current_dir(&root);
        for arg in prefix_args {
            cmd.arg(arg);
        }
        cmd.arg(&script).arg("--check");
        match cmd.output() {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                if output.status.success() {
                    return Ok(());
                }
                return Err(format!(
                    "generator --check failed ({program}) status={:?}\nstdout: {stdout}\nstderr: {stderr}",
                    output.status.code()
                ));
            }
            Err(err) => {
                last_err = format!("{program}: {err}");
            }
        }
    }
    Err(format!(
        "unable to execute scripts/gen_ipc_types.py with python or py: {last_err}"
    ))
}

#[test]
fn ipc_types_covers_all_ipc_rs_dtos() {
    let ipc_rs = read_text("src-tauri/src/ipc.rs");
    let ts = read_text("src/lib/generated/ipcTypes.ts");
    assert!(
        ts.starts_with("/* AUTO-GENERATED FROM src-tauri/src/ipc.rs & src-tauri/src/lib.rs — DO NOT EDIT MANUALLY */"),
        "generated header marker missing or altered"
    );
    let dto_names = parse_ipc_dto_names(&ipc_rs);
    assert!(
        !dto_names.is_empty(),
        "no pub struct/enum DTOs parsed from ipc.rs"
    );
    let ts_exports = parse_ts_exports(&ts);
    let missing: Vec<&String> = dto_names
        .iter()
        .filter(|name| !ts_exports.contains(*name))
        .collect();
    assert!(
        missing.is_empty(),
        "ipcTypes.ts missing {} ipc.rs DTO definitions: {:?}",
        missing.len(),
        missing
    );
    let mut unique = BTreeSet::new();
    for name in &dto_names {
        assert!(unique.insert(name), "duplicate DTO name in ipc.rs: {name}");
    }
    eprintln!(
        "ipc_typegen_drift: {} ipc.rs DTOs covered ({} exported TS definitions)",
        dto_names.len(),
        ts_exports.len()
    );
}

#[test]
fn ipc_types_covers_all_212_vault_commands() {
    let lib_rs = read_text("src-tauri/src/lib.rs");
    let ts = read_text("src/lib/generated/ipcTypes.ts");
    let commands = parse_generate_handler_commands(&lib_rs);
    assert_eq!(
        commands.len(),
        EXPECTED_COMMAND_COUNT,
        "generate_handler! must register exactly {EXPECTED_COMMAND_COUNT} vault_* commands"
    );
    let unique: BTreeSet<&String> = commands.iter().collect();
    assert_eq!(
        unique.len(),
        EXPECTED_COMMAND_COUNT,
        "generate_handler! contains duplicate command names"
    );
    let (const_cmds, union_cmds) = parse_ts_commands(&ts);
    assert_eq!(
        const_cmds.len(),
        EXPECTED_COMMAND_COUNT,
        "VAULT_IPC_COMMANDS must list {EXPECTED_COMMAND_COUNT} commands"
    );
    assert_eq!(
        union_cmds.len(),
        EXPECTED_COMMAND_COUNT,
        "VaultIpcCommand union must list {EXPECTED_COMMAND_COUNT} commands"
    );
    assert_eq!(
        const_cmds, commands,
        "VAULT_IPC_COMMANDS drift from lib.rs generate_handler!"
    );
    assert_eq!(
        union_cmds, commands,
        "VaultIpcCommand union drift from lib.rs generate_handler!"
    );
    eprintln!(
        "ipc_typegen_drift: {} vault_* commands covered by VAULT_IPC_COMMANDS and VaultIpcCommand",
        commands.len()
    );
}

#[test]
fn ipc_types_file_matches_generator_output_byte_for_byte() {
    if let Err(err) = run_generator_check() {
        panic!("generated ipcTypes.ts is stale; run `pwsh -File scripts/gen-ipc-types.ps1`:\n{err}");
    }
}
