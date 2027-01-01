// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

#[global_allocator]
static GLOBAL_ALLOC: anchor_vault_lib::ZeroizingAllocator =
    anchor_vault_lib::ZeroizingAllocator;

fn is_native_messaging_invocation(args: &[String]) -> bool {
    args.iter()
        .any(|arg| arg == "--native-messaging-host" || arg.starts_with("chrome-extension://"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let native_host = is_native_messaging_invocation(&args);
    let mut mcp_server = false;
    let mut locked_respawn = false;
    let mut start_hidden = false;
    let mut vault_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mcp-server" => {
                mcp_server = true;
            }
            "--locked-respawn" => {
                locked_respawn = true;
            }
            "--start-hidden" => {
                start_hidden = true;
            }
            "--vault-dir" => {
                if let Some(next) = args.get(i + 1) {
                    if !next.trim().is_empty() {
                        vault_dir = Some(PathBuf::from(next));
                    }
                    i += 1;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if native_host {
        let code = anchor_vault_lib::run_native_messaging_host(vault_dir);
        std::process::exit(code);
    }

    if mcp_server {
        let code = anchor_vault_lib::run_mcp_stdio_server(vault_dir);
        std::process::exit(code);
    }

    anchor_vault_lib::run_with_launch_options(locked_respawn, start_hidden)
}

#[cfg(test)]
mod tests {
    use super::is_native_messaging_invocation;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn native_messaging_launch_detection_covers_flags_and_browser_origins() {
        assert!(!is_native_messaging_invocation(&args(&[
            "--vault-dir",
            r"D:\Vaults\main",
        ])));
        assert!(!is_native_messaging_invocation(&args(&[
            "--parent-window=12345",
        ])));
        assert!(is_native_messaging_invocation(&args(&[
            "--native-messaging-host",
        ])));
        assert!(is_native_messaging_invocation(&args(&[
            "chrome-extension://cjgdelhagddaoadjnadggempigoedcik/",
            "--parent-window=424242",
        ])));
        assert!(is_native_messaging_invocation(&args(&[
            "--parent-window=99",
            "chrome-extension://abcdefghijklmnopabcdefghijklmnop/",
        ])));
    }

    #[test]
    fn locked_respawn_flags_do_not_trigger_native_messaging_mode() {
        assert!(!is_native_messaging_invocation(&args(&["--locked-respawn"])));
        assert!(!is_native_messaging_invocation(&args(&[
            "--locked-respawn",
            "--start-hidden",
        ])));
        assert!(!is_native_messaging_invocation(&args(&["--start-hidden"])));
    }
}
