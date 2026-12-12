// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut native_host = false;
    let mut mcp_server = false;
    let mut vault_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--native-messaging-host" => {
                native_host = true;
            }
            "--mcp-server" => {
                mcp_server = true;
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

    anchor_vault_lib::run()
}
