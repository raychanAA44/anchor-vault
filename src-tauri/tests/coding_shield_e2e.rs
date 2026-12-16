#[test]
fn coding_shield_takeover_real_subprocess_inject_env_e2e() {
    let bridge_bin = std::path::Path::new(env!("CARGO_BIN_EXE_anchor-mcp-bridge"));
    anchor_vault_lib::run_coding_shield_inject_env_e2e(bridge_bin);
}
