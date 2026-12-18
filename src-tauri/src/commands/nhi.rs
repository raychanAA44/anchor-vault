//! Wave R5-4 · S5 非人类身份（NHI）一等治理、体检第 7 维与零停机轮换 Tauri IPC 命令。
//! 所有命令严格标注 `#[tauri::command(rename_all = "snake_case")]`。

use tauri::{AppHandle, State};

use crate::commands::v6::assert_sensitive_action_allowed;
use crate::core::nhi::{
    self, NhiAuditReportDto, NhiIdentityDetailDto, NhiRotationPlaybookDto,
    RotateNhiSecretRequest, RotateNhiSecretResultDto,
};
use crate::core::storage::envelope;
use crate::ipc::IpcError;
use crate::runtime::VaultRuntime;

fn extract_main_hwnd_for_nhi(app: &AppHandle) -> Option<isize> {
    #[cfg(windows)]
    {
        use tauri::Manager;
        app.get_webview_window("main")
            .and_then(|win| win.hwnd().ok())
            .map(|h| h.0 as isize)
    }
    #[cfg(not(windows))]
    {
        let _ = app;
        None
    }
}

/// 高敏轮换强制二次身份复验：`reauth` 缺省/伪造/口令错误一律拒绝，不允许静默跳过。
fn verify_nhi_rotation_reauth(
    state: &VaultRuntime,
    request: &RotateNhiSecretRequest,
    hwnd: Option<isize>,
) -> Result<(), IpcError> {
    let reauth = request.reauth.as_ref().ok_or_else(|| {
        IpcError::new(
            crate::ipc::IpcErrorCode::Forbidden,
            "执行机器凭据零停机轮换前必须完成二次身份复验，请输入主口令",
        )
    })?;
    state.verify_reauth(reauth, hwnd).map(|_| ())
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_ledger_list(
    state: State<'_, VaultRuntime>,
) -> Result<Vec<NhiIdentityDetailDto>, IpcError> {
    state.with_session(|session| nhi::list_nhi_ledger(session.db.conn(), envelope::now_millis()))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_detail(
    state: State<'_, VaultRuntime>,
    identity_id: String,
) -> Result<NhiIdentityDetailDto, IpcError> {
    state.with_session(|session| {
        nhi::get_nhi_detail(session.db.conn(), &identity_id, envelope::now_millis())
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_audit_check(
    state: State<'_, VaultRuntime>,
) -> Result<NhiAuditReportDto, IpcError> {
    state.with_session(|session| nhi::audit_nhi_governance(session.db.conn(), envelope::now_millis()))
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_rotation_playbook(
    state: State<'_, VaultRuntime>,
    identity_id: String,
) -> Result<NhiRotationPlaybookDto, IpcError> {
    state.with_session(|session| {
        nhi::build_rotation_playbook(
            session.db.conn(),
            &session.cold,
            &identity_id,
            envelope::now_millis(),
        )
    })
}

#[tauri::command(rename_all = "snake_case")]
pub fn vault_nhi_rotate_secret(
    app: AppHandle,
    state: State<'_, VaultRuntime>,
    request: RotateNhiSecretRequest,
) -> Result<RotateNhiSecretResultDto, IpcError> {
    if state.is_locked() {
        return Err(IpcError::crypto_locked("金库已锁定，禁止执行机器凭据零停机轮换"));
    }
    assert_sensitive_action_allowed(state.inner(), "nhi_rotate_secret")?;
    let hwnd = extract_main_hwnd_for_nhi(&app);
    verify_nhi_rotation_reauth(state.inner(), &request, hwnd)?;
    state.with_session(|session| {
        nhi::rotate_nhi_secret(
            session.db.conn(),
            &session.cold,
            &request,
            envelope::now_millis(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::{VaultMasterKeys, KEY_LEN, SALT_LEN};
    use crate::core::storage::envelope::{VaultEnvelope, ENVELOPE_FILE};
    use crate::core::storage::sqlcipher::SqlCipherDb;
    use crate::ipc::{Argon2Params, IpcErrorCode, VerifyReauthRequest};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TEST_PASS: &str = "Nhi-Rotation-Reauth-Pass#2026";
    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    struct ReauthFixture {
        dir: PathBuf,
        runtime: VaultRuntime,
    }

    impl Drop for ReauthFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn build_reauth_fixture(tag: &str) -> ReauthFixture {
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "anchor_vault_nhi_cmd_{tag}_{}_{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir fixture");
        let master = VaultMasterKeys::from_parts([0x71u8; KEY_LEN], [0x72u8; KEY_LEN]);
        let hkdf_salt = [0x73u8; SALT_LEN];
        let words = crate::core::bip39::generate_mnemonic_24().expect("mnemonic");
        let word_refs: Vec<&str> = words.iter().map(String::as_str).collect();
        let mut db = SqlCipherDb::open(&dir.join("vault.db"), &master.db_key[..]).expect("open db");
        db.initialize().expect("initialize db");
        drop(db);
        let envelope = VaultEnvelope::forge_v2_with_test_params(
            TEST_PASS.as_bytes(),
            Some(&word_refs),
            Argon2Params {
                memory_kib: 8 * 1024,
                iterations: 1,
                parallelism: 1,
            },
            &master,
            &hkdf_salt,
            1,
            None,
        )
        .expect("forge envelope");
        envelope
            .save_atomic(&dir.join(ENVELOPE_FILE))
            .expect("save envelope");
        let prepared = VaultRuntime::prepare_unlock(&dir, TEST_PASS).expect("prepare unlock");
        let runtime = VaultRuntime::new_locked(&dir, true);
        runtime
            .install_unlocked(runtime.session_epoch(), prepared)
            .expect("install unlocked");
        ReauthFixture { dir, runtime }
    }

    fn rotation_request(reauth: Option<VerifyReauthRequest>) -> RotateNhiSecretRequest {
        RotateNhiSecretRequest {
            identity_id: "mid_reauth_gate".to_string(),
            new_secret: "sk-new-secret-123456".to_string(),
            new_declared_scopes: None,
            new_expires_at_ms: None,
            reason: None,
            reauth,
        }
    }

    fn reauth(method: &str, passphrase: Option<&str>) -> VerifyReauthRequest {
        VerifyReauthRequest {
            method: method.to_string(),
            passphrase: passphrase.map(str::to_string),
            reason: None,
        }
    }

    #[test]
    fn nhi_rotation_reauth_gate_rejects_missing_forged_and_stale_then_accepts_valid() {
        let fixture = build_reauth_fixture("reauth_gate");
        let state = &fixture.runtime;

        // 缺省 reauth：必须拒绝且提示二次复验/主口令，触发前端自动展开复验输入。
        let err = verify_nhi_rotation_reauth(state, &rotation_request(None), None)
            .expect_err("missing reauth must be rejected");
        assert_eq!(err.code, IpcErrorCode::Forbidden);
        assert!(err.message.contains("二次身份复验"), "err={err:?}");
        assert!(err.message.contains("主口令"), "err={err:?}");

        // 伪造/错误主口令：拒绝。
        let err = verify_nhi_rotation_reauth(
            state,
            &rotation_request(Some(reauth("passphrase", Some("Wrong-Passphrase#1")))),
            None,
        )
        .expect_err("wrong passphrase must be rejected");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);

        // 伪造核验方式：拒绝。
        let err = verify_nhi_rotation_reauth(
            state,
            &rotation_request(Some(reauth("bypass", Some(TEST_PASS)))),
            None,
        )
        .expect_err("unknown reauth method must be rejected");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);

        // passphrase 方式但缺主口令：拒绝。
        let err = verify_nhi_rotation_reauth(
            state,
            &rotation_request(Some(reauth("passphrase", None))),
            None,
        )
        .expect_err("missing passphrase must be rejected");
        assert_eq!(err.code, IpcErrorCode::ValidationFailed);

        // 合法主口令：通过。
        verify_nhi_rotation_reauth(
            state,
            &rotation_request(Some(reauth("passphrase", Some(TEST_PASS)))),
            None,
        )
        .expect("valid passphrase reauth must pass");

        // 过期会话：锁定/重置后的旧会话不得复用此前核验结果，必须重新拒绝。
        state.reset_locked_state();
        let err = verify_nhi_rotation_reauth(
            state,
            &rotation_request(Some(reauth("passphrase", Some(TEST_PASS)))),
            None,
        )
        .expect_err("stale locked session must reject reauth");
        assert_eq!(err.code, IpcErrorCode::CryptoLocked);
    }
}
