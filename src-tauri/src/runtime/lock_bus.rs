use super::*;

impl VaultRuntime {
    /// 统一真锁：无条件推进会话代次，丢弃 SQLCipher / 冷块 / 邻接索引，
    /// 终止并等待全部 `mail-bridge` 侧车退出，最后仅清理本应用写入的剪贴板。
    ///
    /// 关键顺序：活动侧车句柄在状态锁内取出，`TerminateProcess` / `wait()` 必须在
    /// 状态锁外执行，避免侧车退出回调或命令线程再次进入 `with_session` 造成死锁。
    pub fn lock(&self) -> LockVaultResult {
        // 锁前最后一次 heartbeat 回收：即使查询路径从未触发，也不把过期 OTP
        // 明文冷块带进下一次解锁周期。失败不阻断锁屏（fail-safe）。
        let _ = self.purge_expired_mail_otp(envelope::now_millis());
        let mut to_reap: Vec<Arc<ActiveBridge>> = Vec::new();
        {
            let mut guard = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.session_epoch.fetch_add(1, Ordering::SeqCst);
            *guard = VaultSessionState::Locked;
            if let Ok(mut envelope) = self.active_envelope.lock() {
                *envelope = None;
            }
            if let Ok(mut bridges) = self.active_bridges.lock() {
                to_reap.append(&mut bridges);
            }
            if let Ok(mut pending) = self.oauth_pending.lock() {
                pending.clear();
            }
            if let Ok(mut inflight) = self.oauth_refresh_inflight.lock() {
                inflight.clear();
            }
            if let Ok(mut slots) = self.paste_slots.lock() {
                slots.clear();
            }
            crate::core::sync::lan_pair::global_registry().clear_all();
            if let Ok(mut challenge) = self.rotation_challenge.lock() {
                *challenge = None;
            }
            if let Ok(mut secrets) = self.session_secrets.lock() {
                *secrets = None;
            }
        }
        // 必须在释放 self.state 锁之后再停止 SSH Agent、MCP Server、NetProbe 与 InwardSearch，
        // 防止后台工作线程与 lock() 发生 AB-BA 死锁，并确保手动锁屏、自动锁屏、托盘退出 100% 等价停服。
        crate::core::ssh_agent::stop_global_ssh_agent();
        crate::core::mcp_server::stop_global_mcp_server();
        crate::core::mcp_server::asset_tools::clear_stage_idempotency_cache();
        crate::core::native_bridge::on_vault_locked();
        crate::core::net_probe::global_net_probe_manager().stop();
        crate::core::inward_search::global_inward_search_manager().stop();
        for bridge in to_reap {
            bridge.terminate_and_wait();
        }
        // 锁外循环兜底：任何在本函数取出句柄之后才注册的迟到进程都必须被回收。
        while self.active_bridge_count() > 0 {
            let next = self
                .active_bridges
                .lock()
                .ok()
                .and_then(|mut bridges| bridges.pop());
            match next {
                Some(bridge) => bridge.terminate_and_wait(),
                None => break,
            }
        }
        let _ = clipboard::clear_if_owned();
        LockVaultResult {
            locked: true,
            envelope_status: EnvelopeStatus::Locked,
            zeroized: true,
        }
    }

    /// 三处提交点统一代次复核：DB commit 前、剪贴板写入前、事件发送前。
    pub fn ensure_session_epoch(&self, expected: u64) -> Result<(), IpcError> {
        if self.session_epoch() == expected {
            Ok(())
        } else {
            Err(IpcError::crypto_locked(
                "会话代次已变化（已锁定），已拒绝迟到提交",
            ))
        }
    }

    /// 注册活动侧车；若会话代次已变化则立即拒绝，由调用方终止并 wait。
    pub fn register_bridge(
        &self,
        expected_epoch: u64,
        bridge: Arc<ActiveBridge>,
    ) -> Result<(), Arc<ActiveBridge>> {
        let _guard = match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if self.session_epoch.load(Ordering::SeqCst) != expected_epoch {
            return Err(bridge);
        }
        match self.active_bridges.lock() {
            Ok(mut bridges) => {
                bridges.push(bridge);
                Ok(())
            }
            Err(poisoned) => {
                let mut bridges = poisoned.into_inner();
                bridges.push(bridge);
                Ok(())
            }
        }
    }

    pub fn unregister_bridge(&self, id: u64) {
        if let Ok(mut bridges) = self.active_bridges.lock() {
            bridges.retain(|bridge| bridge.id() != id);
        }
    }

    pub fn active_bridge_count(&self) -> usize {
        self.active_bridges
            .lock()
            .map(|bridges| bridges.len())
            .unwrap_or(0)
    }

    // -----------------------------------------------------------------------
    // Phase 2B 内存状态槽（OAuth 挂起态 / 单飞刷新锁 / PasteTransientSlot / SSH 并发闸）
    // -----------------------------------------------------------------------

    #[allow(dead_code)]
    pub fn insert_oauth_pending(
        &self,
        state: String,
        entry: OAuthPendingEntry,
    ) -> Result<(), IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止写入 OAuth 挂起态"));
        }
        self.ensure_session_epoch(entry.session_epoch)?;
        if state.trim().is_empty() {
            return Err(IpcError::invalid_argument("OAuth state 不得为空"));
        }
        let now_ms = entry.created_at;
        let mut guard = self
            .oauth_pending
            .lock()
            .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
        guard.retain(|_, item| {
            item.session_epoch == entry.session_epoch
                && now_ms.saturating_sub(item.created_at) <= OAUTH_PENDING_TTL_MS
        });
        if guard.len() >= MAX_OAUTH_PENDING_SLOTS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, item)| item.created_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(state, entry);
        Ok(())
    }

    #[allow(dead_code)]
    pub fn take_oauth_pending(
        &self,
        state: &str,
        now_ms: i64,
    ) -> Result<OAuthPendingEntry, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，OAuth 挂起态已清除"));
        }
        let current_epoch = self.session_epoch();
        let entry = {
            let mut guard = self
                .oauth_pending
                .lock()
                .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
            guard.remove(state)
        }
        .ok_or_else(|| IpcError::not_found("OAuth state 不存在或已消费"))?;

        if entry.session_epoch != current_epoch {
            drop(entry);
            return Err(IpcError::crypto_locked(
                "OAuth 会话代次已变更，请重新发起授权",
            ));
        }
        if now_ms < entry.created_at
            || now_ms.saturating_sub(entry.created_at) > OAUTH_PENDING_TTL_MS
        {
            drop(entry);
            return Err(IpcError::conflict("OAuth 授权会话已超时（> 10 分钟），请重试"));
        }
        Ok(entry)
    }

    #[allow(dead_code)]
    pub fn attach_oauth_loopback_callback(
        &self,
        state: &str,
        expected_epoch: u64,
        callback_url: Option<String>,
        error: Option<String>,
        now_ms: i64,
    ) -> Result<(), IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，拒绝写入回调结果"));
        }
        self.ensure_session_epoch(expected_epoch)?;
        let mut guard = self
            .oauth_pending
            .lock()
            .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
        let entry = guard
            .get_mut(state)
            .ok_or_else(|| IpcError::not_found("OAuth state 不存在或已消费"))?;
        if entry.session_epoch != expected_epoch {
            return Err(IpcError::crypto_locked("OAuth 会话代次已变更"));
        }
        if now_ms.saturating_sub(entry.created_at) > OAUTH_PENDING_TTL_MS {
            guard.remove(state);
            return Err(IpcError::conflict("OAuth 授权会话已超时"));
        }
        entry.callback_url = callback_url.map(Zeroizing::new);
        entry.loopback_error = error;
        Ok(())
    }

    #[allow(dead_code)]
    pub fn peek_oauth_loopback_status(
        &self,
        state: &str,
        now_ms: i64,
    ) -> Result<(bool, Option<Zeroizing<String>>, Option<String>), IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定"));
        }
        let current_epoch = self.session_epoch();
        let mut guard = self
            .oauth_pending
            .lock()
            .map_err(|_| IpcError::storage("OAuth 挂起态锁已中毒"))?;
        let Some(entry) = guard.get(state) else {
            return Err(IpcError::not_found("OAuth state 不存在或已消费"));
        };
        if entry.session_epoch != current_epoch
            || now_ms.saturating_sub(entry.created_at) > OAUTH_PENDING_TTL_MS
        {
            guard.remove(state);
            return Err(IpcError::conflict("OAuth 授权会话已过期"));
        }
        let received = entry.callback_url.is_some() || entry.loopback_error.is_some();
        Ok((
            received,
            entry.callback_url.clone(),
            entry.loopback_error.clone(),
        ))
    }

    #[allow(dead_code)]
    pub fn clear_oauth_pending(&self) {
        if let Ok(mut guard) = self.oauth_pending.lock() {
            guard.clear();
        }
    }

    #[allow(dead_code)]
    pub fn try_acquire_oauth_refresh(
        &self,
        channel_id: &str,
        cred_version: u64,
    ) -> Result<OAuthRefreshGuard, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止刷新 OAuth 凭据"));
        }
        let epoch = self.session_epoch();
        let key = (channel_id.to_string(), cred_version);
        let mut guard = self
            .oauth_refresh_inflight
            .lock()
            .map_err(|_| IpcError::storage("OAuth 刷新单飞锁已中毒"))?;
        if guard.contains_key(&key) {
            return Err(IpcError::conflict(
                "该通道当前凭据版本已有进行中的 OAuth 刷新",
            ));
        }
        guard.insert(key.clone(), epoch);
        Ok(OAuthRefreshGuard {
            inflight: Arc::clone(&self.oauth_refresh_inflight),
            key,
            epoch,
        })
    }

    #[allow(dead_code)]
    pub fn put_paste_slot(
        &self,
        slot_id: String,
        format_kind: String,
        payload_bytes: Vec<u8>,
        now_ms: i64,
    ) -> Result<i64, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止暂存粘贴凭据"));
        }
        if slot_id.trim().is_empty() {
            return Err(IpcError::invalid_argument("slot_id 不得为空"));
        }
        let session_epoch = self.session_epoch();
        let expires_at = now_ms.saturating_add(PASTE_TRANSIENT_TTL_MS);
        let mut guard = self
            .paste_slots
            .lock()
            .map_err(|_| IpcError::storage("粘贴瞬态槽锁已中毒"))?;
        guard.retain(|_, slot| slot.session_epoch == session_epoch && now_ms <= slot.expires_at);
        if guard.len() >= MAX_PASTE_TRANSIENT_SLOTS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, slot)| slot.created_at)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            slot_id.clone(),
            PasteTransientSlot {
                slot_id,
                format_kind,
                payload_bytes: Zeroizing::new(payload_bytes),
                session_epoch,
                created_at: now_ms,
                expires_at,
            },
        );
        Ok(expires_at)
    }

    #[allow(dead_code)]
    pub fn take_paste_slot(
        &self,
        slot_id: &str,
        now_ms: i64,
    ) -> Result<PasteTransientSlot, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，粘贴瞬态槽已清零"));
        }
        let current_epoch = self.session_epoch();
        let slot = {
            let mut guard = self
                .paste_slots
                .lock()
                .map_err(|_| IpcError::storage("粘贴瞬态槽锁已中毒"))?;
            guard.remove(slot_id)
        }
        .ok_or_else(|| IpcError::not_found("粘贴槽位不存在或已消费"))?;

        if slot.session_epoch != current_epoch {
            drop(slot);
            return Err(IpcError::crypto_locked(
                "粘贴槽位所属会话已锁定/过期，请重新粘贴",
            ));
        }
        if now_ms < slot.created_at || now_ms > slot.expires_at {
            drop(slot);
            return Err(IpcError::conflict(
                "粘贴瞬态槽位已超过 120 秒有效期，请重新粘贴",
            ));
        }
        Ok(slot)
    }

    /// 在已持有 `state` 会话锁期间原子消费槽位，并复核槽位所属代次。
    /// 锁序必须保持 `self.state` -> `self.paste_slots`，绝不反向嵌套。
    pub fn take_paste_slot_for_epoch(
        &self,
        slot_id: &str,
        now_ms: i64,
        expected_session_epoch: u64,
    ) -> Result<PasteTransientSlot, IpcError> {
        let slot = self
            .paste_slots
            .lock()
            .map_err(|_| IpcError::storage("粘贴瞬态槽锁已中毒"))?
            .remove(slot_id)
            .ok_or_else(|| IpcError::not_found("粘贴槽位不存在或已消费"))?;
        if slot.session_epoch != expected_session_epoch {
            drop(slot);
            return Err(IpcError::crypto_locked(
                "粘贴槽位所属会话代次已变化，已拒绝提交",
            ));
        }
        if now_ms < slot.created_at || now_ms > slot.expires_at {
            drop(slot);
            return Err(IpcError::conflict(
                "粘贴瞬态槽位已超过 120 秒有效期，请重新粘贴",
            ));
        }
        Ok(slot)
    }

    #[allow(dead_code)]
    pub fn clear_paste_slots(&self) {
        if let Ok(mut guard) = self.paste_slots.lock() {
            guard.clear();
        }
    }

    #[allow(dead_code)]
    pub fn acquire_ssh_keygen_guard(&self) -> Result<SshKeygenGuard, IpcError> {
        if self.is_locked() {
            return Err(IpcError::crypto_locked("金库已锁定，禁止生成 SSH 密钥"));
        }
        if self
            .ssh_keygen_busy
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(IpcError::conflict(
                "已有 SSH 密钥正在生成中（并发上限 1），请等待完成",
            ));
        }
        Ok(SshKeygenGuard {
            busy: Arc::clone(&self.ssh_keygen_busy),
        })
    }
}
