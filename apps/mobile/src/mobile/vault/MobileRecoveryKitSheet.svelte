<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import { getPlatformSpec } from "@shared/registry/platformRegistry";
  import {
    RECOVERY_ARTIFACT_META,
    resolvePlatformPolicyDefaults,
  } from "@shared/registry/platformPolicies";
  import {
    vaultStore,
    toggleBackupCodeUsed,
    addBackupCodes,
    updateRecoveryKeySingle,
    updateRecoveryNote,
  } from "@shared/stores/vaultStore.svelte";
  import { formatMaskedValue } from "@shared/vault/masking";
  import { getCardDisplayLabel } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import {
    copySensitiveToClipboard,
    triggerHaptic,
  } from "@mobile/native/androidBridge";

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "recovery_kit");
  const account = $derived(
    vaultStore.quickAccounts.find((a) => a.id === mobileState.recoveryAccountId) ?? null,
  );
  const spec = $derived(account ? getPlatformSpec(account.platform_id) : undefined);
  const policy = $derived(spec ? resolvePlatformPolicyDefaults(spec) : null);
  const artifact = $derived(policy?.recovery_artifact ?? "backup_codes_8");
  const isFullShield = $derived(mobileState.maskMode === "full");

  let keyInput = $state("");
  let steamRInput = $state("");
  let kycNote = $state("");
  let editingKey = $state(false);

  $effect(() => {
    if (isOpen && account) {
      editingKey = false;
      keyInput = account.recovery_key_single || "A7K9-M2P4-XQ8R-3V6N-T5W2-H9J4-B8C3";
      steamRInput = account.recovery_key_single || "R48291";
      kycNote = vaultStore.recoveryNotes[account.id] ?? "";
    }
  });

  const backupCodes = $derived(account?.backup_codes ?? []);
  const remainingCodes = $derived(backupCodes.filter((c) => !c.used).length);

  function fillBackupSlots(targetCount: number): void {
    if (!account) return;
    const need = Math.max(0, targetCount - backupCodes.length);
    if (need === 0) {
      showMobileToast(`已满足 ${targetCount} 槽恢复码`, "default");
      return;
    }
    const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const generated: string[] = [];
    for (let i = 0; i < need; i += 1) {
      const buf = new Uint32Array(8);
      crypto.getRandomValues(buf);
      const raw = Array.from(buf, (n) => chars[n % chars.length]).join("");
      generated.push(`${raw.slice(0, 4)}-${raw.slice(4)}`);
    }
    const added = addBackupCodes(account.id, generated.join("\n"));
    triggerHaptic("click");
    showMobileToast(`已补齐 ${added} 组一次性恢复码`, "success");
  }

  function onToggleSlot(index: number): void {
    if (!account) return;
    const res = toggleBackupCodeUsed(account.id, index);
    if (res) {
      triggerHaptic("tick");
      showMobileToast(`剩余可用恢复码：${res.remaining} / ${res.total}`, "default");
    }
  }

  async function onCopySingleKey(val: string, label: string): Promise<void> {
    if (!account) return;
    const ok = await copySensitiveToClipboard(`rec:${account.id}`, val, 30_000);
    if (ok) {
      showMobileToast(`已隐私复制 ${label}（30s 自动清空）`, "success");
    }
  }

  function saveRecoveryKey(): void {
    if (!account) return;
    const cleaned = keyInput.trim().toUpperCase();
    if (cleaned.length < 16) {
      showMobileToast("28 位恢复密钥格式不完整", "warn");
      return;
    }
    updateRecoveryKeySingle(account.id, cleaned);
    editingKey = false;
    triggerHaptic("click");
    showMobileToast("已更新 28 位单串恢复密钥并写入历史", "success");
  }

  function saveSteamRCode(): void {
    if (!account) return;
    const cleaned = steamRInput.trim().toUpperCase();
    if (!/^R[A-Z0-9]{4,8}$/.test(cleaned)) {
      showMobileToast("Steam Guard 恢复码需以 R 开头（如 R48291）", "warn");
      return;
    }
    updateRecoveryKeySingle(account.id, cleaned);
    triggerHaptic("click");
    showMobileToast("已保存 Steam Guard R 恢复码", "success");
  }

  function saveKycNote(): void {
    if (!account) return;
    updateRecoveryNote(account.id, kycNote.trim());
    triggerHaptic("click");
    showMobileToast("已保存申诉与核验备注", "success");
  }
</script>

<DetentSheet
  open={isOpen && Boolean(account)}
  title={account ? `找回与支持包 · ${account.display_name}` : "找回与支持包"}
  subtitle={`2026 找回凭据形态：${RECOVERY_ARTIFACT_META[artifact]?.zh ?? artifact}`}
  initialDetent={92}
  onClose={() => closeTopSheet()}
  testId="recovery-kit-sheet"
>
  {#if account}
    <div class="space-y-4 pb-5" data-recovery-artifact={artifact} data-recovery-platform={account.platform_id}>
      <!-- 顶部 2026 防坑红线微条 -->
      {#if policy?.policy_redline}
        <div
          class="rounded-[14px] px-3.5 py-2.5 text-[12px] leading-relaxed"
          style="background-color: var(--warn-soft); color: var(--warn);"
          data-recovery-redline
        >
          <span class="font-bold">2026 防坑红线：</span>{policy.policy_redline}
        </div>
      {/if}

      <!-- 1 & 2. 一次性恢复码核销网格（16 槽 / 8 槽） -->
      {#if artifact === "backup_codes_16" || artifact === "backup_codes_8"}
        {@const slotTarget = artifact === "backup_codes_16" ? 16 : 8}
        <div class="space-y-3" data-recovery-grid={slotTarget}>
          <div class="flex items-center justify-between gap-2">
            <div class="text-[13px] font-semibold" data-recovery-remaining={remainingCodes}>
              剩余可用：{remainingCodes} / {Math.max(slotTarget, backupCodes.length)}
            </div>
            <button
              type="button"
              class="touch-target px-3.5 rounded-[var(--mr-control,12px)] text-[12px] font-semibold m3-press"
              style="background-color: var(--accent-soft); color: var(--accent);"
              onclick={() => fillBackupSlots(slotTarget)}
              data-recovery-fill-btn
            >
              补齐 {slotTarget} 槽
            </button>
          </div>

          {#if backupCodes.length === 0}
            <div class="rounded-[16px] p-4 text-center space-y-2" style="background-color: var(--surface-elevated);">
              <div class="text-[13px] font-medium">尚未录入 {slotTarget} 组一次性恢复码</div>
              <div class="text-[12px]" style="color: var(--ink-muted);">点击右上角「补齐 {slotTarget} 槽」即可初始化槽位。</div>
            </div>
          {:else}
            <div class="grid grid-cols-2 gap-2">
              {#each backupCodes as slot, idx (slot.code + idx)}
                <button
                  type="button"
                  class="min-h-[48px] rounded-[var(--mr-control,12px)] px-3 py-2 flex items-center justify-between gap-2 text-left m3-press"
                  style="
                    background-color: {slot.used ? 'var(--surface-well, var(--bg))' : 'var(--surface-elevated)'};
                    opacity: {slot.used ? 0.5 : 1};
                  "
                  onclick={() => onToggleSlot(idx)}
                  data-backup-slot={idx}
                  data-slot-used={slot.used ? "true" : "false"}
                >
                  <span
                    class="text-[12.5px] mono font-semibold truncate {slot.used ? 'line-through' : ''}"
                  >
                    {isFullShield ? "••••-••••" : slot.code}
                  </span>
                  <span
                    class="text-[12px] font-semibold shrink-0"
                    style="color: {slot.used ? 'var(--ink-muted)' : 'var(--ok)'};"
                  >
                    {slot.used ? "已核销" : "可用"}
                  </span>
                </button>
              {/each}
            </div>
          {/if}
        </div>

      <!-- 3. Apple 28 位单串恢复密钥卡（不渲染多格网格） -->
      {:else if artifact === "recovery_key_28"}
        <div class="rounded-[var(--mr-card,20px)] p-4 space-y-3.5" style="background-color: var(--surface-elevated);" data-recovery-key28-card>
          <div class="flex items-center justify-between gap-2">
            <div class="flex items-center gap-2">
              <MobileBrandBadge platformId={account.platform_id} size="sm" />
              <span class="text-[13.5px] font-semibold">28 位单串恢复密钥</span>
            </div>
            <span class="rounded-[6px] px-2.5 py-0.5 text-[12px] font-semibold" style="background-color: var(--err-soft); color: var(--err);">
              不可逆 · 遗失永久锁死
            </span>
          </div>

          {#if editingKey}
            <input
              type={isFullShield ? "password" : "text"}
              bind:value={keyInput}
              class="w-full h-12 rounded-xl border px-3 text-[13px] mono"
              style="background-color: var(--surface); border-color: var(--accent); color: var(--ink);"
              data-key28-input
            />
            <button
              type="button"
              class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
              style="background-color: var(--accent); color: var(--accent-ink);"
              onclick={saveRecoveryKey}
              data-key28-save
            >
              保存 28 位恢复密钥
            </button>
          {:else}
            <div class="rounded-[14px] p-3.5 text-center text-[14.5px] mono font-bold tracking-wider" style="background-color: var(--surface-well, var(--bg));" data-key28-display>
              {isFullShield ? "••••-••••-••••-••••-••••-••••-••••" : formatMaskedValue(keyInput, "generic", mobileState.maskMode)}
            </div>
            <div class="grid grid-cols-2 gap-2">
              <button
                type="button"
                class="touch-target rounded-[var(--mr-control,12px)] text-[12.5px] font-semibold m3-press"
                style="background-color: var(--surface-pill); color: var(--ink);"
                onclick={() => (editingKey = true)}
                data-key28-edit
              >
                编辑密钥
              </button>
              <button
                type="button"
                disabled={isFullShield}
                class="touch-target rounded-xl text-[12.5px] font-semibold m3-press"
                style="background-color: var(--accent-soft); color: var(--accent); opacity: {isFullShield ? 0.45 : 1};"
                onclick={() => onCopySingleKey(keyInput, "28 位恢复密钥")}
              >
                隐私复制
              </button>
            </div>
          {/if}
        </div>

      <!-- 4. Steam Guard R 恢复码 + 不可改 Account Name 与区服 -->
      {:else if artifact === "steam_r_code"}
        <div class="space-y-3" data-recovery-steam-card>
          <div class="grid grid-cols-2 gap-2.5">
            <div class="rounded-[16px] p-3" style="background-color: var(--surface-elevated);">
              <div class="text-[12px]" style="color: var(--ink-muted);">不可改 Account Name</div>
              <div class="text-[14px] mono font-semibold mt-0.5 truncate" data-steam-account-name>
                {account.original_login_id || account.login_identifier || "steam_anchor_01"}
              </div>
            </div>
            <div class="rounded-[16px] p-3" style="background-color: var(--surface-elevated);">
              <div class="text-[12px]" style="color: var(--ink-muted);">商店区服</div>
              <div class="text-[14px] mono font-semibold mt-0.5" style="color: var(--accent);" data-steam-region>
                {account.account_region || "US"}
              </div>
            </div>
          </div>

          <div class="rounded-[16px] p-3.5 space-y-2.5" style="background-color: var(--surface-elevated);">
            <label class="text-[12px] font-semibold block" style="color: var(--ink-secondary);" for="steam-r">
              Steam Guard R 恢复码（固定 R 开头）
            </label>
            <div class="flex gap-2">
              <input
                id="steam-r"
                type={isFullShield ? "password" : "text"}
                bind:value={steamRInput}
                class="flex-1 h-12 rounded-[var(--mr-control,12px)] px-3 text-[14px] mono font-bold"
                style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
                data-steam-r-input
              />
              <button
                type="button"
                class="touch-target px-4 rounded-xl text-[12.5px] font-semibold m3-press"
                style="background-color: var(--accent); color: var(--accent-ink);"
                onclick={saveSteamRCode}
                data-steam-r-save
              >
                校验保存
              </button>
            </div>
          </div>
        </div>

      <!-- 5. 金融 / 国内实名 KYC 申诉核验卡 -->
      {:else}
        <div class="rounded-[16px] p-4 space-y-3" style="background-color: var(--surface-elevated);" data-recovery-kyc-card>
          <div class="text-[13.5px] font-semibold">实名权属与客服申诉核验卡</div>
          <div class="grid grid-cols-2 gap-2 text-[12px]">
            <div class="rounded-[var(--mr-control,12px)] p-2.5" style="background-color: var(--surface-well, var(--bg));">
              <div style="color: var(--ink-muted);">实名主体</div>
              <div class="font-semibold mt-0.5">{account.kyc_identity_id || "当前档案实名"}</div>
            </div>
            <div class="rounded-[var(--mr-control,12px)] p-2.5" style="background-color: var(--surface-well, var(--bg));">
              <div style="color: var(--ink-muted);">核验扣款卡</div>
              <div class="font-semibold mono mt-0.5 truncate">{getCardDisplayLabel(account.payment_method_id)}</div>
            </div>
          </div>
          {#if account.appeal_cooldown_until}
            <div class="text-[12px] mono" style="color: var(--warn);">
              申诉冷却截止：{account.appeal_cooldown_until}
            </div>
          {/if}
          <textarea
            rows="2"
            bind:value={kycNote}
            placeholder="记录客服工单号、注册设备或申诉凭证"
            class="w-full rounded-[var(--mr-control,12px)] px-3 py-2 text-[12.5px]"
            style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
          ></textarea>
          <button
            type="button"
            class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink);"
            onclick={saveKycNote}
          >
            保存申诉线索
          </button>
        </div>
      {/if}
    </div>
  {/if}
</DetentSheet>
