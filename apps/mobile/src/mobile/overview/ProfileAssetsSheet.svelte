<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import WalletCardFan from "@mobile/now/WalletCardFan.svelte";
  import { SecretActionPill } from "@anchor/shared-ui";
  import {
    getScopedContacts,
    maskLoginIdentifier,
  } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    openSheet,
    showMobileToast,
    toggleMobileMaskMode,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard } from "@mobile/native/androidBridge";

  const isFullShield = $derived(mobileState.maskMode === "full");
  const contacts = $derived(getScopedContacts(mobileState.activeProfileId));

  async function copyField(leaseId: string, label: string, raw: string): Promise<boolean> {
    const ok = await copySensitiveToClipboard(leaseId, raw, 30_000, { skipLeaseClaim: true });
    if (ok) {
      showMobileToast(`已隐私复制 ${label}（30s 自动清空）`, "success");
    }
    return ok;
  }
</script>

<DetentSheet
  open={mobileState.sheetStack.at(-1) === "profile_assets"}
  title="实体支付卡与通讯方式"
  subtitle="正面严格末四位脱敏 · 点击翻面查看 CVV（全防窥态强制回正）"
  initialDetent={92}
  onClose={() => closeTopSheet()}
  testId="profile-assets-sheet"
>
  <div class="space-y-5 pb-4">
    <div class="flex items-center justify-between rounded-2xl border px-3.5 py-2.5" style="background-color: var(--surface-elevated); border-color: var(--hairline);">
      <span class="text-[12.5px]" style="color: var(--ink-secondary);">
        当前掩码：{isFullShield ? "公共全防窥（卡片已强制回正）" : "分级露头尾"}
      </span>
      <button
        type="button"
        class="touch-target px-3 rounded-xl text-[12px] font-semibold m3-press"
        style="background-color: var(--accent-soft); color: var(--accent);"
        onclick={toggleMobileMaskMode}
      >
        {isFullShield ? "恢复露头尾" : "全防窥"}
      </button>
    </div>

    <button
      type="button"
      class="touch-target w-full justify-between gap-2 rounded-2xl border px-4 text-left m3-press"
      style="min-height: 56px; background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink);"
      onclick={() => {
        openSheet("r6_capabilities");
      }}
      data-r6-capabilities-entry
    >
      <span>
        <span class="block text-[13.5px] font-semibold">安全工具与密钥护盾</span>
        <span class="block text-[12px]" style="color: var(--ink-muted);">通行密钥 · 离线分片 · 行程模式 · 凭证查验</span>
      </span>
      <span class="text-[12px] font-semibold shrink-0" style="color: var(--accent);">打开</span>
    </button>

    <!-- 支付卡分区单真源收归 WalletCardFan：未翻面态背面 CVV/效期条件挂载，零常驻 DOM -->
    <WalletCardFan inlineOverflowPicker={true} />

    <div class="space-y-2">
      <div class="text-[12px] font-semibold uppercase tracking-wider" style="color: var(--ink-muted);">
        通讯方式（{contacts.length}）
      </div>
      {#each contacts as item (item.id)}
        {@const cLease = `contact:${item.id}`}
        <div
          class="w-full rounded-2xl border px-3.5 py-2.5 min-h-[56px] flex items-center justify-between gap-2"
          style="
            background-color: var(--surface-elevated);
            border-color: var(--hairline);
            opacity: {isFullShield ? 0.5 : 1};
          "
        >
          <div class="min-w-0">
            <div class="flex items-center gap-1.5">
              <span class="text-[12px]" style="color: var(--ink-muted);">{item.label}</span>
              {#if item.lineType === "physical_sim"}
                <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold" style="background-color: var(--ok-soft); color: var(--ok);">实体 SIM</span>
              {:else if item.lineType === "voip"}
                <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold" style="background-color: var(--warn-soft); color: var(--warn);">VoIP</span>
              {/if}
            </div>
            <div class="text-[13.5px] font-medium mono truncate">
              {maskLoginIdentifier(item.value, mobileState.maskMode)}
            </div>
          </div>
          <div class="shrink-0">
            <SecretActionPill
              leaseId={cLease}
              label="复制"
              maskedText="复制"
              durationMs={30_000}
              density="touch"
              theme={mobileState.theme}
              privacyLocked={isFullShield}
              onCopy={() => copyField(cLease, item.label, item.value)}
            />
          </div>
        </div>
      {/each}
    </div>
  </div>
</DetentSheet>
