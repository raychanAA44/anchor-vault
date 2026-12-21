<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import { sharedClipboardLeaseState as clipboardLease } from "@anchor/shared-ui";
  import { formatMaskedValue } from "@shared/vault/masking";
  import {
    getScopedCards,
    getScopedContacts,
    maskLoginIdentifier,
  } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    showMobileToast,
    toggleMobileMaskMode,
  } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";

  let flippedIds = $state<Record<string, boolean>>({});
  const isFullShield = $derived(mobileState.maskMode === "full");

  $effect(() => {
    if (isFullShield) {
      flippedIds = {};
    }
  });

  const paymentCards = $derived(getScopedCards(mobileState.activeProfileId));
  const contacts = $derived(getScopedContacts(mobileState.activeProfileId));

  function formatCardFrontNumber(tail4: string): string {
    return isFullShield ? "•••• •••• •••• ••••" : `•••• •••• •••• ${tail4}`;
  }

  function toggleFlip(id: string): void {
    if (isFullShield) {
      triggerHaptic("error");
      showMobileToast("全防窥态已锁定卡片正面，请先切回露头尾模式", "warn");
      return;
    }
    flippedIds = { ...flippedIds, [id]: !flippedIds[id] };
    triggerHaptic("tick");
  }

  async function copyField(leaseId: string, label: string, raw: string): Promise<void> {
    const ok = await copySensitiveToClipboard(leaseId, raw, 30_000);
    if (ok) {
      showMobileToast(`已隐私复制 ${label}（30s 自动清空）`, "success");
    }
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
        mobileState.r6CapabilitiesSheetOpen = true;
      }}
      data-r6-capabilities-entry
    >
      <span>
        <span class="block text-[13.5px] font-semibold">安全工具与密钥护盾</span>
        <span class="block text-[12px]" style="color: var(--ink-muted);">通行密钥 · 离线分片 · 行程模式 · 凭证查验</span>
      </span>
      <span class="text-[12px] font-semibold shrink-0" style="color: var(--accent);">打开</span>
    </button>

    <div class="space-y-3">
      <div class="text-[12px] font-semibold uppercase tracking-wider" style="color: var(--ink-muted);">
        实体支付卡（{paymentCards.length}）
      </div>

      {#each paymentCards as card (card.id)}
        {@const flipped = Boolean(flippedIds[card.id]) && !isFullShield}
        {@const numLease = `card:${card.id}:num`}
        {@const cvvLease = `card:${card.id}:cvv`}
        {@const bgGrad = mobileState.theme === "dark" ? card.tintGradientDark : card.tintGradientLight}

        <div class="flip-stage w-full" data-card-id={card.id} data-flipped={flipped ? "true" : "false"}>
          <div class="flip-inner {flipped ? 'is-flipped' : ''}">
            <div
              class="flip-face rounded-3xl border p-4 min-h-[178px] flex flex-col justify-between specular-card"
              style="
                background: {bgGrad};
                border-color: {card.status === 'expired' ? 'var(--err)' : 'var(--hairline-strong)'};
              "
            >
              <div class="flex items-center justify-between gap-2">
                <div>
                  <div class="flex items-center gap-1.5">
                    <span class="text-[14px] font-semibold">{card.bankName}</span>
                    {#if card.status === "expired"}
                      <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold" style="background-color: var(--err-soft); color: var(--err);">已过期</span>
                    {/if}
                  </div>
                  <div class="text-[12px] mono" style="color: var(--ink-muted);">{card.holder}</div>
                </div>
                <span class="rounded-lg px-2 py-0.5 text-[12px] font-bold mono border" style="border-color: var(--hairline-strong); color: {card.accentHex};">
                  {card.network}
                </span>
              </div>

              <div class="text-[19px] font-semibold tracking-[0.14em] mono my-3" data-card-front-number>
                {formatCardFrontNumber(card.tail4)}
              </div>

              <div class="flex items-center justify-between gap-2">
                <button
                  type="button"
                  class="touch-target px-3 rounded-xl border text-[12px] font-medium m3-press"
                  style="border-color: var(--hairline); color: var(--ink-secondary); opacity: {isFullShield ? 0.45 : 1};"
                  onclick={() => toggleFlip(card.id)}
                  data-card-flip-btn={card.id}
                >
                  翻面看 CVV
                </button>
                <button
                  type="button"
                  disabled={isFullShield}
                  class="touch-target px-4 rounded-xl text-[12px] font-semibold m3-press"
                  style="background-color: var(--accent-soft); color: var(--accent); opacity: {isFullShield ? 0.45 : 1};"
                  onclick={() => copyField(numLease, `${card.bankName} 卡号`, card.fullNumber)}
                >
                  {clipboardLease.activeId === numLease ? `已复制 ${clipboardLease.remainingSec}s` : "复制卡号"}
                </button>
              </div>
            </div>

            <div
              class="flip-face flip-back rounded-3xl border p-4 min-h-[178px] flex flex-col justify-between specular-card"
              style="background: {bgGrad}; border-color: var(--accent);"
            >
              <div class="flex items-center justify-between">
                <span class="text-[12.5px] font-semibold" style="color: var(--accent);">安全背面 · {card.bankName}</span>
                <button
                  type="button"
                  class="touch-target px-3 rounded-xl text-[12px]"
                  style="color: var(--ink-secondary);"
                  onclick={() => toggleFlip(card.id)}
                >
                  回正
                </button>
              </div>

              <div class="grid grid-cols-2 gap-3 my-2">
                <div class="rounded-2xl border p-2.5" style="border-color: var(--hairline); background-color: var(--surface);">
                  <div class="text-[12px]" style="color: var(--ink-muted);">有效期</div>
                  <div class="text-[14px] font-semibold mono mt-0.5">{card.exp}</div>
                </div>
                <div class="rounded-2xl border p-2.5" style="border-color: var(--hairline); background-color: var(--surface);">
                  <div class="text-[12px]" style="color: var(--ink-muted);">安全码 CVV</div>
                  <div class="text-[14px] font-semibold mono mt-0.5">
                    {formatMaskedValue(card.cvv, "cvv", mobileState.maskMode)}
                  </div>
                </div>
              </div>

              <div class="flex justify-end">
                <button
                  type="button"
                  disabled={isFullShield}
                  class="touch-target px-4 rounded-xl text-[12px] font-semibold m3-press"
                  style="background-color: var(--accent); color: var(--accent-ink); opacity: {isFullShield ? 0.45 : 1};"
                  onclick={() => copyField(cvvLease, `${card.bankName} CVV`, card.cvv)}
                >
                  {clipboardLease.activeId === cvvLease ? `已复制 ${clipboardLease.remainingSec}s` : "复制 CVV"}
                </button>
              </div>
            </div>
          </div>
        </div>
      {/each}
    </div>

    <div class="space-y-2">
      <div class="text-[12px] font-semibold uppercase tracking-wider" style="color: var(--ink-muted);">
        通讯方式（{contacts.length}）
      </div>
      {#each contacts as item (item.id)}
        {@const cLease = `contact:${item.id}`}
        <button
          type="button"
          disabled={isFullShield}
          class="w-full rounded-2xl border px-3.5 py-2.5 min-h-[56px] flex items-center justify-between gap-2 text-left m3-press"
          style="
            background-color: var(--surface-elevated);
            border-color: var(--hairline);
            opacity: {isFullShield ? 0.5 : 1};
          "
          onclick={() => copyField(cLease, item.label, item.value)}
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
          <span class="text-[12px] font-semibold shrink-0" style="color: var(--accent);">
            {clipboardLease.activeId === cLease ? `${clipboardLease.remainingSec}s` : "复制"}
          </span>
        </button>
      {/each}
    </div>
  </div>
</DetentSheet>
