<script lang="ts">
  import { SecretActionPill } from "@anchor/shared-ui";
  import { PHYSICS_STAGE } from "@anchor/shared-tokens";
  import { formatMaskedValue } from "@shared/vault/masking";
  import { mobileState, showMobileToast } from "@mobile/stores/mobileState.svelte";
  import { getScopedCards } from "@mobile/stores/mobileAssetsStore.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";

  const cards = $derived(getScopedCards(mobileState.activeProfileId));
  const isFullShield = $derived(mobileState.maskMode === "full");

  let activeCardId = $state("card_1");
  let flippedId = $state<string | null>(null);
  let hardReset = $state(false);
  let lastResetSeq = $state(0);
  let overflowPickerOpen = $state(false);

  $effect(() => {
    if (!cards.some((c) => c.id === activeCardId) && cards[0]) {
      activeCardId = cards[0].id;
    }
  });

  // 全防窥 / 切后台幕布 / 锁屏信号触发瞬间：临时去过渡 0ms 硬复位回正面，严禁幕布背后残留反向动画
  $effect(() => {
    const seq = mobileState.privacyResetSeq;
    const curtained = mobileState.privacyCurtainActive;
    if (isFullShield || curtained || seq !== lastResetSeq) {
      lastResetSeq = seq;
      overflowPickerOpen = false;
      if (flippedId !== null) {
        hardReset = true;
        flippedId = null;
      }
    }
  });

  const orderedCards = $derived.by(() => {
    const rest = cards.filter((c) => c.id !== activeCardId);
    const active = cards.find((c) => c.id === activeCardId) ?? cards[0];
    return active ? [...rest, active] : rest;
  });
  const maxVisibleCards = PHYSICS_STAGE.focusCardDeckMaxVisible;
  const visibleCards = $derived(orderedCards.slice(-maxVisibleCards));
  const overflowCount = $derived(Math.max(0, cards.length - maxVisibleCards));
  const stackHeight = $derived(182 + Math.max(0, visibleCards.length - 1) * 44);
  const fanHeight = $derived(stackHeight + (overflowCount > 0 ? 56 : 0));

  function formatFront(tail4: string): string {
    return isFullShield ? "•••• •••• •••• ••••" : `•••• •••• •••• ${tail4}`;
  }

  function onSelectCard(id: string): void {
    overflowPickerOpen = false;
    if (id !== activeCardId) {
      activeCardId = id;
      hardReset = false;
      flippedId = null;
      triggerHaptic("tick");
    }
  }

  function onToggleOverflowPicker(): void {
    overflowPickerOpen = !overflowPickerOpen;
    triggerHaptic("tick");
  }

  function onToggleFlip(id: string): void {
    if (isFullShield || mobileState.privacyCurtainActive) {
      triggerHaptic("error");
      showMobileToast("防窥盾已锁定卡面，请先解除防窥后再翻面", "warn");
      return;
    }
    hardReset = false;
    flippedId = flippedId === id ? null : id;
    triggerHaptic("click");
  }

  async function copyCardSecret(leaseId: string, label: string, val: string): Promise<boolean> {
    const ok = await copySensitiveToClipboard(leaseId, val, 30_000, { skipLeaseClaim: true });
    if (ok) {
      showMobileToast(`已隐私复制 ${label}（30s 自动清空）`, "success");
    }
    return ok;
  }
</script>

{#if cards.length > 0}
  <section class="space-y-2" data-testid="wallet-card-fan" data-wallet-count={cards.length}>
    <div class="flex items-center justify-between px-0.5">
      <span class="text-[12px] font-semibold tracking-wider uppercase" style="color: var(--ink-muted);">
        实体卡包（{cards.length}）
      </span>
      <span class="text-[12px]" style="color: var(--ink-muted);">
        点顶沿切卡 · 点正面翻看
      </span>
    </div>

    <div
      class="relative w-full"
      style="height: {fanHeight}px;"
    >
      {#each visibleCards as card, idx (card.id)}
        {@const isFront = idx === visibleCards.length - 1}
        {@const isFlipped = flippedId === card.id && !isFullShield && !mobileState.privacyCurtainActive}
        {@const numLease = `wallet:${card.id}:num`}
        {@const cvvLease = `wallet:${card.id}:cvv`}
        {@const bgGrad = mobileState.theme === "dark" ? card.tintGradientDark : card.tintGradientLight}
        {@const yOffset = idx * 44}
        {@const scale = 1 - (visibleCards.length - 1 - idx) * 0.04}

        <div
          class="absolute inset-x-0 top-0 m3-spatial"
          style="
            transform: translate3d(0, {yOffset}px, 0) scale({scale});
            transform-origin: top center;
            z-index: {10 + idx};
          "
          data-wallet-card={card.id}
          data-wallet-front={isFront ? "true" : "false"}
          data-flipped={isFlipped ? "true" : "false"}
          data-hard-reset={hardReset ? "true" : "false"}
        >
          {#if !isFront}
            <button
              type="button"
              class="w-full h-[56px] rounded-t-[var(--mr-card,20px)] rounded-b-[var(--mr-well,14px)] px-4 flex items-start pt-2.5 justify-between text-left specular-card"
              style="
                background: {bgGrad};
                box-shadow: {card.status === 'expired' ? 'inset 0 0 0 1px var(--err), var(--card-shadow)' : 'inset 0 1px 0 var(--specular-lip), var(--card-shadow)'};
              "
              onclick={() => onSelectCard(card.id)}
              data-wallet-pick={card.id}
              aria-label={`聚焦 ${card.bankName} 尾号 ${card.tail4}`}
            >
              <div class="flex items-center gap-2 min-w-0">
                <span class="h-2 w-2 rounded-full shrink-0" style="background-color: {card.accentHex};"></span>
                <span class="text-[12.5px] font-semibold truncate">{card.bankName}</span>
                {#if card.status === "expired"}
                  <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold shrink-0" style="background-color: var(--err-soft); color: var(--err);">
                    已过期
                  </span>
                {/if}
              </div>
              <span class="text-[12px] mono font-semibold shrink-0" style="color: var(--ink-secondary);" data-card-front-number>
                •••• {isFullShield ? "••••" : card.tail4}
              </span>
            </button>
          {:else}
            <div class="flip-stage w-full">
              <div class="flip-inner {isFlipped ? 'is-flipped' : ''} {hardReset ? 'is-hard-reset' : ''}">
                <!-- 正面 -->
                <div
                  class="flip-face rounded-[var(--mr-card,20px)] p-4 h-[182px] flex flex-col justify-between specular-card"
                  style="
                    background: {bgGrad};
                    box-shadow: {card.status === 'expired' ? 'inset 0 0 0 1px var(--err), var(--card-shadow)' : 'inset 0 1px 0 var(--specular-lip), var(--card-shadow)'};
                  "
                >
                  <div class="flex items-center justify-between gap-2">
                    <div class="min-w-0">
                      <div class="flex items-center gap-1.5">
                        <span class="text-[14px] font-semibold truncate">{card.bankName}</span>
                        {#if card.status === "expired"}
                          <span class="rounded px-1.5 py-0.5 text-[12px] font-semibold shrink-0" style="background-color: var(--err-soft); color: var(--err);">
                            已过期
                          </span>
                        {/if}
                      </div>
                      <div class="text-[12px] mono tracking-wider" style="color: var(--ink-muted);">{card.holder}</div>
                    </div>
                    <span
                      class="text-[12px] font-bold mono tracking-wider shrink-0"
                      style="color: {mobileState.theme === 'dark' ? card.accentHex : 'var(--accent)'};"
                    >
                      {card.network}
                    </span>
                  </div>

                  <div class="text-[18.5px] font-semibold tracking-[0.14em] mono" data-card-front-number>
                    {formatFront(card.tail4)}
                  </div>

                  <div class="flex items-center justify-between gap-2">
                    <button
                      type="button"
                      disabled={isFullShield}
                      class="touch-target px-3 rounded-[var(--mr-control,12px)] text-[12px] font-medium m3-press"
                      style="color: var(--ink-secondary); opacity: {isFullShield ? 0.45 : 1};"
                      onclick={() => onToggleFlip(card.id)}
                      data-card-flip-btn={card.id}
                    >
                      翻面看 CVV
                    </button>
                    <div data-card-copy-num={card.id}>
                      <SecretActionPill
                        leaseId={numLease}
                        label="复制卡号"
                        maskedText="复制卡号"
                        durationMs={30_000}
                        density="touch"
                        theme={mobileState.theme}
                        privacyLocked={isFullShield}
                        onCopy={() => copyCardSecret(numLease, `${card.bankName} 卡号`, card.fullNumber)}
                      />
                    </div>
                  </div>
                </div>

                <!-- 背面：严格条件挂载，未翻开/防窥/幕布态 DOM 严禁暗藏 CVV 与有效期明文 -->
                <div
                  class="flip-face flip-back rounded-[var(--mr-card,20px)] p-3.5 h-[182px] flex flex-col justify-between specular-card overflow-hidden"
                  style="background: {bgGrad}; box-shadow: inset 0 0 0 1px var(--accent), var(--card-shadow);"
                  data-card-back-face={card.id}
                >
                  {#if isFlipped}
                    <div class="flex items-center justify-between">
                      <span class="text-[12px] font-semibold" style="color: var(--accent);">安全背面 · {card.bankName}</span>
                      <button
                        type="button"
                        class="touch-target px-3 rounded-xl text-[12px]"
                        style="color: var(--ink-secondary);"
                        onclick={() => onToggleFlip(card.id)}
                      >
                        回正
                      </button>
                    </div>

                    <div class="grid grid-cols-2 gap-2.5" data-card-secret-mounted="true">
                      <div class="rounded-[var(--mr-control,12px)] px-2.5 py-1.5" style="background-color: var(--surface-well);">
                        <div class="text-[12px]" style="color: var(--ink-muted);">有效期</div>
                        <div class="text-[13.5px] font-semibold mono" data-card-exp>{card.exp}</div>
                      </div>
                      <div class="rounded-[var(--mr-control,12px)] px-2.5 py-1.5" style="background-color: var(--surface-well);">
                        <div class="text-[12px]" style="color: var(--ink-muted);">CVV</div>
                        <div class="text-[13.5px] font-semibold mono" data-card-cvv>{formatMaskedValue(card.cvv, "cvv", mobileState.maskMode)}</div>
                      </div>
                    </div>

                    <div class="flex justify-end" data-card-copy-cvv={card.id}>
                      <SecretActionPill
                        leaseId={cvvLease}
                        label="复制 CVV"
                        maskedText="复制 CVV"
                        durationMs={30_000}
                        density="touch"
                        theme={mobileState.theme}
                        privacyLocked={isFullShield}
                        onCopy={() => copyCardSecret(cvvLease, `${card.bankName} CVV`, card.cvv)}
                      />
                    </div>
                  {/if}
                </div>
              </div>
            </div>
          {/if}
        </div>
      {/each}

      {#if overflowCount > 0}
        <button
          type="button"
          class="absolute inset-x-0 top-0 min-h-[48px] rounded-[var(--mr-well,14px)] px-3.5 py-2 flex items-center justify-between text-[12px] font-semibold mono m3-spatial m3-press"
          style="
            transform: translate3d(0, {stackHeight + 8}px, 0);
            background-color: var(--surface-elevated);
            color: var(--ink-secondary);
            box-shadow: inset 0 1px 0 var(--specular-lip);
          "
          onclick={onToggleOverflowPicker}
          aria-expanded={overflowPickerOpen}
          aria-label={`展开其余 ${overflowCount} 张卡`}
          data-wallet-overflow="true"
        >
          <span>其余 +{overflowCount}</span>
          <span style="color: var(--accent);">共 {cards.length} 张卡</span>
        </button>
      {/if}
    </div>

    {#if overflowPickerOpen && overflowCount > 0}
      <div
        class="rounded-[var(--mr-well,14px)] p-1.5 space-y-1"
        style="background-color: var(--surface-well); box-shadow: inset 0 1px 0 var(--specular-lip);"
        data-wallet-picker="true"
        role="group"
        aria-label="全部实体卡选择"
      >
        {#each cards as card (card.id)}
          {@const selected = card.id === activeCardId}
          <button
            type="button"
            class="w-full min-h-[48px] rounded-[var(--mr-control,12px)] px-3 py-2 flex items-center justify-between gap-2 text-left m3-effects m3-press"
            style="
              background-color: {selected ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
              color: {selected ? 'var(--accent)' : 'var(--ink)'};
            "
            onclick={() => onSelectCard(card.id)}
            aria-pressed={selected}
            data-wallet-picker-item={card.id}
            aria-label={`切换到 ${card.bankName} 尾号 ${isFullShield ? '已隐藏' : card.tail4}`}
          >
            <span class="flex items-center gap-2 min-w-0">
              <span class="h-2 w-2 rounded-full shrink-0" style="background-color: {card.accentHex};"></span>
              <span class="text-[12.5px] font-semibold truncate">{card.bankName}</span>
            </span>
            <span class="text-[12px] mono font-semibold shrink-0" style="color: var(--ink-secondary);">
              •••• {isFullShield ? "••••" : card.tail4}
            </span>
          </button>
        {/each}
      </div>
    {/if}
  </section>
{/if}
