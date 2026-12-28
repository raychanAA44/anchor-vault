<script lang="ts">
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import { mobileAssetsStore } from "@mobile/stores/mobileAssetsStore.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";
  import type { RegistrationCollisionItem } from "@shared/stores/vaultStore.svelte";

  let {
    paymentMethodId = $bindable(""),
    note = $bindable(""),
    blockingCollisions,
    warnCollisions,
    waiverConfirmed,
    onWaiverConfirm,
    onSaveTemplate,
    onCommit,
    onBack,
    formatBlockTitle,
  }: {
    paymentMethodId: string;
    note: string;
    blockingCollisions: RegistrationCollisionItem[];
    warnCollisions: RegistrationCollisionItem[];
    waiverConfirmed: boolean;
    onWaiverConfirm: () => void;
    onSaveTemplate: () => void;
    onCommit: () => void;
    onBack: () => void;
    formatBlockTitle: (kind: string, fallback: string) => string;
  } = $props();

  let advancedOpen = $state(false);
  const wellStyle = "background-color: var(--surface-well, var(--bg)); color: var(--ink);";
</script>

<div class="space-y-3" data-reg-step="waiver">
  <div class="rounded-[var(--mr-card,20px)] overflow-hidden" style="background-color: var(--surface-elevated);">
    <button
      type="button"
      class="w-full touch-target justify-between px-3.5 text-[12.5px] font-semibold"
      style="background-color: var(--surface-elevated);"
      onclick={() => (advancedOpen = !advancedOpen)}
      data-reg-advanced-toggle
    >
      <span>+ 扩展配置（扣款卡 / 备注 / 存为模板）</span>
      <span class="text-[12px]" style="color: var(--ink-muted);">{advancedOpen ? "收起" : "展开"}</span>
    </button>
    {#if advancedOpen}
      <div class="p-3 space-y-2.5 border-t" style="border-color: var(--hairline);">
        <div class="space-y-1">
          <div class="text-[12px]" style="color: var(--ink-muted);">绑定扣款卡</div>
          <div class="flex flex-wrap gap-1.5">
            <button
              type="button"
              class="min-h-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] border m3-press"
              style="border-color: {!paymentMethodId ? 'var(--accent)' : 'var(--hairline)'}; color: {!paymentMethodId ? 'var(--accent)' : 'var(--ink-secondary)'};"
              onclick={() => (paymentMethodId = "")}
            >
              暂不绑定
            </button>
            {#each mobileAssetsStore.cards as c (c.id)}
              <button
                type="button"
                class="min-h-[48px] px-3 rounded-[var(--mr-control,12px)] text-[12px] mono border m3-press"
                style="border-color: {paymentMethodId === c.id ? 'var(--accent)' : 'var(--hairline)'}; color: {paymentMethodId === c.id ? 'var(--accent)' : 'var(--ink-secondary)'};"
                onclick={() => {
                  paymentMethodId = c.id;
                  triggerHaptic("tick");
                }}
              >
                {c.bankName} {c.tail4}
              </button>
            {/each}
          </div>
        </div>
        <div class="space-y-1">
          <div class="text-[12px]" style="color: var(--ink-muted);">备注</div>
          <textarea
            bind:value={note}
            rows="2"
            placeholder="可选记录用途或注意事项"
            class="w-full rounded-[var(--mr-control,12px)] p-3 text-[12.5px] reg-well-input"
            style={wellStyle}
          ></textarea>
        </div>
        <button
          type="button"
          class="touch-target px-3.5 rounded-xl border text-[12px] font-semibold"
          style="border-color: var(--hairline-strong); color: var(--accent);"
          onclick={onSaveTemplate}
          data-reg-save-template
        >
          存为模板
        </button>
      </div>
    {/if}
  </div>

  {#if blockingCollisions.length > 0}
    <div class="space-y-2" data-reg-collisions-block>
      {#each blockingCollisions as col (col.id)}
        <div
          class="rounded-xl border px-3 py-2 text-[12.5px] font-semibold flex items-center justify-between gap-2"
          style="background-color: var(--err-soft); border-color: var(--err); color: var(--err);"
          data-reg-block-banner={col.kind}
        >
          <span class="truncate">{formatBlockTitle(col.kind, col.title_zh)}</span>
          <span class="text-[12px] shrink-0">阻断</span>
        </div>
      {/each}
      {#if !waiverConfirmed}
        <div class="space-y-2" data-reg-slide-waiver data-waiver-confirmed="false">
          <DetentSlideConfirm
            label="右滑豁免风险并解锁入库"
            confirmedLabel="已确认风险豁免"
            onConfirm={onWaiverConfirm}
          />
        </div>
      {:else}
        <div
          class="rounded-xl border px-3 py-2 text-[12px] font-semibold"
          style="background-color: var(--ok-soft); border-color: var(--ok); color: var(--ok);"
          data-reg-slide-waiver
          data-waiver-confirmed="true"
        >
          已确认风险豁免 · 主提交按钮已解锁
        </div>
      {/if}
    </div>
  {/if}

  {#if warnCollisions.length > 0}
    <div class="space-y-1">
      {#each warnCollisions as w (w.id)}
        <div class="rounded-xl border px-3 py-1.5 text-[12px]" style="background-color: var(--warn-soft); border-color: var(--warn); color: var(--warn);">
          {w.title_zh}
        </div>
      {/each}
    </div>
  {/if}

  <div class="grid grid-cols-2 gap-2">
    <button
      type="button"
      class="touch-target rounded-2xl border text-[13.5px] font-medium"
      style="border-color: var(--hairline); color: var(--ink-secondary);"
      onclick={onBack}
      data-reg-step-back
    >
      上一步
    </button>
    <button
      type="button"
      disabled={blockingCollisions.length > 0 && !waiverConfirmed}
      class="touch-target rounded-2xl text-[14px] font-semibold m3-press"
      style="background-color: var(--accent); color: var(--accent-ink); opacity: {blockingCollisions.length > 0 && !waiverConfirmed ? 0.42 : 1};"
      onclick={onCommit}
      data-reg-submit-btn
    >
      确认按 2026 政策入库
    </button>
  </div>
</div>

<style>
  .reg-well-input { border: 1px solid transparent; transition: border-color 165ms cubic-bezier(0.22, 1, 0.36, 1); }
  .reg-well-input:focus { outline: none; border-color: var(--accent); }
</style>
