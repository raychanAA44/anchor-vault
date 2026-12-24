<script lang="ts">
  import { onDestroy } from "svelte";
  import type {
    ShamirRecoverResponse,
    ShamirShareDto,
  } from "@shared/generated/ipcTypes";
  import { mobileState } from "@mobile/stores/mobileState.svelte";
  import {
    copySensitiveToClipboard,
    triggerHaptic,
  } from "@mobile/native/androidBridge";
  import {
    extractMobileR6Error,
    isValidShamirParams,
    shamirRecoverMobile,
    shamirSplitMobile,
  } from "@mobile/native/mobileR6Bridge";

  interface Props {
    open: boolean;
    active: boolean;
    fullShield: boolean;
    busy: boolean;
    onToggle: () => void;
    onStatus: (kind: "error" | "ok" | "warn", message: string) => void;
    onBusyChange: (busy: boolean) => void;
  }

  let {
    open,
    active,
    fullShield,
    busy,
    onToggle,
    onStatus,
    onBusyChange,
  }: Props = $props();

  // 离线分片（Shamir M-of-N）
  let secretB64 = $state("");
  let threshold = $state(3);
  let totalShares = $state(5);
  let vaultPrefix = $state("vault");
  let splitShares = $state<ShamirShareDto[]>([]);
  let splitHint = $state("");
  let recoverText = $state("");
  let recoverResult = $state<ShamirRecoverResponse | null>(null);
  let recoverHint = $state("");
  let copiedShareIndex = $state<number | null>(null);

  const shamirValid = $derived(isValidShamirParams(threshold, totalShares));

  export function clearSensitive(): void {
    secretB64 = "";
    splitShares = [];
    splitHint = "";
    recoverText = "";
    recoverResult = null;
    recoverHint = "";
    copiedShareIndex = null;
  }

  // 离开即清零：关闭、锁屏（DetentSheet 关闭卸载另走 onDestroy 收口）
  $effect(() => {
    if (!active || mobileState.locked) clearSensitive();
  });

  $effect(() => {
    const onVisibility = () => {
      if (document.hidden) clearSensitive();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => document.removeEventListener("visibilitychange", onVisibility);
  });

  onDestroy(() => clearSensitive());

  function clampShamir(): void {
    if (threshold < 2) threshold = 2;
    if (threshold > 16) threshold = 16;
    if (totalShares < threshold) totalShares = threshold;
    if (totalShares > 16) totalShares = 16;
  }

  async function doSplit(): Promise<void> {
    if (busy) return;
    clampShamir();
    if (!secretB64.trim()) {
      onStatus("error", "请先填写待分片秘密");
      return;
    }
    if (!shamirValid) {
      onStatus("error", "门限须满足 2 ≤ 门限 ≤ 总份数 ≤ 16");
      return;
    }
    onBusyChange(true);
    splitHint = "";
    splitShares = [];
    copiedShareIndex = null;
    try {
      const res = await shamirSplitMobile({
        secretB64: secretB64.trim(),
        threshold,
        totalShares,
        vaultPrefix: vaultPrefix.trim() || "vault",
      });
      splitHint = res.hint;
      splitShares = res.shares;
      if (res.mode === "native") {
        secretB64 = "";
        onStatus("ok", `已生成 ${res.shares.length} 份纸卡分片`);
      } else {
        onStatus("warn", res.hint);
      }
    } catch (raw) {
      onStatus("error", extractMobileR6Error(raw, "纸卡分片生成失败"));
    } finally {
      onBusyChange(false);
    }
  }

  async function doRecover(): Promise<void> {
    if (busy || fullShield) return;
    const lines = recoverText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (lines.length === 0) {
      onStatus("error", "请逐行粘贴集齐的纸卡分片");
      return;
    }
    onBusyChange(true);
    recoverHint = "";
    recoverResult = null;
    try {
      const res = await shamirRecoverMobile(lines);
      recoverHint = res.hint;
      recoverResult = res.result;
      if (res.mode === "native" && res.result) {
        recoverText = "";
        onStatus(
          "ok",
          `复原校验通过 · 门限 ${res.result.threshold} · 已集齐 ${res.result.share_count} 份`,
        );
      } else {
        onStatus("warn", res.hint);
      }
    } catch (raw) {
      onStatus(
        "error",
        extractMobileR6Error(raw, "复原失败，请核对集齐份数与分片完整性"),
      );
    } finally {
      onBusyChange(false);
    }
  }

  async function copyShare(share: ShamirShareDto): Promise<void> {
    if (busy || fullShield) return;
    const ok = await copySensitiveToClipboard(
      `r6_shamir:${share.share_index}`,
      share.paper_card,
      30_000,
    );
    triggerHaptic(ok ? "click" : "error");
    if (ok) copiedShareIndex = share.share_index;
  }
</script>

<section class="rounded-2xl border overflow-hidden" style="border-color: var(--hairline); background-color: var(--surface-elevated);" data-r6-section="shamir">
  <button
    type="button"
    class="touch-target w-full justify-between gap-2 px-4 text-left"
    style="min-height: 52px;"
    onclick={onToggle}
    aria-expanded={open}
    data-r6-toggle="shamir"
  >
    <span>
      <span class="block text-[14px] font-semibold">离线分片</span>
      <span class="block text-[12px]" style="color: var(--ink-muted);">Shamir 门限分片与纸卡复原</span>
    </span>
    <span class="text-[14px] font-semibold shrink-0" style="color: var(--accent);">{open ? "收起" : "展开"}</span>
  </button>
  {#if open}
    <div class="px-4 pb-4 space-y-3">
      <label class="block space-y-1.5" for="r6-shamir-secret">
        <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">待分片秘密（编码文本）</span>
        <textarea
          id="r6-shamir-secret"
          rows="3"
          bind:value={secretB64}
          disabled={fullShield}
          autocomplete="off"
          spellcheck={false}
          placeholder={fullShield ? "全防窥态已禁用输入" : "粘贴待分片的编码秘密"}
          class="w-full rounded-xl border px-3.5 py-3 text-[12.5px] mono"
          style="min-height: 72px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink); opacity: {fullShield ? 0.55 : 1};"
          data-r6-shamir-secret
        ></textarea>
      </label>

      <div class="grid grid-cols-3 gap-2">
        <label class="block space-y-1.5" for="r6-shamir-m">
          <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">门限份数</span>
          <input
            id="r6-shamir-m"
            type="number"
            min="2"
            max="16"
            bind:value={threshold}
            onchange={clampShamir}
            class="w-full rounded-xl border px-3 text-[13px] mono"
            style="min-height: 52px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink);"
            data-r6-shamir-threshold
          />
        </label>
        <label class="block space-y-1.5" for="r6-shamir-n">
          <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">总份数</span>
          <input
            id="r6-shamir-n"
            type="number"
            min="2"
            max="16"
            bind:value={totalShares}
            onchange={clampShamir}
            class="w-full rounded-xl border px-3 text-[13px] mono"
            style="min-height: 52px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink);"
            data-r6-shamir-total
          />
        </label>
        <label class="block space-y-1.5" for="r6-shamir-prefix">
          <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">金库前缀</span>
          <input
            id="r6-shamir-prefix"
            type="text"
            bind:value={vaultPrefix}
            autocomplete="off"
            spellcheck={false}
            class="w-full rounded-xl border px-3 text-[13px] mono"
            style="min-height: 52px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink);"
            data-r6-shamir-prefix
          />
        </label>
      </div>
      {#if !shamirValid}
        <p class="text-[12px]" style="color: var(--warn);">须满足 2 ≤ 门限 ≤ 总份数 ≤ 16</p>
      {/if}

      <button
        type="button"
        class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
        style="background-color: var(--accent); color: var(--accent-ink); opacity: {busy || !shamirValid || !secretB64.trim() ? 0.55 : 1};"
        disabled={busy || !shamirValid || !secretB64.trim()}
        onclick={() => void doSplit()}
        data-r6-shamir-split
      >
        生成纸卡分片
      </button>

      {#if splitHint}
        <p class="text-[12px] leading-relaxed" style="color: var(--ink-secondary);">{splitHint}</p>
      {/if}
      {#if fullShield && splitShares.length > 0}
        <div
          class="rounded-xl px-3.5 py-3 text-[12px] font-semibold leading-relaxed"
          style="background-color: var(--warn-soft); color: var(--warn);"
          role="alert"
          data-r6-shamir-shielded
        >
          全防窥态已锁定：纸卡分片明文已隐藏，请先切回露头尾模式。
        </div>
      {:else}
        {#each splitShares as share (share.share_index)}
          <div class="rounded-xl border p-3.5 space-y-2" style="border-color: var(--hairline); background-color: var(--surface);" data-r6-paper-card={share.share_index}>
            <div class="flex items-center justify-between gap-2">
              <span class="text-[12.5px] font-semibold">第 {share.share_index} 份 · 门限 {share.threshold} / {share.total_shares}</span>
              <span class="text-[11px] mono truncate" style="color: var(--ink-muted);">校验 {share.sha256_hex.slice(0, 12)}…</span>
            </div>
            <pre class="text-[11.5px] mono leading-relaxed whitespace-pre-wrap break-all" style="color: var(--ink-secondary);">{share.paper_card}</pre>
            <button
              type="button"
              class="touch-target w-full rounded-xl border text-[12.5px] font-semibold m3-press"
              style="min-height: 48px; border-color: var(--hairline-strong); background-color: var(--surface-elevated); color: var(--accent);"
              onclick={() => void copyShare(share)}
              data-r6-shamir-copy={share.share_index}
            >
              {copiedShareIndex === share.share_index ? "已复制（30s 租约）" : "复制分片到剪贴板"}
            </button>
          </div>
        {/each}
      {/if}
      {#if splitShares.length > 0}
        <p class="text-[12px] leading-relaxed" style="color: var(--warn);">关闭面板或锁屏将立即清空分片显示，请及时离线誊抄。</p>
      {/if}

      <label class="block space-y-1.5" for="r6-shamir-recover">
        <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">集齐分片复原（每行一份）</span>
        <textarea
          id="r6-shamir-recover"
          rows="4"
          bind:value={recoverText}
          disabled={fullShield}
          autocomplete="off"
          spellcheck={false}
          placeholder={fullShield ? "全防窥态已禁用复原" : "逐行粘贴纸卡分片"}
          class="w-full rounded-xl border px-3.5 py-3 text-[12.5px] mono"
          style="min-height: 88px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink); opacity: {fullShield ? 0.55 : 1};"
          data-r6-shamir-recover-input
        ></textarea>
      </label>
      <button
        type="button"
        class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
        style="background-color: var(--accent); color: var(--accent-ink); opacity: {busy || fullShield || !recoverText.trim() ? 0.55 : 1};"
        disabled={busy || fullShield || !recoverText.trim()}
        onclick={() => void doRecover()}
        data-r6-shamir-recover
      >
        复原校验
      </button>
      {#if recoverHint}
        <p class="text-[12px] leading-relaxed" style="color: var(--ink-secondary);">{recoverHint}</p>
      {/if}
      {#if recoverResult}
        <div class="space-y-1.5" data-r6-recover-result>
          <div class="text-[12px] font-semibold" style="color: var(--ink-secondary);">
            复原秘密 · 门限 {recoverResult.threshold} · 已集齐 {recoverResult.share_count} 份
          </div>
          {#if fullShield}
            <div
              class="rounded-xl px-3.5 py-3 text-[12px] font-semibold leading-relaxed"
              style="background-color: var(--warn-soft); color: var(--warn);"
              role="alert"
            >
              全防窥态已锁定：复原秘密明文已隐藏，请先切回露头尾模式。
            </div>
          {:else}
            <textarea
              rows="3"
              readonly
              value={recoverResult.secret_b64}
              aria-label="复原秘密"
              class="w-full rounded-xl border px-3.5 py-3 text-[12.5px] mono"
              style="min-height: 72px; background-color: var(--surface); border-color: var(--accent); color: var(--ink);"
            ></textarea>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
</section>
