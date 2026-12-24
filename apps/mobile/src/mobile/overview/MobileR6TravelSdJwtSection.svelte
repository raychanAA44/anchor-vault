<script lang="ts">
  import { onDestroy } from "svelte";
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import { EquilibriumSweep } from "@anchor/shared-ui";
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import type { TravelActivateResponse } from "@shared/generated/ipcTypes";
  import {
    mobileState,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { triggerHaptic } from "@mobile/native/androidBridge";
  import {
    decodeSdJwtMobile,
    extractMobileR6Error,
    isValidBackupAnchor,
    travelActivateMobile,
    type MobileSdJwtResult,
  } from "@mobile/native/mobileR6Bridge";

  type R6TravelSectionId = "travel" | "sdjwt";

  interface Props {
    openSection: "passkey" | "shamir" | "travel" | "sdjwt" | null;
    active: boolean;
    fullShield: boolean;
    busy: boolean;
    onToggle: (id: R6TravelSectionId) => void;
    onStatus: (kind: "error" | "ok" | "warn", message: string) => void;
    onBusyChange: (busy: boolean) => void;
  }

  let {
    openSection,
    active,
    fullShield,
    busy,
    onToggle,
    onStatus,
    onBusyChange,
  }: Props = $props();

  const travelOpen = $derived(openSection === "travel");
  const sdOpen = $derived(openSection === "sdjwt");

  // 行程模式
  let anchorHash = $state("");
  let travelResult = $state<TravelActivateResponse | null>(null);
  let travelHint = $state("");
  let travelSweepKey = $state(0);

  // 凭证披露查看（只读 SD-JWT）
  let sdToken = $state("");
  let sdResult = $state<MobileSdJwtResult | null>(null);
  let sdSweepKey = $state(0);

  const anchorValid = $derived(isValidBackupAnchor(anchorHash));
  const travelGroups = $derived(vaultStore.groups);

  export function clearSensitive(): void {
    anchorHash = "";
    travelResult = null;
    travelHint = "";
    travelSweepKey = 0;
    sdToken = "";
    sdResult = null;
    sdSweepKey = 0;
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

  function formatJson(value: unknown): string {
    try {
      return JSON.stringify(value, null, 2);
    } catch {
      return "无法展示该结构";
    }
  }

  function claimValueLabel(value: unknown): string {
    return typeof value === "string" ? value : formatJson(value);
  }

  async function doTravelActivate(): Promise<void> {
    if (busy || fullShield) return;
    if (!anchorValid) {
      onStatus("error", "备份锚点哈希须为 64 位十六进制");
      triggerHaptic("error");
      return;
    }
    onBusyChange(true);
    travelHint = "";
    travelResult = null;
    const anchor = anchorHash.trim();
    try {
      const res = await travelActivateMobile(anchor);
      travelHint = res.hint;
      travelResult = res.result;
      if (res.mode === "native" && res.result) {
        anchorHash = "";
        travelSweepKey += 1;
        onStatus(
          "ok",
          `行程模式已激活 · 保留实体 ${res.result.kept_entity_count} · 清除实体 ${res.result.purged_entity_count}`,
        );
      } else {
        onStatus("warn", res.hint);
        showMobileToast(res.hint, "warn");
      }
    } catch (raw) {
      onStatus("error", extractMobileR6Error(raw, "行程模式激活失败"));
    } finally {
      onBusyChange(false);
    }
  }

  async function doDecodeSdJwt(): Promise<void> {
    if (busy) return;
    if (!sdToken.trim()) {
      onStatus("error", "请先粘贴 SD-JWT 令牌");
      return;
    }
    onBusyChange(true);
    sdResult = null;
    try {
      sdResult = await decodeSdJwtMobile(sdToken.trim());
      sdToken = "";
      sdSweepKey += 1;
      if (sdResult.mode === "native") onStatus("ok", sdResult.hint);
      else onStatus("warn", sdResult.hint);
    } catch (raw) {
      onStatus(
        "error",
        extractMobileR6Error(raw, "SD-JWT 本地解析失败，请核对令牌结构"),
      );
    } finally {
      onBusyChange(false);
    }
  }
</script>

<!-- 行程模式（Travel Mode） -->
<section class="rounded-2xl border overflow-hidden" style="border-color: var(--hairline); background-color: var(--surface-elevated);" data-r6-section="travel">
  <button
    type="button"
    class="touch-target w-full justify-between gap-2 px-4 text-left"
    style="min-height: 52px;"
    onclick={() => onToggle("travel")}
    aria-expanded={travelOpen}
    data-r6-toggle="travel"
  >
    <span>
      <span class="block text-[14px] font-semibold">行程模式</span>
      <span class="block text-[12px]" style="color: var(--ink-muted);">仅保留安全组 · 激活即物理清除</span>
    </span>
    <span class="text-[14px] font-semibold shrink-0" style="color: var(--accent);">{travelOpen ? "收起" : "展开"}</span>
  </button>
  {#if travelOpen}
    <div class="px-4 pb-4 space-y-3">
      <div class="space-y-2">
        <div class="text-[12px] font-semibold uppercase tracking-wider" style="color: var(--ink-muted);">
          分组安全标记概览（{travelGroups.length}）
        </div>
        {#if travelGroups.length === 0}
          <div class="rounded-xl p-3.5 text-center text-[12.5px]" style="background-color: var(--surface); color: var(--ink-muted);">
            暂无分组，桌面端分组将随金库同步后在此概览。
          </div>
        {:else}
          {#each travelGroups as group (group.id)}
            <div class="flex items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5" style="min-height: 52px; border-color: var(--hairline); background-color: var(--surface);">
              <span class="text-[13px] font-medium truncate">{group.name}</span>
              <span class="rounded-lg px-2 py-0.5 text-[11.5px] font-semibold shrink-0" style="background-color: var(--accent-soft); color: var(--accent);">
                标记待原生确认
              </span>
            </div>
          {/each}
        {/if}
      </div>

      <div
        class="rounded-2xl px-3.5 py-3 text-[12px] leading-relaxed font-medium"
        style="background-color: var(--err-soft); color: var(--err);"
      >
        激活将物理清除非安全组全部实体与附件并执行真空回收，不可撤销。
      </div>

      <label class="block space-y-1.5" for="r6-travel-anchor">
        <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">备份锚点哈希（64 位十六进制）</span>
        <input
          id="r6-travel-anchor"
          type="text"
          bind:value={anchorHash}
          disabled={fullShield}
          autocomplete="off"
          spellcheck={false}
          placeholder="填写已备份校验值"
          class="w-full rounded-xl border px-3.5 text-[12.5px] mono"
          style="min-height: 52px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink); opacity: {fullShield ? 0.55 : 1};"
          data-r6-travel-anchor
        />
      </label>
      {#if anchorHash.trim() && !anchorValid}
        <p class="text-[12px]" style="color: var(--warn);">须为 64 位十六进制（当前 {anchorHash.trim().length} 位）</p>
      {/if}

      <DetentSlideConfirm
        label="右滑激活行程模式（物理清除）"
        confirmedLabel="已确认激活"
        disabled={busy || fullShield || !anchorValid}
        onConfirm={() => void doTravelActivate()}
      />

      {#if travelHint}
        <p class="text-[12px] leading-relaxed" style="color: var(--ink-secondary);">{travelHint}</p>
      {/if}
      {#if travelResult}
        <div
          class="relative overflow-hidden rounded-xl border px-3.5 py-3 text-[12px] mono leading-relaxed"
          style="border-color: var(--hairline); background-color: var(--surface); color: var(--ink-secondary);"
          data-r6-travel-result
        >
          {#if travelSweepKey > 0}
            <EquilibriumSweep active={true} triggerKey={travelSweepKey} theme={mobileState.theme} />
          {/if}
          保留分组 {travelResult.kept_group_count} · 清除分组 {travelResult.purged_group_count}
          · 保留实体 {travelResult.kept_entity_count} · 清除实体 {travelResult.purged_entity_count}
          · 清除附件 {travelResult.purged_cold_blob_count} · 真空回收 {travelResult.vacuumed ? "已完成" : "未执行"}
        </div>
      {/if}
    </div>
  {/if}
</section>

<!-- 凭证披露查看（只读 SD-JWT） -->
<section class="rounded-2xl border overflow-hidden" style="border-color: var(--hairline); background-color: var(--surface-elevated);" data-r6-section="sdjwt">
  <button
    type="button"
    class="touch-target w-full justify-between gap-2 px-4 text-left"
    style="min-height: 52px;"
    onclick={() => onToggle("sdjwt")}
    aria-expanded={sdOpen}
    data-r6-toggle="sdjwt"
  >
    <span>
      <span class="block text-[14px] font-semibold">凭证披露查看</span>
      <span class="block text-[12px]" style="color: var(--ink-muted);">只读 SD-JWT · 离线拆段 · 无外联</span>
    </span>
    <span class="text-[14px] font-semibold shrink-0" style="color: var(--accent);">{sdOpen ? "收起" : "展开"}</span>
  </button>
  {#if sdOpen}
    <div class="px-4 pb-4 space-y-3">
      <label class="block space-y-1.5" for="r6-sdjwt-token">
        <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">SD-JWT 令牌</span>
        <textarea
          id="r6-sdjwt-token"
          rows="4"
          bind:value={sdToken}
          disabled={fullShield}
          autocomplete="off"
          spellcheck={false}
          placeholder={fullShield ? "全防窥态已禁用输入" : "粘贴 SD-JWT 令牌（仅本地解析）"}
          class="w-full rounded-xl border px-3.5 py-3 text-[12px] mono"
          style="min-height: 88px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink); opacity: {fullShield ? 0.55 : 1};"
          data-r6-sdjwt-token
        ></textarea>
      </label>
      <button
        type="button"
        class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
        style="background-color: var(--accent); color: var(--accent-ink); opacity: {busy || fullShield || !sdToken.trim() ? 0.55 : 1};"
        disabled={busy || fullShield || !sdToken.trim()}
        onclick={() => void doDecodeSdJwt()}
        data-r6-sdjwt-decode
      >
        离线解析查验
      </button>

      {#if sdResult}
        <div class="relative space-y-3" data-r6-sdjwt-result data-r6-sdjwt-mode={sdResult.mode}>
          {#if sdSweepKey > 0}
            <EquilibriumSweep active={true} triggerKey={sdSweepKey} theme={mobileState.theme} />
          {/if}
          <div class="flex flex-wrap gap-1.5">
            <span class="rounded-lg px-2 py-1 text-[11.5px] font-semibold" style="background-color: var(--warn-soft); color: var(--warn);">
              签名未核验
            </span>
            {#if sdResult.hashVerifiedByRust}
              <span class="rounded-lg px-2 py-1 text-[11.5px] font-semibold" style="background-color: var(--ok-soft); color: var(--ok);">
                Rust 哈希核验
              </span>
            {:else}
              <span class="rounded-lg px-2 py-1 text-[11.5px] font-semibold" style="background-color: var(--accent-soft); color: var(--accent);">
                仅本地预览解析
              </span>
            {/if}
            <span class="rounded-lg px-2 py-1 text-[11.5px] font-semibold mono" style="background-color: var(--surface); color: var(--ink-muted);">
              摘要算法 {sdResult.sd_alg}
            </span>
          </div>
          <p class="text-[12px] leading-relaxed" style="color: var(--ink-secondary);">{sdResult.hint}</p>

          {#if fullShield}
            <div
              class="rounded-xl px-3.5 py-3 text-[12px] font-semibold leading-relaxed"
              style="background-color: var(--warn-soft); color: var(--warn);"
              role="alert"
              data-r6-sdjwt-shielded
            >
              全防窥态已锁定：披露声明明文已隐藏，请先切回露头尾模式。
            </div>
          {:else}
            <div class="space-y-1.5">
              <div class="text-[12px] font-semibold" style="color: var(--ink-secondary);">头部声明</div>
              <pre class="rounded-xl border px-3.5 py-3 text-[11.5px] mono leading-relaxed whitespace-pre-wrap break-all" style="border-color: var(--hairline); background-color: var(--surface); color: var(--ink-secondary);">{formatJson(sdResult.issuer_header)}</pre>
            </div>
            <div class="space-y-1.5">
              <div class="text-[12px] font-semibold" style="color: var(--ink-secondary);">载荷声明</div>
              <pre class="rounded-xl border px-3.5 py-3 text-[11.5px] mono leading-relaxed whitespace-pre-wrap break-all" style="border-color: var(--hairline); background-color: var(--surface); color: var(--ink-secondary);">{formatJson(sdResult.issuer_payload)}</pre>
            </div>

            <div class="space-y-2">
              <div class="flex items-center justify-between gap-2">
                <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">
                  披露声明（{sdResult.disclosures.length}）
                </span>
                <span class="text-[11.5px] mono" style="color: var(--ink-muted);">
                  已匹配 {sdResult.matched_disclosure_count} · 未匹配 {sdResult.unmatched_disclosure_count}
                </span>
              </div>
              {#if sdResult.disclosures.length === 0}
                <div class="rounded-xl p-3.5 text-center text-[12.5px]" style="background-color: var(--surface); color: var(--ink-muted);">
                  未携带披露段
                </div>
              {/if}
              {#each sdResult.disclosures as disc (disc.index)}
                <div class="rounded-xl border p-3 space-y-1.5" style="border-color: var(--hairline); background-color: var(--surface);">
                  <div class="flex items-center justify-between gap-2">
                    <span class="text-[13px] font-semibold truncate">{disc.claim_name ?? "未命名声明"}</span>
                    <span
                      class="rounded-lg px-2 py-0.5 text-[11.5px] font-semibold shrink-0"
                      style="background-color: {disc.matched ? 'var(--ok-soft)' : 'var(--warn-soft)'}; color: {disc.matched ? 'var(--ok)' : 'var(--warn)'};"
                    >
                      {disc.matched ? (sdResult.hashVerifiedByRust ? "哈希已匹配" : "本地摘要一致") : "摘要未匹配"}
                    </span>
                  </div>
                  <div class="text-[12.5px] mono break-all" style="color: var(--ink-secondary);">{claimValueLabel(disc.claim_value)}</div>
                  <div class="text-[11px] mono break-all" style="color: var(--ink-muted);">摘要 {disc.digest_b64u.slice(0, 24)}…</div>
                </div>
              {/each}
              {#if sdResult.unmatched_digests.length > 0}
                <p class="text-[12px] leading-relaxed" style="color: var(--warn);">
                  另有 {sdResult.unmatched_digests.length} 项预期摘要未收到对应披露。
                </p>
              {/if}
            </div>
          {/if}
        </div>
      {/if}
    </div>
  {/if}
</section>
