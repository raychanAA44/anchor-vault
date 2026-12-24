<script lang="ts">
  import { onDestroy } from "svelte";
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import MobileR6ShamirSection from "@mobile/overview/MobileR6ShamirSection.svelte";
  import MobileR6TravelSdJwtSection from "@mobile/overview/MobileR6TravelSdJwtSection.svelte";
  import { appState } from "@shared/stores/appState.svelte";
  import type { PasskeyDto } from "@shared/generated/ipcTypes";
  import { mobileState } from "@mobile/stores/mobileState.svelte";
  import { isTauriAndroidRuntime, triggerHaptic } from "@mobile/native/androidBridge";
  import {
    extractMobileR6Error,
    listMobilePasskeys,
    passkeyAlgLabel,
  } from "@mobile/native/mobileR6Bridge";

  type R6SectionId = "passkey" | "shamir" | "travel" | "sdjwt";
  type R6StatusKind = "error" | "ok" | "warn";

  const isOpen = $derived(mobileState.r6CapabilitiesSheetOpen);
  const fullShield = $derived(
    mobileState.maskMode === "full" || appState.maskingMode === "full" || appState.mask,
  );
  const nativeRuntime = $derived(isTauriAndroidRuntime());

  let openSection = $state<R6SectionId | null>(null);
  let busy = $state(false);
  let errMsg = $state("");
  let okMsg = $state("");
  let warnMsg = $state("");

  // 通行密钥（只读摘要）
  let passkeys = $state<PasskeyDto[]>([]);
  let passkeyHint = $state("展开后点「刷新读取」从原生内核同步摘要");
  let passkeyLoaded = $state(false);

  let shamirRef = $state<ReturnType<typeof MobileR6ShamirSection> | null>(null);
  let travelRef = $state<ReturnType<typeof MobileR6TravelSdJwtSection> | null>(null);

  function clearSensitive(): void {
    shamirRef?.clearSensitive();
    travelRef?.clearSensitive();
    passkeys = [];
    passkeyHint = "展开后点「刷新读取」从原生内核同步摘要";
    passkeyLoaded = false;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
  }

  // 离开即清零：关闭、锁屏、销毁（子组件另有切后台与卸载收口）
  $effect(() => {
    if (mobileState.locked || !mobileState.r6CapabilitiesSheetOpen) clearSensitive();
  });

  onDestroy(() => clearSensitive());

  function closeSheet(): void {
    clearSensitive();
    mobileState.r6CapabilitiesSheetOpen = false;
    triggerHaptic("tick");
  }

  function toggleSection(id: R6SectionId): void {
    openSection = openSection === id ? null : id;
    triggerHaptic("tick");
  }

  function handleStatus(kind: R6StatusKind, message: string): void {
    if (kind === "error") {
      errMsg = message;
      okMsg = "";
      warnMsg = "";
    } else if (kind === "ok") {
      okMsg = message;
      errMsg = "";
      warnMsg = "";
    } else {
      warnMsg = message;
      errMsg = "";
      okMsg = "";
    }
  }

  function handleBusyChange(next: boolean): void {
    busy = next;
    if (next) {
      errMsg = "";
      okMsg = "";
      warnMsg = "";
    }
  }

  async function refreshPasskeys(): Promise<void> {
    if (busy) return;
    busy = true;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
    try {
      const res = await listMobilePasskeys();
      passkeys = res.items;
      passkeyHint = res.hint;
      passkeyLoaded = true;
      if (res.mode === "native") okMsg = `已读取 ${res.items.length} 枚通行密钥摘要`;
      else warnMsg = res.hint;
    } catch (raw) {
      errMsg = extractMobileR6Error(raw, "通行密钥摘要读取失败");
    } finally {
      busy = false;
    }
  }
</script>

<DetentSheet
  open={isOpen}
  title="安全工具与密钥护盾"
  subtitle="通行密钥 · 离线分片 · 行程模式 · 凭证披露（只读查验）"
  initialDetent={92}
  onClose={closeSheet}
  testId="mobile-r6-capabilities-sheet"
>
  <div class="space-y-3 pb-5" data-r6-capabilities>
    {#if fullShield}
      <div
        class="rounded-2xl px-3.5 py-3 text-[12.5px] font-semibold leading-relaxed"
        style="background-color: var(--warn-soft); color: var(--warn);"
        role="alert"
        data-r6-full-shield-banner
      >
        全防窥态已锁定：离线复原与行程激活已禁用，请先切回露头尾模式。
      </div>
    {/if}

    {#if !nativeRuntime}
      <div
        class="rounded-2xl border px-3.5 py-3 text-[12px] leading-relaxed"
        style="background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink-secondary);"
        data-r6-preview-banner
      >
        浏览器预览 · 高敏动作仅原生客户端可执行，SD-JWT 仅本地拆段解析。
      </div>
    {/if}

    {#if errMsg}
      <div
        class="rounded-2xl px-3.5 py-3 text-[12.5px] font-medium leading-relaxed break-words"
        style="background-color: var(--err-soft); color: var(--err);"
        role="alert"
        data-r6-error
      >
        {errMsg}
      </div>
    {/if}
    {#if okMsg}
      <div
        class="rounded-2xl px-3.5 py-3 text-[12.5px] font-medium leading-relaxed break-words"
        style="background-color: var(--ok-soft); color: var(--ok);"
        role="status"
        data-r6-ok
      >
        {okMsg}
      </div>
    {/if}
    {#if warnMsg}
      <div
        class="rounded-2xl px-3.5 py-3 text-[12.5px] font-medium leading-relaxed break-words"
        style="background-color: var(--warn-soft); color: var(--warn);"
        role="status"
        data-r6-warn
      >
        {warnMsg}
      </div>
    {/if}

    <section class="rounded-2xl border overflow-hidden" style="border-color: var(--hairline); background-color: var(--surface-elevated);" data-r6-section="passkey">
      <button
        type="button"
        class="touch-target w-full justify-between gap-2 px-4 text-left"
        style="min-height: 52px;"
        onclick={() => toggleSection("passkey")}
        aria-expanded={openSection === "passkey"}
        data-r6-toggle="passkey"
      >
        <span>
          <span class="block text-[14px] font-semibold">通行密钥</span>
          <span class="block text-[12px]" style="color: var(--ink-muted);">依赖方 · 算法 · 签名计数（只读）</span>
        </span>
        <span class="text-[14px] font-semibold shrink-0" style="color: var(--accent);">{openSection === "passkey" ? "收起" : "展开"}</span>
      </button>
      {#if openSection === "passkey"}
        <div class="px-4 pb-4 space-y-3">
          <p class="text-[12px] leading-relaxed" style="color: var(--ink-muted);">
            私钥仅驻加密冷块，本面板只展示摘要，绝不导出私钥。
          </p>
          <button
            type="button"
            class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink); opacity: {busy ? 0.55 : 1};"
            disabled={busy}
            onclick={() => void refreshPasskeys()}
            data-r6-passkey-refresh
          >
            刷新读取
          </button>
          <p class="text-[12px] leading-relaxed" style="color: var(--ink-secondary);" data-r6-passkey-hint>{passkeyHint}</p>
          {#if passkeyLoaded && passkeys.length === 0}
            <div class="rounded-xl p-3.5 text-center text-[12.5px]" style="background-color: var(--surface); color: var(--ink-muted);">
              暂无通行密钥摘要
            </div>
          {/if}
          {#each passkeys as item (item.id)}
            <div class="rounded-xl border p-3 space-y-1.5" style="border-color: var(--hairline); background-color: var(--surface);">
              <div class="flex items-center justify-between gap-2">
                <span class="text-[13.5px] font-semibold truncate">{item.rp_name || item.rp_id}</span>
                <span class="rounded-lg px-2 py-0.5 text-[12px] font-bold mono shrink-0" style="background-color: var(--accent-soft); color: var(--accent);">
                  {passkeyAlgLabel(item.cose_alg)}
                </span>
              </div>
              <div class="text-[12px] mono break-all" style="color: var(--ink-muted);">{item.rp_id}</div>
              <div class="text-[12px]" style="color: var(--ink-secondary);">
                {fullShield ? "账号已隐藏（全防窥）" : item.user_name || "未命名账号"}
                · 签名计数 {item.sign_count}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </section>

    <MobileR6ShamirSection
      bind:this={shamirRef}
      open={openSection === "shamir"}
      active={isOpen}
      fullShield={fullShield}
      busy={busy}
      onToggle={() => toggleSection("shamir")}
      onStatus={handleStatus}
      onBusyChange={handleBusyChange}
    />

    <MobileR6TravelSdJwtSection
      bind:this={travelRef}
      openSection={openSection}
      active={isOpen}
      fullShield={fullShield}
      busy={busy}
      onToggle={toggleSection}
      onStatus={handleStatus}
      onBusyChange={handleBusyChange}
    />

    <p class="text-[11.5px] leading-relaxed px-1" style="color: var(--ink-muted);">
      关闭面板、锁屏或离开页面将立即清空全部输入与解析结果。
    </p>
  </div>
</DetentSheet>
