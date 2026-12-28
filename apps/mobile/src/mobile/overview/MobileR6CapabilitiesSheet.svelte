<script lang="ts">
  import { onDestroy } from "svelte";
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import InsetGroupedList from "@mobile/primitives/InsetGroupedList.svelte";
  import TrayMorphViewport from "@mobile/primitives/TrayMorphViewport.svelte";
  import MobileR6ShamirSection from "@mobile/overview/MobileR6ShamirSection.svelte";
  import MobileR6TravelSdJwtSection from "@mobile/overview/MobileR6TravelSdJwtSection.svelte";
  import { appState } from "@shared/stores/appState.svelte";
  import type { PasskeyDto } from "@shared/generated/ipcTypes";
  import {
    mobileState,
    openSheet,
    closeTopSheet,
  } from "@mobile/stores/mobileState.svelte";
  import { isTauriAndroidRuntime, triggerHaptic } from "@mobile/native/androidBridge";
  import {
    extractMobileR6Error,
    listMobilePasskeys,
    passkeyAlgLabel,
  } from "@mobile/native/mobileR6Bridge";

  type R6SectionId = "passkey" | "shamir" | "travel" | "sdjwt";
  type R6ViewId = "overview" | R6SectionId;
  type R6StatusKind = "error" | "ok" | "warn";

  const R6_ENTRIES: { id: R6SectionId; title: string; sub: string }[] = [
    { id: "passkey", title: "通行密钥", sub: "依赖方 · 算法 · 签名计数（只读）" },
    { id: "shamir", title: "离线分片", sub: "纸卡分片容灾与门限复原" },
    { id: "travel", title: "行程模式", sub: "仅保留安全组 · 激活即物理清除" },
    { id: "sdjwt", title: "凭证披露查看", sub: "离线凭证披露查验 · 无外联" },
  ];

  const R6_VIEW_META: Record<R6SectionId, { title: string; subtitle: string }> = {
    passkey: { title: "通行密钥", subtitle: "依赖方 · 算法 · 签名计数（只读）" },
    shamir: { title: "离线分片", subtitle: "纸卡分片容灾与门限复原" },
    travel: { title: "行程模式", subtitle: "仅保留安全组 · 激活即物理清除" },
    sdjwt: { title: "凭证披露查看", subtitle: "离线凭证披露查验 · 无外联" },
  };

  const isOpen = $derived(mobileState.sheetStack.at(-1) === "r6_capabilities");
  const fullShield = $derived(
    mobileState.maskMode === "full" || appState.maskingMode === "full" || appState.mask,
  );
  const nativeRuntime = $derived(isTauriAndroidRuntime());

  let activeView = $state<R6ViewId>("overview");
  let viewDirection = $state<"forward" | "back">("forward");
  let busy = $state(false);
  let errMsg = $state("");
  let okMsg = $state("");
  let warnMsg = $state("");

  // 通行密钥（只读摘要）
  let passkeys = $state<PasskeyDto[]>([]);
  let passkeyHint = $state("进入后点「刷新读取」从原生内核同步摘要");
  let passkeyLoaded = $state(false);

  let shamirRef = $state<ReturnType<typeof MobileR6ShamirSection> | null>(null);
  let travelRef = $state<ReturnType<typeof MobileR6TravelSdJwtSection> | null>(null);

  const sheetTitle = $derived(
    activeView === "overview" ? "安全工具与密钥护盾" : R6_VIEW_META[activeView].title,
  );
  const sheetSubtitle = $derived(
    activeView === "overview"
      ? "通行密钥 · 离线分片 · 行程模式 · 凭证披露（只读查验）"
      : R6_VIEW_META[activeView].subtitle,
  );
  const travelView = $derived(
    activeView === "travel" || activeView === "sdjwt" ? activeView : null,
  );

  function clearSensitive(): void {
    shamirRef?.clearSensitive();
    travelRef?.clearSensitive();
    passkeys = [];
    passkeyHint = "进入后点「刷新读取」从原生内核同步摘要";
    passkeyLoaded = false;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
  }

  // 兼容旧调用方（ProfileAssetsSheet 写 r6CapabilitiesSheetOpen）统一并入主抽屉栈
  $effect(() => {
    if (mobileState.r6CapabilitiesSheetOpen && !mobileState.sheetStack.includes("r6_capabilities")) {
      openSheet("r6_capabilities");
    }
  });

  // 离开即清零：关闭、锁屏
  $effect(() => {
    if (mobileState.locked || !isOpen) {
      clearSensitive();
      if (!isOpen) {
        activeView = "overview";
        viewDirection = "forward";
      }
    }
  });

  onDestroy(() => clearSensitive());

  function closeSheet(): void {
    clearSensitive();
    activeView = "overview";
    viewDirection = "forward";
    closeTopSheet();
    triggerHaptic("tick");
  }

  function openView(id: R6SectionId): void {
    clearSensitive();
    viewDirection = "forward";
    activeView = id;
    triggerHaptic("tick");
  }

  function backToOverview(): void {
    clearSensitive();
    viewDirection = "back";
    activeView = "overview";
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

{#snippet backToOverviewLeading()}
  <button
    type="button"
    class="touch-target px-3 rounded-full text-[13px] font-semibold m3-press"
    style="background-color: var(--accent-soft); color: var(--accent);"
    onclick={backToOverview}
    data-r6-back-overview
  >
    ← 返回总览
  </button>
{/snippet}

<DetentSheet
  open={isOpen}
  title={sheetTitle}
  subtitle={sheetSubtitle}
  mode="tray"
  headerLeading={activeView === "overview" ? undefined : backToOverviewLeading}
  onClose={closeSheet}
  onRequestBack={() => { if (activeView !== "overview") { backToOverview(); return true; } return false; }}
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

    <TrayMorphViewport viewKey={activeView} direction={viewDirection} testId="r6-view-morph">
      {#if activeView === "overview"}
        <InsetGroupedList title="安全工具" footer="仅展示摘要 · 私钥与秘密永不离开本机" testId="r6-overview-list">
          {#each R6_ENTRIES as entry (entry.id)}
            <button
              type="button"
              class="w-full min-h-[56px] px-4 flex items-center justify-between gap-3 text-left m3-press"
              onclick={() => openView(entry.id)}
              data-r6-entry={entry.id}
            >
              <span class="min-w-0">
                <span class="block text-[14px] font-semibold" style="color: var(--ink);">{entry.title}</span>
                <span class="block text-[12px]" style="color: var(--ink-muted);">{entry.sub}</span>
              </span>
              <span class="text-[15px] font-semibold shrink-0" style="color: var(--accent);">›</span>
            </button>
          {/each}
        </InsetGroupedList>
      {:else if activeView === "passkey"}
        <div class="space-y-3" data-r6-section="passkey">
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
      {:else if activeView === "shamir"}
        <MobileR6ShamirSection
          bind:this={shamirRef}
          active={isOpen && activeView === "shamir"}
          fullShield={fullShield}
          busy={busy}
          onStatus={handleStatus}
          onBusyChange={handleBusyChange}
        />
      {:else if travelView}
        <MobileR6TravelSdJwtSection
          bind:this={travelRef}
          activeView={travelView}
          active={isOpen && travelView !== null}
          fullShield={fullShield}
          busy={busy}
          onStatus={handleStatus}
          onBusyChange={handleBusyChange}
        />
      {/if}
    </TrayMorphViewport>

    <p class="text-[12px] leading-relaxed px-1" style="color: var(--ink-muted);">
      退回总览、关闭面板或锁屏将立即清空全部输入与解析结果。
    </p>
  </div>
</DetentSheet>
