<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import MobileBrandBadge from "@mobile/primitives/MobileBrandBadge.svelte";
  import SovereignMnemonicCard from "@mobile/vault/SovereignMnemonicCard.svelte";
  import MobileR6CapabilitiesSheet from "@mobile/overview/MobileR6CapabilitiesSheet.svelte";
  import { vaultStore, getScopedQuickAccounts } from "@shared/stores/vaultStore.svelte";
  import { formatMaskedValue } from "@shared/vault/masking";
  import { mobileAssetsStore } from "@mobile/stores/mobileAssetsStore.svelte";
  import {
    mobileState,
    closeTopSheet,
    setActiveProfile,
    setMobileTheme,
    toggleMobileSound,
    setSystemVpnSimulated,
    requestMobileLock,
    showMobileToast,
    openSheet,
  } from "@mobile/stores/mobileState.svelte";
  import { setFlagSecure, triggerHaptic } from "@mobile/native/androidBridge";

  let searchQuery = $state("");
  let settingsSessionToken = $state<number | null>(null);
  let sovereignCardRef = $state<ReturnType<typeof SovereignMnemonicCard> | null>(null);

  const topSheet = $derived(mobileState.sheetStack.at(-1) ?? null);
  const stagingCount = $derived(mobileAssetsStore.stagingItems.length);

  const searchHits = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return vaultStore.quickAccounts.slice(0, 6);
    return vaultStore.quickAccounts
      .filter(
        (a) =>
          a.display_name.toLowerCase().includes(q) ||
          a.domain.toLowerCase().includes(q) ||
          (a.login_identifier || "").toLowerCase().includes(q),
      )
      .slice(0, 10);
  });

  function toggleFlagSecure(): void {
    mobileState.flagSecureEnabled = !mobileState.flagSecureEnabled;
    setFlagSecure(mobileState.flagSecureEnabled);
    triggerHaptic("tick");
  }

  function toggleSystemVpn(): void {
    setSystemVpnSimulated(!mobileState.systemVpnActive);
    showMobileToast(
      mobileState.systemVpnActive
        ? "已开启系统 VPN 代理隔离演练"
        : "已关闭系统 VPN 代理隔离演练",
      mobileState.systemVpnActive ? "warn" : "default",
      2200,
    );
  }

  function startColdStartDrill(): void {
    closeTopSheet();
    mobileState.coldStartActive = true;
    triggerHaptic("tick");
  }
</script>

<!-- 1. 档案作用域切换 + 快捷入口 Sheet -->
<DetentSheet
  open={topSheet === "profile_selector"}
  title="档案作用域与金库控制"
  subtitle="顶部唯一档案开关，切换后全站数据即时收窄"
  initialDetent={65}
  onClose={() => closeTopSheet()}
  testId="profile-selector-sheet"
>
  <div class="space-y-3 pb-4">
    <div class="space-y-2">
      <button
        type="button"
        class="w-full touch-target justify-between px-4 rounded-2xl border text-[14px] font-semibold m3-press"
        style="
          background-color: {!mobileState.activeProfileId ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
          border-color: {!mobileState.activeProfileId ? 'var(--accent)' : 'var(--hairline)'};
          color: {!mobileState.activeProfileId ? 'var(--accent)' : 'var(--ink)'};
        "
        onclick={() => {
          setActiveProfile(null);
          closeTopSheet();
        }}
        data-select-profile="all"
      >
        <span>全部档案</span>
        <span class="text-[12px] mono">{getScopedQuickAccounts("all").length} 账号</span>
      </button>

      {#each vaultStore.profiles as prof (prof.id)}
        {@const count = getScopedQuickAccounts(prof.id).length}
        <button
          type="button"
          class="w-full touch-target justify-between px-4 rounded-2xl border text-[14px] font-semibold m3-press"
          style="
            background-color: {mobileState.activeProfileId === prof.id ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
            border-color: {mobileState.activeProfileId === prof.id ? 'var(--accent)' : 'var(--hairline)'};
            color: {mobileState.activeProfileId === prof.id ? 'var(--accent)' : 'var(--ink)'};
          "
          onclick={() => {
            setActiveProfile(prof.id);
            closeTopSheet();
          }}
          data-select-profile={prof.id}
        >
          <span>{prof.name}</span>
          <span class="text-[12px] mono">{count} 账号</span>
        </button>
      {/each}
    </div>

    {#if stagingCount > 0}
      <button
        type="button"
        class="w-full touch-target justify-between px-4 rounded-2xl border text-[13.5px] font-semibold m3-press"
        style="background-color: var(--accent-soft); border-color: var(--accent); color: var(--accent);"
        onclick={() => {
          closeTopSheet();
          openSheet("staging_diff");
        }}
        data-profile-open-staging
      >
        <span>待审变更 ({stagingCount})</span>
        <span class="text-[12px]">单列核准 ›</span>
      </button>
    {/if}

    <div class="grid grid-cols-2 gap-2 pt-2 border-t" style="border-color: var(--hairline);">
      <button
        type="button"
        class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink);"
        onclick={() => {
          closeTopSheet();
          openSheet("search");
        }}
        data-profile-open-search
      >
        全库秒搜
      </button>
      <button
        type="button"
        class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--accent);"
        onclick={() => {
          closeTopSheet();
          openSheet("settings");
        }}
        data-profile-open-settings
      >
        安全与外观设置
      </button>
    </div>
  </div>
</DetentSheet>

<!-- 2. 秒搜 Sheet -->
<DetentSheet
  open={topSheet === "search"}
  title="全库秒搜"
  subtitle="支持平台名、域名与脱敏账号检索"
  initialDetent={65}
  onClose={() => closeTopSheet()}
  testId="search-sheet"
>
  <div class="space-y-3 pb-4">
    <input
      type="search"
      bind:value={searchQuery}
      placeholder="输入平台名或域名"
      class="w-full h-12 rounded-2xl border px-4 text-[14px]"
      style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--ink);"
      data-search-input
    />
    <div class="space-y-2">
      {#if searchHits.length === 0}
        <div
          class="rounded-2xl border p-5 text-center space-y-3"
          style="background-color: var(--surface-elevated); border-color: var(--hairline);"
          data-search-empty-state
        >
          <div class="text-[13.5px] font-semibold">未找到匹配「{searchQuery}」的账号</div>
          <p class="text-[12px]" style="color: var(--ink-muted);">可尝试更换平台名/域名，或直接 3 步速录新账号。</p>
          <button
            type="button"
            class="touch-target px-5 rounded-2xl text-[13px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink);"
            onclick={() => {
              closeTopSheet();
              openSheet("quick_add");
            }}
            data-search-empty-quickadd
          >
            去 3 步速录新建
          </button>
        </div>
      {/if}
      {#each searchHits as acc (acc.id)}
        <button
          type="button"
          class="w-full rounded-2xl border px-3 py-2 min-h-[52px] flex items-center gap-3 text-left m3-press"
          style="background-color: var(--surface-elevated); border-color: var(--hairline);"
          onclick={() => {
            mobileState.selectedAccountId = acc.id;
            openSheet("account_detail");
          }}
        >
          <MobileBrandBadge platformId={acc.platform_id} size="sm" />
          <div class="min-w-0 flex-1">
            <div class="text-[13.5px] font-semibold truncate">{acc.display_name}</div>
            <div class="text-[12px] mono truncate" style="color: var(--ink-muted);">
              {formatMaskedValue(acc.login_identifier || acc.domain, "email", mobileState.maskMode)}
            </div>
          </div>
        </button>
      {/each}
    </div>
  </div>
</DetentSheet>

<!-- 3. 设置与安全控制 Sheet -->
<DetentSheet
  open={topSheet === "settings"}
  title="移动安全与外观设置"
  subtitle="主权备份 · 护盾开关 · 双主题与锁屏"
  initialDetent={92}
  onClose={() => {
    sovereignCardRef?.wipeRevealedMnemonic(true);
    closeTopSheet();
  }}
  onSessionChange={(token) => {
    settingsSessionToken = token;
  }}
  testId="settings-sheet"
>
  <div class="space-y-4 pb-6">
    <!-- 安全与主权备份（与 PC 端设置→备份与同步心智对齐） -->
    <div class="space-y-2">
      <div class="text-[12px] font-semibold uppercase tracking-wider" style="color: var(--ink-muted);">安全与主权备份</div>
      <SovereignMnemonicCard
        bind:this={sovereignCardRef}
        sheetId="sheet:settings-sheet"
        sheetOpen={topSheet === "settings"}
        sessionToken={settingsSessionToken}
      />
    </div>

    <!-- 双主题切换 -->
    <div class="space-y-2">
      <div class="text-[12px] font-semibold uppercase tracking-wider" style="color: var(--ink-muted);">主题外观</div>
      <div class="grid grid-cols-2 gap-2">
        <button
          type="button"
          class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
          style="
            background-color: {mobileState.theme === 'dark' ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
            border-color: {mobileState.theme === 'dark' ? 'var(--accent)' : 'var(--hairline)'};
            color: {mobileState.theme === 'dark' ? 'var(--accent)' : 'var(--ink)'};
          "
          onclick={() => setMobileTheme("dark")}
          data-theme-btn="dark"
        >
          OLED 暖炭深邃
        </button>
        <button
          type="button"
          class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
          style="
            background-color: {mobileState.theme === 'light' ? 'var(--accent-soft)' : 'var(--surface-elevated)'};
            border-color: {mobileState.theme === 'light' ? 'var(--accent)' : 'var(--hairline)'};
            color: {mobileState.theme === 'light' ? 'var(--accent)' : 'var(--ink)'};
          "
          onclick={() => setMobileTheme("light")}
          data-theme-btn="light"
        >
          绒面暖宣纸
        </button>
      </div>
    </div>

    <!-- 原生安全开关 -->
    <div class="space-y-2">
      <div class="text-[12px] font-semibold uppercase tracking-wider" style="color: var(--ink-muted);">Android 16 安全护盾</div>
      <button
        type="button"
        class="w-full rounded-2xl border px-4 py-3 min-h-[56px] flex items-center justify-between text-left"
        style="background-color: var(--surface-elevated); border-color: var(--hairline);"
        onclick={toggleFlagSecure}
        data-toggle-flag-secure
      >
        <div>
          <div class="text-[13.5px] font-semibold">防截屏 / 防录屏 (FLAG_SECURE)</div>
          <div class="text-[12px]" style="color: var(--ink-muted);">真机原生生效 · 本地预览可切换</div>
        </div>
        <span class="text-[12px] font-semibold" style="color: {mobileState.flagSecureEnabled ? 'var(--ok)' : 'var(--ink-muted)'};">
          {mobileState.flagSecureEnabled ? "已开启" : "已关闭"}
        </span>
      </button>

      <button
        type="button"
        class="w-full rounded-2xl border px-4 py-3 min-h-[56px] flex items-center justify-between text-left"
        style="background-color: var(--surface-elevated); border-color: {mobileState.systemVpnActive ? 'var(--warn)' : 'var(--hairline)'};"
        onclick={toggleSystemVpn}
        data-toggle-system-vpn
      >
        <div>
          <div class="text-[13.5px] font-semibold">系统 VPN 代理隔离演练</div>
          <div class="text-[12px]" style="color: var(--ink-muted);">开启后收件页将触发全局 VPN 接管警示</div>
        </div>
        <span class="text-[12px] font-semibold" style="color: {mobileState.systemVpnActive ? 'var(--warn)' : 'var(--ink-muted)'};">
          {mobileState.systemVpnActive ? "活跃" : "未开启"}
        </span>
      </button>

      <button
        type="button"
        class="w-full rounded-2xl border px-4 py-3 min-h-[56px] flex items-center justify-between text-left"
        style="background-color: var(--surface-elevated); border-color: var(--hairline);"
        onclick={toggleMobileSound}
        data-toggle-physics-sound
      >
        <div>
          <div class="text-[13.5px] font-semibold">机械触觉声学反馈 (Sound)</div>
          <div class="text-[12px]" style="color: var(--ink-muted);">默认静音 · 开启后与触觉同步轻响</div>
        </div>
        <span class="text-[12px] font-semibold" style="color: {mobileState.soundEnabled ? 'var(--accent)' : 'var(--ink-muted)'};">
          {mobileState.soundEnabled ? "已开启" : "已静音"}
        </span>
      </button>

      <button
        type="button"
        class="w-full rounded-2xl border px-4 py-3 min-h-[56px] flex items-center justify-between text-left"
        style="background-color: var(--surface-elevated); border-color: var(--hairline);"
        onclick={startColdStartDrill}
        data-open-coldstart-btn
      >
        <div>
          <div class="text-[13.5px] font-semibold">冷启 24 词主权封缄向导</div>
          <div class="text-[12px]" style="color: var(--ink-muted);">30 秒 3 步冷启 + Step 1.5 三词抽查演练</div>
        </div>
        <span class="text-[12px] font-semibold" style="color: var(--accent);">启动</span>
      </button>
    </div>

    <!-- 一键锁屏 -->
    <div class="space-y-2 pt-2 border-t" style="border-color: var(--hairline);">
      <button
        type="button"
        class="touch-target w-full rounded-2xl border text-[14px] font-semibold m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--accent);"
        onclick={() => requestMobileLock()}
        data-settings-lock-btn
      >
        立即锁定金库（清空内存与剪贴板）
      </button>

      <DetentSlideConfirm
        label="右滑演示高危操作物理摩擦确认"
        confirmedLabel="已通过机械滑轨确认"
        onConfirm={() => showMobileToast("已通过机械滑轨高危确认", "warn")}
      />
    </div>
  </div>
</DetentSheet>

<!-- 4. 扫码 Sheet -->
<DetentSheet
  open={topSheet === "qr_scanner"}
  title="扫 2FA / Wi-Fi 二维码"
  subtitle="真机调用系统相机（当前为离线预览模式）"
  initialDetent={38}
  onClose={() => closeTopSheet()}
  testId="qr-scanner-sheet"
>
  <div class="space-y-3 py-2 text-center">
    <p class="text-[13px]" style="color: var(--ink-secondary);">
      当前预览无法打开真机相机，可一键演练识别 2FA 二维码并跳转速录。
    </p>
    <button
      type="button"
      class="touch-target w-full rounded-2xl font-semibold text-[13.5px] m3-press"
      style="background-color: var(--accent); color: var(--accent-ink);"
      onclick={() => {
        closeTopSheet();
        openSheet("quick_add");
        showMobileToast("已识别 2FA 二维码，进入速录", "success");
      }}
    >
      演练识别并进入速录
    </button>
  </div>
</DetentSheet>

<!-- 5. R6 安全工具与密钥护盾（经档案资产抽屉轻量入口唤起，不新增主 Tab） -->
<MobileR6CapabilitiesSheet />
