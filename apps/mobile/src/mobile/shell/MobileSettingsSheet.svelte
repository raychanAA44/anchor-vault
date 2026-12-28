<script lang="ts">
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import InsetGroupedList from "@mobile/primitives/InsetGroupedList.svelte";
  import TactileSwitch from "@mobile/primitives/TactileSwitch.svelte";
  import SovereignMnemonicCard from "@mobile/vault/SovereignMnemonicCard.svelte";
  import {
    mobileState,
    closeTopSheet,
    setMobileTheme,
    toggleMobileSound,
    setSystemVpnSimulated,
    requestMobileLock,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import {
    setFlagSecure,
    triggerHaptic,
  } from "@mobile/native/androidBridge";

  let settingsSessionToken = $state<number | null>(null);
  let sovereignCardRef = $state<ReturnType<typeof SovereignMnemonicCard> | null>(null);

  const topSheet = $derived(mobileState.sheetStack.at(-1) ?? null);

  function onFlagSecureChange(next: boolean): void {
    mobileState.flagSecureEnabled = next;
    setFlagSecure(next);
    triggerHaptic("tick");
  }

  function onSystemVpnChange(next: boolean): void {
    setSystemVpnSimulated(next);
    showMobileToast(
      next ? "已开启系统 VPN 代理隔离演练" : "已关闭系统 VPN 代理隔离演练",
      next ? "warn" : "default",
      2200,
    );
  }

  function startColdStartDrill(): void {
    closeTopSheet();
    mobileState.coldStartActive = true;
    triggerHaptic("tick");
  }
</script>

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
          曜石夜幕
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

    <!-- 原生安全开关（标准 role="switch" + >= 56px 整行热区） -->
    <InsetGroupedList title="Android 16 安全护盾" testId="settings-security-switches">
      <div class="px-3" data-toggle-flag-secure>
        <TactileSwitch
          checked={mobileState.flagSecureEnabled}
          label="防截屏 / 防录屏 (FLAG_SECURE)"
          description="真机原生生效 · 本地预览可切换"
          onChange={onFlagSecureChange}
          testId="toggle-flag-secure"
        />
      </div>
      <div class="px-3" data-toggle-system-vpn>
        <TactileSwitch
          checked={mobileState.systemVpnActive}
          label="系统 VPN 代理隔离演练"
          description="开启后收件页将触发全局 VPN 接管警示"
          onChange={onSystemVpnChange}
          testId="toggle-system-vpn"
        />
      </div>
      <div class="px-3" data-toggle-physics-sound>
        <TactileSwitch
          checked={mobileState.soundEnabled}
          label="机械触觉声学反馈 (Sound)"
          description="默认静音 · 开启后与触觉同步轻响"
          onChange={() => toggleMobileSound()}
          testId="toggle-physics-sound"
        />
      </div>
    </InsetGroupedList>

    <!-- 冷启向导 -->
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
