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
    setPendingQrScan,
  } from "@mobile/stores/mobileState.svelte";
  import {
    KOTLIN_PLUGIN_METHODS,
    isTauriAndroidRuntime,
    setFlagSecure,
    triggerHaptic,
  } from "@mobile/native/androidBridge";
  import { resolvePlatformByDomainOrName } from "@shared/registry/platformRegistry";
  import type { PendingQrScanResult } from "@mobile/stores/mobileState.svelte";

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

  // ---- RD02 Wave 3 扫码解析（纯离线本地，零外网；原始 secret / Wi-Fi 密码解析后立即丢弃） ----
  let qrManualPayload = $state("");
  let qrScanBusy = $state(false);
  let qrScanError = $state("");

  const DRILL_TOTP =
    "otpauth://totp/GitHub:ops@us-core.io?secret=JBSWY3DPEHPK3PXP&issuer=GitHub";
  const DRILL_WIFI = "WIFI:T:WPA;S:AnchorOffice;P:demo-wifi-pass;;";

  function safeDecode(value: string): string {
    try {
      return decodeURIComponent(value);
    } catch {
      return value;
    }
  }

  function parseWifiFields(body: string): Map<string, string> {
    const segments: string[] = [];
    let current = "";
    for (let i = 0; i < body.length; i += 1) {
      const ch = body[i] ?? "";
      if (ch === "\\" && i + 1 < body.length) {
        current += body[i + 1] ?? "";
        i += 1;
      } else if (ch === ";") {
        segments.push(current);
        current = "";
      } else {
        current += ch;
      }
    }
    if (current) segments.push(current);
    const fields = new Map<string, string>();
    for (const seg of segments) {
      const sep = seg.indexOf(":");
      if (sep <= 0) continue;
      fields.set(seg.slice(0, sep).trim().toUpperCase(), seg.slice(sep + 1));
    }
    return fields;
  }

  function parseQrPayload(raw: string): PendingQrScanResult | null {
    const text = raw.trim();
    if (!text) return null;

    if (/^otpauth:\/\/totp\//i.test(text)) {
      let label = "";
      let issuerParam = "";
      let hasSecret = false;
      try {
        const url = new URL(text);
        label = safeDecode(url.pathname.replace(/^\/totp\//i, ""));
        issuerParam = url.searchParams.get("issuer") ?? "";
        hasSecret = Boolean(url.searchParams.get("secret"));
      } catch {
        return null;
      }
      const colonIdx = label.indexOf(":");
      const issuerFromLabel = colonIdx > 0 ? label.slice(0, colonIdx).trim() : "";
      const accountFromLabel =
        colonIdx >= 0 ? label.slice(colonIdx + 1).trim() : label.trim();
      const issuer = issuerParam || issuerFromLabel || "2FA";
      const accountLabel = accountFromLabel || issuer;
      const hit =
        resolvePlatformByDomainOrName(issuer) ??
        resolvePlatformByDomainOrName(accountLabel);
      return {
        kind: "totp",
        issuer,
        accountLabel,
        platformId: hit?.id,
        hasSecret,
        scannedAtMs: Date.now(),
      };
    }

    if (/^WIFI:/i.test(text)) {
      const fields = parseWifiFields(text.slice(5));
      const ssid = fields.get("S") ?? "";
      const security = fields.get("T") ?? "WPA";
      const hasSecret = Boolean(fields.get("P"));
      // P 字段原始密码仅在此判定存在性，随后丢弃，绝不写入全局状态
      return {
        kind: "wifi",
        issuer: ssid || "Wi-Fi",
        accountLabel: ssid,
        wifiSsid: ssid || undefined,
        wifiSecurity: security || undefined,
        hasSecret,
        scannedAtMs: Date.now(),
      };
    }

    return null;
  }

  function mapNativeParsedQr(parsed: unknown): PendingQrScanResult | null {
    if (!parsed || typeof parsed !== "object") return null;
    const rec = parsed as Record<string, unknown>;
    const kind = String(rec.kind ?? "").toLowerCase();
    if (kind === "otpauth" || kind === "totp") {
      // 严禁把 HOTP 误标为 TOTP（AnchorAndroidPlugin.kt 返回 type = "totp" | "hotp"）
      const otpType = String(rec.type ?? "totp").toLowerCase();
      if (otpType !== "totp") return null;
      const issuer = String(rec.issuer ?? "").trim();
      const accountLabel = String(rec.account ?? rec.label ?? "").trim();
      const matched = resolvePlatformByDomainOrName(issuer || accountLabel);
      const rawSecret = typeof rec.secret === "string" ? rec.secret.trim() : "";
      return {
        kind: "totp",
        issuer: issuer || matched?.display_name || "2FA",
        accountLabel,
        platformId: matched?.id,
        hasSecret: Boolean(rec.hasSecret ?? rec.secretPresent ?? rawSecret.length > 0),
        scannedAtMs: Date.now(),
      };
    }
    if (kind === "wifi") {
      const ssid = String(rec.ssid ?? "").trim();
      if (!ssid) return null;
      const security = String(rec.security ?? rec.authType ?? "WPA").trim() || "WPA";
      // 对齐 Kotlin parseWifi 返回的可选 password 字段，仅取存在性布尔值，绝不将明文写入全局状态
      const rawPwd = typeof rec.password === "string" ? rec.password : "";
      return {
        kind: "wifi",
        issuer: ssid,
        accountLabel: security,
        wifiSsid: ssid,
        wifiSecurity: security,
        hasSecret: Boolean(rec.hasPassword ?? rec.hasSecret ?? rawPwd.length > 0),
        scannedAtMs: Date.now(),
      };
    }
    return null;
  }

  function finishQrAccept(scan: PendingQrScanResult): boolean {
    qrScanError = "";
    qrManualPayload = "";
    closeTopSheet();
    setPendingQrScan(scan);
    openSheet("quick_add");
    triggerHaptic("click");
    showMobileToast(
      scan.kind === "totp" ? "已识别 2FA 令牌，进入速录回填" : "已识别 Wi-Fi 摘要，进入晶片确认",
      "success",
    );
    return true;
  }

  async function acceptQrRaw(raw: string): Promise<boolean> {
    const trimmed = raw.trim();
    if (!trimmed) {
      qrScanError = "请先粘贴 otpauth://totp/ 或 WIFI: 二维码内容";
      triggerHaptic("error");
      return false;
    }
    if (/^otpauth:\/\/hotp\//i.test(trimmed)) {
      qrScanError = "暂不支持 HOTP 二维码，目前仅支持 TOTP (otpauth://totp/) 与 WIFI: 码";
      triggerHaptic("error");
      showMobileToast("暂不支持 HOTP 二维码", "warn", 2200);
      return false;
    }
    qrScanBusy = true;
    qrScanError = "";
    try {
      let scan: PendingQrScanResult | null = null;
      // 对齐 Kotlin AnchorAndroidCommandRouter.openQrScanner(rawPayload) 契约：真机传 rawPayload 走原生解析
      if (isTauriAndroidRuntime()) {
        const { invoke } = await import("@tauri-apps/api/core");
        const nativeRes = await invoke<unknown>(KOTLIN_PLUGIN_METHODS.CAMERAX_SCAN, {
          rawPayload: trimmed,
        });
        scan = mapNativeParsedQr(nativeRes) ?? parseQrPayload(trimmed);
      } else {
        scan = parseQrPayload(trimmed);
      }
      if (!scan) {
        qrScanError = "未识别该码内容，仅支持 otpauth:// 2FA 与 WIFI: 码";
        triggerHaptic("error");
        showMobileToast("未识别的二维码内容", "warn", 2200);
        return false;
      }
      return finishQrAccept(scan);
    } catch {
      const fallback = parseQrPayload(trimmed);
      if (fallback) return finishQrAccept(fallback);
      qrScanError = "原生二维码解析失败，请核对 otpauth:// 或 WIFI: 格式";
      triggerHaptic("error");
      showMobileToast("二维码解析失败", "warn", 2200);
      return false;
    } finally {
      qrScanBusy = false;
    }
  }

  async function invokeNativeScan(): Promise<void> {
    if (qrManualPayload.trim()) {
      await acceptQrRaw(qrManualPayload);
      return;
    }
    // 对齐后端契约：openQrScanner 需传入 rawPayload，严禁无参盲调；CameraX 实景取景器待主壳挂载后接入
    qrScanError = isTauriAndroidRuntime()
      ? "原生解析器需传入扫码内容：请粘贴 otpauth:// 或 WIFI: 载荷后再点解析（实景相机取景待主壳接入）"
      : "当前为离线预览，无法打开真机相机；请粘贴码内容或点下方演练";
    triggerHaptic("error");
    showMobileToast("请粘贴二维码内容或点演练", "warn", 2200);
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

<!-- 4. 扫码 Sheet（RD02 Wave 3 降级：关 Sheet 后经 pendingQrScan 交接晶片，零透底变形） -->
<DetentSheet
  open={topSheet === "qr_scanner"}
  title="扫 2FA / Wi-Fi 二维码"
  subtitle="离线解析 TOTP / Wi-Fi 载荷 · 实景相机取景待主壳接入"
  initialDetent={65}
  onClose={() => {
    qrManualPayload = "";
    qrScanError = "";
    closeTopSheet();
  }}
  testId="qr-scanner-sheet"
>
  <div class="space-y-3 py-2">
    <p class="text-[13px]" style="color: var(--ink-secondary);">
      粘贴 otpauth://totp/ 或 WIFI: 载荷即可通过原生/本地解析器生成结果晶片（实景 CameraX 取景待主壳接入）；识别后先关闭本页再进入速录确认，密钥不入全局状态。
    </p>
    <button
      type="button"
      class="touch-target w-full rounded-2xl font-semibold text-[13.5px] m3-press"
      style="background-color: var(--accent); color: var(--accent-ink);"
      onclick={() => void invokeNativeScan()}
      disabled={qrScanBusy}
      data-qr-native-scan
    >
      {qrScanBusy ? "正在调用原生解析…" : "调用原生解析器（需先粘贴载荷）"}
    </button>

    <input
      type="text"
      bind:value={qrManualPayload}
      placeholder="粘贴 otpauth:// 或 WIFI: 码内容"
      class="w-full h-12 rounded-2xl border px-4 text-[13px] mono"
      style="background-color: var(--surface-elevated); border-color: var(--hairline-strong); color: var(--ink);"
      data-qr-manual-input
    />
    <button
      type="button"
      class="touch-target w-full rounded-2xl border font-semibold text-[13.5px] m3-press"
      style="background-color: var(--surface-elevated); border-color: var(--accent); color: var(--accent);"
      onclick={() => void acceptQrRaw(qrManualPayload)}
      data-qr-manual-parse
    >
      解析并进入速录回填
    </button>

    <div class="grid grid-cols-2 gap-2">
      <button
        type="button"
        class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink);"
        onclick={() => void acceptQrRaw(DRILL_TOTP)}
        data-qr-drill-totp
      >
        演练 2FA 码
      </button>
      <button
        type="button"
        class="touch-target rounded-2xl border text-[13px] font-semibold m3-press"
        style="background-color: var(--surface-elevated); border-color: var(--hairline); color: var(--ink);"
        onclick={() => void acceptQrRaw(DRILL_WIFI)}
        data-qr-drill-wifi
      >
        演练 Wi-Fi 码
      </button>
    </div>

    {#if qrScanError}
      <p class="text-[12.5px]" style="color: var(--err);" role="status" data-qr-scan-error>
        {qrScanError}
      </p>
    {/if}
  </div>
</DetentSheet>

<!-- 5. R6 安全工具与密钥护盾（经档案资产抽屉轻量入口唤起，不新增主 Tab） -->
<MobileR6CapabilitiesSheet />
