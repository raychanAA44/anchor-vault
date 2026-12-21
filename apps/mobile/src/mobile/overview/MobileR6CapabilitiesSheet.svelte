<script lang="ts">
  import { onDestroy } from "svelte";
  import DetentSheet from "@mobile/primitives/DetentSheet.svelte";
  import DetentSlideConfirm from "@mobile/primitives/DetentSlideConfirm.svelte";
  import { appState } from "@shared/stores/appState.svelte";
  import { vaultStore } from "@shared/stores/vaultStore.svelte";
  import type {
    PasskeyDto,
    ShamirRecoverResponse,
    ShamirShareDto,
    TravelActivateResponse,
  } from "@shared/generated/ipcTypes";
  import {
    mobileState,
    showMobileToast,
  } from "@mobile/stores/mobileState.svelte";
  import { isTauriAndroidRuntime, triggerHaptic } from "@mobile/native/androidBridge";
  import {
    decodeSdJwtMobile,
    extractMobileR6Error,
    isValidBackupAnchor,
    isValidShamirParams,
    listMobilePasskeys,
    passkeyAlgLabel,
    shamirRecoverMobile,
    shamirSplitMobile,
    travelActivateMobile,
    type MobileSdJwtResult,
  } from "@mobile/native/mobileR6Bridge";

  type R6SectionId = "passkey" | "shamir" | "travel" | "sdjwt";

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

  // 行程模式
  let anchorHash = $state("");
  let travelResult = $state<TravelActivateResponse | null>(null);
  let travelHint = $state("");

  // 凭证披露查看（只读 SD-JWT）
  let sdToken = $state("");
  let sdResult = $state<MobileSdJwtResult | null>(null);

  const shamirValid = $derived(isValidShamirParams(threshold, totalShares));
  const anchorValid = $derived(isValidBackupAnchor(anchorHash));
  const travelGroups = $derived(vaultStore.groups);

  function clearSensitive(): void {
    passkeys = [];
    passkeyHint = "展开后点「刷新读取」从原生内核同步摘要";
    passkeyLoaded = false;
    secretB64 = "";
    splitShares = [];
    splitHint = "";
    recoverText = "";
    recoverResult = null;
    recoverHint = "";
    anchorHash = "";
    travelResult = null;
    travelHint = "";
    sdToken = "";
    sdResult = null;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
  }

  // 离开即清零三路：关闭、锁屏、销毁（敏感输出均条件挂载）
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

  function clampShamir(): void {
    if (threshold < 2) threshold = 2;
    if (threshold > 16) threshold = 16;
    if (totalShares < threshold) totalShares = threshold;
    if (totalShares > 16) totalShares = 16;
  }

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

  async function doSplit(): Promise<void> {
    if (busy) return;
    clampShamir();
    if (!secretB64.trim()) {
      errMsg = "请先填写待分片秘密";
      return;
    }
    if (!shamirValid) {
      errMsg = "门限须满足 2 ≤ 门限 ≤ 总份数 ≤ 16";
      return;
    }
    busy = true;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
    splitHint = "";
    splitShares = [];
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
        okMsg = `已生成 ${res.shares.length} 份纸卡分片`;
      } else {
        warnMsg = res.hint;
      }
    } catch (raw) {
      errMsg = extractMobileR6Error(raw, "纸卡分片生成失败");
    } finally {
      busy = false;
    }
  }

  async function doRecover(): Promise<void> {
    if (busy || fullShield) return;
    const lines = recoverText.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    if (lines.length === 0) {
      errMsg = "请逐行粘贴集齐的纸卡分片";
      return;
    }
    busy = true;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
    recoverHint = "";
    recoverResult = null;
    try {
      const res = await shamirRecoverMobile(lines);
      recoverHint = res.hint;
      recoverResult = res.result;
      if (res.mode === "native" && res.result) {
        recoverText = "";
        okMsg = `复原校验通过 · 门限 ${res.result.threshold} · 已集齐 ${res.result.share_count} 份`;
      } else {
        warnMsg = res.hint;
      }
    } catch (raw) {
      errMsg = extractMobileR6Error(raw, "复原失败，请核对集齐份数与分片完整性");
    } finally {
      busy = false;
    }
  }

  async function doTravelActivate(): Promise<void> {
    if (busy || fullShield) return;
    if (!anchorValid) {
      errMsg = "备份锚点哈希须为 64 位十六进制";
      triggerHaptic("error");
      return;
    }
    busy = true;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
    travelHint = "";
    travelResult = null;
    const anchor = anchorHash.trim();
    try {
      const res = await travelActivateMobile(anchor);
      travelHint = res.hint;
      travelResult = res.result;
      if (res.mode === "native" && res.result) {
        anchorHash = "";
        okMsg = `行程模式已激活 · 保留实体 ${res.result.kept_entity_count} · 清除实体 ${res.result.purged_entity_count}`;
      } else {
        warnMsg = res.hint;
        showMobileToast(res.hint, "warn");
      }
    } catch (raw) {
      errMsg = extractMobileR6Error(raw, "行程模式激活失败");
    } finally {
      busy = false;
    }
  }

  async function doDecodeSdJwt(): Promise<void> {
    if (busy) return;
    if (!sdToken.trim()) {
      errMsg = "请先粘贴 SD-JWT 令牌";
      return;
    }
    busy = true;
    errMsg = "";
    okMsg = "";
    warnMsg = "";
    sdResult = null;
    try {
      sdResult = await decodeSdJwtMobile(sdToken.trim());
      sdToken = "";
      if (sdResult.mode === "native") okMsg = sdResult.hint;
      else warnMsg = sdResult.hint;
    } catch (raw) {
      errMsg = extractMobileR6Error(raw, "SD-JWT 本地解析失败，请核对令牌结构");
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

    <!-- 1. 通行密钥（只读概览） -->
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

    <!-- 2. 离线分片（Shamir M-of-N） -->
    <section class="rounded-2xl border overflow-hidden" style="border-color: var(--hairline); background-color: var(--surface-elevated);" data-r6-section="shamir">
      <button
        type="button"
        class="touch-target w-full justify-between gap-2 px-4 text-left"
        style="min-height: 52px;"
        onclick={() => toggleSection("shamir")}
        aria-expanded={openSection === "shamir"}
        data-r6-toggle="shamir"
      >
        <span>
          <span class="block text-[14px] font-semibold">离线分片</span>
          <span class="block text-[12px]" style="color: var(--ink-muted);">Shamir 门限分片与纸卡复原</span>
        </span>
        <span class="text-[14px] font-semibold shrink-0" style="color: var(--accent);">{openSection === "shamir" ? "收起" : "展开"}</span>
      </button>
      {#if openSection === "shamir"}
        <div class="px-4 pb-4 space-y-3">
          <label class="block space-y-1.5" for="r6-shamir-secret">
            <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">待分片秘密（编码文本）</span>
            <textarea
              id="r6-shamir-secret"
              rows="3"
              bind:value={secretB64}
              autocomplete="off"
              spellcheck={false}
              placeholder="粘贴待分片的编码秘密"
              class="w-full rounded-xl border px-3.5 py-3 text-[12.5px] mono"
              style="min-height: 72px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink);"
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
          {#each splitShares as share (share.share_index)}
            <div class="rounded-xl border p-3.5 space-y-2" style="border-color: var(--hairline); background-color: var(--surface);" data-r6-paper-card={share.share_index}>
              <div class="flex items-center justify-between gap-2">
                <span class="text-[12.5px] font-semibold">第 {share.share_index} 份 · 门限 {share.threshold} / {share.total_shares}</span>
                <span class="text-[11px] mono truncate" style="color: var(--ink-muted);">校验 {share.sha256_hex.slice(0, 12)}…</span>
              </div>
              <pre class="text-[11.5px] mono leading-relaxed whitespace-pre-wrap break-all" style="color: var(--ink-secondary);">{share.paper_card}</pre>
            </div>
          {/each}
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
              <textarea
                rows="3"
                readonly
                value={recoverResult.secret_b64}
                aria-label="复原秘密"
                class="w-full rounded-xl border px-3.5 py-3 text-[12.5px] mono"
                style="min-height: 72px; background-color: var(--surface); border-color: var(--accent); color: var(--ink);"
              ></textarea>
            </div>
          {/if}
        </div>
      {/if}
    </section>

    <!-- 3. 行程模式（Travel Mode） -->
    <section class="rounded-2xl border overflow-hidden" style="border-color: var(--hairline); background-color: var(--surface-elevated);" data-r6-section="travel">
      <button
        type="button"
        class="touch-target w-full justify-between gap-2 px-4 text-left"
        style="min-height: 52px;"
        onclick={() => toggleSection("travel")}
        aria-expanded={openSection === "travel"}
        data-r6-toggle="travel"
      >
        <span>
          <span class="block text-[14px] font-semibold">行程模式</span>
          <span class="block text-[12px]" style="color: var(--ink-muted);">仅保留安全组 · 激活即物理清除</span>
        </span>
        <span class="text-[14px] font-semibold shrink-0" style="color: var(--accent);">{openSection === "travel" ? "收起" : "展开"}</span>
      </button>
      {#if openSection === "travel"}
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
              class="rounded-xl border px-3.5 py-3 text-[12px] mono leading-relaxed"
              style="border-color: var(--hairline); background-color: var(--surface); color: var(--ink-secondary);"
              data-r6-travel-result
            >
              保留分组 {travelResult.kept_group_count} · 清除分组 {travelResult.purged_group_count}
              · 保留实体 {travelResult.kept_entity_count} · 清除实体 {travelResult.purged_entity_count}
              · 清除附件 {travelResult.purged_cold_blob_count} · 真空回收 {travelResult.vacuumed ? "已完成" : "未执行"}
            </div>
          {/if}
        </div>
      {/if}
    </section>

    <!-- 4. 凭证披露查看（只读 SD-JWT） -->
    <section class="rounded-2xl border overflow-hidden" style="border-color: var(--hairline); background-color: var(--surface-elevated);" data-r6-section="sdjwt">
      <button
        type="button"
        class="touch-target w-full justify-between gap-2 px-4 text-left"
        style="min-height: 52px;"
        onclick={() => toggleSection("sdjwt")}
        aria-expanded={openSection === "sdjwt"}
        data-r6-toggle="sdjwt"
      >
        <span>
          <span class="block text-[14px] font-semibold">凭证披露查看</span>
          <span class="block text-[12px]" style="color: var(--ink-muted);">只读 SD-JWT · 离线拆段 · 无外联</span>
        </span>
        <span class="text-[14px] font-semibold shrink-0" style="color: var(--accent);">{openSection === "sdjwt" ? "收起" : "展开"}</span>
      </button>
      {#if openSection === "sdjwt"}
        <div class="px-4 pb-4 space-y-3">
          <label class="block space-y-1.5" for="r6-sdjwt-token">
            <span class="text-[12px] font-semibold" style="color: var(--ink-secondary);">SD-JWT 令牌</span>
            <textarea
              id="r6-sdjwt-token"
              rows="4"
              bind:value={sdToken}
              autocomplete="off"
              spellcheck={false}
              placeholder="粘贴 SD-JWT 令牌（仅本地解析）"
              class="w-full rounded-xl border px-3.5 py-3 text-[12px] mono"
              style="min-height: 88px; background-color: var(--surface); border-color: var(--hairline-strong); color: var(--ink);"
              data-r6-sdjwt-token
            ></textarea>
          </label>
          <button
            type="button"
            class="touch-target w-full rounded-xl text-[13px] font-semibold m3-press"
            style="background-color: var(--accent); color: var(--accent-ink); opacity: {busy || !sdToken.trim() ? 0.55 : 1};"
            disabled={busy || !sdToken.trim()}
            onclick={() => void doDecodeSdJwt()}
            data-r6-sdjwt-decode
          >
            离线解析查验
          </button>

          {#if sdResult}
            <div class="space-y-3" data-r6-sdjwt-result data-r6-sdjwt-mode={sdResult.mode}>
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
            </div>
          {/if}
        </div>
      {/if}
    </section>

    <p class="text-[11.5px] leading-relaxed px-1" style="color: var(--ink-muted);">
      关闭面板、锁屏或离开页面将立即清空全部输入与解析结果。
    </p>
  </div>
</DetentSheet>
