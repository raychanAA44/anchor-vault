<!-- Anchor Vault R5-2 · 全局悬浮快取条（560x420 透明无框置顶小窗） -->
<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { emit, listen, type UnlistenFn } from "@tauri-apps/api/event";
  import {
    appState,
    setTheme,
    type Lang,
    type Theme,
  } from "../../stores/appState.svelte";
  import {
    toRustV6MaskingMode,
    unlockWithBiometricV6,
    v6SetMaskingMode,
  } from "../../ipc/v6Bridge";
  import {
    autoTypeQuickAccessItem,
    copyQuickAccessItem,
    extractR5QuickErrorMessage,
    getQuickAccessState,
    getQuickAccessTotpPreview,
    hasTauriBridgeRuntime,
    hideQuickAccess,
    searchQuickAccess,
    type QuickAccessAutoTypeMode,
    type QuickAccessCopyKind,
    type QuickAccessItemDto,
    type QuickAccessStateDto,
    type QuickAccessTotpPreviewDto,
  } from "../../ipc/r5QuickBridge";
  import CountdownNumber from "../../shared-ux/shared-ui/primitives/CountdownNumber.svelte";
  import { localizeBackendMessage } from "../../ipc/r6Bridge";
  import { isImeComposing } from "../../attachments/uxGuards";

  let qaState = $state<QuickAccessStateDto | null>(null);
  let query = $state("");
  let items = $state<QuickAccessItemDto[]>([]);
  let selectedIndex = $state(0);
  let passphrase = $state("");
  let unlockBusy = $state(false);
  let copyBusy = $state(false);
  let autoTypeBusy = $state(false);
  let loading = $state(true);
  let errorText = $state("");
  let feedbackText = $state("");
  let totpPreview = $state<QuickAccessTotpPreviewDto | null>(null);
  let totpRemaining = $state(0);

  let searchInputEl = $state<HTMLInputElement | null>(null);
  let passphraseInputEl = $state<HTMLInputElement | null>(null);

  let debounceTimer: ReturnType<typeof setTimeout> | null = null;
  let hideTimer: ReturnType<typeof setTimeout> | null = null;
  let totpTimer: ReturnType<typeof setInterval> | null = null;
  let totpFetching = false;
  let totpFetchSeq = 0;

  const unlisteners: UnlistenFn[] = [];

  const zh = $derived(appState.lang === "zh");
  const status = $derived(qaState?.status ?? "locked");
  const isFullMask = $derived(status === "full_mask");
  const selectedItem = $derived(items[selectedIndex] ?? null);

  // 能力单一真源：后端状态告知当前平台是否支持 Win32 自动键入，叠加上层 Tauri 运行时判断。
  const autoTypeAvailable = $derived(
    qaState?.auto_type_available === true && hasTauriBridgeRuntime(),
  );

  // 选中项始终滚入可视区，避免 8 条上限在小窗内被裁切。
  $effect(() => {
    void selectedIndex;
    void items.length;
    if (typeof document === "undefined") return;
    void tick().then(() => {
      document.querySelector(".qa-row.selected")?.scrollIntoView({ block: "nearest" });
    });
  });

  function clearTransientTimers(): void {
    if (debounceTimer) {
      clearTimeout(debounceTimer);
      debounceTimer = null;
    }
    if (hideTimer) {
      clearTimeout(hideTimer);
      hideTimer = null;
    }
    if (totpTimer) {
      clearInterval(totpTimer);
      totpTimer = null;
    }
  }

  function wipeOnLock(): void {
    clearTransientTimers();
    query = "";
    items = [];
    selectedIndex = 0;
    passphrase = "";
    totpPreview = null;
    totpRemaining = 0;
    totpFetching = false;
    totpFetchSeq += 1;
    feedbackText = "";
    errorText = "";
  }

  async function focusActiveInput(): Promise<void> {
    await tick();
    if (status === "locked") {
      passphraseInputEl?.focus();
    } else {
      searchInputEl?.focus();
    }
  }

  async function refreshTotpForSelected(item: QuickAccessItemDto | null): Promise<void> {
    const seq = ++totpFetchSeq;
    if (!item || !item.has_totp || status === "locked") {
      totpPreview = null;
      totpRemaining = 0;
      totpFetching = false;
      return;
    }
    totpFetching = true;
    try {
      const preview = await getQuickAccessTotpPreview(item.entity_id);
      if (seq !== totpFetchSeq) return;
      if (selectedItem?.entity_id === item.entity_id) {
        totpPreview = preview;
        totpRemaining = Math.max(0, preview.remaining_secs);
      }
    } catch {
      if (seq === totpFetchSeq && selectedItem?.entity_id === item.entity_id) {
        totpPreview = null;
        totpRemaining = 0;
      }
    } finally {
      if (seq === totpFetchSeq) totpFetching = false;
    }
  }

  async function refreshAll(preserveQuery = true): Promise<void> {
    loading = true;
    errorText = "";
    try {
      const st = await getQuickAccessState();
      qaState = st;
      if (st.status === "locked") {
        wipeOnLock();
      } else if (st.status === "ready" || st.status === "full_mask" || st.status === "empty") {
        const q = preserveQuery ? query : "";
        const res = await searchQuickAccess(q, 8);
        items = res;
        selectedIndex = res.length > 0 ? Math.min(selectedIndex, res.length - 1) : 0;
        await refreshTotpForSelected(res[selectedIndex] ?? null);
      }
    } catch (err) {
      errorText = extractR5QuickErrorMessage(
        err,
        zh ? "无法读取快取状态" : "Unable to load Quick Access state",
      );
    } finally {
      loading = false;
      await focusActiveInput();
    }
  }

  function scheduleSearch(nextQuery: string): void {
    query = nextQuery;
    if (debounceTimer) clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => {
      void runSearch(nextQuery);
    }, 60);
  }

  async function runSearch(q: string): Promise<void> {
    if (status === "locked") return;
    errorText = "";
    try {
      const res = await searchQuickAccess(q, 8);
      items = res;
      selectedIndex = 0;
      await refreshTotpForSelected(res[0] ?? null);
    } catch (err) {
      errorText = extractR5QuickErrorMessage(
        err,
        zh ? "检索凭据失败" : "Search failed",
      );
    }
  }

  async function handleBiometricUnlock(): Promise<void> {
    if (unlockBusy || !qaState?.biometric_ready) return;
    unlockBusy = true;
    errorText = "";
    try {
      const res = await unlockWithBiometricV6();
      if (res.unlocked) {
        passphrase = "";
        await refreshAll(false);
      } else {
        errorText = zh ? "生物识别未通过，请改用主口令" : "Biometric check failed, use passphrase";
        await focusActiveInput();
      }
    } catch (err) {
      errorText = extractR5QuickErrorMessage(
        err,
        zh ? "生物识别解锁失败，请使用主口令" : "Biometric unlock failed, use passphrase",
      );
    } finally {
      unlockBusy = false;
    }
  }

  async function handlePassphraseUnlock(ev: SubmitEvent): Promise<void> {
    ev.preventDefault();
    if (unlockBusy || !passphrase.trim()) return;
    unlockBusy = true;
    errorText = "";
    const candidate = passphrase;
    try {
      await invoke("vault_unlock", { request: { passphrase: candidate } });
      passphrase = "";
      await refreshAll(false);
    } catch (err) {
      errorText = extractR5QuickErrorMessage(
        err,
        zh ? "主口令不正确，请重试" : "Incorrect passphrase",
      );
      await tick();
      passphraseInputEl?.select();
    } finally {
      unlockBusy = false;
    }
  }

  async function handleUnmask(): Promise<void> {
    if (unlockBusy) return;
    unlockBusy = true;
    errorText = "";
    try {
      await v6SetMaskingMode(toRustV6MaskingMode("head_tail"));
      await refreshAll(true);
    } catch (err) {
      errorText = extractR5QuickErrorMessage(
        err,
        zh ? "解除防窥失败" : "Failed to unmask",
      );
    } finally {
      unlockBusy = false;
    }
  }

  async function handleAutoType(item: QuickAccessItemDto): Promise<void> {
    if (!autoTypeAvailable || autoTypeBusy || !item.entity_id) return;
    if (isFullMask) {
      errorText = zh ? "公共防窥保护中，请先解除防窥" : "Unmask first to auto-type";
      return;
    }
    autoTypeBusy = true;
    errorText = "";
    feedbackText = "";
    try {
      let mode: QuickAccessAutoTypeMode;
      if (item.username_display && item.has_password) {
        mode = "username_tab_password";
      } else if (item.has_password) {
        mode = "password";
      } else if (item.has_totp) {
        mode = "totp";
      } else {
        mode = "username";
      }
      const res = await autoTypeQuickAccessItem(item.entity_id, mode, false);
      if (res.ok) {
        feedbackText = zh
          ? `已自动键入（${res.injected_events} 键）`
          : `Auto-typed (${res.injected_events} keys)`;
      } else {
        errorText = localizeBackendMessage(res.message, zh, zh ? "自动键入被阻止" : "Auto-Type blocked");
      }
    } catch (err) {
      errorText = extractR5QuickErrorMessage(
        err,
        zh ? "自动键入失败" : "Auto-Type failed",
      );
    } finally {
      autoTypeBusy = false;
    }
  }

  async function handleCopy(item: QuickAccessItemDto, kind: QuickAccessCopyKind): Promise<void> {
    if (copyBusy) return;
    if (isFullMask && kind !== "av_pointer") {
      errorText = zh ? "公共防窥保护中，请先解除防窥" : "Unmask first to copy secret";
      return;
    }
    copyBusy = true;
    errorText = "";
    feedbackText = "";
    try {
      const res = await copyQuickAccessItem(item.entity_id, kind);
      if (res.ok) {
        const ttl = res.ttl_secs > 0 ? res.ttl_secs : 30;
        if (kind === "password") {
          feedbackText = zh
            ? `已隐私复制密码 · ${ttl}s 自动清空`
            : `Password copied · clears in ${ttl}s`;
        } else if (kind === "totp") {
          feedbackText = zh
            ? `已复制动态码 · ${res.remaining_secs ?? ttl}s 有效`
            : `2FA copied · ${res.remaining_secs ?? ttl}s left`;
        } else {
          feedbackText = zh
            ? "已复制安全引用指针（零明文）"
            : "Copied safe reference pointer";
        }
        if (hideTimer) clearTimeout(hideTimer);
        hideTimer = setTimeout(() => {
          void hideQuickAccess(true);
        }, 350);
      } else {
        errorText = res.message || (zh ? "复制未完成" : "Copy failed");
      }
    } catch (err) {
      errorText = extractR5QuickErrorMessage(
        err,
        zh ? "复制失败" : "Copy failed",
      );
    } finally {
      copyBusy = false;
    }
  }

  function handleWindowKeydown(ev: KeyboardEvent): void {
    // AUD-V26-25: 严守中文/日文 IME 组合输入态，禁止抢占候选导航与 Esc
    if (isImeComposing(ev)) return;
    if (ev.key === "Escape") {
      ev.preventDefault();
      void hideQuickAccess(true);
      return;
    }
    if (status === "locked") return;
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex + 1) % items.length;
        void refreshTotpForSelected(items[selectedIndex] ?? null);
      }
      return;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (items.length > 0) {
        selectedIndex = (selectedIndex - 1 + items.length) % items.length;
        void refreshTotpForSelected(items[selectedIndex] ?? null);
      }
      return;
    }
    const current = selectedItem;
    if (!current) return;
    if ((ev.ctrlKey || ev.metaKey) && !isImeComposing(ev) && ev.key.toLowerCase() === "t") {
      if (autoTypeAvailable) {
        ev.preventDefault();
        void handleAutoType(current);
        return;
      }
      if (current.has_totp) {
        ev.preventDefault();
        void handleCopy(current, "totp");
        return;
      }
      return;
    }
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "r") {
      ev.preventDefault();
      void handleCopy(current, "av_pointer");
      return;
    }
    if (ev.key === "Enter" && !isImeComposing(ev) && !ev.shiftKey && !ev.ctrlKey && !ev.metaKey) {
      ev.preventDefault();
      if (isFullMask) {
        void handleCopy(current, "av_pointer");
      } else if (current.has_password) {
        void handleCopy(current, "password");
      } else if (current.has_totp) {
        void handleCopy(current, "totp");
      } else {
        void handleCopy(current, "av_pointer");
      }
    }
  }

  function applyUiPrefs(payload?: { theme?: Theme; lang?: Lang }): void {
    if (payload?.theme === "dark" || payload?.theme === "light") {
      setTheme(payload.theme);
    }
    if (payload?.lang === "zh" || payload?.lang === "en") {
      appState.lang = payload.lang;
    }
  }

  onMount(() => {
    void refreshAll(false);
    void emit("vault://ui-prefs-request").catch(() => {});

    const onBlur = () => {
      if (!unlockBusy) {
        void hideQuickAccess(false);
      }
    };
    window.addEventListener("blur", onBlur);

    void listen<{ theme?: Theme; lang?: Lang }>(
      "vault://ui-prefs-changed",
      (ev) => {
        applyUiPrefs(ev.payload);
      },
    ).then((fn) => unlisteners.push(fn)).catch(() => {});

    void listen<{ event?: string; reason?: string } | string>(
      "vault://quick-access-state-changed",
      (ev) => {
        const raw = ev.payload;
        const kind =
          typeof raw === "string" ? raw : (raw?.event ?? raw?.reason ?? "");
        if (kind === "shown" || kind === "hotkey_toggled" || kind === "") {
          void emit("vault://ui-prefs-request").catch(() => {});
          void refreshAll(true);
        }
      },
    ).then((fn) => unlisteners.push(fn)).catch(() => {});

    void listen("vault://locked", () => {
      wipeOnLock();
      qaState = qaState
        ? { ...qaState, status: "locked" }
        : {
            status: "locked",
            biometric_ready: false,
            hotkey: "Ctrl+Shift+Space",
            masking_mode: "balanced",
            status_message: zh ? "金库已锁定" : "Vault locked",
          };
    }).then((fn) => unlisteners.push(fn)).catch(() => {});

    void listen("vault://unlocked", () => {
      void refreshAll(false);
    }).then((fn) => unlisteners.push(fn)).catch(() => {});

    void listen("vault://privacy-mask-changed", () => {
      void refreshAll(true);
    }).then((fn) => unlisteners.push(fn)).catch(() => {});

    totpTimer = setInterval(() => {
      if (status === "locked") return;
      const cur = selectedItem;
      if (!cur || !cur.has_totp) {
        totpRemaining = 0;
        return;
      }
      if (totpRemaining > 1) {
        totpRemaining -= 1;
        return;
      }
      if (totpPreview && !totpFetching) {
        totpRemaining = 0;
        void refreshTotpForSelected(cur);
      }
    }, 1000);

    return () => {
      window.removeEventListener("blur", onBlur);
    };
  });

  onDestroy(() => {
    clearTransientTimers();
    for (const fn of unlisteners) {
      try {
        fn();
      } catch {
        // ignore unlisten failure
      }
    }
    unlisteners.length = 0;
  });
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<div class="qa-shell" data-quick-access-app="true" data-status={status}>
  <header class="qa-topbar" data-tauri-drag-region>
    <div class="qa-brand" data-tauri-drag-region>
      <span class="qa-dot" class:locked={status === "locked"} class:mask={isFullMask}></span>
      <span class="qa-title" data-tauri-drag-region>Anchor Quick</span>
      {#if qaState?.hotkey}
        <kbd class="qa-kbd f-mono">{qaState.hotkey}</kbd>
      {/if}
    </div>
    <button
      type="button"
      class="qa-close"
      title={zh ? "关闭 (Esc)" : "Close (Esc)"}
      aria-label={zh ? "关闭悬浮快取" : "Close Quick Access"}
      onclick={() => void hideQuickAccess(true)}
    >
      <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <path d="M5 5l14 14M19 5L5 19" stroke="currentColor" stroke-width="1.7" />
      </svg>
    </button>
  </header>

  {#if status === "locked"}
    <section class="qa-locked" data-qa-locked="true">
      <div class="qa-lock-copy">
        <strong>{zh ? "金库已锁定" : "Vault Locked"}</strong>
        <span>
          {zh
            ? "在此原地解锁即可立即检索，无需切换主窗口"
            : "Unlock inline to search immediately without switching windows"}
        </span>
      </div>

      {#if qaState?.biometric_ready}
        <button
          type="button"
          class="qa-btn qa-btn-gold qa-bio-btn"
          disabled={unlockBusy}
          onclick={() => void handleBiometricUnlock()}
        >
          {unlockBusy ? (zh ? "验证中" : "Wait") : (zh ? "刷脸解锁" : "Biometric")}
        </button>
      {/if}

      <form class="qa-unlock-form" onsubmit={handlePassphraseUnlock}>
        <input
          bind:this={passphraseInputEl}
          type="password"
          class="qa-input"
          autocomplete="off"
          placeholder={zh ? "输入主口令解锁..." : "Enter master passphrase..."}
          bind:value={passphrase}
          disabled={unlockBusy}
        />
        <button
          type="submit"
          class="qa-btn qa-btn-gold"
          disabled={unlockBusy || !passphrase.trim()}
        >
          {unlockBusy ? (zh ? "解锁中" : "Wait") : (zh ? "解锁" : "Unlock")}
        </button>
      </form>
    </section>
  {:else}
    <div class="qa-search-wrap">
      <svg class="qa-search-ico" width="14" height="14" viewBox="0 0 24 24" fill="none" aria-hidden="true">
        <circle cx="11" cy="11" r="7" stroke="currentColor" stroke-width="1.6" />
        <path d="M16.5 16.5L21 21" stroke="currentColor" stroke-width="1.6" />
      </svg>
      <input
        bind:this={searchInputEl}
        type="text"
        class="qa-search-input"
        autocomplete="off"
        spellcheck="false"
        placeholder={zh ? "搜索平台、账号或域名（↑↓ 选择，Enter 复制）..." : "Search platform, account, or domain..."}
        value={query}
        oninput={(e) => scheduleSearch((e.currentTarget as HTMLInputElement).value)}
      />
      {#if query}
        <button
          type="button"
          class="qa-btn"
          onclick={() => {
            query = "";
            void runSearch("");
            searchInputEl?.focus();
          }}
        >
          {zh ? "清空" : "Clear"}
        </button>
      {/if}
    </div>

    {#if isFullMask}
      <div class="qa-mask-bar" data-error-code="PRIVACY_MASK_BLOCKED" role="status">
        <span>
          {zh
            ? "公共防窥保护中：仅可定位条目与复制无明文引用"
            : "Privacy mask active: only safe pointer copy allowed"}
        </span>
        <button
          type="button"
          class="qa-btn qa-btn-gold"
          disabled={unlockBusy}
          onclick={() => void handleUnmask()}
        >
          {zh ? "解除防窥" : "Unmask"}
        </button>
      </div>
    {/if}

    <div class="qa-list" role="listbox" aria-label={zh ? "快取命中列表" : "Quick Access results"}>
      {#if loading && items.length === 0}
        <div class="qa-empty">{zh ? "检索中..." : "Searching..."}</div>
      {:else if items.length === 0}
        <div class="qa-empty">
          {status === "empty" && !query
            ? (zh ? "金库暂无账号，请先在主窗口导入或建档" : "No accounts yet; add one in main window")
            : (zh ? "未找到匹配凭据" : "No matching credentials")}
        </div>
      {:else}
        {#each items as item, idx (item.entity_id)}
          <div
            class="qa-row"
            class:selected={idx === selectedIndex}
            role="option"
            tabindex={idx === selectedIndex ? 0 : -1}
            aria-selected={idx === selectedIndex}
            onmouseenter={() => {
              if (selectedIndex !== idx) {
                selectedIndex = idx;
                void refreshTotpForSelected(item);
              }
            }}
          >
            <div class="qa-row-main">
              <div class="qa-row-title">
                <span>{item.title}</span>
                {#if item.has_totp}
                  <span class="qa-tag f-mono">2FA</span>
                {/if}
              </div>
              <div class="qa-row-sub f-mono">
                {#if item.domain}
                  <span>{item.domain}</span>
                {/if}
                {#if item.username_display}
                  <span>{isFullMask ? "••••••" : item.username_display}</span>
                {/if}
              </div>
            </div>

            <div class="qa-row-actions">
              {#if item.has_password}
                <button
                  type="button"
                  class="qa-btn qa-btn-gold"
                  disabled={copyBusy || isFullMask}
                  title={isFullMask ? (zh ? "请先解除防窥" : "Unmask first") : (zh ? "隐私复制密码 (Enter)" : "Private copy password (Enter)")}
                  onclick={() => void handleCopy(item, "password")}
                >
                  {zh ? "密码" : "Pass"}
                </button>
              {/if}
              {#if item.has_totp}
                <button
                  type="button"
                  class="qa-btn"
                  disabled={copyBusy || isFullMask}
                  title={isFullMask ? (zh ? "请先解除防窥" : "Unmask first") : (zh ? "复制动态验证码" : "Copy 2FA code")}
                  onclick={() => void handleCopy(item, "totp")}
                >
                  {zh ? "动态码" : "2FA"}
                </button>
              {/if}
              <button
                type="button"
                class="qa-btn"
                disabled={copyBusy}
                title={zh ? "复制安全引用指针 (Ctrl+R)" : "Copy safe reference pointer (Ctrl+R)"}
                onclick={() => void handleCopy(item, "av_pointer")}
              >
                {zh ? "引用" : "Ref"}
              </button>
              {#if autoTypeAvailable}
                <button
                  type="button"
                  class="qa-btn"
                  disabled={copyBusy || autoTypeBusy || isFullMask}
                  title={isFullMask ? (zh ? "请先解除防窥" : "Unmask first") : (zh ? "自动键入 (Ctrl+T)" : "Auto-Type (Ctrl+T)")}
                  onclick={() => void handleAutoType(item)}
                >
                  {zh ? "键入" : "Type"}
                </button>
              {/if}
            </div>
          </div>
        {/each}
      {/if}
    </div>
  {/if}

  <footer class="qa-footer">
    {#if errorText}
      <span class="qa-msg err" role="alert">{errorText}</span>
    {:else if feedbackText}
      <span class="qa-msg ok f-mono" role="status">{feedbackText}</span>
    {:else if selectedItem?.has_totp && totpPreview && !isFullMask && status !== "locked"}
      <span class="qa-totp-bar f-mono">
        <span>{zh ? "动态码" : "2FA"}</span>
        <CountdownNumber
          value={totpPreview.masked_code}
          remainingSec={totpRemaining}
          periodSec={totpPreview.period_secs || 30}
          theme={appState.theme}
          density="compact"
        />
      </span>
    {:else}
      <span class="qa-hint f-mono">
        {zh ? (autoTypeAvailable ? "Enter 密码 · Ctrl+T 自动键入 · Esc 收起" : "Enter 密码 · Ctrl+T 动态码 · Esc 收起") : (autoTypeAvailable ? "Enter Pass · Ctrl+T Auto-Type · Esc Hide" : "Enter Pass · Ctrl+T 2FA · Esc Hide")}
      </span>
    {/if}
  </footer>
</div>

<style>
  :global(html.av-qa-window),
  :global(html.av-qa-window body) {
    margin: 0;
    padding: 0;
    background: transparent;
    overflow: hidden;
  }

  .qa-shell {
    width: 100%;
    height: 100vh;
    box-sizing: border-box;
    display: flex;
    flex-direction: column;
    background: var(--bg-1);
    color: var(--t-1);
    border: 1px solid var(--l-g);
    border-radius: 12px;
    overflow: hidden;
    font-family: var(--font-sans);
  }

  :global([data-theme="light"]) .qa-shell {
    background: var(--bg-1);
    color: var(--t-1);
    border-color: var(--l-g);
  }

  .qa-topbar {
    height: 36px;
    padding: 0 12px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: var(--bg-2);
    border-bottom: 1px solid var(--l-1);
    flex-shrink: 0;
    user-select: none;
  }

  .qa-brand {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }

  .qa-dot {
    width: 7px;
    height: 7px;
    border-radius: 999px;
    background: var(--gold);
  }
  .qa-dot.locked { background: var(--t-4); }
  .qa-dot.mask { background: var(--warn); }

  .qa-kbd {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 4px;
    border: 1px solid var(--l-2);
    color: var(--t-3);
    background: var(--bg-1);
  }

  .qa-close {
    border: none;
    background: transparent;
    color: var(--t-3);
    width: 22px;
    height: 22px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border-radius: 5px;
    cursor: pointer;
  }
  .qa-close:hover { color: var(--t-1); background: var(--act); }

  .qa-locked {
    flex: 1;
    padding: 24px 20px;
    display: flex;
    flex-direction: column;
    justify-content: center;
    gap: 14px;
  }
  .qa-lock-copy {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .qa-lock-copy strong { font-size: 14px; color: var(--t-1); }
  .qa-lock-copy span { font-size: 12px; color: var(--t-3); }

  .qa-bio-btn {
    align-self: flex-start;
    padding: 6px 14px;
  }

  .qa-unlock-form {
    display: flex;
    gap: 8px;
  }
  .qa-input {
    flex: 1;
    min-width: 0;
    height: 34px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid var(--l-2);
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 13px;
    outline: none;
  }
  .qa-input:focus { border-color: var(--l-g); }

  .qa-search-wrap {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 10px 14px;
    border-bottom: 1px solid var(--l-1);
    background: var(--bg-1);
  }
  .qa-search-ico { color: var(--t-3); flex-shrink: 0; }
  .qa-search-input {
    flex: 1;
    min-width: 0;
    border: none;
    background: transparent;
    color: var(--t-1);
    font-size: 13.5px;
    outline: none;
  }

  .qa-mask-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 14px;
    background: var(--bg-2);
    border-bottom: 1px solid var(--l-1);
    font-size: 11.5px;
    color: var(--warn);
  }

  .qa-list {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    padding: 6px 8px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }

  .qa-empty {
    margin: auto;
    padding: 24px 12px;
    font-size: 12.5px;
    color: var(--t-3);
    text-align: center;
  }

  .qa-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 10px;
    border-radius: 8px;
    border: 1px solid transparent;
    background: transparent;
  }
  .qa-row.selected {
    background: var(--bg-2);
    border-color: var(--l-g);
  }

  .qa-row-main {
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .qa-row-title {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
  }
  .qa-row-title span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .qa-tag {
    font-size: 10px;
    padding: 0 5px;
    border-radius: 4px;
    border: 1px solid var(--l-g);
    color: var(--gold);
    flex-shrink: 0;
  }
  .qa-row-sub {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 11px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .qa-row-actions {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }

  .qa-btn {
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    font-family: var(--font-sans);
    font-size: 11.5px;
    padding: 3px 8px;
    border-radius: 5px;
    cursor: pointer;
    white-space: nowrap;
  }
  .qa-btn:hover:not(:disabled) {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .qa-btn:disabled {
    opacity: 0.42;
    cursor: not-allowed;
  }
  .qa-btn-gold {
    border-color: var(--l-g);
    color: var(--gold);
  }

  .qa-footer {
    height: 30px;
    padding: 0 14px;
    display: flex;
    align-items: center;
    border-top: 1px solid var(--l-1);
    background: var(--bg-2);
    font-size: 11px;
    color: var(--t-3);
    flex-shrink: 0;
  }
  .qa-msg.err { color: var(--err); }
  .qa-msg.ok { color: var(--gold); }
  .qa-totp-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--t-2);
  }
  .qa-hint { font-variant-numeric: tabular-nums; }
</style>
