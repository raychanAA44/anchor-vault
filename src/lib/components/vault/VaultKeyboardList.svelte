<!-- WO-UX-U2-03 · 资产库账号列表：无依赖定高窗口虚拟化 + 键盘漫游心流（↑↓/j/k、Home/End、Enter 编辑、c 私拷、m 键盘改绑） -->
<script lang="ts">
  import { tick, untrack } from "svelte";
  import { appState, showPrivacyMaskBlockedToast, showToast as showGlobalToast } from "../../stores/appState.svelte";
  import { claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import { privateCopy, rebindQuickAccount } from "../../stores/vaultStore.svelte";
  import { formatMinorCurrency } from "../../vault/billingLedger";
  import { formatMaskedValue } from "../../vault/masking";
  import { isImeComposing } from "../../attachments/uxGuards";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import type { QuickAddAccountRecord, SubscriptionBilling } from "../../types";

  type RebindProfile = { id: string; name: string };
  type RebindCard = { id: string; bank: string; last4: string };

  const VIRTUAL_THRESHOLD = 40;
  const OVERSCAN = 6;
  const ROW_HEIGHT = 51;

  let {
    accounts,
    selectedId,
    profiles = [],
    cards = [],
    getSubscription,
    onSelect,
    onAddSamePlatform,
    onDragStart,
    onDragEnd,
  }: {
    accounts: QuickAddAccountRecord[];
    selectedId: string;
    profiles?: RebindProfile[];
    cards?: RebindCard[];
    getSubscription: (accountId: string) => SubscriptionBilling | undefined;
    onSelect: (accountId: string) => void;
    onAddSamePlatform: (account: QuickAddAccountRecord) => void;
    onDragStart: (accountId: string) => void;
    onDragEnd: () => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  let rootEl = $state<HTMLDivElement | null>(null);
  let viewportEl = $state<HTMLDivElement | null>(null);
  let scrollTop = $state(0);
  let viewportHeight = $state(600);
  let rebindMenu = $state<{ accId: string; label: string } | null>(null);
  let menuPos = $state({ top: 0, left: 0 });
  let menuEl = $state<HTMLDivElement | null>(null);

  const isVirtual = $derived(accounts.length > VIRTUAL_THRESHOLD);
  const startIndex = $derived(
    isVirtual
      ? Math.max(0, Math.min(Math.max(0, accounts.length - 1), Math.floor(scrollTop / ROW_HEIGHT) - OVERSCAN))
      : 0,
  );
  const endIndex = $derived(
    isVirtual
      ? Math.min(accounts.length, Math.ceil((scrollTop + viewportHeight) / ROW_HEIGHT) + OVERSCAN)
      : accounts.length,
  );
  const visibleSlice = $derived(isVirtual ? accounts.slice(startIndex, endIndex) : accounts);

  $effect(() => {
    if (!isVirtual) return;
    const el = viewportEl;
    if (!el) return;
    const measure = () => {
      viewportHeight = el.clientHeight || 600;
    };
    measure();
    const ro = typeof ResizeObserver !== "undefined" ? new ResizeObserver(measure) : null;
    ro?.observe(el);
    window.addEventListener("resize", measure);
    return () => {
      ro?.disconnect();
      window.removeEventListener("resize", measure);
    };
  });

  $effect(() => {
    void accounts.length;
    untrack(() => {
      scrollTop = viewportEl?.scrollTop ?? 0;
      if (rebindMenu) rebindMenu = null;
    });
  });

  function cycleSuffix(cycle?: string): string {
    if (cycle === "yearly") return zh ? "/年" : "/yr";
    if (cycle === "quarterly") return zh ? "/季" : "/qtr";
    if (cycle === "one_time") return zh ? "/买断" : "/once";
    return zh ? "/月" : "/mo";
  }

  function findRowEl(accountId: string): HTMLElement | null {
    if (!rootEl) return null;
    const rows = rootEl.querySelectorAll<HTMLElement>("[data-account-row]");
    for (const row of rows) {
      if (row.getAttribute("data-account-row") === accountId) return row;
    }
    return null;
  }

  function onScroll(event: Event): void {
    scrollTop = (event.currentTarget as HTMLElement).scrollTop;
  }

  function ensureVisible(index: number): void {
    if (!isVirtual || !viewportEl) return;
    const top = index * ROW_HEIGHT;
    const bottom = top + ROW_HEIGHT;
    const viewTop = viewportEl.scrollTop;
    const viewBottom = viewTop + (viewportEl.clientHeight || viewportHeight);
    if (top < viewTop) viewportEl.scrollTop = top;
    else if (bottom > viewBottom) viewportEl.scrollTop = bottom - (viewportEl.clientHeight || viewportHeight);
    scrollTop = viewportEl.scrollTop;
  }

  async function focusAccountRow(accountId: string, index: number): Promise<void> {
    ensureVisible(index);
    await tick();
    const row = findRowEl(accountId);
    if (row) {
      row.scrollIntoView({ block: "nearest" });
      row.focus();
    }
  }

  async function moveTo(index: number): Promise<void> {
    if (accounts.length === 0) return;
    const clamped = Math.max(0, Math.min(accounts.length - 1, index));
    const acc = accounts[clamped];
    if (!acc) return;
    onSelect(acc.id);
    await focusAccountRow(acc.id, clamped);
  }

  function closeRebindMenu(restoreFocusTo?: string): void {
    const id = restoreFocusTo ?? rebindMenu?.accId ?? null;
    rebindMenu = null;
    if (!id) return;
    const idx = accounts.findIndex((a) => a.id === id);
    void tick().then(() => {
      if (idx >= 0) void focusAccountRow(id, idx);
    });
  }

  function openRebindMenu(acc: QuickAddAccountRecord): void {
    if (rebindMenu?.accId === acc.id) {
      closeRebindMenu(acc.id);
      return;
    }
    const row = findRowEl(acc.id);
    if (row) {
      row.scrollIntoView({ block: "nearest" });
      const rect = row.getBoundingClientRect();
      const optionCount = profiles.length + cards.length;
      const menuHeight = Math.min(320, 52 + optionCount * 30);
      menuPos = {
        top: Math.max(8, Math.min(rect.bottom + 4, window.innerHeight - menuHeight - 8)),
        left: Math.max(8, Math.min(rect.left + 32, window.innerWidth - 252)),
      };
    }
    rebindMenu = { accId: acc.id, label: acc.display_name };
    void tick().then(() => {
      const first = menuEl?.querySelector<HTMLElement>(".vk-menu-item");
      first?.focus();
    });
  }

  function notify(msg: string, undo?: () => void): void {
    showGlobalToast(msg, undo ? 4200 : 2200);
    if (!undo) return;
    window.dispatchEvent(
      new CustomEvent("vault://toast-action", {
        detail: { toastText: msg, label: zh ? "撤销" : "Undo", onClick: undo },
      }),
    );
  }

  function applyRebind(kind: "profile" | "card", id: string, label: string): void {
    if (!rebindMenu) return;
    const accountId = rebindMenu.accId;
    rebindMenu = null;
    const res = rebindQuickAccount(
      accountId,
      kind === "profile" ? { profileId: id } : { paymentMethodId: id },
    );
    if (res) {
      notify(zh ? `已改绑至「${label}」并记入历史` : `Rebound to "${label}"`, res.undo);
    } else {
      notify(zh ? "未发生变更" : "No change");
    }
    const idx = accounts.findIndex((a) => a.id === accountId);
    void tick().then(() => {
      if (idx >= 0) void focusAccountRow(accountId, idx);
    });
  }

  async function enterInlineEdit(acc: QuickAddAccountRecord): Promise<void> {
    onSelect(acc.id);
    await tick();
    const editBtn = document.querySelector<HTMLElement>(".vv-right [data-inline-edit-field='display_name']");
    editBtn?.click();
    await tick();
    const input = document.querySelector<HTMLInputElement>(".vv-right [data-inline-input='display_name']");
    if (input) input.focus();
    else editBtn?.focus();
  }

  async function copyPrimary(acc: QuickAddAccountRecord): Promise<void> {
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("复制主凭据", "Copy primary credential");
      return;
    }
    const primary = acc.password_value?.trim() ?? "";
    if (!primary) {
      notify(zh ? "该账号未保存主凭据" : "No primary credential stored");
      return;
    }
    const label = zh ? "主凭据" : "Primary credential";
    try {
      const res = await privateCopy({
        text: primary,
        target_entity_id: acc.id,
        target_field: label,
        action: "private_copy",
        context: "vault",
      });
      if (!res) throw new Error("copy_failed");
      claimClipboardLease(
        `vault:acc:${acc.id}:primary`,
        (res.ttl_secs > 0 ? res.ttl_secs : 30) * 1000,
        label,
      );
      notify(
        zh
          ? `已复制 ${label}（${res.ttl_secs || 30}s 自动清空）`
          : `Copied ${label} (${res.ttl_secs || 30}s lease)`,
      );
    } catch {
      notify(zh ? "复制被拦截或失败，未写入剪贴板" : "Copy blocked or failed");
    }
  }

  function onMenuKeydown(event: KeyboardEvent): void {
    if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      closeRebindMenu();
      return;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      const items = Array.from(menuEl?.querySelectorAll<HTMLElement>(".vk-menu-item") ?? []);
      if (items.length === 0) return;
      const current = items.indexOf(document.activeElement as HTMLElement);
      const delta = event.key === "ArrowDown" ? 1 : -1;
      const next = (current + delta + items.length) % items.length;
      items[next]?.focus();
    }
  }

  function isTypingTarget(target: EventTarget | null): boolean {
    if (!(target instanceof HTMLElement)) return false;
    return Boolean(target.closest("input, textarea, select, [contenteditable='true']"));
  }

  function currentIndexFrom(target: EventTarget | null): number {
    if (accounts.length === 0) return -1;
    const focusedRow = target instanceof HTMLElement ? target.closest<HTMLElement>("[data-account-row]") : null;
    const focusedId = focusedRow?.getAttribute("data-account-row") ?? selectedId;
    const idx = accounts.findIndex((a) => a.id === focusedId);
    return idx >= 0 ? idx : 0;
  }

  function onListKeydown(event: KeyboardEvent): void {
    if (isImeComposing(event)) return;
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (isTypingTarget(event.target)) return;
    if (rebindMenu) return;
    if (accounts.length === 0) return;

    const target = event.target instanceof HTMLElement ? event.target : null;
    if (target?.closest(".vk-menu")) return;
    const idx = currentIndexFrom(event.target);
    if (idx < 0) return;
    const key = event.key;

    if (key === "ArrowDown" || key === "j" || key === "J") {
      event.preventDefault();
      void moveTo(idx + 1);
      return;
    }
    if (key === "ArrowUp" || key === "k" || key === "K") {
      event.preventDefault();
      void moveTo(idx - 1);
      return;
    }
    if (key === "Home") {
      event.preventDefault();
      void moveTo(0);
      return;
    }
    if (key === "End") {
      event.preventDefault();
      void moveTo(accounts.length - 1);
      return;
    }
    if (target?.closest(".vv-row-add")) return;
    const acc = accounts[idx];
    if (!acc) return;

    if (key === "Enter") {
      event.preventDefault();
      void enterInlineEdit(acc);
      return;
    }
    if (key === "c" || key === "C") {
      event.preventDefault();
      void copyPrimary(acc);
      return;
    }
    if (key === "m" || key === "M") {
      event.preventDefault();
      openRebindMenu(acc);
    }
  }

  function onRowKeydown(event: KeyboardEvent): void {
    onListKeydown(event);
    if (event.defaultPrevented) event.stopPropagation();
  }

  function selectRow(acc: QuickAddAccountRecord): void {
    if (rebindMenu) rebindMenu = null;
    onSelect(acc.id);
  }
</script>

<!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
<div
  class="vk-list"
  class:is-virtual={isVirtual}
  bind:this={rootEl}
  role="group"
  tabindex="-1"
  aria-label={zh ? "账号列表：上下漫游，Enter 编辑，c 私拷，m 改绑" : "Account list: arrows roam, Enter edits, c copies, m rebinds"}
  data-vault-keyboard-list="true"
  data-virtualized={isVirtual ? "true" : "false"}
  onkeydown={onListKeydown}
>
  {#if accounts.length === 0}
    <div class="vv-empty vk-empty">{zh ? "当前条件下暂无账号" : "No matching accounts"}</div>
  {:else if isVirtual}
    <div class="vk-viewport" bind:this={viewportEl} onscroll={onScroll} data-virtual-viewport="true">
      <div class="vk-spacer" style={`height:${accounts.length * ROW_HEIGHT}px`}>
        <div class="vk-slice" style={`transform: translateY(${startIndex * ROW_HEIGHT}px)`}>
          {#each visibleSlice as acc, offset (acc.id)}
            {@render accountRow(acc, startIndex + offset)}
          {/each}
        </div>
      </div>
    </div>
  {:else}
    {#each accounts as acc, index (acc.id)}
      {@render accountRow(acc, index)}
    {/each}
  {/if}

  {#if rebindMenu}
    {@const activeAcc = accounts.find((a) => a.id === rebindMenu?.accId) ?? null}
    <div
      class="vk-menu"
      role="menu"
      tabindex="-1"
      aria-label={zh ? "键盘改绑档案或支付卡" : "Keyboard rebind profile or card"}
      style={`top:${menuPos.top}px;left:${menuPos.left}px`}
      bind:this={menuEl}
      onkeydown={onMenuKeydown}
    >
      <div class="vk-menu-hd">
        {zh ? `改绑「${rebindMenu.label}」` : `Rebind "${rebindMenu.label}"`}
      </div>
      {#if profiles.length === 0 && cards.length === 0}
        <div class="vk-menu-empty">{zh ? "暂无可改绑的档案或支付卡" : "No profiles or cards available"}</div>
      {/if}
      {#if profiles.length > 0}
        <div class="vk-menu-group">{zh ? "档案" : "Profiles"}</div>
        {#each profiles as prof (prof.id)}
          <button
            type="button"
            role="menuitem"
            class="vk-menu-item"
            data-rebind-kind="profile"
            onclick={() => applyRebind("profile", prof.id, prof.name)}
          >
            <VaultIcon name="identity" size={11} />
            <span class="vk-menu-label">{prof.name}</span>
            {#if activeAcc?.profile_id === prof.id}
              <span class="vk-menu-cur">{zh ? "当前" : "Current"}</span>
            {/if}
          </button>
        {/each}
      {/if}
      {#if cards.length > 0}
        <div class="vk-menu-group">{zh ? "支付卡" : "Payment cards"}</div>
        {#each cards as card (card.id)}
          <button
            type="button"
            role="menuitem"
            class="vk-menu-item"
            data-rebind-kind="card"
            onclick={() => applyRebind("card", card.id, `${card.bank} ••${card.last4}`)}
          >
            <VaultIcon name="card" size={11} />
            <span class="vk-menu-label">{card.bank}{card.last4 ? ` ••${card.last4}` : ""}</span>
            {#if activeAcc?.payment_method_id === card.id}
              <span class="vk-menu-cur">{zh ? "当前" : "Current"}</span>
            {/if}
          </button>
        {/each}
      {/if}
    </div>
  {/if}
</div>

{#snippet accountRow(acc: QuickAddAccountRecord, index: number)}
  {@const sub = getSubscription(acc.id)}
  <div class="vk-item" data-account-index={index}>
    <div
      class="vv-row"
      class:selected={selectedId === acc.id}
      data-account-row={acc.id}
      draggable="true"
      role="button"
      tabindex="0"
      aria-current={selectedId === acc.id ? "true" : undefined}
      ondragstart={() => onDragStart(acc.id)}
      ondragend={onDragEnd}
      onclick={() => selectRow(acc)}
      onkeydown={onRowKeydown}
    >
      <BrandLogo platformId={acc.platform_id} domain={acc.domain} name={acc.display_name} size="sm" />
      <div class="vv-row-info">
        <span class="vv-row-name">{acc.display_name}</span>
        <span class="vv-row-sub f-mono">
          {acc.login_identifier
            ? formatMaskedValue(
                acc.login_identifier,
                acc.login_identifier.includes("@") ? "email" : "phone",
                appState.maskingMode,
              )
            : acc.domain}
        </span>
      </div>
      <div class="vv-row-right">
        {#if sub && (sub.status === "active" || sub.status === "trial")}
          <span class="vv-row-amt f-mono" data-row-cycle={sub.cycle}>
            {formatMinorCurrency(sub.amount_minor, sub.currency)}{cycleSuffix(sub.cycle)}
          </span>
        {:else if acc.auth_method === "sso"}
          <span class="vv-row-sso f-mono">SSO</span>
        {/if}
        <button
          type="button"
          class="vv-row-add"
          title={zh ? `新增 ${acc.display_name} 同平台账号` : `Add another ${acc.display_name}`}
          aria-label={zh ? `新增 ${acc.display_name} 同平台账号` : `Add another ${acc.display_name}`}
          onclick={(e) => {
            e.stopPropagation();
            onAddSamePlatform(acc);
          }}
        >
          +
        </button>
      </div>
    </div>
  </div>
{/snippet}

<style>
  .vk-list {
    display: flex;
    flex-direction: column;
    min-width: 0;
  }
  .vk-list.is-virtual {
    flex: 1;
    min-height: 0;
    overflow: hidden;
  }
  .vk-viewport {
    flex: 1;
    min-height: 180px;
    overflow-y: auto;
    overscroll-behavior: contain;
  }
  .vk-spacer {
    position: relative;
    width: 100%;
  }
  .vk-slice {
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    will-change: transform;
  }
  .vk-item {
    height: 51px;
    box-sizing: border-box;
    padding-bottom: 3px;
  }
  .vk-empty {
    padding: 24px 12px;
    text-align: center;
    font-size: 12px;
    color: var(--t-3);
  }
  /* 资产行样式全局共享：账号列表（本组件）与基础资料行（ViewVault）同一视觉基线。 */
  :global(.vv-row) {
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 9px 11px;
    border-radius: var(--r-surface, 10px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-1);
    cursor: pointer;
    text-align: left;
    transition: border-color 140ms ease, background-color 140ms ease;
  }
  :global(.vv-row:hover) {
    background: var(--hov);
  }
  :global(.vv-row.selected) {
    border-color: var(--l-g);
    background: var(--bg-3);
  }
  :global([data-theme="light"] .vv-row.selected) {
    background: #FAF7F0;
    border-color: rgba(145, 103, 18, 0.28);
    box-shadow: 0 1px 4px rgba(26, 25, 23, 0.04);
  }
  :global(.vv-row:focus-visible) {
    outline: 1.5px solid var(--gold);
    outline-offset: -1px;
  }
  :global(.vv-row-info) {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  :global(.vv-row-name) {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  :global(.vv-row-sub) {
    font-size: 11px;
    color: var(--t-3);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  :global(.vv-row-right) {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  :global(.vv-row-amt) {
    font-size: 11px;
    color: var(--t-2);
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  :global(.vv-row-sso) {
    font-size: 11px;
    font-weight: 500;
    padding: 1px 6px;
    border-radius: var(--r-micro, 5px);
    color: var(--steel);
    background: var(--steel-bg);
    border: none;
  }
  :global(.vv-row-add) {
    width: 22px;
    height: 22px;
    border-radius: var(--r-micro, 5px);
    border: 1px solid transparent;
    background: var(--bg-2);
    color: var(--t-3);
    font-size: 13px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    opacity: 0;
    transition: opacity 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  :global(.vv-row:hover .vv-row-add),
  :global(.vv-row:focus-within .vv-row-add),
  :global(.vv-row.selected .vv-row-add) {
    opacity: 1;
  }
  :global(.vv-row-add:hover) {
    border-color: var(--l-g);
    color: var(--gold);
  }
  .vk-item :global(.vv-row) {
    height: 48px;
    box-sizing: border-box;
  }
  .vk-menu {
    position: fixed;
    z-index: 64;
    width: 244px;
    max-height: 320px;
    overflow-y: auto;
    padding: 6px;
    border-radius: 9px;
    border: 1px solid var(--l-2);
    background: var(--bg-2);
    box-shadow: 0 8px 22px rgba(0, 0, 0, 0.24);
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .vk-menu-hd {
    padding: 4px 6px 6px;
    font-size: 11px;
    font-weight: 600;
    color: var(--t-2);
    border-bottom: 1px solid var(--l-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .vk-menu-group {
    padding: 4px 6px 2px;
    font-size: 10.5px;
    color: var(--t-4);
  }
  .vk-menu-empty {
    padding: 8px 6px;
    font-size: 11px;
    color: var(--t-3);
  }
  .vk-menu-item {
    display: flex;
    align-items: center;
    gap: 7px;
    min-height: 28px;
    padding: 4px 7px;
    border: 1px solid transparent;
    border-radius: 6px;
    background: transparent;
    color: var(--t-1);
    font-size: 11.5px;
    text-align: left;
    cursor: pointer;
  }
  .vk-menu-item:hover,
  .vk-menu-item:focus-visible {
    border-color: var(--l-g);
    background: var(--act);
    color: var(--gold);
    outline: none;
  }
  .vk-menu-label {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .vk-menu-cur {
    font-size: 10px;
    color: var(--t-3);
    flex-shrink: 0;
  }
</style>
