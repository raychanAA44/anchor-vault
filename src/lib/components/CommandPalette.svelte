<!-- Anchor Vault v4.4 · 本地秒搜 / 命令面板（S6）
     规格书 CH-09/CH-13：纯本地索引，0 网络请求；⌘K / Ctrl+K 全局呼出。
-->
<script lang="ts">
  import { tick } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { appState, showToast, showNotice } from "../stores/appState.svelte";
  import { hasTauriRuntime, lockVault, reset as resetVaultStore } from "../stores/vaultStore.svelte";
  import type { EntitySummary, Page } from "../types";
  import { t } from "../i18n";
  import { isMac, modCombo } from "../platform";

  interface Item {
    id: string;
    group: "nav" | "asset" | "action";
    label: string;
    hint: string;
    action: () => void;
  }

  let query = $state("");
  let selected = $state(0);
  let inputEl = $state<HTMLInputElement | null>(null);

  // 资产组数据源：真实 SQLCipher 实体（vault_list_entities），绝不使用示例资产。
  let entityItems = $state<Item[]>([]);
  let entityTotal = $state(0);
  let searching = $state(false);
  let searchError = $state<string | null>(null);
  let searchSeq = 0;

  const navItems = $derived<Item[]>([
    { id: "nav-ov", group: "nav", label: t("nav_ov"), hint: modCombo("1"), action: () => { appState.page = "overview"; } },
    { id: "nav-va", group: "nav", label: t("nav_va"), hint: modCombo("2"), action: () => { appState.page = "vault"; } },
    { id: "nav-re", group: "nav", label: t("nav_re"), hint: modCombo("3"), action: () => { appState.page = "register"; } },
    { id: "nav-ma", group: "nav", label: t("nav_ma"), hint: modCombo("4"), action: () => { appState.page = "mail"; } },
    { id: "nav-gr", group: "nav", label: t("nav_gr"), hint: modCombo("5"), action: () => { appState.page = "graph"; } },
  ]);

  function toAssetItem(e: EntitySummary): Item {
    const meta = [e.entity_type, e.region_code ?? "—", e.status].join(" · ");
    return {
      id: `as-${e.id}`,
      group: "asset",
      label: e.display_name,
      hint: meta,
      action: () => {
        appState.focusVaultId = e.id;
        appState.page = "vault";
      },
    };
  }

  /** 直查 vault_list_entities（不写入 vaultStore.entities 主列表，零副作用）。 */
  async function searchEntities(text: string) {
    const q = text.trim();
    if (!hasTauriRuntime()) {
      entityItems = [];
      entityTotal = 0;
      searching = false;
      searchError = appState.lang === "zh" ? "预览模式 · 非持久化" : "preview mode · non-persistent";
      return;
    }
    const seq = ++searchSeq;
    searching = true;
    searchError = null;
    try {
      const page = await invoke<Page<EntitySummary>>("vault_list_entities", {
        query: {
          ...(q.length > 0 ? { text: q } : {}),
          page: { limit: 20 },
        },
      });
      if (seq !== searchSeq) return;
      entityItems = (page.items ?? []).map(toAssetItem);
      entityTotal = page.total ?? entityItems.length;
    } catch (raw) {
      if (seq !== searchSeq) return;
      entityItems = [];
      entityTotal = 0;
      const msg = raw && typeof raw === "object" && "message" in raw
        ? String((raw as { message?: unknown }).message ?? "")
        : String(raw ?? "");
      searchError = msg || (appState.lang === "zh" ? "库未解锁或不可用" : "vault locked or unavailable");
    } finally {
      if (seq === searchSeq) searching = false;
    }
  }

  const actionItems = $derived<Item[]>([
    {
      id: "ac-keymap", group: "action", label: t("settings_keymap"), hint: modCombo("/"),
      action: () => { appState.keymapOpen = true; },
    },
    {
      id: "ac-console", group: "action", label: t("k_console"), hint: modCombo("J"),
      action: () => { appState.consoleOpen = true; appState.consoleTab = "cmd"; },
    },
    {
      id: "ac-tools", group: "action", label: t("tab_tools"), hint: isMac ? "⌘⇧2" : "Ctrl+Shift+2",
      action: () => { appState.consoleOpen = true; appState.consoleTab = "tools"; },
    },
    {
      id: "ac-boot", group: "action", label: t("settings_replay_boot"), hint: "S6",
      action: () => { appState.coldStartOpen = true; },
    },
    {
      id: "ac-empty", group: "action", label: t("settings_empty_toggle"), hint: appState.demoEmpty ? "ON" : "OFF",
      action: () => {
        appState.demoEmpty = !appState.demoEmpty;
        showToast(appState.demoEmpty ? t("settings_empty_toggle") : t("nav_ov"));
      },
    },
    {
      id: "ac-error", group: "action", label: t("settings_error_demo"), hint: "S6",
      action: () => showNotice({
        tone: "error",
        title: t("err_channel_title"),
        message: t("err_channel_msg"),
        retry: true,
        switchProxy: true,
      }),
    },
    {
      id: "ac-lock", group: "action", label: t("k_lock"), hint: modCombo("L"),
      action: () => {
        if (hasTauriRuntime()) {
          void lockVault().catch(() => {});
        }
        resetVaultStore();
        appState.locked = true;
        showToast(t("lock_locked_toast"));
      },
    },
  ]);

  const results = $derived.by<Item[]>(() => {
    const q = query.trim().toLowerCase();
    const hit = (i: Item) => !q || `${i.label} ${i.hint}`.toLowerCase().includes(q);
    // 资产组已由 SQLCipher 侧 text 检索，本地不再二次裁剪。
    return [...navItems.filter(hit), ...entityItems, ...actionItems.filter(hit)];
  });

  const grouped = $derived.by(() => {
    const groups: Array<{ key: "nav" | "asset" | "action"; label: string; items: Item[] }> = [
      { key: "nav", label: t("palette_nav"), items: [] },
      { key: "asset", label: t("palette_assets"), items: [] },
      { key: "action", label: t("palette_actions"), items: [] },
    ];
    for (const item of results) groups.find((g) => g.key === item.group)?.items.push(item);
    return groups.filter((g) => g.items.length > 0);
  });

  function close() {
    appState.paletteOpen = false;
    query = "";
    selected = 0;
    searchSeq += 1; // 作废在途检索响应，避免关闭后回填
    entityItems = [];
    entityTotal = 0;
    searching = false;
  }

  function run(item: Item) {
    close();
    item.action();
  }

  function onInputKey(e: KeyboardEvent) {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      selected = results.length ? (selected + 1) % results.length : 0;
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      selected = results.length ? (selected - 1 + results.length) % results.length : 0;
    } else if (e.key === "Enter") {
      e.preventDefault();
      const item = results[selected];
      if (item) run(item);
    } else if (e.key === "Escape") {
      e.preventDefault();
      close();
    }
  }

  function onWindowKey(e: KeyboardEvent) {
    if (e.key === "Escape" && appState.paletteOpen) {
      e.preventDefault();
      close();
    }
  }

  $effect(() => {
    if (appState.paletteOpen) {
      tick().then(() => inputEl?.focus());
    }
  });

  // 锁屏即擦除面板暂存并关闭面板，阻断资产明文残留。
  $effect(() => {
    if (appState.locked) {
      query = "";
      entityItems = [];
      entityTotal = 0;
      searchError = null;
      searching = false;
      selected = 0;
      searchSeq += 1;
      appState.paletteOpen = false;
    }
  });

  // 打开面板与每次输入都向真实库检索（120ms 去抖）。
  $effect(() => {
    if (!appState.paletteOpen) return;
    const q = query;
    const timer = setTimeout(() => { void searchEntities(q); }, 120);
    return () => clearTimeout(timer);
  });

  function onQuery() {
    selected = 0;
  }

  function indexOfItem(id: string): number {
    return results.findIndex((i) => i.id === id);
  }
</script>

<svelte:window onkeydown={onWindowKey} />

{#if appState.paletteOpen}
  <button class="cp-backdrop" aria-label={t("palette_hint")} onclick={close}></button>
  <div class="cp-panel" role="dialog" aria-modal="true" aria-label={t("palette_title")} tabindex="-1">
    <div class="cp-search">
      <span class="cp-mark f-mono" aria-hidden="true">›</span>
      <input
        bind:this={inputEl}
        class="cp-input"
        bind:value={query}
        oninput={onQuery}
        onkeydown={onInputKey}
        placeholder={t("palette_placeholder")}
        aria-label={t("palette_title")}
      />
      <span class="cp-kbd f-mono">ESC</span>
    </div>

    <div class="cp-results" role="listbox" aria-label={t("palette_title")}>
      {#if results.length === 0}
        <div class="cp-empty">
          {#if searching}
            {appState.lang === "zh" ? "检索中…" : "Searching…"}
          {:else if searchError}
            {appState.lang === "zh" ? "资产检索不可用" : "Asset search unavailable"}
            <span class="cp-empty-meta f-mono">{searchError}</span>
          {:else}
            {t("palette_empty")}
            <span class="cp-empty-meta f-mono">SQLCipher · {entityTotal}</span>
          {/if}
        </div>
      {:else}
        {#each grouped as group (group.key)}
          <div class="cp-group-title f-mono">{group.label}</div>
          {#each group.items as item (item.id)}
            {@const idx = indexOfItem(item.id)}
            <button
              class="cp-item"
              class:on={idx === selected}
              role="option"
              aria-selected={idx === selected}
              onclick={() => run(item)}
              onpointerenter={() => { selected = idx; }}
            >
              <span class={`cp-kind ${item.group}`}>{item.group === "nav" ? "VIEW" : item.group === "asset" ? "ASSET" : "ACT"}</span>
              <span class="cp-label">{item.label}</span>
              <span class="cp-hint f-mono">{item.hint}</span>
            </button>
          {/each}
        {/each}
      {/if}
    </div>

    <footer class="cp-foot f-mono">{t("palette_hint")}</footer>
  </div>
{/if}

<style>
  .cp-backdrop {
    position: fixed; inset: 0; z-index: 190;
    border: none; background: rgba(6, 5, 4, 0.58); cursor: default;
  }
  .cp-panel {
    position: fixed; z-index: 191; left: 50%; top: 12vh; transform: translateX(-50%);
    width: min(620px, calc(100vw - 80px)); max-height: 66vh;
    display: flex; flex-direction: column;
    background: var(--bg-1); border: 1px solid var(--l-g);
    box-shadow: 0 24px 80px rgba(0,0,0,0.5);
    animation: cp-in 0.16s ease both;
  }
  @keyframes cp-in { from { opacity: 0; transform: translateX(-50%) translateY(5px); } to { opacity: 1; transform: translateX(-50%); } }

  .cp-search {
    display: flex; align-items: center; gap: 9px; height: 42px;
    padding: 0 14px; border-bottom: 1px solid var(--l-1); background: var(--bg-0);
  }
  .cp-mark { color: var(--gold); font-size: 14px; }
  .cp-input {
    flex: 1; border: none; background: transparent; color: var(--t-1);
    font-family: var(--font-serif); font-size: 13px; outline: none;
  }
  .cp-input::placeholder { color: var(--t-4); }
  .cp-kbd {
    font-size: 9px; color: var(--t-4); border: 1px solid var(--l-1);
    padding: 1px 4px; border-radius: 2px;
  }

  .cp-results { overflow-y: auto; padding: 5px 0 8px; }
  .cp-group-title {
    font-size: 8.5px; letter-spacing: 0.14em; color: var(--gold);
    padding: 7px 14px 3px;
  }
  .cp-item {
    width: 100%; display: flex; align-items: center; gap: 9px;
    border: none; border-left: 2px solid transparent; background: transparent;
    padding: 5px 14px; cursor: pointer; text-align: left;
  }
  .cp-item.on { background: var(--act); border-left-color: var(--gold); }
  .cp-kind {
    font-family: var(--font-mono); font-size: 8px; letter-spacing: 0.06em;
    width: 38px; flex-shrink: 0; color: var(--t-4);
  }
  .cp-kind.nav { color: var(--gold); }
  .cp-kind.asset { color: var(--ok); }
  .cp-kind.action { color: var(--warn); }
  .cp-label { font-size: 12px; color: var(--t-2); flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .cp-item.on .cp-label { color: var(--t-1); }
  .cp-hint { font-size: 11px; color: var(--t-3); flex-shrink: 0; line-height: 1.45; }
  .cp-empty { padding: 22px 14px; font-size: 11.5px; color: var(--t-3); }
  .cp-empty-meta { margin-left: 8px; font-size: 11px; color: var(--t-3); letter-spacing: 0.04em; line-height: 1.45; }
  .cp-foot {
    padding: 6px 14px; border-top: 1px solid var(--l-1); background: var(--bg-0);
    font-size: 11px; color: var(--t-3); line-height: 1.45;
  }
</style>
