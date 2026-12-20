<!-- Anchor Vault v0.8 · Phase 0 · 全局快捷键浮层（去重 + 统一术语 + 暗幕遮罩） -->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState } from "../stores/appState.svelte";
  import { sharedOverlayCoordinator } from "../shared-ux/shared-ui";
  import { t } from "../i18n";
  import VaultIcon from "./VaultIcon.svelte";

  let isMac = $state(false);
  let panelEl = $state<HTMLElement | null>(null);
  onMount(() => {
    isMac = /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent);
  });

  function close() {
    appState.keymapOpen = false;
  }

  $effect(() => {
    if (appState.keymapOpen && !appState.locked && !appState.privacyCurtainActive) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "keymap-overlay",
        containerEl: panelEl,
        triggersStageRetreat: false,
        onRequestClose: close,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("keymap-overlay", tok);
      };
    }
  });

  interface KeyRow { label: string; mac: string[]; win: string[]; note?: string }
  interface Section { title: string; rows: KeyRow[] }

  const sections = $derived<Section[]>([
    {
      title: t("keymap_global"),
      rows: [
        { label: t("k_search"), mac: ["⌘", "K"], win: ["Ctrl", "K"] },
        { label: t("k_console"), mac: ["⌘", "J"], win: ["Ctrl", "J"] },
        { label: t("k_view"), mac: ["⌘", "1…5"], win: ["Ctrl", "1…5"] },
        { label: t("k_keymap"), mac: ["⌘", "/"], win: ["Ctrl", "/"] },
        { label: t("k_otp"), mac: ["⌘", "⇧", "C"], win: ["Ctrl", "Shift", "C"] },
      ],
    },
    {
      title: t("keymap_console"),
      rows: [
        { label: t("k_tab"), mac: ["⌘", "⇧", "1…3"], win: ["Ctrl", "Shift", "1…3"] },
        { label: t("cmd_run"), mac: ["Enter"], win: ["Enter"] },
        { label: t("k_undo"), mac: ["⌘", "Z"], win: ["Ctrl", "Z"] },
      ],
    },
    {
      title: t("keymap_graph"),
      rows: [
        { label: t("k_altpin"), mac: ["Alt", "Click"], win: ["Alt", "Click"] },
        { label: t("k_shiftdrag"), mac: ["Shift", "Drag"], win: ["Shift", "Drag"] },
        { label: t("k_wheel"), mac: ["Scroll"], win: ["Scroll"] },
        { label: t("k_drag"), mac: ["Drag"], win: ["Drag"] },
        { label: t("k_dblclick"), mac: ["Double", "Click"], win: ["Double", "Click"] },
        { label: t("k_fit"), mac: ["F"], win: ["F"] },
      ],
    },
    {
      title: t("keymap_security"),
      rows: [
        { label: t("k_mask"), mac: ["⌘", "."], win: ["Ctrl", "Alt", "L"] },
        { label: t("k_lock"), mac: ["⌘", "L"], win: ["Ctrl", "L"] },
        { label: t("k_escape"), mac: ["Esc"], win: ["Esc"] },
      ],
    },
  ]);

  function caps(row: KeyRow): string[] {
    return isMac ? row.mac : row.win;
  }
</script>

{#if appState.keymapOpen && !appState.locked && !appState.privacyCurtainActive}
  <button class="km-backdrop" aria-label={t("keymap_close")} onclick={close}></button>
  <div bind:this={panelEl} class="km-panel" role="dialog" aria-modal="true" aria-label={t("keymap_title")} tabindex="-1">
    <header class="km-head">
      <div class="km-title-wrap">
        <strong class="f-serif">{t("keymap_title")}</strong>
        <span class="km-sub">{t("keymap_sub")}</span>
      </div>
      <div class="km-head-right">
        <span class="tag tag-g f-mono">{isMac ? t("keymap_os_mac") : t("keymap_os_win")}</span>
        <button class="ico-btn" onclick={close} aria-label={t("keymap_close")} title={t("keymap_close")}>
          <VaultIcon name="close" size={14} />
        </button>
      </div>
    </header>

    <div class="km-body">
      {#each sections as section (section.title)}
        <div class="km-section">
          <div class="km-section-title">{section.title}</div>
          {#each section.rows as row (row.label)}
            <div class="km-row">
              <span class="km-label">{row.label}</span>
              <span class="km-keys">
                {#each caps(row) as cap (cap)}
                  <kbd class="f-mono">{cap}</kbd>
                {/each}
              </span>
            </div>
          {/each}
        </div>
      {/each}
    </div>

    <footer class="km-foot">
      <span>{t("keymap_custom")}</span>
      <span class="f-mono">Esc</span>
    </footer>
  </div>
{/if}

<style>
  .km-backdrop {
    position: fixed; inset: 0; z-index: 210;
    border: none; background: var(--drawer-scrim); cursor: default;
  }
  .km-panel {
    position: fixed; z-index: 211; left: 50%; top: 10vh; transform: translateX(-50%);
    width: min(760px, calc(100vw - 64px)); max-height: 78vh;
    display: flex; flex-direction: column;
    background: var(--bg-1); border: 1px solid var(--l-g); border-radius: var(--radius-layer);
    box-shadow: 0 24px 80px rgba(0, 0, 0, 0.5);
    animation: km-in 180ms var(--ease-vault) both;
  }
  @keyframes km-in {
    from { opacity: 0; transform: translateX(-50%) translateY(6px); }
    to   { opacity: 1; transform: translateX(-50%) translateY(0); }
  }

  .km-head {
    display: flex; align-items: flex-start; justify-content: space-between; gap: 14px;
    padding: 14px 18px 12px; border-bottom: 1px solid var(--l-1); background: var(--bg-0);
  }
  .km-title-wrap { display: flex; flex-direction: column; gap: 3px; }
  .km-title-wrap strong { font-size: 1.08rem; font-weight: 600; color: var(--t-1); letter-spacing: 0.03em; }
  .km-sub { font-size: 0.85rem; color: var(--t-3); line-height: 1.45; }
  .km-head-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }

  .km-body {
    overflow-y: auto; padding: 6px 18px 14px;
    display: grid; grid-template-columns: 1fr 1fr; gap: 4px 28px;
  }
  .km-section { padding-top: 10px; }
  .km-section-title {
    font-size: 0.82rem; font-weight: 600; letter-spacing: 0.06em; color: var(--gold);
    padding-bottom: 5px; border-bottom: 1px solid var(--l-1); margin-bottom: 2px;
  }
  .km-row {
    display: flex; align-items: center; justify-content: space-between; gap: 10px;
    min-height: 32px; border-bottom: 1px solid var(--l-1);
  }
  .km-label { font-size: 0.9rem; color: var(--t-2); }
  .km-keys  { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }
  kbd {
    display: inline-flex; align-items: center; justify-content: center;
    font-family: var(--font-mono); font-size: 0.82rem; color: var(--t-1);
    background: var(--bg-in); border: 1px solid var(--l-2); border-bottom-color: var(--l-g);
    border-radius: 5px; padding: 1px 6px; min-width: 22px; text-align: center;
    line-height: 1.4;
  }

  .km-foot {
    display: flex; align-items: center; justify-content: space-between; gap: 12px;
    padding: 9px 18px; border-top: 1px solid var(--l-1); background: var(--bg-0);
    font-size: 0.82rem; color: var(--t-3);
  }
</style>
