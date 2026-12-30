<!-- WO-UX-D3-01 · 离线证件隐私单右抽屉轻壳（activeDrawer=document_privacy）
     仅保留 OverlayCoordinator / Esc 退栈 / 关闭与锁屏清零；三项工具统一挂载 DocumentPrivacyToolkit 唯一真源。 -->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import {
    closeDrawer,
    navigationStore,
    registerEscHandler,
  } from "../../stores/navigationStore.svelte";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import VaultIcon from "../VaultIcon.svelte";
  import DocumentPrivacyToolkit from "./DocumentPrivacyToolkit.svelte";

  const OVERLAY_ID = "document-privacy-drawer";
  const zh = $derived(appState.lang === "zh");
  const isOpen = $derived(
    navigationStore.activeDrawer === "document_privacy" && !appState.privacyCurtainActive,
  );
  const drawerOpen = $derived(isOpen && !appState.locked);

  let drawerEl = $state<HTMLElement | null>(null);
  let toolkitRef = $state<{ clearSensitive: () => void } | null>(null);

  function closePrivacyDrawer(): void {
    toolkitRef?.clearSensitive();
    closeDrawer(true);
  }

  $effect(() => {
    if (!drawerOpen) toolkitRef?.clearSensitive();
  });

  $effect(() => {
    if (!drawerOpen) return;
    const tok = sharedOverlayCoordinator.pushOverlay({
      id: OVERLAY_ID,
      containerEl: drawerEl,
      triggersStageRetreat: false,
      onRequestClose: () => closePrivacyDrawer(),
    });
    const unregisterEsc = registerEscHandler(OVERLAY_ID, () => {
      closePrivacyDrawer();
      return true;
    });
    return () => {
      unregisterEsc();
      sharedOverlayCoordinator.popOverlay(OVERLAY_ID, tok);
    };
  });

  onDestroy(() => {
    toolkitRef?.clearSensitive();
  });
</script>

{#if drawerOpen}
  <div class="dpd-backdrop" role="presentation" onclick={closePrivacyDrawer}></div>
  <div
    bind:this={drawerEl}
    class="dpd-drawer"
    role="dialog"
    aria-modal="true"
    tabindex="-1"
    aria-label={zh ? "离线证件隐私工具箱" : "Offline document privacy toolbox"}
    data-document-privacy-drawer="true"
  >
    <header class="dpd-head">
      <div class="dpd-head-l">
        <span class="dpd-kicker f-mono">{zh ? "纯离线 · 零外连" : "OFFLINE · ZERO NETWORK"}</span>
        <h2>{zh ? "证件隐私工具箱" : "Document privacy toolbox"}</h2>
      </div>
      <button
        type="button"
        class="dpd-close"
        onclick={closePrivacyDrawer}
        aria-label={zh ? "关闭" : "Close"}
      >
        <VaultIcon name="close" size={14} />
      </button>
    </header>

    <div class="dpd-body">
      <DocumentPrivacyToolkit bind:this={toolkitRef} active={isOpen && !appState.locked} initialTool={navigationStore.documentPrivacyTool} />
    </div>
  </div>
{/if}

<style>
  .dpd-backdrop {
    position: fixed;
    inset: 0;
    z-index: 190;
    background: var(--drawer-scrim);
  }
  .dpd-drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    width: min(460px, 92vw);
    z-index: 192;
    display: flex;
    flex-direction: column;
    background: var(--bg-1);
    border-left: 1px solid var(--l-g);
    color: var(--t-1);
  }
  .dpd-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px 10px;
    border-bottom: 1px solid var(--l-1);
  }
  .dpd-head-l {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .dpd-kicker {
    font-size: 10.5px;
    letter-spacing: 0.08em;
    color: var(--gold);
  }
  .dpd-head h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
  }
  .dpd-close {
    width: 28px;
    height: 28px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    flex-shrink: 0;
  }
  .dpd-close:hover {
    border-color: var(--l-g);
    color: var(--t-1);
  }
  .dpd-body {
    flex: 1;
    overflow-y: auto;
    padding: 14px 16px 20px;
    min-height: 0;
  }
</style>
