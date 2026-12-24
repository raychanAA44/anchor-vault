<!-- WO-UX-D3-01 · R6 设置安全页签薄壳折叠段
     直接组合 LedgerSpendGuardCard（embedded）与 DocumentPrivacyToolkit，业务逻辑零重复。 -->
<script lang="ts">
  import { untrack } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { navigationStore } from "../../stores/navigationStore.svelte";
  import LedgerSpendGuardCard from "../vault/LedgerSpendGuardCard.svelte";
  import DocumentPrivacyToolkit from "../vault/DocumentPrivacyToolkit.svelte";

  const zh = $derived(appState.lang === "zh");
  let open = $state(false);

  $effect(() => {
    if (
      navigationStore.activeDrawer === "settings" &&
      navigationStore.settingsFocusSection === "r6-spend-privacy" &&
      !appState.locked
    ) {
      untrack(() => {
        if (!open) open = true;
      });
    }
  });

  $effect(() => {
    if (appState.locked) open = false;
  });

  function toggleOpen(): void {
    open = !open;
  }
</script>

<section class="r6-sec" data-section="r6-spend-privacy">
  <button type="button" class="r6-head" onclick={toggleOpen} aria-expanded={open}>
    <span class="r6-title">{zh ? "消费护栏与证件隐私" : "Spend guard & document privacy"}</span>
    <span class="f-mono r6-go">{open ? "—" : "+"}</span>
  </button>

  {#if open}
    <div class="r6-body">
      <LedgerSpendGuardCard embedded={true} defaultExpanded={true} />
      <DocumentPrivacyToolkit active={open && !appState.locked} compact={true} />
    </div>
  {/if}
</section>

<style>
  .r6-sec {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding-bottom: 14px;
    border-bottom: 1px solid var(--l-1);
  }
  .r6-head {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
    border: none;
    border-radius: 8px;
    background: transparent;
    padding: 6px 8px;
    cursor: pointer;
    text-align: left;
  }
  .r6-head:hover {
    background: var(--hov);
  }
  .r6-title {
    font-size: 13.5px;
    font-weight: 600;
    font-family: var(--font-serif);
    color: var(--t-1);
    letter-spacing: 0.01em;
    line-height: 1.45;
  }
  .r6-go {
    font-size: 11.5px;
    color: var(--t-4);
  }
  .r6-body {
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-width: 0;
  }
</style>
