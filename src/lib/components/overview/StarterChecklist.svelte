<!-- Anchor Vault · 首页 4 步静默起步清单（纯内存会话态，零本地存储，完成或隐藏即彻底退场） -->
<script lang="ts">
  import {
    appState,
    dismissStarterChecklist,
    openQuickAdd,
    openSecurityAudit,
    setEmergencyKitStatus,
    showToast,
    togglePrivacyMask,
  } from "../../stores/appState.svelte";
  import { confirmEmergencyKitVerified } from "../../ipc/r5TrustBridge";
  import { openTarget } from "../../stores/navigationStore.svelte";
  import { hasTauriRuntime, vaultStore } from "../../stores/vaultStore.svelte";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  let { onGuideCopy }: { onGuideCopy?: () => void } = $props();

  const zh = $derived(appState.lang === "zh");

  const step1Done = $derived(
    hasTauriRuntime()
      ? vaultStore.entities.length > 0 || vaultStore.essentials.length > 0
      : vaultStore.entities.length > 0 || vaultStore.quickAccounts.length > 0,
  );
  const step2Done = $derived(clipboardLease.seq > 0 || appState.copyPulseSeq > 0);
  const step3Done = $derived(
    appState.maskPulseSeq > 0 || appState.mask || appState.maskingMode === "full",
  );
  const step4Done = $derived(
    vaultStore.mailChannels.length > 0 || appState.starterAuditOpened,
  );

  const doneCount = $derived(
    (step1Done ? 1 : 0) + (step2Done ? 1 : 0) + (step3Done ? 1 : 0) + (step4Done ? 1 : 0),
  );
  const allDone = $derived(doneCount === 4);
  const progressPct = $derived(Math.round((doneCount / 4) * 100));
  const needsEmergencyKitConfirm = $derived(
    Boolean(
      appState.emergencyKitStatus?.exported_at_ms &&
        !appState.emergencyKitStatus?.verified_at_ms,
    ),
  );
  let kitConfirmBusy = $state(false);

  async function handleConfirmKit(): Promise<void> {
    if (kitConfirmBusy) return;
    kitConfirmBusy = true;
    try {
      const res = await confirmEmergencyKitVerified();
      setEmergencyKitStatus(res);
      showToast(zh ? "已完成急救卡备份确认" : "Emergency kit backup confirmed");
    } catch {
      showToast(zh ? "确认失败，请稍后重试" : "Confirmation failed");
    } finally {
      kitConfirmBusy = false;
    }
  }
</script>

{#if !appState.locked && !appState.starterChecklistDismissed && (!allDone || needsEmergencyKitConfirm)}
  <section
    class="sc-guide"
    data-starter-checklist="true"
    data-starter-done-count={doneCount}
    aria-label={zh ? "起步清单" : "Starter Guide"}
  >
    <header class="sc-head">
      <div class="sc-head-left">
        <span class="sc-title">{zh ? "起步清单" : "Starter Guide"}</span>
        <span class="sc-count f-mono">{doneCount} / 4</span>
        <div class="sc-track" aria-hidden="true">
          <div class="sc-fill" style:width={`${progressPct}%`}></div>
        </div>
      </div>

      <div class="sc-head-right">
        <button
          type="button"
          class="sc-ctrl-btn"
          aria-expanded={!appState.starterChecklistCollapsed}
          onclick={() => {
            appState.starterChecklistCollapsed = !appState.starterChecklistCollapsed;
          }}
        >
          {appState.starterChecklistCollapsed
            ? (zh ? "展开" : "Expand")
            : (zh ? "收起" : "Collapse")}
        </button>
        <button
          type="button"
          class="sc-ctrl-btn sc-hide-btn"
          aria-label={zh ? "隐藏起步清单" : "Hide starter guide"}
          title={zh ? "隐藏起步清单" : "Hide starter guide"}
          onclick={dismissStarterChecklist}
        >
          {zh ? "隐藏" : "Hide"}
        </button>
      </div>
    </header>

    {#if !appState.starterChecklistCollapsed}
      <div class="sc-grid" role="list">
        <div class="sc-item" class:done={step1Done} role="listitem">
          <span class="sc-badge f-mono" class:done={step1Done} aria-hidden="true">
            {#if step1Done}
              <VaultIcon name="check" size={11} />
            {:else}
              01
            {/if}
          </span>
          <span class="sc-label">{zh ? "存首条凭据" : "Add first credential"}</span>
          {#if !step1Done}
            <button
              type="button"
              class="sc-act-btn sc-act-gold"
              title={zh ? "打开极速录入" : "Open Quick Add"}
              onclick={() => {
                openQuickAdd({
                  prefillProfileId:
                    appState.activeProfileId === "all" ? undefined : appState.activeProfileId,
                });
              }}
            >
              {zh ? "速录" : "Add"}
            </button>
          {/if}
        </div>

        <div class="sc-item" class:done={step2Done} role="listitem">
          <span class="sc-badge f-mono" class:done={step2Done} aria-hidden="true">
            {#if step2Done}
              <VaultIcon name="check" size={11} />
            {:else}
              02
            {/if}
          </span>
          <span
            class="sc-label"
            title={zh ? "按 ⌘K / Ctrl+K 全局检索凭据，点击复制体验 30 秒自动清空" : "Press ⌘K / Ctrl+K to search and click copy for 30s auto-clear"}
          >{zh ? "快搜并试隐私复制" : "Search & private copy"}</span>
          {#if !step2Done}
            <button
              type="button"
              class="sc-act-btn"
              title={zh ? "按 ⌘K / Ctrl+K 全局检索后点击复制，体验 30 秒自动清空" : "Search via ⌘K / Ctrl+K and try 30s auto-clear copy"}
              onclick={() => {
                onGuideCopy?.();
              }}
            >
              {zh ? "去试用" : "Try"}
            </button>
          {/if}
        </div>

        <div class="sc-item" class:done={step3Done} role="listitem">
          <span class="sc-badge f-mono" class:done={step3Done} aria-hidden="true">
            {#if step3Done}
              <VaultIcon name="check" size={11} />
            {:else}
              03
            {/if}
          </span>
          <span class="sc-label">{zh ? "试一键防窥" : "Try privacy mask"}</span>
          {#if !step3Done}
            <button
              type="button"
              class="sc-act-btn"
              title={zh ? "切换全防窥掩码" : "Toggle full privacy mask"}
              onclick={togglePrivacyMask}
            >
              {zh ? "试防窥" : "Mask"}
            </button>
          {/if}
        </div>

        <div class="sc-item" class:done={step4Done} role="listitem">
          <span class="sc-badge f-mono" class:done={step4Done} aria-hidden="true">
            {#if step4Done}
              <VaultIcon name="check" size={11} />
            {:else}
              04
            {/if}
          </span>
          <span class="sc-label">{zh ? "体检或配对助手" : "Audit or pair tool"}</span>
          {#if !step4Done}
            <div class="sc-multi-acts">
              <button
                type="button"
                class="sc-act-btn"
                title={zh ? "打开安全体检" : "Open Security Audit"}
                onclick={openSecurityAudit}
              >
                {zh ? "体检" : "Audit"}
              </button>
              <button
                type="button"
                class="sc-act-btn"
                title={zh ? "打开底部控制台配对本地编码工具" : "Open console to pair coding tool"}
                onclick={() => {
                  appState.consoleOpen = true;
                  appState.consoleTab = "mcp";
                }}
              >
                {zh ? "配对助手" : "Pair Tool"}
              </button>
            </div>
          {/if}
        </div>

        {#if needsEmergencyKitConfirm}
          <div class="sc-item" role="listitem" data-starter-emergency-kit="true">
            <span class="sc-badge f-mono" aria-hidden="true">05</span>
            <span class="sc-label">{zh ? "确认急救卡备份" : "Confirm emergency kit"}</span>
            <div class="sc-multi-acts">
              <button
                type="button"
                class="sc-act-btn sc-act-gold"
                disabled={kitConfirmBusy}
                onclick={() => void handleConfirmKit()}
              >
                {zh ? "我已核验" : "Confirm"}
              </button>
              <button
                type="button"
                class="sc-act-btn"
                onclick={() => openTarget({ drawer: "settings", settingsFocusSection: "00" })}
              >
                {zh ? "重印" : "Reprint"}
              </button>
            </div>
          </div>
        {/if}
      </div>
    {/if}
  </section>
{/if}

<style>
  .sc-guide {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 8px 12px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-2);
  }

  .sc-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    min-height: 22px;
  }

  .sc-head-left {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
    flex: 1;
  }

  .sc-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
  }

  .sc-count {
    font-size: 11px;
    color: var(--gold);
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
  }

  .sc-track {
    flex: 1;
    max-width: 160px;
    height: 3px;
    border-radius: 5px;
    background: var(--l-1);
    overflow: hidden;
  }

  .sc-fill {
    height: 100%;
    border-radius: 5px;
    background: var(--gold);
    transition: width 180ms ease;
  }

  .sc-head-right {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }

  .sc-ctrl-btn {
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-3);
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 5px;
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
  }

  .sc-ctrl-btn:hover {
    border-color: var(--l-g);
    color: var(--t-1);
    background: var(--bg-in);
  }

  .sc-hide-btn {
    border-color: transparent;
    color: var(--t-4);
  }

  .sc-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 6px 8px;
  }

  .sc-item {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 6px 9px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-in);
    min-width: 0;
  }

  .sc-item.done {
    opacity: 0.62;
    border-color: transparent;
  }

  .sc-badge {
    width: 20px;
    height: 20px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--l-1);
    border-radius: 5px;
    font-size: 10px;
    font-variant-numeric: tabular-nums;
    color: var(--t-3);
    flex-shrink: 0;
  }

  .sc-badge.done {
    border-color: var(--ok);
    color: var(--ok);
  }

  .sc-label {
    font-size: 12px;
    color: var(--t-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 1;
    min-width: 0;
  }

  .sc-item.done .sc-label {
    color: var(--t-4);
    text-decoration: line-through;
  }

  .sc-multi-acts {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }

  .sc-act-btn {
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 5px;
    cursor: pointer;
    flex-shrink: 0;
    transition: border-color 140ms ease, color 140ms ease, background-color 140ms ease;
  }

  .sc-act-btn:hover {
    border-color: var(--l-g);
    color: var(--gold);
  }

  .sc-act-gold {
    border-color: var(--l-g);
    color: var(--gold);
  }

  :global([data-theme="light"]) .sc-guide {
    background: #FAF7F0;
    border-color: rgba(26, 25, 23, 0.08);
  }

  :global([data-theme="light"]) .sc-item {
    background: rgba(26, 25, 23, 0.03);
    border-color: rgba(26, 25, 23, 0.08);
  }

  @media (max-width: 720px) {
    .sc-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
