<!-- Anchor Vault v0.8 · R6.2 首页 L3 按需拉起的安全体检修复抽屉
     消费 securityAudit.ts 真实 items[]，严禁假告警；支持 Esc 退栈关闭与双主题高对比。
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState, closeSecurityAudit, openQuickAdd } from "../stores/appState.svelte";
  import { registerEscHandler } from "../stores/navigationStore.svelte";
  import { computeVaultSecurityAudit } from "../stores/vaultStore.svelte";
  import { securityAuditLevelLabel } from "../i18n";
  import VaultIcon from "./VaultIcon.svelte";
  import type { SecurityAuditItem } from "../types";

  const zh = $derived(appState.lang === "zh");
  const report = $derived(computeVaultSecurityAudit(appState.activeProfileId, appState.lang));

  function handleAction(item: SecurityAuditItem) {
    closeSecurityAudit();
    if (item.rule_id === "card-expiry") {
      appState.page = "vault";
      return;
    }
    if (item.rule_id === "weak-password" || item.rule_id === "reused-password") {
      openQuickAdd({
        prefillProfileId: appState.activeProfileId === "all" ? undefined : appState.activeProfileId,
      });
      return;
    }
    appState.page = "vault";
  }

  onMount(() => {
    const unregister = registerEscHandler("security-audit-drawer", () => {
      if (!appState.securityAuditOpen) return false;
      closeSecurityAudit();
      return true;
    });
    return unregister;
  });
</script>

{#if appState.securityAuditOpen}
  <div class="sa-backdrop" role="presentation" onclick={(e) => { if (e.target === e.currentTarget) closeSecurityAudit(); }}>
    <div
      class="sa-drawer"
      data-security-audit-drawer="true"
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      aria-label={zh ? "本地安全体检" : "Local Security Audit"}
    >
      <header class="sa-head">
        <div class="sa-head-l">
          <VaultIcon name="shield" size={16} />
          <div>
            <h3>{zh ? "本地安全体检" : "Local Security Audit"}</h3>
            <div class="sa-sub f-mono">
              {zh ? `评分 ${report.signal.score}` : `Score ${report.signal.score}`} · {securityAuditLevelLabel(report.signal.level, appState.lang)}
            </div>
          </div>
        </div>
        <button
          type="button"
          class="sa-close"
          onclick={closeSecurityAudit}
          aria-label={zh ? "关闭体检抽屉" : "Close audit drawer"}
        >
          <VaultIcon name="close" size={14} />
        </button>
      </header>

      <div class="sa-summary">
        <div class="sa-score f-mono" class:is-crit={report.signal.level === "critical"} class:is-attn={report.signal.level === "attention"}>
          {report.signal.score}
        </div>
        <div class="sa-sum-meta">
          <div class="sa-sum-t">{report.signal.top_issue_label}</div>
          <div class="sa-sum-k f-mono">
            {zh ? `${report.items.length} 项真实检出 · ${report.evaluated_rules.length} 条本地规则` : `${report.items.length} findings · ${report.evaluated_rules.length} local rules`}
          </div>
        </div>
      </div>

      <div class="sa-body">
        {#if report.items.length === 0}
          <div class="sa-empty">
            <VaultIcon name="check" size={18} />
            <span>{zh ? "当前档案未发现弱密码、复用或过期卡风险" : "No weak passwords, reuse, or expired cards detected"}</span>
          </div>
        {:else}
          {#each report.items as item (item.id)}
            <article class="sa-item" class:sev-high={item.severity === "high"} class:sev-med={item.severity === "medium"}>
              <div class="sa-item-top">
                <span class="sa-sev f-mono">
                  {item.severity === "high" ? (zh ? "高危" : "HIGH") : item.severity === "medium" ? (zh ? "中危" : "MED") : (zh ? "提示" : "LOW")}
                </span>
                <span class="sa-item-title">{item.title}</span>
              </div>
              <p class="sa-item-detail">{item.detail}</p>
              <div class="sa-item-foot">
                <span class="sa-item-ent f-mono">{item.entity_name ?? "—"}</span>
                <button type="button" class="sa-act-btn" onclick={() => handleAction(item)}>
                  <span>{item.action_label ?? (zh ? "去处理" : "Resolve")}</span>
                  <VaultIcon name="arrow_right" size={11} />
                </button>
              </div>
            </article>
          {/each}
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .sa-backdrop {
    position: fixed;
    inset: 0;
    z-index: 64;
    background: rgba(10, 9, 8, 0.56);
    display: flex;
    justify-content: flex-end;
  }
  :global([data-theme="light"]) .sa-backdrop {
    background: rgba(29, 27, 23, 0.34);
  }

  .sa-drawer {
    width: 420px;
    max-width: 92vw;
    height: 100%;
    background: var(--bg-1);
    border-left: 1px solid var(--l-1);
    display: flex;
    flex-direction: column;
    color: var(--t-1);
  }
  :global([data-theme="light"]) .sa-drawer {
    background: #f6f2e9;
    border-left: 1.5px solid #1d1b17;
  }

  .sa-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px;
    border-bottom: 1px solid var(--l-1);
  }
  .sa-head-l {
    display: flex;
    align-items: center;
    gap: 10px;
    color: var(--gold);
  }
  .sa-head h3 {
    margin: 0;
    font-size: 0.96rem;
    font-weight: 700;
    color: var(--t-1);
  }
  .sa-sub {
    font-size: 0.74rem;
    color: var(--t-3);
    margin-top: 2px;
  }
  .sa-close {
    width: 28px;
    height: 28px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--l-1);
    background: var(--bg-2);
    color: var(--t-2);
    border-radius: 3px;
    cursor: pointer;
  }

  .sa-summary {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 12px 16px;
    background: var(--bg-0);
    border-bottom: 1px solid var(--l-1);
  }
  :global([data-theme="light"]) .sa-summary {
    background: #efe9dc;
    border-bottom-color: #2a2620;
  }
  .sa-score {
    width: 46px;
    height: 46px;
    border-radius: 6px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 1.15rem;
    font-weight: 700;
    border: 1px solid var(--ok);
    color: var(--ok);
    background: color-mix(in srgb, var(--ok) 12%, transparent);
    flex-shrink: 0;
  }
  .sa-score.is-attn {
    border-color: var(--warn);
    color: var(--warn);
    background: color-mix(in srgb, var(--warn) 12%, transparent);
  }
  .sa-score.is-crit {
    border-color: var(--err);
    color: var(--err);
    background: color-mix(in srgb, var(--err) 12%, transparent);
  }
  .sa-sum-t {
    font-size: 0.88rem;
    font-weight: 600;
    color: var(--t-1);
  }
  .sa-sum-k {
    font-size: 0.74rem;
    color: var(--t-3);
    margin-top: 3px;
  }

  .sa-body {
    flex: 1;
    overflow-y: auto;
    padding: 14px 16px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .sa-empty {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 18px;
    border: 1px solid var(--ok);
    color: var(--ok);
    border-radius: 4px;
    font-size: 0.85rem;
  }

  .sa-item {
    border: 1px solid var(--l-1);
    border-left: 3px solid var(--t-4);
    background: var(--bg-2);
    border-radius: 4px;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  :global([data-theme="light"]) .sa-item {
    background: #fffdf8;
    border-color: #2a2620;
    box-shadow: 2px 2px 0 #1d1b17;
  }
  .sa-item.sev-high {
    border-left-color: var(--err);
  }
  .sa-item.sev-med {
    border-left-color: var(--warn);
  }
  .sa-item-top {
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .sa-sev {
    font-size: 0.7rem;
    font-weight: 700;
    padding: 1px 5px;
    border-radius: 2px;
    border: 1px solid currentColor;
  }
  .sa-item.sev-high .sa-sev { color: var(--err); }
  .sa-item.sev-med .sa-sev { color: var(--warn); }
  .sa-item-title {
    font-size: 0.86rem;
    font-weight: 600;
    color: var(--t-1);
  }
  .sa-item-detail {
    margin: 0;
    font-size: 0.78rem;
    line-height: 1.45;
    color: var(--t-3);
  }
  .sa-item-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-top: 2px;
  }
  .sa-item-ent {
    font-size: 0.74rem;
    color: var(--t-3);
  }
  .sa-act-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 9px;
    border-radius: 3px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 0.75rem;
    cursor: pointer;
  }
  .sa-act-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }
</style>
