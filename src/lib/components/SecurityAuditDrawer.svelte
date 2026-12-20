<!-- Anchor Vault v0.8 · R7-B 本地安全体检与秩序收束抽屉
     - 顶部挂载 6 轴瑞士天文台风格 SecurityChronometerRadar（纯内联 SVG，双主题光学分流）
     - 完整接入 shared-ux/shared-ui 五态处置引擎（严禁对未修复项提供伪「已解决」按钮，仅支持「接受风险」「延期 30 天」与真修复跳转）
     - 反伪清零不变量：snapshot_hash 漂移或 deferred_until 到期自动复现为 needs_action
     - 待处理项归零瞬间：触发单次 T4=360ms EquilibriumSweep + dispatchBehavior("resolve")（尊重 Sound Off）
-->
<script lang="ts">
  import { onMount, untrack } from "svelte";
  import {
    appState,
    closeSecurityAudit,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../stores/appState.svelte";
  import {
    dispatchBehavior,
    EquilibriumSweep,
    sharedOverlayCoordinator,
    StaticNumericTransition,
  } from "../shared-ux/shared-ui";
  import { registerEscHandler } from "../stores/navigationStore.svelte";
  import { computeVaultSecurityAudit } from "../stores/vaultStore.svelte";
  import {
    applyAuditDisposition,
    auditDispositionState,
    clearAuditDisposition,
    getAuditNowMs,
    resolveFindingDisposition,
    summarizeVaultDispositions,
  } from "../stores/auditDispositionStore.svelte";
  import {
    nhiState,
    openNhiRotationModal,
    openVaultNhiDetail,
    refreshNhiAudit,
  } from "../stores/nhiState.svelte";
  import type { NhiAuditFindingDto } from "../ipc/r5NhiBridge";
  import { securityAuditLevelLabel } from "../i18n";
  import VaultIcon from "./VaultIcon.svelte";
  import SecurityChronometerRadar, {
    type RadarAxisPoint,
  } from "./audit/SecurityChronometerRadar.svelte";
  import type { SecurityAuditItem } from "../types";

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  let drawerEl = $state<HTMLElement | null>(null);
  let sweepActive = $state(false);
  let sweepKey = $state(0);
  let prevNeedsAction = $state<number | null>(null);

  $effect(() => {
    if (appState.securityAuditOpen) {
      if (!appState.locked) {
        void refreshNhiAudit();
      }
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "security-audit-drawer",
        containerEl: drawerEl,
        triggersStageRetreat: true,
        onRequestClose: closeSecurityAudit,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("security-audit-drawer", tok);
      };
    }
  });

  const report = $derived(computeVaultSecurityAudit(appState.activeProfileId, appState.lang));

  const nhiFindings = $derived(nhiState.auditReport?.findings ?? []);

  const nhiFindingByItemId = $derived.by(() => {
    const map = new Map<string, NhiAuditFindingDto>();
    for (const f of nhiFindings) {
      map.set(`nhi:${f.identity_id}:${f.risk_kind}`, f);
    }
    return map;
  });

  const nhiAuditItems = $derived.by<SecurityAuditItem[]>(() => {
    return nhiFindings.map((f) => ({
      id: `nhi:${f.identity_id}:${f.risk_kind}`,
      rule_id: "dim_7_nhi_governance",
      severity: f.severity === "Err" ? "high" : "medium",
      title: f.title,
      detail: f.detail,
      entity_id: f.owner_entity_id ?? f.identity_id,
      entity_name: `${f.display_name} · ${f.issuer}`,
      action_label: zh ? "查看台账" : "Inspect NHI",
    }));
  });

  const combinedItems = $derived<SecurityAuditItem[]>([
    ...report.items,
    ...nhiAuditItems,
  ]);

  const evaluatedRulesCount = $derived(report.evaluated_rules.length + 1);

  // Reactive evaluation tied to auditDispositionState
  const enrichedItems = $derived.by(() => {
    void auditDispositionState.dispositions;
    const nowMs = getAuditNowMs();
    return combinedItems.map((item) => ({
      item,
      effective: resolveFindingDisposition(item, nowMs),
    }));
  });

  const summary = $derived.by(() => {
    void auditDispositionState.dispositions;
    return summarizeVaultDispositions(combinedItems, getAuditNowMs());
  });

  const effectiveScore = $derived.by(() => {
    let penalty = 0;
    for (const row of enrichedItems) {
      if (row.effective.state !== "needs_action") continue;
      penalty += row.item.severity === "high" ? 18 : row.item.severity === "medium" ? 8 : 3;
    }
    return Math.max(0, Math.min(100, 100 - penalty));
  });

  const effectiveLevel = $derived.by(() => {
    const activeHigh = enrichedItems.some(
      (r) => r.effective.state === "needs_action" && r.item.severity === "high",
    );
    if (activeHigh || effectiveScore < 70) return "critical" as const;
    if (summary.needsActionCount > 0) return "attention" as const;
    return "healthy" as const;
  });

  const RADAR_AXIS_DEFS = [
    { ruleId: "weak-password", labelZh: "密码强度", labelEn: "Strength" },
    { ruleId: "reused-password", labelZh: "跨站复用", labelEn: "Reuse" },
    { ruleId: "card-expiry", labelZh: "支付卡效期", labelEn: "Cards" },
    { ruleId: "cross-profile-conflict", labelZh: "档案隔离", labelEn: "Isolation" },
    { ruleId: "recovery-backup", labelZh: "找回备援", labelEn: "Recovery" },
    { ruleId: "mfa-posture", labelZh: "多因护盾", labelEn: "MFA" },
    { ruleId: "dim_7_nhi_governance", labelZh: "机器凭据", labelEn: "NHI" },
  ] as const;

  const radarAxes = $derived.by<RadarAxisPoint[]>(() => {
    return RADAR_AXIS_DEFS.map((def) => {
      const hits = enrichedItems.filter(
        (r) => r.item.rule_id === def.ruleId && r.effective.state === "needs_action",
      );
      const hasHigh = hits.some((h) => h.item.severity === "high");
      const integrity =
        hits.length === 0
          ? 1.0
          : Math.max(0.32, 1.0 - (hasHigh ? 0.42 : 0.24) - (hits.length - 1) * 0.14);
      return {
        ruleId: def.ruleId,
        labelZh: def.labelZh,
        labelEn: def.labelEn,
        integrity,
        needsActionCount: hits.length,
        hasHighRisk: hasHigh,
      };
    });
  });

  // 归零瞬间触发单次 EquilibriumSweep (T4=360ms) + dispatchBehavior("resolve")
  $effect(() => {
    const cur = summary.needsActionCount;
    const isOpen = appState.securityAuditOpen;
    untrack(() => {
      if (isOpen && prevNeedsAction !== null && prevNeedsAction > 0 && cur === 0) {
        sweepKey += 1;
        sweepActive = true;
        dispatchBehavior("resolve", {
          gestureId: `audit:equilibrium:${sweepKey}`,
          target: "security-audit-drawer",
        });
      }
      prevNeedsAction = cur;
    });
  });

  function handleAction(item: SecurityAuditItem) {
    const nhiHit = nhiFindingByItemId.get(item.id);
    if (nhiHit) {
      void openVaultNhiDetail(nhiHit.identity_id, nhiHit.owner_entity_id);
      return;
    }
    if (item.entity_id) {
      appState.focusVaultId = item.entity_id;
    }
    closeSecurityAudit();
    appState.page = "vault";
  }

  function handleNhiRotate(finding: NhiAuditFindingDto) {
    if (appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("三步零停机轮换", "Zero-downtime rotation");
      return;
    }
    openNhiRotationModal(finding.identity_id, "audit");
  }

  function handleDispose(item: SecurityAuditItem, state: "accepted" | "deferred") {
    applyAuditDisposition(item, state, state === "deferred" ? { deferDays: 30 } : undefined);
    dispatchBehavior("select", {
      gestureId: `audit:dispose:${item.id}`,
      target: item.id,
    });
    showToast(
      state === "accepted"
        ? (zh ? `已标记接受风险：${item.entity_name ?? item.title}` : `Risk accepted: ${item.entity_name ?? item.title}`)
        : (zh ? `已延期 30 天复查：${item.entity_name ?? item.title}` : `Deferred 30 days: ${item.entity_name ?? item.title}`),
    );
  }

  function handleRestore(item: SecurityAuditItem) {
    clearAuditDisposition(item.id);
    dispatchBehavior("select", {
      gestureId: `audit:restore:${item.id}`,
      target: item.id,
    });
  }

  function dispositionLabel(state: string, resurfaced: boolean): string {
    if (resurfaced) return zh ? "变更复现" : "Resurfaced";
    if (state === "accepted") return zh ? "已接受风险" : "Accepted";
    if (state === "deferred") return zh ? "已延期 30 天" : "Deferred 30d";
    if (state === "informational") return zh ? "仅参考" : "Info";
    return zh ? "待处理" : "Needs Action";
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
      bind:this={drawerEl}
      class="sa-drawer"
      data-security-audit-drawer="true"
      data-audit-needs-action={summary.needsActionCount}
      data-audit-equilibrium={summary.isZeroEquilibrium ? "true" : "false"}
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      aria-label={zh ? "本地安全体检" : "Local Security Audit"}
    >
      <EquilibriumSweep active={sweepActive} triggerKey={sweepKey} theme={appState.theme} />

      <header class="sa-head">
        <div class="sa-head-l">
          <VaultIcon name="shield" size={16} />
          <div>
            <h3>{zh ? "本地安全体检" : "Local Security Audit"}</h3>
            <div class="sa-sub f-mono">
              {zh ? "秩序评分" : "Score"} <StaticNumericTransition value={effectiveScore} /> · {securityAuditLevelLabel(effectiveLevel, appState.lang)}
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

      <SecurityChronometerRadar
        axes={radarAxes}
        score={effectiveScore}
        needsActionCount={summary.needsActionCount}
        statusLabel={zh ? summary.statusLabelZh : summary.statusLabelEn}
        theme={appState.theme}
        lang={appState.lang}
      />

      <div class="sa-stats f-mono" data-audit-summary-bar>
        <span>{zh ? "待处理" : "Pending"} <b><StaticNumericTransition value={summary.needsActionCount} /></b></span>
        <span>{zh ? "已接受" : "Accepted"} <b><StaticNumericTransition value={summary.acceptedCount} /></b></span>
        <span>{zh ? "已延期" : "Deferred"} <b><StaticNumericTransition value={summary.deferredCount} /></b></span>
        <span>{zh ? "本地规则" : "Rules"} <b><StaticNumericTransition value={evaluatedRulesCount} /></b></span>
      </div>

      <div class="sa-body">
        <div class="sa-nhi-bar" data-audit-dim7="true">
          <div class="sa-nhi-meta">
            <span class="sa-nhi-title">
              {zh ? "第 7 维 · 机器凭据与授权漂移" : "Dim 7 · Machine Identity & Drift"}
            </span>
            <span class="sa-nhi-sub f-mono">
              {#if nhiState.loadingAudit}
                {zh ? "巡检中..." : "Scanning..."}
              {:else if nhiState.auditError}
                {nhiState.auditError}
              {:else if nhiState.auditReport}
                {zh
                  ? `已核验 ${nhiState.auditReport.checked_count} 项 · 高危 ${nhiState.auditReport.err_count} / 提醒 ${nhiState.auditReport.warn_count}`
                  : `Checked ${nhiState.auditReport.checked_count} · ${nhiState.auditReport.err_count} err / ${nhiState.auditReport.warn_count} warn`}
              {:else}
                {zh ? "未检出异常" : "Clean"}
              {/if}
            </span>
          </div>
          <button
            type="button"
            class="sa-mini-btn"
            onclick={() => { void openVaultNhiDetail(); }}
          >
            {zh ? "打开 NHI 台账" : "Open NHI Ledger"}
          </button>
        </div>

        {#if combinedItems.length === 0}
          <div class="sa-empty" data-audit-zero-state="true">
            <VaultIcon name="check" size={18} />
            <span>{zh ? summary.statusLabelZh : summary.statusLabelEn}</span>
          </div>
        {:else}
          {#if summary.needsActionCount === 0}
            <div class="sa-empty" data-audit-zero-state="true">
              <VaultIcon name="check" size={16} />
              <span>{zh ? summary.statusLabelZh : summary.statusLabelEn}</span>
            </div>
          {/if}
          {#each enrichedItems as row (row.item.id)}
            {@const item = row.item}
            {@const eff = row.effective}
            {@const isOverridden = eff.state === "accepted" || eff.state === "deferred"}
            {@const nhiHit = nhiFindingByItemId.get(item.id)}
            <article
              class="sa-item"
              class:sev-high={item.severity === "high" && !isOverridden}
              class:sev-med={item.severity === "medium" && !isOverridden}
              class:is-overridden={isOverridden}
              data-audit-item-id={item.id}
              data-audit-rule={item.rule_id}
              data-audit-state={eff.state}
              data-audit-resurfaced={eff.resurfaced ? "true" : "false"}
            >
              <div class="sa-item-top">
                <span class="sa-sev f-mono">
                  {item.severity === "high" ? (zh ? "高危" : "HIGH") : item.severity === "medium" ? (zh ? "中危" : "MED") : (zh ? "提示" : "LOW")}
                </span>
                <span class="sa-item-title">{item.title}</span>
                <span class="sa-state-pill f-mono" class:is-overridden={isOverridden} class:is-resurfaced={eff.resurfaced}>
                  {dispositionLabel(eff.state, eff.resurfaced)}
                </span>
              </div>
              <p class="sa-item-detail">{item.detail}</p>
              <div class="sa-item-foot">
                <span class="sa-item-ent f-mono">{fullMaskBlocked && nhiHit ? "••••••" : (item.entity_name ?? "—")}</span>
                <div class="sa-item-acts">
                  {#if isOverridden}
                    <button
                      type="button"
                      class="sa-mini-btn"
                      data-audit-restore={item.id}
                      onclick={() => handleRestore(item)}
                    >
                      {zh ? "恢复待处理" : "Restore"}
                    </button>
                  {:else}
                    <button
                      type="button"
                      class="sa-mini-btn"
                      data-audit-accept={item.id}
                      onclick={() => handleDispose(item, "accepted")}
                    >
                      {zh ? "接受风险" : "Accept"}
                    </button>
                    <button
                      type="button"
                      class="sa-mini-btn"
                      data-audit-defer={item.id}
                      onclick={() => handleDispose(item, "deferred")}
                    >
                      {zh ? "延期 30 天" : "Defer 30d"}
                    </button>
                  {/if}
                  {#if nhiHit?.can_zero_downtime_rotate}
                    <button
                      type="button"
                      class="sa-rot-btn"
                      data-audit-rotate={nhiHit.identity_id}
                      onclick={() => handleNhiRotate(nhiHit)}
                    >
                      {zh ? "三步轮换" : "Rotate"}
                    </button>
                  {/if}
                  <button type="button" class="sa-act-btn" onclick={() => handleAction(item)}>
                    <span>{item.action_label ?? (zh ? "去处理" : "Fix")}</span>
                    <VaultIcon name="arrow_right" size={11} />
                  </button>
                </div>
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
    top: 44px;
    left: 0;
    right: 0;
    bottom: 28px;
    z-index: 160;
    background: rgba(10, 9, 8, 0.52);
    display: flex;
    justify-content: flex-end;
  }
  :global([data-theme="light"]) .sa-backdrop {
    background: rgba(26, 25, 23, 0.28);
  }

  .sa-drawer {
    position: relative;
    width: 448px;
    max-width: 92vw;
    height: 100%;
    background: #1B1814;
    border-left: 1px solid var(--l-1);
    box-shadow: -12px 0 32px rgba(0, 0, 0, 0.42);
    display: flex;
    flex-direction: column;
    color: var(--t-1);
    overflow: hidden;
  }
  :global([data-theme="light"]) .sa-drawer {
    background: #FAF7F0;
    border-left: 1px solid rgba(26, 25, 23, 0.10);
    box-shadow: -8px 0 24px rgba(26, 25, 23, 0.06);
  }

  .sa-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 13px 18px;
    border-bottom: 1px solid var(--l-1);
    flex-shrink: 0;
  }
  .sa-head-l {
    display: flex;
    align-items: center;
    gap: 10px;
    color: var(--gold);
  }
  .sa-head h3 {
    margin: 0;
    font-size: 0.94rem;
    font-weight: 700;
    color: var(--t-1);
  }
  .sa-sub {
    font-size: 11px;
    color: var(--t-3);
    margin-top: 2px;
  }
  .sa-close {
    width: 28px;
    height: 28px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: none;
    background: transparent;
    color: var(--t-3);
    border-radius: 7px;
    cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .sa-close:hover {
    background: var(--hov);
    color: var(--t-1);
  }

  .sa-stats {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 18px;
    border-bottom: 1px solid var(--l-1);
    background: transparent;
    font-size: 11px;
    color: var(--t-3);
    flex-shrink: 0;
    font-variant-numeric: tabular-nums;
  }
  .sa-stats b {
    color: var(--t-1);
    font-weight: 700;
  }

  .sa-body {
    flex: 1;
    overflow-y: auto;
    padding: 16px 18px 20px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .sa-nhi-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 11px;
    border: 1px solid var(--l-1);
    border-radius: 9px;
    background: var(--bg-1);
  }
  .sa-nhi-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .sa-nhi-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .sa-nhi-sub {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .sa-rot-btn {
    height: 24px;
    padding: 0 9px;
    border-radius: 7px;
    border: 1px solid var(--l-g);
    background: var(--act);
    color: var(--gold);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
  }
  .sa-rot-btn:hover {
    border-color: var(--gold);
  }
  .sa-empty {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 12px 14px;
    border: none;
    background: color-mix(in srgb, var(--ok) 11%, transparent);
    color: var(--ok);
    border-radius: 10px;
    font-size: 0.82rem;
    font-weight: 600;
  }

  .sa-item {
    border: none;
    border-left: 2.5px solid var(--t-4);
    background: #141210;
    border-radius: 11px;
    box-shadow: var(--dark-ridge);
    padding: 11px 13px;
    display: flex;
    flex-direction: column;
    gap: 7px;
    transition: opacity var(--av-t2, 165ms) ease;
  }
  :global([data-theme="light"]) .sa-item {
    background: #F2EDE2;
    box-shadow: none;
  }
  .sa-item.sev-high {
    border-left-color: var(--err);
  }
  .sa-item.sev-med {
    border-left-color: var(--warn);
  }
  .sa-item.is-overridden {
    opacity: 0.65;
    border-left-color: var(--t-4);
  }
  .sa-item-top {
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .sa-sev {
    font-size: 10.5px;
    font-weight: 700;
    padding: 2px 6px;
    border-radius: 5px;
    border: none;
    background: rgba(242, 238, 229, 0.06);
    flex-shrink: 0;
  }
  .sa-item.sev-high .sa-sev {
    color: var(--err);
    background: color-mix(in srgb, var(--err) 14%, transparent);
  }
  .sa-item.sev-med .sa-sev {
    color: var(--warn);
    background: color-mix(in srgb, var(--warn) 14%, transparent);
  }
  .sa-item.is-overridden .sa-sev {
    color: var(--t-3);
    background: rgba(127, 127, 127, 0.12);
  }

  .sa-item-title {
    font-size: 0.84rem;
    font-weight: 600;
    color: var(--t-1);
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .sa-state-pill {
    flex-shrink: 0;
    font-size: 11px;
    padding: 0;
    border: none;
    color: var(--t-3);
    background: transparent;
  }
  .sa-state-pill.is-overridden {
    color: var(--t-4);
  }
  .sa-state-pill.is-resurfaced {
    color: var(--warn);
    font-weight: 600;
  }

  .sa-item-detail {
    margin: 0;
    font-size: 11.5px;
    line-height: 1.48;
    color: var(--t-3);
  }
  .sa-item-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-top: 2px;
    flex-wrap: wrap;
  }
  .sa-item-ent {
    font-size: 11px;
    color: var(--t-3);
  }
  .sa-item-acts {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }
  .sa-mini-btn {
    height: 24px;
    padding: 0 8px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .sa-mini-btn:hover {
    background: var(--hov);
    color: var(--gold);
  }
  .sa-act-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    height: 24px;
    padding: 0 9px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--act);
    color: var(--gold);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 140ms ease;
  }
  .sa-act-btn:hover {
    background: color-mix(in srgb, var(--gold) 20%, transparent);
  }
</style>
