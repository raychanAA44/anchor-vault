<!-- Anchor Vault · IDE 控制台 · 外发报文检视 / 脱敏审阅（从 IdeConsole 拆薄无损抽离） -->
<script module lang="ts">
  import { appState, type Page } from "../../stores/appState.svelte";
  import { t } from "../../i18n";

  export function fmtMs(ms: number | undefined): string {
    const n = typeof ms === "number" && Number.isFinite(ms) ? ms : 0;
    return n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${n.toFixed(1)}ms`;
  }

  export function buildQuickCommands(page: Page, zh: boolean): Array<{ key: string; cmd: string }> {
    switch (page) {
      case "overview":
        return [
          { key: "ov_audit", cmd: zh ? "/audit 安全体检" : "/audit Security check" },
          { key: "ov_hist", cmd: zh ? "/history 历史寻迹" : "/history Trace history" },
          { key: "ov_risk", cmd: t("q_risk") },
        ];
      case "vault":
        return [
          { key: "va_audit", cmd: zh ? "/audit 去重与孤立检查" : "/audit Dedup & health" },
          { key: "va_hist", cmd: zh ? "/history 检索历史凭据" : "/history Credential history" },
          { key: "va_orphan", cmd: t("q_orphan") },
        ];
      case "register":
        return [
          { key: "re_ip", cmd: zh ? "/ip 检测注册 IP 健康度" : "/ip Check registration IP" },
          { key: "re_risk", cmd: zh ? "/risk 预检关联风险" : "/risk Preflight risk" },
          { key: "re_otp", cmd: t("q_otp") },
        ];
      case "mail":
        return [
          { key: "ma_scan", cmd: zh ? "/mail-scan 发现未纳管账号" : "/mail-scan Unmanaged accounts" },
          { key: "ma_otp", cmd: t("q_otp") },
          { key: "ma_audit", cmd: zh ? "/audit 邮箱隔离体检" : "/audit Mail isolation check" },
        ];
      case "graph":
        return [
          { key: "gr_risk", cmd: zh ? "/risk 定位风险传导链" : "/risk Propagation trace" },
          { key: "gr_audit", cmd: zh ? "/audit 透视隐性关联" : "/audit Implicit links" },
          { key: "gr_orphan", cmd: t("q_orphan") },
        ];
    }
  }

  export function humanizeStepLabel(raw: string): string {
    const zh = appState.lang === "zh";
    let s = (raw || "").trim();
    const replacements: Array<[RegExp, string]> = zh
      ? [
          [/\bcheck_risk_prop\b/gi, "风险传导扫描"],
          [/\bplan_rebind\b/gi, "改绑方案规划"],
          [/\baudit_implicit\b/gi, "隐性关联审计"],
          [/\bfetch_otp\b/gi, "验证码读取"],
          [/\blocal_rules\b/gi, "本机规则"],
          [/\bcard_(\d+)\b/gi, "卡源 #$1"],
          [/\bemail_(\d+)\b/gi, "邮箱 #$1"],
          [/\bnode_(\d+)\b/gi, "节点 #$1"],
        ]
      : [
          [/\bcheck_risk_prop\b/gi, "Risk propagation scan"],
          [/\bplan_rebind\b/gi, "Rebind planner"],
          [/\baudit_implicit\b/gi, "Implicit link audit"],
          [/\bfetch_otp\b/gi, "OTP reader"],
          [/\blocal_rules\b/gi, "Local rules"],
          [/\bcard_(\d+)\b/gi, "Card #$1"],
          [/\bemail_(\d+)\b/gi, "Email #$1"],
          [/\bnode_(\d+)\b/gi, "Node #$1"],
        ];
    for (const [rx, rep] of replacements) s = s.replace(rx, rep);
    return s.replace(/\b([a-z]+)_([a-z0-9_]+)\b/g, (_, a, b) => `${a} ${b.replace(/_/g, " ")}`);
  }
</script>

<script lang="ts">
  import { onDestroy } from "svelte";
  import { showPrivacyMaskBlockedToast, showToast } from "../../stores/appState.svelte";
  import { claimClipboardLease, clipboardLease } from "../../stores/clipboardLease.svelte";
  import {
    applyConsoleInjection,
    parseAirlockPreviewMeta,
    privateCopy,
    vaultStore,
  } from "../../stores/vaultStore.svelte";
  import type { ConsoleDegradeTier, ConsoleDiffItem, MailOtpBannerDto } from "../../types";

  interface Artifact {
    action: string;
    summary: string;
    degradeTier: ConsoleDegradeTier;
    diffs: ConsoleDiffItem[];
    canInject: boolean;
    redactedCount: number;
  }

  interface TracePayload {
    no: string;
    code: string;
    label: string;
    detail: string;
    ms: string;
    state: "done";
  }

  let {
    variant,
    compact = false,
    tight = false,
    artifact = null,
    cmdOtp = null,
    airgapMode = $bindable("local"),
    payloadOpen = $bindable(false),
    airgapPreview = "",
    redactedCount = 0,
    onInjected,
    onUndo,
  }: {
    variant: "airlock" | "artifact";
    compact?: boolean;
    tight?: boolean;
    artifact?: Artifact | null;
    cmdOtp?: MailOtpBannerDto | null;
    airgapMode?: "local" | "cloud";
    payloadOpen?: boolean;
    airgapPreview?: string;
    redactedCount?: number;
    onInjected?: (line: TracePayload) => void;
    onUndo?: () => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  let diffPulseActive = $state(false);
  let diffPulseTimer: ReturnType<typeof setTimeout> | null = null;
  const airMeta = $derived(parseAirlockPreviewMeta(airgapPreview));


  /** TTL 仅展示掩码验证码剩余有效期，绝不回显明文验证码。 */
  function fmtTtl(expiresAt: number): string {
    const left = expiresAt - Date.now();
    if (!Number.isFinite(left) || left <= 0) return appState.lang === "zh" ? "已过期" : "expired";
    const total = Math.floor(left / 1000);
    const m = Math.floor(total / 60);
    const s = total % 60;
    return `${m}m ${String(s).padStart(2, "0")}s`;
  }

  function otpSender(otp: MailOtpBannerDto): string {
    return otp.from_name ? `${otp.from_name} <${otp.from_address}>` : otp.from_address;
  }

  function degradeLabel(tier: ConsoleDegradeTier): string {
    if (tier === "local_rules") return appState.lang === "zh" ? "本机规则模式" : "Local Rules";
    if (tier === "template_fallback") return appState.lang === "zh" ? "模板兜底" : "Template fallback";
    if (tier === "hitl_guided") return appState.lang === "zh" ? "人工确认" : "Human review";
    return appState.lang === "zh" ? "已拒绝" : "Refused";
  }

  function injectArtifact() {
    if (!artifact || !artifact.canInject || artifact.diffs.length === 0) return;
    const t0 = performance.now();
    if (appState.page !== "register") appState.page = "register";
    // 契约：checked/authMode/pwdMode 传空 = 由注册台在注入瞬间以自身 live 值捕获真实还原点；
    // platform/groupId/slots 来自 registerFormState 镜像（口令类槽位已由 store 过滤）。
    applyConsoleInjection(artifact.diffs, {
      platform: vaultStore.registerFormState.platform,
      groupId: vaultStore.registerFormState.groupId,
      slots: { ...vaultStore.registerFormState.slots },
      checked: {},
      authMode: "",
      pwdMode: "",
    });
    onInjected?.({
      no: "06",
      code: "INJECT",
      label: appState.lang === "zh" ? "注入注册台预览 · 可撤销" : "Injected to register preview · undoable",
      detail: appState.lang === "zh" ? "落库仍须经待审变更" : "persistence still requires staging review",
      ms: fmtMs(performance.now() - t0),
      state: "done",
    });
  }

  async function copyArtifact() {
    if (!artifact) return;
    if (appState.mask || appState.maskingMode === "full") {
      showPrivacyMaskBlockedToast("复制控制台产物", "Copy console artifact");
      return;
    }
    const text = [
      `${artifact.action.toUpperCase()} · ${artifact.degradeTier}`,
      artifact.summary,
      ...artifact.diffs.map((d) => `${d.slot_key}: ${d.old_value || "(empty)"} -> ${d.new_value}`),
    ].join("\n");
    try {
      const res = await privateCopy({ text, target_field: "console_artifact", action: "private_copy", context: "console" });
      if (!res) return;
      claimClipboardLease("console:artifact", (res.ttl_secs > 0 ? res.ttl_secs : 30) * 1000);
      showToast(t("copied"));
    } catch {
      showToast(appState.lang === "zh" ? "复制失败或被防窥拦截" : "Copy blocked");
    }
  }

  // 注入高亮 1.5s 自褪：仅驱动 diff-row 的 diff-pulse 类；撤销快照独立保留在
  // vaultStore.consoleInjection.active，高亮褪去后仍可经 [撤销本次注入 ⌘Z] / Ctrl+Z 撤销。
  $effect(() => {
    if (variant !== "artifact") return;
    const inj = vaultStore.consoleInjection;
    void inj.seq;
    if (!artifact) {
      if (diffPulseTimer !== null) {
        clearTimeout(diffPulseTimer);
        diffPulseTimer = null;
      }
      diffPulseActive = false;
      return;
    }
    if (inj.active && inj.pulseUntil > Date.now()) {
      diffPulseActive = true;
      if (diffPulseTimer !== null) clearTimeout(diffPulseTimer);
      const wait = Math.max(0, inj.pulseUntil - Date.now());
      diffPulseTimer = setTimeout(() => {
        diffPulseActive = false;
        diffPulseTimer = null;
      }, wait);
    } else if (!inj.active) {
      if (diffPulseTimer !== null) {
        clearTimeout(diffPulseTimer);
        diffPulseTimer = null;
      }
      diffPulseActive = false;
    }
  });

  onDestroy(() => {
    if (diffPulseTimer !== null) {
      clearTimeout(diffPulseTimer);
      diffPulseTimer = null;
    }
  });
</script>

{#if variant === "airlock"}
          <div class="airgap-strip" class:cloud={airgapMode === "cloud"}>
            <div class="ag-left">
              <span class="ag-shield" aria-hidden="true">
                <svg width="10" height="11" viewBox="0 0 24 24" fill="none">
                  <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" stroke="currentColor" stroke-width="1.7"/>
                </svg>
              </span>
              <span class="ag-mode f-mono">{airgapMode === "local" ? t("cmd_airgap_local") : t("cmd_airgap_cloud")}</span>
              {#if airMeta.blockedOtp}
                <span class="ag-badge ag-badge-otp f-mono" data-airlock-otp-blocked>
                  {appState.lang === "zh" ? "MAIL_OTP 已拦截" : "MAIL_OTP BLOCKED"}
                </span>
              {/if}
              {#if redactedCount > 0}
                <span class="ag-badge f-mono" data-airlock-redacted-count>
                  {appState.lang === "zh" ? `${redactedCount} 项脱敏` : `${redactedCount} redacted`}
                </span>
              {/if}
              <span class="ag-note">{airgapMode === "local" ? t("cmd_offline") : t("cmd_cloud_warn")}</span>
            </div>
            <div class="ag-right">
              <button class="ag-btn" class:on={payloadOpen} onclick={() => { payloadOpen = !payloadOpen; }}>
                {airgapMode === "local" ? (appState.lang === "zh" ? "检视脱敏报文" : "Inspect sanitized payload") : t("cmd_inspect")}
              </button>
              <div class="ag-toggle" role="group" aria-label="airgap mode">
                <button class:on={airgapMode === "local"} onclick={() => { airgapMode = "local"; }}>LOCAL</button>
                <button class:on={airgapMode === "cloud"} onclick={() => { airgapMode = "cloud"; }}>BYOK</button>
              </div>
            </div>
          </div>

          {#if payloadOpen}
            <div class="payload-panel" class:compact role="region" aria-label={t("cmd_payload_title")}>
              <div class="pp-head">
                <div class="pp-head-left">
                  <strong class="f-mono">{t("cmd_payload_title")} · {redactedCount} redacted</strong>
                  {#if airMeta.blockedOtp}
                    <span class="ag-badge ag-badge-otp f-mono">MAIL_OTP BLOCKED</span>
                  {/if}
                  {#each airMeta.categories as cat (cat)}
                    <span class="ag-cat f-mono">{cat}</span>
                  {/each}
                </div>
                <button class="lnk btn-xs" onclick={() => { payloadOpen = false; }}>{t("err_dismiss")}</button>
              </div>
              <pre class="pp-code f-mono">{airgapPreview || "—"}</pre>
              <div class="pp-note">{t("cmd_payload_note")}</div>
            </div>
          {/if}
{:else}
        <div class="cmd-right" class:compact class:tight>
          {#if artifact}
            <div class="artifact-head">
              <span class="art-title f-mono">{vaultStore.consoleInjection.active ? (appState.lang === "zh" ? "变更预览 · 待确认" : "Change preview · pending") : (appState.lang === "zh" ? "变更方案 · 待确认" : "Proposal · pending")}</span>
              <span class="tier-badge f-mono"
                class:warn={artifact.degradeTier === "template_fallback" || artifact.degradeTier === "hitl_guided"}
                class:err={artifact.degradeTier === "refused"}>{degradeLabel(artifact.degradeTier)}</span>
            </div>
            <div class="art-body">
              {#if cmdOtp}
                <div class="otp-banner f-mono">
                  <span class="otp-tag">OTP</span>
                  <span class="otp-code">{cmdOtp.masked_code}</span>
                  <span>{otpSender(cmdOtp)}</span>
                  <span>TTL {fmtTtl(cmdOtp.expires_at)}</span>
                </div>
              {/if}
              <div class="art-summary">{artifact.summary}</div>
              {#if artifact.diffs.length > 0}
                <div class="diff-list">
                  {#each artifact.diffs as d, i (d.slot_key + i)}
                    <div class="diff-row" class:diff-pulse={diffPulseActive}>
                      <span class="diff-label">{d.label}</span>
                      <span class="diff-old f-mono">{t("cmd_diff_old")} {d.old_value || "—"}</span>
                      <span class="diff-arrow f-mono">-></span>
                      <span class="diff-new f-mono">{t("cmd_diff_new")} {d.new_value}</span>
                    </div>
                  {/each}
                </div>
              {/if}
            </div>
            <div class="art-note">
              {appState.lang === "zh" ? `${artifact.redactedCount} 项脱敏 · 0 明文出境` : `${artifact.redactedCount} redacted · 0 plaintext outbound`}
            </div>
            <div class="art-actions">
              {#if vaultStore.consoleInjection.active}
                <button class="btn btn-xs" onclick={() => onUndo?.()}>{t("cmd_undo")} · ⌘Z</button>
              {:else if artifact.canInject && artifact.diffs.length > 0}
                <button class="btn btn-xs btn-gold" onclick={injectArtifact}>{t("cmd_inject")}</button>
              {/if}
              <button class="btn btn-xs cp-lease" class:is-copied={(clipboardLease.activeId === "console:artifact" && clipboardLease.remainingSec > 0)} onclick={copyArtifact}>
                {#if (clipboardLease.activeId === "console:artifact" && clipboardLease.remainingSec > 0)}
                  <span class="f-mono"><span class="cp-check" aria-hidden="true"><svg width="10" height="10" viewBox="0 0 24 24" fill="none"><path d="M5 12l4.5 4.5L19 7" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg></span> {clipboardLease.remainingSec}s</span>
                {:else}
                  {t("cmd_copy")}
                {/if}
              </button>
              {#if vaultStore.consoleInjection.active}
                <span class="art-hint f-mono">{t("cmd_inject_note")}</span>
              {:else}
                <span class="art-hint f-mono">{appState.lang === "zh" ? "注入仅改写注册台预览 · 落库须经待审变更" : "Injection rewrites the register preview only · staging review required"}</span>
              {/if}
            </div>
          {:else}
            <div class="artifact-empty">
              <div class="ae-title">{t("cmd_artifact_title")}</div>
              <p>{t("cmd_artifact_note")}</p>
            </div>
          {/if}
        </div>
{/if}

<style>
  /* ---- 成品视口 / 外发气闸 ---- */
  .cmd-right {min-height: 0;display: flex;flex-direction: column;overflow: hidden;background: var(--bg-1);padding: 0 14px;}
  .airgap-strip {height: 24px;flex-shrink: 0;display: flex;align-items: center;justify-content: space-between;padding: 0 10px;border-top: 1px solid var(--l-g);background: var(--bg-0);font-size: 11.5px;color: var(--t-4);}
  .airgap-strip.cloud {border-top-color: var(--warn);}
  .ag-left {display: flex;align-items: center;gap: 7px;min-width: 0;}
  .ag-shield {color: var(--ok);display: inline-flex;}
  .airgap-strip.cloud .ag-shield {color: var(--warn);}
  .ag-mode {color: var(--gold);white-space: nowrap;}
  .ag-note {font-size: 11.5px;color: var(--t-4);overflow: hidden;text-overflow: ellipsis;white-space: nowrap;}
  .ag-right {display: flex;align-items: center;gap: 8px;flex-shrink: 0;}
  .ag-btn {border: none;background: transparent;color: var(--t-4);font-size: 11.5px;cursor: pointer;text-decoration: underline;text-underline-offset: 2px;}
  .ag-btn:hover, .ag-btn.on {color: var(--gold);}
  .ag-toggle {display: inline-flex;border: 1px solid var(--l-1);}
  .ag-toggle button {border: none;background: transparent;color: var(--t-4);font-family: var(--font-mono);font-size: 11.5px;padding: 1px 6px;cursor: pointer;}
  .ag-toggle button.on {background: var(--act);color: var(--gold);}
  .payload-panel {position: absolute;left: 0;right: 0;bottom: 24px;z-index: 12;background: var(--bg-0);border-top: 1px solid var(--l-g);padding: 7px 12px 8px;max-height: calc(100% - 24px);overflow-y: auto;}
  .ag-badge {display: inline-flex;align-items: center;padding: 0 5px;height: 16px;line-height: 1.25;border-radius: 5px;border: 1px solid var(--l-g);color: var(--gold);background: var(--act);font-size: 10.5px;white-space: nowrap;flex-shrink: 0;}
  .ag-badge-otp {border-color: var(--err);color: var(--err);background: transparent;}
  .ag-cat {display: inline-flex;align-items: center;padding: 0 4px;height: 15px;line-height: 1.2;border-radius: 5px;border: 1px solid var(--l-1);color: var(--t-3);font-size: 10.5px;}
  .pp-head {display: flex;align-items: center;justify-content: space-between;gap: 8px;margin-bottom: 5px;}
  .pp-head-left {display: flex;align-items: center;gap: 6px;flex-wrap: wrap;min-width: 0;}
  .pp-head strong {font-size: 11.5px;color: var(--gold);letter-spacing: 0.04em;}
  .pp-code {font-size: 11.5px;line-height: 1.5;color: var(--t-2);white-space: pre-wrap;margin: 0;background: var(--bg-in);padding: 6px 8px;border: 1px solid var(--l-1);max-height: 88px;overflow-y: auto;}
  .pp-note {font-size: 11.5px;color: var(--t-4);margin-top: 4px;}
  .artifact-head {height: 31px;flex-shrink: 0;display: flex;align-items: center;justify-content: space-between;border-bottom: 1px solid var(--l-1);}
  .art-title {font-size: 11.5px;color: var(--gold);letter-spacing: 0.04em;}
  .art-body {flex: 1;min-height: 0;overflow-y: auto;padding: 4px 0;}
  .art-summary {font-size: 11.5px;color: var(--t-2);line-height: 1.45;padding: 3px 0 5px;}
  .otp-banner {display: flex;align-items: baseline;gap: 8px;flex-wrap: wrap;padding: 3px 6px;margin: 2px 0 4px;border: 1px solid var(--l-1);border-left: 2px solid var(--ok);background: var(--bg-in);font-size: 11.5px;color: var(--t-3);}
  .otp-tag {color: var(--ok);font-size: 11.5px;letter-spacing: 0.08em;}
  .otp-code {color: var(--ok);font-weight: 600;letter-spacing: 0.06em;}
  .diff-list {display: flex;flex-direction: column;}
  .diff-row {display: flex;align-items: baseline;gap: 8px;padding: 3px 0;border-bottom: 1px solid var(--l-1);font-size: 11.5px;}
  .diff-label {color: var(--gold);min-width: 74px;flex-shrink: 0;font-weight: 500;}
  .diff-old {color: var(--t-4);overflow: hidden;text-overflow: ellipsis;white-space: nowrap;max-width: 150px;}
  .diff-arrow {color: var(--gold);}
  .diff-new {color: var(--ok);font-weight: 600;overflow: hidden;text-overflow: ellipsis;white-space: nowrap;}
  .tier-badge {font-family: var(--font-mono);font-size: 11.5px;letter-spacing: 0.06em;color: var(--gold);border: 1px solid var(--l-g);padding: 0 4px;line-height: 1.35;white-space: nowrap;}
  .tier-badge.warn {color: var(--warn);border-color: var(--warn);}
  .tier-badge.err {color: var(--err);border-color: var(--err);}
  .art-note {font-size: 11.5px;color: var(--t-4);padding: 5px 0;border-top: 1px solid var(--l-1);}
  .art-actions {display: flex;align-items: center;gap: 6px;flex-shrink: 0;padding-bottom: 4px;}
  .art-hint {font-size: 11.5px;color: var(--t-4);margin-left: auto;text-align: right;line-height: 1.35;}
  .artifact-empty {flex: 1;display: flex;flex-direction: column;justify-content: center;gap: 8px;padding: 8px 0;min-height: 0;}
  .ae-title {font-size: 11.5px;font-weight: 600;color: var(--t-2);margin-top: 2px;}
  .artifact-empty p {font-size: 11.5px;color: var(--t-4);line-height: 1.5;max-width: 460px;}
  .cmd-right.compact {display: none;}
  .payload-panel.compact {max-height: 100px;}
  .cmd-right.tight .artifact-head {height: 27px;}
  .cmd-right.tight .diff-row {padding: 1px 0;}
  .cmd-right.tight .art-note,
  .cmd-right.tight .art-hint {display: none;}
  .cmd-right.tight .art-actions {padding-bottom: 3px;}
  .diff-row.diff-pulse {box-shadow: inset 2px 0 0 var(--gold), inset 0 0 0 1px var(--l-g);}
  .cp-lease.is-copied {border-color: var(--ok);color: var(--ok);font-variant-numeric: tabular-nums;}
  .cp-check {display: inline-flex;align-items: center;vertical-align: -1px;margin-right: 3px;}
</style>
