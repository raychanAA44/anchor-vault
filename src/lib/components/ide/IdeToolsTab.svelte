<!-- Anchor Vault · IDE 控制台 · 本地工具分页（从 IdeConsole 拆薄无损抽离） -->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { appState, type Page } from "../../stores/appState.svelte";
  import { t } from "../../i18n";
  import {
    getActiveMailOtp,
    hasTauriRuntime,
    listStagingProposals,
    runLocalTool,
  } from "../../stores/vaultStore.svelte";
  import {
    startConsoleRun,
    appendConsoleChunk,
    finishConsoleRun,
    setActiveConsoleRun,
  } from "../../stores/consoleStreamStore.svelte";
  import type {
    LocalToolFinding,
    LocalToolKind,
    LocalToolRequest,
    LocalToolResponse,
    MailOtpBannerDto,
  } from "../../types";
  import { isImeComposing } from "../../attachments/uxGuards";

  interface ToolResult {
    title: string;
    latency: string;
    summary: string;
    findings: LocalToolFinding[];
    rawLines: string[];
  }

  let { active = true, tight = false, cancelSeq = 0, resetSeq = 0 }: {
    active?: boolean;
    tight?: boolean;
    cancelSeq?: number;
    resetSeq?: number;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  let toolSeq = 0;
  let disposed = false;
  let lastCancelSeq = 0;
  let lastResetSeq = 0;

  function fmtMs(ms: number | undefined): string {
    const n = typeof ms === "number" && Number.isFinite(ms) ? ms : 0;
    return n >= 1000 ? `${(n / 1000).toFixed(2)}s` : `${n.toFixed(1)}ms`;
  }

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

  /** 取真实 IpcError.message（禁止用笼统「失败」掩盖后端原因）。 */
  function errText(raw: unknown): string {
    if (raw && typeof raw === "object") {
      const code = "code" in raw ? String((raw as { code?: unknown }).code ?? "") : "";
      const msg = "message" in raw ? String((raw as { message?: unknown }).message ?? "").trim() : "";
      if (msg) return code ? `${msg} · ${code}` : msg;
    }
    if (typeof raw === "string" && raw.trim()) return raw.trim();
    if (raw instanceof Error) return raw.message;
    return appState.lang === "zh" ? "未知错误" : "Unknown error";
  }

  // ---- 本地工具 ----
  const tools = $derived([
    { id: "audit", cmd: "/audit", title: t("tools_audit"), desc: t("tools_audit_desc") },
    { id: "ip", cmd: "/ip", title: t("tools_ip"), desc: t("tools_ip_desc") },
    { id: "history", cmd: "/history", title: t("tools_history"), desc: t("tools_history_desc") },
    { id: "risk", cmd: "/risk", title: t("tools_risk"), desc: t("tools_risk_desc") },
    { id: "mail", cmd: "/mail-scan", title: t("tools_mail"), desc: t("tools_mail_desc") },
  ]);

  let activeTool = $state("audit");
  let toolArg = $state("");
  let toolRunning = $state(false);
  let toolResults = $state<Record<string, ToolResult>>({});

  const TOOL_KIND: Record<string, LocalToolKind> = {
    audit: "audit",
    ip: "ip",
    history: "history",
    risk: "risk",
    mail: "mail_scan",
  };
  const PAGE_SET = new Set<Page>(["overview", "vault", "register", "mail", "graph"]);

  async function runTool(id: string) {
    if (toolRunning) return;
    activeTool = id;
    toolRunning = true;
    toolSeq += 1;
    const seq = toolSeq;
    const alive = () => seq === toolSeq && !disposed;
    const streamRunId = `tool-${id}-${seq}`;
    startConsoleRun(streamRunId, `${id} ${toolArg.trim()}`.trim());
    setActiveConsoleRun(streamRunId);
    appendConsoleChunk(streamRunId, { kind: "status", text: `start ${id}` });
    const t0 = performance.now();
    const kind = TOOL_KIND[id] ?? "audit";
    const argument = toolArg.trim();
    let failure: string | null = null;
    let res: LocalToolResponse | null = null;
    let otp: MailOtpBannerDto | null = null;
    try {
      // 真实本地工具（0 LLM）：全部经 vaultStore -> 冻结命令 vault_run_local_tool。
      const request: LocalToolRequest = {
        tool: kind,
        ...(argument && (kind === "risk" || kind === "history") ? { argument } : {}),
        create_proposals: kind === "mail_scan" ? true : undefined,
      };
      // /mail-scan 顺带取 OTP 掩码横幅：仅 masked_code / sender / TTL，明文永不出现在前端。
      res = await runLocalTool(request);
      if (kind === "mail_scan") {
        try {
          otp = await getActiveMailOtp();
        } catch {
          otp = null;
        }
        if ((res.created_proposal_ids ?? []).length > 0) {
          try {
            await listStagingProposals({});
          } catch {
            // 待审计数刷新失败不丢弃已完成的工具结果。
          }
        }
      }
    } catch (raw) {
      failure = errText(raw);
    }
    if (!alive()) return;
    const latency = res ? fmtMs(res.latency_ms) : fmtMs(performance.now() - t0);
    toolResults = { ...toolResults, [id]: buildToolResult(kind, latency, failure, res, otp) };
    if (failure) {
      appendConsoleChunk(streamRunId, { kind: "stderr", text: failure });
      finishConsoleRun(streamRunId, "failed", failure);
    } else {
      appendConsoleChunk(streamRunId, { kind: "stdout", text: res?.summary?.slice(0, 160) ?? "ok" });
      finishConsoleRun(streamRunId, "completed", res?.summary?.slice(0, 200) ?? "ok");
    }
    toolRunning = false;
  }

  function buildToolResult(
    kind: LocalToolKind,
    latency: string,
    failure: string | null,
    res: LocalToolResponse | null,
    otp: MailOtpBannerDto | null,
  ): ToolResult {
    const cmd = tools.find((x) => TOOL_KIND[x.id] === kind)?.cmd ?? `/${kind}`;
    const title = `${cmd} · ${hasTauriRuntime() ? "LOCAL ENGINE" : "PREVIEW"}`;
    if (failure) {
      return { title, latency, summary: failure, findings: [], rawLines: [failure] };
    }
    if (!res) {
      return { title, latency, summary: appState.lang === "zh" ? "无结果" : "No result", findings: [], rawLines: [] };
    }
    const findings = [...(res.findings ?? [])];
    if (kind === "mail_scan" && otp) {
      findings.unshift({
        dimension: "OTP",
        title: otp.masked_code,
        detail: `${otpSender(otp)} · ${fmtTtl(otp.expires_at)}`,
        severity: "ok",
        jump_page: "mail",
      });
    }
    const rawLines = [...(res.raw_lines ?? [])];
    if (kind === "mail_scan" && otp) {
      rawLines.unshift(`otp.masked_code=${otp.masked_code} from=${otpSender(otp)} expires_in=${fmtTtl(otp.expires_at)}`);
    }
    return { title, latency, summary: res.summary, findings, rawLines };
  }

  /** 定位：实体优先跳资产库，jump_page 覆盖目标视图；非法值回落 vault。 */
  function jumpToFinding(finding: LocalToolFinding) {
    appState.focusVaultId = finding.entity_id ?? null;
    const target = finding.jump_page as Page | undefined;
    appState.page = target && PAGE_SET.has(target) ? target : "vault";
  }

  $effect(() => {
    if (cancelSeq !== lastCancelSeq) {
      lastCancelSeq = cancelSeq;
      toolSeq += 1;
      toolRunning = false;
    }
  });

  $effect(() => {
    if (resetSeq !== lastResetSeq) {
      lastResetSeq = resetSeq;
      toolResults = {};
    }
  });

  onDestroy(() => {
    disposed = true;
    toolSeq += 1;
  });
</script>

      <div class="tools-pane" class:tight class:hidden={!active}>
        <aside class="tool-list">
          <div class="tp-head">
            <span class="engine-badge f-mono">{t("tools_engine")}</span>
            <span class="tp-desc">{t("tools_desc")}</span>
          </div>
          <div class="tool-arg-row">
            <input
              class="tool-arg f-mono"
              bind:value={toolArg}
              placeholder={appState.lang === "zh" ? "参数 · /risk <实体> · /history <关键词>" : "Argument · /risk <entity> · /history <keyword>"}
              aria-label={appState.lang === "zh" ? "本地工具参数" : "Local tool argument"}
              onkeydown={(e) => { if (e.key === "Enter" && !isImeComposing(e)) void runTool(activeTool); }}
            />
          </div>
          {#each tools as tool (tool.id)}
            <button class="tool-row" class:on={activeTool === tool.id} onclick={() => runTool(tool.id)} title={tool.desc}>
              <span class="tool-cmd f-mono">{tool.cmd}</span>
              <span class="tool-meta">
                <b>{tool.title.split("·").slice(1).join("·").trim()}</b>
                <small>{tool.desc}</small>
              </span>
              <span class="tool-run f-mono">{toolRunning && activeTool === tool.id ? t("tools_running") : t("tools_run")}</span>
            </button>
          {/each}
        </aside>

        <section class="tool-result" aria-live="polite">
          {#if toolRunning}
            <div class="tr-loading f-mono">
              <span class="tl-bar"></span>
              {t("tools_running")} · {tools.find((x) => x.id === activeTool)?.cmd}
            </div>
          {:else if toolResults[activeTool]}
            {@const res = toolResults[activeTool]}
            <div class="tool-res-head">
              <div>
                <span class="tr-title f-mono">{res.title}</span>
                <span class="tr-summary">{res.summary}</span>
              </div>
              <span class="tag">{t("tools_latency")} {res.latency}</span>
            </div>
            <div class="finding-list">
              {#each res.findings as f, i (f.dimension + f.title + i)}
                <div class="finding" class:ok={f.severity === "ok"} class:warn={f.severity === "warn"} class:err={f.severity === "err"}>
                  <i class="f-dot"></i>
                  <span class="f-title">{f.title}</span>
                  <span class="f-detail">{f.detail}</span>
                  {#if f.entity_id || f.jump_page}
                    <button class="f-jump" onclick={() => jumpToFinding(f)}>{zh ? "定位" : "Locate"}</button>
                  {/if}
                </div>
              {/each}
            </div>
            {#if res.rawLines.length > 0}
              <pre class="raw-block f-mono">{res.rawLines.join("\n")}</pre>
            {/if}
            <div class="tool-foot f-mono">
              {t("tools_last_run")} · {new Date().toLocaleTimeString(zh ? "zh-CN" : "en-US", { hour12: false })}
              <span class="dot-ok"></span> {t("tools_engine")}
            </div>
          {:else}
            <div class="tr-loading f-mono">{t("tools_empty")}</div>
          {/if}
        </section>
      </div>

<style>
  .tools-pane.tight .tp-desc {display: none;}
  .tools-pane.tight .tp-head {padding-bottom: 5px;margin-bottom: 3px;}
  .tools-pane.tight .tool-arg-row {padding: 2px 2px 4px;margin-bottom: 3px;}
  .tools-pane.tight .tool-row {padding: 3px 6px;}
  .tools-pane.tight .tool-meta small {display: none;}
  .tools-pane.tight .tool-result {padding: 4px 12px;}
  .tools-pane.tight .tool-res-head {padding-bottom: 4px;}
  .tools-pane.tight .finding {padding: 2px 0 2px 6px;}
  .tools-pane.tight .raw-block {max-height: 52px;}
  .tools-pane.tight .tool-foot {display: none;}
  /* ---- 本地工具 ---- */
  .tools-pane.hidden {display: none;}
  .tools-pane {flex: 1;min-height: 0;display: grid;grid-template-columns: 330px 1fr;overflow: hidden;}
  .tool-list {min-height: 0;overflow-y: auto;border-right: 1px solid var(--l-1);background: var(--bg-in);padding: 7px 10px;}
  .tp-head {display: flex;flex-direction: column;gap: 2px;padding: 2px 2px 7px;border-bottom: 1px solid var(--l-1);margin-bottom: 6px;}
  .engine-badge {font-size: 11.5px;color: var(--gold);letter-spacing: 0.08em;}
  .tp-desc {font-size: 11.5px;color: var(--t-4);line-height: 1.4;}
  .tool-arg-row {padding: 4px 2px 6px;border-bottom: 1px solid var(--l-1);margin-bottom: 4px;flex-shrink: 0;}
  .tool-arg {width: 100%;height: 24px;box-sizing: border-box;font-family: var(--font-mono);font-size: 11.5px;background: var(--bg-0);color: var(--t-1);border: 1px solid var(--l-1);border-radius: 7px;padding: 0 6px;outline: none;}
  .tool-arg::placeholder {color: var(--t-4);}
  .tool-arg:focus {border-color: var(--l-g);box-shadow: inset 2px 0 0 var(--gold);}
  .tool-row {width: 100%;display: flex;align-items: flex-start;gap: 8px;border: none;border-left: 1px solid transparent;background: transparent;color: var(--t-2);padding: 5px 6px;cursor: pointer;text-align: left;transition: background 0.13s, border-color 0.13s;}
  .tool-row:hover {background: var(--hov);}
  .tool-row.on {border-left-color: var(--gold);background: var(--act);}
  .tool-cmd {font-size: 11.5px;color: var(--gold);width: 66px;flex-shrink: 0;padding-top: 1px;}
  .tool-meta {display: flex;flex-direction: column;gap: 1px;min-width: 0;}
  .tool-meta b {font-size: 11.5px;font-weight: 500;color: var(--t-2);}
  .tool-meta small {font-size: 11.5px;color: var(--t-4);line-height: 1.35;overflow: hidden;text-overflow: ellipsis;white-space: nowrap;}
  .tool-run {margin-left: auto;font-size: 11.5px;color: var(--t-4);flex-shrink: 0;}
  .tool-row.on .tool-run {color: var(--gold);}
  .tool-result {min-height: 0;overflow-y: auto;padding: 9px 14px 20px;display: flex;flex-direction: column;}
  .tr-loading {display: flex;align-items: center;gap: 8px;font-size: 11.5px;color: var(--t-4);padding: 6px 0;}
  .tl-bar {width: 42px;height: 1.5px;background: var(--gold);opacity: 0.7;}
  .tool-res-head {display: flex;align-items: flex-start;justify-content: space-between;gap: 10px;padding-bottom: 7px;border-bottom: 1px solid var(--l-1);}
  .tr-title {display: block;font-size: 11.5px;color: var(--gold);letter-spacing: 0.04em;}
  .tr-summary {display: block;font-size: 11.5px;color: var(--t-2);margin-top: 2px;}
  .finding-list {display: flex;flex-direction: column;padding: 4px 0;border-bottom: 1px solid var(--l-1);}
  .finding {display: flex;align-items: center;gap: 10px;padding: 5px 4px 5px 8px;border-left: 2px solid var(--t-4);border-bottom: 1px solid var(--l-1);min-width: 0;}
  .finding:last-child {border-bottom: none;}
  .finding.ok {border-left-color: var(--ok);}
  .finding.warn {border-left-color: var(--warn);}
  .finding.err {border-left-color: var(--err);}
  .f-dot {width: 6px;height: 6px;flex-shrink: 0;border-radius: 50%;background: var(--t-4);}
  .finding.ok .f-dot {background: var(--ok);}
  .finding.warn .f-dot {background: var(--warn);}
  .finding.err .f-dot {background: var(--err);}
  .f-title {flex-shrink: 0;font-size: 12px;font-weight: 500;color: var(--t-2);white-space: nowrap;}
  .finding.ok .f-title {color: var(--ok);}
  .finding.warn .f-title {color: var(--warn);}
  .finding.err .f-title {color: var(--err);}
  .f-detail {flex: 1;min-width: 0;font-size: 12px;color: var(--t-3);line-height: 1.45;overflow: hidden;text-overflow: ellipsis;white-space: nowrap;}
  .f-jump {flex-shrink: 0;border: 1px solid var(--l-g);background: var(--act);color: var(--gold);font-size: 11.5px;line-height: 1.35;padding: 2px 7px;cursor: pointer;border-radius: 7px;}
  .f-jump:hover {box-shadow: inset 2px 0 0 var(--gold);}
  .raw-block {margin: 4px 0 0;padding: 5px 7px;max-height: 110px;overflow-y: auto;font-size: 11.5px;line-height: 1.45;color: var(--t-3);background: var(--bg-in);border: 1px solid var(--l-1);white-space: pre-wrap;word-break: break-word;}
  .tool-foot {display: flex;align-items: center;gap: 6px;margin-top: auto;padding-top: 7px;font-size: 11.5px;color: var(--t-4);}
</style>
