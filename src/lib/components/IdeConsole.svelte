<!-- Anchor Vault v4.4 · 底部 IDE 控制台（S5）
     规格书 CH-01 §1.2 & CH-04 §4.2：
     - 可拖拽高度 120px ~ 60vh，默认 196px，双击复位
     - 三标签严格分层：指令台（动态推理）/ 本地工具（0 LLM）/ 外部协议（MCP 审批）
     - 指令台显式 7 态 FSM + 发丝步骤流 + 成品视口 + 24px 透明脱敏气闸
     - LLM 推理本阶段不实现；此文件提供完整交互外壳与确定性本地工具结果
-->
<script lang="ts">
  import { onMount, onDestroy, tick } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";

  type Tab = "cmd" | "tools" | "mcp";
  type Fsm =
    | "IDLE"
    | "INTENT_PARSE"
    | "AIRGAP_GATE"
    | "TOOL_EXEC"
    | "SYNTHESIS"
    | "ARTIFACT_READY"
    | "COMMITTED"
    | "UNDO";

  interface TraceLine {
    no: string;
    code: string;
    label: string;
    detail: string;
    ms: string;
    state: "done" | "active" | "pending";
  }

  interface ArtifactRow { k: string; v: string; tone?: "err" | "warn" | "ok" }
  interface Artifact { title: string; rows: ArtifactRow[]; note: string }

  interface ToolRow { k: string; v: string; tone?: "err" | "warn" | "ok" }
  interface ToolResult { title: string; latency: string; summary: string; rows: ToolRow[] }

  interface Proposal { id: string; source: string; title: string; desc: string }
  interface McpClient { name: string; pid: number; scopes: string[]; last: string }
  interface AuditRow { time: string; actor: string; action: string; result: string; ok: boolean }

  const tabs: { key: Tab; label: () => string; shortcut: string }[] = [
    { key: "cmd", label: () => t("tab_cmd"), shortcut: "1" },
    { key: "tools", label: () => t("tab_tools"), shortcut: "2" },
    { key: "mcp", label: () => t("tab_mcp"), shortcut: "3" },
  ];

  // ---- 指令台状态 ----
  let cmdInput = $state("");
  let smState = $state<Fsm>("IDLE");
  let trace = $state<TraceLine[]>([]);
  let traceCollapsed = $state(false);
  let artifact = $state<Artifact | null>(null);
  let injected = $state(false);
  let running = $state(false);
  let airgapMode = $state<"local" | "cloud">("local");
  let payloadOpen = $state(false);
  let lastIntent = $state("");
  let inputEl = $state<HTMLInputElement | null>(null);
  let timers: ReturnType<typeof setTimeout>[] = [];
  let runSeq = 0;

  const quickCommands = $derived([
    { key: "q_risk", cmd: t("q_risk") },
    { key: "q_ip", cmd: t("q_ip") },
    { key: "q_orphan", cmd: t("q_orphan") },
    { key: "q_otp", cmd: t("q_otp") },
  ]);

  const fsmStates: Fsm[] = [
    "IDLE", "INTENT_PARSE", "AIRGAP_GATE", "TOOL_EXEC",
    "SYNTHESIS", "ARTIFACT_READY", "COMMITTED",
  ];

  function clearTimers() {
    for (const id of timers) clearTimeout(id);
    timers = [];
  }

  function schedule(fn: () => void, ms: number) {
    const id = setTimeout(fn, ms);
    timers.push(id);
  }

  function pushTrace(line: TraceLine) {
    trace = [...trace.map((x) => ({ ...x, state: x.state === "active" ? "done" as const : x.state })), line];
  }

  function execCmd(raw?: string) {
    const q = (raw ?? cmdInput).trim();
    if (!q) {
      inputEl?.focus();
      return;
    }
    clearTimers();
    runSeq += 1;
    const seq = runSeq;
    lastIntent = q.slice(0, 120);
    cmdInput = q;
    running = true;
    traceCollapsed = false;
    artifact = null;
    injected = false;
    smState = "INTENT_PARSE";
    trace = [];

    const intent: TraceLine = {
      no: "01", code: "INTENT", label: t("tr_intent"),
      detail: q.length > 56 ? `${q.slice(0, 56)}…` : q,
      ms: "0.1s", state: "active",
    };
    pushTrace(intent);

    schedule(() => {
      if (seq !== runSeq) return;
      smState = "AIRGAP_GATE";
      pushTrace({ no: "02", code: "AIRGAP", label: t("tr_airgap"), detail: "password=BLOCKED · pan=BLOCKED · cvv=BLOCKED · otp=BLOCKED", ms: "0.2s", state: "active" });
    }, 240);

    schedule(() => {
      if (seq !== runSeq) return;
      smState = "TOOL_EXEC";
      pushTrace({ no: "03", code: "TOOLS", label: t("tr_tools"), detail: "4 workers · local · 0 egress", ms: "0.4s", state: "active" });
    }, 560);

    schedule(() => {
      if (seq !== runSeq) return;
      smState = "SYNTHESIS";
      pushTrace({ no: "04", code: "SYNTH", label: t("tr_synth"), detail: "6 slots × IP health × card linkage", ms: "0.3s", state: "active" });
    }, 980);

    schedule(() => {
      if (seq !== runSeq) return;
      smState = "ARTIFACT_READY";
      pushTrace({ no: "05", code: "READY", label: t("tr_ready"), detail: t("tr_artifact"), ms: "0.1s", state: "active" });
      trace = trace.map((x) => ({ ...x, state: "done" }));
      artifact = buildArtifact(q);
      running = false;
      schedule(() => { if (seq === runSeq) traceCollapsed = true; }, 2600);
    }, 1380);
  }

  function buildArtifact(q: string): Artifact {
    if (/risk|风险|传导|propagat/i.test(q)) {
      return {
        title: "RISK PROPAGATION · TRACE",
        rows: [
          { k: "ROOT", v: "Oracle · Old-US (banned source)", tone: "err" },
          { k: "CHAIN", v: "acc-oracle-old → c-revolut → id-ray → addr-oxnard → net-76", tone: "err" },
          { k: "AFFECTED", v: "7 nodes · 2 isolation groups", tone: "err" },
          { k: "ACTION", v: "rotate card *2210 · isolate 76.170.82.0/24", tone: "warn" },
        ],
        note: t("cmd_inject_note"),
      };
    }
    if (/\bip\b|出口|代理|proxy/i.test(q)) {
      return {
        title: "EGRESS HEALTH · SNAPSHOT",
        rows: [
          { k: "PROXY", v: "Delaware home 68.132.44.91 (AS7922)", tone: "ok" },
          { k: "RISK", v: "4 / 100 · 0 blocklist hits", tone: "ok" },
          { k: "ZIP", v: "19901 · matched billing address", tone: "ok" },
          { k: "ACTION", v: "bind to Oracle Cloud draft · keep container A1", tone: "warn" },
        ],
        note: t("cmd_inject_note"),
      };
    }
    if (/otp|验证码|过期/i.test(q)) {
      return {
        title: "OTP QUEUE · SWEEP",
        rows: [
          { k: "ACTIVE", v: "1 · noreply@oracle.com · 749208", tone: "ok" },
          { k: "EXPIRED", v: "3 · purged from volatile cache", tone: "warn" },
          { k: "RETENTION", v: "0 plaintext OTP written to disk", tone: "ok" },
        ],
        note: t("cmd_inject_note"),
      };
    }
    return {
      title: "REGISTRATION DRAFT · ORACLE CLOUD",
      rows: [
        { k: "GROUP", v: "Overseas A", tone: "ok" },
        { k: "EMAIL", v: "ops@anchor.studio", tone: "ok" },
        { k: "CARD", v: "Brex Corporate *1185", tone: "ok" },
        { k: "ADDRESS", v: "Dover DE 19901 · ZIP matched", tone: "ok" },
        { k: "EGRESS", v: "Delaware home 68.132.44.91", tone: "ok" },
        { k: "CONFLICT", v: "0 cross-group card or subnet reuse", tone: "ok" },
      ],
      note: t("cmd_inject_note"),
    };
  }

  function injectArtifact() {
    if (!artifact) return;
    injected = true;
    smState = "COMMITTED";
    trace = [...trace, { no: "06", code: "COMMIT", label: t("tr_committed"), detail: "preview only · staging required", ms: "0.1s", state: "done" }];
    traceCollapsed = false;
    showToast(t("cmd_injected"));
  }

  function undoInjection() {
    if (!injected) return;
    injected = false;
    smState = "UNDO";
    trace = [...trace, { no: "07", code: "UNDO", label: t("tr_undo"), detail: "restored pre-injection snapshot", ms: "0.1s", state: "done" }];
    showToast(t("cmd_undone"));
  }

  function clearConsole() {
    clearTimers();
    runSeq += 1;
    cmdInput = "";
    trace = [];
    artifact = null;
    injected = false;
    running = false;
    smState = "IDLE";
    traceCollapsed = false;
    inputEl?.focus();
  }

  function copyArtifact() {
    if (!artifact) return;
    const text = [artifact.title, ...artifact.rows.map((r) => `${r.k}: ${r.v}`)].join("\n");
    navigator.clipboard?.writeText(text).catch(() => {});
    showToast(t("copied"));
  }

  const payload = $derived(JSON.stringify({
    mode: airgapMode === "local" ? "ollama-local" : "byok-cloud",
    outbound_bytes: airgapMode === "local" ? 0 : 184,
    intent: lastIntent.slice(0, 80),
    tool_calls: ["scan_addr_fp", "check_risk_prop", "check_ip_health"],
    redactions: {
      password: "[BLOCKED]",
      full_pan: "[BLOCKED]",
      cvv: "[BLOCKED]",
      expiry: "[BLOCKED]",
      totp_seed: "[BLOCKED]",
      mail_otp: "[BLOCKED]",
    },
  }, null, 2));

  const traceSummary = $derived(
    `${t("cmd_summary_a")} ${trace.length} ${t("cmd_summary_b")} 3 ${t("cmd_summary_c")}`,
  );

  // ---- 本地工具 ----
  const tools = $derived([
    { id: "audit", cmd: "/audit", title: t("tools_audit"), desc: t("tools_audit_desc") },
    { id: "ip", cmd: "/ip", title: t("tools_ip"), desc: t("tools_ip_desc") },
    { id: "history", cmd: "/history", title: t("tools_history"), desc: t("tools_history_desc") },
    { id: "risk", cmd: "/risk", title: t("tools_risk"), desc: t("tools_risk_desc") },
    { id: "mail", cmd: "/mail-scan", title: t("tools_mail"), desc: t("tools_mail_desc") },
  ]);

  let activeTool = $state("audit");
  let toolRunning = $state(false);
  let toolResults = $state<Record<string, ToolResult>>({});
  let toolTimer: ReturnType<typeof setTimeout> | null = null;

  function runTool(id: string) {
    if (toolRunning) return;
    activeTool = id;
    toolRunning = true;
    if (toolTimer) clearTimeout(toolTimer);
    toolTimer = setTimeout(() => {
      toolResults = { ...toolResults, [id]: buildToolResult(id) };
      toolRunning = false;
    }, 420);
  }

  function buildToolResult(id: string): ToolResult {
    if (id === "audit") {
      return {
        title: "/audit · SIX-DIMENSION AUDIT",
        latency: "118ms",
        summary: "2 HIGH · 2 WATCH · 2 COMPLIANT",
        rows: [
          { k: t("tools_dim_1"), v: "2 high · Dover DE / Oxnard CA", tone: "err" },
          { k: t("tools_dim_2"), v: "3 implicit · recovery email, phone, SSH", tone: "warn" },
          { k: t("tools_dim_3"), v: "2 conflicts · card *4829, /24 76.170.82.0", tone: "err" },
          { k: t("tools_dim_4"), v: "4 dormant · >60 days zero use", tone: "warn" },
          { k: t("tools_dim_5"), v: "2 rotate · >180 days", tone: "warn" },
          { k: t("tools_dim_6"), v: "0 plaintext key · compliant", tone: "ok" },
        ],
      };
    }
    if (id === "ip") {
      return {
        title: "/ip · SANDBOX PROBE",
        latency: "86ms",
        summary: "AS7922 · RISK 4 · 0 BLOCKLIST HITS",
        rows: [
          { k: "ASN", v: "AS7922 Comcast · ISP native", tone: "ok" },
          { k: "LOCATION", v: "Dover, DE · ZIP 19901", tone: "ok" },
          { k: "ZIP CALIBRATION", v: "matched billing address", tone: "ok" },
          { k: "BLOCKLISTS", v: "0 / 84", tone: "ok" },
          { k: "rDNS", v: "c-68-132-44-91.hsd1.de.comcast.net", tone: "ok" },
        ],
      };
    }
    if (id === "history") {
      return {
        title: "/history · CROSS-TABLE TRACE",
        latency: "64ms",
        summary: "8 HITS · field_history + appeal_logs + mail_messages",
        rows: [
          { k: "entities", v: "Oracle · Old-US · status=banned · 2026-08-14" },
          { k: "field_history", v: "password rotated 2× · latest 2026-09-02", tone: "warn" },
          { k: "appeal_logs", v: "appeal #A-119 · rejected · 2026-08-19", tone: "err" },
          { k: "mail_messages", v: "3 receipts · 1 OTP · 0 plaintext retained", tone: "ok" },
        ],
      };
    }
    if (id === "risk") {
      return {
        title: "/risk · PROPAGATION CHAIN",
        latency: "132ms",
        summary: "ROOT 1 · 7 AFFECTED · DEPTH 4",
        rows: [
          { k: "ROOT", v: "Oracle · Old-US · banned source", tone: "err" },
          { k: "HOP 1", v: "Revolut *2210 · tainted billing", tone: "err" },
          { k: "HOP 2", v: "Ray Chen · identity reuse", tone: "err" },
          { k: "HOP 3", v: "Oxnard CA 93035 · address + egress", tone: "err" },
          { k: "HOP 4", v: "76.170.82.0/24 · AWS + OpenAI", tone: "err" },
        ],
      };
    }
    return {
      title: "/mail-scan · UNMANAGED ACCOUNTS",
      latency: "204ms",
      summary: "5 MAILBOXES · 2 UNMANAGED · 1 LIVE OTP",
      rows: [
        { k: "ops@anchor.studio", v: "142 messages · 0 unmanaged", tone: "ok" },
        { k: "rayyy@gmail.com", v: "2 unmanaged accounts · Oracle / Mercury", tone: "warn" },
        { k: "jinnan@outlook.jp", v: "0 unmanaged · 41 messages", tone: "ok" },
        { k: "ACTION", v: "2 drafts staged · awaiting approval", tone: "warn" },
      ],
    };
  }

  // ---- MCP ----
  const isWindows = typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);
  const pipePath = isWindows ? "\\\\.\\pipe\\anchor-vault" : "/tmp/anchor-vault.sock";

  const clients: McpClient[] = [
    { name: "Claude Code", pid: 8841, scopes: ["topology", "soul"], last: "12:04:18" },
    { name: "Cursor", pid: 11208, scopes: ["topology", "write"], last: "12:05:02" },
  ];

  let proposals = $state<Proposal[]>([
    { id: "p-1", source: "Claude Code", title: "批量整理 34 条旧邮箱", desc: "将 34 条未纳管邮箱合并至 6 个既有底座，保留 field_history。" },
    { id: "p-2", source: "Cursor", title: "合并 3 个重复地址指纹", desc: "Dover DE 19901 的 3 份重复地址归一，预计删除 2 条孤儿记录。" },
  ]);

  const auditLog: AuditRow[] = [
    { time: "12:06:41", actor: "Claude Code", action: "read vault://topology", result: "allowed · redacted", ok: true },
    { time: "12:06:12", actor: "Cursor", action: "request full PAN", result: "denied · hard block", ok: false },
    { time: "12:05:58", actor: "Cursor", action: "propose merge diff", result: "staged · pending", ok: true },
    { time: "12:04:18", actor: "Claude Code", action: "read vault://soul", result: "allowed · 0 secrets", ok: true },
  ];

  $effect(() => {
    appState.pendingCount = proposals.length;
  });

  function approveProposal(id: string) {
    proposals = proposals.filter((p) => p.id !== id);
    showToast(t("mcp_approved"));
  }
  function rejectProposal(id: string) {
    proposals = proposals.filter((p) => p.id !== id);
    showToast(t("mcp_rejected"));
  }
  function approveAll() {
    proposals = [];
    showToast(t("mcp_approved"));
  }

  // ---- 高度拖拽 ----
  let isResizing = $state(false);
  let startY = 0;
  let startH = 0;

  function clampH(h: number) {
    const max = Math.max(160, Math.min(window.innerHeight * 0.6, window.innerHeight - 180));
    return Math.min(max, Math.max(120, h));
  }

  function onResizerPointerDown(e: PointerEvent) {
    isResizing = true;
    startY = e.clientY;
    startH = appState.consoleH;
    e.preventDefault();
  }

  function onResizerKey(e: KeyboardEvent) {
    if (e.key === "ArrowUp") { e.preventDefault(); appState.consoleH = clampH(appState.consoleH + 16); }
    else if (e.key === "ArrowDown") { e.preventDefault(); appState.consoleH = clampH(appState.consoleH - 16); }
    else if (e.key === "Home") { e.preventDefault(); appState.consoleH = 196; }
    else if (e.key === "End") { e.preventDefault(); appState.consoleH = clampH(window.innerHeight * 0.6); }
  }

  function onWindowMove(e: PointerEvent) {
    if (!isResizing) return;
    const delta = startY - e.clientY;
    appState.consoleH = clampH(startH + delta);
  }
  function onWindowUp() {
    isResizing = false;
  }

  // ---- 外部注入 / 全局撤销 ----
  let lastDraftSeq = 0;
  $effect(() => {
    const seq = appState.consoleDraftSeq;
    if (seq > lastDraftSeq) {
      lastDraftSeq = seq;
      const draft = appState.consoleDraft;
      if (draft) {
        appState.consoleOpen = true;
        appState.consoleTab = "cmd";
        cmdInput = draft;
        appState.consoleDraft = "";
        tick().then(() => execCmd(draft));
      }
    }
  });

  let lastUndoSeq = 0;
  $effect(() => {
    const seq = appState.consoleUndoSeq;
    if (seq > lastUndoSeq) {
      lastUndoSeq = seq;
      if (injected) undoInjection();
    }
  });

  function switchTab(tab: Tab) {
    appState.consoleTab = tab;
    if (tab === "cmd") tick().then(() => inputEl?.focus());
  }

  onMount(() => {
    window.addEventListener("pointermove", onWindowMove);
    window.addEventListener("pointerup", onWindowUp);
    return () => {
      window.removeEventListener("pointermove", onWindowMove);
      window.removeEventListener("pointerup", onWindowUp);
    };
  });

  onDestroy(() => {
    clearTimers();
    if (toolTimer) clearTimeout(toolTimer);
  });

  const consoleStyle = $derived(appState.consoleOpen ? `height: ${appState.consoleH}px;` : "");
  const compact = $derived(appState.consoleH < 168);
</script>

<section
  class="ide-console"
  class:closed={!appState.consoleOpen}
  class:resizing={isResizing}
  class:compact
  class:tight={appState.consoleH < 250}
  style={consoleStyle}
  aria-label={t("tab_cmd")}
>
  <!-- 拖拽条：button 保证键盘可达 -->
  <button
    class="ide-resizer"
    aria-label={t("console_resize_aria")}
    title={t("console_resize_hint")}
    onpointerdown={onResizerPointerDown}
    ondblclick={() => { appState.consoleH = 196; }}
    onkeydown={onResizerKey}
  ></button>

  <!-- 标签栏 -->
  <div class="ide-bar">
    <div class="ide-tabs" role="tablist" aria-label={t("tab_cmd")}>
      {#each tabs as tab (tab.key)}
        <button
          class="ide-tab"
          class:on={appState.consoleTab === tab.key}
          role="tab"
          aria-selected={appState.consoleTab === tab.key}
          onclick={() => switchTab(tab.key)}
        >
          {tab.label()}
          <span class="tab-key f-mono">{tab.shortcut}</span>
        </button>
      {/each}
    </div>
    <div class="ide-bar-right">
      <span class="ide-status f-mono">{smState}</span>
      <button
        class="lnk btn-xs"
        onclick={() => { appState.consoleOpen = false; }}
        title={t("collapse")}
      >
        {t("collapse")}
      </button>
    </div>
  </div>

  <!-- 内容区 -->
  <div class="ide-content">
    {#if appState.consoleTab === "cmd"}
      <div class="cmd-pane" class:compact>
        <!-- 左：输入 + 步骤流 + 气闸 -->
        <div class="cmd-left">
          <div class="qt-strip" aria-label={t("cmd_quick")}>
            {#each quickCommands as chip (chip.key)}
              <button class="qt-chip" onclick={() => execCmd(chip.cmd)}>{chip.cmd}</button>
            {/each}
            <button class="qt-clear" onclick={clearConsole}>{t("cmd_clear")}</button>
          </div>

          <div class="prompt-line">
            <span class="prompt-caret f-mono">›</span>
            <input
              bind:this={inputEl}
              class="prompt-in f-mono"
              bind:value={cmdInput}
              placeholder={t("cmd_placeholder")}
              aria-label={t("cmd_aria")}
              onkeydown={(e) => { if (e.key === "Enter" && cmdInput.trim()) execCmd(); }}
            />
            <button class="prompt-run" onclick={() => execCmd()} disabled={!cmdInput.trim()} aria-label={t("cmd_run")}>
              {t("cmd_run")}
            </button>
            <span class="sm-pill f-mono" class:busy={running}>{smState}</span>
          </div>

          <div class="trace-pane" aria-live="polite" aria-label={t("cmd_quick")}>
            {#if traceCollapsed && trace.length > 0}
              <button class="trace-summary f-mono" onclick={() => { traceCollapsed = false; }}>
                <span>{traceSummary}</span>
                <span class="ts-action">{t("cmd_expand")}</span>
              </button>
            {:else if trace.length > 0}
              {#each trace as line (line.no + line.code)}
                <div class="tr-row f-mono" class:active={line.state === "active"}>
                  <span class="tr-no">{line.no}</span>
                  <span class="tr-code">{line.code}</span>
                  <span class="tr-detail">{line.label}</span>
                  <span class="tr-sub">{line.detail}</span>
                  <span class="tr-ms">{line.ms}</span>
                </div>
              {/each}
              {#if trace.length > 1}
                <button class="trace-collapse f-mono" onclick={() => { traceCollapsed = true; }}>{t("cmd_collapse")}</button>
              {/if}
            {:else}
              <div class="tr-row f-mono tr-idle">{t("cmd_await")}</div>
            {/if}
          </div>

          <!-- 24px 透明脱敏气闸 -->
          <div class="airgap-strip" class:cloud={airgapMode === "cloud"}>
            <div class="ag-left">
              <span class="ag-shield" aria-hidden="true">
                <svg width="10" height="11" viewBox="0 0 24 24" fill="none">
                  <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" stroke="currentColor" stroke-width="1.7"/>
                </svg>
              </span>
              <span class="ag-mode f-mono">{airgapMode === "local" ? t("cmd_airgap_local") : t("cmd_airgap_cloud")}</span>
              <span class="ag-note">{airgapMode === "local" ? t("cmd_offline") : t("cmd_cloud_warn")}</span>
            </div>
            <div class="ag-right">
              <button class="ag-btn" class:on={payloadOpen} onclick={() => { payloadOpen = !payloadOpen; }}>
                {t("cmd_inspect")}
              </button>
              <div class="ag-toggle" role="group" aria-label="airgap mode">
                <button class:on={airgapMode === "local"} onclick={() => { airgapMode = "local"; }}>LOCAL</button>
                <button class:on={airgapMode === "cloud"} onclick={() => { airgapMode = "cloud"; }}>BYOK</button>
              </div>
            </div>
          </div>

          {#if payloadOpen}
            <div class="payload-panel" role="region" aria-label={t("cmd_payload_title")}>
              <div class="pp-head">
                <strong class="f-mono">{t("cmd_payload_title")}</strong>
                <button class="lnk btn-xs" onclick={() => { payloadOpen = false; }}>{t("err_dismiss")}</button>
              </div>
              <pre class="pp-code f-mono">{payload}</pre>
              <div class="pp-note">{t("cmd_payload_note")}</div>
            </div>
          {/if}
        </div>

        <!-- 右：成品视口 -->
        <div class="cmd-right">
          {#if artifact}
            <div class="artifact-head">
              <span class="art-title f-mono">{artifact.title}</span>
              <span class="tag" class:tag-ok={injected}>{injected ? "COMMITTED" : "READY"}</span>
            </div>
            <div class="art-body">
              {#each artifact.rows as row (row.k)}
                <div class="art-row">
                  <span class="art-k f-mono">{row.k}</span>
                  <span class="art-v" class:err={row.tone === "err"} class:warn={row.tone === "warn"} class:ok={row.tone === "ok"}>{row.v}</span>
                </div>
              {/each}
            </div>
            <div class="art-note">{artifact.note}</div>
            <div class="art-actions">
              {#if injected}
                <button class="btn btn-xs" onclick={undoInjection}>{t("cmd_undo")}</button>
              {:else}
                <button class="btn btn-xs btn-gold" onclick={injectArtifact}>{t("cmd_inject")}</button>
              {/if}
              <button class="btn btn-xs" onclick={copyArtifact}>{t("cmd_copy")}</button>
              <span class="art-hint f-mono">{t("cmd_artifact_note")}</span>
            </div>
          {:else}
            <div class="artifact-empty">
              <div class="fsm-rail f-mono" aria-label="FSM">
                {#each fsmStates as st, i (st)}
                  <span class="fsm-step" class:on={smState === st} class:passed={fsmStates.indexOf(smState) > i}>
                    <i>{String(i + 1).padStart(2, "0")}</i>
                    {st}
                  </span>
                {/each}
              </div>
              <div class="ae-title">{t("cmd_artifact_title")}</div>
              <p>{t("cmd_artifact_note")}</p>
            </div>
          {/if}
        </div>
      </div>

    {:else if appState.consoleTab === "tools"}
      <div class="tools-pane">
        <aside class="tool-list">
          <div class="tp-head">
            <span class="engine-badge f-mono">{t("tools_engine")}</span>
            <span class="tp-desc">{t("tools_desc")}</span>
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
            <div class="tool-rows">
              {#each res.rows as row (row.k)}
                <div class="tool-rrow">
                  <span class="tr-k f-mono">{row.k}</span>
                  <span class="tr-v" class:err={row.tone === "err"} class:warn={row.tone === "warn"} class:ok={row.tone === "ok"}>{row.v}</span>
                </div>
              {/each}
            </div>
            <div class="tool-foot f-mono">
              {t("tools_last_run")} · {new Date().toLocaleTimeString(appState.lang === "zh" ? "zh-CN" : "en-US", { hour12: false })}
              <span class="dot-ok"></span> {t("tools_engine")}
            </div>
          {:else}
            <div class="tr-loading f-mono">{t("tools_empty")}</div>
          {/if}
        </section>
      </div>

    {:else}
      <div class="mcp-pane">
        <aside class="mcp-left">
          <div class="mcp-sec-title f-mono">{t("mcp_pipe")}</div>
          <div class="pipe-box">
            <span class="dot-ok"></span>
            <span class="pipe-path f-mono">{pipePath}</span>
            <span class="tag tag-ok">{t("mcp_listening")}</span>
          </div>
          <div class="mcp-note">{t("mcp_pending_hint")}</div>

          <div class="mcp-sec-title f-mono">{t("mcp_clients")}</div>
          {#each clients as c (c.pid)}
            <div class="mcp-client">
              <div class="mc-main">
                <span class="mc-name">{c.name}</span>
                <span class="f-mono mc-pid">PID {c.pid}</span>
                <span class="tag tag-ok">{t("mcp_trusted")}</span>
              </div>
              <div class="mc-meta f-mono">
                <span>{c.last}</span>
                {#each c.scopes as s (s)}
                  <span class="scope">{s === "topology" ? t("mcp_scope_topology") : s === "soul" ? t("mcp_scope_soul") : t("mcp_scope_write")}</span>
                {/each}
              </div>
            </div>
          {/each}

          <div class="mcp-note">{t("mcp_handle_note")}</div>

          <div class="mcp-sec-title f-mono">{t("mcp_audit")}</div>
          <div class="mcp-audit f-mono">
            {#each auditLog as a (a.time)}
              <div class="ma-row">
                <span class="ma-time">{a.time}</span>
                <span class="ma-actor">{a.actor}</span>
                <span class="ma-action">{a.action}</span>
                <span class="ma-res" class:bad={!a.ok}>{a.result}</span>
              </div>
            {/each}
          </div>
        </aside>

        <section class="mcp-right">
          <div class="mcp-proposals-head">
            <div>
              <span class="mp-title">{t("mcp_proposals")}</span>
              <span class="mp-sub">{t("mcp_write_gate")}</span>
            </div>
            {#if proposals.length > 0}
              <button class="btn btn-xs btn-gold" onclick={approveAll}>{t("mcp_approve_all")}</button>
            {/if}
          </div>

          {#if proposals.length === 0}
            <div class="mp-empty f-mono">{t("mcp_no_pending")} · {t("mcp_none_left")}</div>
          {:else}
            {#each proposals as p (p.id)}
              <article class="proposal">
                <div class="prop-head">
                  <span class="prop-source f-mono">{p.source} · {p.id}</span>
                  <span class="tag tag-w">{t("pending")}</span>
                </div>
                <div class="prop-title">{p.title}</div>
                <p class="prop-desc">{p.desc}</p>
                <div class="prop-actions">
                  <button class="btn btn-xs btn-gold" onclick={() => approveProposal(p.id)}>{t("mcp_approve")}</button>
                  <button class="btn btn-xs" onclick={() => rejectProposal(p.id)}>{t("mcp_reject")}</button>
                </div>
              </article>
            {/each}
          {/if}
        </section>
      </div>
    {/if}
  </div>
</section>

<style>
  .ide-resizer {
    position: absolute; top: 0; left: 0; right: 0;
    height: 5px; cursor: ns-resize; z-index: 15;
    border: none; background: transparent; padding: 0;
  }
  .ide-resizer:hover, .ide-resizer:focus-visible { background: var(--l-g); opacity: 0.45; }
  .ide-resizer:focus-visible { outline: 1px solid var(--gold); outline-offset: -1px; }

  .ide-bar {
    height: 31px; flex-shrink: 0;
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 18px;
    background: var(--bg-0); border-bottom: 1px solid var(--l-1);
    user-select: none;
  }
  .ide-tabs { display: flex; align-items: center; gap: 16px; }
  .ide-bar-right { display: flex; align-items: center; gap: 10px; }
  .ide-status { font-size: 9.5px; color: var(--t-4); letter-spacing: 0.08em; }

  .ide-tab {
    position: relative; border: none; background: transparent;
    color: var(--t-3); font-family: var(--font-serif);
    font-size: 12px; padding: 5px 2px; cursor: pointer;
    display: inline-flex; align-items: center; gap: 5px;
    transition: color 0.13s;
  }
  .ide-tab:hover { color: var(--t-1); }
  .ide-tab.on { color: var(--gold); font-weight: 600; }
  .ide-tab.on::after {
    content: ""; position: absolute;
    left: 0; right: 0; bottom: -1px;
    height: 1.5px; background: var(--gold);
  }
  .tab-key {
    font-size: 8.5px; color: var(--t-4); border: 1px solid var(--l-1);
    padding: 0 3px; line-height: 12px; border-radius: 1px;
  }
  .ide-tab.on .tab-key { color: var(--gold); border-color: var(--l-g); }

  .ide-content {
    flex: 1; min-height: 0;
    display: flex; flex-direction: column;
    overflow: hidden; background: var(--bg-1);
  }

  /* ---- 指令台 ---- */
  .cmd-pane {
    flex: 1; min-height: 0;
    display: grid; grid-template-columns: 0.94fr 1.06fr;
    overflow: hidden;
  }
  .cmd-left {
    min-height: 0; display: flex; flex-direction: column;
    border-right: 1px solid var(--l-1); background: var(--bg-in);
    position: relative;
  }
  .cmd-right {
    min-height: 0; display: flex; flex-direction: column;
    overflow: hidden; background: var(--bg-1); padding: 0 14px;
  }

  .qt-strip {
    display: flex; align-items: center; gap: 5px; flex-wrap: wrap;
    padding: 5px 12px; border-bottom: 1px solid var(--l-1); flex-shrink: 0;
  }
  .qt-chip {
    border: 1px solid var(--l-1); background: transparent; color: var(--t-3);
    font-family: var(--font-serif); font-size: 10.5px; padding: 2px 7px;
    border-radius: 2px; cursor: pointer; transition: all 0.13s;
  }
  .qt-chip:hover { color: var(--gold); border-color: var(--l-g); background: var(--act); }
  .qt-clear {
    margin-left: auto; border: none; background: transparent; color: var(--t-4);
    font-size: 10.5px; cursor: pointer; font-family: var(--font-serif);
  }
  .qt-clear:hover { color: var(--t-2); }

  .prompt-line {
    display: flex; align-items: center; gap: 8px; padding: 4px 12px;
    border-bottom: 1px solid var(--l-1); flex-shrink: 0;
  }
  .prompt-caret { color: var(--gold); font-size: 12px; }
  .prompt-in {
    flex: 1; border: none !important; background: transparent !important;
    padding: 0 !important; height: 24px; font-size: 12px !important;
    color: var(--t-1) !important; outline: none !important;
  }
  .prompt-in::placeholder { color: var(--t-4); }
  .prompt-run {
    border: 1px solid var(--l-g); background: var(--act); color: var(--gold);
    font-family: var(--font-serif); font-size: 10.5px; padding: 2px 8px;
    border-radius: 2px; cursor: pointer; white-space: nowrap;
  }
  .prompt-run:disabled { opacity: 0.35; cursor: default; }
  .sm-pill {
    font-size: 8.5px; color: var(--t-4); border: 1px solid var(--l-1);
    padding: 1px 5px; border-radius: 2px; letter-spacing: 0.04em;
    max-width: 118px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  .sm-pill.busy { color: var(--gold); border-color: var(--l-g); }

  .trace-pane {
    flex: 1; min-height: 0; overflow-y: auto;
    padding: 6px 12px; font-size: 10.5px;
    display: flex; flex-direction: column; gap: 3px;
  }
  .tr-row {
    display: flex; align-items: baseline; gap: 6px;
    color: var(--t-3); line-height: 1.45; border-left: 1px solid transparent;
    padding-left: 5px; min-height: 16px;
  }
  .tr-row.active { border-left-color: var(--gold); }
  .tr-no { color: var(--t-4); font-size: 9.5px; width: 16px; flex-shrink: 0; }
  .tr-code { color: var(--gold); font-size: 9px; letter-spacing: 0.06em; width: 52px; flex-shrink: 0; }
  .tr-detail { color: var(--t-2); }
  .tr-sub { color: var(--t-4); font-size: 9.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tr-ms { margin-left: auto; color: var(--t-4); font-size: 9px; flex-shrink: 0; }
  .tr-idle { color: var(--t-4); }
  .trace-summary {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    width: 100%; border: none; background: transparent; color: var(--t-3);
    font-size: 10.5px; cursor: pointer; padding: 3px 0; text-align: left;
  }
  .trace-summary:hover { color: var(--t-1); }
  .ts-action { color: var(--gold); font-size: 9.5px; }
  .trace-collapse {
    align-self: flex-start; border: none; background: transparent;
    color: var(--t-4); font-size: 9.5px; cursor: pointer; padding: 1px 0;
  }

  /* ---- 气闸 ---- */
  .airgap-strip {
    height: 24px; flex-shrink: 0;
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 10px;
    border-top: 1px solid var(--l-g); background: var(--bg-0);
    font-size: 9.5px; color: var(--t-4);
  }
  .airgap-strip.cloud { border-top-color: var(--warn); }
  .ag-left { display: flex; align-items: center; gap: 7px; min-width: 0; }
  .ag-shield { color: var(--ok); display: inline-flex; }
  .airgap-strip.cloud .ag-shield { color: var(--warn); }
  .ag-mode { color: var(--gold); white-space: nowrap; }
  .ag-note { font-size: 9.5px; color: var(--t-4); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ag-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
  .ag-btn {
    border: none; background: transparent; color: var(--t-4); font-size: 9.5px;
    cursor: pointer; text-decoration: underline; text-underline-offset: 2px;
  }
  .ag-btn:hover, .ag-btn.on { color: var(--gold); }
  .ag-toggle { display: inline-flex; border: 1px solid var(--l-1); }
  .ag-toggle button {
    border: none; background: transparent; color: var(--t-4);
    font-family: var(--font-mono); font-size: 8.5px; padding: 1px 6px; cursor: pointer;
  }
  .ag-toggle button.on { background: var(--act); color: var(--gold); }

  .payload-panel {
    position: absolute; left: 0; right: 0; bottom: 24px; z-index: 12;
    background: var(--bg-0); border-top: 1px solid var(--l-g);
    padding: 7px 12px 8px;
    max-height: calc(100% - 24px); overflow-y: auto;
  }
  .pp-head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 5px; }
  .pp-head strong { font-size: 10px; color: var(--gold); letter-spacing: 0.04em; }
  .pp-code {
    font-size: 9.5px; line-height: 1.5; color: var(--t-2);
    white-space: pre-wrap; margin: 0; background: var(--bg-in); padding: 6px 8px;
    border: 1px solid var(--l-1); max-height: 88px; overflow-y: auto;
  }
  .pp-note { font-size: 9.5px; color: var(--t-4); margin-top: 4px; }

  /* ---- 成品视口 ---- */
  .artifact-head {
    height: 31px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between;
    border-bottom: 1px solid var(--l-1);
  }
  .art-title { font-size: 10px; color: var(--gold); letter-spacing: 0.04em; }
  .art-body { flex: 1; min-height: 0; overflow-y: auto; padding: 4px 0; }
  .art-row {
    display: flex; align-items: baseline; gap: 10px; padding: 4px 0;
    border-bottom: 1px solid var(--l-1); font-size: 11px;
  }
  .art-k { width: 78px; flex-shrink: 0; color: var(--t-4); font-size: 9px; letter-spacing: 0.04em; }
  .art-v { color: var(--t-2); line-height: 1.4; }
  .art-v.err { color: var(--err); }
  .art-v.warn { color: var(--warn); }
  .art-v.ok { color: var(--t-2); }
  .art-note { font-size: 9px; color: var(--t-4); padding: 5px 0; border-top: 1px solid var(--l-1); }
  .art-actions { display: flex; align-items: center; gap: 6px; flex-shrink: 0; padding-bottom: 4px; }
  .art-hint { font-size: 8.5px; color: var(--t-4); margin-left: auto; text-align: right; line-height: 1.3; }

  .artifact-empty {
    flex: 1; display: flex; flex-direction: column; justify-content: center; gap: 8px;
    padding: 8px 0; min-height: 0;
  }
  .fsm-rail { display: flex; flex-wrap: wrap; gap: 4px 10px; }
  .fsm-step {
    display: inline-flex; align-items: center; gap: 4px;
    font-size: 8.5px; color: var(--t-4); letter-spacing: 0.02em;
  }
  .fsm-step i { font-style: normal; color: var(--t-4); opacity: 0.6; }
  .fsm-step.on { color: var(--gold); }
  .fsm-step.on i { color: var(--gold); opacity: 1; }
  .fsm-step.passed { color: var(--t-3); }
  .ae-title { font-size: 11.5px; font-weight: 600; color: var(--t-2); margin-top: 2px; }
  .artifact-empty p { font-size: 10.5px; color: var(--t-4); line-height: 1.5; max-width: 460px; }

  /* ---- 紧凑模式 ---- */
  .cmd-pane.compact .qt-strip { display: none; }
  .cmd-pane.compact .cmd-right { display: none; }
  .cmd-pane.compact { grid-template-columns: 1fr; }
  .cmd-pane.compact .cmd-left { border-right: none; }
  .cmd-pane.compact .payload-panel { max-height: 100px; }

  /* ---- 默认 196px 高度下的高密排布 ---- */
  .ide-console.tight .qt-strip { padding: 3px 12px; }
  .ide-console.tight .prompt-line { padding: 3px 12px; }
  .ide-console.tight .trace-pane { padding: 4px 12px; gap: 1px; }
  .ide-console.tight .tr-sub { display: none; }
  .ide-console.tight .tr-row { min-height: 15px; }
  .ide-console.tight .artifact-head { height: 27px; }
  .ide-console.tight .art-row { padding: 2px 0; }
  .ide-console.tight .art-note,
  .ide-console.tight .art-hint { display: none; }
  .ide-console.tight .art-actions { padding-bottom: 3px; }
  .ide-console.tight .tp-desc { display: none; }
  .ide-console.tight .tp-head { padding-bottom: 5px; margin-bottom: 3px; }
  .ide-console.tight .tool-row { padding: 3px 6px; }
  .ide-console.tight .tool-meta small { display: none; }
  .ide-console.tight .tool-result { padding: 4px 12px; }
  .ide-console.tight .tool-res-head { padding-bottom: 4px; }
  .ide-console.tight .tool-rrow { padding: 1px 0; }
  .ide-console.tight .tr-v { font-size: 10.5px; line-height: 1.35; }
  .ide-console.tight .tr-k { font-size: 9px; }
  .ide-console.tight .tool-foot { display: none; }

  /* ---- 本地工具 ---- */
  .tools-pane {
    flex: 1; min-height: 0; display: grid; grid-template-columns: 330px 1fr;
    overflow: hidden;
  }
  .tool-list {
    min-height: 0; overflow-y: auto; border-right: 1px solid var(--l-1);
    background: var(--bg-in); padding: 7px 10px;
  }
  .tp-head { display: flex; flex-direction: column; gap: 2px; padding: 2px 2px 7px; border-bottom: 1px solid var(--l-1); margin-bottom: 6px; }
  .engine-badge { font-size: 9px; color: var(--gold); letter-spacing: 0.08em; }
  .tp-desc { font-size: 9.5px; color: var(--t-4); line-height: 1.4; }

  .tool-row {
    width: 100%; display: flex; align-items: flex-start; gap: 8px;
    border: none; border-left: 1px solid transparent; background: transparent;
    color: var(--t-2); padding: 5px 6px; cursor: pointer; text-align: left;
    transition: background 0.13s, border-color 0.13s;
  }
  .tool-row:hover { background: var(--hov); }
  .tool-row.on { border-left-color: var(--gold); background: var(--act); }
  .tool-cmd { font-size: 9.5px; color: var(--gold); width: 66px; flex-shrink: 0; padding-top: 1px; }
  .tool-meta { display: flex; flex-direction: column; gap: 1px; min-width: 0; }
  .tool-meta b { font-size: 11px; font-weight: 500; color: var(--t-2); }
  .tool-meta small { font-size: 9px; color: var(--t-4); line-height: 1.35; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .tool-run { margin-left: auto; font-size: 9px; color: var(--t-4); flex-shrink: 0; }
  .tool-row.on .tool-run { color: var(--gold); }

  .tool-result { min-height: 0; overflow-y: auto; padding: 9px 14px; display: flex; flex-direction: column; }
  .tr-loading { display: flex; align-items: center; gap: 8px; font-size: 10.5px; color: var(--t-4); padding: 6px 0; }
  .tl-bar { width: 42px; height: 1.5px; background: var(--gold); opacity: 0.7; }
  .tool-res-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; padding-bottom: 7px; border-bottom: 1px solid var(--l-1); }
  .tr-title { display: block; font-size: 10px; color: var(--gold); letter-spacing: 0.04em; }
  .tr-summary { display: block; font-size: 11px; color: var(--t-2); margin-top: 2px; }
  .tool-rows { display: flex; flex-direction: column; }
  .tool-rrow { display: flex; align-items: baseline; gap: 10px; padding: 5px 0; border-bottom: 1px solid var(--l-1); }
  .tr-k { width: 170px; flex-shrink: 0; font-size: 9.5px; color: var(--t-4); }
  .tr-v { font-size: 11px; color: var(--t-2); line-height: 1.4; }
  .tr-v.err { color: var(--err); }
  .tr-v.warn { color: var(--warn); }
  .tr-v.ok { color: var(--t-2); }
  .tool-foot { display: flex; align-items: center; gap: 6px; margin-top: auto; padding-top: 7px; font-size: 9px; color: var(--t-4); }

  /* ---- MCP ---- */
  .mcp-pane { flex: 1; min-height: 0; display: grid; grid-template-columns: 1fr 1fr; overflow: hidden; }
  .mcp-left {
    min-height: 0; overflow-y: auto; border-right: 1px solid var(--l-1);
    background: var(--bg-in); padding: 8px 12px;
  }
  .mcp-right { min-height: 0; overflow-y: auto; padding: 8px 14px; }
  .mcp-sec-title { font-size: 9px; color: var(--gold); letter-spacing: 0.1em; margin: 7px 0 4px; }
  .mcp-sec-title:first-child { margin-top: 0; }
  .pipe-box {
    display: flex; align-items: center; gap: 7px;
    border: 1px solid var(--l-1); background: var(--bg-0); padding: 5px 8px;
  }
  .pipe-path { font-size: 10px; color: var(--t-2); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .mcp-note { font-size: 9.5px; color: var(--t-4); line-height: 1.45; margin-top: 4px; }
  .mcp-client { border-bottom: 1px solid var(--l-1); padding: 5px 0; }
  .mc-main { display: flex; align-items: center; gap: 7px; }
  .mc-name { font-size: 11px; color: var(--t-2); }
  .mc-pid { font-size: 9px; color: var(--t-4); }
  .mc-meta { display: flex; flex-wrap: wrap; gap: 5px; margin-top: 3px; font-size: 9px; color: var(--t-4); }
  .scope { border: 1px solid var(--l-1); padding: 0 4px; border-radius: 1px; }
  .mcp-audit { display: flex; flex-direction: column; gap: 2px; }
  .ma-row { display: flex; gap: 6px; font-size: 9px; color: var(--t-4); line-height: 1.45; }
  .ma-time { color: var(--t-4); flex-shrink: 0; }
  .ma-actor { color: var(--t-3); width: 74px; flex-shrink: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ma-action { color: var(--t-4); flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .ma-res { color: var(--ok); flex-shrink: 0; }
  .ma-res.bad { color: var(--err); }

  .mcp-proposals-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; padding-bottom: 7px; border-bottom: 1px solid var(--l-1); }
  .mp-title { display: block; font-size: 11.5px; font-weight: 600; color: var(--t-1); }
  .mp-sub { display: block; font-size: 9.5px; color: var(--t-4); margin-top: 2px; }
  .mp-empty { padding: 18px 0; font-size: 10.5px; color: var(--t-4); }

  .proposal { border-bottom: 1px solid var(--l-1); padding: 7px 0; }
  .prop-head { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .prop-source { font-size: 9px; color: var(--t-4); letter-spacing: 0.03em; }
  .prop-title { font-size: 11.5px; color: var(--t-2); margin-top: 3px; }
  .prop-desc { font-size: 10px; color: var(--t-4); line-height: 1.45; margin: 2px 0 5px; }
  .prop-actions { display: flex; gap: 6px; }
</style>
