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
  import {
    hasTauriRuntime,
    vaultStore,
    listStagingProposals,
    resolveStagingProposal,
    listEntities,
    listMailMessages,
    listIpSnapshots,
    listRegistrationDrafts,
    listFieldHistory,
    getRiskPropagation,
    revealSecret,
    refreshOverview,
    refreshGraphProjection,
    refreshSecurityStatus,
    loadMoreStagingProposals,
  } from "../stores/vaultStore.svelte";
  import type {
    ResolveStagingResponse,
    RiskPropagationReport,
    StagingEdgeItem,
    StagingEntityItem,
  } from "../types";
  import { t } from "../i18n";

  type Tab = "cmd" | "tools" | "mcp";
  type Fsm =
    | "IDLE"
    | "INTENT_PARSE"
    | "AIRGAP_GATE"
    | "TOOL_EXEC"
    | "SYNTHESIS"
    | "ARTIFACT_READY"
    | "ARTIFACT_PREVIEW"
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
  let lastToolCalls = $state(0);
  let lastQueries = $state<string[]>([]);
  let airgapMode = $state<"local" | "cloud">("local");
  let payloadOpen = $state(false);
  let lastIntent = $state("");
  let inputEl = $state<HTMLInputElement | null>(null);
  let timers: ReturnType<typeof setTimeout>[] = [];
  let runSeq = 0;
  let toolSeq = 0;
  let disposed = false;

  const quickCommands = $derived([
    { key: "q_risk", cmd: t("q_risk") },
    { key: "q_ip", cmd: t("q_ip") },
    { key: "q_orphan", cmd: t("q_orphan") },
    { key: "q_otp", cmd: t("q_otp") },
  ]);

  const fsmStates: Fsm[] = [
    "IDLE", "INTENT_PARSE", "AIRGAP_GATE", "TOOL_EXEC",
    "SYNTHESIS", "ARTIFACT_READY", "ARTIFACT_PREVIEW",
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

  function fmtMs(ms: number): string {
    return ms >= 1000 ? `${(ms / 1000).toFixed(2)}s` : `${ms.toFixed(1)}ms`;
  }

  type IntentKind = "risk" | "ip" | "otp" | "orphan" | "snapshot";

  interface CmdFacts {
    intent: IntentKind;
    preview: boolean;
    entities: number;
    conflicts: number;
    graphNodes: number;
    graphEdges: number;
    graphLoaded: boolean;
    orphans: number;
    tainted: number;
    ips: number;
    proxyIps: number;
    staging: number;
    drafts: number;
    riskTier: string;
    riskWeight: number;
    implicit: number;
    otp: number;
    toolCalls: number;
    toolMs: string;
    queries: string[];
    errors: string[];
  }

  function classifyIntent(q: string): IntentKind {
    if (/risk|风险|传导|propagat/i.test(q)) return "risk";
    if (/\bip\b|出口|代理|proxy/i.test(q)) return "ip";
    if (/otp|验证码|过期/i.test(q)) return "otp";
    if (/orphan|孤立/i.test(q)) return "orphan";
    return "snapshot";
  }

  /** 真实本地后端查询：仅调 vaultStore 已有 IPC 方法，逐项实测耗时，禁止假时间线。 */
  async function collectFacts(intent: IntentKind, isAlive: () => boolean): Promise<CmdFacts> {
    const facts: CmdFacts = {
      intent,
      preview: !hasTauriRuntime(),
      entities: vaultStore.entities.length,
      conflicts: vaultStore.overview?.cross_group_conflicts ?? 0,
      graphNodes: 0,
      graphEdges: 0,
      graphLoaded: false,
      orphans: 0,
      tainted: 0,
      ips: 0,
      proxyIps: 0,
      staging: vaultStore.stagingTotal,
      drafts: vaultStore.registrationDrafts.length,
      riskTier: "none",
      riskWeight: 0,
      implicit: 0,
      otp: liveOtpCache ? 1 : 0,
      toolCalls: 0,
      toolMs: "",
      queries: [],
      errors: [],
    };
    if (facts.preview) {
      facts.toolMs = "preview · 0 IPC";
      return facts;
    }

    const timings: string[] = [];
    const calls = facts.queries;
    async function timed<T>(label: string, fn: () => Promise<T>): Promise<T | null> {
      const t0 = performance.now();
      try {
        return await fn();
      } catch (raw) {
        facts.errors.push(`${label}: ${errText(raw)}`);
        return null;
      } finally {
        timings.push(`${label} ${fmtMs(performance.now() - t0)}`);
        calls.push(label);
        facts.toolCalls += 1;
      }
    }

    const fetchEntities = async () => {
      const page = await timed("listEntities", () => listEntities({}));
      if (!isAlive()) return;
      facts.entities = page?.total ?? page?.items?.length ?? vaultStore.entities.length;
    };
    const fetchOverview = async () => {
      const ov = await timed("refreshOverview", () => refreshOverview());
      if (!isAlive()) return;
      facts.conflicts = ov?.cross_group_conflicts ?? 0;
    };
    const fetchGraph = async () => {
      const proj = await timed("refreshGraphProjection", () => refreshGraphProjection());
      if (!isAlive() || !proj) return;
      const nodes = proj.nodes ?? [];
      const edges = proj.edges ?? [];
      const linked = new Set<string>();
      for (const edge of edges) {
        linked.add(edge.source);
        linked.add(edge.target);
      }
      facts.graphLoaded = true;
      facts.graphNodes = nodes.length;
      facts.graphEdges = edges.length;
      facts.orphans = nodes.filter((nd) => !linked.has(nd.id)).length;
      facts.tainted = proj.tainted_node_count ?? 0;
    };

    if (intent === "risk") {
      await Promise.all([fetchEntities(), fetchOverview()]);
      if (!isAlive()) return facts;
      const targetId = vaultStore.selectedEntity?.entity.id ?? vaultStore.entities[0]?.id;
      if (targetId) {
        const rep = await timed("getRiskPropagation", () => getRiskPropagation(targetId));
        if (!isAlive()) return facts;
        facts.riskTier = rep?.tier ?? "none";
        facts.riskWeight = rep?.max_weight ?? 0;
        facts.implicit = rep?.implicit_link_count ?? 0;
        if (rep?.cross_group_conflict) facts.conflicts = Math.max(facts.conflicts, 1);
      }
    } else if (intent === "ip") {
      const [ipPage] = await Promise.all([
        timed("listIpSnapshots", () => listIpSnapshots({})),
        fetchOverview(),
      ]);
      if (!isAlive()) return facts;
      const items = ipPage?.items ?? [];
      facts.ips = ipPage?.total ?? items.length;
      facts.proxyIps = items.filter((x) => Boolean(x.proxy_node_id)).length;
    } else if (intent === "otp") {
      await timed("refreshLiveOtp", () => refreshLiveOtp(isAlive));
      if (!isAlive()) return facts;
      facts.otp = liveOtpCache ? 1 : 0;
    } else if (intent === "orphan") {
      await Promise.all([fetchEntities(), fetchGraph(), fetchOverview()]);
      if (!isAlive()) return facts;
    } else {
      const [draftPage, stagingPage] = await Promise.all([
        timed("listRegistrationDrafts", () => listRegistrationDrafts({})),
        timed("listStagingProposals", () => listStagingProposals({})),
        fetchEntities(),
        fetchOverview(),
        fetchGraph(),
      ]);
      if (!isAlive()) return facts;
      facts.drafts = draftPage?.total ?? draftPage?.items?.length ?? 0;
      facts.staging = stagingPage?.total ?? vaultStore.stagingTotal;
    }
    facts.toolMs = timings.join(" · ");
    return facts;
  }

  async function execCmd(raw?: string) {
    const q = (raw ?? cmdInput).trim();
    if (!q) {
      inputEl?.focus();
      return;
    }
    if (disposed) return;
    clearTimers();
    runSeq += 1;
    const seq = runSeq;
    const alive = () => seq === runSeq && !disposed;
    lastIntent = q.slice(0, 120);
    cmdInput = q;
    running = true;
    traceCollapsed = false;
    artifact = null;
    injected = false;
    liveOtpCache = null;
    lastToolCalls = 0;
    lastQueries = [];
    trace = [];

    const intentStart = performance.now();
    const intentKind = classifyIntent(q);
    smState = "INTENT_PARSE";
    pushTrace({
      no: "01", code: "INTENT", label: t("tr_intent"),
      detail: `${intentKind} · ${q.length > 56 ? `${q.slice(0, 56)}…` : q}`,
      ms: fmtMs(performance.now() - intentStart), state: "active",
    });
    await tick();
    if (!alive()) return;

    const airgapStart = performance.now();
    smState = "AIRGAP_GATE";
    pushTrace({
      no: "02", code: "AIRGAP", label: t("tr_airgap"),
      detail: "password=BLOCKED · pan=BLOCKED · cvv=BLOCKED · otp=BLOCKED · 0 bytes outbound",
      ms: fmtMs(performance.now() - airgapStart), state: "active",
    });
    await tick();
    if (!alive()) return;

    const toolStart = performance.now();
    smState = "TOOL_EXEC";
    const facts = await collectFacts(intentKind, alive);
    if (!alive()) return;
    const toolElapsed = performance.now() - toolStart;
    lastToolCalls = facts.toolCalls;
    lastQueries = facts.queries;
    const orphanNote = facts.graphLoaded ? ` · ${facts.orphans} orphans` : "";
    const otpNote = facts.otp > 0 ? ` · ${facts.otp} active OTP` : "";
    pushTrace({
      no: "03", code: "TOOLS",
      label: appState.lang === "zh" ? "本地查询" : "Local queries",
      detail: facts.preview
        ? `${facts.toolCalls} IPC · preview · store counts only${orphanNote}${otpNote}`
        : `${facts.toolCalls} queries · ${facts.entities} entities · ${facts.conflicts} conflicts${orphanNote}${otpNote} · ${facts.toolMs}`,
      ms: fmtMs(toolElapsed), state: "active",
    });
    await tick();
    if (!alive()) return;

    const synthStart = performance.now();
    smState = "SYNTHESIS";
    const errorNote = facts.errors.length > 0
      ? ` · ${facts.errors.length} errors: ${facts.errors[0]}`
      : "";
    const graphNote = facts.graphLoaded
      ? `graph ${facts.graphNodes}/${facts.graphEdges}${orphanNote}`
      : "graph not queried";
    pushTrace({
      no: "04", code: "SYNTH",
      label: appState.lang === "zh" ? "结构化汇总" : "Structured synthesis",
      detail: `${intentKind} · ${graphNote} · staging ${facts.staging} · drafts ${facts.drafts}${errorNote}`,
      ms: fmtMs(performance.now() - synthStart), state: "active",
    });
    await tick();
    if (!alive()) return;

    const readyStart = performance.now();
    smState = "ARTIFACT_READY";
    trace = trace.map((x) => ({ ...x, state: "done" as const }));
    artifact = buildArtifact(facts);
    pushTrace({
      no: "05", code: "READY", label: t("tr_ready"),
      detail: t("tr_artifact"),
      ms: fmtMs(performance.now() - readyStart), state: "done",
    });
    running = false;
    schedule(() => { if (seq === runSeq) traceCollapsed = true; }, 2600);
  }

  let liveOtpCache = $state<{ code: string; from: string } | null>(null);
  async function refreshLiveOtp(isAlive: () => boolean = () => true) {
    liveOtpCache = null;
    if (!hasTauriRuntime()) return;
    try {
      const page = await listMailMessages({});
      if (!isAlive()) return;
      const now = Date.now();
      const items = [...(page.items ?? [])]
        .filter((m) => m.verification_code_ref)
        .sort((a, b) => (b.received_at ?? 0) - (a.received_at ?? 0));
      for (const m of items) {
        if (m.verification_expires_at && m.verification_expires_at <= now) continue;
        const ref = m.verification_code_ref;
        if (!ref) continue;
        try {
          const plain = await revealSecret({ cold_blob_id: ref.cold_blob_id });
          if (!isAlive()) return;
          const code = plain.plaintext.trim();
          if (!code) continue;
          const from = m.from && typeof m.from === "object"
            ? String((m.from as { address?: unknown }).address ?? "")
            : "";
          liveOtpCache = { code, from };
          return;
        } catch { continue; }
      }
    } catch { if (isAlive()) liveOtpCache = null; }
  }
  function buildArtifact(facts: CmdFacts): Artifact {
    const pulse = vaultStore.overview?.usage_pulse_60d ?? [];
    const today = pulse.length > 0 ? pulse[pulse.length - 1] : 0;
    const mode = facts.preview ? "preview · non-persistent" : "SQLCipher · live";
    const tag = facts.preview ? "PREVIEW" : "LIVE";
    const rows: ArtifactRow[] = [];
    let title = `VAULT SNAPSHOT · ${tag}`;
    if (facts.intent === "risk") {
      title = `RISK PROPAGATION · ${tag}`;
      rows.push(
        { k: "ENTITIES", v: `${facts.entities} tracked`, tone: facts.entities > 0 ? "ok" : "warn" },
        { k: "CONFLICTS", v: `${facts.conflicts} cross-group`, tone: facts.conflicts > 0 ? "err" : "ok" },
        { k: "TIER", v: `${facts.riskTier} · weight ${facts.riskWeight}`, tone: facts.riskWeight > 0 ? "warn" : "ok" },
        { k: "IMPLICIT", v: `${facts.implicit} implicit links`, tone: facts.implicit > 0 ? "warn" : "ok" },
      );
    } else if (facts.intent === "ip") {
      title = `EGRESS HEALTH · ${tag}`;
      rows.push(
        { k: "POLICY", v: "connect-src 'none' · 0 outbound", tone: "ok" },
        { k: "IPSNAPSHOTS", v: `${facts.ips} tracked · ${facts.proxyIps} proxy-bound in loaded page`, tone: "ok" },
        { k: "CONNECTIONS", v: `${vaultStore.securityStatus?.outbound_connections ?? 0} observed`, tone: "ok" },
        { k: "ENTITIES", v: `${facts.entities} tracked`, tone: facts.entities > 0 ? "ok" : "warn" },
      );
    } else if (facts.intent === "otp") {
      title = `OTP QUEUE · ${tag}`;
      rows.push(
        { k: "ACTIVE", v: facts.otp > 0 ? `1 · ${liveOtpCache?.from || "?"}` : "0 active codes", tone: facts.otp > 0 ? "ok" : "warn" },
        { k: "CODE", v: liveOtpCache ? (appState.mask ? "••••••" : liveOtpCache.code) : "—", tone: facts.otp > 0 ? "ok" : "warn" },
        { k: "RETENTION", v: "0 plaintext OTP written to disk", tone: "ok" },
      );
    } else if (facts.intent === "orphan") {
      title = `ORPHAN AUDIT · ${tag}`;
      rows.push(
        { k: "NODES", v: facts.graphLoaded ? `${facts.graphNodes} projection nodes` : "not queried · preview", tone: facts.graphNodes > 0 ? "ok" : "warn" },
        { k: "EDGES", v: facts.graphLoaded ? `${facts.graphEdges} projection edges` : "not queried · preview", tone: "ok" },
        { k: "ORPHANS", v: facts.graphLoaded ? `${facts.orphans} isolated nodes` : "not queried · preview", tone: facts.orphans > 0 ? "warn" : "ok" },
        { k: "TAINTED", v: facts.graphLoaded ? `${facts.tainted} tainted nodes` : "not queried · preview", tone: facts.tainted > 0 ? "err" : "ok" },
      );
    } else {
      rows.push(
        { k: "ENTITIES", v: `${facts.entities}`, tone: facts.entities > 0 ? "ok" : "warn" },
        { k: "DRAFTS", v: `${facts.drafts} registration drafts`, tone: "ok" },
        { k: "STAGING", v: `${facts.staging} pending proposals`, tone: facts.staging > 0 ? "warn" : "ok" },
        { k: "TODAY", v: `${today}x usage events`, tone: "ok" },
        { k: "ORPHANS", v: facts.graphLoaded ? `${facts.orphans} isolated nodes` : "not queried", tone: "ok" },
      );
    }
    rows.push({ k: "MODE", v: mode, tone: "ok" });
    rows.push({ k: "TIMING", v: facts.toolMs || "0 IPC", tone: "ok" });
    if (facts.errors.length > 0) {
      rows.push({ k: "ERRORS", v: `${facts.errors.length} · ${facts.errors[0]}`, tone: "err" });
    }
    return {
      title,
      rows,
      note: facts.preview
        ? (appState.lang === "zh" ? "Preview Mode · 仅浏览器内存计数，无 SQLCipher 持久化" : "Preview Mode · in-memory counts only, no SQLCipher persistence")
        : t("cmd_inject_note"),
    };
  }

  function injectArtifact() {
    if (!artifact) return;
    const t0 = performance.now();
    // 仅预览：Phase 1 未接入任何写入通道，产物绝不标记为已入库。
    injected = true;
    smState = "ARTIFACT_PREVIEW";
    trace = [...trace, {
      no: "06",
      code: "PREVIEW",
      label: appState.lang === "zh" ? "仅预览 · 未入库" : "Preview only · not persisted",
      detail: "preview only · staging approval required",
      ms: fmtMs(performance.now() - t0),
      state: "done",
    }];
    traceCollapsed = false;
    showToast(appState.lang === "zh" ? "已生成注入预览 · 需经暂存审批入库" : "Preview generated · staging approval required");
  }

  function undoInjection() {
    if (!injected) return;
    const t0 = performance.now();
    injected = false;
    smState = "ARTIFACT_READY";
    trace = [...trace, { no: "07", code: "UNDO", label: t("tr_undo"), detail: "preview withdrawn · nothing was written", ms: fmtMs(performance.now() - t0), state: "done" }];
    showToast(t("cmd_undone"));
  }

  function clearConsole() {
    clearTimers();
    runSeq += 1;
    toolSeq += 1;
    toolRunning = false;
    liveOtpCache = null;
    lastToolCalls = 0;
    lastQueries = [];
    cmdInput = "";
    trace = [];
    artifact = null;
    injected = false;
    running = false;
    smState = "IDLE";
    traceCollapsed = false;
    inputEl?.focus();
  }

  /** 锁屏 / 卸载共用：作废全部在途序列并清空控制台运行时状态。 */
  function cancelAll() {
    runSeq += 1;
    toolSeq += 1;
    clearTimers();
    cmdInput = "";
    lastIntent = "";
    trace = [];
    artifact = null;
    injected = false;
    running = false;
    traceCollapsed = false;
    smState = "IDLE";
    liveOtpCache = null;
    toolResults = {};
    toolRunning = false;
    selectedEntityItems = {};
    selectedEdgeItems = {};
    stagingError = null;
    stagingLoadingMore = false;
    payloadOpen = false;
    lastToolCalls = 0;
    lastQueries = [];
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
    tool_calls: lastQueries,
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
    `${t("cmd_summary_a")} ${trace.length} ${t("cmd_summary_b")} ${lastToolCalls} ${t("cmd_summary_c")}`,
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
  async function runTool(id: string) {
    if (toolRunning) return;
    activeTool = id;
    toolRunning = true;
    toolSeq += 1;
    const seq = toolSeq;
    const alive = () => seq === toolSeq && !disposed;
    const t0 = performance.now();
    let failure: string | null = null;
    let report: RiskPropagationReport | null = null;
    try {
      report = await loadToolData(id, alive);
    } catch (raw) {
      failure = errText(raw);
    }
    if (!alive()) return;
    toolResults = { ...toolResults, [id]: buildToolResult(id, fmtMs(performance.now() - t0), failure, report) };
    toolRunning = false;
  }

  /** 本地工具真实取数：仅命中 vaultStore 既有 IPC，禁止硬编码延迟或假结果。 */
  async function loadToolData(id: string, isAlive: () => boolean): Promise<RiskPropagationReport | null> {
    if (!hasTauriRuntime()) return null;
    if (id === "audit") {
      await Promise.all([listEntities({}), refreshOverview()]);
    } else if (id === "ip") {
      await Promise.all([listIpSnapshots({}), refreshSecurityStatus()]);
    } else if (id === "history") {
      await listFieldHistory({});
    } else if (id === "risk") {
      await listEntities({});
      if (!isAlive()) return null;
      const targetId = vaultStore.selectedEntity?.entity.id ?? vaultStore.entities[0]?.id;
      return targetId ? await getRiskPropagation(targetId) : null;
    } else {
      await refreshLiveOtp(isAlive);
    }
    return null;
  }

  function buildToolResult(
    id: string,
    latency: string,
    failure: string | null,
    report: RiskPropagationReport | null,
  ): ToolResult {
    const n = vaultStore.entities.length;
    const ov = vaultStore.overview;
    const live = hasTauriRuntime();
    const mode: ToolRow = { k: "MODE", v: live ? "SQLCipher · live" : "preview · non-persistent", tone: "ok" };
    if (failure) {
      return { title: `${id} · ERROR`, latency, summary: failure, rows: [mode] };
    }
    if (id === "audit") {
      const buckets = ov?.risk_buckets;
      return {
        title: live ? "/audit · LIVE AUDIT" : "/audit · PREVIEW AUDIT",
        latency,
        summary: `${n} ENTITIES · ${ov?.cross_group_conflicts ?? 0} CONFLICTS`,
        rows: [
          { k: t("tools_dim_1"), v: `${buckets?.banned ?? 0} banned · ${buckets?.risk_hold ?? 0} hold`, tone: (buckets?.banned ?? 0) > 0 ? "err" : "ok" },
          { k: t("tools_dim_3"), v: `${ov?.cross_group_conflicts ?? 0} cross-group conflicts`, tone: (ov?.cross_group_conflicts ?? 0) > 0 ? "err" : "ok" },
          { k: t("tools_dim_6"), v: n === 0 ? (appState.lang === "zh" ? "空库 · 0 条" : "empty · 0") : "live · SQLCipher", tone: "ok" },
          mode,
        ],
      };
    }
    if (id === "ip") {
      return {
        title: "/ip · POLICY CHECK",
        latency,
        summary: "connect-src 'none' · 0 OUTBOUND",
        rows: [
          { k: "POLICY", v: "connect-src 'none'", tone: "ok" },
          { k: "OUTBOUND", v: `${vaultStore.securityStatus?.outbound_connections ?? 0}`, tone: "ok" },
          mode,
        ],
      };
    }
    if (id === "history") {
      return {
        title: "/history · FIELD HISTORY",
        latency,
        summary: `${vaultStore.fieldHistory.length} LOADED ENTRIES`,
        rows: [
          ...vaultStore.fieldHistory.slice(0, 4).map((h) => ({
            k: h.field_path,
            v: `${h.old_value_masked ?? ""} → ${h.new_value_masked ?? ""}`,
            tone: "warn" as const,
          })),
          mode,
        ],
      };
    }
    if (id === "risk") {
      const rep = report;
      return {
        title: "/risk · PROPAGATION",
        latency,
        summary: rep ? `${rep.tier} · weight ${rep.max_weight}` : (appState.lang === "zh" ? "未选择节点" : "no node selected"),
        rows: [
          ...(rep?.sources?.slice(0, 4).map((s) => ({
            k: s.source_entity_id,
            v: `weight ${s.weight}`,
            tone: "err" as const,
          })) ?? [{ k: "ENTITIES", v: `${n}`, tone: "ok" as const }]),
          mode,
        ],
      };
    }
    return {
      title: live ? "/mail-scan · LIVE" : "/mail-scan · PREVIEW",
      latency,
      summary: liveOtpCache
        ? (appState.lang === "zh" ? "1 条活跃验证码" : "1 live OTP")
        : (appState.lang === "zh" ? "0 条活跃验证码" : "0 live OTP"),
      rows: [
        {
          k: "OTP",
          v: liveOtpCache
            ? (appState.mask ? "••••••" : liveOtpCache.code)
            : (appState.lang === "zh" ? "0 条活跃验证码" : "0 live OTP"),
          tone: liveOtpCache ? "ok" : "warn",
        },
        { k: "RETENTION", v: "0 plaintext OTP written to disk", tone: "ok" },
        mode,
      ],
    };
  }

  // ---- MCP ----
  const isWindows = typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);
  const pipePath = isWindows ? "\\\\.\\pipe\\anchor-vault" : "/tmp/anchor-vault.sock";

  const proposals = $derived(vaultStore.stagingProposals);
  let selectedEntityItems = $state<Record<string, string[]>>({});
  let selectedEdgeItems = $state<Record<string, string[]>>({});
  let stagingError = $state<string | null>(null);
  let stagingLoadingMore = $state(false);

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

  /** 勾选项仅保留仍存在于残余提案中的条目；已应用项一律剔除。 */
  function resetSelectionToRemaining(id: string, res: ResolveStagingResponse) {
    if (res.remaining_items <= 0) {
      selectedEntityItems[id] = [];
      selectedEdgeItems[id] = [];
      return;
    }
    const keepEntity = new Set((res.proposal.payload.entity_items ?? []).map((x) => x.item_id));
    const keepEdge = new Set((res.proposal.payload.edge_items ?? []).map((x) => x.item_id));
    selectedEntityItems[id] = (selectedEntityItems[id] ?? []).filter((x) => keepEntity.has(x));
    selectedEdgeItems[id] = (selectedEdgeItems[id] ?? []).filter((x) => keepEdge.has(x));
  }

  function clearSelection(id: string) {
    selectedEntityItems[id] = [];
    selectedEdgeItems[id] = [];
  }

  /** 子项真实差异：字段补丁 / 冷块指针 / 元数据变更摘要（小字 mono 逐条展示）。 */
  function entityDiffLines(it: StagingEntityItem): string[] {
    const out: string[] = [`type=${it.entity_type}`];
    if (it.action !== "create") out.push(`target=${it.target_entity_id ?? "—"}`);
    if (it.display_name) out.push(`display_name=${it.display_name}`);
    if (it.region_code) out.push(`region_code=${it.region_code}`);
    if (it.status) out.push(`status=${it.status}`);
    if (it.group_ids && it.group_ids.length > 0) out.push(`groups=${it.group_ids.join(",")}`);
    if (it.tags && it.tags.length > 0) out.push(`tags=${it.tags.join(",")}`);
    if (it.attributes) {
      const keys = Object.keys(it.attributes as unknown as Record<string, unknown>);
      if (keys.length > 0) out.push(`attributes=${keys.join(",")}`);
    }
    for (const fp of it.field_patches ?? []) {
      const val = fp.op === "set" && fp.value !== undefined ? `=${String(fp.value)}` : "";
      out.push(`${fp.field_path} ${fp.op}${val}`);
    }
    for (const cb of it.cold_blob_refs ?? []) {
      const ref = cb.cold_blob_ref
        ? `blob:${cb.cold_blob_ref.blob_id} · ${cb.cold_blob_ref.byte_len}B`
        : cb.secret_ref
          ? `secret:${cb.secret_ref.cold_blob_id}`
          : "—";
      out.push(`${cb.pointer_field} → ${ref}`);
    }
    return out;
  }

  function edgeDiffLines(it: StagingEdgeItem): string[] {
    const out: string[] = [
      `from=${it.from_entity_id} → to=${it.to_entity_id}`,
      `target_edge_id=${it.target_edge_id ?? "—"}`,
    ];
    if (it.group_id) out.push(`group=${it.group_id}`);
    if (it.metadata) {
      const keys = Object.keys(it.metadata as unknown as Record<string, unknown>);
      if (keys.length > 0) out.push(`metadata=${keys.join(",")}`);
    }
    return out;
  }

  async function loadMoreProposals() {
    if (appState.locked || disposed || stagingLoadingMore || !vaultStore.stagingNextCursor) return;
    stagingLoadingMore = true;
    stagingError = null;
    try {
      await loadMoreStagingProposals();
    } catch (raw) {
      stagingError = errText(raw);
    } finally {
      stagingLoadingMore = false;
    }
  }

  async function reloadStaging() {
    if (appState.locked || disposed) return;
    stagingError = null;
    if (!hasTauriRuntime()) {
      return;
    }
    try {
      await listStagingProposals({});
    } catch (raw) {
      stagingError = errText(raw);
    }
  }

  $effect(() => {
    if (appState.consoleTab === "mcp" && appState.consoleOpen) {
      void reloadStaging();
    }
  });
  onMount(() => {
    void reloadStaging();
    void listEntities({}).catch(() => {});
    void listRegistrationDrafts({}).catch(() => {});
    void refreshOverview().catch(() => {});
    void listIpSnapshots({}).catch(() => {});
  });

  function toggleItem(map: Record<string, string[]>, pid: string, itemId: string) {
    const cur = map[pid] ?? [];
    map[pid] = cur.includes(itemId) ? cur.filter((x) => x !== itemId) : [...cur, itemId];
  }

  async function approveProposal(id: string) {
    const p = proposals.find((x) => x.id === id);
    try {
      await resolveStagingProposal({
        proposal_id: id,
        action: "approve",
        expected_target_revision: p?.expected_target_revision,
      });
      clearSelection(id);
      showToast(t("mcp_approved"));
      await Promise.allSettled([listEntities({}), refreshOverview(), refreshGraphProjection()]);
    } catch (raw) {
      const code = raw && typeof raw === "object" && "code" in raw ? String((raw as { code?: unknown }).code ?? "") : "";
      if (code === "conflict" || code === "version_conflict") {
        showToast(appState.lang === "zh" ? `版本过期冲突 · 请刷新后重试 · ${errText(raw)}` : `Version conflict · refresh and retry · ${errText(raw)}`);
        await reloadStaging();
      } else {
        showToast(appState.lang === "zh" ? `放行失败 · ${errText(raw)}` : `Approve failed · ${errText(raw)}`);
      }
    }
  }
  async function approvePartial(id: string) {
    const p = proposals.find((x) => x.id === id);
    const entitySel = selectedEntityItems[id] ?? [];
    const edgeSel = selectedEdgeItems[id] ?? [];
    if (entitySel.length === 0 && edgeSel.length === 0) {
      showToast(appState.lang === "zh" ? "请先勾选要批准的条目" : "Select at least one item to approve");
      return;
    }
    try {
      const sel = {
        entity_item_ids: entitySel.length > 0 ? [...entitySel] : undefined,
        edge_item_ids: edgeSel.length > 0 ? [...edgeSel] : undefined,
      };
      const res = await resolveStagingProposal({
        proposal_id: id,
        action: "approve",
        selection: sel,
        expected_target_revision: p?.expected_target_revision,
      });
      // 依据后端残余 payload 重置勾选：已应用条目绝不保留。
      resetSelectionToRemaining(id, res);
      showToast(
        res.remaining_items > 0
          ? `${t("mcp_approved")} · ${appState.lang === "zh" ? "剩余" : "remaining"} ${res.remaining_items}`
          : t("mcp_approved"),
      );
      await Promise.allSettled([listEntities({}), refreshOverview(), refreshGraphProjection()]);
    } catch (raw) {
      const code = raw && typeof raw === "object" && "code" in raw ? String((raw as { code?: unknown }).code ?? "") : "";
      if (code === "conflict" || code === "version_conflict") {
        showToast(appState.lang === "zh" ? `版本过期冲突 · 请刷新后重试 · ${errText(raw)}` : `Version conflict · refresh and retry · ${errText(raw)}`);
        await reloadStaging();
      } else {
        showToast(appState.lang === "zh" ? `部分批准失败 · ${errText(raw)}` : `Partial approve failed · ${errText(raw)}`);
      }
    }
  }
  async function rejectProposal(id: string) {
    const p = proposals.find((x) => x.id === id);
    try {
      await resolveStagingProposal({
        proposal_id: id,
        action: "reject",
        expected_target_revision: p?.expected_target_revision,
      });
      clearSelection(id);
      showToast(t("mcp_rejected"));
    } catch (raw) {
      showToast(appState.lang === "zh" ? `拒绝失败 · ${errText(raw)}` : `Reject failed · ${errText(raw)}`);
    }
  }
  async function approveAll() {
    const pending = proposals.filter((x) => x.status === "pending");
    if (pending.length === 0) {
      showToast(appState.lang === "zh" ? "当前无待审提案" : "No pending proposals");
      return;
    }
    let ok = 0;
    let failed = 0;
    let firstError = "";
    for (const p of pending) {
      try {
        await resolveStagingProposal({
          proposal_id: p.id,
          action: "approve",
          expected_target_revision: p.expected_target_revision,
        });
        ok += 1;
        clearSelection(p.id);
      } catch (raw) {
        failed += 1;
        if (!firstError) firstError = errText(raw);
      }
    }
    await Promise.allSettled([listEntities({}), refreshOverview(), refreshGraphProjection()]);
    if (failed === 0) {
      showToast(appState.lang === "zh" ? `已批准 ${ok} 条提案` : `Approved ${ok} proposal(s)`);
    } else if (ok > 0) {
      showToast(appState.lang === "zh"
        ? `部分成功 · 成功 ${ok} / 失败 ${failed} · ${firstError}`
        : `Partial · ${ok} ok / ${failed} failed · ${firstError}`);
    } else {
      showToast(appState.lang === "zh"
        ? `全部失败 · ${failed} 条 · ${firstError}`
        : `All failed · ${failed} · ${firstError}`);
    }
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
        tick().then(() => { void execCmd(draft); });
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

  // 锁屏防御：锁定瞬间作废在途序列并清空控制台全部运行时状态。
  $effect(() => {
    if (appState.locked) cancelAll();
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
    disposed = true;
    cancelAll();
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
              <span class="tag" class:tag-ok={!injected} class:tag-w={injected}>{injected ? "PREVIEW" : "READY"}</span>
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
              {#if injected}
                <span class="art-hint f-mono">{appState.lang === "zh" ? "仅预览 · 需经暂存审批入库" : "Preview only · requires staging approval"}</span>
              {:else}
                <span class="art-hint f-mono">{t("cmd_artifact_note")}</span>
              {/if}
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
            <span class="dot-warn"></span>
            <span class="pipe-path f-mono">{pipePath}</span>
            <span class="tag tag-w">{appState.lang === "zh" ? "未启用 · Phase 4 接入" : "Disabled · Phase 4"}</span>
          </div>
          <div class="mcp-note">{appState.lang === "zh" ? "外部 MCP Server 未接入：无监听套接字、无外部客户端。" : "External MCP server not wired: no listening socket, no external client."}</div>
          <div class="mcp-note">{t("mcp_pending_hint")}</div>

          <div class="mcp-sec-title f-mono">{t("mcp_clients")}</div>
          <div class="mcp-note">{appState.lang === "zh" ? "Phase 4 外部服务端未启用 · 仅本地待审队列在线" : "Phase 4 external server not enabled · local queue only"}</div>

          <div class="mcp-note">{t("mcp_handle_note")}</div>

          <div class="mcp-sec-title f-mono">{t("mcp_audit")}</div>
          <div class="mcp-audit f-mono">
            <div class="ma-row">
              <span class="ma-actor">{appState.lang === "zh" ? "本地待审队列" : "local queue"}</span>
              <span class="ma-res">{vaultStore.stagingTotal} pending · loaded {proposals.length}</span>
            </div>
            {#if stagingError}
              <div class="ma-row"><span class="ma-res bad">{stagingError}</span></div>
            {/if}
          </div>
        </aside>

        <section class="mcp-right">
          <div class="mcp-proposals-head">
            <div>
              <span class="mp-title">{t("mcp_proposals")}</span>
              <span class="mp-sub">{t("mcp_write_gate")}</span>
              <span class="mp-sub f-mono">
                loaded {proposals.length} / total {vaultStore.stagingTotal}
              </span>
            </div>
            {#if proposals.filter((x) => x.status === "pending").length > 0}
              <button class="btn btn-xs btn-gold" onclick={() => { void approveAll(); }}>{t("mcp_approve_all")}</button>
            {/if}
            <button class="btn btn-xs" onclick={() => { void reloadStaging(); }}>{appState.lang === "zh" ? "刷新" : "Refresh"}</button>
          </div>

          {#if proposals.filter((x) => x.status === "pending").length === 0}
            <div class="mp-empty f-mono">{t("mcp_no_pending")} · {t("mcp_none_left")}</div>
          {:else}
            {#each proposals.filter((x) => x.status === "pending") as p (p.id)}
              <article class="proposal">
                <div class="prop-head">
                  <span class="prop-source f-mono">{p.source} · {p.actor} · {p.action} · {p.id}</span>
                  <span class="tag tag-w">{p.status}</span>
                </div>
                <div class="prop-title">{p.diff_summary.summary_text ?? `${p.diff_summary.total_items} items`}</div>
                <p class="prop-desc">
                  {#if p.target_entity_id}<span class="f-mono">{p.target_entity_id}</span>{/if}
                  {#if p.diff_summary.warnings?.length}
                    <span> · {p.diff_summary.warnings.join(" / ")}</span>
                  {/if}
                </p>
                {#if (p.payload.entity_items ?? []).length > 0}
                  <div class="prop-items">
                    {#each p.payload.entity_items ?? [] as it (it.item_id)}
                      <div class="prop-item">
                        <label class="prop-item-main">
                          <input type="checkbox"
                            checked={(selectedEntityItems[p.id] ?? []).includes(it.item_id)}
                            onchange={() => toggleItem(selectedEntityItems, p.id, it.item_id)} />
                          <span class="f-mono">{it.action}</span>
                          <span>{it.display_name ?? it.target_entity_id ?? it.item_id}</span>
                        </label>
                        {#each entityDiffLines(it) as line}
                          <span class="pd-line f-mono">{line}</span>
                        {/each}
                      </div>
                    {/each}
                  </div>
                {/if}
                {#if (p.payload.edge_items ?? []).length > 0}
                  <div class="prop-items">
                    {#each p.payload.edge_items ?? [] as it (it.item_id)}
                      <div class="prop-item">
                        <label class="prop-item-main">
                          <input type="checkbox"
                            checked={(selectedEdgeItems[p.id] ?? []).includes(it.item_id)}
                            onchange={() => toggleItem(selectedEdgeItems, p.id, it.item_id)} />
                          <span class="f-mono">{it.action} · {it.relation}</span>
                          <span class="f-mono">{it.target_edge_id ?? it.item_id}</span>
                        </label>
                        {#each edgeDiffLines(it) as line}
                          <span class="pd-line f-mono">{line}</span>
                        {/each}
                      </div>
                    {/each}
                  </div>
                {/if}
                <div class="prop-actions">
                  <button class="btn btn-xs btn-gold" onclick={() => { void approveProposal(p.id); }}>{t("mcp_approve")}</button>
                  <button class="btn btn-xs" onclick={() => { void approvePartial(p.id); }}>{appState.lang === "zh" ? "按勾选批准" : "Approve selected"}</button>
                  <button class="btn btn-xs" onclick={() => { void rejectProposal(p.id); }}>{t("mcp_reject")}</button>
                </div>
              </article>
            {/each}
            {#if vaultStore.stagingNextCursor}
              <button class="btn btn-xs prop-more" onclick={() => { void loadMoreProposals(); }} disabled={stagingLoadingMore}>
                {stagingLoadingMore
                  ? (appState.lang === "zh" ? "加载中…" : "Loading…")
                  : (appState.lang === "zh"
                    ? `加载更多待审提案 · 剩余 ${Math.max(vaultStore.stagingTotal - proposals.length, 0)}`
                    : `Load more · ${Math.max(vaultStore.stagingTotal - proposals.length, 0)} remaining`)}
              </button>
            {/if}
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
  .prompt-run:disabled {
    background: var(--bg-2); border-color: var(--l-1); color: var(--t-4);
    cursor: default;
  }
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
    font-size: 11px; line-height: 1.45; color: var(--t-4); letter-spacing: 0.02em;
  }
  .fsm-step i { font-style: normal; color: var(--t-4); }
  .fsm-step.on { color: var(--gold); }
  .fsm-step.on i { color: var(--gold); }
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
  .mcp-audit { display: flex; flex-direction: column; gap: 2px; }
  .ma-row { display: flex; gap: 6px; font-size: 9px; color: var(--t-4); line-height: 1.45; }
  .ma-actor { color: var(--t-3); width: 74px; flex-shrink: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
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
  .prop-actions { display: flex; gap: 6px; margin-top: 5px; }
  .prop-items { display: flex; flex-direction: column; gap: 4px; margin: 4px 0; }
  .prop-item { display: flex; flex-direction: column; align-items: stretch; gap: 1px; font-size: 11px; color: var(--t-2); }
  .prop-item-main { display: flex; align-items: center; gap: 6px; cursor: pointer; }
  .prop-item input { accent-color: var(--gold); }
  .pd-line {
    display: block; padding-left: 20px; font-size: 11px; line-height: 1.5; color: var(--t-4);
    white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  }
  .prop-more { align-self: flex-start; margin: 8px 0 2px; }
</style>
