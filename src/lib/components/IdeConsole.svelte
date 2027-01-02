<!-- Anchor Vault · IDE 控制台 -->
<script lang="ts">
  import { onMount, onDestroy, tick, untrack } from "svelte";
  import { appState, showToast, type Page } from "../stores/appState.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listStagingProposals,
    resolveStagingProposal,
    extractMutationReceipt,
    applyMutationReceipt,
    listEntities,
    listIpSnapshots,
    listRegistrationDrafts,
    refreshOverview,
    refreshGraphProjection,
    loadMoreStagingProposals,
    getActiveMailOtp,
    probeOllama,
    undoConsoleInjection,
    runConsoleCommand,
    refreshSyncConflictEntityIds,
  } from "../stores/vaultStore.svelte";
  import {
    startConsoleRun,
    appendConsoleChunk,
    finishConsoleRun,
    setActiveConsoleRun,
    clearConsoleStreamStore,
  } from "../stores/consoleStreamStore.svelte";
  import { navigationStore, openTarget, clearFocusSyncConflict } from "../stores/navigationStore.svelte";
  import type {
    ConsoleDegradeTier,
    ConsoleDiffItem,
    ConsoleRunResponse,
    MailOtpBannerDto,
    ResolveStagingResponse,
    StagingEdgeItem,
    StagingEntityItem,
    StagingProposal,
    SyncConflictChoiceMode,
    SyncConflictDetail,
    SyncConflictFieldChoice,
  } from "../types";
  import { entityStatusLabel, entityTypeLabel, t } from "../i18n";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import McpLeftHub from "./mcp/McpLeftHub.svelte";
  import {
    clearCodingShieldTransientState,
    getCodingTakeoverHandoffInfo,
    isCodingShieldProposal,
    recordApprovedCodingTakeover,
    requestCodingShieldSection,
  } from "../stores/codingShieldState.svelte";
  import { isLoopbackAiProvider, listAiProviders, type AiProviderDto } from "../ipc/aiProviderBridge";
  import { StreamScrollLatch, type StreamScrollMode } from "../shared-ux/shared-ui/StreamScrollLatch";
  import IdeToolsTab from "./ide/IdeToolsTab.svelte";
  import IdeOutboundPanel, { buildQuickCommands, fmtMs, humanizeStepLabel } from "./ide/IdeOutboundPanel.svelte";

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

  interface Artifact {
    action: string;
    summary: string;
    degradeTier: ConsoleDegradeTier;
    diffs: ConsoleDiffItem[];
    canInject: boolean;
    redactedCount: number;
  }

  const tabs: { key: Tab; label: () => string; shortcut: string }[] = [
    { key: "cmd", label: () => t("tab_cmd"), shortcut: "1" },
    { key: "tools", label: () => t("tab_tools"), shortcut: "2" },
    { key: "mcp", label: () => t("tab_mcp"), shortcut: "3" },
  ];

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  // ---- 数字助手状态 ----
  let cmdInput = $state("");
  let smState = $state<Fsm>("IDLE");
  const fsmLabel = $derived.by(() => {
    const labels: Record<Fsm, { zh: string; en: string }> = {
      IDLE: { zh: "待命", en: "Ready" },
      INTENT_PARSE: { zh: "理解意图", en: "Parsing intent" },
      AIRGAP_GATE: { zh: "脱敏校验", en: "Redaction check" },
      TOOL_EXEC: { zh: "本地执行", en: "Running" },
      SYNTHESIS: { zh: "整理结果", en: "Composing" },
      ARTIFACT_READY: { zh: "待确认", en: "Ready for review" },
      ARTIFACT_PREVIEW: { zh: "变更预览", en: "Previewing" },
      UNDO: { zh: "已撤销", en: "Undone" },
    };
    return appState.lang === "zh" ? labels[smState].zh : labels[smState].en;
  });
  let trace = $state<TraceLine[]>([]);
  let traceCollapsed = $state(false);
  let artifact = $state<Artifact | null>(null);
  let running = $state(false);
  let lastToolCalls = $state(0);
  let airgapMode = $state<"local" | "cloud">("local");
  let payloadOpen = $state(false);
  let airgapPreview = $state("");
  let redactedCount = $state(0);
  let cmdOtp = $state<MailOtpBannerDto | null>(null);
  let probeInFlight = false;
  let inputEl = $state<HTMLInputElement | null>(null);
  let timers: ReturnType<typeof setTimeout>[] = [];
  let runSeq = 0;
  let consoleSessionId = "";
  let lastUndoSeq = 0;
  let toolsCancelSeq = $state(0);
  let toolsResetSeq = $state(0);
  let disposed = false;
  const scrollLatch = new StreamScrollLatch();
  let traceMode = $state<StreamScrollMode>("pinned");
  let tracePaneEl = $state<HTMLDivElement | null>(null);
  const consoleTabItems = $derived(
    tabs.map((tb) => ({ key: tb.key, label: tb.label(), badge: tb.shortcut })),
  );

  // P1-02 · 页面上下文联动快捷工具芯片：随当前一级视图自动切换
  const quickCommands = $derived(buildQuickCommands(appState.page, appState.lang === "zh"));

  // 切页自动清理上一页残留的输出，避免串页污染（P1-02）
  let _lastConsolePage = appState.page;
  $effect(() => {
    const p = appState.page;
    if (p !== _lastConsolePage) {
      _lastConsolePage = p;
      untrack(() => {
        if (!running) {
          artifact = null;
          trace = [];
          smState = "IDLE";
        }
      });
    }
  });

  function newConsoleSessionId(): string {
    const bytes = new Uint8Array(16);
    crypto.getRandomValues(bytes);
    return `aisess_${Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("")}`;
  }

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

  $effect(() => {
    void trace.length;
    const el = tracePaneEl;
    if (!el) return;
    void tick().then(() => { if (tracePaneEl === el) scrollLatch.syncOnAppend(el); });
  });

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
    const streamRunId = `cmd-${seq}`;
    startConsoleRun(streamRunId, q);
    setActiveConsoleRun(streamRunId);
    appendConsoleChunk(streamRunId, { kind: "status", text: `intent:${q.slice(0, 80)}` });
    cmdInput = q;
    running = true;
    // WO-AG-02：仅自然语言推理续接同一脱敏会话；清空即重置。
    if (!consoleSessionId && !q.startsWith("/")) consoleSessionId = newConsoleSessionId();
    traceCollapsed = false;
    scrollLatch.reset();
    traceMode = "pinned";
    artifact = null;
    lastToolCalls = 0;
    airgapPreview = "";
    redactedCount = 0;
    cmdOtp = null;
    trace = [];

    const intentStart = performance.now();
    smState = "INTENT_PARSE";
    pushTrace({
      no: "01", code: "INTENT", label: t("tr_intent"),
      detail: q.length > 56 ? `${q.slice(0, 56)}…` : q,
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

    // 真实数字助手：route_mode / 目标平台 / 分组 / 当前槽位均来自注册台镜像 registerFormState。
    const toolStart = performance.now();
    smState = "TOOL_EXEC";
    let res: ConsoleRunResponse | null = null;
    let failure = "";
    try {
      res = await runConsoleCommand({
        prompt: q,
        session_id: consoleSessionId || undefined,
        route_mode: airgapMode,
        target_platform_name: vaultStore.registerFormState.platform,
        target_group_id: vaultStore.registerFormState.groupId || undefined,
        current_slots: vaultStore.registerFormState.slots,
      });
    } catch (raw) {
      failure = errText(raw);
    }
    if (!alive()) return;
    const toolElapsed = performance.now() - toolStart;
    if (!res) {
      pushTrace({
        no: "03", code: "ERROR",
        label: appState.lang === "zh" ? "数字助手执行失败" : "Assistant run failed",
        detail: failure, ms: fmtMs(toolElapsed), state: "done",
      });
      appendConsoleChunk(streamRunId, { kind: "stderr", text: failure || "no console response" });
      finishConsoleRun(streamRunId, "failed", failure || "no console response");
      running = false;
      smState = "IDLE";
      showToast(failure || (appState.lang === "zh" ? "数字助手无响应" : "No assistant response"));
      return;
    }
    airgapPreview = res.airgap_payload_preview;
    redactedCount = res.redacted_count;
    // OTP 指令：只拉取服务端掩码横幅（masked_code / sender / TTL），绝不触达明文。
    if (/otp|验证码/i.test(q)) {
      try {
        cmdOtp = await getActiveMailOtp();
      } catch {
        cmdOtp = null;
      }
      if (!alive()) return;
    }
    const diffs = res.diffs ?? [];
    const diffNote = diffs.length > 0 ? ` · ${diffs.length} diffs` : "";
    pushTrace({
      no: "03", code: "TOOLS",
      label: appState.lang === "zh" ? "数字助手执行" : "Assistant run",
      detail: `${humanizeStepLabel(res.action)} · ${humanizeStepLabel(res.degrade_tier)} · ${appState.lang === "zh" ? `脱敏 ${res.redacted_count}` : `redacted ${res.redacted_count}`}${diffNote}`,
      ms: fmtMs(toolElapsed), state: "active",
    });
    await tick();
    if (!alive()) return;

    const synthStart = performance.now();
    smState = "SYNTHESIS";
    const steps = res.trace_steps ?? [];
    lastToolCalls = Math.max(1, steps.length);
    steps.forEach((step, i) => {
      pushTrace({
        no: String(4 + i).padStart(2, "0"),
        code: "STEP",
        label: humanizeStepLabel(step),
        detail: "",
        ms: "",
        state: i === steps.length - 1 ? "active" : "done",
      });
    });
    pushTrace({
      no: String(4 + steps.length).padStart(2, "0"), code: "SYNTH",
      label: appState.lang === "zh" ? "结构化汇总" : "Structured synthesis",
      detail: res.summary,
      ms: fmtMs(performance.now() - synthStart), state: "active",
    });
    await tick();
    if (!alive()) return;

    const readyStart = performance.now();
    smState = "ARTIFACT_READY";
    trace = trace.map((x) => ({ ...x, state: "done" as const }));
    artifact = {
      action: res.action,
      summary: res.summary,
      degradeTier: res.degrade_tier,
      diffs,
      canInject: res.can_inject,
      redactedCount: res.redacted_count,
    };
    pushTrace({
      no: String(5 + steps.length).padStart(2, "0"), code: "READY", label: t("tr_ready"),
      detail: t("tr_artifact"),
      ms: fmtMs(performance.now() - readyStart), state: "done",
    });
    appendConsoleChunk(streamRunId, { kind: "stdout", text: `${res.action} · ${res.summary.slice(0, 160)}` });
    finishConsoleRun(streamRunId, "completed", res.summary.slice(0, 200));
    running = false;
    schedule(() => { if (seq === runSeq && traceMode === "pinned") traceCollapsed = true; }, 400);
  }

  function handleArtifactInjected(line: TraceLine) {
    smState = "ARTIFACT_PREVIEW";
    trace = [...trace, line];
    traceCollapsed = false;
    showToast(t("cmd_injected"));
  }

  function undoInjection() {
    if (!vaultStore.consoleInjection.active) return;
    const t0 = performance.now();
    undoConsoleInjection();
    smState = "ARTIFACT_READY";
    trace = [...trace, { no: "07", code: "UNDO", label: t("tr_undo"), detail: "injection withdrawn · register snapshot restored", ms: fmtMs(performance.now() - t0), state: "done" }];
    showToast(t("cmd_undone"));
  }


  function clearConsole() {
    clearTimers();
    runSeq += 1;
    toolsCancelSeq += 1;
    lastToolCalls = 0;
    consoleSessionId = "";
    airgapPreview = "";
    redactedCount = 0;
    cmdOtp = null;
    payloadOpen = false;
    cmdInput = "";
    trace = [];
    artifact = null;
    running = false;
    smState = "IDLE";
    traceCollapsed = false;
    inputEl?.focus();
  }

  /** 锁屏 / 卸载共用：作废全部在途序列并清空控制台运行时状态。 */
  function cancelAll() {
    runSeq += 1;
    toolsCancelSeq += 1;
    toolsResetSeq += 1;
    clearTimers();
    clearConsoleStreamStore();
    setActiveConsoleRun(null);
    cmdInput = "";
    trace = [];
    artifact = null;
    running = false;
    traceCollapsed = false;
    smState = "IDLE";
    selectedEntityItems = {};
    selectedEdgeItems = {};
    stagingError = null;
    stagingLoadingMore = false;
    scannerApprovedIds = [];
    payloadOpen = false;
    lastToolCalls = 0;
    consoleSessionId = "";
    airgapPreview = "";
    redactedCount = 0;
    cmdOtp = null;
  }

  const traceSummary = $derived(
    appState.lang === "zh"
      ? `${trace.length} 步 · ${lastToolCalls} 工具 · ${airgapMode === "local" ? "0B 出境" : `${redactedCount} 脱敏`}`
      : `${trace.length} steps · ${lastToolCalls} tools · ${airgapMode === "local" ? "0B outbound" : `${redactedCount} redacted`}`,
  );


  /** 500ms Ollama 探活单次化：已有结果或探活中不重复请求；超时由 Rust 受控执行。 */
  async function ensureOllamaProbe() {
    if (probeInFlight || vaultStore.ollamaProbe) return;
    probeInFlight = true;
    try {
      await probeOllama();
    } catch {
      // 探活失败由 store 状态诚实呈现，不伪造在线。
    } finally {
      probeInFlight = false;
    }
  }

  // ---- MCP ----
  const proposals = $derived(vaultStore.stagingProposals);
  let selectedEntityItems = $state<Record<string, string[]>>({});
  let selectedEdgeItems = $state<Record<string, string[]>>({});
  let stagingError = $state<string | null>(null);
  let stagingLoadingMore = $state(false);
  let scannerApprovedIds = $state<string[]>([]);

  function isScannerApprovedTarget(
    source: unknown,
    receipt: { domains?: unknown } | null | undefined,
  ): boolean {
    if (source === "credential_scanner") return true;
    const domains = receipt?.domains;
    return Array.isArray(domains) && domains.includes("shred_receipts");
  }

  function markScannerApproved(id: string): void {
    if (!scannerApprovedIds.includes(id)) scannerApprovedIds = [...scannerApprovedIds, id];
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

  function proposalSourceLabel(src: string): string {
    const zh = appState.lang === "zh";
    if (src === "sync_conflict") return zh ? "多端同步冲突" : "Sync conflict";
    if (src === "coding_shield") return zh ? "编码护盾托管" : "Coding shield takeover";
    if (src === "mcp") return zh ? "外部助手提案" : "Assistant proposal";
    if (src === "import") return zh ? "批量导入提案" : "Import proposal";
    if (src === "mail_discovery") return zh ? "邮件漏录发现" : "Mail discovery";
    return src;
  }

  function proposalActionLabel(act: string): string {
    const zh = appState.lang === "zh";
    if (act === "create") return zh ? "新增" : "Create";
    if (act === "update") return zh ? "更新" : "Update";
    if (act === "delete") return zh ? "移除" : "Delete";
    return act;
  }

  /** 子项真实差异：字段补丁 / 冷块指针 / 元数据变更摘要（业务化可读标签）。 */
  function entityDiffLines(it: StagingEntityItem): string[] {
    const zh = appState.lang === "zh";
    const out: string[] = [`${zh ? "类型" : "Type"}: ${entityTypeLabel(it.entity_type)}`];
    if (it.display_name) out.push(`${zh ? "名称" : "Name"}: ${it.display_name}`);
    if (it.region_code) out.push(`${zh ? "地区" : "Region"}: ${it.region_code}`);
    if (it.status) out.push(`${zh ? "状态" : "Status"}: ${entityStatusLabel(it.status)}`);
    if (it.tags && it.tags.length > 0) out.push(`${zh ? "标签" : "Tags"}: ${it.tags.join(", ")}`);
    for (const fp of it.field_patches ?? []) {
      const val = fp.op === "set" && fp.value !== undefined ? ` = ${String(fp.value)}` : "";
      out.push(`${fp.field_path} ${fp.op}${val}`);
    }
    for (const cb of it.cold_blob_refs ?? []) {
      const ref = cb.cold_blob_ref
        ? `${zh ? "加密附件" : "Blob"} · ${cb.cold_blob_ref.byte_len}B`
        : cb.secret_ref
          ? (zh ? "加密密文字段" : "Encrypted secret")
          : "—";
      out.push(`${cb.pointer_field} -> ${ref}`);
    }
    return out;
  }

  function edgeDiffLines(it: StagingEdgeItem): string[] {
    const out: string[] = [
      `from=${it.from_entity_id} -> to=${it.to_entity_id}`,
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

  // ---- P3B-FE-A · 同步冲突左右并排 Diff 审单（CH-10.2） ----
  // 每提案每字段的三选一裁决与手工合并值；错误/完成态按提案 id 存放。
  let conflictChoice = $state<Record<string, Record<string, SyncConflictChoiceMode>>>({});
  let conflictManual = $state<Record<string, Record<string, string>>>({});
  let conflictBusy = $state<Record<string, boolean>>({});
  let conflictError = $state<Record<string, string | null>>({});
  let conflictDone = $state<Record<string, string | null>>({});
  let flashProposalId = $state<string | null>(null);

  function syncDetailOf(p: StagingProposal): SyncConflictDetail | null {
    return p.diff_summary?.sync_conflict ?? null;
  }

  function choiceOf(pid: string, field: string): SyncConflictChoiceMode {
    return conflictChoice[pid]?.[field] ?? "keep_local";
  }

  function setChoice(pid: string, field: string, mode: SyncConflictChoiceMode): void {
    conflictChoice[pid] = { ...(conflictChoice[pid] ?? {}), [field]: mode };
  }

  function setManual(pid: string, field: string, value: string): void {
    conflictManual[pid] = { ...(conflictManual[pid] ?? {}), [field]: value };
  }

  function conflictTs(raw: number): string {
    const ms = raw > 1e12 ? raw : raw * 1000;
    return new Date(ms).toLocaleString();
  }

  function conflictErrText(raw: unknown): string {
    if (raw && typeof raw === "object" && "message" in raw) {
      const m = (raw as { message?: unknown }).message;
      if (typeof m === "string" && m.trim() !== "") return m;
    }
    if (typeof raw === "string" && raw.trim() !== "") return raw.trim();
    return appState.lang === "zh" ? "未知错误" : "Unknown error";
  }

  async function resolveSyncConflict(p: StagingProposal): Promise<void> {
    const detail = syncDetailOf(p);
    if (!detail) return;
    const choices: SyncConflictFieldChoice[] = detail.field_diffs.map((d) => {
      const c = choiceOf(p.id, d.field);
      if (c === "manual_value") {
        return { field: d.field, choice: c, manual_value: conflictManual[p.id]?.[d.field] ?? "" };
      }
      return { field: d.field, choice: c };
    });
    conflictBusy[p.id] = true;
    conflictError[p.id] = null;
    conflictDone[p.id] = null;
    try {
      const res = await resolveStagingProposal({
        proposal_id: p.id,
        action: "approve",
        expected_target_revision: p.expected_target_revision,
        conflict_resolutions: choices,
      });
      await applyMutationReceipt(extractMutationReceipt(res), ["staging", "entities", "overview", "graph"]).catch(() => undefined);
      conflictDone[p.id] = appState.lang === "zh"
        ? `已按选择合并并入库 · 剩余 ${res.remaining_items}`
        : `Merged and applied · remaining ${res.remaining_items}`;
      showToast(appState.lang === "zh" ? "同步冲突已裁决入库" : "Sync conflict resolved");
      await Promise.allSettled([listEntities({}), refreshOverview(), refreshGraphProjection(), refreshSyncConflictEntityIds()]);
      await reloadStaging();
    } catch (raw) {
      const code = raw && typeof raw === "object" && "code" in raw ? String((raw as { code?: unknown }).code ?? "") : "";
      if (code === "conflict" || code === "version_conflict") {
        conflictError[p.id] = appState.lang === "zh"
          ? "冲突版本已过期（目标已被并发修改），已刷新待审队列，请重新核对"
          : "Conflict revision expired (target changed concurrently); queue refreshed, please re-check";
        await reloadStaging();
        await refreshSyncConflictEntityIds().catch(() => undefined);
      } else {
        showToast(`${appState.lang === "zh" ? "合并入库失败" : "Merge failed"} · ${conflictErrText(raw)}`);
      }
    } finally {
      conflictBusy[p.id] = false;
    }
  }

  // 资产库角标跳入：一次性锚点，切控制台到 mcp、高亮并滚动到对应审单卡后清理。
  $effect(() => {
    const seq = navigationStore.focusSyncConflictSeq;
    const eid = navigationStore.focusSyncConflictEntityId;
    if (seq > 0 && eid) {
      untrack(() => {
        appState.consoleTab = "mcp";
        appState.consoleOpen = true;
        void (async () => {
          await reloadStaging();
          await tick();
          const el = document.querySelector(`[data-sync-conflict="${CSS.escape(eid)}"]`);
          if (el instanceof HTMLElement) {
            el.scrollIntoView({ block: "nearest" });
            const pid = proposals.find((x) => x.diff_summary?.sync_conflict?.entity_id === eid)?.id ?? null;
            flashProposalId = pid;
            window.setTimeout(() => { flashProposalId = null; }, 1600);
          }
          clearFocusSyncConflict();
        })();
      });
    }
  });

  $effect(() => {
    if (appState.consoleTab === "mcp" && appState.consoleOpen) {
      untrack(() => {
        void reloadStaging();
      });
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
    const streamRunId = `mcp-${id}`;
    startConsoleRun(streamRunId, `approve ${id}`);
    setActiveConsoleRun(streamRunId);
    appendConsoleChunk(streamRunId, { kind: "status", text: `approve start source=${p?.source ?? "unknown"}` });
    try {
      const res = await resolveStagingProposal({
        proposal_id: id,
        action: "approve",
        expected_target_revision: p?.expected_target_revision,
      });
      await applyMutationReceipt(extractMutationReceipt(res), ["staging", "entities", "overview", "graph"]).catch(() => undefined);
      if (isScannerApprovedTarget(p?.source ?? res.proposal.source, res.receipt)) markScannerApproved(id);
      recordApprovedCodingTakeover(p ?? res.proposal, res.applied_entity_ids);
      appendConsoleChunk(streamRunId, { kind: "stdout", text: `approved remaining=${res.remaining_items}` });
      finishConsoleRun(streamRunId, "completed", `approved ${id}`);
      clearSelection(id);
      showToast(
        isCodingShieldProposal(p ?? res.proposal)
          ? (zh ? "已批准入库 · 可在上方前往应用无明文改写或回滚" : "Approved in vault · click above to apply rewrite or rollback")
          : t("mcp_approved"),
      );
      await Promise.allSettled([listEntities({}), refreshOverview(), refreshGraphProjection()]);
    } catch (raw) {
      const msg = errText(raw);
      appendConsoleChunk(streamRunId, { kind: "stderr", text: msg });
      finishConsoleRun(streamRunId, "failed", msg);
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
    const streamRunId = `mcp-${id}`;
    startConsoleRun(streamRunId, `approve-partial ${id}`);
    setActiveConsoleRun(streamRunId);
    appendConsoleChunk(streamRunId, { kind: "status", text: `partial start entities=${entitySel.length} edges=${edgeSel.length}` });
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
      await applyMutationReceipt(extractMutationReceipt(res), ["staging", "entities", "overview", "graph"]).catch(() => undefined);
      if (isScannerApprovedTarget(p?.source ?? res.proposal.source, res.receipt)) markScannerApproved(id);
      recordApprovedCodingTakeover(p ?? res.proposal, res.applied_entity_ids, entitySel);
      appendConsoleChunk(streamRunId, { kind: "stdout", text: `partial ok remaining=${res.remaining_items}` });
      finishConsoleRun(streamRunId, "completed", `partial ${id}`);
      // 依据后端残余 payload 重置勾选：已应用条目绝不保留。
      resetSelectionToRemaining(id, res);
      showToast(
        res.remaining_items > 0
          ? `${t("mcp_approved")} · ${appState.lang === "zh" ? "剩余" : "remaining"} ${res.remaining_items}`
          : t("mcp_approved"),
      );
      await Promise.allSettled([listEntities({}), refreshOverview(), refreshGraphProjection()]);
    } catch (raw) {
      const msg = errText(raw);
      appendConsoleChunk(streamRunId, { kind: "stderr", text: msg });
      finishConsoleRun(streamRunId, "failed", msg);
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
    const streamRunId = `mcp-${id}`;
    startConsoleRun(streamRunId, `reject ${id}`);
    setActiveConsoleRun(streamRunId);
    appendConsoleChunk(streamRunId, { kind: "status", text: `reject start source=${p?.source ?? "unknown"}` });
    try {
      const res = await resolveStagingProposal({
        proposal_id: id,
        action: "reject",
        expected_target_revision: p?.expected_target_revision,
      });
      await applyMutationReceipt(extractMutationReceipt(res), ["staging"]).catch(() => undefined);
      appendConsoleChunk(streamRunId, { kind: "stdout", text: `rejected remaining=${res.remaining_items}` });
      finishConsoleRun(streamRunId, "completed", `rejected ${id}`);
      clearSelection(id);
      showToast(t("mcp_rejected"));
    } catch (raw) {
      const msg = errText(raw);
      appendConsoleChunk(streamRunId, { kind: "stderr", text: msg });
      finishConsoleRun(streamRunId, "failed", msg);
      showToast(appState.lang === "zh" ? `拒绝失败 · ${msg}` : `Reject failed · ${msg}`);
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
      const streamRunId = `mcp-${p.id}`;
      startConsoleRun(streamRunId, `approve ${p.id}`);
      setActiveConsoleRun(streamRunId);
      appendConsoleChunk(streamRunId, { kind: "status", text: `batch approve start source=${p.source}` });
      try {
        const res = await resolveStagingProposal({
          proposal_id: p.id,
          action: "approve",
          expected_target_revision: p.expected_target_revision,
        });
        await applyMutationReceipt(extractMutationReceipt(res), ["staging", "entities", "overview", "graph"]).catch(() => undefined);
        if (isScannerApprovedTarget(p.source, res.receipt)) markScannerApproved(p.id);
        recordApprovedCodingTakeover(p, res.applied_entity_ids);
        appendConsoleChunk(streamRunId, { kind: "stdout", text: `approved remaining=${res.remaining_items}` });
        finishConsoleRun(streamRunId, "completed", `approved ${p.id}`);
        ok += 1;
        clearSelection(p.id);
      } catch (raw) {
        const msg = errText(raw);
        appendConsoleChunk(streamRunId, { kind: "stderr", text: msg });
        finishConsoleRun(streamRunId, "failed", msg);
        failed += 1;
        if (!firstError) firstError = msg;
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


  $effect(() => {
    const seq = appState.consoleUndoSeq;
    if (seq > lastUndoSeq) {
      lastUndoSeq = seq;
      if (vaultStore.consoleInjection.active) undoInjection();
    }
  });

  $effect(() => {
    if (appState.consoleOpen && appState.consoleTab === "cmd") void ensureOllamaProbe();
  });

  // 锁屏防御：锁定瞬间作废在途序列并清空控制台全部运行时状态。
  $effect(() => {
    if (appState.locked) {
      clearConsoleStreamStore();
      cancelAll();
    }
  });

  function switchTab(tab: Tab) {
    appState.consoleTab = tab;
    if (tab === "cmd") tick().then(() => inputEl?.focus());
  }

  let activeAiProvider = $state<AiProviderDto | null>(null);

  $effect(() => {
    if (appState.locked) {
      activeAiProvider = null;
      clearCodingShieldTransientState();
    }
  });

  onMount(() => {
    window.addEventListener("pointermove", onWindowMove);
    window.addEventListener("pointerup", onWindowUp);
    if (!appState.locked) {
      void listAiProviders()
        .then((list) => {
          activeAiProvider = list.find((p) => p.is_default && p.enabled) ?? null;
        })
        .catch(() => {});
    }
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
  const tight = $derived(appState.consoleH < 250);
</script>

<section
  class="ide-console"
  class:closed={!appState.consoleOpen}
  class:resizing={isResizing}
  class:compact
  class:tight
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
    <VernierTabs
      items={consoleTabItems}
      activeKey={appState.consoleTab}
      size="compact"
      ariaLabel={t("tab_cmd")}
      onSelect={(k) => switchTab(k as Tab)}
    />
    <div class="ide-bar-right">
      {#if activeAiProvider}
        {@const isStep5Active = /(^|\/)step-?5($|[-.])/i.test(activeAiProvider.model_id.trim())}
        <span class="probe-badge f-mono">
          {fullMaskBlocked && !isLoopbackAiProvider(activeAiProvider.protocol, activeAiProvider.base_url)
            ? `${activeAiProvider.name} · ••••••`
            : isStep5Active
              ? "Powered by Step-5"
              : `${activeAiProvider.name} · ${activeAiProvider.model_id}`}
        </span>
      {:else if vaultStore.ollamaProbe}
        {@const probe = vaultStore.ollamaProbe}
        <span class="probe-badge f-mono" class:off={probe.status === "offline"}>
          {#if probe.status === "online"}
            {zh ? "本机模型" : "Local model"}
          {:else}
            {zh ? "本机规则引擎" : "Local rules"}
          {/if}
          ({Math.round(probe.latency_ms)}ms)
        </span>
      {/if}
      <span class="ide-status f-mono">{fsmLabel}</span>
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
              onkeydown={(e) => { if (e.key === "Enter" && !e.isComposing && e.keyCode !== 229 && cmdInput.trim()) execCmd(); }}
            />
            <button class="prompt-run" onclick={() => execCmd()} disabled={!cmdInput.trim()} aria-label={t("cmd_run")}>
              {t("cmd_run")}
            </button>
            <span class="sm-pill f-mono" class:busy={running}>{fsmLabel}</span>
          </div>

          <div
            bind:this={tracePaneEl}
            class="trace-pane"
            aria-live="polite"
            aria-label={t("cmd_quick")}
            onscroll={() => { if (tracePaneEl) traceMode = scrollLatch.onScroll(tracePaneEl); }}
            onwheel={(e) => { if (e.deltaY < 0) traceMode = scrollLatch.onUserIntent(); }}
          >
            {#if traceCollapsed && trace.length > 0}
              <div class="trace-summary-bar f-mono">
                <button
                  type="button"
                  class="trace-summary f-mono"
                  onclick={() => { traceMode = scrollLatch.onUserIntent(); traceCollapsed = false; }}
                >
                  <span class="tr-dot done" aria-hidden="true"></span>
                  <span>{traceSummary}</span>
                  <span class="ts-action">[{t("cmd_expand")}]</span>
                </button>
                {#if vaultStore.consoleInjection.active}
                  <button type="button" class="ts-undo f-mono" onclick={undoInjection}>
                    {appState.lang === "zh" ? "撤销 ⌘Z" : "Undo ⌘Z"}
                  </button>
                {/if}
              </div>
            {:else if trace.length > 0}
              {#each trace as line (line.no + line.code + line.label)}
                <div class="tr-row f-mono" class:active={line.state === "active"} class:is-err={line.code === "ERROR"}>
                  <span class="tr-dot" class:active={line.state === "active"} class:err={line.code === "ERROR"} aria-hidden="true"></span>
                  <span class="tr-no">{line.no}</span>
                  <span class="tr-code">{line.code}</span>
                  <span class="tr-detail">{line.label}</span>
                  {#if line.detail}<span class="tr-sub">· {line.detail}</span>{/if}
                  <span class="tr-ms">{line.ms}</span>
                </div>
              {/each}
              {#if trace.length > 1}
                <button class="trace-collapse f-mono" onclick={() => { traceCollapsed = true; }}>{t("cmd_collapse")}</button>
              {/if}
            {:else}
              <div class="tr-row f-mono tr-idle">{t("cmd_await")}</div>
            {/if}
            {#if traceMode === "user_reading" && trace.length > 0}
              <button
                type="button"
                class="trace-jump f-mono"
                onclick={() => { if (tracePaneEl) scrollLatch.pinToBottom(tracePaneEl); traceMode = "pinned"; }}
              >{appState.lang === "zh" ? "回到底部" : "Jump to latest"}</button>
            {/if}
          </div>

          <IdeOutboundPanel
            variant="airlock"
            {compact}
            bind:airgapMode
            bind:payloadOpen
            {airgapPreview}
            {redactedCount}
          />
        </div>

        <!-- 右：成品视口 -->
        <IdeOutboundPanel
          variant="artifact"
          {artifact}
          {cmdOtp}
          {compact}
          {tight}
          onInjected={handleArtifactInjected}
          onUndo={undoInjection}
        />
      </div>

    {/if}
    <IdeToolsTab active={appState.consoleTab === "tools"} {tight} cancelSeq={toolsCancelSeq} resetSeq={toolsResetSeq} />
    {#if appState.consoleTab === "mcp"}
      <div class="mcp-pane">
        <aside class="mcp-left">
          <McpLeftHub
            onDefaultAiChange={(p) => { activeAiProvider = p; }}
            onStageCreated={() => { void reloadStaging(); }}
          />
        </aside>

        <section class="mcp-right">
          <div class="mcp-proposals-head">
            <div>
              <span class="mp-title">{t("mcp_proposals")}</span>
              <span class="mp-sub">{t("mcp_write_gate")}</span>
              <span class="mp-sub f-mono">
                {zh ? `已载入 ${proposals.length} / 共 ${vaultStore.stagingTotal}` : `loaded ${proposals.length} / total ${vaultStore.stagingTotal}`}
              </span>
            </div>
            {#if proposals.filter((x) => x.status === "pending").length > 0}
              <button class="btn btn-xs btn-gold" onclick={() => { void approveAll(); }}>{t("mcp_approve_all")}</button>
            {/if}
            <button class="btn btn-xs" onclick={() => { void reloadStaging(); }}>{zh ? "刷新" : "Refresh"}</button>
          </div>
          {#if stagingError}
            <div class="ma-row"><span class="ma-res bad">{stagingError}</span></div>
          {/if}
          {#if getCodingTakeoverHandoffInfo(zh)}
            {@const csHandoff = getCodingTakeoverHandoffInfo(zh)!}
            <div class="scanner-direct" data-coding-takeover-handoff="true">
              <span class="scanner-direct-tip f-mono">{csHandoff.text}</span>
              <button
                type="button"
                class="btn btn-xs btn-gold"
                onclick={() => requestCodingShieldSection("takeover")}
              >{csHandoff.ctaLabel}</button>
            </div>
          {/if}
          {#if scannerApprovedIds.length > 0}
            <div class="scanner-direct">
              {#each scannerApprovedIds as sid (sid)}
                <span class="scanner-direct-tip f-mono">{zh ? "扫盘已批准" : "Scanner approved"} · {sid}</span>
                <button
                  class="btn btn-xs"
                  onclick={() => openTarget({ drawer: "settings", settingsFocusSection: "07" })}
                >{zh ? "去设置执行粉碎" : "Open shred in Settings"}</button>
              {/each}
            </div>
          {/if}

          {#if proposals.filter((x) => x.status === "pending").length === 0}
            <div class="mp-empty f-mono">{t("mcp_no_pending")} · {t("mcp_none_left")}</div>
          {:else}
            {#each proposals.filter((x) => x.status === "pending") as p (p.id)}
              <article class="proposal" data-proposal-id={p.id} data-sync-conflict={p.diff_summary.sync_conflict?.entity_id ?? ""}>
                <div class="prop-head">
                  <span class="prop-source">{proposalSourceLabel(p.source)} · {proposalActionLabel(p.action)}</span>
                  <span class="tag tag-w">{zh ? "待审批" : "Pending"}</span>
                </div>
                <div class="prop-title">{p.diff_summary.summary_text ?? `${p.diff_summary.total_items} ${zh ? "项变更" : "items"}`}</div>
                {#if isCodingShieldProposal(p)}
                  <p class="prop-desc">
                    {zh
                      ? "批准入库后，可在左侧将配置改写为 anchor-mcp-bridge --inject-env 零明文内存注入，原文件将加密备份。"
                      : "After approval, rewrite config on the left to anchor-mcp-bridge --inject-env memory injection with encrypted backup."}
                  </p>
                {/if}
                {#if p.diff_summary.warnings?.length}
                  <p class="prop-desc">{p.diff_summary.warnings.join(" / ")}</p>
                {/if}
                {#if (p.payload.entity_items ?? []).length > 0}
                  <div class="prop-items">
                    {#each p.payload.entity_items ?? [] as it (it.item_id)}
                      <div class="prop-item">
                        <label class="prop-item-main">
                          <input type="checkbox"
                            checked={(selectedEntityItems[p.id] ?? []).includes(it.item_id)}
                            onchange={() => toggleItem(selectedEntityItems, p.id, it.item_id)} />
                          <span class="f-mono">{proposalActionLabel(it.action)}</span>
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
                {#if p.source === "sync_conflict" && p.diff_summary.sync_conflict}
                  {@const scDetail = p.diff_summary.sync_conflict}
                  <section class="sc-card" class:sc-flash={flashProposalId === p.id} data-sync-conflict={scDetail.entity_id} aria-label={zh ? "同步冲突审单" : "Sync conflict review"}>
                    <div class="sc-head">
                      <span class="tag tag-w">{zh ? "[同步冲突]" : "[Sync Conflict]"}</span>
                      <strong class="sc-name">{scDetail.display_name}</strong>
                      <span class="f-mono sc-kind">{scDetail.conflict_kind === "delete_vs_edit" ? (zh ? "删改并发冲突" : "delete vs edit") : (zh ? "同字段并发修改" : "concurrent field edit")}</span>
                    </div>
                    <div class="f-mono sc-meta">
                      {scDetail.remote_device_name} · {conflictTs(scDetail.remote_updated_at)} · base v{scDetail.base_version} vs local v{scDetail.local_version}
                    </div>
                    {#each scDetail.field_diffs as d (d.field)}
                      {@const cur = choiceOf(p.id, d.field)}
                      <div class="sc-field">
                        <div class="f-mono sc-field-name">{d.field}{d.sensitive ? (zh ? " · 敏感已脱敏" : " · sensitive masked") : ""}</div>
                        <div class="sc-cols">
                          <div class="sc-col">
                            <span class="sc-col-title">{zh ? "本机当前版本" : "Local version"}</span>
                            <span class="f-mono sc-val">{d.sensitive ? "••••••••" : (d.local_value ?? "—")}</span>
                          </div>
                          <div class="sc-col">
                            <span class="sc-col-title">{zh ? "对端设备版本" : "Remote version"}</span>
                            <span class="f-mono sc-val">{d.sensitive ? "••••••••" : (d.remote_value ?? "—")}</span>
                          </div>
                        </div>
                        <div class="sc-choices" role="radiogroup" aria-label={d.field}>
                          <label class="sc-choice">
                            <input type="radio" name={`${p.id}-${d.field}`} checked={cur === "keep_local"} onchange={() => setChoice(p.id, d.field, "keep_local")} />
                            <span>{zh ? "保留本机" : "Keep local"}</span>
                          </label>
                          <label class="sc-choice">
                            <input type="radio" name={`${p.id}-${d.field}`} checked={cur === "use_remote"} onchange={() => setChoice(p.id, d.field, "use_remote")} />
                            <span>{zh ? "采用对端" : "Use remote"}</span>
                          </label>
                          <label class="sc-choice">
                            <input type="radio" name={`${p.id}-${d.field}`} checked={cur === "manual_value"} onchange={() => setChoice(p.id, d.field, "manual_value")} />
                            <span>{zh ? "手工合并" : "Manual merge"}</span>
                          </label>
                        </div>
                        {#if cur === "manual_value"}
                          <input class="sc-input" type={d.sensitive ? "password" : "text"} value={conflictManual[p.id]?.[d.field] ?? ""} oninput={(e) => setManual(p.id, d.field, e.currentTarget.value)} placeholder={zh ? "输入合并后的值" : "Enter merged value"} aria-label={zh ? `手工合并值：${d.field}` : `Manual value for ${d.field}`} />
                        {/if}
                      </div>
                    {/each}
                    {#if conflictError[p.id]}
                      <div class="sc-err" role="alert">{conflictError[p.id]}</div>
                    {/if}
                    {#if conflictDone[p.id]}
                      <div class="sc-ok" role="status">{conflictDone[p.id]}</div>
                    {/if}
                    <div class="sc-actions">
                      <button class="btn btn-xs btn-gold" disabled={conflictBusy[p.id]} onclick={() => { void resolveSyncConflict(p); }}>
                        {conflictBusy[p.id] ? (zh ? "入库中" : "Applying") : (zh ? "按选择合并并入库" : "Merge and apply")}
                      </button>
                    </div>
                  </section>
                {/if}
                <div class="prop-actions">
                  {#if p.source === "sync_conflict" && p.diff_summary.sync_conflict}
                    <button class="btn btn-xs" onclick={() => { void rejectProposal(p.id); }}>{t("mcp_reject")}</button>
                  {:else}
                  <button class="btn btn-xs btn-gold" onclick={() => { void approveProposal(p.id); }}>{t("mcp_approve")}</button>
                  <button class="btn btn-xs" onclick={() => { void approvePartial(p.id); }}>{zh ? "按勾选批准" : "Approve selected"}</button>
                  <button class="btn btn-xs" onclick={() => { void rejectProposal(p.id); }}>{t("mcp_reject")}</button>
                  {/if}
                  {#if scannerApprovedIds.includes(p.id)}
                    <button
                      class="btn btn-xs"
                      onclick={() => openTarget({ drawer: "settings", settingsFocusSection: "07" })}
                    >{appState.lang === "zh" ? "去设置执行粉碎" : "Open shred in Settings"}</button>
                  {/if}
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
  .ide-resizer {position: absolute;top: 0;left: 0;right: 0;height: 5px;cursor: ns-resize;z-index: 15;border: none;background: transparent;padding: 0;}
  .ide-resizer:hover, .ide-resizer:focus-visible {background: var(--l-g);opacity: 0.45;}
  .ide-resizer:focus-visible {outline: 1px solid var(--gold);outline-offset: -1px;}
  .ide-bar {height: 31px;flex-shrink: 0;display: flex;align-items: center;justify-content: space-between;padding: 0 18px;background: var(--bg-0);border-bottom: 1px solid var(--l-1);user-select: none;}
.ide-bar-right {display: flex;align-items: center;gap: 10px;}
  .ide-status {font-size: 11.5px;color: var(--t-4);letter-spacing: 0.08em;}
  .probe-badge {font-size: 11.5px;line-height: 1.35;color: var(--ok);letter-spacing: 0.03em;border: 1px solid var(--l-1);padding: 0 4px;white-space: nowrap;}
  .probe-badge.off {color: var(--warn);}
.ide-content {flex: 1;min-height: 0;display: flex;flex-direction: column;overflow: hidden;background: var(--bg-1);}
  /* ---- 数字助手 ---- */
  .cmd-pane {flex: 1;min-height: 0;display: grid;grid-template-columns: 0.94fr 1.06fr;overflow: hidden;}
  .cmd-left {min-height: 0;display: flex;flex-direction: column;border-right: 1px solid var(--l-1);background: var(--bg-in);position: relative;}
  .qt-strip {display: flex;align-items: center;gap: 5px;flex-wrap: wrap;padding: 5px 12px;border-bottom: 1px solid var(--l-1);flex-shrink: 0;}
  .qt-chip {border: 1px solid var(--l-1);background: transparent;color: var(--t-3);font-family: var(--font-sans);font-size: 11.5px;padding: 2px 7px;border-radius: 7px;cursor: pointer;transition: color 0.13s, border-color 0.13s, background-color 0.13s, opacity 0.13s, transform 0.13s;}
  .qt-chip:hover {color: var(--gold);border-color: var(--l-g);background: var(--act);}
  .qt-clear {margin-left: auto;border: none;background: transparent;color: var(--t-4);font-size: 11.5px;cursor: pointer;font-family: var(--font-sans);}
  .qt-clear:hover {color: var(--t-2);}
  .prompt-line {display: flex;align-items: center;gap: 8px;padding: 4px 12px;border-bottom: 1px solid var(--l-1);flex-shrink: 0;}
  .prompt-caret {color: var(--gold);font-size: 12px;}
  .prompt-in {flex: 1;border: none !important;background: transparent !important;padding: 0 !important;height: 24px;font-size: 12px !important;color: var(--t-1) !important;outline: none !important;}
  .prompt-in::placeholder {color: var(--t-4);}
  .prompt-run {border: 1px solid var(--l-g);background: var(--act);color: var(--gold);font-family: var(--font-sans);font-size: 11.5px;padding: 2px 8px;border-radius: 7px;cursor: pointer;white-space: nowrap;}
  .prompt-run:disabled {background: var(--bg-2);border-color: var(--l-1);color: var(--t-4);cursor: default;}
  .sm-pill {font-size: 11.5px;color: var(--t-4);border: 1px solid var(--l-1);padding: 1px 5px;border-radius: 7px;letter-spacing: 0.04em;max-width: 118px;overflow: hidden;text-overflow: ellipsis;white-space: nowrap;}
  .sm-pill.busy {color: var(--gold);border-color: var(--l-g);}
  .trace-pane {flex: 1;min-height: 0;overflow-y: auto;padding: 6px 12px;font-size: 11.5px;display: flex;flex-direction: column;gap: 3px;}
  .tr-row {display: flex;align-items: baseline;gap: 6px;color: var(--t-3);line-height: 1.45;border-left: 1px solid transparent;padding-left: 5px;min-height: 16px;}
  .tr-row.active {border-left-color: var(--gold);}
  .tr-no {color: var(--t-4);font-size: 11.5px;width: 16px;flex-shrink: 0;}
  .tr-code {color: var(--gold);font-size: 11.5px;letter-spacing: 0.06em;width: 52px;flex-shrink: 0;}
  .tr-detail {color: var(--t-2);}
  .tr-sub {color: var(--t-4);font-size: 11.5px;overflow: hidden;text-overflow: ellipsis;white-space: nowrap;}
  .tr-ms {margin-left: auto;color: var(--t-4);font-size: 11.5px;flex-shrink: 0;}
  .tr-idle {color: var(--t-4);}
  .trace-summary {display: flex;align-items: center;justify-content: space-between;gap: 8px;width: 100%;border: none;background: transparent;color: var(--t-3);font-size: 11.5px;cursor: pointer;padding: 3px 0;text-align: left;}
  .trace-summary:hover {color: var(--t-1);}
  .ts-action {color: var(--gold);font-size: 11.5px;}
  .trace-collapse {align-self: flex-start;border: none;background: transparent;color: var(--t-4);font-size: 11.5px;cursor: pointer;padding: 1px 0;}
  .trace-jump {position: sticky;bottom: 4px;align-self: flex-end;margin-top: 4px;border: 1px solid var(--l-1);border-radius: 999px;background: var(--bg-1);color: var(--gold);font-size: 11.5px;padding: 2px 10px;cursor: pointer;}
  .trace-jump:hover {border-color: var(--l-g);background: var(--act);}
  /* ---- 紧凑模式 ---- */
  .cmd-pane.compact .qt-strip {display: none;}
  .cmd-pane.compact {grid-template-columns: 1fr;}
  .cmd-pane.compact .cmd-left {border-right: none;}
  /* ---- 默认 196px 高度下的高密排布 ---- */
  .ide-console.tight .qt-strip {padding: 3px 12px;}
  .ide-console.tight .prompt-line {padding: 3px 12px;}
  .ide-console.tight .trace-pane {padding: 4px 12px;gap: 1px;}
  .ide-console.tight .tr-sub {display: none;}
  .ide-console.tight .tr-row {min-height: 15px;}
  /* ---- MCP ---- */
  .mcp-pane {flex: 1;min-height: 0;display: grid;grid-template-columns: 1fr 1fr;overflow: hidden;}
  .mcp-left {min-height: 0;overflow-y: auto;border-right: 1px solid var(--l-1);background: var(--bg-in);padding: 8px 12px;display: flex;flex-direction: column;gap: 8px;}
  .mcp-right {min-height: 0;overflow-y: auto;padding: 8px 14px 36px;display: flex;flex-direction: column;}
  .mcp-proposals-head {display: flex;align-items: flex-start;justify-content: space-between;gap: 10px;padding-bottom: 7px;border-bottom: 1px solid var(--l-1);}
  /* P3B-FE-A · 左右并排同步冲突 Diff 审单卡 */
  .sc-card {border: 1px solid var(--l-g);border-radius: 7px;background: var(--bg-0);padding: 8px 10px;margin-top: 6px;display: flex;flex-direction: column;gap: 7px;min-width: 0;}
  .sc-card.sc-flash {box-shadow: inset 2px 0 0 var(--gold);background: var(--act);}
  .sc-head {display: flex;align-items: center;gap: 7px;flex-wrap: wrap;}
  .sc-name {font-size: 13px;font-weight: 600;color: var(--t-1);overflow-wrap: anywhere;}
  .sc-kind {font-size: 11.5px;color: var(--warn);line-height: 1.45;}
  .sc-meta {font-size: 11.5px;color: var(--t-4);line-height: 1.45;overflow-wrap: anywhere;}
  .sc-field {border-top: 1px solid var(--l-1);padding-top: 7px;display: flex;flex-direction: column;gap: 5px;min-width: 0;}
  .sc-field-name {font-size: 12px;color: var(--t-2);line-height: 1.45;overflow-wrap: anywhere;}
  .sc-cols {display: grid;grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);gap: 6px;min-width: 0;}
  .sc-col {border: 1px solid var(--l-1);border-radius: 7px;background: var(--bg-1);padding: 5px 7px;display: flex;flex-direction: column;gap: 2px;min-width: 0;}
  .sc-col-title {font-size: 11.5px;color: var(--t-4);line-height: 1.45;}
  .sc-val {font-size: 12px;color: var(--t-1);line-height: 1.5;overflow-wrap: anywhere;}
  .sc-choices {display: flex;align-items: center;gap: 10px;flex-wrap: wrap;}
  .sc-choice {display: inline-flex;align-items: center;gap: 4px;font-size: 12px;color: var(--t-2);line-height: 1.45;cursor: pointer;}
  .sc-choice input {accent-color: var(--gold);}
  .sc-input {border: 1px solid var(--l-2);border-radius: 7px;background: var(--bg-1);color: var(--t-1);font-size: 12px;line-height: 1.45;padding: 4px 8px;width: 100%;}
  .sc-input:focus {outline: 1px solid var(--gold);outline-offset: -1px;}
  .sc-err {font-size: 12px;line-height: 1.5;color: var(--err);overflow-wrap: anywhere;}
  .sc-ok {font-size: 12px;line-height: 1.5;color: var(--ok);overflow-wrap: anywhere;}
  .sc-actions {display: flex;align-items: center;gap: 6px;flex-wrap: wrap;position: sticky;bottom: 0;padding: 6px 0 2px;background: var(--bg-0);border-top: 1px solid var(--l-1);z-index: 4;}
  .sc-card .btn:disabled {background: var(--bg-2);color: var(--t-4);border-color: var(--l-1);cursor: default;}
  .scanner-direct {display: flex;align-items: center;gap: 8px;flex-wrap: wrap;padding: 6px 0;border-bottom: 1px solid var(--l-1);}
  .scanner-direct-tip {font-size: 11.5px;line-height: 1.35;color: var(--warn);}
  .mp-title {display: block;font-size: 11.5px;font-weight: 600;color: var(--t-1);}
  .mp-sub {display: block;font-size: 11.5px;color: var(--t-4);margin-top: 2px;}
  .mp-empty {padding: 18px 0;font-size: 11.5px;color: var(--t-4);}
  .proposal {border-bottom: 1px solid var(--l-1);padding: 7px 0;}
  .prop-head {display: flex;align-items: center;justify-content: space-between;gap: 8px;}
  .prop-source {font-size: 11.5px;color: var(--t-4);letter-spacing: 0.03em;}
  .prop-title {font-size: 11.5px;color: var(--t-2);margin-top: 3px;}
  .prop-desc {font-size: 11.5px;color: var(--t-4);line-height: 1.45;margin: 2px 0 5px;}
  .prop-actions {display: flex;gap: 6px;margin-top: 5px;}
  .prop-items {display: flex;flex-direction: column;gap: 4px;margin: 4px 0;}
  .prop-item {display: flex;flex-direction: column;align-items: stretch;gap: 1px;font-size: 11.5px;color: var(--t-2);}
  .prop-item-main {display: flex;align-items: center;gap: 6px;cursor: pointer;}
  .prop-item input {accent-color: var(--gold);}
  .pd-line {display: block;padding-left: 20px;font-size: 11.5px;line-height: 1.5;color: var(--t-4);white-space: nowrap;overflow: hidden;text-overflow: ellipsis;}
  .prop-more {align-self: flex-start;margin: 8px 0 2px;}
  /* R5.3 仪器化步骤流状态点 + 自动收叠单行摘要 + Zero-CLS inset 2px 脉冲 */
  .tr-dot {width: 6px;height: 6px;border-radius: 50%;background: var(--ok);flex-shrink: 0;}
  .tr-dot.active {background: var(--gold);}
  .tr-dot.err {background: var(--err);}
  .tr-ms {font-variant-numeric: tabular-nums;}
  .trace-summary-bar {display: flex;align-items: center;gap: 8px;width: 100%;}
  .trace-summary-bar .trace-summary {flex: 1;display: inline-flex;align-items: center;gap: 7px;}
  .ts-undo {border: 1px solid var(--gold);background: var(--act);color: var(--gold);padding: 2px 8px;font-size: 11px;border-radius: 7px;cursor: pointer;white-space: nowrap;}
  </style>
