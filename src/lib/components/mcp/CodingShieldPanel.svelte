<!-- Anchor Vault Wave R5-3 · AI 编码护盾、明文配置托管与零落盘 DLP 巡检工作台
     严格遵守：
     1. 诚实能力分级：完全消费后端 protection_tier / supports_native_hook，严禁前端写死工具分级或伪造绿灯；
     2. 3 步安全闭环：脱敏扫描 -> 统一待审变更审批 -> 零明文内存注入改写与加密冷块一键无损回滚；
     3. 零明文落盘 DLP 巡检：按文件分组定位，严禁展示未脱敏完整明文，无缝联动金库轮换；
     4. 双主题（Dark/Light）变量一致、中英双语零工程腔、隐私防窥全链路拦截且零裸露内部错误码。
-->
<script lang="ts">
  import { onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import { openTarget } from "../../stores/navigationStore.svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import { hasTauriRuntime } from "../../stores/vaultStore.svelte";
  import {
    applyConfigTakeover,
    detectCodingTools,
    extractCodingShieldErrorMessage,
    installCodingShield,
    isCodingShieldPrivacyBlocked,
    rollbackConfigTakeover,
    scanPlaintextConfigs,
    scanTranscriptAndShellDlp,
    stageConfigTakeover,
    syncAgentsMdGuidance,
    uninstallCodingShield,
    type ApplyTakeoverItem,
    type CodingToolStatusDto,
    type DlpFindingDto,
  } from "../../ipc/r5CodingShieldBridge";
  import {
    clearCodingShieldTransientState,
    codingShieldState,
    markTakeoverApplied,
    markTakeoverRolledBack,
    reconcileApprovedOrphansWithFindings,
    registerStagedFindings,
    type CodingShieldSection,
  } from "../../stores/codingShieldState.svelte";
  import { openNhiRotationByOwnerEntity } from "../../stores/nhiState.svelte";

  interface Props {
    onStageCreated?: () => void;
  }

  let { onStageCreated }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const desktopRuntime = $derived(hasTauriRuntime());

  let loadingTools = $state(false);
  let busyToolId = $state<string | null>(null);
  let confirmToolAction = $state<{ toolId: string; mode: "install" | "uninstall" } | null>(null);

  let extraPathInput = $state("");
  let scanningConfigs = $state(false);
  let selectedFindingIds = $state<string[]>([]);
  let stagingTakeover = $state(false);
  let applyingTakeover = $state(false);
  let rollingBackPath = $state<string | null>(null);
  let confirmRollbackPath = $state<string | null>(null);
  let customRollbackPath = $state("");
  let lastStageSummary = $state<string | null>(null);

  let dlpExtraPathInput = $state("");
  let dlpExtraPaths = $state<string[]>([]);
  let scanningDlp = $state(false);

  let agentsProjectDir = $state("");
  let syncingAgentsMd = $state(false);
  let showAgentsSnippet = $state(false);

  let panelError = $state<string | null>(null);

  const installedTools = $derived(codingShieldState.tools.filter((t) => t.installed));
  const uninstalledTools = $derived(codingShieldState.tools.filter((t) => !t.installed));

  const runtimeProtectedCount = $derived(
    codingShieldState.tools.filter(
      (t) =>
        t.protection_tier === "native_runtime_hook" &&
        t.supports_native_hook &&
        t.runtime_hook_active,
    ).length,
  );

  const totalPlaintextAcrossTools = $derived(
    codingShieldState.tools.reduce((acc, t) => acc + (t.plaintext_secret_count ?? 0), 0),
  );

  const takeoverBadgeCount = $derived(
    codingShieldState.readyToApply.length + codingShieldState.findings.length,
  );

  const dlpBadgeCount = $derived(codingShieldState.dlpReport?.total_findings_count ?? 0);

  /** 合并本次托管改写文件与后端探测到的带备份配置文件路径，确保重启后仍可一键无损回滚。 */
  const rollbackTargets = $derived.by(() => {
    const map = new Map<
      string,
      {
        config_path: string;
        source_label: string;
        replaced_keys_count?: number;
        audit_seq?: number;
        entity_ids: string[];
      }
    >();
    for (const rec of codingShieldState.appliedTakeoverFiles) {
      map.set(rec.config_path, {
        config_path: rec.config_path,
        source_label: zh ? "本次会话已托管" : "Managed in this session",
        replaced_keys_count: rec.replaced_keys_count,
        audit_seq: rec.audit_seq,
        entity_ids: rec.entity_ids,
      });
    }
    for (const tool of codingShieldState.tools) {
      if (!tool.backup_available) continue;
      const candidates = tool.config_paths.length > 0
        ? tool.config_paths
        : tool.config_path
          ? [tool.config_path]
          : [];
      for (const path of candidates) {
        if (!path || map.has(path)) continue;
        map.set(path, {
          config_path: path,
          source_label: zh
            ? `${tool.display_name} · 本地加密备份`
            : `${tool.display_name} · Encrypted backup`,
          entity_ids: [],
        });
      }
    }
    return Array.from(map.values());
  });

  /** 按文件路径分组呈现 DLP 巡检命中项。 */
  const dlpGroups = $derived.by(() => {
    const findings = codingShieldState.dlpReport?.findings ?? [];
    const grouped = new Map<string, DlpFindingDto[]>();
    for (const item of findings) {
      const list = grouped.get(item.file_path) ?? [];
      list.push(item);
      grouped.set(item.file_path, list);
    }
    return Array.from(grouped.entries()).map(([filePath, items]) => ({
      filePath,
      items: [...items].sort((a, b) => a.line_number - b.line_number),
    }));
  });

  $effect(() => {
    if (appState.locked) {
      clearCodingShieldTransientState();
      selectedFindingIds = [];
      confirmToolAction = null;
      confirmRollbackPath = null;
      lastStageSummary = null;
      panelError = null;
      extraPathInput = "";
      dlpExtraPathInput = "";
      agentsProjectDir = "";
      customRollbackPath = "";
      dlpExtraPaths = [];
    }
  });

  function setSection(sec: CodingShieldSection): void {
    codingShieldState.activeSection = sec;
    panelError = null;
  }

  function formatPathForDisplay(path: string): string {
    if (!fullMaskBlocked) return path;
    const parts = path.split(/[\\/]/).filter(Boolean);
    const tail = parts[parts.length - 1] ?? "config";
    return `••••••/${tail}`;
  }

  function formatSeverityLabel(sev: string): string {
    const s = sev.toLowerCase();
    if (s === "critical" || s === "high" || s === "err") {
      return zh ? "高风险" : "High";
    }
    if (s === "medium" || s === "warn") {
      return zh ? "中风险" : "Medium";
    }
    return zh ? "提示" : "Notice";
  }

  function formatSourceKindLabel(kind: string): string {
    const map: Record<string, { zh: string; en: string }> = {
      claude_transcript: { zh: "Claude 对话记录", en: "Claude transcript" },
      cursor_transcript: { zh: "Cursor 对话记录", en: "Cursor transcript" },
      windsurf_transcript: { zh: "Windsurf 对话记录", en: "Windsurf transcript" },
      opencode_transcript: { zh: "OpenCode 对话记录", en: "OpenCode transcript" },
      powershell_history: { zh: "PowerShell 历史", en: "PowerShell history" },
      shell_history: { zh: "终端历史", en: "Shell history" },
      project_file: { zh: "项目文件", en: "Project file" },
    };
    const hit = map[kind];
    if (hit) return zh ? hit.zh : hit.en;
    return zh ? "本地记录" : "Local record";
  }

  function formatSecretKindLabel(kind: string): string {
    const map: Record<string, { zh: string; en: string }> = {
      anthropic_api_key: { zh: "Anthropic 密钥", en: "Anthropic API Key" },
      openai_api_key: { zh: "OpenAI 密钥", en: "OpenAI API Key" },
      gemini_api_key: { zh: "Google Gemini 密钥", en: "Gemini API Key" },
      aws_access_key: { zh: "AWS 访问密钥", en: "AWS Access Key" },
      github_pat: { zh: "GitHub 访问令牌", en: "GitHub Token" },
      gitlab_pat: { zh: "GitLab 访问令牌", en: "GitLab Token" },
      slack_token: { zh: "Slack 令牌", en: "Slack Token" },
      pem_private_key: { zh: "私钥内容", en: "Private Key" },
      high_entropy_secret: { zh: "高熵疑似密钥", en: "High-entropy secret" },
    };
    const hit = map[kind];
    if (hit) return zh ? hit.zh : hit.en;
    return zh ? "敏感凭据" : "Sensitive credential";
  }

  function isNativeHookCapable(tool: CodingToolStatusDto): boolean {
    return tool.protection_tier === "native_runtime_hook" && tool.supports_native_hook;
  }

  function toolBadgeInfo(tool: CodingToolStatusDto): {
    label: string;
    tone: "ok" | "warn" | "err" | "neutral";
  } {
    if (tool.status === "config_error") {
      return {
        label: zh ? "配置异常" : "Config error",
        tone: "err",
      };
    }
    if (tool.status === "plaintext_found" || tool.plaintext_secret_count > 0) {
      return {
        label: zh
          ? `发现 ${tool.plaintext_secret_count || 1} 处明文`
          : `${tool.plaintext_secret_count || 1} plaintext found`,
        tone: "warn",
      };
    }
    if (isNativeHookCapable(tool)) {
      if (tool.runtime_hook_active && tool.status === "protected") {
        return {
          label: zh ? "运行态防护已开启" : "Runtime guard active",
          tone: "ok",
        };
      }
      return {
        label: zh ? "运行态防护未开启" : "Runtime guard off",
        tone: "neutral",
      };
    }
    // 诚实分级：不支持原生运行态钩子的工具绝不展示“运行态拦截已开启”假绿灯
    return {
      label: zh ? "配置托管 + 规范引导" : "Takeover & guidance",
      tone: "neutral",
    };
  }

  function toolTierDescription(tool: CodingToolStatusDto): string {
    if (isNativeHookCapable(tool)) {
      return zh
        ? "支持原生运行态拦截，可在 AI 读取敏感文件前直接阻断；同时支持明文配置托管与敏感巡检。"
        : "Supports native runtime interception before sensitive file reads, plus config takeover and DLP scan.";
    }
    return zh
      ? "该工具不支持原生运行态拦截，不会修改其原生配置；建议通过明文配置托管与 AGENTS.md 规范协同防护。"
      : "No native runtime hook supported; original tool config stays untouched. Protect via config takeover and AGENTS.md rules.";
  }

  async function refreshTools(silent = false): Promise<void> {
    if (loadingTools || appState.locked) return;
    if (fullMaskBlocked) {
      if (!silent) {
        showPrivacyMaskBlockedToast("检测编码工具", "Detect coding tools");
      }
      return;
    }
    loadingTools = true;
    panelError = null;
    try {
      codingShieldState.tools = await detectCodingTools();
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        if (!silent) showPrivacyMaskBlockedToast("检测编码工具", "Detect coding tools");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          zh ? "检测本机编码工具失败" : "Failed to detect coding tools",
          zh,
        );
      }
    } finally {
      loadingTools = false;
    }
  }

  async function executeToolShieldToggle(
    tool: CodingToolStatusDto,
    mode: "install" | "uninstall",
  ): Promise<void> {
    if (busyToolId || appState.locked) return;
    if (!isNativeHookCapable(tool)) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast(
        mode === "install" ? "开启护盾" : "卸载护盾",
        mode === "install" ? "Enable shield" : "Remove shield",
      );
      return;
    }
    busyToolId = tool.tool_id;
    confirmToolAction = null;
    panelError = null;
    try {
      const res =
        mode === "install"
          ? await installCodingShield(tool.tool_id)
          : await uninstallCodingShield(tool.tool_id);
      await refreshTools(true);
      showToast(
        mode === "install"
          ? (zh
              ? `已为 ${tool.display_name} 开启运行态护盾（原配置已加密备份）`
              : `Enabled runtime guard for ${tool.display_name} (encrypted backup saved)`)
          : (zh
              ? `已卸载 ${tool.display_name} 护盾${res.restored_exact_bytes ? "，原配置已无损还原" : ""}`
              : `Removed guard for ${tool.display_name}${res.restored_exact_bytes ? " (original config restored)" : ""}`),
      );
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("护盾变更", "Shield change");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          mode === "install"
            ? (zh ? "开启运行态护盾失败" : "Failed to enable runtime guard")
            : (zh ? "卸载运行态护盾失败" : "Failed to remove runtime guard"),
          zh,
        );
      }
    } finally {
      busyToolId = null;
    }
  }

  function addExtraScanPath(): void {
    const trimmed = extraPathInput.trim();
    if (!trimmed) return;
    if (!codingShieldState.extraScanPaths.includes(trimmed)) {
      codingShieldState.extraScanPaths = [...codingShieldState.extraScanPaths, trimmed];
    }
    extraPathInput = "";
  }

  function removeExtraScanPath(path: string): void {
    codingShieldState.extraScanPaths = codingShieldState.extraScanPaths.filter((p) => p !== path);
  }

  async function runPlaintextConfigScan(): Promise<void> {
    if (scanningConfigs || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("扫描明文配置", "Scan plaintext configs");
      return;
    }
    if (extraPathInput.trim()) {
      addExtraScanPath();
    }
    scanningConfigs = true;
    panelError = null;
    lastStageSummary = null;
    try {
      const list = await scanPlaintextConfigs(codingShieldState.extraScanPaths);
      codingShieldState.findings = list;
      selectedFindingIds = list.map((x) => x.finding_id);
      const promoted = reconcileApprovedOrphansWithFindings(list);
      if (promoted > 0) {
        showToast(
          zh
            ? `已自动关联 ${promoted} 项已批准入库的凭据，可直接应用无明文改写`
            : `Matched ${promoted} previously approved credential(s) ready to rewrite`,
        );
      } else if (list.length === 0) {
        showToast(
          zh
            ? "未发现散落的明文密钥配置，当前状态良好"
            : "No plaintext secrets found in scanned configs",
        );
      } else {
        showToast(
          zh
            ? `扫描发现 ${list.length} 处明文配置项（已脱敏展示）`
            : `Found ${list.length} plaintext config item(s) (masked)`,
        );
      }
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("扫描明文配置", "Scan plaintext configs");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          zh ? "扫描明文配置失败" : "Failed to scan plaintext configs",
          zh,
        );
      }
    } finally {
      scanningConfigs = false;
    }
  }

  function toggleFindingSelection(id: string): void {
    if (selectedFindingIds.includes(id)) {
      selectedFindingIds = selectedFindingIds.filter((x) => x !== id);
    } else {
      selectedFindingIds = [...selectedFindingIds, id];
    }
  }

  function toggleSelectAllFindings(): void {
    if (selectedFindingIds.length === codingShieldState.findings.length) {
      selectedFindingIds = [];
    } else {
      selectedFindingIds = codingShieldState.findings.map((x) => x.finding_id);
    }
  }

  async function handleStageSelectedTakeover(): Promise<void> {
    if (stagingTakeover || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("送入待审变更", "Stage config takeover");
      return;
    }
    if (selectedFindingIds.length === 0) {
      showToast(zh ? "请先勾选至少一项明文配置" : "Select at least one finding first");
      return;
    }
    stagingTakeover = true;
    panelError = null;
    try {
      const chosen = codingShieldState.findings.filter((f) =>
        selectedFindingIds.includes(f.finding_id),
      );
      const res = await stageConfigTakeover({
        finding_ids: selectedFindingIds,
        extra_paths: codingShieldState.extraScanPaths,
      });
      registerStagedFindings(chosen);
      onStageCreated?.();

      if (res.staged_count > 0) {
        lastStageSummary = zh
          ? `已送入右侧待审变更（${res.staged_count} 项）。请在右侧审阅并批准入库，随后即可一键改写为无明文内存注入。`
          : `Sent ${res.staged_count} item(s) to Pending Changes on the right. Approve them to apply zero-plaintext injection.`;
        showToast(
          zh
            ? `已送入待审变更：${res.staged_count} 项`
            : `Sent ${res.staged_count} item(s) to pending review`,
        );
      } else if (res.already_staged || res.skipped_tombstoned_ids.length > 0) {
        lastStageSummary = zh
          ? "所选条目此前已在待审记录中或已被忽略，请检查右侧待审列表。"
          : "Selected items are already staged or previously dismissed. Check Pending Changes.";
        showToast(zh ? "所选条目已存在待审或跳过记录" : "Items already staged or skipped");
      }
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("送入待审变更", "Stage config takeover");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          zh ? "提交托管待审失败" : "Failed to stage config takeover",
          zh,
        );
      }
    } finally {
      stagingTakeover = false;
    }
  }

  async function handleApplyApprovedTakeover(): Promise<void> {
    if (applyingTakeover || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("应用托管改写", "Apply config takeover");
      return;
    }
    const pending = codingShieldState.readyToApply;
    if (pending.length === 0) return;

    applyingTakeover = true;
    panelError = null;
    try {
      const payload: ApplyTakeoverItem[] = pending.map((it) => ({
        config_path: it.config_path,
        json_pointer: it.json_pointer,
        key_name: it.key_name,
        entity_id: it.entity_id,
        server_name: it.server_name ?? null,
      }));
      const res = await applyConfigTakeover(payload);
      markTakeoverApplied(payload, res);
      await Promise.allSettled([
        refreshTools(true),
        scanPlaintextConfigs(codingShieldState.extraScanPaths).then((list) => {
          codingShieldState.findings = list;
          selectedFindingIds = list.map((x) => x.finding_id);
        }),
      ]);
      showToast(
        zh
          ? `已无明文改写 ${res.updated_files.length} 个配置文件（替换 ${res.replaced_keys_count} 处密钥），原文件已加密存入本地冷块备份`
          : `Rewrote ${res.updated_files.length} file(s) (${res.replaced_keys_count} key(s)) with encrypted local backup`,
      );
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("应用托管改写", "Apply config takeover");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          zh ? "改写外部配置文件失败" : "Failed to rewrite config files",
          zh,
        );
      }
    } finally {
      applyingTakeover = false;
    }
  }

  async function handleRollbackPath(configPath: string): Promise<void> {
    const target = configPath.trim();
    if (!target || rollingBackPath || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("无损回滚配置", "Rollback config");
      return;
    }
    rollingBackPath = target;
    confirmRollbackPath = null;
    panelError = null;
    try {
      const res = await rollbackConfigTakeover(target);
      markTakeoverRolledBack(target);
      customRollbackPath = "";
      await Promise.allSettled([
        refreshTools(true),
        scanPlaintextConfigs(codingShieldState.extraScanPaths).then((list) => {
          codingShieldState.findings = list;
          selectedFindingIds = list.map((x) => x.finding_id);
        }),
      ]);
      showToast(
        zh
          ? `已无损还原原配置（${res.restored_exact_bytes ? "字节级一致" : "已恢复"}）`
          : `Restored original config (${res.restored_exact_bytes ? "exact match" : "restored"})`,
      );
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("无损回滚配置", "Rollback config");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          zh ? "回滚配置文件失败，请确认存在加密备份" : "Failed to rollback config file",
          zh,
        );
      }
    } finally {
      rollingBackPath = null;
    }
  }

  function addDlpExtraPath(): void {
    const trimmed = dlpExtraPathInput.trim();
    if (!trimmed) return;
    if (!dlpExtraPaths.includes(trimmed)) {
      dlpExtraPaths = [...dlpExtraPaths, trimmed];
    }
    dlpExtraPathInput = "";
  }

  function removeDlpExtraPath(path: string): void {
    dlpExtraPaths = dlpExtraPaths.filter((p) => p !== path);
  }

  async function runDlpScan(): Promise<void> {
    if (scanningDlp || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("执行敏感巡检", "Run DLP scan");
      return;
    }
    if (dlpExtraPathInput.trim()) {
      addDlpExtraPath();
    }
    scanningDlp = true;
    panelError = null;
    try {
      const report = await scanTranscriptAndShellDlp(dlpExtraPaths);
      codingShieldState.dlpReport = report;
      if (report.total_findings_count === 0) {
        showToast(
          zh
            ? `已巡检 ${report.scanned_files_count} 个文件，未发现疑似明文泄露`
            : `Scanned ${report.scanned_files_count} files with zero leaks found`,
        );
      } else {
        showToast(
          zh
            ? `巡检命中 ${report.total_findings_count} 处疑似泄露（全脱敏零落盘）`
            : `Found ${report.total_findings_count} potential exposure(s) (redacted)`,
        );
      }
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("执行敏感巡检", "Run DLP scan");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          zh ? "执行敏感信息巡检失败" : "Failed to run DLP scan",
          zh,
        );
      }
    } finally {
      scanningDlp = false;
    }
  }

  async function handleSyncAgentsMd(writeToDisk: boolean): Promise<void> {
    if (syncingAgentsMd || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("同步协作规范", "Sync AGENTS.md");
      return;
    }
    syncingAgentsMd = true;
    panelError = null;
    try {
      const res = await syncAgentsMdGuidance({
        project_dir: agentsProjectDir.trim() || null,
        write_to_disk: writeToDisk,
      });
      codingShieldState.agentsSyncResult = res;
      if (!writeToDisk) {
        showAgentsSnippet = true;
      }
      showToast(
        writeToDisk
          ? (zh
              ? `已将零明文安全规范写入 AGENTS.md（关联 ${res.managed_bindings_count} 项凭据）`
              : `Synced zero-plaintext AGENTS.md (${res.managed_bindings_count} bindings)`)
          : (zh ? "已生成零明文 AGENTS.md 预览" : "Generated zero-plaintext AGENTS.md preview"),
      );
    } catch (err) {
      if (isCodingShieldPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("同步协作规范", "Sync AGENTS.md");
      } else {
        panelError = extractCodingShieldErrorMessage(
          err,
          zh ? "同步 AGENTS.md 协作规范失败" : "Failed to sync AGENTS.md",
          zh,
        );
      }
    } finally {
      syncingAgentsMd = false;
    }
  }

  function jumpToTakeoverWithTool(tool: CodingToolStatusDto): void {
    const pathToAdd = tool.config_path ?? tool.config_paths[0];
    if (pathToAdd && !codingShieldState.extraScanPaths.includes(pathToAdd)) {
      codingShieldState.extraScanPaths = [...codingShieldState.extraScanPaths, pathToAdd];
    }
    setSection("takeover");
    void runPlaintextConfigScan();
  }

  function jumpToVaultEntity(entityId: string): void {
    openTarget({ view: "vault", entityId });
  }

  function parentDirectoryOf(filePath: string): string {
    const idx = Math.max(filePath.lastIndexOf("/"), filePath.lastIndexOf("\\"));
    return idx > 0 ? filePath.slice(0, idx) : filePath;
  }

  const hasUnsavedCodingDraft = $derived(
    !appState.locked &&
      (Boolean(extraPathInput.trim()) ||
        Boolean(dlpExtraPathInput.trim()) ||
        Boolean(agentsProjectDir.trim()) ||
        Boolean(customRollbackPath.trim()) ||
        codingShieldState.readyToApply.length > 0 ||
        confirmToolAction !== null ||
        confirmRollbackPath !== null),
  );

  onMount(() => {
    if (!appState.locked && !fullMaskBlocked && codingShieldState.tools.length === 0) {
      void refreshTools(true);
    }
    return registerDirtyGuard(
      "coding-shield-panel",
      zh ? "AI 编码护盾" : "AI Coding Shield",
      () => hasUnsavedCodingDraft,
    );
  });
</script>

<div class="cs-panel" data-coding-shield="true">
  <div class="cs-head">
    <div class="cs-head-title">
      <span class="cs-title f-mono">{zh ? "AI 编码护盾" : "AI Coding Shield"}</span>
      <span class="cs-sub">
        {zh ? "零明文开发 · 诚实分级 · 加密冷块可回滚" : "Zero-plaintext · Honest tiers · Reversible"}
      </span>
    </div>
    <div class="cs-head-acts">
      <button
        type="button"
        class="btn btn-xs"
        disabled={loadingTools || appState.locked || fullMaskBlocked}
        onclick={() => { void refreshTools(false); }}
      >
        {loadingTools ? (zh ? "检测中" : "Scanning") : (zh ? "重新检测" : "Refresh")}
      </button>
    </div>
  </div>

  <!-- 实时概览状态栏 -->
  <div class="cs-summary f-mono">
    <span>{zh ? `已检测工具 ${installedTools.length}` : `Detected ${installedTools.length}`}</span>
    <span>·</span>
    <span>{zh ? `运行态护盾 ${runtimeProtectedCount}` : `Guards ${runtimeProtectedCount}`}</span>
    <span>·</span>
    <span class:warn-txt={totalPlaintextAcrossTools > 0}>
      {zh ? `待托管明文 ${totalPlaintextAcrossTools}` : `Plaintext ${totalPlaintextAcrossTools}`}
    </span>
    {#if codingShieldState.readyToApply.length > 0}
      <span>·</span>
      <span class="gold-txt">
        {zh ? `待改写 ${codingShieldState.readyToApply.length}` : `Ready ${codingShieldState.readyToApply.length}`}
      </span>
    {/if}
  </div>

  {#if !desktopRuntime}
    <div class="cs-notice">
      {zh
        ? "当前为纯浏览器预览态，未连接本地文件与保护引擎；请在桌面端运行完整检测、托管改写与敏感巡检。"
        : "Browser preview mode cannot access local tool configs. Use the desktop app for live detection, takeover, and DLP scans."}
    </div>
  {/if}

  {#if fullMaskBlocked}
    <div class="cs-mask-bar" role="alert">
      <span>
        {zh
          ? "隐私防窥模式已开启：已暂停编码工具检测、配置改写与敏感巡检，所有脱敏片段已隐藏。"
          : "Privacy mask is active: detection, config rewrites, and DLP scans are paused."}
      </span>
      <button
        type="button"
        class="btn btn-xs"
        onclick={() => setMaskingMode("head_tail")}
      >
        {zh ? "解除防窥" : "Unmask"}
      </button>
    </div>
  {/if}

  {#if panelError}
    <div class="cs-err" role="alert">
      <span>{panelError}</span>
      <button type="button" class="btn btn-xs" onclick={() => { panelError = null; }}>
        {zh ? "关闭" : "Dismiss"}
      </button>
    </div>
  {/if}

  <!-- 3 步闭环内部切换 -->
  <div class="cs-subtabs" role="tablist" aria-label={zh ? "编码护盾分区" : "Coding shield sections"}>
    <button
      type="button"
      role="tab"
      class="cs-subtab"
      class:on={codingShieldState.activeSection === "tools"}
      aria-selected={codingShieldState.activeSection === "tools"}
      onclick={() => setSection("tools")}
    >
      {zh ? "1. 工具护盾" : "1. Tool Guards"}
    </button>
    <button
      type="button"
      role="tab"
      class="cs-subtab"
      class:on={codingShieldState.activeSection === "takeover"}
      aria-selected={codingShieldState.activeSection === "takeover"}
      onclick={() => setSection("takeover")}
    >
      {zh ? "2. 明文托管与回滚" : "2. Takeover & Rollback"}
      {#if takeoverBadgeCount > 0}
        <span class="cs-badge f-mono">{takeoverBadgeCount}</span>
      {/if}
    </button>
    <button
      type="button"
      role="tab"
      class="cs-subtab"
      class:on={codingShieldState.activeSection === "dlp"}
      aria-selected={codingShieldState.activeSection === "dlp"}
      onclick={() => setSection("dlp")}
    >
      {zh ? "3. 敏感巡检" : "3. DLP Scan"}
      {#if dlpBadgeCount > 0}
        <span class="cs-badge warn f-mono">{dlpBadgeCount}</span>
      {/if}
    </button>
  </div>

  <!-- 场景 A：工具发现与诚实防护分级 -->
  {#if codingShieldState.activeSection === "tools"}
    <div class="cs-body">
      {#if loadingTools && codingShieldState.tools.length === 0}
        <div class="cs-empty f-mono">{zh ? "正在检测本机 AI 编码工具..." : "Detecting local AI coding tools..."}</div>
      {:else if installedTools.length === 0}
        <div class="cs-empty">
          {zh
            ? "未在本机默认目录检测到已安装的 AI 编码工具。你仍可在「明文托管与回滚」中添加任意项目目录进行扫描。"
            : "No local AI coding tools detected in default paths. You can still scan any project directory in Takeover & Rollback."}
        </div>
      {:else}
        <div class="cs-list">
          {#each installedTools as tool (tool.tool_id)}
            {@const nativeCapable = isNativeHookCapable(tool)}
            {@const badge = toolBadgeInfo(tool)}
            <article class="cs-card" data-coding-tool={tool.tool_id} data-protection-tier={tool.protection_tier}>
              <div class="cs-card-head">
                <div class="cs-card-title-row">
                  <span class="cs-tool-name">{tool.display_name}</span>
                  <span
                    class="cs-tier-tag"
                    class:native={nativeCapable}
                  >
                    {nativeCapable
                      ? (zh ? "原生运行态防护" : "Native Runtime Guard")
                      : (zh ? "配置托管 + 规范引导" : "Takeover & Guidance")}
                  </span>
                </div>
                <span class="cs-status-pill" data-tone={badge.tone}>{badge.label}</span>
              </div>

              <p class="cs-card-desc">{toolTierDescription(tool)}</p>

              {#if tool.status === "config_error"}
                <div class="cs-inline-warn" role="status">
                  {zh
                    ? "检测到该工具配置文件格式或读取异常，建议先核查原文件完整性后再启用防护或托管。"
                    : "This tool's config file could not be read cleanly. Check the file before enabling guards or takeover."}
                </div>
              {/if}

              {#if tool.config_path || tool.hook_config_path}
                <div class="cs-meta-line f-mono">
                  {zh ? "配置位置：" : "Config: "}
                  {formatPathForDisplay(tool.config_path ?? tool.hook_config_path)}
                </div>
              {/if}

              {#if tool.plaintext_secret_count > 0 && tool.plaintext_summaries.length > 0}
                <div class="cs-mini-list">
                  {#each tool.plaintext_summaries.slice(0, 3) as item (item.item_id)}
                    <div class="cs-mini-row f-mono">
                      <span class="cs-mini-key">{item.key_name}</span>
                      <span class="cs-mini-val">{fullMaskBlocked ? "••••••••" : item.masked_preview}</span>
                    </div>
                  {/each}
                </div>
              {/if}

              <div class="cs-card-acts">
                {#if nativeCapable}
                  {#if confirmToolAction?.toolId === tool.tool_id}
                    <span class="cs-confirm-tip">
                      {confirmToolAction.mode === "install"
                        ? (zh ? "将加密备份原配置并开启护盾？" : "Backup original config & enable guard?")
                        : (zh ? "确认卸载护盾并还原原配置？" : "Remove guard & restore original config?")}
                    </span>
                    <button
                      type="button"
                      class="btn btn-xs btn-gold"
                      disabled={busyToolId === tool.tool_id || fullMaskBlocked}
                      onclick={() => { void executeToolShieldToggle(tool, confirmToolAction!.mode); }}
                    >
                      {zh ? "确认" : "Confirm"}
                    </button>
                    <button
                      type="button"
                      class="btn btn-xs"
                      onclick={() => { confirmToolAction = null; }}
                    >
                      {zh ? "取消" : "Cancel"}
                    </button>
                  {:else}
                    <button
                      type="button"
                      class="btn btn-xs"
                      class:btn-gold={!tool.runtime_hook_active}
                      disabled={busyToolId === tool.tool_id || appState.locked || fullMaskBlocked}
                      onclick={() => {
                        confirmToolAction = {
                          toolId: tool.tool_id,
                          mode: tool.runtime_hook_active ? "uninstall" : "install",
                        };
                      }}
                    >
                      {busyToolId === tool.tool_id
                        ? (zh ? "处理中" : "Working")
                        : tool.runtime_hook_active
                          ? (zh ? "卸载护盾" : "Remove Guard")
                          : (zh ? "开启护盾" : "Enable Guard")}
                    </button>
                  {/if}
                {:else}
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={syncingAgentsMd || appState.locked || fullMaskBlocked}
                    onclick={() => { void handleSyncAgentsMd(true); }}
                  >
                    {zh ? "同步 AGENTS.md" : "Sync AGENTS.md"}
                  </button>
                {/if}

                {#if tool.plaintext_secret_count > 0}
                  <button
                    type="button"
                    class="btn btn-xs btn-gold"
                    disabled={appState.locked || fullMaskBlocked}
                    onclick={() => jumpToTakeoverWithTool(tool)}
                  >
                    {zh ? "去托管明文" : "Takeover Secrets"}
                  </button>
                {/if}

                {#if tool.backup_available}
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={appState.locked || fullMaskBlocked}
                    onclick={() => setSection("takeover")}
                  >
                    {zh ? "查看加密备份" : "Encrypted Backup"}
                  </button>
                {/if}
              </div>
            </article>
          {/each}
        </div>
      {/if}

      {#if uninstalledTools.length > 0}
        <details class="cs-details">
          <summary class="cs-details-sum f-mono">
            {zh
              ? `未检测到安装的工具（${uninstalledTools.length} 个）`
              : `Not detected on this device (${uninstalledTools.length})`}
          </summary>
          <div class="cs-uninstalled-grid">
            {#each uninstalledTools as tool (tool.tool_id)}
              <div class="cs-uninstalled-item">
                <span class="cs-tool-name">{tool.display_name}</span>
                <span class="cs-tier-tag" class:native={isNativeHookCapable(tool)}>
                  {isNativeHookCapable(tool)
                    ? (zh ? "原生运行态防护" : "Native Guard")
                    : (zh ? "配置托管 + 规范引导" : "Takeover & Rules")}
                </span>
              </div>
            {/each}
          </div>
        </details>
      {/if}

      <!-- AGENTS.md 安全协作规范同步卡片 -->
      <section class="cs-box" aria-label={zh ? "AGENTS.md 安全协作规范" : "AGENTS.md safety rules"}>
        <div class="cs-box-head">
          <span class="cs-box-title">{zh ? "AGENTS.md 安全协作规范" : "AGENTS.md Safety Rules"}</span>
          <span class="cs-pill-ok f-mono">{zh ? "零明文引用" : "Zero Plaintext"}</span>
        </div>
        <p class="cs-card-desc">
          {zh
            ? "为不支持原生运行态拦截的编码工具写入只读协作边界：仅引用金库安全标识，禁止读取 .env 或私钥文件。"
            : "Write zero-plaintext guardrails for tools without native hooks: reference vault pointers only and prohibit reading .env or private keys."}
        </p>
        <div class="cs-input-row">
          <input
            type="text"
            class="cs-input f-mono"
            bind:value={agentsProjectDir}
            disabled={syncingAgentsMd || appState.locked || fullMaskBlocked}
            placeholder={zh ? "目标项目目录（留空则写入默认目录）" : "Target project folder (optional)"}
          />
          <button
            type="button"
            class="btn btn-xs"
            disabled={syncingAgentsMd || appState.locked || fullMaskBlocked}
            onclick={() => { void handleSyncAgentsMd(false); }}
          >
            {zh ? "预览" : "Preview"}
          </button>
          <button
            type="button"
            class="btn btn-xs btn-gold"
            disabled={syncingAgentsMd || appState.locked || fullMaskBlocked}
            onclick={() => { void handleSyncAgentsMd(true); }}
          >
            {syncingAgentsMd ? (zh ? "同步中" : "Syncing") : (zh ? "一键同步" : "Sync Now")}
          </button>
        </div>

        {#if codingShieldState.agentsSyncResult}
          {@const syncRes = codingShieldState.agentsSyncResult}
          <div class="cs-sync-res">
            <div class="cs-sync-meta f-mono">
              <span>{syncRes.written ? (zh ? "已写入" : "Written") : (zh ? "仅预览" : "Preview")}</span>
              <span>·</span>
              <span>{formatPathForDisplay(syncRes.target_path)}</span>
              <span>·</span>
              <span>
                {zh ? `关联托管凭据 ${syncRes.managed_bindings_count} 项` : `${syncRes.managed_bindings_count} bound`}
              </span>
              <button
                type="button"
                class="btn btn-xs"
                onclick={() => { showAgentsSnippet = !showAgentsSnippet; }}
              >
                {showAgentsSnippet ? (zh ? "收起正文" : "Hide") : (zh ? "查看正文" : "View")}
              </button>
            </div>
            {#if showAgentsSnippet}
              <pre class="cs-pre f-mono">{fullMaskBlocked ? "••••••••" : syncRes.snippet}</pre>
            {/if}
          </div>
        {/if}
      </section>
    </div>

  <!-- 场景 B：明文配置扫描 -> 暂存 Diff 审阅 -> 零明文托管与一键无损回滚 -->
  {:else if codingShieldState.activeSection === "takeover"}
    <div class="cs-body">
      <!-- 已批准待改写横幅（与右侧待审变更审批直接咬合） -->
      {#if codingShieldState.readyToApply.length > 0}
        <section class="cs-box cs-box-gold" data-takeover-ready="true">
          <div class="cs-box-head">
            <span class="cs-box-title">
              {zh
                ? `已批准入库，待应用零明文改写（${codingShieldState.readyToApply.length} 项）`
                : `Approved in Vault — Ready to Rewrite (${codingShieldState.readyToApply.length})`}
            </span>
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={applyingTakeover || appState.locked || fullMaskBlocked}
              onclick={() => { void handleApplyApprovedTakeover(); }}
            >
              {applyingTakeover
                ? (zh ? "改写中" : "Applying")
                : (zh ? "确认改写为无明文配置" : "Apply Zero-Plaintext Rewrite")}
            </button>
          </div>
          <p class="cs-card-desc">
            {zh
              ? "配置将改写为基于 anchor-mcp-bridge --inject-env 的内存按需注入方式，明文将从磁盘移除；原文件会先加密存入本地冷块备份，随时可一键无损回滚。"
              : "Configs will switch to anchor-mcp-bridge --inject-env memory injection with plaintext removed. Original files are encrypted into local cold backup for one-click rollback."}
          </p>
          <div class="cs-mini-list">
            {#each codingShieldState.readyToApply as item (`${item.config_path}|${item.json_pointer}|${item.key_name}`)}
              <div class="cs-ready-row">
                <div class="cs-ready-meta">
                  <span class="cs-mini-key f-mono">{item.key_name}</span>
                  <span class="cs-meta-line f-mono">
                    {formatPathForDisplay(item.config_path)}
                    {item.server_name ? ` · ${item.server_name}` : ""}
                  </span>
                </div>
                <button
                  type="button"
                  class="btn btn-xs"
                  onclick={() => jumpToVaultEntity(item.entity_id)}
                >
                  {zh ? "查看金库" : "View in Vault"}
                </button>
              </div>
            {/each}
          </div>
        </section>
      {/if}

      {#if codingShieldState.approvedOrphans.length > 0}
        <section class="cs-box">
          <div class="cs-box-head">
            <span class="cs-box-title">
              {zh
                ? `已入库待匹配改写（${codingShieldState.approvedOrphans.length} 项）`
                : `Approved in Vault — Scan to Match (${codingShieldState.approvedOrphans.length})`}
            </span>
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={scanningConfigs || appState.locked || fullMaskBlocked}
              onclick={() => { void runPlaintextConfigScan(); }}
            >
              {zh ? "扫描并匹配" : "Scan & Match"}
            </button>
          </div>
          <div class="cs-mini-list">
            {#each codingShieldState.approvedOrphans as orp (orp.entity_id)}
              <div class="cs-ready-row">
                <span class="cs-meta-strong">{orp.display_name}</span>
                <button
                  type="button"
                  class="btn btn-xs"
                  onclick={() => jumpToVaultEntity(orp.entity_id)}
                >
                  {zh ? "查看金库" : "View in Vault"}
                </button>
              </div>
            {/each}
          </div>
        </section>
      {/if}

      <!-- Step 1：扫描项目或本机工具明文配置 -->
      <section class="cs-box">
        <div class="cs-box-head">
          <span class="cs-box-title">{zh ? "步骤 1 · 扫描散落明文配置" : "Step 1 · Scan Plaintext Configs"}</span>
          <button
            type="button"
            class="btn btn-xs btn-gold"
            disabled={scanningConfigs || appState.locked || fullMaskBlocked}
            onclick={() => { void runPlaintextConfigScan(); }}
          >
            {scanningConfigs ? (zh ? "扫描中" : "Scanning") : (zh ? "一键扫描" : "Scan Now")}
          </button>
        </div>

        <div class="cs-input-row">
          <input
            type="text"
            class="cs-input f-mono"
            bind:value={extraPathInput}
            disabled={scanningConfigs || appState.locked || fullMaskBlocked}
            placeholder={zh ? "可选：补充项目目录或配置文件路径，回车添加" : "Optional: add project folder or config file path"}
            onkeydown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addExtraScanPath();
              }
            }}
          />
          <button
            type="button"
            class="btn btn-xs"
            disabled={!extraPathInput.trim() || fullMaskBlocked}
            onclick={addExtraScanPath}
          >
            {zh ? "添加路径" : "Add Path"}
          </button>
        </div>

        {#if codingShieldState.extraScanPaths.length > 0}
          <div class="cs-chips">
            {#each codingShieldState.extraScanPaths as p (p)}
              <span class="cs-chip f-mono">
                <span>{formatPathForDisplay(p)}</span>
                <button
                  type="button"
                  class="cs-chip-x"
                  aria-label={zh ? "移除路径" : "Remove path"}
                  onclick={() => removeExtraScanPath(p)}
                >×</button>
              </span>
            {/each}
          </div>
        {/if}

        {#if lastStageSummary}
          <div class="cs-stage-hint" role="status">{lastStageSummary}</div>
        {/if}

        {#if codingShieldState.findings.length === 0}
          <div class="cs-empty">
            {zh
              ? "点击「一键扫描」自动检测本机 AI 编码工具与指定目录中的散落明文密钥（仅脱敏预览，不平铺明文）。"
              : "Click Scan Now to detect plaintext secrets across local tool configs and added folders (always redacted)."}
          </div>
        {:else}
          <div class="cs-bar-between">
            <label class="cs-check-all">
              <input
                type="checkbox"
                checked={selectedFindingIds.length === codingShieldState.findings.length}
                onchange={toggleSelectAllFindings}
              />
              <span>
                {zh
                  ? `已选 ${selectedFindingIds.length} / ${codingShieldState.findings.length} 项`
                  : `Selected ${selectedFindingIds.length} / ${codingShieldState.findings.length}`}
              </span>
            </label>
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={stagingTakeover || selectedFindingIds.length === 0 || appState.locked || fullMaskBlocked}
              onclick={() => { void handleStageSelectedTakeover(); }}
            >
              {stagingTakeover
                ? (zh ? "提交中" : "Staging")
                : (zh ? "托管并送入待审" : "Stage for Review")}
            </button>
          </div>

          <div class="cs-list">
            {#each codingShieldState.findings as f (f.finding_id)}
              <label class="cs-finding-card" data-finding-id={f.finding_id}>
                <input
                  type="checkbox"
                  checked={selectedFindingIds.includes(f.finding_id)}
                  onchange={() => toggleFindingSelection(f.finding_id)}
                />
                <div class="cs-finding-body">
                  <div class="cs-card-head">
                    <span class="cs-tool-name">{f.tool_name}{f.server_name ? ` · ${f.server_name}` : ""}</span>
                    <span class="cs-mini-val f-mono">{fullMaskBlocked ? "••••••••" : f.masked_preview}</span>
                  </div>
                  <div class="cs-meta-line f-mono">
                    {f.key_name} · {f.issuer_hint} · #{f.short_fingerprint.slice(0, 8)}
                  </div>
                  <div class="cs-meta-line f-mono">
                    {formatPathForDisplay(f.config_path)}
                  </div>
                </div>
              </label>
            {/each}
          </div>

          <div class="cs-rewrite-note">
            {zh
              ? "步骤 2 说明：送入待审后请在右侧审阅并批准；批准落库后再执行改写，系统将以 anchor-mcp-bridge --inject-env 在运行时内存注入凭据，磁盘零明文残留。"
              : "Step 2: Approve the staged proposal on the right, then rewrite configs to anchor-mcp-bridge --inject-env memory injection with zero plaintext on disk."}
          </div>
        {/if}
      </section>

      <!-- Step 3：已托管配置与一键无损回滚 -->
      <section class="cs-box" data-takeover-rollback="true">
        <div class="cs-box-head">
          <span class="cs-box-title">{zh ? "步骤 3 · 加密冷块备份与一键无损回滚" : "Step 3 · Encrypted Backup & Rollback"}</span>
        </div>
        <p class="cs-card-desc">
          {zh
            ? "所有被托管改写的原配置文件均已加密存入本地冷块备份，未以明文落盘；需要还原时可随时按原字节无损回滚。"
            : "Original config files are encrypted in local cold backup (never stored in plaintext) and can be restored byte-for-byte anytime."}
        </p>

        {#if rollbackTargets.length === 0}
          <div class="cs-empty">
            {zh ? "当前暂无待回滚的托管配置备份。" : "No managed config backups available for rollback yet."}
          </div>
        {:else}
          <div class="cs-list">
            {#each rollbackTargets as item (item.config_path)}
              <div class="cs-rollback-row">
                <div class="cs-ready-meta">
                  <span class="cs-meta-strong f-mono">{formatPathForDisplay(item.config_path)}</span>
                  <span class="cs-meta-line">
                    {item.source_label}
                    {#if item.replaced_keys_count}
                      · {zh ? `已替换 ${item.replaced_keys_count} 处密钥` : `${item.replaced_keys_count} key(s) replaced`}
                    {/if}
                  </span>
                </div>
                <div class="cs-card-acts">
                  {#if item.entity_ids.length > 0}
                    <button
                      type="button"
                      class="btn btn-xs"
                      onclick={() => jumpToVaultEntity(item.entity_ids[0])}
                    >
                      {zh ? "金库凭据" : "Vault Item"}
                    </button>
                  {/if}
                  {#if confirmRollbackPath === item.config_path}
                    <button
                      type="button"
                      class="btn btn-xs btn-gold"
                      disabled={rollingBackPath === item.config_path || fullMaskBlocked}
                      onclick={() => { void handleRollbackPath(item.config_path); }}
                    >
                      {zh ? "确认还原" : "Confirm"}
                    </button>
                    <button
                      type="button"
                      class="btn btn-xs"
                      onclick={() => { confirmRollbackPath = null; }}
                    >
                      {zh ? "取消" : "Cancel"}
                    </button>
                  {:else}
                    <button
                      type="button"
                      class="btn btn-xs"
                      disabled={rollingBackPath === item.config_path || appState.locked || fullMaskBlocked}
                      onclick={() => { confirmRollbackPath = item.config_path; }}
                    >
                      {rollingBackPath === item.config_path
                        ? (zh ? "还原中" : "Restoring")
                        : (zh ? "一键无损回滚" : "One-Click Rollback")}
                    </button>
                  {/if}
                </div>
              </div>
            {/each}
          </div>
        {/if}

        <details class="cs-details">
          <summary class="cs-details-sum f-mono">
            {zh ? "按指定配置文件路径回滚" : "Rollback by specific config path"}
          </summary>
          <div class="cs-input-row" style="margin-top: 6px;">
            <input
              type="text"
              class="cs-input f-mono"
              bind:value={customRollbackPath}
              disabled={Boolean(rollingBackPath) || appState.locked || fullMaskBlocked}
              placeholder={zh ? "输入已托管配置文件的完整路径" : "Full path of a managed config file"}
            />
            <button
              type="button"
              class="btn btn-xs"
              disabled={!customRollbackPath.trim() || Boolean(rollingBackPath) || appState.locked || fullMaskBlocked}
              onclick={() => { void handleRollbackPath(customRollbackPath); }}
            >
              {zh ? "执行回滚" : "Rollback"}
            </button>
          </div>
        </details>
      </section>
    </div>

  <!-- 场景 C：零落盘 DLP 敏感信息巡检 -->
  {:else}
    <div class="cs-body">
      <section class="cs-box">
        <div class="cs-box-head">
          <span class="cs-box-title">{zh ? "零落盘敏感信息巡检" : "Zero-Disk DLP Secret Scan"}</span>
          <button
            type="button"
            class="btn btn-xs btn-gold"
            disabled={scanningDlp || appState.locked || fullMaskBlocked}
            onclick={() => { void runDlpScan(); }}
          >
            {scanningDlp ? (zh ? "巡检中" : "Scanning") : (zh ? "开始巡检" : "Run DLP Scan")}
          </button>
        </div>
        <p class="cs-card-desc">
          {zh
            ? "仅在内存中定位硬编码或误留存的密钥线索，只返回路径、行号、风险类型与脱敏指纹，绝不落盘或展示完整明文。"
            : "Locates hardcoded or leaked credentials in memory only. Reports paths, line numbers, risk types, and redacted fingerprints—never raw secrets."}
        </p>

        <div class="cs-input-row">
          <input
            type="text"
            class="cs-input f-mono"
            bind:value={dlpExtraPathInput}
            disabled={scanningDlp || appState.locked || fullMaskBlocked}
            placeholder={zh ? "可选：添加要巡检的项目目录路径（默认巡检 AI 记录与终端历史）" : "Optional: add project folder (defaults to AI logs & shell history)"}
            onkeydown={(e) => {
              if (e.key === "Enter") {
                e.preventDefault();
                addDlpExtraPath();
              }
            }}
          />
          <button
            type="button"
            class="btn btn-xs"
            disabled={!dlpExtraPathInput.trim() || fullMaskBlocked}
            onclick={addDlpExtraPath}
          >
            {zh ? "添加目录" : "Add Folder"}
          </button>
        </div>

        {#if dlpExtraPaths.length > 0}
          <div class="cs-chips">
            {#each dlpExtraPaths as p (p)}
              <span class="cs-chip f-mono">
                <span>{formatPathForDisplay(p)}</span>
                <button
                  type="button"
                  class="cs-chip-x"
                  aria-label={zh ? "移除目录" : "Remove folder"}
                  onclick={() => removeDlpExtraPath(p)}
                >×</button>
              </span>
            {/each}
          </div>
        {/if}

        {#if codingShieldState.dlpReport}
          {@const rep = codingShieldState.dlpReport}
          <div class="cs-summary f-mono">
            <span>{zh ? `已扫描 ${rep.scanned_files_count} 个文件` : `${rep.scanned_files_count} files`}</span>
            <span>·</span>
            <span class:warn-txt={rep.total_findings_count > 0}>
              {zh ? `命中 ${rep.total_findings_count} 处` : `${rep.total_findings_count} findings`}
            </span>
            <span>·</span>
            <span>{zh ? `建议轮换 ${rep.managed_match_count}` : `Rotate ${rep.managed_match_count}`}</span>
            <span>·</span>
            <span>{zh ? `孤立风险 ${rep.orphan_leak_count}` : `Orphan ${rep.orphan_leak_count}`}</span>
            <span>·</span>
            <span>{rep.elapsed_ms}ms</span>
          </div>

          {#if dlpGroups.length === 0}
            <div class="cs-empty-ok">
              {zh
                ? "本次巡检未发现硬编码密钥或对话明文泄露风险。"
                : "No hardcoded credentials or transcript secret leaks detected."}
            </div>
          {:else}
            <div class="cs-list">
              {#each dlpGroups as grp (grp.filePath)}
                <article class="cs-card" data-dlp-file-group="true">
                  <div class="cs-card-head">
                    <span class="cs-meta-strong f-mono">{formatPathForDisplay(grp.filePath)}</span>
                    <span class="cs-status-pill" data-tone="warn">
                      {zh ? `${grp.items.length} 处风险` : `${grp.items.length} hit(s)`}
                    </span>
                  </div>
                  <div class="cs-mini-list">
                    {#each grp.items as hit (hit.finding_id)}
                      <div class="cs-dlp-row">
                        <div class="cs-ready-meta">
                          <div class="cs-card-title-row">
                            <span class="cs-mini-key f-mono">L{hit.line_number}</span>
                            <span class="cs-dlp-kind">{formatSecretKindLabel(hit.secret_kind)}</span>
                            <span class="cs-tier-tag">{formatSourceKindLabel(hit.source_kind)}</span>
                            <span class="cs-status-pill" data-tone={hit.severity === "high" || hit.severity === "critical" ? "err" : "warn"}>
                              {formatSeverityLabel(hit.severity)}
                            </span>
                          </div>
                          <span class="cs-meta-line f-mono">
                            {fullMaskBlocked
                              ? "•••••••• · #••••••••"
                              : `${hit.fingerprint_prefix} · #${hit.short_fingerprint.slice(0, 10)}`}
                          </span>
                        </div>
                        <div class="cs-card-acts">
                          {#if hit.match_status === "managed_rotate_recommended" && hit.matched_entity_id}
                            <button
                              type="button"
                              class="btn btn-xs btn-gold"
                              disabled={appState.locked || fullMaskBlocked}
                              onclick={() => { void openNhiRotationByOwnerEntity(hit.matched_entity_id!, "dlp"); }}
                            >
                              {zh
                                ? `三步轮换：${hit.matched_entity_title ?? hit.matched_entity_name ?? "金库凭据"}`
                                : `Rotate: ${hit.matched_entity_title ?? hit.matched_entity_name ?? "Credential"}`}
                            </button>
                          {:else}
                            <button
                              type="button"
                              class="btn btn-xs"
                              disabled={fullMaskBlocked}
                              onclick={() => {
                                const dir = parentDirectoryOf(hit.file_path);
                                if (dir && !codingShieldState.extraScanPaths.includes(dir)) {
                                  codingShieldState.extraScanPaths = [...codingShieldState.extraScanPaths, dir];
                                }
                                setSection("takeover");
                              }}
                            >
                              {zh ? "转入托管" : "Takeover"}
                            </button>
                            <button
                              type="button"
                              class="btn btn-xs"
                              onclick={() => openTarget({ view: "vault" })}
                            >
                              {zh ? "金库排查" : "Inspect Vault"}
                            </button>
                          {/if}
                        </div>
                      </div>
                    {/each}
                  </div>
                </article>
              {/each}
            </div>
          {/if}
        {:else}
          <div class="cs-empty">
            {zh
              ? "尚未执行敏感巡检。点击「开始巡检」立即排查项目文件、AI 对话历史与终端记录中的潜在泄露。"
              : "No DLP scan run yet. Click Run DLP Scan to inspect project files, AI transcripts, and shell history."}
          </div>
        {/if}
      </section>
    </div>
  {/if}
</div>

<style>
  .cs-panel {
    display: flex;
    flex-direction: column;
    gap: 8px;
    color: var(--t-2);
  }
  .cs-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .cs-head-title {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .cs-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--gold);
    letter-spacing: 0.06em;
  }
  .cs-sub {
    font-size: 10.5px;
    color: var(--t-4);
  }
  .cs-head-acts {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .cs-summary {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
    font-size: 11px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .warn-txt { color: var(--warn); }
  .gold-txt { color: var(--gold); }
  .cs-notice {
    padding: 6px 8px;
    border: 1px solid var(--l-2);
    background: var(--bg-0);
    color: var(--t-3);
    border-radius: 7px;
    font-size: 11px;
    line-height: 1.45;
  }
  .cs-mask-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    border: 1px solid var(--warn);
    background: var(--bg-1);
    color: var(--warn);
    border-radius: 7px;
    font-size: 11px;
    line-height: 1.4;
  }
  .cs-err {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    border: 1px solid var(--err);
    background: var(--bg-1);
    color: var(--err);
    border-radius: 7px;
    font-size: 11px;
    line-height: 1.4;
  }
  .cs-subtabs {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    padding: 3px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
  }
  .cs-subtab {
    border: 0;
    background: transparent;
    color: var(--t-3);
    font-size: 11px;
    font-weight: 500;
    padding: 4px 8px;
    border-radius: 5px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .cs-subtab:hover {
    color: var(--t-1);
    background: var(--hov);
  }
  .cs-subtab.on {
    background: var(--bg-3);
    color: var(--gold);
    font-weight: 600;
  }
  .cs-badge {
    font-size: 10px;
    padding: 0 5px;
    border-radius: 99px;
    border: 1px solid var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .cs-badge.warn {
    border-color: var(--warn);
    color: var(--warn);
    background: var(--bg-1);
  }
  .cs-body {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .cs-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .cs-card,
  .cs-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-0);
  }
  .cs-box-gold {
    border-color: var(--l-g);
    background: var(--bg-1);
  }
  .cs-box-head,
  .cs-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .cs-box-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .cs-card-title-row {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    min-width: 0;
  }
  .cs-tool-name {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .cs-tier-tag {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: var(--bg-1);
    color: var(--t-3);
  }
  .cs-tier-tag.native {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .cs-status-pill {
    font-size: 10.5px;
    padding: 1px 7px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: var(--bg-1);
    color: var(--t-3);
    flex-shrink: 0;
  }
  .cs-status-pill[data-tone="ok"] {
    border-color: var(--ok);
    color: var(--ok);
  }
  .cs-status-pill[data-tone="warn"] {
    border-color: var(--warn);
    color: var(--warn);
  }
  .cs-status-pill[data-tone="err"] {
    border-color: var(--err);
    color: var(--err);
  }
  .cs-pill-ok {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid var(--ok);
    color: var(--ok);
    background: var(--bg-1);
  }
  .cs-card-desc {
    margin: 0;
    font-size: 11px;
    line-height: 1.48;
    color: var(--t-3);
  }
  .cs-inline-warn {
    padding: 5px 7px;
    border: 1px solid var(--err);
    border-radius: 6px;
    background: var(--bg-1);
    color: var(--err);
    font-size: 11px;
    line-height: 1.42;
  }
  .cs-meta-line {
    font-size: 10.5px;
    color: var(--t-4);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .cs-meta-strong {
    font-size: 11px;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .cs-card-acts {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .cs-confirm-tip {
    font-size: 11px;
    color: var(--warn);
  }
  .cs-mini-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .cs-mini-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 4px 7px;
    border: 1px solid var(--l-1);
    border-radius: 6px;
    background: var(--bg-1);
    font-size: 10.5px;
  }
  .cs-mini-key {
    color: var(--t-1);
    font-weight: 600;
  }
  .cs-mini-val {
    color: var(--warn);
    font-size: 10.5px;
  }
  .cs-details {
    padding: 6px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
  }
  .cs-details-sum {
    cursor: pointer;
    font-size: 11px;
    color: var(--t-3);
    user-select: none;
  }
  .cs-details-sum:hover {
    color: var(--t-1);
  }
  .cs-uninstalled-grid {
    margin-top: 6px;
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(170px, 1fr));
    gap: 5px;
  }
  .cs-uninstalled-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    padding: 4px 7px;
    border: 1px solid var(--l-1);
    border-radius: 6px;
    background: var(--bg-1);
  }
  .cs-input-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .cs-input {
    flex: 1;
    min-width: 0;
    padding: 4px 8px;
    border: 1px solid var(--l-2);
    border-radius: 6px;
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 11px;
  }
  .cs-input:focus {
    outline: 1px solid var(--gold);
    outline-offset: -1px;
  }
  .cs-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }
  .cs-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 7px;
    border: 1px solid var(--l-2);
    border-radius: 99px;
    background: var(--bg-1);
    color: var(--t-2);
    font-size: 10.5px;
    max-width: 100%;
  }
  .cs-chip-x {
    border: 0;
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    padding: 0 2px;
    font-size: 12px;
    line-height: 1;
  }
  .cs-chip-x:hover { color: var(--t-1); }
  .cs-sync-res {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 4px;
    border-top: 1px solid var(--l-1);
  }
  .cs-sync-meta {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    font-size: 10.5px;
    color: var(--t-3);
  }
  .cs-pre {
    margin: 0;
    padding: 6px 8px;
    max-height: 140px;
    overflow: auto;
    border: 1px solid var(--l-1);
    border-radius: 6px;
    background: var(--bg-1);
    color: var(--t-2);
    font-size: 10.5px;
    line-height: 1.45;
    white-space: pre-wrap;
    word-break: break-word;
  }
  .cs-stage-hint {
    padding: 6px 8px;
    border: 1px solid var(--l-g);
    border-radius: 6px;
    background: var(--act);
    color: var(--t-1);
    font-size: 11px;
    line-height: 1.45;
  }
  .cs-bar-between {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .cs-check-all {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11px;
    color: var(--t-2);
    cursor: pointer;
  }
  .cs-check-all input,
  .cs-finding-card input {
    accent-color: var(--gold);
  }
  .cs-finding-card {
    display: flex;
    align-items: flex-start;
    gap: 8px;
    padding: 6px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-1);
    cursor: pointer;
  }
  .cs-finding-body {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .cs-rewrite-note {
    padding: 6px 8px;
    border-left: 2px solid var(--gold);
    background: var(--bg-1);
    color: var(--t-3);
    font-size: 11px;
    line-height: 1.45;
    border-radius: 0 6px 6px 0;
  }
  .cs-ready-row,
  .cs-rollback-row,
  .cs-dlp-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-1);
    flex-wrap: wrap;
  }
  .cs-ready-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
    flex: 1;
  }
  .cs-dlp-kind {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .cs-empty {
    font-size: 11px;
    color: var(--t-4);
    line-height: 1.48;
    padding: 4px 0;
  }
  .cs-empty-ok {
    padding: 6px 8px;
    border: 1px solid var(--ok);
    border-radius: 6px;
    background: var(--bg-1);
    color: var(--ok);
    font-size: 11px;
  }
</style>
