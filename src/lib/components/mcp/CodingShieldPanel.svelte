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
    detectCodingTools,
    extractCodingShieldErrorMessage,
    installCodingShield,
    isCodingShieldPrivacyBlocked,
    syncAgentsMdGuidance,
    uninstallCodingShield,
    type CodingToolStatusDto,
  } from "../../ipc/r5CodingShieldBridge";
  import {
    clearCodingShieldTransientState,
    codingShieldState,
    markTakeoverApplied,
    reconcileApprovedOrphansWithFindings,
    type CodingShieldSection,
  } from "../../stores/codingShieldState.svelte";
  import { openNhiRotationByOwnerEntity } from "../../stores/nhiState.svelte";
  import { isImeComposing } from "../../attachments/uxGuards";
  import CodingShieldTakeoverTab from "./CodingShieldTakeoverTab.svelte";
  import CodingShieldDlpTab from "./CodingShieldDlpTab.svelte";

  interface Props {
    onStageCreated?: () => void;
  }

  let { onStageCreated }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const desktopRuntime = $derived(hasTauriRuntime());

  let takeoverDirty = $state(false);
  let dlpDirty = $state(false);
  let takeoverTabEl = $state<{ runPlaintextConfigScan: () => Promise<void> } | null>(null);
  let loadingTools = $state(false);
  let busyToolId = $state<string | null>(null);
  let confirmToolAction = $state<{ toolId: string; mode: "install" | "uninstall" } | null>(null);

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
        t.status === "protected" &&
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


  $effect(() => {
    if (appState.locked) {
      clearCodingShieldTransientState();
      confirmToolAction = null;
      panelError = null;
      agentsProjectDir = "";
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


  function isNativeHookCapable(tool: CodingToolStatusDto): boolean {
    return tool.protection_tier === "native_runtime_hook" && tool.supports_native_hook;
  }

  function isConditionalHookTool(tool: CodingToolStatusDto): boolean {
    return tool.protection_tier === "conditional_runtime_hook";
  }

  function hasHealthWarning(tool: CodingToolStatusDto): boolean {
    return tool.capabilities.some((capability) => capability.startsWith("health_warning:"));
  }

  function tierLabel(tool: CodingToolStatusDto): string {
    if (isNativeHookCapable(tool)) return zh ? "原生运行态防护" : "Native Runtime Guard";
    if (isConditionalHookTool(tool)) return zh ? "条件式运行时护盾" : "Conditional Runtime Guard";
    return zh ? "配置托管 + 规范引导" : "Takeover & Guidance";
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
    if (isConditionalHookTool(tool)) {
      return {
        label: zh ? "仅条件模板，非强隔离" : "Conditional template, not strong isolation",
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
    if (isConditionalHookTool(tool)) {
      return zh
        ? "条件式运行时护盾：只提供经人工 SHA-256 钉选的最小外挂/Shell Hook 模板，须自行承担宿主边界；不自动安装，也不冒充强隔离。"
        : "Conditional runtime guard: a manually hash-pinned minimal plugin/shell hook template only. Not auto-installed and not strong isolation.";
    }
    return zh
      ? "该工具在 Windows 端不适用强运行态拦截；依托 Layer 2 mcp.json 密文接管、av:// 净室与 Git pre-commit 防护。"
      : "No strong Windows runtime hook. Protect via Layer 2 mcp.json encrypted takeover, av:// cleanroom and Git pre-commit.";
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
      const warningNotice =
        mode === "install" && (res.message.includes("预警") || res.message.includes("告警"))
          ? ` · ${res.message}`
          : "";
      showToast(
        mode === "install"
          ? (zh
              ? `已为 ${tool.display_name} 开启运行态护盾（原配置已加密备份）${warningNotice}`
              : `Enabled runtime guard for ${tool.display_name} (encrypted backup saved)${warningNotice}`)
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
    void takeoverTabEl?.runPlaintextConfigScan();
  }

  const hasUnsavedCodingDraft = $derived(
    !appState.locked &&
      (takeoverDirty ||
        dlpDirty ||
        Boolean(agentsProjectDir.trim()) ||
        confirmToolAction !== null),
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
                    class:conditional={isConditionalHookTool(tool)}
                  >
                    {tierLabel(tool)}
                  </span>
                </div>
                <span class="cs-status-pill" data-tone={badge.tone}>{badge.label}</span>
              </div>

              <p class="cs-card-desc">{toolTierDescription(tool)}</p>
              <p class="cs-tier-honest">{tool.capability_summary}</p>

              <div class="cs-evidence-row" aria-label={zh ? "三态证据" : "Three-state evidence"}>
                <span class="cs-evidence-chip" class:on={tool.installed}>
                  <b>{zh ? "已检测" : "Detected"}</b>
                  <small>{tool.config_paths.length > 0
                    ? (zh ? `已定位 ${tool.config_paths.length} 处配置` : `${tool.config_paths.length} config paths`)
                    : (zh ? "已发现宿主安装" : "Host installation found")}</small>
                </span>
                <span class="cs-evidence-chip" class:on={tool.backup_available}>
                  <b>{zh ? "已接管" : "Taken over"}</b>
                  <small>{tool.backup_available
                    ? (zh ? "加密接管备份存在" : "Encrypted takeover backup")
                    : (zh ? "尚未接管" : "Not taken over")}</small>
                </span>
                <span
                  class="cs-evidence-chip"
                  class:on={isNativeHookCapable(tool) && tool.runtime_hook_active && tool.status === "protected"}
                >
                  <b>{zh ? "运行态生效" : "Runtime active"}</b>
                  <small>{isNativeHookCapable(tool) && tool.runtime_hook_active && tool.status === "protected"
                    ? (zh ? "Hook 已装配且键体检通过" : "Hook loaded and key check passed")
                    : isConditionalHookTool(tool)
                      ? (zh ? "仅模板，不计运行态" : "Template only, not runtime")
                      : isNativeHookCapable(tool)
                        ? (zh ? "未就绪或已降级" : "Not ready or degraded")
                        : (zh ? "不计入运行态" : "Not runtime")}</small>
                </span>
              </div>

              {#if hasHealthWarning(tool)}
                <div class="cs-inline-warn" role="alert">{tool.summary_message}</div>
              {/if}

              {#if tool.status === "config_error" && !hasHealthWarning(tool)}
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
                <span
                  class="cs-tier-tag"
                  class:native={isNativeHookCapable(tool)}
                  class:conditional={isConditionalHookTool(tool)}
                >
                  {tierLabel(tool)}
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
  {/if}

  <!-- 场景 B：明文配置扫描 -> 暂存 Diff 审阅 -> 零明文托管与一键无损回滚 -->
  <CodingShieldTakeoverTab
    active={codingShieldState.activeSection === "takeover"}
    bind:this={takeoverTabEl}
    bind:panelError
    bind:dirty={takeoverDirty}
    {formatPathForDisplay}
    {refreshTools}
    {onStageCreated}
  />
  <!-- 场景 C：零落盘 DLP 敏感信息巡检 -->
  <CodingShieldDlpTab
    active={codingShieldState.activeSection === "dlp"}
    bind:panelError
    bind:dirty={dlpDirty}
    {formatPathForDisplay}
    {setSection}
  />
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
  .cs-card {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-0);
  }
  .cs-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-0);
  }
  .cs-box-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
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
  .cs-tier-tag.conditional {
    border-color: var(--warn);
    color: var(--warn);
    background: var(--bg-1);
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
  .cs-tier-honest {
    margin: 0;
    font-size: 10.5px;
    line-height: 1.46;
    color: var(--t-4);
  }
  .cs-evidence-row {
    display: flex;
    gap: 5px;
    flex-wrap: wrap;
  }
  .cs-evidence-chip {
    display: flex;
    flex-direction: column;
    gap: 1px;
    flex: 1 1 128px;
    min-width: 0;
    padding: 4px 6px;
    border: 1px solid var(--l-2);
    border-radius: 6px;
    background: var(--bg-1);
    color: var(--t-4);
    font-size: 10px;
    line-height: 1.28;
  }
  .cs-evidence-chip b {
    font-size: 10px;
    font-weight: 600;
    color: var(--t-3);
  }
  .cs-evidence-chip.on {
    border-color: var(--l-g);
    color: var(--t-2);
  }
  .cs-evidence-chip.on b {
    color: var(--ok);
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
  .cs-empty {
    font-size: 11px;
    color: var(--t-4);
    line-height: 1.48;
    padding: 4px 0;
  }
</style>
