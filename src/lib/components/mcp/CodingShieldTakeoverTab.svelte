<!-- Anchor Vault · Coding Shield · 分页 B：明文配置扫描 → 暂存 Diff 审阅 → 零明文托管与回滚 -->
<script lang="ts">
  import { appState, showPrivacyMaskBlockedToast, showToast } from "../../stores/appState.svelte";
  import { openTarget } from "../../stores/navigationStore.svelte";
  import {
    applyConfigTakeover,
    extractCodingShieldErrorMessage,
    isCodingShieldPrivacyBlocked,
    rollbackConfigTakeover,
    scanPlaintextConfigs,
    stageConfigTakeover,
    type ApplyTakeoverItem,
  } from "../../ipc/r5CodingShieldBridge";
  import {
    codingShieldState,
    markTakeoverApplied,
    markTakeoverRolledBack,
    reconcileApprovedOrphansWithFindings,
    registerStagedFindings,
  } from "../../stores/codingShieldState.svelte";
  import { isImeComposing } from "../../attachments/uxGuards";

  interface Props {
    active?: boolean;
    panelError?: string | null;
    dirty?: boolean;
    formatPathForDisplay: (path: string) => string;
    refreshTools: (silent?: boolean) => Promise<void>;
    onStageCreated?: () => void;
  }

  let {
    active = true,
    panelError = $bindable(null),
    dirty = $bindable(false),
    formatPathForDisplay,
    refreshTools,
    onStageCreated,
  }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  let extraPathInput = $state("");
  let scanningConfigs = $state(false);
  let selectedFindingIds = $state<string[]>([]);
  let stagingTakeover = $state(false);
  let applyingTakeover = $state(false);
  let rollingBackPath = $state<string | null>(null);
  let confirmRollbackPath = $state<string | null>(null);
  let customRollbackPath = $state("");
  let lastStageSummary = $state<string | null>(null);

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

  $effect(() => {
    dirty = Boolean(
      Boolean(extraPathInput.trim()) ||
        Boolean(customRollbackPath.trim()) ||
        codingShieldState.readyToApply.length > 0 ||
        confirmRollbackPath !== null,
    );
  });

  $effect(() => {
    if (appState.locked) {
      selectedFindingIds = [];
      confirmRollbackPath = null;
      lastStageSummary = null;
      panelError = null;
      extraPathInput = "";
      customRollbackPath = "";
    }
  });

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

  export async function runPlaintextConfigScan(): Promise<void> {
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

  function jumpToVaultEntity(entityId: string): void {
    openTarget({ view: "vault", entityId });
  }
</script>

    <div class="cs-body" class:hidden={!active}>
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
              if (e.key === "Enter" && !isImeComposing(e)) {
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

<style>
  .cs-body.hidden {
    display: none;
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
  .cs-tool-name {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .cs-card-desc {
    margin: 0;
    font-size: 11px;
    line-height: 1.48;
    color: var(--t-3);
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
  .cs-mini-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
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
  .cs-check-all input {
    accent-color: var(--gold);
  }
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
  .cs-ready-row {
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
  .cs-rollback-row {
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
  .cs-empty {
    font-size: 11px;
    color: var(--t-4);
    line-height: 1.48;
    padding: 4px 0;
  }
</style>
