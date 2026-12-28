<!-- Anchor Vault · Coding Shield · 分页 C：零落盘 DLP 敏感信息巡检 -->
<script lang="ts">
  import { appState, showPrivacyMaskBlockedToast, showToast } from "../../stores/appState.svelte";
  import { openTarget } from "../../stores/navigationStore.svelte";
  import {
    extractCodingShieldErrorMessage,
    isCodingShieldPrivacyBlocked,
    scanTranscriptAndShellDlp,
    type DlpFindingDto,
  } from "../../ipc/r5CodingShieldBridge";
  import { codingShieldState, type CodingShieldSection } from "../../stores/codingShieldState.svelte";
  import { openNhiRotationByOwnerEntity } from "../../stores/nhiState.svelte";
  import { isImeComposing } from "../../attachments/uxGuards";

  interface Props {
    active?: boolean;
    panelError?: string | null;
    dirty?: boolean;
    formatPathForDisplay: (path: string) => string;
    setSection: (sec: CodingShieldSection) => void;
  }

  let {
    active = true,
    panelError = $bindable(null),
    dirty = $bindable(false),
    formatPathForDisplay,
    setSection,
  }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  let dlpExtraPathInput = $state("");
  let dlpExtraPaths = $state<string[]>([]);
  let scanningDlp = $state(false);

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
    dirty = Boolean(dlpExtraPathInput.trim());
  });

  $effect(() => {
    if (appState.locked) {
      panelError = null;
      dlpExtraPathInput = "";
      dlpExtraPaths = [];
    }
  });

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

  function parentDirectoryOf(filePath: string): string {
    const idx = Math.max(filePath.lastIndexOf("/"), filePath.lastIndexOf("\\"));
    return idx > 0 ? filePath.slice(0, idx) : filePath;
  }
</script>

    <div class="cs-body" class:hidden={!active}>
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
              if (e.key === "Enter" && !isImeComposing(e)) {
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

<style>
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
  .cs-tier-tag {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: var(--bg-1);
    color: var(--t-3);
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
  .cs-status-pill[data-tone="warn"] {
    border-color: var(--warn);
    color: var(--warn);
  }
  .cs-status-pill[data-tone="err"] {
    border-color: var(--err);
    color: var(--err);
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
