<!-- Anchor Vault v4.4 · Phase 3B 导入向导抽屉（CH-10.1）
     右单抽屉互斥槽（import_wizard）· 5 步向导 + 导入历史与回滚。
     敏感列样例值强制掩码；文件路径/映射等中间态仅驻留组件内存，绝不落盘。
-->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { appState, openSecurityAudit, showToast } from "../stores/appState.svelte";
  import { sharedOverlayCoordinator } from "../shared-ux/shared-ui";
  import { registerDirtyGuard } from "../lifecycle/lifecycleGuard";
  import {
    navigationStore,
    closeDrawer,
  } from "../stores/navigationStore.svelte";
  import {
    vaultStore,
    hasTauriRuntime,
    pickFile,
    saveFile,
    revealInFolder,
    importProbeFile,
    importPreview,
    importCommit,
    listImportBatches,
    rollbackImportBatch,
    exportFailedImportCsv,
    writeImportTemplate,
    listEntities,
    listGroups,
    computeVaultSecurityAudit,
  } from "../stores/vaultStore.svelte";
  import { resolvePlatformByDomainOrName } from "../registry/platformRegistry";
  import {
    getImportDay1DiagnosisV6,
    type ImportDay1DiagnosisResponse,
  } from "../ipc/v6Bridge";
  import {
    auditDispositionState,
    getAuditNowMs,
    summarizeVaultDispositions,
  } from "../stores/auditDispositionStore.svelte";
  import type {
    ImportClusterKind,
    ImportColumnMapping,
    ImportCommitResponse,
    ImportConflictPolicy,
    ImportPreviewResponse,
    ImportProbeResponse,
    ImportRollbackBatchResponse,
    ImportSourceFormat,
    ImportTargetField,
  } from "../types";
  import { entityTypeLabel } from "../i18n";
  import CxfMigrationPanel from "./import/CxfMigrationPanel.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import { localizeBackendMessage } from "../ipc/r6Bridge";
  import AnchoredSelect from "./shared/AnchoredSelect.svelte";

  const zh = $derived(appState.lang === "zh");
  const isPreview = $derived(!hasTauriRuntime());

  const PAID_SERVICE_SUBCATEGORIES = new Set([
    "ai",
    "productivity",
    "video",
    "music",
    "cloud_host",
    "network_domain",
    "tools",
    "code",
  ]);

  const day1Summary = $derived.by(() => {
    if (step !== 5 || !commitRes || undoResult) return null;
    const remote = (
      commitRes as ImportCommitResponse & {
        day1_summary?: {
          matched_policies?: number;
          high_risk_count?: number;
          paid_service_clues?: number;
        };
      }
    ).day1_summary;

    const matchedIds = new Set<string>();
    const paidIds = new Set<string>();
    for (const ent of vaultStore.entities) {
      const spec = resolvePlatformByDomainOrName(ent.display_name);
      if (spec) {
        matchedIds.add(ent.id);
        if (PAID_SERVICE_SUBCATEGORIES.has(spec.subcategory)) {
          paidIds.add(ent.id);
        }
      }
    }

    const audit = computeVaultSecurityAudit("all", appState.lang);
    void auditDispositionState.dispositions;
    const dispSummary = summarizeVaultDispositions(audit.items, getAuditNowMs());
    const diag = day1Diagnosis;
    const weakCount = diag?.weak_password_count ?? 0;
    const reusedCount = diag?.reused_password_count ?? 0;
    const riskPlatformCount = diag?.high_risk_platform_count ?? 0;
    return {
      matchedPolicies: diag?.policy_matched_count ?? remote?.matched_policies ?? matchedIds.size,
      highRiskCount: diag
        ? weakCount + reusedCount + riskPlatformCount
        : (remote?.high_risk_count ?? dispSummary.needsActionCount),
      paidServiceClues: diag?.paid_service_clue_count ?? remote?.paid_service_clues ?? paidIds.size,
      weakCount,
      reusedCount,
      riskPlatformCount,
      hasBreakdown: Boolean(diag && (weakCount > 0 || reusedCount > 0 || riskPlatformCount > 0)),
    };
  });

  const FORMATS: ImportSourceFormat[] = [
    "csv",
    "onepassword_1pux",
    "bitwarden_json",
    "chrome_csv",
    "keepass_kdbx",
    "proton_pass_json",
  ];

  const TARGET_FIELDS: ImportTargetField[] = [
    "ignore", "entity_type", "display_name", "platform_name", "login_url",
    "username", "email", "password", "totp_secret", "notes", "group_name",
    "card_brand", "card_number", "card_last4", "card_expiry", "card_cvv",
    "holder_name", "address_country", "address_region", "address_city",
    "address_line1", "address_line2", "address_postal_code", "identity_name",
    "identity_first_name", "identity_last_name", "identity_dob",
    "identity_nationality", "phone_number", "status_hint",
  ];

  const FIELD_LABELS: Record<ImportTargetField, { zh: string; en: string }> = {
    ignore: { zh: "忽略该列", en: "Ignore column" },
    entity_type: { zh: "资产类型", en: "Asset type" },
    display_name: { zh: "档案名称", en: "Display name" },
    platform_name: { zh: "平台名称", en: "Platform name" },
    login_url: { zh: "登录网址", en: "Login URL" },
    username: { zh: "登录账号", en: "Username" },
    email: { zh: "电子邮箱", en: "Email address" },
    password: { zh: "登录密码", en: "Password" },
    totp_secret: { zh: "双因素密钥 (TOTP)", en: "TOTP secret" },
    notes: { zh: "备注说明", en: "Notes" },
    group_name: { zh: "所属分组", en: "Group" },
    card_brand: { zh: "发卡组织", en: "Card brand" },
    card_number: { zh: "银行卡号", en: "Card number" },
    card_last4: { zh: "卡号后四位", en: "Card last 4" },
    card_expiry: { zh: "有效期", en: "Expiry date" },
    card_cvv: { zh: "安全码 (CVV)", en: "Security code (CVV)" },
    holder_name: { zh: "持卡人姓名", en: "Cardholder name" },
    address_country: { zh: "国家 / 地区", en: "Country / Region" },
    address_region: { zh: "省 / 州", en: "State / Province" },
    address_city: { zh: "城市", en: "City" },
    address_line1: { zh: "街道地址 1", en: "Address line 1" },
    address_line2: { zh: "街道地址 2", en: "Address line 2" },
    address_postal_code: { zh: "邮政编码", en: "Postal code" },
    identity_name: { zh: "主体全名", en: "Identity full name" },
    identity_first_name: { zh: "名", en: "First name" },
    identity_last_name: { zh: "姓", en: "Last name" },
    identity_dob: { zh: "出生日期", en: "Date of birth" },
    identity_nationality: { zh: "国籍", en: "Nationality" },
    phone_number: { zh: "手机号码", en: "Phone number" },
    status_hint: { zh: "风险状态", en: "Status" },
  };

  function targetFieldLabel(f: ImportTargetField): string {
    const entry = FIELD_LABELS[f];
    return entry ? (zh ? entry.zh : entry.en) : f;
  }

  const SENSITIVE_FIELDS: ImportTargetField[] = ["password", "totp_secret", "card_number", "card_cvv"];

  const POLICY_META: Record<ImportConflictPolicy, { zh: string; en: string }> = {
    skip: { zh: "跳过", en: "Skip" },
    keep_new_push_history: { zh: "保留新值并存档旧密", en: "Keep new & archive old" },
    create_separate: { zh: "独立新建", en: "Create separate" },
    overwrite: { zh: "覆盖原记录", en: "Overwrite" },
    merge: { zh: "合并字段", en: "Merge fields" },
  };

  function policyLabel(p: ImportConflictPolicy): string {
    const entry = POLICY_META[p];
    return entry ? (zh ? entry.zh : entry.en) : p;
  }

  const ALL_POLICIES: ImportConflictPolicy[] = ["skip", "keep_new_push_history", "create_separate", "overwrite", "merge"];

  const KIND_META: Record<ImportClusterKind, { zh: string; en: string }> = {
    exact_duplicate: { zh: "完全重复 · 建议跳过", en: "Exact duplicate · suggest skip" },
    same_account_diff_password: { zh: "同账号异密码 · 建议留新并压栈历史", en: "Same account diff password · suggest keep new" },
    same_address_diff_person: { zh: "同地址异主体 · 高危防串用", en: "Same address diff person · high risk" },
  };

  const KIND_QUICK: Record<ImportClusterKind, ImportConflictPolicy[]> = {
    exact_duplicate: ["skip"],
    same_account_diff_password: ["keep_new_push_history", "skip"],
    same_address_diff_person: ["create_separate", "skip"],
  };

  function formatLabel(f: ImportSourceFormat): string {
    if (f === "csv") return zh ? "通用 CSV" : "Generic CSV";
    if (f === "onepassword_1pux") return "1Password (.1pux)";
    if (f === "bitwarden_json") return "Bitwarden (.json)";
    if (f === "keepass_kdbx") return "KeePass (.kdbx)";
    if (f === "proton_pass_json") return "Proton Pass (.json / .zip / .csv)";
    return "Chrome (.csv)";
  }

  function pickFilters(f: ImportSourceFormat): { name: string; extensions: string[] }[] {
    if (f === "onepassword_1pux") return [{ name: "1Password", extensions: ["1pux"] }];
    if (f === "bitwarden_json") return [{ name: "JSON", extensions: ["json"] }];
    if (f === "keepass_kdbx") return [{ name: "KeePass", extensions: ["kdbx"] }];
    if (f === "proton_pass_json") return [{ name: "Proton Pass", extensions: ["json", "zip", "csv"] }];
    return [{ name: "CSV", extensions: ["csv"] }];
  }

  let topTab = $state<"classic" | "cxf">("classic");
  let cxfDirection = $state<"import" | "export">("import");
  const topTabs = $derived([
    { key: "classic", label: zh ? "常规文件导入" : "Standard import" },
    { key: "cxf", label: zh ? "FIDO CXF 2 步迁移" : "FIDO CXF 2-step" },
  ]);
  let view = $state<"wizard" | "history">("wizard");
  let step = $state(1);
  let format = $state<ImportSourceFormat>("csv");
  let formatTouched = $state(false);
  let filePath = $state("");
  let mappings = $state<ImportColumnMapping[]>([]);
  let probeRes = $state<ImportProbeResponse | null>(null);
  let preview = $state<ImportPreviewResponse | null>(null);
  let clusterPolicies = $state<Record<string, ImportConflictPolicy>>({});
  let rowOverrides = $state<Record<string, ImportConflictPolicy>>({});
  let excluded = $state<number[]>([]);
  let defaultGroupId = $state("");
  let commitRes = $state<ImportCommitResponse | null>(null);
  let day1Diagnosis = $state<ImportDay1DiagnosisResponse | null>(null);
  let undoResult = $state<ImportRollbackBatchResponse | null>(null);
  let historyRollback = $state<{ batchId: string; res: ImportRollbackBatchResponse } | null>(null);
  let templatePath = $state<string | null>(null);
  let failedExportPath = $state<string | null>(null);
  let expandedClusters = $state<string[]>([]);
  let busy = $state("");
  let stepError = $state<string | null>(null);
  let undoSecs = $state(0);
  let undoTimer: ReturnType<typeof setInterval> | null = null;
  let drawerEl = $state<HTMLElement | null>(null);
  let kdbxPassphrase = $state("");
  let kdbxKeyFilePath = $state("");
  const needsKdbxCredentials = $derived(
    format === "keepass_kdbx" && (probeRes?.requires_passphrase ?? false),
  );

  function clearKdbxCredentials(): void {
    kdbxPassphrase = "";
    kdbxKeyFilePath = "";
  }

  function kdbxPassphraseForRequest(): string | undefined {
    if (format !== "keepass_kdbx" || kdbxPassphrase === "") return undefined;
    return kdbxPassphrase;
  }

  function kdbxKeyFileForRequest(): string | undefined {
    if (format !== "keepass_kdbx") return undefined;
    const trimmed = kdbxKeyFilePath.trim();
    return trimmed === "" ? undefined : trimmed;
  }

  const allIgnored = $derived(mappings.length > 0 && mappings.every((m) => m.target_field === "ignore"));
  const clusterGroups = $derived(
    (["exact_duplicate", "same_account_diff_password", "same_address_diff_person"] as ImportClusterKind[])
      .map((kind) => ({ kind, items: (preview?.clusters.items ?? []).filter((c) => c.kind === kind) }))
      .filter((g) => g.items.length > 0),
  );
  const includedCount = $derived(
    (preview?.preview_items ?? []).filter((r) => !excluded.includes(r.row_number)).length,
  );

  function switchTopTab(next: "classic" | "cxf"): void {
    if (topTab === next) return;
    topTab = next;
    stepError = null;
  }

  function errMsg(raw: unknown): string {
    const fallback = zh ? "操作失败" : "Operation failed";
    if (raw && typeof raw === "object") {
      const rec = raw as { message?: unknown; code?: unknown };
      if (typeof rec.message === "string" && rec.message.trim() !== "") {
        return localizeBackendMessage(rec.message, zh, fallback);
      }
    }
    if (typeof raw === "string" && raw.trim() !== "") {
      return localizeBackendMessage(raw, zh, fallback);
    }
    return fallback;
  }

  function maskIfSensitive(field: ImportTargetField, value: string): string {
    return SENSITIVE_FIELDS.includes(field) ? "••••••••" : value;
  }

  function mappingOf(column: string): ImportTargetField {
    return mappings.find((m) => m.source_column === column)?.target_field ?? "ignore";
  }

  function clearUndoTimer(): void {
    if (undoTimer !== null) {
      clearInterval(undoTimer);
      undoTimer = null;
    }
  }

  function startUndoCountdown(deadlineMs: number): void {
    clearUndoTimer();
    const rawSecs = deadlineMs > 1e12
      ? Math.ceil((deadlineMs - Date.now()) / 1000)
      : Math.round(deadlineMs / 1000);
    undoSecs = deadlineMs > 0 ? Math.max(0, rawSecs) : 60;
    if (undoSecs <= 0) return;
    undoTimer = setInterval(() => {
      undoSecs -= 1;
      if (undoSecs <= 0) {
        clearUndoTimer();
        undoSecs = 0;
      }
    }, 1000);
  }

  async function refreshHistory(): Promise<void> {
    busy = "history";
    stepError = null;
    try {
      await listImportBatches();
    } catch (raw) {
      stepError = errMsg(raw);
    } finally {
      busy = "";
    }
  }

  async function pickImportFile(): Promise<void> {
    stepError = null;
    try {
      const res = await pickFile({ title: zh ? "选择导入文件" : "Pick import file", filters: pickFilters(format) });
      if (!res.cancelled && res.path) filePath = res.path;
    } catch (raw) {
      stepError = errMsg(raw);
    }
  }

  async function downloadTemplate(): Promise<void> {
    busy = "template";
    stepError = null;
    try {
      const save = await saveFile({
        title: zh ? "保存导入模板" : "Save import template",
        default_file_name: "anchor_vault_template.csv",
        default_extension: "csv",
        filters: [{ name: "CSV", extensions: ["csv"] }],
      });
      if (save.cancelled || !save.path) return;
      const res = await writeImportTemplate({ output_path: save.path });
      templatePath = res.output_path;
      showToast(`${zh ? "模板已写入" : "Template written"} · ${res.output_path}`);
    } catch (raw) {
      stepError = errMsg(raw);
    } finally {
      busy = "";
    }
  }

  async function probeNext(): Promise<void> {
    const path = filePath.trim();
    if (path === "") {
      stepError = zh ? "请先填写导入文件路径" : "Enter the import file path first";
      return;
    }
    busy = "probe";
    stepError = null;
    try {
      const res = await importProbeFile({
        file_path: path,
        format_hint: formatTouched ? format : undefined,
        passphrase: kdbxPassphraseForRequest(),
        key_file_path: kdbxKeyFileForRequest(),
      });
      probeRes = res;
      if (format !== res.detected_format) {
        clearKdbxCredentials();
        format = res.detected_format;
      }
      if (res.requires_passphrase) {
        mappings = [];
        preview = null;
        commitRes = null;
        day1Diagnosis = null;
        undoResult = null;
        step = 1;
        return;
      }
      mappings = res.suggested_mappings.map((m) => ({ ...m }));
      preview = null;
      commitRes = null;
      day1Diagnosis = null;
      undoResult = null;
      try {
        await previewNext();
        step = 4;
      } catch {
        step = 2;
      }
    } catch (raw) {
      stepError = `${zh ? "文件识别失败，请核对格式" : "Probe failed, check the format"} · ${errMsg(raw)}`;
    } finally {
      busy = "";
    }
  }

  async function previewNext(): Promise<void> {
    const path = filePath.trim();
    if (path === "" || mappings.length === 0) return;
    busy = "preview";
    stepError = null;
    try {
      const res = await importPreview({
        file_path: path,
        format,
        column_mappings: mappings,
        default_group_id: defaultGroupId || undefined,
        passphrase: kdbxPassphraseForRequest(),
        key_file_path: kdbxKeyFileForRequest(),
      });
      preview = res;
      const init: Record<string, ImportConflictPolicy> = {};
      for (const c of res.clusters.items) init[c.cluster_id] = c.suggested_policy;
      clusterPolicies = init;
      rowOverrides = {};
      excluded = [];
      commitRes = null;
      undoResult = null;
      step = 3;
    } catch (raw) {
      stepError = errMsg(raw);
    } finally {
      busy = "";
    }
  }

  function setKindPolicy(kind: ImportClusterKind, policy: ImportConflictPolicy): void {
    const next: Record<string, ImportConflictPolicy> = { ...clusterPolicies };
    for (const c of preview?.clusters.items ?? []) {
      if (c.kind === kind) next[c.cluster_id] = policy;
    }
    clusterPolicies = next;
  }

  function toggleCluster(id: string): void {
    expandedClusters = expandedClusters.includes(id)
      ? expandedClusters.filter((x) => x !== id)
      : [...expandedClusters, id];
  }

  function toggleExclude(rowNumber: number): void {
    excluded = excluded.includes(rowNumber)
      ? excluded.filter((x) => x !== rowNumber)
      : [...excluded, rowNumber];
  }

  async function commitNow(): Promise<void> {
    const path = filePath.trim();
    if (path === "" || !preview) return;
    busy = "commit";
    stepError = null;
    try {
      const res = await importCommit({
        file_path: path,
        format,
        column_mappings: mappings,
        default_group_id: defaultGroupId || undefined,
        cluster_policies: clusterPolicies,
        row_overrides: rowOverrides,
        excluded_row_numbers: [...excluded],
        passphrase: kdbxPassphraseForRequest(),
        key_file_path: kdbxKeyFileForRequest(),
      });
      commitRes = res;
      day1Diagnosis = null;
      undoResult = null;
      failedExportPath = null;
      await listEntities({}).catch(() => {});
      day1Diagnosis = await getImportDay1DiagnosisV6(res.batch_id).catch(() => null);
      step = 5;
      startUndoCountdown(res.undo_deadline_ms);
      showToast(`${zh ? "导入完成" : "Import done"} · +${res.created_count + res.updated_count} / skip ${res.skipped_count} / fail ${res.failed_count}`);
      void listImportBatches().catch(() => {});
    } catch (raw) {
      stepError = errMsg(raw);
    } finally {
      busy = "";
    }
  }

  async function undoCommit(): Promise<void> {
    if (!commitRes) return;
    busy = "rollback";
    stepError = null;
    try {
      const res = await rollbackImportBatch({ batch_id: commitRes.batch_id });
      undoResult = res;
      day1Diagnosis = null;
      clearUndoTimer();
      undoSecs = 0;
      showToast(zh ? "已撤销本次导入" : "Import reverted");
      void listImportBatches().catch(() => {});
    } catch (raw) {
      stepError = errMsg(raw);
    } finally {
      busy = "";
    }
  }

  async function rollbackBatch(batchId: string): Promise<void> {
    busy = `rollback:${batchId}`;
    stepError = null;
    try {
      const res = await rollbackImportBatch({ batch_id: batchId });
      historyRollback = { batchId, res };
      showToast(zh ? "已回滚该批次" : "Batch rolled back");
      await listImportBatches();
    } catch (raw) {
      stepError = errMsg(raw);
    } finally {
      busy = "";
    }
  }

  async function exportFailed(): Promise<void> {
    if (!commitRes || commitRes.failed_rows.length === 0) return;
    busy = "export";
    stepError = null;
    try {
      const save = await saveFile({
        title: zh ? "导出失败行 CSV" : "Export failed rows CSV",
        default_file_name: `import_failed_${commitRes.batch_id}.csv`,
        default_extension: "csv",
        filters: [{ name: "CSV", extensions: ["csv"] }],
      });
      if (save.cancelled || !save.path) return;
      const res = await exportFailedImportCsv({
        batch_id: commitRes.batch_id,
        failed_rows: commitRes.failed_rows,
        output_path: save.path,
      });
      failedExportPath = res.output_path;
      showToast(`${zh ? "失败行已导出" : "Failed rows exported"} · ${res.row_count}`);
    } catch (raw) {
      stepError = errMsg(raw);
    } finally {
      busy = "";
    }
  }

  // Esc / Focus Trap / 背景 inert 统一由 OverlayCoordinator LIFO 栈管理；脏态接入生命周期守卫。
  onMount(() => {
    const unregDirty = registerDirtyGuard(
      "import-wizard",
      zh ? "导入向导弹窗" : "Import wizard",
      () =>
        !appState.locked &&
        navigationStore.activeDrawer === "import_wizard" &&
        Boolean(
          filePath.trim() ||
          kdbxPassphrase.trim() ||
          kdbxKeyFilePath.trim() ||
          probeRes ||
          preview,
        ),
    );
    return () => {
      unregDirty();
    };
  });

  $effect(() => {
    const open = !appState.locked && navigationStore.activeDrawer === "import_wizard";
    if (!open || !drawerEl) return;
    const tok = sharedOverlayCoordinator.pushOverlay({
      id: "import-wizard",
      containerEl: drawerEl,
      triggersStageRetreat: true,
      onRequestClose: () => {
        clearUndoTimer();
        closeDrawer(true);
      },
    });
    return () => {
      sharedOverlayCoordinator.popOverlay("import-wizard", tok);
    };
  });

  // 抽屉开启时按边沿触发刷新历史与分组；关闭时清理倒计时。
  let wasWizardOpen = false;
  $effect(() => {
    const open = !appState.locked && navigationStore.activeDrawer === "import_wizard";
    const reqTab = navigationStore.importWizardInitialTab;
    const reqDir = navigationStore.importWizardCxfDirection;
    if (!open) {
      if (wasWizardOpen) {
        wasWizardOpen = false;
        untrack(() => {
          clearUndoTimer();
          day1Diagnosis = null;
          clearKdbxCredentials();
        });
      }
      return;
    }
    untrack(() => {
      topTab = reqTab;
      cxfDirection = reqDir;
      if (!wasWizardOpen) {
        wasWizardOpen = true;
        void listImportBatches().catch(() => {});
        void listGroups().catch(() => {});
      }
    });
  });

  onDestroy(() => {
    clearUndoTimer();
    clearKdbxCredentials();
  });
</script>

{#if !appState.locked && navigationStore.activeDrawer === "import_wizard"}
  <div class="drawer-scrim" onclick={() => closeDrawer(true)} aria-hidden="true"></div>
  <!-- svelte-ignore a11y_no_noninteractive_element_to_interactive_role -->
  <aside bind:this={drawerEl} class="drawer import-drawer" role="dialog" aria-modal="true" tabindex="-1" aria-label={zh ? "导入向导" : "Import wizard"}>
    <header class="iw-head">
      <div class="iw-title">
        <strong>{zh ? "导入向导" : "Import wizard"}</strong>
        <span class="f-mono iw-sub">{zh ? "极简 2 步 · 本地离线解析" : "2-step · local offline import"}</span>
      </div>
      <span class="iw-head-actions">
        {#if topTab === "classic"}
          <div class="seg" role="tablist" aria-label={zh ? "导入视图" : "Import views"}>
            <button class="seg-b" class:on={view === "wizard"} role="tab" aria-selected={view === "wizard"} onclick={() => { view = "wizard"; }}>{zh ? "新建导入" : "New import"}</button>
            <button class="seg-b" class:on={view === "history"} role="tab" aria-selected={view === "history"} onclick={() => { view = "history"; void refreshHistory(); }}>{zh ? "导入历史与回滚" : "History and rollback"}</button>
          </div>
        {/if}
        <button class="lnk btn-xs" onclick={() => closeDrawer(true)} aria-label={zh ? "关闭" : "Close"}>{zh ? "收起" : "Collapse"}</button>
      </span>
    </header>

    <div class="iw-track-tabs">
      <VernierTabs
        items={topTabs}
        activeKey={topTab}
        onSelect={(k) => { switchTopTab(k === "cxf" ? "cxf" : "classic"); }}
        ariaLabel={zh ? "导入模式" : "Import modes"}
        size="compact"
      />
    </div>

    {#if isPreview}
      <div class="iw-note">{zh ? "离线预览模式 · 当前操作不会写入本地金库" : "Offline preview mode · Changes will not persist"}</div>
    {/if}

    {#if topTab === "cxf"}
      <CxfMigrationPanel active={navigationStore.activeDrawer === "import_wizard" && !appState.locked} initialDirection={cxfDirection} />
    {:else if view === "history"}
      <div class="iw-body">
        <div class="iw-row">
          <span class="f-mono iw-count">{zh ? `共 ${vaultStore.importBatches.length} 批次` : `${vaultStore.importBatches.length} batches`}</span>
          <button class="btn btn-xs" disabled={busy === "history"} onclick={() => { void refreshHistory(); }}>{zh ? "刷新" : "Refresh"}</button>
        </div>
        {#if stepError}
          <div class="iw-err" role="alert">{stepError}</div>
        {/if}
        {#if vaultStore.importBatches.length === 0}
          <div class="iw-empty">{zh ? "暂无导入批次" : "No import batches yet"}</div>
        {:else}
          {#each vaultStore.importBatches as b (b.id)}
            <div class="iw-batch">
              <div class="iw-batch-head">
                <span class="f-mono iw-mono">{b.source_format}</span>
                <span class="tag {b.status === "committed" ? "tag-ok" : "tag-w"}">{b.status}</span>
                {#if b.can_rollback}
                  <button class="btn btn-xs btn-gold" disabled={busy === `rollback:${b.id}`} onclick={() => { void rollbackBatch(b.id); }}>{zh ? "整批回滚" : "Roll back batch"}</button>
                {/if}
              </div>
              <div class="f-mono iw-batch-stat">
                {zh ? `创建 ${b.created_count} · 更新 ${b.updated_count} · 跳过 ${b.skipped_count} · 失败 ${b.failed_count}` : `created ${b.created_count} · updated ${b.updated_count} · skipped ${b.skipped_count} · failed ${b.failed_count}`}
              </div>
              <div class="f-mono iw-batch-time">{new Date(b.created_at > 1e12 ? b.created_at : b.created_at * 1000).toLocaleString()}</div>
              {#if historyRollback && historyRollback.batchId === b.id}
                <div class="iw-rollback-res">
                  {zh
                    ? `已撤销新建 ${historyRollback.res.reverted_created} · 已撤销更新 ${historyRollback.res.reverted_updated} · 导入后被改跳过 ${historyRollback.res.skipped_modified_after_import} · 有依赖跳过 ${historyRollback.res.skipped_has_dependents}${historyRollback.res.already_rolled_back ? " · 已回滚过" : ""}`
                    : `reverted created ${historyRollback.res.reverted_created} · reverted updated ${historyRollback.res.reverted_updated} · modified-after-import skipped ${historyRollback.res.skipped_modified_after_import} · dependents skipped ${historyRollback.res.skipped_has_dependents}${historyRollback.res.already_rolled_back ? " · already rolled back" : ""}`}
                </div>
              {/if}
            </div>
          {/each}
        {/if}
      </div>
    {:else}
      <ol class="iw-steps" aria-label={zh ? "导入步骤" : "Import steps"}>
        {#each [1, 2] as n (n)}
          {@const visualStep = step === 1 ? 1 : 2}
          <li>
            <button class="iw-step" class:on={visualStep === n} class:done={visualStep > n || step === 5} disabled={n > visualStep} onclick={() => { if (n === 1) step = 1; }} aria-current={visualStep === n ? "step" : undefined}>
              <span class="f-mono">{n}</span>
              <span>{n === 1 ? (zh ? "选择或拖入文件" : "Pick or Drop File") : (zh ? "核对并一键导入" : "Review & Import")}</span>
            </button>
          </li>
        {/each}
      </ol>

      <div class="iw-body">
        {#if stepError}
          <div class="iw-err" role="alert">{stepError}</div>
        {/if}

        {#if step === 1}
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "来源格式" : "Source format"}</div>
            <div class="seg iw-formats" role="group" aria-label={zh ? "来源格式" : "Source format"}>
              {#each FORMATS as f (f)}
                <button class="seg-b" class:on={format === f} onclick={() => { formatTouched = true; if (format !== f) { clearKdbxCredentials(); probeRes = null; } format = f; }}>{formatLabel(f)}</button>
              {/each}
            </div>
          </section>
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "导入文件" : "Import file"}</div>
            <div class="iw-row">
              <input class="btn btn-xs iw-path" placeholder={zh ? "粘贴或选择文件路径" : "Paste or pick a file path"} bind:value={filePath} aria-label={zh ? "导入文件路径" : "Import file path"} />
              <button class="btn btn-xs" onclick={() => { void pickImportFile(); }}>{zh ? "选择导入文件" : "Pick file"}</button>
            </div>
            <div class="iw-hint">{zh ? "支持 CSV（.csv）、1Password（.1pux）、Bitwarden（.json）、Chrome（.csv）、KeePass（.kdbx）、Proton Pass（.json / .zip / .csv）文件，也可直接粘贴路径。" : "Supports CSV (.csv), 1Password (.1pux), Bitwarden (.json), Chrome (.csv), KeePass (.kdbx), and Proton Pass (.json / .zip / .csv) files, or paste a file path directly."}</div>
          </section>
          {#if format === "keepass_kdbx"}
            <section class="iw-sec">
              <div class="iw-sec-title">{zh ? "KeePass 解密凭据" : "KeePass decryption credentials"}</div>
              <div class="iw-row">
                <input class="btn btn-xs iw-path" type="password" autocomplete="off" placeholder={zh ? "数据库解密口令（可选）" : "Database passphrase (optional)"} bind:value={kdbxPassphrase} aria-label={zh ? "KeePass 解密口令" : "KeePass passphrase"} />
              </div>
              <div class="iw-row">
                <input class="btn btn-xs iw-path" placeholder={zh ? "密钥文件路径（可选）" : "Key file path (optional)"} bind:value={kdbxKeyFilePath} aria-label={zh ? "KeePass 密钥文件路径" : "KeePass key file path"} />
              </div>
              {#if needsKdbxCredentials}
                <div class="iw-hint">{zh ? "该 KeePass 数据库已加密：请输入解密口令或提供密钥文件后再次点击下一步。" : "This KeePass database is encrypted: enter a passphrase or key file path, then continue."}</div>
              {/if}
            </section>
          {/if}
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "标准模板" : "Standard template"}</div>
            <div class="iw-row">
              <button class="btn btn-xs" disabled={busy === "template"} onclick={() => { void downloadTemplate(); }}>{zh ? "下载标准模板" : "Download template"}</button>
              {#if templatePath}
                <span class="f-mono iw-path-label">{templatePath}</span>
                <button class="btn btn-xs" onclick={() => { void revealInFolder({ path: templatePath ?? "" }); }}>{zh ? "打开所在文件夹" : "Reveal in folder"}</button>
              {/if}
            </div>
            <div class="iw-hint">{zh ? "支持直接拖入或选择文件，自动识别表格、1Password、Bitwarden 与浏览器导出格式，敏感凭据全程本地掩码。" : "Drop or pick any CSV, 1Password, Bitwarden, or Chrome export. Format is detected automatically and secrets stay local."}</div>
          </section>
          <div class="iw-foot">
            <button class="btn btn-xs btn-gold" disabled={busy === "probe" || filePath.trim() === ""} onclick={() => { void probeNext(); }}>{busy === "probe" ? (zh ? "识别中…" : "Detecting…") : (zh ? "下一步：识别并核对" : "Next: Detect & Review")}</button>
          </div>
        {:else if step === 2}
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "字段映射" : "Field mapping"} <span class="f-mono iw-count">{zh ? `共 ${probeRes?.total_rows ?? 0} 行` : `${probeRes?.total_rows ?? 0} rows`}</span></div>
            {#if (probeRes?.warnings ?? []).length > 0}
              <div class="iw-hint">{(probeRes?.warnings ?? []).join(" / ")}</div>
            {/if}
            {#each mappings as m, i (m.source_column)}
              <div class="iw-map-row">
                <span class="f-mono iw-col">{m.source_column}</span>
                <AnchoredSelect
                  class="iw-select"
                  size="sm"
                  options={TARGET_FIELDS.map((f) => ({ value: f, label: targetFieldLabel(f) }))}
                  value={m.target_field}
                  ariaLabel={zh ? `目标字段：${m.source_column}` : `Target field for ${m.source_column}`}
                  onchange={(v) => { mappings[i] = { source_column: mappings[i].source_column, target_field: v as ImportTargetField }; }}
                />
                <span class="f-mono iw-sample">{maskIfSensitive(m.target_field, (probeRes?.sample_rows[0]?.cells ?? {})[m.source_column] ?? "—")}</span>
                {#if m.target_field === "ignore"}
                  <span class="tag tag-r">{zh ? "未匹配" : "unmapped"}</span>
                {/if}
              </div>
            {/each}
            {#if allIgnored}
              <div class="iw-err" role="alert">{zh ? "全部列均为忽略：请对照模板列名（display_name / username / email / password / login_url / group_name）重新映射。" : "All columns ignored: remap against template columns (display_name / username / email / password / login_url / group_name)."}</div>
            {/if}
          </section>
          <div class="iw-foot">
            <button class="btn btn-xs" onclick={() => { step = 1; }}>{zh ? "上一步" : "Back"}</button>
            <button class="btn btn-xs btn-gold" disabled={busy === "preview" || allIgnored} onclick={() => { void previewNext(); }}>{busy === "preview" ? (zh ? "预检中" : "Previewing") : (zh ? "下一步：去重与预检" : "Next: dedup and preview")}</button>
          </div>
        {:else if step === 3}
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "去重与冲突预检" : "Dedup and conflict preview"}</div>
            <div class="f-mono iw-count">
              {zh
                ? `完全重复 ${preview?.clusters.exact_duplicate_count ?? 0} · 同账号异密码 ${preview?.clusters.same_account_diff_password_count ?? 0} · 同地址异主体 ${preview?.clusters.same_address_diff_person_count ?? 0}`
                : `exact ${preview?.clusters.exact_duplicate_count ?? 0} · same-account ${preview?.clusters.same_account_diff_password_count ?? 0} · same-address ${preview?.clusters.same_address_diff_person_count ?? 0}`}
            </div>
            {#if (preview?.validation_errors ?? []).length > 0}
              <button type="button" class="iw-err iw-err-link" aria-live="polite" onclick={() => { step = 4; }}>
                <span>{zh ? `发现 ${preview?.validation_errors.length ?? 0} 行数据格式校验未通过` : `${preview?.validation_errors.length ?? 0} rows failed validation`}</span>
                <span class="f-mono">{zh ? "查看错误明细 →" : "Inspect rows →"}</span>
              </button>
            {/if}
            {#each clusterGroups as g (g.kind)}
              <div class="iw-cluster">
                <div class="iw-cluster-head">
                  <span class={g.kind === "same_address_diff_person" ? "tag tag-r" : "tag tag-w"}>{g.kind === "same_address_diff_person" ? (zh ? "高危" : "high risk") : (zh ? "注意" : "notice")}</span>
                  <strong>{zh ? KIND_META[g.kind].zh : KIND_META[g.kind].en}</strong>
                  <span class="f-mono iw-count">{g.items.length}</span>
                </div>
                <div class="iw-row">
                  <span class="iw-label">{zh ? "一键批量策略" : "Bulk policy"}</span>
                  {#each KIND_QUICK[g.kind] as p (p)}
                    <button class="btn btn-xs" onclick={() => setKindPolicy(g.kind, p)}>{policyLabel(p)}</button>
                  {/each}
                </div>
                {#each g.items as c (c.cluster_id)}
                  <div class="iw-cluster-item">
                    <button class="lnk btn-xs iw-toggle" onclick={() => toggleCluster(c.cluster_id)} aria-expanded={expandedClusters.includes(c.cluster_id)}>
                      {expandedClusters.includes(c.cluster_id) ? (zh ? "收起行明细" : "Hide rows") : (zh ? "展开行明细" : "Show rows")}
                    </button>
                    <span class="iw-summary">{c.summary}</span>
                    {#if c.existing_display_name}<span class="f-mono iw-count">{c.existing_display_name}</span>{/if}
                    <AnchoredSelect
                      class="iw-select"
                      size="sm"
                      options={ALL_POLICIES.map((p) => ({ value: p, label: policyLabel(p) }))}
                      value={clusterPolicies[c.cluster_id] ?? c.suggested_policy}
                      ariaLabel={zh ? `聚类策略：${c.cluster_id}` : `Cluster policy: ${c.cluster_id}`}
                      onchange={(v) => { clusterPolicies = { ...clusterPolicies, [c.cluster_id]: v as ImportConflictPolicy }; }}
                    />
                    {#if expandedClusters.includes(c.cluster_id)}
                      <div class="iw-rows">
                        {#each c.row_numbers as rn (rn)}
                          <div class="iw-row">
                            <span class="f-mono iw-count">{zh ? `行 ${rn}` : `row ${rn}`}</span>
                            <AnchoredSelect
                              class="iw-select"
                              size="sm"
                              options={ALL_POLICIES.map((p) => ({ value: p, label: policyLabel(p) }))}
                              value={rowOverrides[String(rn)] ?? clusterPolicies[c.cluster_id] ?? c.suggested_policy}
                              ariaLabel={zh ? `行 ${rn} 覆盖策略` : `Row ${rn} override`}
                              onchange={(v) => { rowOverrides = { ...rowOverrides, [String(rn)]: v as ImportConflictPolicy }; }}
                            />
                          </div>
                        {/each}
                      </div>
                    {/if}
                  </div>
                {/each}
              </div>
            {/each}
          </section>
          <div class="iw-foot">
            <button class="btn btn-xs" onclick={() => { step = 2; }}>{zh ? "上一步" : "Back"}</button>
            <button class="btn btn-xs btn-gold" onclick={() => { step = 4; }}>{zh ? "下一步：预览与试运行" : "Next: preview and dry run"}</button>
          </div>
        {:else if step === 4}
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "实体分布" : "Entity breakdown"}</div>
            <div class="f-mono iw-count">
              {zh
                ? `账号 ${preview?.entity_breakdown.accounts ?? 0} · 卡片 ${preview?.entity_breakdown.cards ?? 0} · 地址 ${preview?.entity_breakdown.addresses ?? 0} · 主体 ${preview?.entity_breakdown.identities ?? 0} · 预计新建分组 ${preview?.entity_breakdown.groups_to_create ?? 0}`
                : `accounts ${preview?.entity_breakdown.accounts ?? 0} · cards ${preview?.entity_breakdown.cards ?? 0} · addresses ${preview?.entity_breakdown.addresses ?? 0} · identities ${preview?.entity_breakdown.identities ?? 0} · groups to create ${preview?.entity_breakdown.groups_to_create ?? 0}`}
            </div>
            <div class="iw-row">
              <span class="iw-label">{zh ? "默认目标分组" : "Default group"}</span>
              <AnchoredSelect
                class="iw-select"
                size="sm"
                options={[
                  { value: "", label: zh ? "不指定" : "Unspecified" },
                  ...vaultStore.groups.map((g) => ({ value: g.id, label: g.name })),
                ]}
                bind:value={defaultGroupId}
                ariaLabel={zh ? "默认目标分组" : "Default target group"}
              />
            </div>
          </section>
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "预览行（勾选排除）" : "Preview rows (check to exclude)"} <span class="f-mono iw-count">{zh ? `纳入 ${includedCount} / 共 ${preview?.preview_items.length ?? 0}` : `${includedCount} in / ${preview?.preview_items.length ?? 0} total`}</span></div>
            {#each preview?.preview_items ?? [] as row (row.row_number)}
              <label class="iw-preview-row">
                <input type="checkbox" checked={excluded.includes(row.row_number)} onchange={() => toggleExclude(row.row_number)} aria-label={zh ? `排除行 ${row.row_number}` : `Exclude row ${row.row_number}`} />
                <span class="f-mono iw-count">{row.row_number}</span>
                <span class="iw-preview-main">
                  <span>{row.display_name}</span>
                  <span class="f-mono iw-count">{entityTypeLabel(row.entity_type)} · {row.masked_summary}</span>
                </span>
                {#if row.cluster_kind}
                  <span class={row.cluster_kind === "same_address_diff_person" ? "tag tag-r" : "tag tag-w"}>{zh ? KIND_META[row.cluster_kind].zh : KIND_META[row.cluster_kind].en}</span>
                {/if}
                {#if row.splits_address || row.splits_card || row.splits_identity}
                  <span class="tag">{zh ? "拆分" : "split"}</span>
                {/if}
                <span class="f-mono iw-count">+{row.will_create_count}/~{row.will_update_count}</span>
              </label>
            {/each}
          </section>
          <details class="iw-adv">
            <summary>{zh ? "高级选项：字段映射与冲突策略（默认已自动匹配）" : "Advanced: Field Mapping & Dedup Policy (Auto-matched)"}</summary>
            <div class="iw-adv-body">
              <div class="iw-row">
                <button class="btn btn-xs" onclick={() => { step = 2; }}>{zh ? "调整字段映射" : "Edit Field Mapping"}</button>
                <button class="btn btn-xs" onclick={() => { step = 3; }}>{zh ? "调整去重策略" : "Edit Dedup Policy"}</button>
              </div>
            </div>
          </details>
          <div class="iw-foot">
            <button class="btn btn-xs" onclick={() => { step = 1; }}>{zh ? "重新选文件" : "Back"}</button>
            <button class="btn btn-xs btn-gold" disabled={busy === "commit"} onclick={() => { void commitNow(); }}>{busy === "commit" ? (zh ? "导入中…" : "Importing…") : (zh ? "一键确认导入" : "Confirm Import")}</button>
          </div>
        {:else}
          <section class="iw-sec">
            <div class="iw-sec-title">{zh ? "执行结果" : "Result"}</div>
            <div class="f-mono iw-count">
              {zh
                ? `成功 ${ (commitRes?.created_count ?? 0) + (commitRes?.updated_count ?? 0) }（创建 ${commitRes?.created_count ?? 0} · 更新 ${commitRes?.updated_count ?? 0}） · 跳过 ${commitRes?.skipped_count ?? 0} · 失败 ${commitRes?.failed_count ?? 0}`
                : `ok ${(commitRes?.created_count ?? 0) + (commitRes?.updated_count ?? 0)} (created ${commitRes?.created_count ?? 0} · updated ${commitRes?.updated_count ?? 0}) · skipped ${commitRes?.skipped_count ?? 0} · failed ${commitRes?.failed_count ?? 0}`}
            </div>
            {#if undoSecs > 0 && !undoResult}
              <div class="iw-undo" role="status">
                <span>{zh ? `一键撤销本次导入（剩余 ${undoSecs}s）` : `Undo this import (${undoSecs}s left)`}</span>
                <button class="btn btn-xs btn-gold" disabled={busy === "rollback"} onclick={() => { void undoCommit(); }}>{zh ? "撤销导入" : "Undo import"}</button>
              </div>
            {:else if !undoResult}
              <div class="iw-hint">{zh ? "撤销窗口已过，仍可在「导入历史与回滚」中随时回滚。" : "Undo window passed; you can still roll back under History and rollback."}</div>
            {/if}
            {#if undoResult}
              <div class="iw-rollback-res">
                {zh
                  ? `已撤销新建 ${undoResult.reverted_created} · 已撤销更新 ${undoResult.reverted_updated} · 导入后被改跳过 ${undoResult.skipped_modified_after_import} · 有依赖跳过 ${undoResult.skipped_has_dependents}${undoResult.already_rolled_back ? " · 已回滚过" : ""}`
                  : `reverted created ${undoResult.reverted_created} · reverted updated ${undoResult.reverted_updated} · modified-after-import skipped ${undoResult.skipped_modified_after_import} · dependents skipped ${undoResult.skipped_has_dependents}${undoResult.already_rolled_back ? " · already rolled back" : ""}`}
              </div>
            {/if}
          </section>
          {#if day1Summary}
            <section class="iw-sec iw-day1-card" data-import-day1-summary="true" aria-label={zh ? "首日资产诊断摘要" : "Day-1 Asset Diagnostic Summary"}>
              <div class="iw-sec-title">{zh ? "首日资产诊断摘要" : "Day-1 Diagnostic Summary"}</div>
              <div class="iw-day1-grid">
                <div class="iw-day1-stat">
                  <span class="iw-day1-k">{zh ? "已匹配 2026 平台政策" : "2026 Policies Matched"}</span>
                  <strong class="iw-day1-v f-mono">{day1Summary.matchedPolicies}</strong>
                </div>
                <div class="iw-day1-stat" class:is-warn={day1Summary.highRiskCount > 0}>
                  <span class="iw-day1-k">{zh ? "检出高危风险项" : "High-Risk Items"}</span>
                  <strong class="iw-day1-v f-mono">{day1Summary.highRiskCount}</strong>
                </div>
                <div class="iw-day1-stat">
                  <span class="iw-day1-k">{zh ? "识别常见付费服务线索" : "Paid Service Clues"}</span>
                  <strong class="iw-day1-v f-mono">{day1Summary.paidServiceClues}</strong>
                </div>
              </div>
              {#if day1Summary.hasBreakdown}
                <div class="iw-day1-note f-mono">
                  {zh
                    ? `含弱密码 ${day1Summary.weakCount} · 密码复用 ${day1Summary.reusedCount} · 强风控平台 ${day1Summary.riskPlatformCount}`
                    : `Weak ${day1Summary.weakCount} · Reused ${day1Summary.reusedCount} · High-risk platforms ${day1Summary.riskPlatformCount}`}
                </div>
              {/if}
              <div class="iw-day1-note">
                {zh
                  ? "全部指标基于刚落盘的本地加密实体实时计算；付费线索仅供提示，不会私自写入账本。"
                  : "Calculated locally from your imported records; paid clues are read-only hints."}
              </div>
              <div class="iw-row">
                {#if day1Summary.highRiskCount > 0}
                  <button
                    type="button"
                    class="btn btn-xs btn-gold"
                    onclick={() => {
                      closeDrawer(true);
                      openSecurityAudit();
                    }}
                  >
                    {zh ? "处理风险" : "Fix Risks"}
                  </button>
                {/if}
                <button
                  type="button"
                  class="btn btn-xs"
                  onclick={() => {
                    closeDrawer(true);
                    appState.page = "vault";
                  }}
                >
                  {zh ? "查看资产" : "View Vault"}
                </button>
              </div>
            </section>
          {/if}
          {#if (commitRes?.failed_rows ?? []).length > 0}
            <section class="iw-sec">
              <div class="iw-sec-title">{zh ? "失败行（已脱敏）" : "Failed rows (masked)"}</div>
              {#each commitRes?.failed_rows ?? [] as f (f.row_number)}
                <div class="iw-fail">
                  <span class="f-mono iw-count">{zh ? `行 ${f.row_number}` : `row ${f.row_number}`}</span>
                  <span class="f-mono iw-count">{f.field_name} · {f.error_code}</span>
                  <span>{f.message}</span>
                  <span class="iw-hint">{f.suggestion}</span>
                </div>
              {/each}
              <div class="iw-row">
                <button class="btn btn-xs" disabled={busy === "export"} onclick={() => { void exportFailed(); }}>{zh ? "导出失败行 CSV" : "Export failed rows CSV"}</button>
                {#if failedExportPath}
                  <button class="btn btn-xs" onclick={() => { void revealInFolder({ path: failedExportPath ?? "" }); }}>{zh ? "打开所在文件夹" : "Reveal in folder"}</button>
                {/if}
              </div>
            </section>
          {/if}
          <div class="iw-foot">
            <button class="btn btn-xs" onclick={() => { view = "history"; void refreshHistory(); }}>{zh ? "查看导入历史" : "View history"}</button>
            <button class="btn btn-xs" onclick={() => closeDrawer(true)}>{zh ? "完成" : "Done"}</button>
          </div>
        {/if}
      </div>
    {/if}
  </aside>
{/if}

<style>
  .drawer-scrim {
    position: fixed; inset: 0;
    background: rgba(0, 0, 0, 0.55); z-index: 160;
  }
  .iw-day1-card {
    background: var(--bg-2);
    border: 1px solid var(--l-g);
    border-radius: 10px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .iw-day1-grid {
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 8px;
  }
  .iw-day1-stat {
    display: flex;
    flex-direction: column;
    gap: 4px;
    padding: 8px 10px;
    border-radius: 7px;
    background: var(--bg-1);
    border: 1px solid var(--l-1);
  }
  .iw-day1-stat.is-warn {
    border-color: var(--l-g);
  }
  .iw-day1-k {
    font-size: 11px;
    color: var(--t-3);
    line-height: 1.3;
  }
  .iw-day1-v {
    font-size: 18px;
    font-weight: 600;
    color: var(--t-1);
    font-variant-numeric: tabular-nums;
  }
  .iw-day1-stat.is-warn .iw-day1-v {
    color: var(--gold);
  }
  .iw-day1-note {
    font-size: 11px;
    color: var(--t-3);
    line-height: 1.45;
  }
  .import-drawer {
    position: fixed; top: 44px; right: 0; bottom: 28px; width: min(680px, 92vw);
    background: var(--bg-1); border-left: 1px solid var(--l-1);
    display: flex; flex-direction: column; z-index: 161;
    overflow-x: hidden;
  }
  .iw-head {
    min-height: 40px; display: flex; align-items: center; justify-content: space-between;
    gap: 8px; padding: 4px 12px; border-bottom: 1px solid var(--l-1); flex: none; flex-wrap: wrap;
  }
  .iw-title { display: flex; align-items: baseline; gap: 8px; min-width: 0; }
  .iw-title strong { font-size: 13px; color: var(--t-1); }
  .iw-sub { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }
  .iw-head-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .iw-track-tabs {
    display: flex; align-items: center; padding: 2px 12px 0;
    border-bottom: 1px solid var(--l-1); flex: none; min-width: 0;
  }
  .iw-note {
    padding: 5px 12px; border-bottom: 1px solid var(--l-1);
    font-size: 11.5px; line-height: 1.45; color: var(--t-3); background: var(--bg-0);
  }
  .iw-steps {
    display: flex; gap: 4px; list-style: none; margin: 0; padding: 8px 12px;
    border-bottom: 1px solid var(--l-1); flex: none; overflow-x: auto;
  }
  .iw-step {
    display: inline-flex; align-items: center; gap: 5px; padding: 3px 9px;
    border: 1px solid var(--l-1); border-radius: 7px; background: transparent;
    color: var(--t-4); font-size: 11.5px; line-height: 1.45; cursor: pointer; white-space: nowrap;
  }
  .iw-step:disabled { cursor: default; }
  .iw-step.on { color: var(--gold); border-color: var(--l-g); background: var(--act); font-weight: 600; }
  .iw-step.done { color: var(--t-2); }
  .iw-body { overflow-y: auto; overflow-x: hidden; padding: 10px 12px 16px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
  .iw-sec { display: flex; flex-direction: column; gap: 7px; min-width: 0; }
  .iw-sec-title { font-size: 0.95rem; font-weight: 600; font-family: var(--font-sans); color: var(--t-1); }
  .iw-adv { border: 1px solid var(--l-1); border-radius: 7px; padding: 8px 10px; background: var(--bg-0); }
  .iw-adv summary { font-size: 0.85rem; color: var(--t-3); cursor: pointer; }
  .iw-adv-body { padding-top: 8px; }
  .iw-row { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; min-width: 0; }
  .iw-label { font-size: 12.5px; color: var(--t-2); line-height: 1.45; }
  .iw-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.55; overflow-wrap: anywhere; }
  .iw-count { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }
  .iw-mono { font-size: 11.5px; color: var(--t-2); line-height: 1.45; overflow-wrap: anywhere; }
  .iw-err {
    border: 1px solid var(--err); border-radius: 7px; padding: 6px 9px;
    font-size: 12px; line-height: 1.5; color: var(--err); overflow-wrap: anywhere;
  }
  .iw-empty { font-size: 12.5px; color: var(--t-4); line-height: 1.45; padding: 12px 0; }
  .iw-path { flex: 1; min-width: 140px; }
  .iw-path-label { max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .iw-formats { flex-wrap: wrap; }
  .iw-map-row {
    display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
    padding: 5px 0; border-bottom: 1px solid var(--l-1); min-width: 0;
  }
  .iw-col { font-size: 11.5px; color: var(--t-2); line-height: 1.45; min-width: 90px; overflow-wrap: anywhere; }
  :global(.iw-select) { max-width: 100%; }
  .iw-sample { font-size: 11.5px; color: var(--t-4); line-height: 1.45; overflow-wrap: anywhere; }
  .iw-cluster { border-top: 1px solid var(--l-1); padding-top: 8px; display: flex; flex-direction: column; gap: 7px; }
  .iw-cluster-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; font-size: 12.5px; color: var(--t-1); line-height: 1.45; }
  .iw-cluster-item {
    display: flex; align-items: center; gap: 6px; flex-wrap: wrap;
    padding: 6px 0; border-top: 1px solid var(--l-1); min-width: 0;
  }
  .iw-toggle { flex-shrink: 0; }
  .iw-summary { font-size: 12px; color: var(--t-2); line-height: 1.45; flex: 1; min-width: 120px; overflow-wrap: anywhere; }
  .iw-rows { display: flex; flex-direction: column; gap: 4px; flex-basis: 100%; padding-left: 8px; }
  .iw-preview-row {
    display: flex; align-items: center; gap: 7px; padding: 5px 0;
    border-bottom: 1px solid var(--l-1); cursor: pointer; min-width: 0;
  }
  .iw-preview-main { display: flex; flex-direction: column; gap: 1px; flex: 1; min-width: 0; font-size: 12.5px; color: var(--t-1); line-height: 1.45; overflow-wrap: anywhere; }
  .iw-batch { border-top: 1px solid var(--l-1); padding: 8px 0; display: flex; flex-direction: column; gap: 4px; min-width: 0; }
  .iw-batch-head { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
  .iw-batch-stat { font-size: 11.5px; color: var(--t-3); line-height: 1.45; overflow-wrap: anywhere; }
  .iw-batch-time { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }
  .iw-rollback-res { font-size: 11.5px; color: var(--t-2); line-height: 1.55; overflow-wrap: anywhere; }
  .iw-undo {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;
    border: 1px solid var(--l-g); border-radius: 7px; background: var(--act);
    padding: 7px 9px; font-size: 12.5px; color: var(--t-1); line-height: 1.45;
  }
  .iw-fail { display: flex; flex-direction: column; gap: 2px; padding: 6px 0; border-top: 1px solid var(--l-1); font-size: 12px; color: var(--t-2); line-height: 1.5; min-width: 0; overflow-wrap: anywhere; }
  .iw-foot { display: flex; align-items: center; justify-content: flex-end; gap: 6px; flex-wrap: wrap; padding-top: 4px; }
  .btn:disabled { background: var(--bg-2); color: var(--t-4); border-color: var(--l-1); cursor: default; }
</style>
