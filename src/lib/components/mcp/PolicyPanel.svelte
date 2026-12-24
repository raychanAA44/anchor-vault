<!-- Wave R4-13 · 平台政策动态更新引擎面板（挂载于 IdeConsole 外部协议侧栏）
     安全与视觉约束：
     - 物理区分官方事实（official_fact）与用户实测覆写（user_override）；
     - 全防窥态禁止外部刷新、编辑覆写与导入离线包；
     - 纯语义色 Token、零 Emoji、零 transition: all、零 backdrop-filter。
-->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import {
    exportPolicyPack,
    extractPolicyErrorMessage,
    importPolicyPack,
    listPolicies,
    listPolicyImpacted,
    setPolicyUserOverride,
    type PlatformPolicyViewDto,
    type PolicyImpactedEntityDto,
  } from "../../ipc/policyBridge";
  import RuleToggleList, { type RuleToggleItem } from "../policy/RuleToggleList.svelte";

  let policies = $state<PlatformPolicyViewDto[]>([]);
  let selectedId = $state<string | null>(null);
  let impacted = $state<PolicyImpactedEntityDto[]>([]);
  let overrideDraft = $state<string>("{}");
  let packImportText = $state<string>("");
  let showPackBox = $state(false);
  let loading = $state(false);
  let busySave = $state(false);
  let busyPack = $state(false);
  let panelError = $state<string | null>(null);
  let fileInputEl = $state<HTMLInputElement | null>(null);
  let policyNewKey = $state<string | null>(null);
  let policyNewTimer = 0;

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const selectedPolicy = $derived(
    policies.find((p) => p.platform_id === selectedId) ?? policies[0] ?? null,
  );
  const staleCount = $derived(policies.filter((p) => p.is_stale).length);
  const isDraftDirty = $derived(
    overrideDraft !== JSON.stringify(selectedPolicy?.user_override ?? {}, null, 2) ||
      (showPackBox && packImportText.trim().length > 0),
  );

  function formatSeverityLabel(sev: string): string {
    const s = sev.toLowerCase();
    if (s === "critical" || s === "high") return zh ? "高" : "High";
    if (s === "medium") return zh ? "中" : "Medium";
    return zh ? "低" : "Low";
  }

  const mergedEntries = $derived.by(() => {
    const p = selectedPolicy;
    if (!p) return [] as { key: string; value: string; provenance: string; officialVal?: string }[];
    const merged = p.merged_fact ?? {};
    const official = p.official_fact ?? {};
    const prov = p.field_provenance ?? {};
    return Object.keys(merged)
      .sort()
      .map((key) => ({
        key,
        value: formatVal(merged[key]),
        provenance: prov[key] ?? "official",
        officialVal: key in official ? formatVal(official[key]) : undefined,
      }));
  });

  function formatVal(v: unknown): string {
    if (v === null || v === undefined) return "null";
    if (typeof v === "string") return v;
    if (typeof v === "number" || typeof v === "boolean") return String(v);
    try {
      return JSON.stringify(v);
    } catch {
      return String(v);
    }
  }

  // W2-02：布尔策略项即开关（merged 反映覆写后现行值，切换即回写 overrideDraft 草稿）
  const policySwitchItems = $derived.by<RuleToggleItem[]>(() => {
    const p = selectedPolicy;
    if (!p) return [];
    const merged = p.merged_fact ?? {};
    const official = p.official_fact ?? {};
    const prov = p.field_provenance ?? {};
    let draftOverride: Record<string, unknown> = {};
    try {
      const parsedDraft: unknown = JSON.parse(overrideDraft.trim() || "{}");
      if (parsedDraft && typeof parsedDraft === "object" && !Array.isArray(parsedDraft)) {
        draftOverride = parsedDraft as Record<string, unknown>;
      }
    } catch {
      draftOverride = {};
    }
    return Object.keys(merged)
      .filter((key) => typeof merged[key] === "boolean" || typeof draftOverride[key] === "boolean")
      .sort()
      .map((key) => ({
        id: key,
        title: key,
        enabled: key in draftOverride ? Boolean(draftOverride[key]) : Boolean(merged[key]),
        isNew: policyNewKey === key,
        conditions: [
          key in draftOverride || prov[key] === "user_override"
            ? zh
              ? "用户覆写"
              : "Override"
            : zh
              ? "官方事实"
              : "Official",
        ],
        meta:
          key in official
            ? `${zh ? "官方值" : "Official"}: ${String(official[key])}`
            : undefined,
      }));
  });

  function handlePolicyToggle(item: RuleToggleItem, nextEnabled: boolean): void {
    if (busySave || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("切换策略开关", "Toggle policy switch");
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(overrideDraft.trim() || "{}");
    } catch {
      panelError = zh ? "用户覆写 JSON 语法无效，无法切换开关" : "Invalid override JSON; cannot toggle";
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      panelError = zh ? "用户覆写必须为 JSON 对象" : "User override must be a JSON object";
      return;
    }
    (parsed as Record<string, unknown>)[item.id] = nextEnabled;
    overrideDraft = JSON.stringify(parsed, null, 2);
    policyNewKey = item.id;
    window.clearTimeout(policyNewTimer);
    policyNewTimer = window.setTimeout(() => {
      policyNewKey = null;
    }, 360);
  }

  onDestroy(() => {
    window.clearTimeout(policyNewTimer);
  });

  function selectPlatform(p: PlatformPolicyViewDto): void {
    selectedId = p.platform_id;
    overrideDraft = JSON.stringify(p.user_override ?? {}, null, 2);
    void loadImpacted(p.platform_id);
  }

  async function loadImpacted(platformId?: string): Promise<void> {
    if (appState.locked) {
      impacted = [];
      return;
    }
    try {
      impacted = await listPolicyImpacted(platformId);
    } catch {
      impacted = [];
    }
  }

  async function refreshAll(): Promise<void> {
    if (appState.locked) {
      policies = [];
      impacted = [];
      return;
    }
    loading = true;
    panelError = null;
    try {
      const list = await listPolicies();
      policies = list;
      const active =
        list.find((p) => p.platform_id === selectedId) ?? list[0] ?? null;
      if (active) {
        selectedId = active.platform_id;
        overrideDraft = JSON.stringify(active.user_override ?? {}, null, 2);
        await loadImpacted(active.platform_id);
      } else {
        impacted = [];
      }
    } catch (err) {
      panelError = extractPolicyErrorMessage(
        err,
        zh ? "读取平台政策列表失败" : "Failed to load platform policies",
      );
    } finally {
      loading = false;
    }
  }

  async function handleSaveOverride(): Promise<void> {
    if (!selectedPolicy || busySave || appState.locked) return;
    if (fullMaskBlocked) {
      panelError = zh
        ? "防窥模式已暂停编辑与保存用户覆写"
        : "Privacy mask pauses editing and saving user overrides";
      showPrivacyMaskBlockedToast("保存覆写", "Save override");
      return;
    }
    panelError = null;
    let parsed: unknown;
    try {
      parsed = JSON.parse(overrideDraft.trim() || "{}");
    } catch {
      panelError = zh ? "用户覆写 JSON 语法无效" : "Invalid JSON in user override";
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      panelError = zh ? "用户覆写必须为 JSON 对象" : "User override must be a JSON object";
      return;
    }
    busySave = true;
    try {
      const updated = await setPolicyUserOverride({
        platform_id: selectedPolicy.platform_id,
        overrides: parsed as Record<string, unknown>,
        merge: false,
      });
      policies = policies.map((p) =>
        p.platform_id === updated.platform_id ? updated : p,
      );
      overrideDraft = JSON.stringify(updated.user_override ?? {}, null, 2);
      await loadImpacted(updated.platform_id);
      showToast(
        zh
          ? `已保存 ${updated.display_name} 用户覆写层（官方事实保持不变）`
          : `Saved user override for ${updated.display_name}`,
      );
    } catch (err) {
      panelError = extractPolicyErrorMessage(
        err,
        zh ? "保存用户覆写失败" : "Failed to save user override",
      );
    } finally {
      busySave = false;
    }
  }

  async function handleExportPack(): Promise<void> {
    if (busyPack || appState.locked) return;
    busyPack = true;
    panelError = null;
    try {
      const resp = await exportPolicyPack();
      const blob = new Blob([resp.pack_json], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `anchor-vault-policies-${new Date().toISOString().slice(0, 10)}.policy.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast(
        zh
          ? `已导出 ${resp.policy_count} 条平台政策离线包（SHA-256: ${resp.sha256.slice(0, 12)}）`
          : `Exported ${resp.policy_count} policies (SHA-256: ${resp.sha256.slice(0, 12)})`,
      );
    } catch (err) {
      panelError = extractPolicyErrorMessage(
        err,
        zh ? "导出离线政策包失败" : "Failed to export policy pack",
      );
    } finally {
      busyPack = false;
    }
  }

  async function handleImportPack(rawJson?: string): Promise<void> {
    if (busyPack || appState.locked) return;
    if (fullMaskBlocked) {
      panelError = zh
        ? "全防窥遮蔽态已阻断导入离线政策包"
        : "Import blocked in full privacy mask";
      showPrivacyMaskBlockedToast("导入政策包", "Import policy pack");
      return;
    }
    const content = (rawJson ?? packImportText).trim();
    if (!content) {
      panelError = zh ? "请先粘贴或选择 .policy.json 离线包" : "Paste or select a .policy.json pack";
      return;
    }
    busyPack = true;
    panelError = null;
    try {
      const resp = await importPolicyPack(content);
      packImportText = "";
      showPackBox = false;
      await refreshAll();
      showToast(
        zh
          ? `已导入 ${resp.imported_count} 条政策（跳过 ${resp.skipped_count} 条，SHA-256 校验通过）`
          : `Imported ${resp.imported_count} policies (skipped ${resp.skipped_count})`,
      );
    } catch (err) {
      panelError = extractPolicyErrorMessage(
        err,
        zh ? "导入离线政策包失败" : "Failed to import policy pack",
      );
    } finally {
      busyPack = false;
    }
  }

  async function handleFileSelected(ev: Event): Promise<void> {
    const input = ev.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = "";
    if (!file) return;
    const text = await file.text();
    await handleImportPack(text);
  }

  $effect(() => {
    if (appState.locked) {
      policies = [];
      impacted = [];
      selectedId = null;
      overrideDraft = "{}";
      packImportText = "";
      showPackBox = false;
      panelError = null;
    } else {
      void refreshAll();
    }
  });

  onMount(() =>
    registerDirtyGuard(
      "policy-panel-draft",
      zh ? "平台政策草稿" : "Platform Policy Draft",
      () => isDraftDirty,
    ),
  );
</script>

<section class="pp-wrap" aria-label={zh ? "平台政策引擎面板" : "Platform Policy Panel"}>
  <header class="pp-head">
    <div class="pp-title-col">
      <span class="pp-title">{zh ? "平台政策引擎" : "Platform Policies"}</span>
      <span class="pp-sub f-mono">
        {zh
          ? `${policies.length} 个平台 · 过期需核验 ${staleCount}`
          : `${policies.length} platforms · stale ${staleCount}`}
      </span>
    </div>
    <div class="pp-head-acts">
      <button
        type="button"
        class="btn btn-xs"
        disabled={loading || fullMaskBlocked || appState.locked}
        onclick={() => { void refreshAll(); }}
      >
        {zh ? "刷新" : "Refresh"}
      </button>
      <button
        type="button"
        class="btn btn-xs"
        disabled={busyPack || appState.locked}
        onclick={() => { void handleExportPack(); }}
      >
        {zh ? "导出包" : "Export"}
      </button>
      <button
        type="button"
        class="btn btn-xs"
        disabled={busyPack || fullMaskBlocked || appState.locked}
        onclick={() => { showPackBox = !showPackBox; }}
      >
        {zh ? "导入包" : "Import"}
      </button>
    </div>
  </header>

  {#if fullMaskBlocked}
    <div class="pp-mask-warn f-mono" role="alert" data-error-code="PRIVACY_MASK_BLOCKED" style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
      <span>
        {zh
          ? "防窥模式已暂停外部刷新与离线政策包导入（仍可只读查看）"
          : "Privacy mask pauses external refresh and policy pack import (read-only allowed)"}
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
    <div class="pp-err f-mono" role="alert">{panelError}</div>
  {/if}

  {#if showPackBox && !fullMaskBlocked}
    <div class="pp-pack-box">
      <div class="pp-pack-head">
        <span class="f-mono">{zh ? "导入 .policy.json 离线包（SHA-256 校验）" : "Import .policy.json pack (SHA-256 verified)"}</span>
        <button
          type="button"
          class="btn btn-xs"
          onclick={() => { fileInputEl?.click(); }}
        >
          {zh ? "选择文件" : "Choose File"}
        </button>
        <input
          bind:this={fileInputEl}
          type="file"
          accept=".json,.policy.json"
          class="pp-file-hidden"
          onchange={(e) => { void handleFileSelected(e); }}
        />
      </div>
      <textarea
        class="pp-textarea f-mono"
        rows="4"
        placeholder={zh ? "粘贴离线政策包 JSON 内容..." : "Paste offline policy pack JSON..."}
        bind:value={packImportText}
      ></textarea>
      <div class="pp-pack-acts">
        <button
          type="button"
          class="btn btn-xs btn-gold"
          disabled={busyPack}
          onclick={() => { void handleImportPack(); }}
        >
          {zh ? "确认导入" : "Import"}
        </button>
        <button type="button" class="btn btn-xs" onclick={() => { showPackBox = false; }}>
          {zh ? "取消" : "Cancel"}
        </button>
      </div>
    </div>
  {/if}

  <!-- 平台列表 -->
  <div class="pp-chips" role="listbox" aria-label={zh ? "平台列表" : "Platforms"}>
    {#each policies as p (p.platform_id)}
      <button
        type="button"
        role="option"
        aria-selected={selectedPolicy?.platform_id === p.platform_id}
        class="pp-chip f-mono"
        class:on={selectedPolicy?.platform_id === p.platform_id}
        onclick={() => selectPlatform(p)}
      >
        <span>{p.display_name}</span>
        {#if p.is_stale}
          <span class="pp-stale">{zh ? "待核验" : "stale"}</span>
        {/if}
      </button>
    {/each}
  </div>

  {#if selectedPolicy}
    <!-- 合并视图：官方事实 vs 用户覆写 -->
    <div class="pp-sec">
      <div class="pp-sec-head f-mono">
        <span>{selectedPolicy.display_name} · {selectedPolicy.published_date}</span>
        <span class="pp-domains">{selectedPolicy.domains.join(", ")}</span>
      </div>
      <div class="pp-fact-list">
        {#each mergedEntries as item (item.key)}
          <div class="pp-fact-row">
            <div class="pp-fact-key f-mono">
              <span>{item.key}</span>
              <span
                class="pp-prov"
                class:override={item.provenance === "user_override"}
              >
                {item.provenance === "user_override"
                  ? (zh ? "用户覆写" : "Override")
                  : (zh ? "官方事实" : "official")}
              </span>
            </div>
            <div class="pp-fact-val f-mono">
              {fullMaskBlocked && item.provenance === "user_override" ? "••••••" : item.value}
            </div>
          </div>
        {/each}
      </div>
    </div>

    <!-- W2-02 策略开关：布尔覆盖约束即时联动草稿与脏态守卫 -->
    <div class="pp-sec">
      <div class="pp-sec-head f-mono">
        <span>{zh ? "策略开关与覆盖约束" : "Policy switches & override constraints"}</span>
      </div>
      {#if fullMaskBlocked}
        <div class="pp-empty f-mono">
          {zh ? "防窥模式已暂停开关编辑（仍可只读查看）" : "Privacy mask pauses switch editing (read-only)"}
        </div>
      {/if}
      <RuleToggleList
        items={policySwitchItems}
        disabled={busySave || fullMaskBlocked || appState.locked}
        emptyText={zh ? "当前平台暂无布尔策略开关" : "No boolean policy switches for this platform"}
        listLabel={zh ? "平台策略开关" : "Platform policy switches"}
        onToggle={handlePolicyToggle}
      />
    </div>

    <!-- 用户覆写编辑区 -->
    <div class="pp-sec">
      <div class="pp-sec-head f-mono">
        <span>{zh ? "用户实测覆写（永不覆盖官方事实）" : "User Override JSON (preserves official facts)"}</span>
        <button
          type="button"
          class="btn btn-xs btn-gold"
          disabled={busySave || fullMaskBlocked || appState.locked}
          onclick={() => { void handleSaveOverride(); }}
        >
          {zh ? "保存覆写" : "Save Override"}
        </button>
      </div>
      {#if fullMaskBlocked}
        <div class="pp-empty f-mono">
          {zh ? "防窥模式已遮蔽个人实测覆写" : "Privacy mask hides personal overrides"}
        </div>
      {:else}
        <textarea
          class="pp-textarea f-mono"
          rows="4"
          disabled={busySave || fullMaskBlocked || appState.locked}
          bind:value={overrideDraft}
        ></textarea>
      {/if}
    </div>

    <!-- 受影响存量实体 -->
    <div class="pp-sec">
      <div class="pp-sec-head f-mono">
        <span>
          {zh
            ? `受影响存量实体（${impacted.length}）`
            : `Impacted Vault Entities (${impacted.length})`}
        </span>
      </div>
      {#if impacted.length === 0}
        <div class="pp-empty f-mono">
          {zh ? "当前平台未检出命中废弃/强轮换规则的存量实体" : "No impacted entities for this platform"}
        </div>
      {:else}
        <div class="pp-impact-list">
          {#each impacted as ent (ent.entity_id)}
            <div class="pp-impact-row">
              <div class="pp-impact-top">
                <span class="pp-impact-name">{fullMaskBlocked ? "••••••" : ent.display_name}</span>
                <span class="pp-sev f-mono" class:high={ent.severity === "high" || ent.severity === "critical"}>
                  {formatSeverityLabel(ent.severity)}
                </span>
              </div>
              <div class="pp-impact-sub f-mono">
                {fullMaskBlocked ? "••••••" : ent.reasons.join(" · ")}
              </div>
              <div class="pp-impact-act">{ent.recommended_action}</div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}
</section>

<style>
  .pp-wrap {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-in);
  }
  .pp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .pp-title-col {
    display: flex;
    flex-direction: column;
    gap: 1px;
  }
  .pp-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .pp-sub {
    font-size: 10.5px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .pp-head-acts {
    display: flex;
    align-items: center;
    gap: 4px;
  }
  .pp-mask-warn {
    font-size: 10.5px;
    color: var(--warn);
    padding: 4px 8px;
    border: 1px solid var(--warn);
    background: var(--bg-0);
    border-radius: 7px;
  }
  .pp-err {
    font-size: 10.5px;
    color: var(--err);
    padding: 4px 8px;
    border: 1px solid var(--err);
    background: var(--bg-0);
    border-radius: 7px;
  }
  .pp-pack-box {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 6px 8px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-0);
  }
  .pp-pack-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 10.5px;
    color: var(--t-2);
  }
  .pp-pack-acts {
    display: flex;
    justify-content: flex-end;
    gap: 5px;
  }
  .pp-file-hidden {
    display: none;
  }
  .pp-chips {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .pp-chip {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 3px 8px;
    font-size: 11px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
    color: var(--t-2);
    cursor: pointer;
  }
  .pp-chip.on {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .pp-stale {
    font-size: 9.5px;
    padding: 0 4px;
    border: 1px solid var(--warn);
    color: var(--warn);
    border-radius: 5px;
  }
  .pp-sec {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding-top: 6px;
    border-top: 1px solid var(--l-1);
  }
  .pp-sec-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 10.5px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .pp-domains {
    color: var(--t-4);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .pp-fact-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .pp-fact-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 4px 7px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
  }
  .pp-fact-key {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 10.5px;
    color: var(--t-2);
    min-width: 0;
  }
  .pp-prov {
    font-size: 9.5px;
    padding: 0 5px;
    border: 1px solid var(--l-1);
    border-radius: 5px;
    color: var(--t-3);
    flex-shrink: 0;
  }
  .pp-prov.override {
    border-color: var(--l-g);
    color: var(--gold);
  }
  .pp-fact-val {
    font-size: 10.5px;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    max-width: 50%;
    font-variant-numeric: tabular-nums;
  }
  .pp-textarea {
    width: 100%;
    box-sizing: border-box;
    padding: 6px 8px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-0);
    color: var(--t-1);
    font-size: 11px;
    resize: vertical;
  }
  .pp-empty {
    font-size: 10.5px;
    color: var(--t-4);
  }
  .pp-impact-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .pp-impact-row {
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .pp-impact-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .pp-impact-name {
    font-size: 11px;
    font-weight: 600;
    color: var(--t-1);
  }
  .pp-sev {
    font-size: 9.5px;
    padding: 0 5px;
    border: 1px solid var(--warn);
    color: var(--warn);
    border-radius: 5px;
  }
  .pp-sev.high {
    border-color: var(--err);
    color: var(--err);
  }
  .pp-impact-sub {
    font-size: 10px;
    color: var(--t-3);
  }
  .pp-impact-act {
    font-size: 10.5px;
    color: var(--t-2);
  }
</style>
