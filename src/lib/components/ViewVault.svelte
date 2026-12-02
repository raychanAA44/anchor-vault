<!-- Anchor Vault v4.4 · 资产库视图（S2）
     视觉权威源：mm4.4..html .vault-grid 段
     规格书：CH-03 §3.2 / CH-02 §2.4 field_history 契约
     P1A-FE-WIRE：全量接真实 vaultStore，0 假数据。

     布局：三栏定屏
       左栏 (210px)   · 严格父子分层目录
       中栏 (300px)   · 百条级高密清单
       右栏 (1fr)     · 结果优先本体页 + 右侧弹出历史抽屉
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listEntities,
    listGroups,
    getEntity,
    upsertEntity,
    deleteEntity,
    restoreEntity,
    listFieldHistory,
    rollbackField,
    sealSecret,
    revealSecret,
    recordUsageEvent,
    refreshOverview,
    refreshGraphProjection,
  } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";
  import type { EntityType, EntitySummary } from "../types";

  type Cat = "All" | EntityType | "recycle";
  const categories: Cat[] = ["All", "platform_account", "card", "identity", "email", "phone", "address", "proxy_node", "browser_container", "cloud_account", "ssh_key"];

  // ---- UI 状态 ----
  let selectedCat = $state<Cat>("All");
  let selectedGroup = $state<string | null>(null);
  let selectedId = $state<string | null>(null);
  let showHistory = $state(false);
  let showCreate = $state(false);

  // 编辑状态
  let editingField = $state<string | null>(null);
  let editingValue = $state("");

  // 高敏显露（按住）：本地明文，用后即清
  let revealed = $state<Record<string, string>>({});

  // 新建表单
  let newType = $state<EntityType>("platform_account");
  let newName = $state("");
  let newRegion = $state("");
  let newGroup = $state<string>("");
  let newSecret = $state("");
  let newBillingAddress = $state("");

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const groups = $derived(vaultStore.groups);
  const entities: EntitySummary[] = $derived(vaultStore.entities);
  const archived: EntitySummary[] = $derived(vaultStore.archivedEntities);
  const detail = $derived(vaultStore.selectedEntity);
  const history = $derived(vaultStore.fieldHistory);

  const list = $derived.by(() => {
    if (selectedCat === "recycle") return archived;
    let out = entities;
    if (selectedCat !== "All") out = out.filter((e) => e.entity_type === selectedCat);
    const g = selectedGroup;
    if (g) out = out.filter((e) => e.group_ids?.includes(g));
    return out;
  });
  const selectedRecord = $derived(
    list.find((r) => r.id === selectedId) ?? list[0] ?? null,
  );

  async function reload() {
    if (!hasTauriRuntime()) return;
    try {
      if (selectedCat === "recycle") {
        await listEntities({ only_archived: true });
      } else {
        await listEntities({ include_archived: false });
      }
      await listGroups().catch(() => {});
    } catch { /* 错误已记入 vaultStore.error */ }
  }

  async function selectEntity(id: string) {
    selectedId = id;
    revealed = {};
    editingField = null;
    if (!hasTauriRuntime()) return;
    try {
      await getEntity(id);
      await listFieldHistory({ entity_id: id }).catch(() => {});
    } catch { /* 保持空态 */ }
  }

  onMount(() => {
    void reload();
  });

  // S6：从图谱双击 / 命令面板定位到指定档案
  $effect(() => {
    const fid = appState.focusVaultId;
    if (!fid) return;
    selectedCat = "All";
    selectedGroup = null;
    void (async () => {
      await reload();
      const all = [...vaultStore.entities, ...vaultStore.archivedEntities];
      if (all.some((r) => r.id === fid)) {
        await selectEntity(fid);
        showToast(t("gr_open_vault"));
      } else {
        showToast(t("palette_no_asset"));
      }
      appState.focusVaultId = null;
    })();
  });

  $effect(() => {
    if (!selectedId && list[0]) {
      void selectEntity(list[0].id);
    }
  });

  // ---- 原地编辑写回（upsertEntity 自动压 field_history） ----
  function startEdit(field: string, currentVal: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    editingField = field;
    editingValue = currentVal;
  }
  async function commitEdit() {
    if (!editingField || !detail) return;
    const field = editingField;
    const ent = detail.entity;
    try {
      const attrs = { ...(ent.attributes as unknown as Record<string, unknown>) };
      if (field === "display_name") {
        await upsertEntity({ id: ent.id, display_name: editingValue, attributes: ent.attributes, change_source: "manual_edit" });
      } else if (field === "region_code") {
        await upsertEntity({ id: ent.id, display_name: ent.display_name, region_code: editingValue || undefined, attributes: ent.attributes, change_source: "manual_edit" });
      } else {
        attrs[field] = editingValue;
        await upsertEntity({ id: ent.id, display_name: ent.display_name, attributes: attrs as unknown as typeof ent.attributes, change_source: "manual_edit" });
      }
      showToast(`${appState.lang === "zh" ? "已保存" : "Saved"} · ${field}`);
      await selectEntity(ent.id);
      await refreshOverview().catch(() => {});
      await refreshGraphProjection().catch(() => {});
    } catch {
      showToast(appState.lang === "zh" ? "保存失败" : "Save failed");
    }
    editingField = null;
  }
  function cancelEdit() { editingField = null; }

  // ---- 高敏按住显露与隐私复制 ----
  async function revealField(blobId: string | undefined, key: string, entityId: string, field: string) {
    if (appState.mask || !blobId) return;
    try {
      const r = await revealSecret({ cold_blob_id: blobId, target_entity_id: entityId, target_field: field });
      revealed = { ...revealed, [key]: r.plaintext };
      try {
        await recordUsageEvent({ action: "reveal", target_entity_id: entityId, target_field: field, context: "vault" });
      } catch { /* ignore */ }
    } catch { /* 保持遮码 */ }
  }
  function hideField(key: string) {
    const next = { ...revealed };
    delete next[key];
    revealed = next;
  }
  async function copySecret(blobId: string | undefined, entityId: string, field: string, label: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    if (!blobId) {
      showToast(appState.lang === "zh" ? "该字段暂无密文" : "No secret for this field");
      return;
    }
    try {
      const r = await revealSecret({ cold_blob_id: blobId, target_entity_id: entityId, target_field: field });
      await navigator.clipboard?.writeText(r.plaintext).catch(() => {});
      showToast(`${t("copied")}: ${label}`);
      try {
        await recordUsageEvent({ action: "private_copy", target_entity_id: entityId, target_field: field, context: "vault" });
      } catch { /* ignore */ }
    } catch {
      showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed");
    }
  }

  // ---- 字段历史一键回滚 ----
  async function doRollback(historyId: string) {
    try {
      await rollbackField({ history_id: historyId });
      showToast(appState.lang === "zh" ? "已回滚" : "Rolled back");
      if (selectedId) await selectEntity(selectedId);
    } catch {
      showToast(appState.lang === "zh" ? "回滚失败" : "Rollback failed");
    }
  }

  // ---- 软删与 30 天回收站还原 ----
  async function doDelete() {
    if (!detail) return;
    try {
      await deleteEntity({ entity_id: detail.entity.id });
      showToast(appState.lang === "zh" ? "已移入回收站（30 天）" : "Moved to recycle bin (30 days)");
      selectedId = null;
      await reload();
      await refreshOverview().catch(() => {});
    } catch {
      showToast(appState.lang === "zh" ? "删除失败" : "Delete failed");
    }
  }
  async function doRestore(id: string) {
    try {
      await restoreEntity({ entity_id: id });
      showToast(appState.lang === "zh" ? "已还原" : "Restored");
      await reload();
      await selectEntity(id);
    } catch {
      showToast(appState.lang === "zh" ? "还原失败" : "Restore failed");
    }
  }

  // ---- 新建实体（高敏经 sealSecret 入冷块再 upsertEntity） ----
  async function doCreate() {
    if (!newName.trim()) {
      showToast(appState.lang === "zh" ? "请填写名称" : "Name required");
      return;
    }
    try {
      if (newType === "platform_account") {
        let password_ref = undefined;
        if (newSecret) {
          password_ref = await sealSecret({ kind: "password", plaintext: newSecret, hint: "login password" });
        }
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "platform_account", platform_name: newName.trim(), service_type: "social_custom", password_ref } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "card") {
        if (!newBillingAddress) {
          showToast(appState.lang === "zh" ? "请先选择或创建随卡账单地址" : "Select a billing address first");
          return;
        }
        let pan_ref = undefined;
        if (newSecret) {
          pan_ref = await sealSecret({ kind: "pan", plaintext: newSecret, hint: "card pan" });
        }
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: {
            kind: "card", brand: "other", last4: newName.trim().slice(-4),
            billing_address_id: newBillingAddress, pan_ref,
          } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "address") {
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "address", country_code: newRegion || "US", postal_code: "00000" } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "email") {
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "email", address: newName.trim() } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "phone") {
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "phone", country_code: newRegion || "+1", number_digits: newName.trim().replace(/\D/g, "") || "0000000" } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "proxy_node") {
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "proxy_node", name: newName.trim(), protocol: "socks5" } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "browser_container") {
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "browser_container", label: newName.trim() } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "cloud_account") {
        let root_credential_ref = undefined;
        if (newSecret) {
          root_credential_ref = await sealSecret({ kind: "api_key", plaintext: newSecret, hint: "cloud root" });
        }
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "cloud_account", console_url: `https://${newName.trim().toLowerCase().replace(/[^a-z0-9.-]/g, "") || "console.local"}`, root_credential_ref } as never,
          change_source: "manual_edit",
        });
      } else if (newType === "ssh_key") {
        let private_key_ref = undefined;
        if (newSecret) {
          private_key_ref = await sealSecret({ kind: "private_key", plaintext: newSecret, hint: "ssh key" });
        }
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "ssh_key", algorithm: "ed25519", public_key: newName.trim(), fingerprint: `SHA256:${newName.trim().slice(0, 16)}`, private_key_ref } as never,
          change_source: "manual_edit",
        });
      } else {
        await upsertEntity({
          display_name: newName.trim(),
          region_code: newRegion || undefined,
          group_ids: newGroup ? [newGroup] : undefined,
          attributes: { kind: "identity", subject_type: "natural_person" } as never,
          change_source: "manual_edit",
        });
      }
      newName = ""; newSecret = ""; newBillingAddress = "";
      showCreate = false;
      showToast(appState.lang === "zh" ? "已新建" : "Created");
      await reload();
      await refreshOverview().catch(() => {});
      await refreshGraphProjection().catch(() => {});
    } catch {
      showToast(appState.lang === "zh" ? "新建失败" : "Create failed");
    }
    newSecret = "";
  }

  function formatTs(ms: number): string {
    const d = new Date(ms);
    return `${d.getFullYear()}-${String(d.getMonth()+1).padStart(2,"0")}-${String(d.getDate()).padStart(2,"0")}`;
  }
  function codeFor(name: string): string {
    const clean = name.replace(/[^A-Za-z]/g, "").toUpperCase();
    return (clean.slice(0, 2) || "··").padEnd(2, "·");
  }
</script>

<!-- 次级工具栏 40px -->
<div class="sub-bar">
  <div style="display:flex;align-items:center;gap:8px;">
    <strong class="sub-title">{t("nav_va")}</strong>
    <!-- 分类快速切换 -->
    <div class="seg" role="tablist">
      {#each categories as cat}
        <button class="seg-b" class:on={selectedCat === cat}
          role="tab" aria-selected={selectedCat === cat}
          onclick={() => { selectedCat = cat; selectedGroup = null; selectedId = null; void reload(); }}>
          {cat}
          <span class="f-mono" style="color:var(--t-4);font-size:10px;">
            {cat === "All" ? entities.length : cat === "recycle" ? archived.length : entities.filter((e) => e.entity_type === cat).length}
          </span>
        </button>
      {/each}
    </div>
  </div>
  <div style="display:flex;gap:6px;">
    <span class="tag">高密表</span>
    {#if !isPreview}
      <button class="btn btn-xs" onclick={() => { showCreate = !showCreate; }}>
        {appState.lang === "zh" ? "新建实体" : "New entity"}
      </button>
    {/if}
    {#if isPreview}
      <span class="tag">{appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent"}</span>
    {/if}
  </div>
</div>

{#if showCreate}
  <div class="sub-bar" style="border-bottom:1px solid var(--l-1);">
    <select class="btn btn-xs" bind:value={newType} aria-label="type">
      {#each categories.filter((c) => c !== "All" && c !== "recycle") as c}
        <option value={c}>{c}</option>
      {/each}
    </select>
    <input class="btn btn-xs" style="min-width:160px;" placeholder={appState.lang === "zh" ? "名称" : "Name"} bind:value={newName} />
    <input class="btn btn-xs" style="width:90px;" placeholder="region" bind:value={newRegion} />
    <select class="btn btn-xs" bind:value={newGroup} aria-label="group">
      <option value="">— group —</option>
      {#each groups as g (g.id)}
        <option value={g.id}>{g.name}</option>
      {/each}
    </select>
    {#if newType === "platform_account" || newType === "card"}
      <input class="btn btn-xs" style="min-width:140px;" type="password" placeholder={appState.lang === "zh" ? "高敏（冷块）" : "Secret"} bind:value={newSecret} />
    {/if}
    {#if newType === "card"}
      <select class="btn btn-xs" bind:value={newBillingAddress} aria-label="billing address">
        <option value="">— billing —</option>
        {#each entities.filter((e) => e.entity_type === "address") as a (a.id)}
          <option value={a.id}>{a.display_name}</option>
        {/each}
      </select>
    {/if}
    <button class="btn btn-xs" onclick={() => { void doCreate(); }}>{appState.lang === "zh" ? "保存" : "Save"}</button>
    <button class="btn btn-xs" onclick={() => { showCreate = false; newSecret = ""; }}>✕</button>
  </div>
{/if}

<!-- 三栏主体 -->
<div class="vault-grid">

  <!-- 左栏：父子分层目录 -->
  <aside class="v-col v-col-left" aria-label={t("va_dirs")}>
    <div class="v-col-head">{t("va_dirs")}</div>
    <div class="v-body">
      <div class="v-parent" class:on={selectedCat !== "recycle"}><span>{appState.lang === "zh" ? "全部分组" : "All groups"}</span></div>
      {#each groups as g (g.id)}
        <button class="v-child"
          class:on={selectedGroup === g.id}
          onclick={() => { selectedGroup = selectedGroup === g.id ? null : g.id; }}
          style={selectedGroup === g.id ? "color:var(--gold);" : ""}>
          <span>{g.name}</span>
          <span class="f-mono v-count">{entities.filter((e) => e.group_ids?.includes(g.id)).length}</span>
        </button>
      {/each}
      <button class="v-parent"
        class:on={selectedCat === "recycle"}
        onclick={() => { selectedCat = "recycle"; selectedId = null; void reload(); }}>
        <span>{appState.lang === "zh" ? "回收站" : "Recycle bin"}</span>
        <span class="f-mono v-count">{archived.length}</span>
      </button>
    </div>
  </aside>

  <!-- 中栏：高密清单 -->
  <section class="v-col v-col-mid" aria-label={t("va_list")}>
    <div class="v-col-head">
      {t("va_list")}
      <span class="f-mono v-count">{list.length}</span>
    </div>
    <div class="v-body">
      {#each list as r (r.id)}
        <button class="v-item" class:on={selectedRecord?.id === r.id} onclick={() => { void selectEntity(r.id); }}>
          <span class="monogram" aria-hidden="true">{codeFor(r.display_name)}</span>
          <span>
            <span class="v-item-name">{appState.mask ? "••••••" : r.display_name}</span>
            <span class="f-mono v-item-sub">{r.entity_type}{r.region_code ? ` · ${r.region_code}` : ""}</span>
          </span>
        </button>
      {/each}
      {#if list.length === 0}
        <div class="v-empty">{appState.lang === "zh" ? (isPreview ? "预览模式·无持久化数据" : "空库 · 暂无实体") : "Empty"}</div>
      {/if}
    </div>
  </section>

  <!-- 右栏：本体页 -->
  <section class="v-col v-col-right" aria-label={t("va_detail")}>
    {#if detail}
      {@const ent = detail.entity}
      {@const attrs = ent.attributes as unknown as Record<string, unknown>}
      <div class="v-col-head">
        {appState.mask ? "••••••" : ent.display_name}
        <span class="f-mono v-count">{ent.entity_type}</span>
      </div>
      <div class="v-body v-detail-wrap">
       <div class="v-detail-body">
        <div class="v-main-title">{appState.mask ? "••••••" : ent.display_name}</div>
        <div class="v-region-line">{ent.entity_type}{ent.region_code ? ` · ${ent.region_code}` : ""}</div>
        <div class="field-table">
        <div class="sh-row">
          <span class="sh-k">ID</span><span class="sh-cell"><b class="f-mono">{ent.id}</b></span>
        </div>
        <div class="sh-row">
          <span class="sh-k">{appState.lang === "zh" ? "名称" : "Name"}</span><span class="sh-cell">
          {#if editingField === "display_name"}
            <input class="btn btn-xs" bind:value={editingValue} />
            <button class="btn btn-xs" onclick={() => { void commitEdit(); }}>✓</button>
            <button class="btn btn-xs" onclick={cancelEdit}>✕</button>
          {:else}
            <b>{appState.mask ? "••••••" : ent.display_name}</b>
            {#if !isPreview}
              <button class="cp" onclick={() => startEdit("display_name", ent.display_name)}>✎</button>
            {/if}
          {/if}
          </span>
        </div>
        <div class="sh-row">
          <span class="sh-k">region</span><span class="sh-cell">
          {#if editingField === "region_code"}
            <input class="btn btn-xs" bind:value={editingValue} />
            <button class="btn btn-xs" onclick={() => { void commitEdit(); }}>✓</button>
            <button class="btn btn-xs" onclick={cancelEdit}>✕</button>
          {:else}
            <b class="f-mono">{ent.region_code ?? "—"}</b>
            {#if !isPreview}
              <button class="cp" onclick={() => startEdit("region_code", ent.region_code ?? "")}>✎</button>
            {/if}
          {/if}
          </span>
        </div>
        {#if ent.entity_type === "platform_account" || ent.entity_type === "cloud_account" || ent.entity_type === "card"}
          {@const ref = attrs["password_ref"] ?? attrs["root_credential_ref"] ?? attrs["pan_ref"] ?? attrs["cvv_ref"]}
          {@const blob = (ref as { cold_blob_id?: string } | undefined)?.cold_blob_id}
          {@const key = `${ent.id}:secret`}
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "高敏" : "Secret"}</span>
            <span class="sh-cell"><b class="f-mono">{revealed[key] ?? "••••••••••••"}</b>
            {#if !isPreview}
              <button class="cp" onmousedown={() => { void revealField(blob, key, ent.id, "secret"); }} onmouseup={() => hideField(key)} onmouseleave={() => hideField(key)}>
                {appState.lang === "zh" ? "按住显露" : "Hold"}
              </button>
              <button class="cp" onclick={() => { void copySecret(blob, ent.id, "secret", t("va_copy")); }}>
                {t("va_copy")}
              </button>
            {/if}
            </span>
          </div>
        {/if}
        <div class="sh-row">
          <span class="sh-k">{t("va_history")} ({history.length})</span><span class="sh-cell">
          <button class="cp" onclick={() => { showHistory = !showHistory; }}>
            {showHistory ? t("collapse") : t("va_history")}
          </button>
          </span>
        </div>
        {#if !isPreview}
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "操作" : "Ops"}</span>
            <span class="sh-cell">
            {#if selectedCat === "recycle"}
              <button class="btn btn-xs" onclick={() => { void doRestore(ent.id); }}>{appState.lang === "zh" ? "还原（30 天内）" : "Restore"}</button>
            {:else}
              <button class="btn btn-xs" onclick={() => { void doDelete(); }}>{appState.lang === "zh" ? "软删 → 回收站" : "Delete"}</button>
            {/if}
            </span>
          </div>
        {/if}
        </div>
       </div>
      </div>
      {#if showHistory}
        <aside class="history-drawer" aria-label="字段历史版本">
          <div class="history-head">
            <span>{t("va_history")}</span>
            <button class="lnk btn-xs" onclick={() => { showHistory = false; }}>{t("collapse")}</button>
          </div>
          <div class="history-body">
            {#each history as h (h.id)}
              <div class="history-row">
                <div class="h-meta">
                  <span class="h-field">{h.field_path}</span>
                  <span class="h-ts f-mono">{formatTs(h.changed_at)}</span>
                </div>
                <div class="h-val f-mono">{h.old_value_masked ?? ""} → {h.new_value_masked ?? ""}</div>
                {#if !isPreview}
                  <button class="cp" onclick={() => { void doRollback(h.id); }} aria-label="回滚">{appState.lang === "zh" ? "回滚" : "Rollback"}</button>
                {/if}
              </div>
            {/each}
            {#if history.length === 0}
              <div class="v-empty">—</div>
            {/if}
          </div>
        </aside>
      {/if}
    {:else}
      <div class="v-empty">{appState.lang === "zh" ? (isPreview ? "预览模式·无持久化数据" : "空库 · 暂无实体") : "Empty"}</div>
    {/if}
  </section>
</div>

<style>
/* ---- 次级工具栏内标题 ---- */
.sub-title { font-size: 12px; font-weight: 600; color: var(--t-1); }

/* ---- 三栏网格布局 ---- */
.vault-grid {
  display: grid;
  grid-template-columns: 210px 300px 1fr;
  flex: 1; min-height: 0; overflow: hidden;
}

/* ---- 通用栏容器 ---- */
.v-col {
  display: flex; flex-direction: column;
  min-height: 0; overflow: hidden;
  border-right: 1px solid var(--l-1);
}
.v-col:last-child { border-right: none; }

.v-col-head {
  height: var(--h-subbar); flex-shrink: 0;
  display: flex; align-items: center; gap: 8px;
  padding: 0 14px;
  font-size: 12px; font-weight: 600; color: var(--t-2);
  border-bottom: 1px solid var(--l-1);
  background: var(--bg-1);
}

.v-body { flex: 1; overflow-y: auto; padding: 8px 0; }

/* ---- 左栏：目录 ---- */
.v-col-left { background: var(--bg-1); }

.v-parent {
  display: flex; align-items: center; justify-content: space-between;
  width: 100%; text-align: left;
  padding: 7px 14px; cursor: pointer; font-size: 13px; color: var(--t-2);
  font-weight: 600; border-radius: 2px; transition: background 0.13s;
  border: none; background: transparent; font-family: var(--font-serif);
}
.v-parent:hover { background: var(--hov); }
.v-parent.on    { background: var(--act); box-shadow: inset 2px 0 0 var(--gold); color: var(--t-1); }
.v-count { font-size: 10.5px; color: var(--t-4); }

.v-child {
  padding: 4px 14px 4px 30px;
  font-size: 12px; color: var(--t-4); cursor: pointer;
  transition: color 0.13s;
}
.v-child:hover { color: var(--t-2); }

/* ---- 中栏：高密清单 ---- */
.v-col-mid { background: var(--bg-0); }

.v-item {
  display: block; width: 100%; text-align: left;
  padding: 8px 14px; cursor: pointer;
  border: none; border-bottom: 1px solid var(--l-1); border-left: 2px solid transparent;
  background: transparent; font-family: var(--font-serif);
  transition: background 0.13s;
}
.v-item:hover { background: var(--hov); }
.v-item.on {
  background: var(--act);
  box-shadow: inset 2px 0 0 var(--gold);
  border-left-color: var(--gold);
}

.v-item-name {
  font-size: 13px; font-weight: 500; color: var(--t-1);
  display: flex; align-items: center; gap: 6px;
}
.v-item-sub { font-size: 10.5px; color: var(--t-4); margin-top: 2px; }

/* ---- 右栏：本体页 ---- */
.v-col-right { background: var(--bg-1); }

.v-detail-wrap {
  flex: 1; min-height: 0;
  display: flex; overflow: hidden;
}

.v-detail-body {
  flex: 1; min-width: 0; overflow-y: auto;
  padding: 14px 20px;
}

.v-main-title { font-size: 17px; font-weight: 600; color: var(--t-1); margin-bottom: 4px; }
.v-region-line { font-size: 11px; color: var(--t-4); margin-bottom: 14px; }

/* ---- 字段表（0px 抖动，统一 32px 行高） ---- */
.field-table { display: flex; flex-direction: column; }

.sh-row {
  display: grid;
  grid-template-columns: 86px 1fr auto;
  align-items: center; gap: 8px;
  height: var(--h-row);
  padding: 0 2px;
  border-bottom: 1px solid var(--l-1);
}
.sh-k { font-size: 11px; color: var(--t-4); white-space: nowrap; }
.sh-cell { min-width: 0; height: var(--h-cell); display: flex; align-items: center; }

/* sh-val / sh-input 已在 app.css 定义，此处继承 */

/* ---- 历史抽屉（右侧滑出） ---- */
.history-drawer {
  width: 220px; flex-shrink: 0;
  display: flex; flex-direction: column;
  border-left: 1px solid var(--l-1);
  background: var(--bg-0); overflow: hidden;
  animation: drawer-slide 0.18s ease-out;
}
@keyframes drawer-slide {
  from { transform: translateX(16px); opacity: 0; }
  to   { transform: translateX(0);    opacity: 1; }
}

.history-head {
  height: var(--h-subbar); flex-shrink: 0;
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 12px; font-size: 11.5px; font-weight: 600; color: var(--t-2);
  border-bottom: 1px solid var(--l-1); background: var(--bg-1);
}

.history-body { flex: 1; overflow-y: auto; padding: 6px 0; }

.history-row {
  padding: 7px 12px;
  border-bottom: 1px solid var(--l-1);
}
.h-meta {
  display: flex; justify-content: space-between; align-items: center;
  margin-bottom: 4px;
}
.h-field { font-size: 10.5px; color: var(--gold); font-weight: 500; }
.h-ts    { font-size: 10px; color: var(--t-4); }
.h-val   { font-size: 11px; color: var(--t-3); word-break: break-all; }

/* ---- 空态 ---- */
.v-empty {
  flex: 1; display: flex; align-items: center; justify-content: center;
}
</style>
