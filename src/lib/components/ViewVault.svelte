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
  import { onDestroy, onMount } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    generateSshKey,
    getRiskPropagation,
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
    sshSign,
    revealSecret,
    recordUsageEvent,
    refreshOverview,
    refreshGraphProjection,
    compilePaste,
    privateCopy,
  } from "../stores/vaultStore.svelte";
  import {
    navigationStore,
    openTarget,
    openDrawer,
    closeDrawer,
    openImportWizard,
    focusSyncConflict,
    clearPendingVaultCreate,
  } from "../stores/navigationStore.svelte";
  import { entityCategory, entityTypeLabel, normalizeEntityType, t, type VaultCategory } from "../i18n";
  import type {
    Entity,
    EntityCookieTtlSummary,
    EntityType,
    EntitySummary,
    SecretRef,
    ServerEntry,
    SshAlgorithm,
  } from "../types";

  type Cat = VaultCategory | EntityType | "recycle";
  const topCategories: VaultCategory[] = ["all", "account", "core", "network"];
  const allEntityTypes: EntityType[] = ["platform_account", "card", "identity", "email", "phone", "address", "proxy_node", "browser_container", "cloud_account", "ssh_key"];

  function topCatLabel(cat: VaultCategory): string {
    const zh = appState.lang === "zh";
    if (cat === "all") return zh ? "全部" : "All";
    if (cat === "account") return zh ? "平台账号" : "Accounts";
    if (cat === "core") return zh ? "核心底座" : "Core Base";
    return zh ? "网络与密钥" : "Network & Keys";
  }

  function topCatCount(cat: VaultCategory): number {
    if (cat === "all") return entities.length;
    return entities.filter((e) => entityCategory(e.entity_type) === cat).length;
  }

  const ADDR_LABELS_ZH: Record<string, string> = {
    country_code: "国家 / 地区",
    admin_area: "省 / 州",
    city: "城市",
    line1: "街道地址 1",
    line2: "街道地址 2",
    postal_code: "邮政编码",
    is_default_billing: "默认账单地址",
    address_fingerprint: "地址指纹",
  };
  const ADDR_LABELS_EN: Record<string, string> = {
    country_code: "Country",
    admin_area: "State / Region",
    city: "City",
    line1: "Street 1",
    line2: "Street 2",
    postal_code: "Postal code",
    is_default_billing: "Default billing",
    address_fingerprint: "Address hash",
  };
  function addrFieldLabel(key: string): string {
    return (appState.lang === "zh" ? ADDR_LABELS_ZH[key] : ADDR_LABELS_EN[key]) ?? key;
  }

  // ---- UI 状态 ----
  let selectedCat = $state<Cat>("all");
  let selectedGroup = $state<string | null>(null);
  let selectedId = $state<string | null>(null);
  let showCreate = $state(false);
  let viewMode = $state<"cards" | "table">("cards");
  let showMatrix = $state(false);

  // ---- P2B Batch 2 · 无盘 SSH 工坊 ----
  let sshAlgo = $state<SshAlgorithm>("ed25519");
  let sshDisplayName = $state("");
  let sshComment = $state("");
  let sshRegion = $state("");
  let sshGroup = $state("");
  let sshGenerating = $state(false);
  let sshResult = $state<{ algorithm: string; fingerprint: string; public_key: string; entityId: string | null } | null>(null);
  // ---- P2B Batch 2 · 离线挑战签名 ----
  let signChallenge = $state("anchor-vault-offline-challenge");
  let signResult = $state<string | null>(null);
  let signing = $state(false);

  // 编辑状态
  let editingField = $state<string | null>(null);
  let editingValue = $state("");

  // 高敏显露（按住）：本地明文，用后即清
  let revealed = $state<Record<string, string>>({});
  // 单调代际计数：任何在途 reveal 响应只有代际与记录都未变时才允许落盘
  let revealSeq = 0;

  // 新建表单（全部为用户真实输入，禁止拼造占位）
  let newType = $state<EntityType>("platform_account");
  let newName = $state("");
  let newRegion = $state("");
  let newGroup = $state<string>("");
  let newSecret = $state("");
  let newBillingAddress = $state("");
  let newLast4 = $state("");
  let newCountry = $state("");
  let newPostal = $state("");
  let newStreet = $state("");
  let newCity = $state("");
  let newEmail = $state("");
  let newPhoneArea = $state("");
  let newPhoneDigits = $state("");
  let newSshAlgo = $state<SshAlgorithm>("ed25519");
  let newSshPub = $state("");
  let newFingerprint = $state("");
  let newConsoleUrl = $state("");
  let newServers = $state<ServerEntry[]>([]);

  // ---- 云主机 servers 详情编辑 / SSH 绑定 ----
  let cloudServersDraft = $state<ServerEntry[] | null>(null);
  let cloudServersSaving = $state(false);
  let bindTargetCloudId = $state("");
  let bindBusy = $state(false);
  let lastCloudDetailId: string | null = null;

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const syncConflictSet = $derived(new Set(vaultStore.syncConflictEntityIds));
  const groups = $derived(vaultStore.groups);
  const entities: EntitySummary[] = $derived(vaultStore.entities);
  const archived: EntitySummary[] = $derived(vaultStore.archivedEntities);
  const detail = $derived(vaultStore.selectedEntity);
  const history = $derived(vaultStore.fieldHistory);
  const historyOpen = $derived(navigationStore.activeDrawer === "entity_history");
  const workshopOpen = $derived(navigationStore.activeDrawer === "ssh_workshop");
  const sshKeyOptions = $derived(entities.filter((e) => e.entity_type === "ssh_key"));
  const cloudAccounts = $derived(entities.filter((e) => e.entity_type === "cloud_account"));
  // P1B-UX-DEPTH: Service/Type x Region 星阵热图（仅 All 下聚合，不触碰主库）
  const matrixTypes = $derived(Array.from(new Set(entities.map((e) => e.entity_type))));
  const matrixRegions = $derived(Array.from(new Set(entities.map((e) => e.region_code || "—"))).sort());
  function matrixCount(ty: string, rg: string): number {
    return entities.filter((e) => e.entity_type === ty && (e.region_code || "—") === rg).length;
  }
  const matrixMax = $derived(Math.max(1, ...matrixTypes.flatMap((ty) => matrixRegions.map((rg) => matrixCount(ty, rg)))));
  function matrixJump(ty: string, rg: string) {
    const hit = entities.find((e) => e.entity_type === ty && (e.region_code || "—") === rg);
    if (!hit) return;
    selectedCat = ty as typeof selectedCat;
    selectedGroup = null;
    showMatrix = false;
    void selectEntity(hit.id);
  }

  function recycleAge(e: { updated_at: number }): { age: number; left: number } {
    const age = Math.max(0, Math.floor((Date.now() - (e.updated_at || Date.now())) / 86400000));
    return { age, left: Math.max(0, 30 - age) };
  }

  const list = $derived.by(() => {
    if (selectedCat === "recycle") return archived;
    let out = entities;
    if (selectedCat === "account" || selectedCat === "core" || selectedCat === "network") {
      out = out.filter((e) => entityCategory(e.entity_type) === selectedCat);
    } else if (selectedCat !== "all") {
      out = out.filter((e) => normalizeEntityType(e.entity_type) === selectedCat);
    }
    const g = selectedGroup;
    if (g) out = out.filter((e) => e.group_ids?.includes(g));
    return out;
  });
  const selectedRecord = $derived(
    list.find((r) => r.id === selectedId) ?? archived.find((r) => r.id === selectedId) ?? list[0] ?? null,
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

  /** 立即作废在途显露请求并清空已显现明文 */
  function clearRevealed() {
    revealSeq += 1;
    revealed = {};
    signResult = null;
  }

  async function selectEntity(id: string) {
    selectedId = id;
    clearRevealed();
    editingField = null;
    if (!hasTauriRuntime()) return;
    try {
      await getEntity(id);
      await listFieldHistory({ entity_id: id }).catch(() => {});
      try {
        const d = vaultStore.selectedEntity;
        if (d && d.entity.entity_type === "ssh_key") {
          await getRiskPropagation(id).catch(() => {});
        }
      } catch { /* 保持空态 */ }
    } catch { /* 保持空态 */ }
  }

  async function doGenerateSsh(): Promise<void> {
    if (sshGenerating || isPreview) return;
    const name = sshDisplayName.trim();
    if (!name) {
      showToast(appState.lang === "zh" ? "请填写显示名" : "Display name required");
      return;
    }
    sshGenerating = true;
    try {
      const res = await generateSshKey({
        algorithm: sshAlgo,
        display_name: name,
        comment: sshComment.trim() || undefined,
        group_ids: sshGroup ? [sshGroup] : undefined,
        region_code: sshRegion.trim().toUpperCase() || undefined,
        create_entity: true,
      });
      if (res) {
        sshResult = {
          algorithm: res.algorithm,
          fingerprint: res.fingerprint,
          public_key: res.public_key,
          entityId: res.entity?.id ?? null,
        };
        showToast(appState.lang === "zh" ? "SSH 已生成并封存" : "SSH generated and sealed");
      }
    } catch {
      showToast(appState.lang === "zh" ? "生成失败" : "Generation failed");
    } finally {
      sshGenerating = false;
    }
  }

  function clearSshResult(): void {
    sshResult = null;
  }

  function toBase64Utf8(s: string): string {
    try {
      const bytes = new TextEncoder().encode(s);
      let bin = "";
      for (const b of bytes) bin += String.fromCharCode(b);
      return btoa(bin);
    } catch {
      return "";
    }
  }

  async function doSshSignTest(entityId: string): Promise<void> {
    if (signing || isPreview || appState.mask) return;
    const payload = toBase64Utf8(signChallenge || "anchor-vault-offline-challenge");
    if (!payload) return;
    signing = true;
    try {
      const res = await sshSign({ ssh_key_entity_id: entityId, namespace: "anchor-vault@ssh", payload_base64: payload });
      signResult = res?.signature_armored ?? null;
      if (!signResult) showToast(appState.lang === "zh" ? "签名失败" : "Sign failed");
    } catch {
      signResult = null;
      showToast(appState.lang === "zh" ? "签名失败" : "Sign failed");
    } finally {
      signing = false;
    }
  }

  async function copySshText(text: string, label: string, entityId?: string): Promise<void> {
    if (appState.mask) {
      showToast(t("mask_blocked"));
      return;
    }
    if (!text) return;
    await privateCopy(
      { text, target_entity_id: entityId, target_field: label, action: "private_copy", context: "vault" },
      `${t("copied")} · ${label}`,
    );
  }

  onMount(() => {
    void reload();
    // 统一 Esc：优先关闭本视图新建抽屉或两个右侧抽屉
    const onEsc = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      if (showCreate) {
        showCreate = false;
        resetCreateForm();
        event.preventDefault();
        return;
      }
      const drawer = navigationStore.activeDrawer;
      if (drawer === "entity_history" || drawer === "ssh_workshop") {
        closeDrawer(true);
        event.preventDefault();
      }
    };
    window.addEventListener("keydown", onEsc);
    return () => window.removeEventListener("keydown", onEsc);
  });

  // 跨视图无竞态响应：从总览/空态/注册台跳转打开 420px 新建抽屉
  let handledCreateSeq = 0;
  $effect(() => {
    const seq = navigationStore.pendingVaultCreateSeq;
    if (seq > handledCreateSeq) {
      handledCreateSeq = seq;
      const preset = navigationStore.pendingVaultCreateType;
      if (preset) {
        newType = normalizeEntityType(preset) as EntityType;
      }
      showCreate = true;
      clearPendingVaultCreate();
    }
  });

  // 隐私遮蔽一旦开启、组件卸载，立刻作废在途显露并清空明文
  $effect(() => {
    if (appState.mask) clearRevealed();
  });
  onDestroy(() => clearRevealed());

  // S6：从图谱双击 / 命令面板定位到指定档案
  $effect(() => {
    const fid = appState.focusVaultId;
    if (!fid) return;
    selectedCat = "all";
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

  // ---- 云主机 servers 草案：仅当详情实体 id 变化时从真源重置 ----
  $effect(() => {
    const id = detail?.entity.id ?? null;
    if (id === lastCloudDetailId) return;
    lastCloudDetailId = id;
    cloudServersDraft =
      detail && detail.entity.entity_type === "cloud_account" ? readServers(detail.entity) : null;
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
    // 以完整 entity 为底本合入局部改动：Rust 侧 group_ids/tags 缺省即清空，
    // 因此每次 upsert 必须回传全量分组、标签、状态与区域，绝不因漏传丢数据。
    const base = {
      id: ent.id,
      display_name: ent.display_name,
      region_code: ent.region_code,
      group_ids: ent.group_ids ?? [],
      tags: ent.tags ?? [],
      status: ent.status,
      change_source: "manual_edit" as const,
    };
    try {
      const attrs = { ...(ent.attributes as unknown as Record<string, unknown>) };
      if (field === "display_name") {
        await upsertEntity({ ...base, display_name: editingValue.trim() || ent.display_name, attributes: ent.attributes });
      } else if (field === "region_code") {
        await upsertEntity({ ...base, region_code: editingValue.trim().toUpperCase() || undefined, attributes: ent.attributes });
      } else {
        attrs[field] = editingValue;
        await upsertEntity({ ...base, attributes: attrs as unknown as typeof ent.attributes });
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

  // ---- 云主机 servers 编辑与 SSH 绑定 ----
  function readServers(entity: Entity): ServerEntry[] {
    const raw = (entity.attributes as unknown as Record<string, unknown>)["servers"];
    if (!Array.isArray(raw)) return [];
    return raw
      .filter((s): s is ServerEntry => !!s && typeof s === "object")
      .map((s) => ({ ...s }));
  }

  function setServerPort(srv: ServerEntry, raw: string): void {
    const n = raw.trim() ? Number(raw) : NaN;
    srv.port = Number.isInteger(n) && n >= 1 && n <= 65535 ? n : undefined;
  }

  function addNewServer(): void {
    newServers = [...newServers, { host: "", ssh_user: "root", region_code: "" }];
  }
  function removeNewServer(index: number): void {
    newServers = newServers.filter((_, i) => i !== index);
  }
  function addDraftServer(): void {
    if (!cloudServersDraft) return;
    cloudServersDraft = [...cloudServersDraft, { host: "", ssh_user: "root", region_code: "" }];
  }
  function removeDraftServer(index: number): void {
    if (!cloudServersDraft) return;
    cloudServersDraft = cloudServersDraft.filter((_, i) => i !== index);
  }
  function cleanServer(srv: ServerEntry): ServerEntry {
    const out: ServerEntry = { host: srv.host.trim(), ssh_user: srv.ssh_user.trim() };
    if (srv.port !== undefined && Number.isInteger(srv.port) && srv.port >= 1 && srv.port <= 65535) out.port = srv.port;
    if (srv.os?.trim()) out.os = srv.os.trim();
    if (srv.region_code?.trim()) out.region_code = srv.region_code.trim().toUpperCase();
    if (srv.ssh_key_id) out.ssh_key_id = srv.ssh_key_id;
    return out;
  }
  function serversValid(servers: ServerEntry[]): boolean {
    return servers.every((s) => s.host.length > 0 && s.ssh_user.length > 0);
  }

  async function saveCloudServers(): Promise<void> {
    if (!detail || !cloudServersDraft || isPreview) return;
    const ent = detail.entity;
    const servers = cloudServersDraft.map(cleanServer);
    if (!serversValid(servers)) {
      showToast(appState.lang === "zh" ? "请补全主机地址与 SSH 用户" : "Host and SSH user required");
      return;
    }
    cloudServersSaving = true;
    try {
      const attrs = {
        ...(ent.attributes as unknown as Record<string, unknown>),
        servers,
      };
      await upsertEntity({
        id: ent.id,
        display_name: ent.display_name,
        region_code: ent.region_code,
        group_ids: ent.group_ids ?? [],
        tags: ent.tags ?? [],
        status: ent.status,
        change_source: "manual_edit" as const,
        attributes: attrs as unknown as typeof ent.attributes,
      });
      showToast(appState.lang === "zh" ? "云主机已保存" : "Servers saved");
      await selectEntity(ent.id);
      const refreshed = vaultStore.selectedEntity;
      cloudServersDraft = refreshed ? readServers(refreshed.entity) : servers;
      await refreshOverview().catch(() => {});
      await refreshGraphProjection().catch(() => {});
    } catch {
      showToast(appState.lang === "zh" ? "保存失败" : "Save failed");
    } finally {
      cloudServersSaving = false;
    }
  }

  /** 把指定 SSH 密钥实体绑定到目标云账户的首台主机，随后直达云账户详情。 */
  async function bindSshToCloud(sshId: string): Promise<void> {
    if (isPreview) return;
    if (!sshId) {
      showToast(appState.lang === "zh" ? "请先生成 SSH 密钥实体" : "Generate an SSH key entity first");
      return;
    }
    const targetId = bindTargetCloudId;
    if (!targetId) {
      showToast(appState.lang === "zh" ? "请选择目标云账户" : "Select a target cloud account");
      return;
    }
    bindBusy = true;
    try {
      const target = await getEntity(targetId);
      if (!target) {
        showToast(appState.lang === "zh" ? "云账户不存在" : "Cloud account not found");
        return;
      }
      const ent = target.entity;
      const attrs = { ...(ent.attributes as unknown as Record<string, unknown>) };
      const servers = Array.isArray(attrs["servers"])
        ? (attrs["servers"] as ServerEntry[]).map((s) => ({ ...s }))
        : [];
      if (servers.length === 0) servers.push({ host: "host-01", ssh_user: "root" });
      servers[0].ssh_key_id = sshId;
      attrs["servers"] = servers;
      await upsertEntity({
        id: ent.id,
        display_name: ent.display_name,
        region_code: ent.region_code,
        group_ids: ent.group_ids ?? [],
        tags: ent.tags ?? [],
        status: ent.status,
        change_source: "manual_edit" as const,
        attributes: attrs as unknown as typeof ent.attributes,
      });
      showToast(appState.lang === "zh" ? "SSH 已绑定到云主机" : "SSH bound to cloud host");
      closeDrawer(false);
      openTarget({ view: "vault", entityId: targetId });
      await refreshOverview().catch(() => {});
      await refreshGraphProjection().catch(() => {});
    } catch {
      showToast(appState.lang === "zh" ? "绑定失败" : "Bind failed");
    } finally {
      bindBusy = false;
    }
  }

  // ---- 高敏按住显露与隐私复制 ----
  async function revealField(blobId: string | undefined, key: string, entityId: string, field: string) {
    if (appState.mask || !blobId) return;
    const seq = ++revealSeq;
    const reqEntityId = entityId;
    try {
      const r = await revealSecret({ cold_blob_id: blobId, target_entity_id: entityId, target_field: field });
      // 松手 / 切记录 / 开遮蔽 / 卸载后返回的明文一律丢弃，不落 UI、不记显露日志
      if (seq !== revealSeq || appState.mask || selectedId !== reqEntityId) return;
      revealed = { ...revealed, [key]: r.plaintext };
      try {
        await recordUsageEvent({ action: "reveal", target_entity_id: entityId, target_field: field, context: "vault" });
      } catch { /* ignore */ }
    } catch { /* 保持遮码 */ }
  }
  /** 松手即整体作废（同时使在途响应失效） */
  function hideField() {
    clearRevealed();
  }
  async function copySecret(blobId: string | undefined, entityId: string, field: string, label: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    if (!blobId) {
      showToast(appState.lang === "zh" ? "该字段暂无密文" : "No secret for this field");
      return;
    }
    try {
      // 密文直达 Rust 私拷，绝不经 revealSecret 落 WebView 明文。
      await privateCopy({ cold_blob_id: blobId, target_entity_id: entityId, target_field: field, action: "private_copy", context: "vault" }, `${t("copied")}: ${label}`);
    } catch {
      showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed");
    }
  }

  // ---- 非密文字段明文复制（独立地址簿结构化字段，遮蔽开启时阻断） ----
  async function copyPlainText(text: string, label: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    if (!text) return;
    await privateCopy({ text, target_entity_id: selectedId ?? undefined, target_field: label, action: "address_copy", context: "vault" }, `${t("copied")} · ${label}`);
  }
  function addrText(key: string): string {
    const v = (detail?.entity.attributes as unknown as Record<string, unknown> | undefined)?.[key];
    if (v === undefined || v === null) return "";
    if (typeof v === "boolean") return v ? "true" : "false";
    return String(v);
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
  function resetCreateForm() {
    newName = ""; newSecret = ""; newBillingAddress = "";
    newLast4 = ""; newCountry = ""; newPostal = ""; newStreet = ""; newCity = "";
    newEmail = ""; newPhoneArea = ""; newPhoneDigits = "";
    newSshAlgo = "ed25519"; newSshPub = ""; newFingerprint = ""; newConsoleUrl = "";
    newServers = [];
  }
  function rejectCreate(zh: string, en: string) {
    showToast(appState.lang === "zh" ? zh : en);
  }

  async function smartClipboardParse(): Promise<void> {
    try {
      const txt = (await navigator.clipboard?.readText?.())?.trim() ?? "";
      if (!txt) {
        showToast(appState.lang === "zh" ? "剪贴板为空，请先复制文本或直接按 Ctrl+V" : "Clipboard empty");
        return;
      }
      await compilePaste({ raw_text: txt, now_secs: Math.floor(Date.now() / 1000) });
      showCreate = false;
      showToast(appState.lang === "zh" ? "已识别剪贴板内容，请看底部确认条" : "Clipboard recognized");
    } catch {
      showToast(appState.lang === "zh" ? "无法读取剪贴板，请直接按 Ctrl+V 粘贴" : "Use Ctrl+V to paste");
    }
  }

  async function doCreate(keepOpen = false) {
    const name = newName.trim();
    if (!name) {
      rejectCreate("请填写名称", "Name required");
      return;
    }
    const base = {
      display_name: name,
      region_code: newRegion.trim().toUpperCase() || undefined,
      group_ids: newGroup ? [newGroup] : undefined,
      change_source: "manual_edit" as const,
    };
    try {
      if (newType === "platform_account") {
        let password_ref: SecretRef | undefined;
        if (newSecret) {
          password_ref = await sealSecret({ kind: "password", plaintext: newSecret, hint: "login password" });
        }
        await upsertEntity({
          ...base,
          attributes: { kind: "platform_account", platform_name: name, service_type: "social_custom", password_ref },
        });
      } else if (newType === "card") {
        const last4 = newLast4.trim();
        if (!/^\d{4}$/.test(last4)) {
          rejectCreate("请填写卡号后 4 位数字", "Last 4 digits required");
          return;
        }
        if (!newBillingAddress) {
          rejectCreate("请先选择或创建随卡账单地址", "Select a billing address first");
          return;
        }
        let pan_ref: SecretRef | undefined;
        if (newSecret) {
          pan_ref = await sealSecret({ kind: "pan", plaintext: newSecret, hint: "card pan" });
        }
        await upsertEntity({
          ...base,
          attributes: { kind: "card", brand: "other", last4, billing_address_id: newBillingAddress, pan_ref },
        });
      } else if (newType === "address") {
        const country = newCountry.trim().toUpperCase();
        const postal = newPostal.trim();
        if (!/^[A-Z]{2}$/.test(country)) {
          rejectCreate("请填写 2 位大写国家码（如 US）", "2-letter country code required (e.g. US)");
          return;
        }
        if (!postal) {
          rejectCreate("请填写真实邮编", "Real postal code required");
          return;
        }
        await upsertEntity({
          ...base,
          attributes: {
            kind: "address", country_code: country, postal_code: postal,
            line1: newStreet.trim() || undefined,
            city: newCity.trim() || undefined,
          },
        });
      } else if (newType === "email") {
        const address = newEmail.trim();
        if (!/^[^\s@]+@[^\s@]+\.[A-Za-z]{2,}$/.test(address)) {
          rejectCreate("请填写合法邮箱（含 @ 与域名）", "Valid email with @ and domain required");
          return;
        }
        await upsertEntity({
          ...base,
          attributes: { kind: "email", address },
        });
      } else if (newType === "phone") {
        const area = newPhoneArea.trim();
        const digits = newPhoneDigits.replace(/\D/g, "");
        if (!/^\+\d{1,4}$/.test(area)) {
          rejectCreate("请填写区号（如 +1）", "Area code required (e.g. +1)");
          return;
        }
        if (!/^\d{4,20}$/.test(digits)) {
          rejectCreate("请填写 4-20 位真实号码", "4-20 digit number required");
          return;
        }
        await upsertEntity({
          ...base,
          attributes: { kind: "phone", country_code: area, number_digits: digits },
        });
      } else if (newType === "proxy_node") {
        await upsertEntity({
          ...base,
          attributes: { kind: "proxy_node", name, protocol: "socks5" },
        });
      } else if (newType === "browser_container") {
        await upsertEntity({
          ...base,
          attributes: { kind: "browser_container", label: name },
        });
      } else if (newType === "cloud_account") {
        const consoleUrl = newConsoleUrl.trim();
        if (!/^https?:\/\/[^\s/]+\.[^\s/]+/.test(consoleUrl)) {
          rejectCreate("请填写真实控制台地址（https://…）", "Real console URL required (https://…)");
          return;
        }
        const servers = newServers.map(cleanServer);
        if (!serversValid(servers)) {
          rejectCreate("请补全主机地址与 SSH 用户", "Host and SSH user required");
          return;
        }
        let root_credential_ref: SecretRef | undefined;
        if (newSecret) {
          root_credential_ref = await sealSecret({ kind: "api_key", plaintext: newSecret, hint: "cloud root" });
        }
        await upsertEntity({
          ...base,
          attributes: { kind: "cloud_account", console_url: consoleUrl, root_credential_ref, servers },
        });
      } else if (newType === "ssh_key") {
        const pub = newSshPub.trim();
        const fingerprint = newFingerprint.trim();
        if (!/^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-[a-z0-9-]+)\s+[A-Za-z0-9+/]{32,}/.test(pub)) {
          rejectCreate("请粘贴真实 OpenSSH 公钥", "Paste the real OpenSSH public key");
          return;
        }
        if (!/^SHA256:[A-Za-z0-9+/]{16,}=*$/.test(fingerprint)) {
          rejectCreate("请填写真实指纹（SHA256:…）", "Real fingerprint required (SHA256:…)");
          return;
        }
        let private_key_ref: SecretRef | undefined;
        if (newSecret) {
          private_key_ref = await sealSecret({ kind: "private_key", plaintext: newSecret, hint: "ssh key" });
        }
        await upsertEntity({
          ...base,
          attributes: { kind: "ssh_key", algorithm: newSshAlgo, public_key: pub, fingerprint, private_key_ref },
        });
      } else {
        await upsertEntity({
          ...base,
          attributes: { kind: "identity", subject_type: "natural_person" },
        });
      }
      resetCreateForm();
      if (!keepOpen) showCreate = false;
      showToast(appState.lang === "zh" ? (keepOpen ? "已保存，可继续录入下一条" : "已新建资产") : (keepOpen ? "Saved, ready for next" : "Asset created"));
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

<!-- 次级工具栏 40px（P1-03：4 大图标化业务维度，标题绝不折行） -->
<div class="sub-bar va-subbar">
  <div class="va-sub-left">
    <strong class="sub-title va-title-nowrap">{t("nav_va")}</strong>
    <!-- 4 大业务维度切换 -->
    <div class="seg" role="tablist" aria-label={appState.lang === "zh" ? "资产维度筛选" : "Asset categories"}>
      {#each topCategories as cat (cat)}
        <button class="seg-b" class:on={selectedCat === cat}
          role="tab" aria-selected={selectedCat === cat}
          onclick={() => { selectedCat = cat; selectedGroup = null; selectedId = null; void reload(); }}>
          {#if cat === "all"}
            <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="2" y="2" width="5" height="5" stroke="currentColor" stroke-width="1.1"/><rect x="9" y="2" width="5" height="5" stroke="currentColor" stroke-width="1.1"/><rect x="2" y="9" width="5" height="5" stroke="currentColor" stroke-width="1.1"/><rect x="9" y="9" width="5" height="5" stroke="currentColor" stroke-width="1.1"/></svg>
          {:else if cat === "account"}
            <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="8" cy="5.5" r="2.8" stroke="currentColor" stroke-width="1.1"/><path d="M3 13.5c0-2.5 2.2-4 5-4s5 1.5 5 4" stroke="currentColor" stroke-width="1.1" stroke-linecap="round"/></svg>
          {:else if cat === "core"}
            <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true"><rect x="2" y="3.5" width="12" height="9" rx="1.5" stroke="currentColor" stroke-width="1.1"/><line x1="2" y1="6.8" x2="14" y2="6.8" stroke="currentColor" stroke-width="1"/></svg>
          {:else}
            <svg width="13" height="13" viewBox="0 0 16 16" fill="none" aria-hidden="true"><circle cx="5.5" cy="8" r="2.5" stroke="currentColor" stroke-width="1.1"/><path d="M8 8h6M11.5 8v2.5M13.5 8v1.8" stroke="currentColor" stroke-width="1.1" stroke-linecap="round"/></svg>
          {/if}
          <span>{topCatLabel(cat)}</span>
          <span class="f-mono va-cat-cnt">{topCatCount(cat)}</span>
        </button>
      {/each}
    </div>
  </div>
  <div class="va-sub-right">
    <div class="seg" role="tablist" aria-label="清单密度">
      <button class="seg-b" class:on={viewMode === "cards"} role="tab" aria-selected={viewMode === "cards"} onclick={() => { viewMode = "cards"; }}>{t("va_std_card")}</button>
      <button class="seg-b" class:on={viewMode === "table"} role="tab" aria-selected={viewMode === "table"} onclick={() => { viewMode = "table"; }}>{t("dense_table")}</button>
    </div>
    {#if selectedCat === "all"}
      <button class="cp" class:on={showMatrix} onclick={() => { showMatrix = !showMatrix; }} aria-pressed={showMatrix} title={appState.lang === "zh" ? "业务 × 地区分布热图" : "Service × Region matrix"}>{appState.lang === "zh" ? "分布热图" : "Matrix"}</button>
    {/if}
    <button class="cp" class:on={navigationStore.activeDrawer === "import_wizard"} onclick={() => openImportWizard()} title={appState.lang === "zh" ? "打开导入向导" : "Open import wizard"}>{appState.lang === "zh" ? "导入" : "Import"}</button>
    <button class="cp" class:on={workshopOpen} onclick={() => { if (workshopOpen) closeDrawer(true); else openDrawer("ssh_workshop"); }} aria-pressed={workshopOpen}>{appState.lang === "zh" ? "SSH 工坊" : "SSH"}</button>
    {#if !isPreview}
      <button class="btn btn-xs btn-gold" onclick={() => { showCreate = true; }}>
        {appState.lang === "zh" ? "+ 新建实体" : "+ New"}
      </button>
    {:else}
      <span class="tag">{appState.lang === "zh" ? "预览模式" : "Preview"}</span>
    {/if}
  </div>
</div>

<!-- P1-03 · 420px 右侧滑出结构化新建实体抽屉（取代单行简陋录入条） -->
{#if showCreate}
  <button class="drawer-scrim" aria-label={appState.lang === "zh" ? "关闭新建抽屉" : "Close create drawer"} onclick={() => { showCreate = false; resetCreateForm(); }}></button>
  <div class="create-drawer" role="dialog" aria-modal="false" aria-label={appState.lang === "zh" ? "新建资产" : "New asset"}>
    <header class="cd-head">
      <div>
        <strong>{appState.lang === "zh" ? "新建金库资产" : "New vault asset"}</strong>
        <span class="cd-sub">{appState.lang === "zh" ? "结构化加密录入 · 敏感原文独立封存" : "Structured local encryption"}</span>
      </div>
      <button class="lnk btn-xs" onclick={() => { showCreate = false; resetCreateForm(); }}>{t("collapse")}</button>
    </header>

    <div class="cd-smart-bar">
      <span class="cd-smart-hint">{appState.lang === "zh" ? "已复制账号、卡号或配置片段？" : "Have text on clipboard?"}</span>
      <button class="btn btn-xs" onclick={() => void smartClipboardParse()}>{appState.lang === "zh" ? "剪贴板智能识别" : "Smart paste"}</button>
    </div>

    <div class="cd-body">
      <label class="cd-field">
        <span class="cd-lbl">{appState.lang === "zh" ? "资产类型" : "Asset type"}</span>
        <select class="cd-input" bind:value={newType} aria-label={appState.lang === "zh" ? "资产类型" : "Asset type"}>
          {#each allEntityTypes as et (et)}
            <option value={et}>{entityTypeLabel(et)}</option>
          {/each}
        </select>
      </label>

      <label class="cd-field">
        <span class="cd-lbl">{appState.lang === "zh" ? "档案名称（必填）" : "Display name (required)"}</span>
        <input class="cd-input" placeholder={appState.lang === "zh" ? `例如：${entityTypeLabel(newType)}名称` : `e.g. ${entityTypeLabel(newType)} name`} bind:value={newName} />
      </label>

      <div class="cd-row-2">
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "所属地区" : "Region"}</span>
          <input class="cd-input f-mono" placeholder="US / HK / JP" maxlength="6" bind:value={newRegion} />
        </label>
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "隔离分组" : "Group"}</span>
          <select class="cd-input" bind:value={newGroup} aria-label={appState.lang === "zh" ? "隔离分组" : "Group"}>
            <option value="">{appState.lang === "zh" ? "默认分组" : "Default"}</option>
            {#each groups as g (g.id)}
              <option value={g.id}>{g.name}</option>
            {/each}
          </select>
        </label>
      </div>

      {#if newType === "card"}
        <div class="cd-row-2">
          <label class="cd-field">
            <span class="cd-lbl">{appState.lang === "zh" ? "卡号后四位" : "Last 4 digits"}</span>
            <input class="cd-input f-mono" maxlength="4" inputmode="numeric" placeholder="4821" bind:value={newLast4} />
          </label>
          <label class="cd-field">
            <span class="cd-lbl">{appState.lang === "zh" ? "随卡账单地址" : "Billing address"}</span>
            <select class="cd-input" bind:value={newBillingAddress}>
              <option value="">{appState.lang === "zh" ? "暂不绑定" : "None"}</option>
              {#each entities.filter((e) => e.entity_type === "address") as a (a.id)}
                <option value={a.id}>{a.display_name}</option>
              {/each}
            </select>
          </label>
        </div>
      {/if}

      {#if newType === "address"}
        <div class="cd-row-2">
          <label class="cd-field">
            <span class="cd-lbl">{appState.lang === "zh" ? "国家代码" : "Country"}</span>
            <input class="cd-input f-mono" maxlength="2" placeholder="US" bind:value={newCountry} />
          </label>
          <label class="cd-field">
            <span class="cd-lbl">{appState.lang === "zh" ? "邮政编码" : "Postal code"}</span>
            <input class="cd-input f-mono" placeholder="19901" bind:value={newPostal} />
          </label>
        </div>
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "街道地址" : "Street"}</span>
          <input class="cd-input" placeholder={appState.lang === "zh" ? "街道门牌" : "Street address"} bind:value={newStreet} />
        </label>
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "城市" : "City"}</span>
          <input class="cd-input" placeholder={appState.lang === "zh" ? "城市名称" : "City"} bind:value={newCity} />
        </label>
      {/if}

      {#if newType === "email"}
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "电子邮箱地址" : "Email address"}</span>
          <input class="cd-input f-mono" type="email" placeholder="ops@example.com" bind:value={newEmail} />
        </label>
      {/if}

      {#if newType === "phone"}
        <div class="cd-row-2">
          <label class="cd-field">
            <span class="cd-lbl">{appState.lang === "zh" ? "国际区号" : "Country code"}</span>
            <input class="cd-input f-mono" placeholder="+1" bind:value={newPhoneArea} />
          </label>
          <label class="cd-field">
            <span class="cd-lbl">{appState.lang === "zh" ? "手机号码" : "Phone number"}</span>
            <input class="cd-input f-mono" inputmode="numeric" placeholder="3025550194" bind:value={newPhoneDigits} />
          </label>
        </div>
      {/if}

      {#if newType === "cloud_account"}
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "控制台地址" : "Console URL"}</span>
          <input class="cd-input f-mono" type="url" placeholder="https://console.aws.amazon.com" bind:value={newConsoleUrl} />
        </label>
        <div class="cd-sub-sec">
          <div class="servers-head">
            <span class="cd-lbl">{appState.lang === "zh" ? "关联主机" : "Servers"} ({newServers.length})</span>
            <button class="btn btn-xs" onclick={addNewServer}>{appState.lang === "zh" ? "+ 添加主机" : "+ Add host"}</button>
          </div>
          {#each newServers as srv, i (i)}
            <div class="server-row">
              <input class="sh-input" placeholder={appState.lang === "zh" ? "主机地址" : "Host"} bind:value={srv.host} />
              <input class="sh-input" placeholder={appState.lang === "zh" ? "用户名" : "User"} bind:value={srv.ssh_user} />
              <input class="sh-input" type="number" min="1" max="65535" placeholder="22"
                value={srv.port ?? ""} oninput={(e) => setServerPort(srv, e.currentTarget.value)} />
              <button class="cp" onclick={() => removeNewServer(i)}>{appState.lang === "zh" ? "删" : "Del"}</button>
            </div>
          {/each}
        </div>
      {/if}

      {#if newType === "ssh_key"}
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "密钥算法" : "Algorithm"}</span>
          <select class="cd-input f-mono" bind:value={newSshAlgo}>
            <option value="ed25519">Ed25519</option>
            <option value="rsa4096">RSA-4096</option>
            <option value="rsa2048">RSA-2048</option>
            <option value="ecdsa_p256">ECDSA P-256</option>
          </select>
        </label>
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "OpenSSH 公钥" : "Public key"}</span>
          <input class="cd-input f-mono" placeholder="ssh-ed25519 AAAA…" bind:value={newSshPub} />
        </label>
        <label class="cd-field">
          <span class="cd-lbl">{appState.lang === "zh" ? "公钥指纹" : "Fingerprint"}</span>
          <input class="cd-input f-mono" placeholder="SHA256:…" bind:value={newFingerprint} />
        </label>
      {/if}

      {#if newType === "platform_account" || newType === "card" || newType === "cloud_account" || newType === "ssh_key"}
        <label class="cd-field">
          <span class="cd-lbl">
            {newType === "card"
              ? (appState.lang === "zh" ? "完整卡号（独立加密存储）" : "Card number (encrypted)")
              : newType === "platform_account"
                ? (appState.lang === "zh" ? "登录密码（独立加密存储）" : "Password (encrypted)")
                : newType === "cloud_account"
                  ? (appState.lang === "zh" ? "根凭据（独立加密存储）" : "Root credential (encrypted)")
                  : (appState.lang === "zh" ? "私钥原文（独立加密存储）" : "Private key (encrypted)")}
          </span>
          <input class="cd-input f-mono" type="password" autocomplete="new-password" placeholder="••••••••••••" bind:value={newSecret} />
        </label>
      {/if}
    </div>

    <footer class="cd-foot">
      <button class="btn btn-xs" onclick={() => { void doCreate(true); }}>{appState.lang === "zh" ? "保存并继续" : "Save & add another"}</button>
      <button class="btn btn-xs btn-gold" onclick={() => { void doCreate(false); }}>{appState.lang === "zh" ? "保存资产" : "Save"}</button>
    </footer>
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

  <!-- 中栏：标准卡 / 32px 高密表 -->
  <section class="v-col v-col-mid" aria-label={t("va_list")}>
    <div class="v-col-head">
      {selectedCat === "recycle" ? t("trash_title") : selectedCat === "address" ? t("addr_book") : t("va_list")}
      <span class="f-mono v-count">{list.length}</span>
      {#if selectedCat === "recycle"}
        <span class="f-mono v-count">· 30d</span>
      {/if}
    </div>
    <div class="v-body">
      {#if selectedCat === "all" && showMatrix}
        <div class="mx-wrap" role="grid" aria-label={t("mx_title")} style="--mx-n: {matrixRegions.length}">
          <div class="mx-row mx-head" role="row">
            <span class="mx-corner">{t("mx_service")} × {t("mx_region")}</span>
            {#each matrixRegions as rg (rg)}
              <span class="mx-h f-mono" role="columnheader">{rg}</span>
            {/each}
          </div>
          {#each matrixTypes as ty (ty)}
            <div class="mx-row" role="row">
              <span class="mx-t" role="rowheader">{entityTypeLabel(ty)}</span>
              {#each matrixRegions as rg (rg)}
                {@const n = matrixCount(ty, rg)}
                {#if n > 0}
                  <button class="mx-cell hit" role="gridcell" style={`background: rgba(202,168,98,${(0.10 + 0.45 * (n / matrixMax)).toFixed(2)})`} onclick={() => matrixJump(ty, rg)} aria-label={`${ty} · ${rg} · ${n}`} title={`${ty} · ${rg} · ${n}`}>
                    <span class="f-mono">{n}</span>
                  </button>
                {:else}
                  <span class="mx-cell" role="gridcell" aria-label={`${ty} · ${rg} · 0`}><span class="f-mono mx-zero">·</span></span>
                {/if}
              {/each}
            </div>
          {/each}
        </div>
      {/if}
      {#if viewMode === "cards"}
        {#each list as r (r.id)}
          {@const rg = recycleAge(r)}
          {#if selectedCat === "recycle" && !isPreview}
            <div class="v-item-wrap">
              <button class="v-item v-item-flex" class:on={selectedRecord?.id === r.id} onclick={() => { void selectEntity(r.id); }}>
                <span class="monogram" aria-hidden="true">{codeFor(r.display_name)}</span>
                <span>
                  <span class="v-item-name">{appState.mask ? "••••••" : r.display_name}</span>
                  <span class="v-item-sub">{entityTypeLabel(r.entity_type)}{r.region_code ? ` · ${r.region_code}` : ""}{` · ${appState.lang === "zh" ? `删${rg.age}天·剩${rg.left}天` : `d${rg.age}·${rg.left} left`}`}</span>
                </span>
              </button>
              <button class="btn btn-xs v-restore-btn" onclick={() => { void (async () => { await restoreEntity({ entity_id: r.id }); showToast(t("restored")); await reload(); })(); }} aria-label={`${t("restore")} ${r.display_name}`}>{t("restore")}</button>
            </div>
          {:else}
            <div class="v-sync-wrap">
              <button class="v-item" class:on={selectedRecord?.id === r.id} onclick={() => { void selectEntity(r.id); }}>
                <span class="monogram" aria-hidden="true">{codeFor(r.display_name)}</span>
                <span>
                  <span class="v-item-name">{appState.mask ? "••••••" : r.display_name}</span>
                  <span class="v-item-sub">{entityTypeLabel(r.entity_type)}{r.region_code ? ` · ${r.region_code}` : ""}</span>
                </span>
              </button>
              {#if syncConflictSet.has(r.id)}
                <button class="tag tag-w v-sync-tag" onclick={() => focusSyncConflict(r.id)} title={appState.lang === "zh" ? "查看同步冲突审单" : "Review sync conflict"} aria-label={`${r.display_name} · ${appState.lang === "zh" ? "同步冲突" : "sync conflict"}`}>[同步冲突]</button>
              {/if}
            </div>
          {/if}
        {/each}
      {:else}
        <div class="v-table" role="table" aria-label={t("dense_table")}>
          {#each list as r (r.id)}
            {@const rg = recycleAge(r)}
            <div class="v-trow-wrap" role="row">
              <button class="v-trow" class:on={selectedRecord?.id === r.id} onclick={() => { void selectEntity(r.id); }}>
                <span class="f-mono v-tname">{appState.mask ? "••••••" : r.display_name}</span>
                <span class="v-tsub">{entityTypeLabel(r.entity_type)}{r.region_code ? ` · ${r.region_code}` : ""}{selectedCat === "recycle" ? ` · ${rg.age}d/${rg.left}` : ""}</span>
              </button>
              {#if syncConflictSet.has(r.id)}
                <button class="tag tag-w v-sync-tag" onclick={() => focusSyncConflict(r.id)} title={appState.lang === "zh" ? "查看同步冲突审单" : "Review sync conflict"} aria-label={`${r.display_name} · ${appState.lang === "zh" ? "同步冲突" : "sync conflict"}`}>[同步冲突]</button>
              {/if}
              {#if selectedCat === "recycle" && !isPreview}
                <button class="btn btn-xs v-restore-btn" onclick={() => { void restoreEntity({ entity_id: r.id }); }} aria-label={`${t("restore")} ${r.display_name}`}>{t("restore")}</button>
              {/if}
            </div>
          {/each}
        </div>
      {/if}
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
        <span class="v-count">{entityTypeLabel(ent.entity_type)}</span>
      </div>
      <div class="v-body v-detail-wrap">
       <div class="v-detail-body">
        <div class="v-main-title mask-target">{appState.mask ? "••••••" : ent.display_name}</div>
        <div class="v-region-line">{entityTypeLabel(ent.entity_type)}{ent.region_code ? ` · ${ent.region_code}` : ""}</div>
        {#if syncConflictSet.has(ent.id)}
          <div class="v-sync-line">
            <button class="tag tag-w v-sync-tag" onclick={() => focusSyncConflict(ent.id)} title={appState.lang === "zh" ? "查看同步冲突审单" : "Review sync conflict"} aria-label={`${ent.display_name} · ${appState.lang === "zh" ? "同步冲突" : "sync conflict"}`}>[同步冲突]</button>
          </div>
        {/if}
        <div class="field-table">
        <div class="sh-row">
          <span class="sh-k">{appState.lang === "zh" ? "名称" : "Name"}</span><span class="sh-cell">
          {#if editingField === "display_name"}
            <input class="btn btn-xs" bind:value={editingValue} />
            <button class="btn btn-xs" onclick={() => { void commitEdit(); }} aria-label={appState.lang === "zh" ? "保存" : "Save"}><svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/></svg></button>
            <button class="btn btn-xs" onclick={cancelEdit} aria-label={appState.lang === "zh" ? "取消" : "Cancel"}><svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6 L18 18 M18 6 L6 18" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/></svg></button>
          {:else}
            <b class="mask-target">{appState.mask ? "••••••" : ent.display_name}</b>
            {#if !isPreview}
              <button class="cp" onclick={() => startEdit("display_name", ent.display_name)} aria-label={appState.lang === "zh" ? "编辑名称" : "Edit name"}><svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 19 L6.2 13.8 L15.7 4.3 L19.7 8.3 L10.2 17.8 Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round"/><path d="M13.8 6.2 L17.8 10.2" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/></svg></button>
            {/if}
          {/if}
          </span>
        </div>
        <div class="sh-row">
          <span class="sh-k">{appState.lang === "zh" ? "所属地区" : "Region"}</span><span class="sh-cell">
          {#if editingField === "region_code"}
            <input class="btn btn-xs" bind:value={editingValue} />
            <button class="btn btn-xs" onclick={() => { void commitEdit(); }} aria-label={appState.lang === "zh" ? "保存" : "Save"}><svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round"/></svg></button>
            <button class="btn btn-xs" onclick={cancelEdit} aria-label={appState.lang === "zh" ? "取消" : "Cancel"}><svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M6 6 L18 18 M18 6 L6 18" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/></svg></button>
          {:else}
            <b class="f-mono">{ent.region_code ?? "—"}</b>
            {#if !isPreview}
              <button class="cp" onclick={() => startEdit("region_code", ent.region_code ?? "")} aria-label={appState.lang === "zh" ? "编辑地区" : "Edit region"}><svg width="11" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 19 L6.2 13.8 L15.7 4.3 L19.7 8.3 L10.2 17.8 Z" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round"/><path d="M13.8 6.2 L17.8 10.2" stroke="currentColor" stroke-width="1.25" stroke-linecap="round"/></svg></button>
            {/if}
          {/if}
          </span>
        </div>
        {#if ent.entity_type === "address"}
          {@const addrRows = ([
            ["country_code", addrText("country_code")],
            ["admin_area", addrText("admin_area")],
            ["city", addrText("city")],
            ["line1", addrText("line1")],
            ["line2", addrText("line2")],
            ["postal_code", addrText("postal_code")],
            ["is_default_billing", addrText("is_default_billing")],
            ["address_fingerprint", addrText("address_fingerprint") || addrText("fingerprint")],
          ] as Array<[string, string]>).filter((row) => row[1] !== "")}
          {#each addrRows as [ak, av] (ak)}
            <div class="sh-row">
              <span class="sh-k">{addrFieldLabel(ak)}</span>
              <span class="sh-cell"><b class="f-mono mask-target">{(appState.mask && ak !== "is_default_billing" && ak !== "address_fingerprint") ? "••••••" : av}</b></span>
              <button class="cp" onclick={() => copyPlainText(av, addrFieldLabel(ak))} aria-label={`${t("va_copy")} ${addrFieldLabel(ak)}`}>{t("va_copy")}</button>
            </div>
          {/each}
        {/if}
        {#if ent.entity_type === "platform_account" || ent.entity_type === "cloud_account" || ent.entity_type === "card"}
          {@const ref = attrs["password_ref"] ?? attrs["root_credential_ref"] ?? attrs["pan_ref"] ?? attrs["cvv_ref"]}
          {@const blob = (ref as { cold_blob_id?: string } | undefined)?.cold_blob_id}
          {@const key = `${ent.id}:secret`}
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "高敏" : "Secret"}</span>
            <span class="sh-cell"><b class="f-mono">{revealed[key] ?? "••••••••••••"}</b>
            {#if !isPreview}
              <button class="cp"
                onpointerdown={() => { void revealField(blob, key, ent.id, "secret"); }}
                onpointerup={() => hideField()}
                onpointerleave={() => hideField()}
                onpointercancel={() => hideField()}
                onmouseup={() => hideField()}
                onmouseleave={() => hideField()}
                onblur={() => hideField()}>
                {appState.lang === "zh" ? "按住显露" : "Hold"}
              </button>
              <button class="cp" onclick={() => { void copySecret(blob, ent.id, "secret", t("va_copy")); }}>
                {t("va_copy")}
              </button>
            {/if}
            </span>
          </div>
        {/if}
        {#if ent.entity_type === "cloud_account"}
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "关联主机" : "Servers"}</span>
            <span class="sh-cell"><b class="f-mono">{cloudServersDraft?.length ?? 0}</b></span>
            <button class="cp" onclick={addDraftServer}>{appState.lang === "zh" ? "添加主机" : "Add host"}</button>
          </div>
          {#if cloudServersDraft}
            {#each cloudServersDraft as srv, i (i)}
              <div class="server-row server-row-detail">
                <input class="sh-input" placeholder="host" aria-label="host" bind:value={srv.host} />
                <input class="sh-input" placeholder="ssh_user" aria-label="ssh user" bind:value={srv.ssh_user} />
                <input class="sh-input" type="number" min="1" max="65535" placeholder="22" aria-label="port"
                  value={srv.port ?? ""} oninput={(e) => setServerPort(srv, e.currentTarget.value)} />
                <input class="sh-input" placeholder="region" aria-label="region" bind:value={srv.region_code} />
                <select class="sh-select" aria-label="ssh key" bind:value={srv.ssh_key_id}>
                  <option value="">{appState.lang === "zh" ? "未绑定 SSH" : "No SSH key"}</option>
                  {#each sshKeyOptions as k (k.id)}
                    <option value={k.id}>{k.display_name}</option>
                  {/each}
                </select>
                <button class="cp" onclick={() => removeDraftServer(i)} aria-label={appState.lang === "zh" ? "删除主机" : "Remove host"}>{appState.lang === "zh" ? "删除" : "Remove"}</button>
              </div>
            {/each}
            <div class="servers-actions">
              <button class="btn btn-xs btn-gold" disabled={cloudServersSaving || isPreview} onclick={() => { void saveCloudServers(); }}>
                {cloudServersSaving ? (appState.lang === "zh" ? "保存中" : "Saving") : (appState.lang === "zh" ? "保存主机" : "Save hosts")}
              </button>
            </div>
          {/if}
        {/if}
        {#if ent.entity_type === "ssh_key"}
          {@const sshAlg = String((attrs as Record<string, unknown>)["algorithm"] ?? "—")}
          {@const sshFp = String((attrs as Record<string, unknown>)["fingerprint"] ?? "")}
          {@const sshPub = String((attrs as Record<string, unknown>)["public_key"] ?? "")}
          {@const sshPrivRef = (attrs as Record<string, unknown>)["private_key_ref"] as { cold_blob_id?: string } | undefined}
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "密钥算法" : "Algorithm"}</span>
            <span class="sh-cell"><b class="f-mono">{sshAlg}</b></span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "公钥指纹" : "Fingerprint"}</span>
            <span class="sh-cell"><b class="f-mono">{appState.mask ? "••••••••••••" : (sshFp || "—")}</b>
              {#if sshFp && !appState.mask && !isPreview}
                <button class="cp" onclick={() => { void copySshText(sshFp, appState.lang === "zh" ? "公钥指纹" : "fingerprint", ent.id); }}>{t("va_copy")}</button>
              {/if}
            </span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "公钥内容" : "Public key"}</span>
            <span class="sh-cell"><b class="f-mono ssh-pub">{appState.mask ? "••••••••••••" : (sshPub ? `${sshPub.slice(0, 42)}…` : "—")}</b>
              {#if sshPub && !appState.mask && !isPreview}
                <button class="cp" onclick={() => { void copySshText(sshPub, appState.lang === "zh" ? "公钥" : "public key", ent.id); }}>{t("va_copy")}</button>
              {/if}
            </span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "私钥状态" : "Private key"}</span>
            <span class="sh-cell"><b>{sshPrivRef?.cold_blob_id ? (appState.lang === "zh" ? "已本地加密封存" : "Encrypted locally") : (appState.lang === "zh" ? "未绑定" : "Unbound")}</b></span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "挑战签名" : "Challenge"}</span>
            <span class="sh-cell">
              {#if !isPreview}
                <input class="btn btn-xs" style="min-width:150px;" bind:value={signChallenge} aria-label="challenge" />
                <button class="cp" disabled={signing} onclick={() => { void doSshSignTest(ent.id); }}>{signing ? (appState.lang === "zh" ? "签名中" : "Signing") : (appState.lang === "zh" ? "离线挑战签名测试" : "Offline sign test")}</button>
              {:else}
                <b class="f-mono">—</b>
              {/if}
            </span>
          </div>
          {#if signResult && !appState.mask}
            <div class="sh-row">
              <span class="sh-k">signature</span>
              <span class="sh-cell"><b class="f-mono ssh-pub">{signResult.slice(0, 56)}…</b>
                <button class="cp" onclick={() => { void copySshText(signResult ?? "", "signature", ent.id); }}>{t("va_copy")}</button>
              </span>
            </div>
          {/if}
          {@const riskSources = detail.risk?.sources ?? []}
          {#if riskSources.length > 0}
            <div class="sh-row">
              <span class="sh-k">{appState.lang === "zh" ? "复用风险" : "Reuse risk"}</span>
              <span class="sh-cell"><span class="tag tag-w f-mono">{appState.lang === "zh" ? `跨组复用 · ${riskSources.length} 源` : `cross-group reuse · ${riskSources.length}`}</span></span>
            </div>
          {/if}
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "绑定主机" : "Bind host"}</span>
            <span class="sh-cell">
              <select class="sh-select" bind:value={bindTargetCloudId} aria-label="target cloud account">
                <option value="">{appState.lang === "zh" ? "选择云账户" : "Select cloud account"}</option>
                {#each cloudAccounts as c (c.id)}
                  <option value={c.id}>{c.display_name}</option>
                {/each}
              </select>
              <button class="cp" disabled={bindBusy || isPreview || !bindTargetCloudId} onclick={() => { void bindSshToCloud(ent.id); }}>{appState.lang === "zh" ? "绑定到云主机" : "Bind to cloud host"}</button>
            </span>
          </div>
        {/if}
        {#if ent.entity_type === "browser_container" || ent.entity_type === "platform_account"}
          {@const sessRef = (attrs as Record<string, unknown>)["session_state_ref"] as { cold_blob_id?: string } | undefined}
          {@const sessBlob = sessRef?.cold_blob_id}
          <div class="sh-row">
            <span class="sh-k">{appState.lang === "zh" ? "登录会话态" : "Session"}</span>
            <span class="sh-cell">
              {#if sessBlob}
                <b>{appState.lang === "zh" ? "已本地加密封存" : "Encrypted session"}</b>
                {#if !appState.mask && !isPreview}
                  <button
                    class="cp"
                    onclick={() => {
                      void privateCopy(
                        { cold_blob_id: sessBlob, target_entity_id: ent.id, target_field: "session_state", action: "private_copy", context: "vault" },
                        t("copied"),
                      );
                    }}
                  >{t("va_copy")}</button>
                {/if}
              {:else}
                <span style="color:var(--t-4);">{appState.lang === "zh" ? "未绑定（按 Ctrl+V 粘贴浏览器会话可自动导入）" : "Unbound (press Ctrl+V to import browser session)"}</span>
              {/if}
            </span>
          </div>
        {/if}
        {#if ent.entity_type === "browser_container" || ent.entity_type === "platform_account"}
          {@const ttl = attrs["cookie_ttl_summary"] as EntityCookieTtlSummary | undefined}
          {#if ttl}
            <div class="sh-row">
              <span class="sh-k">{appState.lang === "zh" ? "会话有效期" : "Session TTL"}</span>
              <span class="sh-cell cookie-ttl f-mono">
                <span class="ttl-chip">{appState.lang === "zh" ? `域名 ${ttl.domain_count}` : `${ttl.domain_count} domains`}</span>
                <span class="ttl-chip">{appState.lang === "zh" ? `凭证 ${ttl.cookie_count}` : `${ttl.cookie_count} cookies`}</span>
                <span class="ttl-chip" style={ttl.expired_count > 0 ? "color:var(--err);" : "color:var(--t-3);"}>{appState.lang === "zh" ? `已过期 ${ttl.expired_count}` : `expired ${ttl.expired_count}`}</span>
                <span class="ttl-chip">{appState.lang === "zh" ? `临期 ${ttl.expiring_soon_count}` : `soon ${ttl.expiring_soon_count}`}</span>
                {#if ttl.earliest_expires_at}
                  <span class="ttl-chip">{formatTs(ttl.earliest_expires_at)}</span>
                {/if}
              </span>
            </div>
          {/if}
        {/if}
        {#if (detail.risk?.sources?.length ?? 0) > 0}
          {#each (detail.risk?.sources ?? []) as src, idx (idx)}
            <div class="sh-row">
              <span class="sh-k f-mono" title={src.source_entity_id}>{src.source_entity_id.slice(0, 8)}</span>
              <span class="sh-cell">
                <span class="tag tag-w f-mono">{appState.lang === "zh" ? "风险传导" : "Risk"} · {src.weight.toFixed(2)}</span>
                {#if src.reason}<span class="risk-reason">{src.reason}</span>{/if}
              </span>
              <span class="risk-actions">
                <button class="cp" onclick={() => openTarget({ view: "vault", entityId: src.source_entity_id })}>{appState.lang === "zh" ? "资产" : "Vault"}</button>
                <button class="cp" onclick={() => openTarget({ view: "graph", entityId: src.source_entity_id })}>{appState.lang === "zh" ? "图谱" : "Graph"}</button>
              </span>
            </div>
          {/each}
        {/if}
        <div class="sh-row">
          <span class="sh-k">{t("va_history")} ({history.length})</span><span class="sh-cell">
          <button class="cp" onclick={() => { if (historyOpen) closeDrawer(true); else openDrawer("entity_history"); }}>
            {historyOpen ? t("collapse") : t("va_history")}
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
    {:else}
      <div class="v-empty">{appState.lang === "zh" ? (isPreview ? "预览模式·无持久化数据" : "空库 · 暂无实体") : "Empty"}</div>
    {/if}
  </section>
</div>

{#if historyOpen || workshopOpen}
  <button class="drawer-scrim" aria-label={appState.lang === "zh" ? "关闭抽屉" : "Close drawer"} onclick={() => closeDrawer(true)}></button>
{/if}

{#if historyOpen}
  <aside class="history-drawer" aria-label={appState.lang === "zh" ? "字段历史版本" : "Field history"}>
    <div class="history-head">
      <span>{t("va_history")}</span>
      <button class="lnk btn-xs" onclick={() => closeDrawer(true)}>{t("collapse")}</button>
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

{#if workshopOpen}
  <aside class="ssh-drawer" aria-label={appState.lang === "zh" ? "SSH 工坊" : "SSH Workshop"}>
    <div class="history-head">
      <span>{appState.lang === "zh" ? "SSH 工坊" : "SSH Workshop"}</span>
      <button class="lnk btn-xs" onclick={() => closeDrawer(true)}>{t("collapse")}</button>
    </div>
    <div class="history-body">
      <div class="history-row">
        <div class="h-meta"><span class="h-field">algorithm</span></div>
        <div class="seg" role="tablist" aria-label="SSH algorithm">
          <button class="seg-b" class:on={sshAlgo === "ed25519"} onclick={() => { sshAlgo = "ed25519"; }}>ed25519</button>
          <button class="seg-b" class:on={sshAlgo === "rsa4096"} onclick={() => { sshAlgo = "rsa4096"; }}>rsa4096</button>
        </div>
      </div>
      <div class="history-row">
        <div class="h-meta"><span class="h-field">display_name</span></div>
        <input class="btn btn-xs ssh-input" placeholder={appState.lang === "zh" ? "显示名（必填）" : "Display name"} bind:value={sshDisplayName} />
      </div>
      <div class="history-row">
        <div class="h-meta"><span class="h-field">comment</span></div>
        <input class="btn btn-xs ssh-input" placeholder="comment" bind:value={sshComment} />
      </div>
      <div class="history-row">
        <div class="h-meta"><span class="h-field">region / group</span></div>
        <div style="display:flex;gap:6px;">
          <input class="btn btn-xs" style="width:80px;" placeholder="region" bind:value={sshRegion} />
          <select class="btn btn-xs" bind:value={sshGroup} aria-label="group">
            <option value="">— group —</option>
            {#each groups as g (g.id)}
              <option value={g.id}>{g.name}</option>
            {/each}
          </select>
        </div>
      </div>
      <div class="history-row">
        <span class="h-val f-mono">{appState.lang === "zh" ? "纯内存生成 · 私钥直封 ColdStore · 硬盘 0 明文落地" : "In-memory keygen · sealed to ColdStore · 0 plaintext on disk"}</span>
      </div>
      <div class="history-row">
        <button class="btn btn-xs btn-gold" disabled={sshGenerating || isPreview} onclick={() => { void doGenerateSsh(); }}>
          {sshGenerating ? (appState.lang === "zh" ? "生成中" : "Generating") : (appState.lang === "zh" ? "生成并封存" : "Generate")}
        </button>
        {#if isPreview}
          <span class="tag">{appState.lang === "zh" ? "预览模式·非持久化" : "Preview"}</span>
        {/if}
      </div>
      {#if sshResult}
        <div class="history-row">
          <div class="h-meta"><span class="h-field">fingerprint</span></div>
          <div class="h-val f-mono">{sshResult.fingerprint}</div>
          {#if !appState.mask}
            <button class="cp" onclick={() => { void copySshText(sshResult?.fingerprint ?? "", "fingerprint"); }}>{t("va_copy")}</button>
          {/if}
        </div>
        <div class="history-row">
          <div class="h-meta"><span class="h-field">public_key</span></div>
          <div class="h-val f-mono ssh-pub">{sshResult.public_key}</div>
          {#if !appState.mask}
            <button class="cp" onclick={() => { void copySshText(sshResult?.public_key ?? "", "public_key"); }}>{t("va_copy")}</button>
          {/if}
        </div>
        <div class="history-row">
          <button class="cp" onclick={clearSshResult}>{appState.lang === "zh" ? "清除显示副本" : "Clear display copy"}</button>
        </div>
      {/if}
      <div class="history-row">
        <div class="h-meta"><span class="h-field">{appState.lang === "zh" ? "绑定到云主机" : "Bind to cloud host"}</span></div>
        <div class="bind-row">
          <select class="btn btn-xs" bind:value={bindTargetCloudId} aria-label="target cloud account">
            <option value="">{appState.lang === "zh" ? "选择云账户" : "Select cloud account"}</option>
            {#each cloudAccounts as c (c.id)}
              <option value={c.id}>{c.display_name}</option>
            {/each}
          </select>
          <button class="btn btn-xs btn-gold" disabled={bindBusy || isPreview || !sshResult?.entityId} onclick={() => { void bindSshToCloud(sshResult?.entityId ?? ""); }}>{appState.lang === "zh" ? "绑定" : "Bind"}</button>
        </div>
        {#if !sshResult?.entityId}
          <div class="h-val">{appState.lang === "zh" ? "请先在上方生成并封存 SSH 密钥实体" : "Generate and seal an SSH key entity first"}</div>
        {/if}
        {#if cloudAccounts.length === 0}
          <div class="h-val">{appState.lang === "zh" ? "暂无云账户：请先在资产库新建 cloud_account" : "No cloud account: create one in Vault first"}</div>
        {/if}
      </div>
    </div>
  </aside>
{/if}

<style>
/* ---- 次级工具栏内标题 ---- */
.sub-title { font-size: 14px; font-weight: 600; color: var(--t-1); font-family: var(--font-serif); }

/* ---- 云账户新建与详情：主机行编辑（32px 行高，发丝线切分） ---- */
.servers-head {
  height: 28px; display: flex; align-items: center; gap: 10px;
}
.server-row {
  display: grid; grid-template-columns: 1.3fr 1fr 78px 100px auto;
  gap: 6px; align-items: center; height: 32px;
}
.server-row-detail { grid-template-columns: 1.2fr 0.9fr 68px 86px 1.1fr auto; }
.server-row .sh-input, .server-row .sh-select { width: 100%; }
.servers-actions { display: flex; justify-content: flex-end; height: 32px; align-items: center; }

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
.v-count { font-size: 12px; line-height: 1.45; color: var(--t-4); font-variant-numeric: tabular-nums; }

.v-child {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  width: 100%; text-align: left;
  padding: 4px 14px 4px 30px;
  font-size: 12px; font-family: var(--font-serif); color: var(--t-4); cursor: pointer;
  border: none; border-radius: 2px; background: transparent;
  transition: color 0.13s, background 0.13s;
}
.v-child:hover { color: var(--t-2); background: var(--hov); }
.v-child.on { color: var(--gold); background: var(--act); box-shadow: inset 2px 0 0 var(--gold); }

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

/* ---- 中栏：卡片模式行内还原（左列对齐 + 右计数不挤压） ---- */
.v-item-wrap { display: flex; align-items: center; gap: 6px; border-bottom: 1px solid var(--l-1); padding: 2px 8px 2px 0; }
.v-item-flex { flex: 1; min-width: 0; width: auto; display: flex; align-items: center; gap: 10px; padding: 6px 0 6px 14px; border: none; border-bottom: none; border-radius: 2px; background: transparent; text-align: left; cursor: pointer; font-family: var(--font-serif); }
.v-item-flex:hover { background: var(--hov); }
.v-item-flex.on { background: var(--act); box-shadow: inset 2px 0 0 var(--gold); }
.v-restore-btn { flex-shrink: 0; }

/* ---- 中栏：高密表（v-table 32px 行，左名右注不挤压） ---- */
.v-table { display: flex; flex-direction: column; }
.v-trow-wrap { display: flex; align-items: center; gap: 6px; border-bottom: 1px solid var(--l-1); padding-right: 8px; }
.v-trow { flex: 1; min-width: 0; display: flex; align-items: center; justify-content: space-between; gap: 8px; height: var(--h-row); padding: 0 4px 0 14px; background: transparent; border: none; border-radius: 2px; cursor: pointer; text-align: left; }
.v-trow:hover { background: var(--hov); }
.v-trow.on { background: var(--act); box-shadow: inset 2px 0 0 var(--gold); }
.v-tname { flex: 1; min-width: 0; font-size: 12px; color: var(--t-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.v-tsub { flex-shrink: 0; font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 45%; }

/* ---- 星阵热图（业务 × 地区）：发丝线分区，点击聚合直达明细 ---- */
.mx-wrap { border-bottom: 1px solid var(--l-1); background: var(--bg-0); overflow-x: auto; overflow-y: auto; flex-shrink: 0; max-height: 232px; }
.mx-row { display: grid; grid-template-columns: 96px repeat(var(--mx-n, 3), minmax(40px, 1fr)); border-bottom: 1px solid var(--l-1); min-width: 100%; }
.mx-row:last-child { border-bottom: none; }
.mx-head { background: var(--bg-1); position: sticky; top: 0; z-index: 1; }
.mx-corner, .mx-h, .mx-t { display: flex; align-items: center; padding: 0 8px; min-height: 28px; font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.mx-h { justify-content: center; padding: 0 4px; border-left: 1px solid var(--l-1); }
.mx-t { color: var(--t-2); }
.mx-cell { display: flex; align-items: center; justify-content: center; min-height: 28px; border-left: 1px solid var(--l-1); font-size: 12px; line-height: 1.45; color: var(--t-2); }
button.mx-cell { cursor: pointer; background: transparent; border-top: none; border-right: none; border-bottom: none; border-radius: 0; font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
button.mx-cell:hover { outline: 1px solid var(--gold); outline-offset: -1px; }
button.mx-cell:focus-visible { outline: 1px solid var(--gold); outline-offset: -1px; }
button.mx-cell.hit { color: var(--t-1); font-weight: 600; }
.mx-zero { color: var(--t-4); }

.v-item-name {
  font-size: 13px; font-weight: 500; color: var(--t-1);
  display: flex; align-items: center; gap: 6px;
}
.v-item-sub { font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4); margin-top: 2px; }

/* P3B-FE-A · 同步冲突角标：兄弟元素包裹容器，严禁按钮嵌套按钮 */
.v-sync-wrap { display: flex; align-items: center; border-bottom: 1px solid var(--l-1); }
.v-sync-wrap .v-item { flex: 1; min-width: 0; border-bottom: none; }
.v-sync-line { display: flex; align-items: center; gap: 6px; margin-bottom: 10px; }
.v-sync-tag { font-family: var(--font-mono); cursor: pointer; flex-shrink: 0; }
.v-sync-tag:hover { border-color: var(--gold); color: var(--gold); }
.v-trow-wrap .v-sync-tag { margin-right: 8px; }
.v-sync-wrap .v-sync-tag { margin-right: 8px; }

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

.v-main-title { font-size: 18px; font-weight: 600; color: var(--t-1); margin-bottom: 4px; font-family: var(--font-serif); }
.v-region-line { font-size: 12px; color: var(--t-4); margin-bottom: 14px; }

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
.sh-k { font-size: 12px; color: var(--t-4); white-space: nowrap; }
.sh-cell { min-width: 0; height: var(--h-cell); display: flex; align-items: center; gap: 6px; }
.sh-cell b { font-family: var(--font-mono); font-size: 13px; }
.v-detail-body :global(.sh-val) { font-family: var(--font-mono); font-size: 13px; }

/* sh-val / sh-input 已在 app.css 定义，此处继承 */

/* ---- 风险传导直达 / Cookie TTL / SSH 绑定 ---- */
.risk-reason {
  min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  font-size: 12px; line-height: 1.45; color: var(--t-4);
}
.risk-actions { display: flex; align-items: center; gap: 4px; }
.cookie-ttl { gap: 10px; overflow: hidden; }
.ttl-chip { font-size: 12px; line-height: 1.45; color: var(--t-3); white-space: nowrap; }
.bind-row { display: flex; align-items: center; gap: 6px; }

/* ---- 抽屉遮罩（与抽屉同层，DOM 后置抽屉覆盖其上） ---- */
.drawer-scrim {
  position: fixed; inset: 0;
  z-index: var(--z-drawer);
  background: var(--drawer-scrim);
  border: none; padding: 0; cursor: default;
}

/* ---- 历史抽屉（右侧固定滑出） ---- */
.history-drawer {
  position: fixed; top: 84px; right: 0; bottom: 28px; width: 280px;
  display: flex; flex-direction: column;
  border-left: 1px solid var(--l-1);
  background: var(--bg-0); overflow: hidden;
  z-index: var(--z-drawer);
  animation: drawer-slide 0.18s ease-out;
}
@keyframes drawer-slide {
  from { transform: translateX(16px); opacity: 0; }
  to   { transform: translateX(0);    opacity: 1; }
}

.history-head {
  height: var(--h-subbar); flex-shrink: 0;
  display: flex; align-items: center; justify-content: space-between;
  padding: 0 12px; font-size: 12px; font-weight: 600; color: var(--t-2);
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
.h-field { font-size: 12px; line-height: 1.45; color: var(--gold); font-weight: 500; }
.h-ts    { font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-4); }
.h-val   { font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-3); word-break: break-all; }

/* ---- 空态 ---- */
.v-empty {
  flex: 1; display: flex; align-items: center; justify-content: center;
}

/* ---- P2B Batch 2 · SSH 工坊侧抽屉（复用 history-drawer 发丝线语言） ---- */
.ssh-drawer {
  position: fixed; top: 84px; right: 0; bottom: 28px; width: 300px;
  display: flex; flex-direction: column;
  border-left: 1px solid var(--l-1);
  background: var(--bg-1); z-index: var(--z-drawer);
  animation: drawer-slide 0.18s ease-out;
}
.ssh-input { min-width: 170px; }
.ssh-pub { word-break: break-all; max-width: 220px; overflow: hidden; text-overflow: ellipsis; }

/* ---- P1-03 顶栏防折行 & 420px 右侧滑出结构化新建实体抽屉 ---- */
.va-subbar { overflow: hidden; }
.va-sub-left { display: flex; align-items: center; gap: 10px; min-width: 0; }
.va-sub-right { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
.va-title-nowrap { white-space: nowrap; flex-shrink: 0; }
.va-cat-cnt { font-size: 11.5px; color: var(--t-4); }

.create-drawer {
  position: fixed; top: 44px; right: 0; bottom: 28px; width: 420px; max-width: 94vw;
  display: flex; flex-direction: column;
  background: var(--bg-1); border-left: 1px solid var(--l-g);
  z-index: calc(var(--z-drawer) + 1);
  animation: drawer-slide 220ms var(--ease-vault) both;
}
.cd-head {
  display: flex; align-items: center; justify-content: space-between; gap: 10px;
  padding: 12px 16px; border-bottom: 1px solid var(--l-1); background: var(--bg-0); flex-shrink: 0;
}
.cd-head strong { display: block; font-size: 14px; font-weight: 600; color: var(--t-1); }
.cd-sub { display: block; font-size: 11.5px; color: var(--t-4); margin-top: 2px; }
.cd-smart-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 8px 16px; background: var(--act); border-bottom: 1px solid var(--l-g); flex-shrink: 0;
}
.cd-smart-hint { font-size: 12px; color: var(--t-2); }
.cd-body {
  flex: 1; min-height: 0; overflow-y: auto;
  padding: 14px 16px; display: flex; flex-direction: column; gap: 12px;
}
.cd-field { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.cd-lbl { font-size: 12px; color: var(--t-3); }
.cd-input {
  width: 100%; height: 32px; padding: 0 9px;
  background: var(--bg-in); border: 1px solid var(--l-2); border-radius: 2px;
  color: var(--t-1); font-size: 12px; outline: none; box-sizing: border-box;
}
.cd-input:focus { border-color: var(--gold); }
.cd-row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.cd-sub-sec { display: flex; flex-direction: column; gap: 6px; padding-top: 6px; border-top: 1px solid var(--l-1); }
.cd-foot {
  display: flex; align-items: center; justify-content: flex-end; gap: 8px;
  padding: 10px 16px; border-top: 1px solid var(--l-1); background: var(--bg-0); flex-shrink: 0;
}
</style>
