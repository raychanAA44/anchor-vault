<!-- Anchor Vault v0.7 · R5.5 资产库视图（物理翻转卡 + 全站图标化降噪与单一剪贴板租约） -->
<script lang="ts">
  import { onMount, onDestroy, untrack } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listEntities,
    listGroups,
    upsertGroup,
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
    compilePaste,
    generateSshKey,
    sshSign,
    privateCopy,
  } from "../stores/vaultStore.svelte";
  import {
    navigationStore,
    openDrawer,
    closeDrawer,
    openImportWizard,
    focusSyncConflict,
    clearPendingVaultCreate,
    registerEscHandler,
  } from "../stores/navigationStore.svelte";
  import { entityCategory, entityTypeLabel, normalizeEntityType } from "../i18n";
  import VaultIcon from "./VaultIcon.svelte";
  import CategoryOverview from "./vault/CategoryOverview.svelte";
  import PaymentFlipCard, { type PaymentFieldKey } from "./cards/PaymentFlipCard.svelte";
  import IdentityFlipCard, { type IdentityAddrItem } from "./cards/IdentityFlipCard.svelte";
  import SimFlipCard from "./cards/SimFlipCard.svelte";
  import RuntimeNodeFlipCard, { type RuntimeNodeField } from "./cards/RuntimeNodeFlipCard.svelte";
  import type { CardMaterial, PhysicalCardState } from "./cards/FlipCardFrame.svelte";
  import { clipboardLease, claimClipboardLease } from "../stores/clipboardLease.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import TagPills from "./vault/TagPills.svelte";
  import { formatCardNumber4, lookupBinOffline, type BinInfo } from "../vault/binLookup";
  import { PLATFORM_CATEGORIES, PLATFORM_PRESETS, type PlatformPreset } from "../vault/platformPresets";
  import {
    normalizeRegionCode,
    regionError,
    emailError,
    cardError,
    expiryError,
    cvvError,
    hostError,
    portError,
    digitsOnly,
    parseExpiry,
    maskCardTail,
  } from "../vault/validators";
  import { totpNow } from "../vault/totp";
  import { buildHaystack, matchesQuery } from "../vault/searchIndex";
  import type { Entity, EntitySummary, EntityDetail, EntityType, RiskStatus, SecretRef, ServerEntry, FieldHistoryEntry } from "../types";

  type TopCat = "all" | "account" | "core" | "network";

  const zh = $derived(appState.lang === "zh");
  const entities = $derived(vaultStore.entities ?? []);
  const archived = $derived(vaultStore.archivedEntities ?? []);
  const groups = $derived(vaultStore.groups ?? []);
  const isPreview = $derived(vaultStore.isPreviewMode);
  const topCatTabs = $derived((["all", "account", "core", "network"] as TopCat[]).map((cat) => ({
    key: cat,
    label: catLabel(cat),
    badge: catCount(cat),
  })));
  const viewModeTabs = $derived([
    { key: "cards", label: zh ? "标准卡" : "Cards" },
    { key: "table", label: zh ? "高密表" : "Dense" },
    { key: "board", label: zh ? "分类看板" : "Board" },
  ]);
  const detail = $derived(vaultStore.selectedEntity);
  const syncSet = $derived(new Set(vaultStore.syncConflictEntityIds ?? []));
  function summaryTags(e: EntitySummary): string[] {
    const raw = (e as EntitySummary & { tags?: string[] }).tags;
    return Array.isArray(raw) ? raw : [];
  }
  const allVaultTags = $derived.by(() => {
    const s = new Set<string>();
    for (const e of entities) {
      for (const tg of summaryTags(e)) {
        if (tg && tg.trim()) s.add(tg.trim());
      }
    }
    return [...s].sort();
  });
  const sortedGroups = $derived(
    [...groups].sort((a, b) => (a.sort_order ?? 999) - (b.sort_order ?? 999) || a.name.localeCompare(b.name)),
  );
  const boardColumns = $derived.by(() => {
    const map = new Map<string, typeof filtered>();
    for (const r of filtered) {
      const k = normalizeEntityType(r.entity_type);
      const arr = map.get(k) ?? [];
      arr.push(r);
      map.set(k, arr);
    }
    return [...map.entries()];
  });
  const historyOpen = $derived(navigationStore.activeDrawer === "entity_history");
  const workshopOpen = $derived(navigationStore.activeDrawer === "ssh_workshop");

  let selectedCat = $state<TopCat>("all");
  let inRecycle = $state(false);
  let selectedGroupId = $state<string | null>(null);
  let selectedId = $state<string | null>(null);
  let query = $state("");
  let viewMode = $state<"cards" | "table" | "board">("cards");
  let newGroupOpen = $state(false);
  let newGroupName = $state("");
  let renamingGroupId = $state<string | null>(null);
  let renamingGroupName = $state("");
  let dragGroupId = $state<string | null>(null);
  let decoding = $state<Record<string, string>>({});
  let presetCat = $state<PlatformPreset["category"]>("dev_cloud");
  let quickHolderOpen = $state(false);
  let quickHolderName = $state("");
  let quickHolderFirst = $state("");
  let quickHolderLast = $state("");
  let quickHolderSaving = $state(false);
  let cardBillingMode = $state<"card" | "separate">("card");
  let cardBillLine1 = $state("");
  let cardBillCity = $state("");
  let cardBillState = $state("");
  let cardBillPostal = $state("");
  let cardBillCountry = $state("US");
  let binMatched = $state<BinInfo | null>(null);
  let formTags = $state<string[]>([]);
  let moreOpen = $state<boolean>(false);
  let matrixOpen = $state<boolean>(false);
  let moreRef: HTMLElement | null = $state(null);

  let editingField = $state<string | null>(null);
  let editingValue = $state("");

  let revealed = $state<Record<string, string>>({});
  let revealSeq = 0;

  let searchExtra = $state<Record<string, string>>({});
  let totpPlain = $state<string | null>(null);
  let totpCode = $state("");
  let totpLeft = $state(0);

  let historyList = $state<FieldHistoryEntry[]>([]);
  let historyLoading = $state(false);

  let cloudDraft = $state<ServerEntry[]>([]);
  let cloudDraftKey: string | null = $state(null);
  let cloudSaving = $state(false);

  let drawerOpen = $state(false);
  let drawerMode = $state<"create" | "edit">("create");
  let drawerType = $state<EntityType>("platform_account");
  let editId = $state<string | null>(null);
  let editOrigGroups = $state<string[]>([]);
  let editOrigTags = $state<string[]>([]);
  let editOrigStatus = $state<RiskStatus>("normal");
  let editOrigAttrs = $state<Record<string, unknown>>({});
  let formGroupIds = $state<string[]>([]);
  let formStatus = $state<RiskStatus>("normal");
  let formErrors = $state<Record<string, string>>({});
  let saving = $state(false);

  let form = $state({
    displayName: "",
    region: "",
    tags: "",
    notes: "",
    platformName: "",
    serviceType: "social_custom",
    loginUrl: "",
    loginMethod: "password",
    handle: "",
    password: "",
    totp: "",
    primaryEmailId: "",
    regIdentityId: "",
    consoleUrl: "",
    accountId: "",
    tenancyId: "",
    rootCred: "",
    label: "",
    pan: "",
    expiry: "",
    cvv: "",
    brand: "other",
    currency: "",
    holderId: "",
    billingId: "",
    emailAddr: "",
    emailPassword: "",
    recoveryEmail: "",
    recoveryPhone: "",
    emailTotp: "",
    emailBackupCodes: "",
    emailCreatedDate: "",
    emailDeviceNote: "",
    emailMethod: "password",
    ownerId: "",
    firstName: "",
    lastName: "",
    companyName: "",
    dob: "",
    docLast4: "",
    line1: "",
    line2: "",
    city: "",
    adminArea: "",
    postal: "",
    country: "",
    countryCode: "",
    phoneNumber: "",
    carrier: "",
    lineType: "unknown",
    proxyHost: "",
    proxyPort: "",
    proxyProto: "socks5",
    proxyPostal: "",
    proxyNotes: "",
    sshAlgo: "ed25519",
    sshPub: "",
    sshFp: "",
    sshPriv: "",
    sshComment: "",
    containerLabel: "",
    containerKind: "other",
    profileHint: "",
  });

  let pasteText = $state("");
  let pasteBusy = $state(false);
  let pasteHint = $state("");

  let wsName = $state("");
  let wsAlgo = $state("ed25519");
  let wsComment = $state("");
  let wsRegion = $state("");
  let wsGroup = $state("");
  let wsBusy = $state(false);
  let wsResult = $state<{ public_key: string; fingerprint: string; entityId: string | null } | null>(null);
  let signChallenge = $state("anchor-vault-offline-challenge");
  let signResult = $state<string | null>(null);
  let signing = $state(false);
  let bindTargetId = $state("");

  function catLabel(c: TopCat): string {
    if (c === "all") return zh ? "全部" : "All";
    if (c === "account") return zh ? "平台账号" : "Accounts";
    if (c === "core") return zh ? "核心底座" : "Core";
    return zh ? "网络与密钥" : "NetKeys";
  }
  function catCount(c: TopCat): number {
    if (c === "all") return entities.length;
    return entities.filter((e) => entityCategory(e.entity_type) === c).length;
  }
  function groupCount(gid: string): number {
    return entities.filter((e) => (e.group_ids ?? []).includes(gid)).length;
  }
  function statusDot(s: string): string {
    if (s === "normal") return "var(--ok)";
    if (s === "expiring" || s === "appealing" || s === "risk_hold") return "var(--warn)";
    return "var(--err)";
  }
  function statusLabel(s: string): string {
    if (s === "normal") return zh ? "正常" : "OK";
    if (s === "expiring") return zh ? "将过期" : "Expiring";
    if (s === "appealing") return zh ? "申诉中" : "Appeal";
    if (s === "risk_hold") return zh ? "风控" : "Hold";
    if (s === "banned") return zh ? "封禁" : "Banned";
    return zh ? "归档" : "Arch";
  }
  function loginMethodLabel(raw: string): string {
    const k = (raw ?? "").trim().toLowerCase();
    if (k === "password") return zh ? "账密登录" : "Password";
    if (k === "google" || k === "oauth_google") return "Google";
    if (k === "github" || k === "oauth_github") return "GitHub";
    if (k === "passkey") return "Passkey";
    return raw;
  }
  function serviceTypeLabel(raw: string): string {
    const k = (raw ?? "").trim().toLowerCase();
    if (k === "cloud_servers") return zh ? "云与服务器" : "Cloud & Servers";
    if (k === "ai_compute") return zh ? "AI 与算力" : "AI & Compute";
    if (k === "finance_payments") return zh ? "金融与支付" : "Finance & Payments";
    if (k === "dev_ops") return zh ? "开发与运维" : "Dev & Ops";
    if (k === "subscriptions") return zh ? "订阅服务" : "Subscriptions";
    if (k === "network_proxies") return zh ? "网络与代理" : "Network & Proxies";
    if (k === "social_custom") return zh ? "社交与通用" : "Social & General";
    return raw;
  }
  function lineTypeLabel(raw: string): string {
    const k = (raw ?? "").trim().toLowerCase();
    if (k === "physical_sim") return zh ? "实体 SIM" : "Physical SIM";
    if (k === "unknown" || k === "" || k === "—") return "—";
    if (k === "esim") return "eSIM";
    if (k === "voip") return "VoIP";
    return raw;
  }
  function runtimeNodeState(ent: Entity): PhysicalCardState {
    const st = String(ent.status ?? "active").toLowerCase();
    if (st === "frozen" || st === "suspended" || st === "disabled" || st === "conflict" || st === "compromised") return "frozen";
    if (st === "expired" || st === "revoked") return "expired";
    if (st === "expiring") return "expiring";
    return "normal";
  }

  function runtimeNodeDotColor(state: PhysicalCardState): string {
    if (state === "frozen" || state === "expired") return "var(--err)";
    if (state === "expiring") return "var(--warn)";
    return "var(--ok)";
  }

  function proxyKindBadge(attrs: Record<string, unknown>): string {
    const raw = String(attrs["node_kind"] ?? attrs["exit_type"] ?? attrs["category"] ?? "").toLowerCase();
    if (raw.includes("res") || raw.includes("isp") || raw.includes("home")) return zh ? "住宅" : "Resi";
    if (raw.includes("dc") || raw.includes("data")) return zh ? "机房" : "DC";
    if (raw.includes("mobile") || raw.includes("4g") || raw.includes("5g")) return zh ? "移动" : "Mobile";
    if (raw.includes("vps") || raw.includes("cloud")) return "VPS";
    if (raw.includes("api")) return "API";
    const proto = String(attrs["protocol"] ?? "").toUpperCase();
    if (proto === "SOCKS5" || proto === "HTTP" || proto === "HTTPS") return zh ? "住宅" : "Resi";
    return zh ? "节点" : "Node";
  }

  function maskNodeEndpoint(host: string, port: unknown, proto: string): string {
    const p = proto ? proto.toUpperCase() : "NODE";
    const portStr = typeof port === "number" && port > 0 ? `:${port}` : "";
    if (!host) return `${p} ··· ${portStr}`.trim();
    const parts = host.split(".");
    const tail = parts.length >= 2 ? `.${parts[parts.length - 1]}` : host.slice(-4);
    return `${p} ···${tail}${portStr}`;
  }

  function proxyProtoLabel(raw: string): string {
    const k = (raw ?? "").trim().toLowerCase();
    if (k === "socks5") return "SOCKS5";
    if (k === "http") return "HTTP";
    if (k === "wireguard") return "WireGuard";
    if (k === "other") return zh ? "其他" : "Other";
    return raw;
  }
  function mailProtoLabel(raw: string): string {
    const k = (raw ?? "").trim().toLowerCase();
    if (k === "imap") return "IMAP";
    if (k === "jmap") return "JMAP";
    if (k === "pop3" || k === "pop") return "POP3";
    if (k === "bridge" || k === "proton" || k === "proton_bridge") return zh ? "本地桥接" : "Bridge";
    return raw;
  }
  function mailStatusLabel(raw: string): string {
    const k = (raw ?? "").trim().toLowerCase();
    if (k === "idle") return zh ? "空闲" : "Idle";
    if (k === "syncing" || k === "sync") return zh ? "同步中" : "Syncing";
    if (k === "ok" || k === "connected" || k === "ready") return zh ? "正常" : "OK";
    if (k === "error" || k === "failed") return zh ? "异常" : "Error";
    return raw;
  }
  function quickCopyLabel(ty: string): string {
    const n = normalizeEntityType(ty);
    if (n === "platform_account" || n === "cloud_account") return zh ? "拷密码" : "Pwd";
    if (n === "card") return zh ? "拷卡号" : "PAN";
    if (n === "email") return zh ? "拷地址" : "Addr";
    if (n === "proxy_node") return zh ? "拷节点" : "Node";
    if (n === "phone") return zh ? "拷号码" : "Num";
    if (n === "address") return zh ? "拷邮编" : "ZIP";
    if (n === "identity") return zh ? "拷姓名" : "Name";
    if (n === "ssh_key") return zh ? "拷公钥" : "Pub";
    return zh ? "复制" : "Copy";
  }
  function entityName(id: string | undefined | null): string {
    if (!id) return "";
    const f = entities.find((e) => e.id === id) ?? archived.find((e) => e.id === id);
    return f?.display_name ?? id.slice(0, 8);
  }
  function groupName(gid: string): string {
    return groups.find((g) => g.id === gid)?.name ?? gid;
  }

  const baseList = $derived(inRecycle ? archived : entities);
  const filtered = $derived.by(() => {
    let out = baseList;
    if (!inRecycle && selectedCat !== "all") {
      out = out.filter((e) => entityCategory(e.entity_type) === selectedCat);
    }
    if (!inRecycle && selectedGroupId) {
      out = out.filter((e) => (e.group_ids ?? []).includes(selectedGroupId as string));
    }
    const q = query.trim();
    if (!q) return out.slice(0, 400);
    return out.filter((e) => {
      const extra = searchExtra[e.id] ?? "";
      const hay = buildHaystack(e.display_name, entityTypeLabel(e.entity_type), e.region_code ?? "", {
        remark: extra,
      });
      return matchesQuery(hay, q);
    }).slice(0, 400);
  });

  const heatRows = $derived.by(() => {
    const types: string[] = ["platform_account", "card", "email", "identity", "proxy_node"];
    const regs = Array.from(new Set(entities.map((e) => e.region_code ?? "—"))).slice(0, 6);
    return types.map((ty) => ({
      ty,
      label: entityTypeLabel(ty),
      cells: regs.map((rg) => entities.filter((e) => e.entity_type === ty && (e.region_code ?? "—") === rg).length),
    }));
  });
  const heatRegs = $derived.by(() => Array.from(new Set(entities.map((e) => e.region_code ?? "—"))).slice(0, 6));

  const SEARCH_EXTRA_KEYS = ["handle", "account_identifier", "account_id", "address", "recovery_email", "last4", "number_digits", "postal_code", "line1", "city", "host", "notes", "label", "platform_name", "first_name", "last_name"];
  const VALID_SERVICE_TYPES = ["cloud_servers", "ai_compute", "finance_payments", "dev_ops", "subscriptions", "network_proxies", "social_custom"];
  const VALID_CARD_BRANDS = ["visa", "mastercard", "amex", "unionpay", "jcb", "discover", "other"];
  const VALID_DOCUMENT_TYPES = ["passport", "drivers_license", "residence_card", "brp", "ein", "national_id", "other"];

  function collectExtraParts(a: Record<string, unknown>): string {
    const parts: string[] = [];
    for (const k of SEARCH_EXTRA_KEYS) {
      const v = a[k];
      if (typeof v === "string" && v.trim()) parts.push(v.trim());
    }
    return parts.join(" ").slice(0, 500);
  }

  function normalizeServiceType(v: unknown): string {
    const s = typeof v === "string" ? v.trim() : "";
    return VALID_SERVICE_TYPES.includes(s) ? s : "social_custom";
  }

  function normalizeBrand(v: unknown): string {
    const s = typeof v === "string" ? v.trim() : "";
    return VALID_CARD_BRANDS.includes(s) ? s : "other";
  }

  let hydrateSeq = 0;

  function hydrateSearchExtras(): void {
    if (!hasTauriRuntime()) return;
    hydrateSeq += 1;
    const runId = hydrateSeq;
    void (async () => {
      const items = (vaultStore.entities ?? []).slice(0, 200);
      for (let i = 0; i < items.length; i += 8) {
        if (runId !== hydrateSeq) return;
        const batch = items.slice(i, i + 8).filter((e) => !searchExtra[e.id]);
        if (batch.length === 0) continue;
        const results = await Promise.all(
          batch.map((e) => invoke<EntityDetail>("vault_get_entity", { entity_id: e.id }).catch(() => null)),
        );
        if (runId !== hydrateSeq) return;
        let changed = false;
        const next = { ...untrack(() => searchExtra) };
        for (const d of results) {
          if (!d) continue;
          const a = d.entity.attributes as unknown as Record<string, unknown>;
          const parts = collectExtraParts(a);
          if (parts) {
            next[d.entity.id] = parts;
            changed = true;
          }
        }
        if (changed) searchExtra = next;
      }
    })();
  }

  async function reload(): Promise<void> {
    try {
      await Promise.all([listEntities({}), listGroups()]);
    } catch {
      /* 空库保持 */
    }
    if (!isPreview) {
      try {
        const { listMailChannels } = await import("../stores/vaultStore.svelte");
        await listMailChannels();
      } catch { /* 忽略 */ }
    }
    hydrateSearchExtras();
  }

  async function selectEntity(id: string): Promise<void> {
    selectedId = id;
    try {
      await getEntity(id);
    } catch {
      showToast(zh ? "详情加载失败" : "Detail failed");
    }
  }

  function vaultCardMaterial(id: string): CardMaterial {
    const mats: CardMaterial[] = ["obsidian", "sapphire", "champagne", "garnet", "titanium", "jade"];
    let h = 0;
    for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) % 997;
    return mats[h % mats.length];
  }
  function computePhysicalState(
    status: string,
    riskWeight: number,
    expYear?: unknown,
    expMonth?: unknown,
    isoExpiry?: unknown,
  ): { state: PhysicalCardState; expiringDays: number | null } {
    let expMs: number | null = null;
    if (typeof expYear === "number" && typeof expMonth === "number" && expYear > 2000 && expMonth >= 1 && expMonth <= 12) {
      expMs = new Date(expYear, expMonth, 0, 23, 59, 59).getTime();
    } else if (typeof isoExpiry === "string" && /^\d{4}-\d{2}-\d{2}/.test(isoExpiry)) {
      const parsed = Date.parse(isoExpiry);
      if (!Number.isNaN(parsed)) expMs = parsed;
    }
    if (expMs !== null) {
      const diffDays = Math.ceil((expMs - Date.now()) / 86_400_000);
      if (diffDays <= 0) return { state: "expired", expiringDays: 0 };
      if (diffDays <= 90) return { state: "expiring", expiringDays: diffDays };
    }
    if (status === "banned" || status === "suspended") return { state: "frozen", expiringDays: null };
    if (riskWeight >= 60) return { state: "conflict", expiringDays: null };
    return { state: "normal", expiringDays: null };
  }
  async function vaultCardCopyWithLease(leaseId: string, value: string, label: string, eid: string): Promise<void> {
    if (!value) return;
    await copyTextValue(value, label, eid, leaseId);
  }
  function identityAddressesFor(entId: string): IdentityAddrItem[] {
    const out: IdentityAddrItem[] = [];
    for (const ed of detail?.edges ?? []) {
      const peerId = ed.from_entity_id === entId ? ed.to_entity_id : ed.from_entity_id;
      const peer = entities.find((x) => x.id === peerId);
      if (peer && normalizeEntityType(peer.entity_type) === "address") {
        out.push({ id: peer.id, label: zh ? `地址 ${out.length + 1}` : `Addr ${out.length + 1}`, line: peer.display_name, postalCode: peer.region_code ?? "" });
      }
    }
    return out;
  }

  function jumpEntity(id: string | undefined | null): void {
    if (!id) return;
    inRecycle = false;
    void selectEntity(id);
  }

  async function copyTextValue(text: string, label: string, eid?: string, leaseId?: string): Promise<void> {
    if (!text) return;
    try {
      await privateCopy(
        { text, target_entity_id: eid ?? selectedId ?? undefined, target_field: label, action: "private_copy", context: "vault" },
        `${zh ? "已复制" : "Copied"} · ${label}`,
      );
      claimClipboardLease(leaseId ?? `vault:${eid ?? selectedId ?? "x"}:${label}`, 30_000);
    } catch {
      showToast(zh ? "复制失败" : "Copy failed");
    }
  }
  async function copySecretBlob(blobId: string | undefined, eid: string, field: string, label: string, action: "private_copy" | "password_copy" | "card_pan_copy" | "cvv_copy" | "totp_copy" | "phone_copy" | "email_copy" | "address_copy" = "private_copy", leaseId?: string): Promise<void> {
    if (!blobId) return;
    try {
      await privateCopy(
        { cold_blob_id: blobId, target_entity_id: eid, target_field: field, action, context: "vault" },
        `${zh ? "已复制" : "Copied"} · ${label}`,
      );
      claimClipboardLease(leaseId ?? `vault:${eid}:${field}`, 30_000);
    } catch {
      showToast(zh ? "复制失败" : "Copy failed");
    }
  }

  const CIPHER_GLYPHS = "0123456789ABCDEF";
  function randomScramble(len: number): string {
    let out = "";
    const n = Math.max(4, Math.min(16, len));
    for (let i = 0; i < n; i++) out += CIPHER_GLYPHS[(i * 7 + Date.now()) % CIPHER_GLYPHS.length];
    return out;
  }

  async function revealToKey(blobId: string | undefined, key: string, eid: string, field: string): Promise<void> {
    if (appState.mask || !blobId) return;
    const seq = ++revealSeq;
    const want = eid;
    decoding = { ...decoding, [key]: randomScramble(field === "cvv" ? 4 : 10) };
    const tickTimer = window.setInterval(() => {
      if (seq !== revealSeq) { window.clearInterval(tickTimer); return; }
      decoding = { ...decoding, [key]: randomScramble(field === "cvv" ? 4 : 10) };
    }, 45);
    try {
      const r = await revealSecret({ cold_blob_id: blobId, target_entity_id: eid, target_field: field });
      await new Promise((res) => window.setTimeout(res, 140));
      window.clearInterval(tickTimer);
      if (seq !== revealSeq || appState.mask || selectedId !== want) return;
      const nextDec = { ...decoding };
      delete nextDec[key];
      decoding = nextDec;
      revealed = { ...revealed, [key]: field === "pan" ? formatCardNumber4(r.plaintext) : r.plaintext };
      try {
        await recordUsageEvent({ action: "reveal", target_entity_id: eid, target_field: field, context: "vault" });
      } catch { /* 忽略 */ }
    } catch {
      window.clearInterval(tickTimer);
      const nextDec = { ...decoding };
      delete nextDec[key];
      decoding = nextDec;
    }
  }
  function hideKey(key: string): void {
    revealSeq++;
    const next = { ...revealed };
    delete next[key];
    revealed = next;
    if (key in decoding) {
      const nextDec = { ...decoding };
      delete nextDec[key];
      decoding = nextDec;
    }
  }

  function startInline(field: string, cur: string): void {
    editingField = field;
    editingValue = cur;
  }
  function cancelInline(): void {
    editingField = null;
    editingValue = "";
  }
  async function commitInline(): Promise<void> {
    const ent = detail?.entity;
    if (!ent || !editingField) return;
    const field = editingField;
    const val = editingValue.trim();
    if (field === "region_code") {
      const err = regionError(val, zh ? "zh" : "en");
      if (err) {
        showToast(err);
        return;
      }
    }
    try {
      const attrs = { ...(ent.attributes as unknown as Record<string, unknown>) };
      delete attrs["mail_channel"];
      if (field === "display_name" || field === "region_code" || field === "notes") {
        if (field === "display_name") {
          if (!val) {
            showToast(zh ? "名称不可为空" : "Name required");
            return;
          }
        }
      } else {
        (attrs as Record<string, unknown>)[field] = val;
      }
      const regionNorm = field === "region_code" ? normalizeRegionCode(val) : (ent.region_code ? normalizeRegionCode(ent.region_code) ?? undefined : undefined);
      await upsertEntity({
        id: ent.id,
        display_name: field === "display_name" ? val : ent.display_name,
        region_code: regionNorm,
        group_ids: ent.group_ids ?? [],
        tags: ent.tags ?? [],
        status: ent.status,
        change_source: "manual_edit",
        attributes: attrs as unknown as never,
      });
      editingField = null;
      editingValue = "";
      await selectEntity(ent.id);
      await refreshOverview().catch(() => undefined);
      await refreshGraphProjection().catch(() => undefined);
    } catch {
      showToast(zh ? "保存失败" : "Save failed");
    }
  }

  async function doDelete(id: string): Promise<void> {
    try {
      await deleteEntity({ entity_id: id });
      showToast(zh ? "已移入回收站" : "Moved to Trash");
      selectedId = null;
      await reload();
    } catch {
      showToast(zh ? "移入回收站失败" : "Delete failed");
    }
  }
  async function doRestore(id: string): Promise<void> {
    try {
      await restoreEntity({ entity_id: id });
      showToast(zh ? "已还原" : "Restored");
      await reload();
      await selectEntity(id);
    } catch {
      showToast(zh ? "还原失败" : "Restore failed");
    }
  }

  function resetForm(): void {
    form = {
      displayName: "", region: "", tags: "", notes: "",
      platformName: "", serviceType: "social_custom", loginUrl: "", loginMethod: "password", handle: "", password: "", totp: "",
      primaryEmailId: "", regIdentityId: "",
      consoleUrl: "", accountId: "", tenancyId: "", rootCred: "",
      label: "", pan: "", expiry: "", cvv: "", brand: "other", currency: "", holderId: "", billingId: "",
      emailAddr: "", emailPassword: "", recoveryEmail: "", recoveryPhone: "", emailTotp: "", emailBackupCodes: "", emailCreatedDate: "", emailDeviceNote: "", emailMethod: "password", ownerId: "",
      firstName: "", lastName: "", companyName: "", dob: "", docLast4: "",
      line1: "", line2: "", city: "", adminArea: "", postal: "", country: "", countryCode: "",
      phoneNumber: "", carrier: "", lineType: "unknown",
      proxyHost: "", proxyPort: "", proxyProto: "socks5", proxyPostal: "", proxyNotes: "",
      sshAlgo: "ed25519", sshPub: "", sshFp: "", sshPriv: "", sshComment: "",
      containerLabel: "", containerKind: "other", profileHint: "",
    };
    formGroupIds = [];
    formTags = [];
    formStatus = "normal";
    binMatched = null;
    quickHolderOpen = false;
    quickHolderName = "";
    quickHolderFirst = "";
    quickHolderLast = "";
    cardBillingMode = "card";
    cardBillLine1 = "";
    cardBillCity = "";
    cardBillState = "";
    cardBillPostal = "";
    cardBillCountry = "US";
    formErrors = {};
    pasteText = "";
    pasteHint = "";
  }

  function openCreate(preset?: EntityType): void {
    resetForm();
    drawerMode = "create";
    drawerType = preset ?? "platform_account";
    editId = null;
    editOrigGroups = [];
    editOrigTags = [];
    editOrigStatus = "normal";
    editOrigAttrs = {};
    const firstGroup = groups[0]?.id;
    if (firstGroup) formGroupIds = [firstGroup];
    drawerOpen = true;
  }
  function openEdit(): void {
    const ent = detail?.entity;
    if (!ent) return;
    resetForm();
    drawerMode = "edit";
    const ty = normalizeEntityType(ent.entity_type);
    drawerType = ty;
    editId = ent.id;
    editOrigGroups = [...(ent.group_ids ?? [])];
    editOrigTags = [...(ent.tags ?? [])];
    editOrigStatus = ent.status;
    editOrigAttrs = { ...(ent.attributes as unknown as Record<string, unknown>) };
    formGroupIds = [...(ent.group_ids ?? [])];
    formStatus = ent.status;
    form.displayName = ent.display_name ?? "";
    form.region = ent.region_code ?? "";
    form.tags = (ent.tags ?? []).join(", ");
    formTags = [...(ent.tags ?? [])];
    const a = ent.attributes as unknown as Record<string, unknown>;
    const s = (k: string): string => {
      const v = a[k];
      return typeof v === "string" ? v : v === undefined || v === null ? "" : String(v);
    };
    form.notes = s("notes");
    if (ty === "platform_account") {
      form.platformName = s("platform_name") || ent.display_name;
      form.serviceType = normalizeServiceType(s("service_type"));
      form.loginUrl = s("login_url");
      form.loginMethod = s("login_method") || "password";
      form.handle = s("handle");
      form.primaryEmailId = s("primary_email_id");
      form.regIdentityId = s("registration_identity_id");
    } else if (ty === "cloud_account") {
      form.consoleUrl = s("console_url");
      form.accountId = s("account_id");
      form.tenancyId = s("tenancy_id");
    } else if (ty === "card") {
      form.label = s("label");
      form.brand = normalizeBrand(s("brand"));
      form.currency = s("currency");
      form.holderId = s("holder_identity_id");
      form.billingId = s("billing_address_id");
      cardBillingMode = form.billingId ? "separate" : "card";
      const m = a["expiry_month"];
      const y = a["expiry_year"];
      if (typeof m === "number" && typeof y === "number") {
        form.expiry = String(m).padStart(2, "0") + "/" + String(y).slice(-2).padStart(2, "0");
      }
    } else if (ty === "email") {
      form.emailAddr = s("address");
      form.recoveryEmail = s("recovery_email");
      form.recoveryPhone = s("recovery_phone");
      form.emailMethod = s("login_method") || "password";
      form.ownerId = s("owner_identity_id");
    } else if (ty === "identity") {
      form.firstName = s("first_name");
      form.lastName = s("last_name");
      form.companyName = s("chinese_name");
      form.dob = s("date_of_birth");
      const docs = a["documents"];
      if (Array.isArray(docs) && docs.length > 0) {
        const d0 = docs[0] as Record<string, unknown>;
        form.docLast4 = typeof d0["last4"] === "string" ? (d0["last4"] as string) : "";
      }
    } else if (ty === "address") {
      form.line1 = s("line1");
      form.line2 = s("line2");
      form.city = s("city");
      form.adminArea = s("admin_area");
      form.postal = s("postal_code");
      form.country = s("country_code");
      form.label = s("label");
    } else if (ty === "phone") {
      form.countryCode = s("country_code");
      form.phoneNumber = s("number_digits");
      form.carrier = s("carrier");
      form.lineType = s("line_type") || "unknown";
      form.ownerId = s("owner_identity_id");
    } else if (ty === "proxy_node") {
      form.displayName = ent.display_name;
      form.proxyHost = s("host");
      form.proxyPort = s("port") === "" ? "" : s("port");
      form.proxyProto = s("protocol") || "socks5";
      form.proxyPostal = s("target_postal_code");
      form.proxyNotes = s("notes");
    } else if (ty === "ssh_key") {
      form.sshAlgo = s("algorithm") || "ed25519";
      form.sshPub = s("public_key");
      form.sshFp = s("fingerprint");
      form.sshComment = s("comment");
    } else if (ty === "browser_container") {
      form.containerLabel = s("label") || ent.display_name;
      form.containerKind = s("container_kind") || "other";
      form.profileHint = s("profile_hint");
    }
    drawerOpen = true;
  }
  function closeDrawerLocal(): void {
    drawerOpen = false;
    saving = false;
  }

  function validateDrawer(): boolean {
    const errs: Record<string, string> = {};
    const langKey = zh ? "zh" : "en";
    if (drawerType === "platform_account" || drawerType === "cloud_account") {
      if (!form.displayName.trim()) errs.displayName = zh ? "请填写名称" : "Name required";
    }
    if (drawerType === "card") {
      if (!form.displayName.trim()) errs.displayName = zh ? "请填写名称" : "Name required";
      const ce = cardError(form.pan, langKey);
      if (drawerMode === "create" || form.pan.trim()) {
        if (ce) errs.pan = ce;
      }
      const ee = expiryError(form.expiry, langKey);
      if (ee) errs.expiry = ee;
      const ve = cvvError(form.cvv, langKey);
      if (ve) errs.cvv = ve;
    }
    if (drawerType === "email") {
      const ee = emailError(form.emailAddr, langKey);
      if (ee) errs.emailAddr = ee;
    }
    if (drawerType === "identity") {
      if (!form.displayName.trim()) errs.displayName = zh ? "请填写姓名" : "Name required";
    }
    if (drawerType === "address") {
      if (!form.line1.trim()) errs.line1 = zh ? "请填写街道 1" : "Street 1 required";
      if (!form.postal.trim()) errs.postal = zh ? "请填写邮编" : "ZIP required";
      if (!form.country.trim()) errs.country = zh ? "请填写国家（两位字母，如 US）" : "Country required";
    }
    if (drawerType === "phone") {
      if (!digitsOnly(form.phoneNumber)) errs.phoneNumber = zh ? "请填写号码" : "Number required";
    }
    if (drawerType === "proxy_node") {
      if (!form.displayName.trim()) errs.displayName = zh ? "请填写名称" : "Name required";
      const he = hostError(form.proxyHost, langKey);
      if (he) errs.proxyHost = he;
      const pe = portError(form.proxyPort, langKey);
      if (pe) errs.proxyPort = pe;
    }
    if (drawerType === "ssh_key") {
      if (!form.displayName.trim()) errs.displayName = zh ? "请填写名称" : "Name required";
      if (drawerMode === "create" && !form.sshPub.trim()) errs.sshPub = zh ? "请填写公钥" : "Public key required";
      else if (drawerMode === "create" && !form.sshFp.trim() && !isPlausibleOpenSsh(form.sshPub)) {
        errs.sshFp = zh ? "请填写指纹或粘贴标准公钥" : "Fingerprint or valid OpenSSH public key required";
      }
    }
    const re = regionError(form.region, langKey);
    if (re) errs.region = re;
    formErrors = errs;
    return Object.keys(errs).length === 0;
  }

  function isPlausibleOpenSsh(pubKey: string): boolean {
    const parts = (pubKey ?? "").trim().split(/\s+/);
    if (parts.length < 2) return false;
    const b64 = parts[1].trim();
    if (b64.length < 8 || !/^[A-Za-z0-9+/=_-]+$/.test(b64)) return false;
    try {
      const normalized = b64.replace(/-/g, "+").replace(/_/g, "/");
      atob(normalized);
      return true;
    } catch {
      return false;
    }
  }

  async function computeSshFingerprint(pubKey: string): Promise<string> {
    const parts = (pubKey ?? "").trim().split(/\s+/);
    if (parts.length < 2) throw new Error("invalid public key");
    const b64 = parts[1].trim();
    const normalized = b64.replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(normalized);
    const raw = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) raw[i] = binary.charCodeAt(i);
    // Uint8Array<ArrayBuffer> vs ArrayBufferLike mismatch: copy into a fresh ArrayBuffer for TS DOM lib.
    const buf = new ArrayBuffer(raw.length);
    new Uint8Array(buf).set(raw);
    const digest = await globalThis.crypto.subtle.digest("SHA-256", buf);
    const bytes = new Uint8Array(digest);
    let s = "";
    for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return "SHA256:" + btoa(s).replace(/=+$/, "");
  }

  async function sealIfFilled(text: string, kind: SecretRef["kind"], orig?: SecretRef | undefined): Promise<SecretRef | undefined> {
    const v = (text ?? "").trim();
    if (!v) return orig;
    return await sealSecret({ kind, plaintext: v });
  }

  async function ensureBillingAddress(cardName: string, region: string | undefined): Promise<string | null> {
    if (form.billingId.trim()) return form.billingId.trim();
    const disp = `${cardName.trim() || (zh ? "银行卡" : "Card")} · ${zh ? "账单地址" : "Billing"}`;
    try {
      const saved = await upsertEntity({
        display_name: disp,
        region_code: region,
        group_ids: formGroupIds.length > 0 ? [...formGroupIds] : [...editOrigGroups],
        tags: [],
        status: "normal",
        change_source: "manual_edit",
        attributes: {
          kind: "address",
          country_code: (region ?? "US").slice(0, 2) || "US",
          postal_code: "00000",
          line1: zh ? "待补充" : "To be completed",
          city: "",
          notes: zh ? "随卡自动建账单地址，请补充完整" : "Auto billing",
        } as unknown as never,
      });
      await reload();
      return saved.id;
    } catch {
      return null;
    }
  }

  async function createGroupInline(): Promise<void> {
    const name = newGroupName.trim();
    if (!name || isPreview) return;
    try {
      await upsertGroup({ name, cross_group_isolation: true, sort_order: sortedGroups.length });
      await listGroups();
      newGroupName = "";
      newGroupOpen = false;
      showToast(zh ? `已创建分组 · ${name}` : `Group created · ${name}`);
    } catch {
      showToast(zh ? "创建分组失败" : "Failed to create group");
    }
  }

  async function commitRenameGroup(gId: string): Promise<void> {
    const name = renamingGroupName.trim();
    const orig = groups.find((x) => x.id === gId);
    renamingGroupId = null;
    if (!name || !orig || name === orig.name || isPreview) return;
    try {
      await upsertGroup({
        id: orig.id,
        name,
        cross_group_isolation: orig.cross_group_isolation,
        sort_order: orig.sort_order,
      });
      await listGroups();
      showToast(zh ? "分组已重命名" : "Group renamed");
    } catch {
      showToast(zh ? "重命名失败" : "Rename failed");
    }
  }

  async function dropGroupOrder(targetId: string): Promise<void> {
    if (!dragGroupId || dragGroupId === targetId || isPreview) { dragGroupId = null; return; }
    const list = [...sortedGroups];
    const fromIdx = list.findIndex((g) => g.id === dragGroupId);
    const toIdx = list.findIndex((g) => g.id === targetId);
    dragGroupId = null;
    if (fromIdx < 0 || toIdx < 0) return;
    const [moved] = list.splice(fromIdx, 1);
    list.splice(toIdx, 0, moved);
    try {
      for (let i = 0; i < list.length; i++) {
        const g = list[i];
        await upsertGroup({ id: g.id, name: g.name, cross_group_isolation: g.cross_group_isolation, sort_order: i });
      }
      await listGroups();
      showToast(zh ? "分组排序已更新" : "Group order updated");
    } catch {
      showToast(zh ? "排序保存失败" : "Failed to save order");
    }
  }

  function handlePanInput(raw: string): void {
    const formatted = formatCardNumber4(raw);
    form.pan = formatted;
    const info = lookupBinOffline(formatted);
    binMatched = info;
    if (info) {
      if (form.brand === "other" || !form.brand) form.brand = info.brand;
      if (!form.label.trim()) form.label = info.issuer;
      if (!form.displayName.trim()) form.displayName = `${info.issuer} ${info.tier}`.trim();
      if (!form.currency.trim() && info.currency) form.currency = info.currency;
      if (!form.region.trim() && info.country) form.region = info.country;
    }
  }

  async function createQuickHolder(): Promise<void> {
    const name = quickHolderName.trim() || `${quickHolderFirst.trim()} ${quickHolderLast.trim()}`.trim();
    if (!name || quickHolderSaving || isPreview) return;
    quickHolderSaving = true;
    try {
      const saved = await upsertEntity({
        display_name: name,
        region_code: form.region.trim() ? normalizeRegionCode(form.region) : undefined,
        group_ids: [...formGroupIds],
        status: "normal",
        change_source: "manual_edit",
        attributes: {
          kind: "identity",
          subject_type: "natural_person",
          first_name: quickHolderFirst.trim() || undefined,
          last_name: quickHolderLast.trim() || undefined,
        } as unknown as never,
      });
      await listEntities();
      form.holderId = saved.id;
      quickHolderOpen = false;
      quickHolderName = "";
      quickHolderFirst = "";
      quickHolderLast = "";
      showToast(zh ? `已创建并选中持卡人 · ${name}` : `Holder created · ${name}`);
    } catch {
      showToast(zh ? "新建持卡人失败" : "Failed to create holder");
    } finally {
      quickHolderSaving = false;
    }
  }

  function applyPlatformPreset(p: PlatformPreset): void {
    form.platformName = p.name;
    if (!form.displayName.trim()) form.displayName = p.name;
    form.loginUrl = p.url;
    form.serviceType = p.serviceType;
  }

  async function buildAttributes(): Promise<Record<string, unknown> | null> {
    const a: Record<string, unknown> = drawerMode === "edit" ? { ...editOrigAttrs } : {};
    delete a["mail_channel"];
    const setOrDel = (key: string, raw: string): void => {
      const v = (raw ?? "").trim();
      if (v) a[key] = v;
      else if (drawerMode === "edit") delete a[key];
    };
    if (drawerType === "platform_account") {
      a["platform_name"] = form.platformName.trim() || form.displayName.trim();
      a["service_type"] = normalizeServiceType(form.serviceType);
      setOrDel("login_url", form.loginUrl);
      a["login_method"] = form.loginMethod;
      setOrDel("handle", form.handle);
      if (form.primaryEmailId.trim()) a["primary_email_id"] = form.primaryEmailId.trim();
      else if (drawerMode === "edit") delete a["primary_email_id"];
      if (form.regIdentityId.trim()) a["registration_identity_id"] = form.regIdentityId.trim();
      else if (drawerMode === "edit") delete a["registration_identity_id"];
      setOrDel("notes", form.notes);
      const pwdRef = await sealIfFilled(form.password, "password", editOrigAttrs["password_ref"] as SecretRef | undefined);
      if (pwdRef) a["password_ref"] = pwdRef;
      const totpRef = await sealIfFilled(form.totp, "totp_secret", editOrigAttrs["totp_secret_ref"] as SecretRef | undefined);
      if (totpRef) a["totp_secret_ref"] = totpRef;
    } else if (drawerType === "cloud_account") {
      if (!form.consoleUrl.trim()) {
        formErrors = { ...formErrors, consoleUrl: zh ? "请填写登录网址" : "URL required" };
        return null;
      }
      a["console_url"] = form.consoleUrl.trim();
      setOrDel("account_id", form.accountId);
      setOrDel("tenancy_id", form.tenancyId);
      setOrDel("notes", form.notes);
      const rootRef = await sealIfFilled(form.rootCred, "password", editOrigAttrs["root_credential_ref"] as SecretRef | undefined);
      if (rootRef) a["root_credential_ref"] = rootRef;
      if (drawerMode === "edit") {
        const cur = detail?.entity;
        const curAttrs = (cur?.attributes ?? {}) as unknown as Record<string, unknown>;
        if (Array.isArray(curAttrs["servers"])) a["servers"] = curAttrs["servers"];
        if (Array.isArray(curAttrs["iam_credential_refs"])) a["iam_credential_refs"] = curAttrs["iam_credential_refs"];
      }
    } else if (drawerType === "card") {
      const digits = digitsOnly(form.pan);
      if (drawerMode === "create" || form.pan.trim()) {
        if (digits.length < 12) return null;
        a["last4"] = digits.slice(-4);
        const panRef = await sealIfFilled(form.pan, "pan", editOrigAttrs["pan_ref"] as SecretRef | undefined);
        if (panRef) a["pan_ref"] = panRef;
        else if (drawerMode === "create") {
          formErrors = { ...formErrors, pan: zh ? "请填写卡号" : "PAN required" };
          return null;
        }
      } else {
        a["last4"] = (editOrigAttrs["last4"] as string) ?? "";
        if (editOrigAttrs["pan_ref"]) a["pan_ref"] = editOrigAttrs["pan_ref"];
      }
      a["label"] = form.label.trim() || form.displayName.trim();
      a["brand"] = normalizeBrand(form.brand);
      if (form.currency.trim()) a["currency"] = form.currency.trim().toUpperCase();
      else if (drawerMode === "edit") delete a["currency"];
      if (form.holderId.trim()) a["holder_identity_id"] = form.holderId.trim();
      else if (drawerMode === "edit") delete a["holder_identity_id"];
      const exp = parseExpiry(form.expiry.trim());
      if (exp) {
        a["expiry_month"] = exp.month;
        a["expiry_year"] = exp.year;
      } else if (drawerMode === "edit") {
        if (typeof editOrigAttrs["expiry_month"] === "number") a["expiry_month"] = editOrigAttrs["expiry_month"];
        if (typeof editOrigAttrs["expiry_year"] === "number") a["expiry_year"] = editOrigAttrs["expiry_year"];
      }
      const cvvRef = await sealIfFilled(form.cvv, "cvv", editOrigAttrs["cvv_ref"] as SecretRef | undefined);
      if (cvvRef) a["cvv_ref"] = cvvRef;
      else if (drawerMode === "edit" && editOrigAttrs["cvv_ref"]) a["cvv_ref"] = editOrigAttrs["cvv_ref"];
      setOrDel("notes", form.notes);
      a["_needBilling"] = true;
    } else if (drawerType === "email") {
      a["address"] = form.emailAddr.trim();
      setOrDel("recovery_email", form.recoveryEmail);
      setOrDel("recovery_phone", form.recoveryPhone);
      a["login_method"] = form.emailMethod || "password";
      if (form.ownerId.trim()) a["owner_identity_id"] = form.ownerId.trim();
      else if (drawerMode === "edit") delete a["owner_identity_id"];
      const totpRef = await sealIfFilled(form.emailTotp, "totp_secret", editOrigAttrs["totp_secret_ref"] as SecretRef | undefined);
      if (totpRef) a["totp_secret_ref"] = totpRef;
      else if (drawerMode === "edit" && editOrigAttrs["totp_secret_ref"]) a["totp_secret_ref"] = editOrigAttrs["totp_secret_ref"];
      const bkRef = await sealIfFilled(form.emailBackupCodes, "backup_codes", editOrigAttrs["backup_codes_ref"] as SecretRef | undefined);
      if (bkRef) a["backup_codes_ref"] = bkRef;
      else if (drawerMode === "edit" && editOrigAttrs["backup_codes_ref"]) a["backup_codes_ref"] = editOrigAttrs["backup_codes_ref"];
      const extraMeta = [
        form.emailCreatedDate.trim() ? `${zh ? "创建日期" : "Created"}: ${form.emailCreatedDate.trim()}` : "",
        form.emailDeviceNote.trim() ? `${zh ? "常用设备/地区" : "Device/Region"}: ${form.emailDeviceNote.trim()}` : "",
        form.notes.trim(),
      ].filter(Boolean).join(" | ");
      setOrDel("notes", extraMeta);
    } else if (drawerType === "identity") {
      setOrDel("first_name", form.firstName);
      setOrDel("last_name", form.lastName);
      setOrDel("chinese_name", form.companyName);
      a["subject_type"] = "natural_person";
      setOrDel("date_of_birth", form.dob);
      if (form.docLast4.trim()) {
        const origDocs = editOrigAttrs["documents"];
        const docsArr = Array.isArray(origDocs) ? (origDocs as Array<Record<string, unknown>>) : [];
        const d0 = docsArr.length > 0 ? docsArr[0] : undefined;
        const origDocType = typeof d0?.["document_type"] === "string" ? (d0["document_type"] as string) : "";
        const nextD0: Record<string, unknown> = { ...(d0 ?? {}), document_type: origDocType || "other", last4: form.docLast4.trim().slice(-4) };
        a["documents"] = [nextD0, ...docsArr.slice(1)];
      } else if (drawerMode === "edit") {
        if (editOrigAttrs["documents"] !== undefined) a["documents"] = editOrigAttrs["documents"];
        else delete a["documents"];
      }
      setOrDel("notes", form.notes);
    } else if (drawerType === "address") {
      a["line1"] = form.line1.trim();
      setOrDel("line2", form.line2);
      setOrDel("city", form.city);
      setOrDel("admin_area", form.adminArea);
      a["postal_code"] = form.postal.trim();
      a["country_code"] = form.country.trim().toUpperCase() || "US";
      setOrDel("label", form.label);
      setOrDel("notes", form.notes);
    } else if (drawerType === "phone") {
      a["country_code"] = form.countryCode.trim() || "+86";
      a["number_digits"] = digitsOnly(form.phoneNumber);
      setOrDel("carrier", form.carrier);
      a["line_type"] = form.lineType || "unknown";
      if (form.ownerId.trim()) a["owner_identity_id"] = form.ownerId.trim();
      else if (drawerMode === "edit") delete a["owner_identity_id"];
      setOrDel("notes", form.notes);
    } else if (drawerType === "proxy_node") {
      a["name"] = form.displayName.trim();
      setOrDel("host", form.proxyHost);
      if (form.proxyPort.trim()) a["port"] = Number(form.proxyPort.trim());
      else if (drawerMode === "edit") delete a["port"];
      a["protocol"] = form.proxyProto || "socks5";
      setOrDel("target_postal_code", form.proxyPostal);
      if (form.region.trim()) a["region_code"] = form.region.trim().toUpperCase();
      else if (drawerMode === "edit") delete a["region_code"];
      {
        const combined = form.proxyNotes.trim() || form.notes.trim();
        if (combined) a["notes"] = combined;
        else if (drawerMode === "edit") delete a["notes"];
      }
    } else if (drawerType === "ssh_key") {
      a["algorithm"] = form.sshAlgo || "ed25519";
      if (form.sshPub.trim()) a["public_key"] = form.sshPub.trim();
      else if (drawerMode === "edit" && editOrigAttrs["public_key"]) a["public_key"] = editOrigAttrs["public_key"];
      if (form.sshFp.trim()) a["fingerprint"] = form.sshFp.trim();
      else if (drawerMode === "edit" && editOrigAttrs["fingerprint"]) a["fingerprint"] = editOrigAttrs["fingerprint"];
      else if (drawerMode === "edit") delete a["fingerprint"];
      if (!a["fingerprint"] && typeof a["public_key"] === "string" && (a["public_key"] as string).trim()) {
        try {
          a["fingerprint"] = await computeSshFingerprint(a["public_key"] as string);
        } catch {
          /* keep missing: validateDrawer blocks create, backend reports edit */
        }
      }
      setOrDel("comment", form.sshComment);
      const pkRef = await sealIfFilled(form.sshPriv, "private_key", editOrigAttrs["private_key_ref"] as SecretRef | undefined);
      if (pkRef) a["private_key_ref"] = pkRef;
      else if (drawerMode === "edit" && editOrigAttrs["private_key_ref"]) a["private_key_ref"] = editOrigAttrs["private_key_ref"];
      if (form.notes.trim() && !a["comment"]) a["comment"] = form.notes.trim();
      delete a["notes"];
    } else {
      a["label"] = form.containerLabel.trim() || form.displayName.trim();
      a["container_kind"] = form.containerKind || "other";
      setOrDel("profile_hint", form.profileHint);
      setOrDel("notes", form.notes);
    }
    return a;
  }

  async function saveDrawer(stay: boolean): Promise<void> {
    if (saving) return;
    if (!validateDrawer()) {
      showToast(zh ? "请修正标红项后再保存" : "Fix errors first");
      return;
    }
    saving = true;
    try {
      const regionNorm = form.region.trim() ? normalizeRegionCode(form.region) : undefined;
      if (form.region.trim() && regionNorm && !/^[A-Z]{2}(-[A-Z0-9]{1,3})?$/.test(regionNorm)) {
        formErrors = { ...formErrors, region: regionError(form.region, zh ? "zh" : "en") };
        saving = false;
        return;
      }
      const regionSend = form.region.trim() ? regionNorm : undefined;
      const groupSend = drawerMode === "edit" && formGroupIds.length === 0 ? [...editOrigGroups] : [...formGroupIds];
      const tagsSend = formTags.length > 0
        ? [...formTags]
        : (form.tags.trim() ? form.tags.split(",").map((s) => s.trim()).filter(Boolean) : []);
      const attrs = await buildAttributes();
      if (!attrs) {
        saving = false;
        return;
      }
      if (drawerType === "card") {
        delete (attrs as Record<string, unknown>)["_needBilling"];
        let billing = cardBillingMode === "separate"
          ? (form.billingId.trim() || (editOrigAttrs["billing_address_id"] as string) || "")
          : "";
        if (cardBillingMode === "card" && cardBillLine1.trim() && cardBillPostal.trim()) {
          const createdBill = await upsertEntity({
            display_name: `${form.displayName.trim() || form.label.trim() || "Card"} · ${zh ? "随卡账单" : "Billing"}`,
            region_code: cardBillCountry.trim().toUpperCase() || regionSend,
            group_ids: [...groupSend],
            status: "normal",
            change_source: "manual_edit",
            attributes: {
              kind: "address",
              line1: cardBillLine1.trim(),
              city: cardBillCity.trim() || undefined,
              admin_area: cardBillState.trim() || undefined,
              postal_code: cardBillPostal.trim(),
              country_code: cardBillCountry.trim().toUpperCase() || "US",
              is_default_billing: true,
            } as unknown as never,
          });
          billing = createdBill.id;
        }
        if (!billing) {
          billing = form.billingId.trim() || (editOrigAttrs["billing_address_id"] as string) || "";
        }
        if (!billing) {
          const auto = await ensureBillingAddress(form.displayName, regionSend);
          if (!auto) {
            showToast(zh ? "账单地址创建失败" : "Billing failed");
            saving = false;
            return;
          }
          billing = auto;
        }
        attrs["billing_address_id"] = billing;
        if (!attrs["last4"] || !/^[0-9]{4}$/.test(String(attrs["last4"]))) {
          formErrors = { ...formErrors, pan: zh ? "卡号尾号提取失败" : "last4 failed" };
          saving = false;
          return;
        }
      }
      if (drawerType === "email" && drawerMode === "edit") {
        delete (attrs as Record<string, unknown>)["mail_channel"];
      }
      const payloadAttrs = { kind: drawerType, ...attrs } as unknown as never;
      if (drawerMode === "create") {
        const saved = await upsertEntity({
          display_name: drawerType === "email" ? form.emailAddr.trim() : drawerType === "address" ? (form.line1.trim() || (zh ? "地址" : "Address")) : form.displayName.trim(),
          region_code: regionSend,
          group_ids: groupSend,
          tags: tagsSend,
          status: formStatus,
          change_source: "manual_edit",
          attributes: payloadAttrs,
        });
        await reload();
        await selectEntity(saved.id);
        await refreshOverview().catch(() => undefined);
        await refreshGraphProjection().catch(() => undefined);
        showToast(zh ? "已保存资产" : "Saved");
        if (stay) {
          const keepType = drawerType;
          const keepGroups = [...groupSend];
          resetForm();
          drawerType = keepType;
          formGroupIds = keepGroups;
          drawerOpen = true;
        } else {
          closeDrawerLocal();
        }
      } else {
        if (!editId) {
          saving = false;
          return;
        }
        await upsertEntity({
          id: editId,
          display_name: drawerType === "email" ? form.emailAddr.trim() || form.displayName.trim() : form.displayName.trim(),
          region_code: regionSend,
          group_ids: groupSend,
          tags: tagsSend,
          status: formStatus,
          change_source: "manual_edit",
          attributes: payloadAttrs,
        });
        await reload();
        await selectEntity(editId);
        await refreshOverview().catch(() => undefined);
        await refreshGraphProjection().catch(() => undefined);
        showToast(zh ? "已保存修改" : "Updated");
        if (!stay) closeDrawerLocal();
      }
    } catch (e) {
      showToast(zh ? "保存失败" : "Save failed");
    } finally {
      saving = false;
    }
  }

  async function runPaste(): Promise<void> {
    if (!pasteText.trim() || pasteBusy) return;
    pasteBusy = true;
    try {
      const res = await compilePaste({ raw_text: pasteText });
      if (!res) {
        pasteHint = zh ? "当前为预览模式，无法解析" : "Preview only";
      } else {
        const bits: string[] = [];
        if (res.suggested_display_name) {
          form.displayName = res.suggested_display_name;
          bits.push(`${zh ? "名称" : "Name"}: ${res.suggested_display_name}`);
        }
        if (res.suggested_entity_type) {
          try {
            drawerType = normalizeEntityType(res.suggested_entity_type);
          } catch { /* 保持 */ }
        }
        for (const f of res.fields ?? []) {
          bits.push(`${f.label}: ${f.masked_value}`);
        }
        pasteHint = bits.slice(0, 6).join(" ｜ ") || (zh ? "已识别，可继续补全" : "Recognized");
        showToast(zh ? "已填入可识别字段" : "Prefilled");
      }
    } catch {
      pasteHint = zh ? "识别失败，请手动填写" : "Parse failed";
    } finally {
      pasteBusy = false;
    }
  }

  async function loadHistory(eid: string): Promise<void> {
    historyLoading = true;
    try {
      const page = await listFieldHistory({ entity_id: eid, page: { limit: 50 } });
      historyList = page.items ?? [];
    } catch {
      historyList = [];
    } finally {
      historyLoading = false;
    }
  }
  async function doRollback(hid: string): Promise<void> {
    try {
      await rollbackField({ history_id: hid, note: zh ? "资产库回滚" : "rollback" });
      showToast(zh ? "已回滚字段" : "Rolled back");
      if (selectedId) {
        await loadHistory(selectedId);
        await selectEntity(selectedId);
      }
    } catch {
      showToast(zh ? "回滚失败" : "Rollback failed");
    }
  }

  async function genWorkshopKey(): Promise<void> {
    if (wsBusy) return;
    if (!wsName.trim()) {
      showToast(zh ? "请填写显示名" : "Name required");
      return;
    }
    wsBusy = true;
    try {
      const res = await generateSshKey({
        algorithm: wsAlgo as "ed25519" | "rsa4096" | "rsa2048" | "ecdsa_p256",
        display_name: wsName.trim(),
        comment: wsComment.trim() || undefined,
        group_ids: wsGroup ? [wsGroup] : undefined,
        region_code: wsRegion.trim() ? normalizeRegionCode(wsRegion) : undefined,
        create_entity: true,
      });
      if (!res) {
        showToast(zh ? "预览模式不可生成" : "Preview only");
        return;
      }
      wsResult = { public_key: res.public_key, fingerprint: res.fingerprint, entityId: res.entity?.id ?? null };
      await reload();
      showToast(zh ? "已生成并建档" : "Generated");
    } catch {
      showToast(zh ? "生成失败" : "Generate failed");
    } finally {
      wsBusy = false;
    }
  }
  async function testSign(): Promise<void> {
    const eid = wsResult?.entityId ?? selectedId;
    if (!eid) {
      showToast(zh ? "请先选择 SSH 密钥" : "Select SSH key");
      return;
    }
    signing = true;
    try {
      const payload = btoa(unescape(encodeURIComponent(signChallenge)));
      const res = await sshSign({ ssh_key_entity_id: eid, namespace: "anchor-vault", payload_base64: payload });
      signResult = res ? (zh ? "签名成功" : "Signed") : (zh ? "预览模式不可签名" : "Preview only");
    } catch {
      signResult = zh ? "签名失败" : "Sign failed";
    } finally {
      signing = false;
    }
  }

  async function saveCloudServers(): Promise<void> {
    const ent = detail?.entity;
    if (!ent) return;
    cloudSaving = true;
    try {
      const attrs = { ...(ent.attributes as unknown as Record<string, unknown>) };
      attrs["servers"] = cloudDraft;
      await upsertEntity({
        id: ent.id,
        display_name: ent.display_name,
        region_code: ent.region_code ? normalizeRegionCode(ent.region_code) ?? undefined : undefined,
        group_ids: ent.group_ids ?? [],
        tags: ent.tags ?? [],
        status: ent.status,
        change_source: "manual_edit",
        attributes: attrs as unknown as never,
      });
      showToast(zh ? "云主机已保存" : "Servers saved");
      await selectEntity(ent.id);
      await refreshOverview().catch(() => undefined);
    } catch {
      showToast(zh ? "保存失败" : "Save failed");
    } finally {
      cloudSaving = false;
    }
  }

  function onMoreOutside(e: MouseEvent): void {
    if (!moreOpen) return;
    const el = moreRef;
    if (el && e.target instanceof Node && !el.contains(e.target)) moreOpen = false;
  }

  $effect(() => {
    const seq = navigationStore.pendingVaultCreateSeq;
    if (seq > 0) {
      const preset = navigationStore.pendingVaultCreateType ?? undefined;
      untrack(() => {
        openCreate(preset ?? undefined);
      });
      clearPendingVaultCreate();
    }
  });
  $effect(() => {
    const fid = appState.focusVaultId;
    if (fid) {
      untrack(() => {
        inRecycle = false;
        void selectEntity(fid);
      });
      appState.focusVaultId = null;
    }
  });
  $effect(() => {
    const d = detail;
    if (!d) {
      totpPlain = null;
      totpCode = "";
      return;
    }
    const a = d.entity.attributes as unknown as Record<string, unknown>;
    const ref = (a["totp_secret_ref"] ?? a["totp_secretRef"]) as SecretRef | undefined;
    if (!ref?.cold_blob_id) {
      totpPlain = null;
      totpCode = "";
      return;
    }
    const eid = d.entity.id;
    const blob = ref.cold_blob_id;
    let cancelled = false;
    untrack(() => {
      void (async () => {
        try {
          const r = await revealSecret({ cold_blob_id: blob, target_entity_id: eid, target_field: "totp" });
          if (cancelled) return;
          untrack(() => {
            totpPlain = r.plaintext;
          });
        } catch {
          untrack(() => {
            totpPlain = null;
          });
        }
      })();
    });
    return () => {
      cancelled = true;
    };
  });
  $effect(() => {
    const plain = totpPlain;
    if (!plain) return;
    const tick = (): void => {
      const r = totpNow(plain, Date.now(), 30, 6);
      if (r) {
        totpCode = r.code;
        totpLeft = r.remaining;
      }
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  });
  $effect(() => {
    const d = detail;
    if (!d) return;
    const eid = d.entity.id;
    if (cloudDraftKey !== eid) {
      const a = d.entity.attributes as unknown as Record<string, unknown>;
      untrack(() => {
        cloudDraft = Array.isArray(a["servers"]) ? (a["servers"] as ServerEntry[]).map((s) => ({ ...s })) : [];
        cloudDraftKey = eid;
      });
    }
    const a2 = d.entity.attributes as unknown as Record<string, unknown>;
    const parts = collectExtraParts(a2);
    untrack(() => {
      searchExtra = { ...searchExtra, [eid]: parts };
    });
  });
  $effect(() => {
    if (historyOpen && selectedId) {
      const eid = selectedId;
      untrack(() => {
        void loadHistory(eid);
      });
    }
  });

  onMount(() => {
    void reload();
    const unregisterEsc = registerEscHandler("vault-view", () => {
      if (moreOpen) {
        moreOpen = false;
        return true;
      }
      if (drawerOpen) {
        closeDrawerLocal();
        return true;
      }
      if (historyOpen || workshopOpen) {
        closeDrawer(true);
        return true;
      }
      return false;
    });
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === "Escape") {
        if (drawerOpen) {
          closeDrawerLocal();
          return;
        }
        if (historyOpen || workshopOpen) {
          closeDrawer(true);
          return;
        }
        if (moreOpen) {
          moreOpen = false;
        }
      }
    };
    const onDoc = (e: MouseEvent): void => onMoreOutside(e);
    window.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onDoc);
    return () => {
      unregisterEsc();
      window.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onDoc);
    };
  });
  onDestroy(() => {
    hydrateSeq += 1;
    revealed = {};
  });

  function mailChannelFor(emailAddr: string): string {
    const ch = (vaultStore.mailChannels ?? []).find((c) => {
      const addr = ((c as unknown as Record<string, unknown>)["address"] ?? (c as unknown as Record<string, unknown>)["mailbox_address"] ?? "") as string;
      return typeof addr === "string" && addr.toLowerCase() === emailAddr.toLowerCase();
    });
    if (!ch) return zh ? "未绑定通道" : "No channel";
    const rec = ch as unknown as Record<string, unknown>;
    const proto = String(rec["protocol"] ?? rec["channel_protocol"] ?? "imap");
    const st = String(rec["sync_status"] ?? rec["status"] ?? "idle");
    return `${mailProtoLabel(proto)} · ${mailStatusLabel(st)}`;
  }
  function boundList(edgeRel: string): { id: string; name: string }[] {
    const edges = detail?.edges ?? [];
    return edges
      .filter((e) => e.relation === edgeRel && (e.from_entity_id === selectedId || e.to_entity_id === selectedId))
      .map((e) => {
        const other = e.from_entity_id === selectedId ? e.to_entity_id : e.from_entity_id;
        return { id: other, name: entityName(other) };
      })
      .slice(0, 12);
  }

  async function quickCopy(r: { id: string; entity_type: string }): Promise<void> {
    const ty = normalizeEntityType(r.entity_type);
    try {
      const d = r.id === selectedId ? detail : await getEntity(r.id);
      const ent = d?.entity;
      if (!ent) {
        showToast(zh ? "详情加载失败" : "Detail failed");
        return;
      }
      const a = ent.attributes as unknown as Record<string, unknown>;
      if (ty === "platform_account" || ty === "cloud_account") {
        const ref = (a["password_ref"] ?? a["root_credential_ref"]) as SecretRef | undefined;
        if (ref?.cold_blob_id) await copySecretBlob(ref.cold_blob_id, ent.id, "password", "password", "password_copy");
        else showToast(zh ? "无可复制密码" : "No secret");
      } else if (ty === "card") {
        const ref = a["pan_ref"] as SecretRef | undefined;
        if (ref?.cold_blob_id) await copySecretBlob(ref.cold_blob_id, ent.id, "pan", "pan", "card_pan_copy");
        else showToast(zh ? "无可复制卡号" : "No PAN");
      } else if (ty === "email") {
        await copyTextValue(String(a["address"] ?? ent.display_name), "address", ent.id);
      } else if (ty === "proxy_node") {
        const host = String(a["host"] ?? "");
        const port = typeof a["port"] === "number" ? `:${a["port"] as number}` : "";
        await copyTextValue(`${host}${port}`, "node", ent.id);
      } else if (ty === "phone") {
        await copyTextValue(digitsOnly(String(a["number_digits"] ?? "")), "number", ent.id);
      } else if (ty === "address") {
        await copyTextValue(String(a["postal_code"] ?? ""), "postal", ent.id);
      } else if (ty === "identity") {
        await copyTextValue(ent.display_name, "display_name", ent.id);
      } else if (ty === "ssh_key") {
        await copyTextValue(String(a["public_key"] ?? ""), "public_key", ent.id);
      } else {
        await copyTextValue(ent.display_name, "display_name", ent.id);
      }
    } catch {
      showToast(zh ? "复制失败" : "Copy failed");
    }
  }

  async function testSignFor(eid: string): Promise<void> {
    signing = true;
    try {
      const payload = btoa(unescape(encodeURIComponent(signChallenge)));
      const res = await sshSign({ ssh_key_entity_id: eid, namespace: "anchor-vault", payload_base64: payload });
      signResult = res ? (zh ? "签名成功" : "Signed") : (zh ? "预览模式不可签名" : "Preview only");
      try {
        await recordUsageEvent({ action: "ssh_sign", target_entity_id: eid, target_field: "private_key", context: "vault" });
      } catch { /* 忽略 */ }
    } catch {
      signResult = zh ? "签名失败" : "Sign failed";
    } finally {
      signing = false;
    }
  }

  async function bindToCloud(sshId: string): Promise<void> {
    if (isPreview) return;
    if (!bindTargetId) {
      showToast(zh ? "请先选择目标云账户" : "Select cloud");
      return;
    }
    try {
      const target = await getEntity(bindTargetId);
      if (!target) {
        showToast(zh ? "云账户不存在" : "Not found");
        return;
      }
      const ent = target.entity;
      const attrs = { ...(ent.attributes as unknown as Record<string, unknown>) };
      const servers = Array.isArray(attrs["servers"]) ? (attrs["servers"] as ServerEntry[]).map((s) => ({ ...s })) : [];
      if (servers.length === 0) servers.push({ host: "", ssh_user: "", port: 22, ssh_key_id: sshId });
      else if (!servers[0].ssh_key_id) servers[0].ssh_key_id = sshId;
      attrs["servers"] = servers;
      await upsertEntity({
        id: ent.id,
        display_name: ent.display_name,
        region_code: ent.region_code ? normalizeRegionCode(ent.region_code) ?? undefined : undefined,
        group_ids: ent.group_ids ?? [],
        tags: ent.tags ?? [],
        status: ent.status,
        change_source: "manual_edit",
        attributes: attrs as unknown as never,
      });
      showToast(zh ? "已绑定云主机" : "Bound");
      await selectEntity(ent.id);
    } catch {
      showToast(zh ? "绑定失败" : "Bind failed");
    }
  }
</script>

<div class="va">
{#snippet copyIcon(leaseId: string, tip: string, onRun: () => void, tag?: string)}
  {@const active = clipboardLease.activeId === leaseId}
  <button type="button" class="cp v-ico-btn" class:is-copied={active} title={tip} aria-label={tip} onclick={onRun}>
    {#if active}<span class="cp-ttl f-mono">✓ {clipboardLease.remainingSec}s</span>{:else}<VaultIcon name="copy" size={12} />{#if tag}<span class="cp-tag f-mono">{tag}</span>{/if}{/if}
  </button>
{/snippet}
{#snippet holdIcon(tip: string, onDown: () => void, onUp: () => void)}
  <button type="button" class="cp v-ico-btn hold" title={tip} aria-label={tip} onpointerdown={onDown} onpointerup={onUp} onpointerleave={onUp} onpointercancel={onUp}>
    <VaultIcon name="eye" size={12} />
  </button>
{/snippet}
  <div class="va-subbar">
    <div class="va-sub-left">
      <VernierTabs
        items={topCatTabs}
        activeKey={inRecycle ? "" : selectedCat}
        size="compact"
        ariaLabel={zh ? "资产分类" : "Categories"}
        onSelect={(k) => { selectedCat = k as TopCat; inRecycle = false; selectedGroupId = null; }}
      />
    </div>
    <div class="va-sub-right">
      <input class="va-search" placeholder={zh ? "搜索名称 / 账号 / 邮箱 / 尾号 / 地区" : "Search"} bind:value={query} aria-label={zh ? "实时搜索" : "Search"} />
      <VernierTabs
        items={viewModeTabs}
        activeKey={viewMode}
        size="compact"
        ariaLabel={zh ? "视图" : "View"}
        onSelect={(k) => { viewMode = k as "cards" | "table" | "board"; }}
      />
      {#if !isPreview}
        <button class="btn-gold" onclick={() => openCreate()}>{zh ? "+ 新建资产" : "+ New"}</button>
      {:else}
        <span class="tag">{zh ? "预览模式" : "Preview"}</span>
      {/if}
      <div class="more-wrap" bind:this={moreRef}>
        <button class="cp more-btn" aria-haspopup="menu" aria-expanded={moreOpen} onclick={() => { moreOpen = !moreOpen; }}>
          {zh ? "更多" : "More"} <VaultIcon name="chevron_down" size={11} />
        </button>
        {#if moreOpen}
          <div class="more-menu" role="menu">
            <button role="menuitem" onclick={() => { matrixOpen = !matrixOpen; moreOpen = false; }}>{zh ? "分布热图" : "Matrix"}</button>
            <button role="menuitem" onclick={() => { moreOpen = false; openImportWizard(); }}>{zh ? "导入" : "Import"}</button>
            <button role="menuitem" onclick={() => { moreOpen = false; if (workshopOpen) closeDrawer(true); else openDrawer("ssh_workshop"); }}>{zh ? "SSH 工坊" : "SSH"}</button>
          </div>
        {/if}
      </div>
    </div>
  </div>

  {#if matrixOpen}
    <div class="va-matrix">
      <span class="m-title">{zh ? "业务 × 地区分布" : "Service x Region"}</span>
      <div class="m-head"><span></span>{#each heatRegs as rg (rg)}<span class="f-mono">{rg}</span>{/each}</div>
      {#each heatRows as row (row.ty)}
        <div class="m-row"><span>{row.label}</span>{#each row.cells as c (c)}<span class="f-mono m-cell">{c}</span>{/each}</div>
      {/each}
    </div>
  {/if}

  <div class="va-cols">
    <section class="v-col v-left" aria-label={zh ? "分组" : "Groups"}>
      <div class="v-col-head">
        <span>{zh ? "分组" : "Groups"}</span>
        {#if !isPreview}
          <button
            class="ico-mini"
            title={zh ? "新建分组" : "New group"}
            aria-label={zh ? "新建分组" : "New group"}
            onclick={() => { newGroupOpen = !newGroupOpen; newGroupName = ""; }}
          >
            <VaultIcon name="folder_plus" size={13} />
          </button>
        {/if}
      </div>
      <div class="v-body">
        {#if newGroupOpen}
          <div class="g-create">
            <input
              class="g-in"
              placeholder={zh ? "输入分组名回车…" : "Group name…"}
              bind:value={newGroupName}
              onkeydown={(e) => {
                if (e.key === "Enter") void createGroupInline();
                if (e.key === "Escape") newGroupOpen = false;
              }}
            />
            <button class="cp" onclick={() => void createGroupInline()} aria-label={zh ? "保存" : "Save"}><VaultIcon name="check" size={12} /></button>
          </div>
        {/if}

        <button class="g-row" class:on={!inRecycle && !selectedGroupId} onclick={() => { inRecycle = false; selectedGroupId = null; }}>
          <span class="g-lhs"><VaultIcon name="folder" size={12} /><span class="g-name">{zh ? "全部分组" : "All groups"}</span></span>
          <span class="f-mono g-cnt">{entities.length}</span>
        </button>

        {#each sortedGroups as g (g.id)}
          <div
            class="g-row-wrap row-hover-host"
            class:dragging={dragGroupId === g.id}
            draggable={!isPreview}
            ondragstart={() => { dragGroupId = g.id; }}
            ondragover={(e) => { e.preventDefault(); }}
            ondrop={() => { void dropGroupOrder(g.id); }}
            ondragend={() => { dragGroupId = null; }}
            role="listitem"
          >
            {#if renamingGroupId === g.id}
              <input
                class="g-in"
                bind:value={renamingGroupName}
                onblur={() => { void commitRenameGroup(g.id); }}
                onkeydown={(e) => {
                  if (e.key === "Enter") void commitRenameGroup(g.id);
                  if (e.key === "Escape") renamingGroupId = null;
                }}
              />
            {:else}
              <button
                class="g-row"
                class:on={!inRecycle && selectedGroupId === g.id}
                onclick={() => { inRecycle = false; selectedGroupId = g.id; }}
                ondblclick={() => { if (!isPreview) { renamingGroupId = g.id; renamingGroupName = g.name; } }}
              >
                <span class="g-lhs">
                  {#if !isPreview}<span class="g-grip" aria-hidden="true"><VaultIcon name="grip" size={11} /></span>{/if}
                  <span class="g-name">{g.name}</span>
                </span>
                <span class="g-rhs">
                  {#if !isPreview}
                    <span
                      class="g-edit row-actions-reveal"
                      role="button"
                      tabindex="0"
                      title={zh ? "重命名分组" : "Rename"}
                      onclick={(e) => { e.stopPropagation(); renamingGroupId = g.id; renamingGroupName = g.name; }}
                      onkeydown={(e) => { if (e.key === "Enter") { e.stopPropagation(); renamingGroupId = g.id; renamingGroupName = g.name; } }}
                    ><VaultIcon name="edit" size={11} /></span>
                  {/if}
                  <span class="f-mono g-cnt">{groupCount(g.id)}</span>
                </span>
              </button>
            {/if}
          </div>
        {/each}

        <button class="g-row g-rec" class:on={inRecycle} onclick={() => { inRecycle = true; selectedGroupId = null; }}>
          <span class="g-lhs"><VaultIcon name="trash" size={12} /><span>{zh ? "回收站" : "Trash"}</span></span>
          <span class="f-mono g-cnt">{archived.length}</span>
        </button>
      </div>
    </section>

    <section class="v-col v-mid" aria-label={zh ? "资产清单" : "Assets"}>
      <div class="v-col-head">{inRecycle ? (zh ? "回收站" : "Trash") : catLabel(selectedCat)}<span class="v-count f-mono">{filtered.length}</span></div>
      <div class="v-body">
        {#if viewMode === "cards"}
          {#each filtered as r (r.id)}
            {@const dot = statusDot(r.status)}
            <button class="v-row row-hover-host" class:on={selectedId === r.id} onclick={() => { void selectEntity(r.id); }}>
              <span class="badge"><VaultIcon name={normalizeEntityType(r.entity_type)} size={14} /></span>
              <span class="v-main">
                <span class="v-name">{appState.mask ? "······" : r.display_name}</span>
                <span class="v-sub">
                  <span>{entityTypeLabel(r.entity_type)}{r.region_code ? ` · ${r.region_code}` : ""}</span>
                  {#each summaryTags(r).slice(0, 2) as tg (tg)}
                    <span class="v-tag">{tg}</span>
                  {/each}
                </span>
              </span>
              <span class="v-dot-col"><span class="dot" style={`background:${dot}`} title={statusLabel(r.status)}></span></span>
              <span class="v-act-col row-actions-reveal">
                <span
                  class="mini-copy"
                  role="button"
                  tabindex="0"
                  title={quickCopyLabel(r.entity_type)}
                  onclick={(e) => { e.stopPropagation(); void quickCopy(r); }}
                  onkeydown={(e) => { if (e.key === "Enter") { e.stopPropagation(); void quickCopy(r); } }}
                >{quickCopyLabel(r.entity_type)}</span>
              </span>
            </button>
            {#if syncSet.has(r.id)}
              <button class="tag tag-w v-sync" onclick={() => focusSyncConflict(r.id)}>[{zh ? "同步冲突" : "Conflict"}]</button>
            {/if}
          {/each}
        {:else if viewMode === "table"}
          <div class="v-table" role="table" aria-label={zh ? "高密表" : "Dense"}>
            {#each filtered as r (r.id)}
              {@const dot = statusDot(r.status)}
              <button class="v-trow" class:on={selectedId === r.id} onclick={() => { void selectEntity(r.id); }}>
                <span class="v-dot-col"><span class="dot" style={`background:${dot}`} title={statusLabel(r.status)}></span></span>
                <span class="f-mono v-tname">{appState.mask ? "······" : r.display_name}</span>
                <span class="v-tsub">{entityTypeLabel(r.entity_type)}{r.region_code ? ` · ${r.region_code}` : ""}</span>
                <span class="v-act-col">
                  <span
                    class="mini-copy"
                    role="button"
                    tabindex="0"
                    title={quickCopyLabel(r.entity_type)}
                    onclick={(e) => { e.stopPropagation(); void quickCopy(r); }}
                    onkeydown={(e) => { if (e.key === "Enter") { e.stopPropagation(); void quickCopy(r); } }}
                  >{quickCopyLabel(r.entity_type)}</span>
                </span>
              </button>
            {/each}
          </div>
        {:else}
          <div class="v-board">
            {#each boardColumns as [ty, rows] (ty)}
              <div class="v-bgroup">
                <div class="v-bhead">
                  <VaultIcon name={ty as never} size={12} />
                  <span>{entityTypeLabel(ty)}</span>
                  <span class="f-mono v-count">{rows.length}</span>
                </div>
                {#each rows as r (r.id)}
                  {@const dot = statusDot(r.status)}
                  <button class="v-brow" class:on={selectedId === r.id} onclick={() => { void selectEntity(r.id); }}>
                    <span class="dot" style={`background:${dot}`} title={statusLabel(r.status)}></span>
                    <span class="v-bname">{appState.mask ? "······" : r.display_name}</span>
                    {#if r.region_code}<span class="f-mono v-breg">{r.region_code}</span>{/if}
                  </button>
                {/each}
              </div>
            {/each}
          </div>
        {/if}
        {#if filtered.length === 0}
          <div class="v-empty">{isPreview ? (zh ? "预览模式" : "Preview") : (zh ? "暂无资产" : "Empty")}</div>
        {/if}
      </div>
    </section>

    <section class="v-col v-right" aria-label={zh ? "档案详情" : "Detail"}>
      {#if detail}
        {@const ent = detail.entity}
        {@const attrs = ent.attributes as unknown as Record<string, unknown>}
        <div class="v-col-head v-detail-head">
          <VaultIcon name={normalizeEntityType(ent.entity_type)} size={15} />
          <span class="d-title">{appState.mask ? "······" : ent.display_name}</span>
          <span class="dot" style={`background:${statusDot(ent.status)}`} title={statusLabel(ent.status)}></span>
          {#if syncSet.has(ent.id)}
            <button class="tag tag-w" onclick={() => focusSyncConflict(ent.id)}>[{zh ? "同步冲突" : "Conflict"}]</button>
          {/if}
          <span class="d-ops">
            {@render copyIcon(`vault:${ent.id}:display_name`, zh ? "复制名称" : "Copy name", () => { void copyTextValue(ent.display_name, "display_name", ent.id); })}
            {#if !isPreview}
              <button class="cp" onclick={openEdit}><VaultIcon name="edit" size={12} /> {zh ? "编辑" : "Edit"}</button>
              <button class="cp" onclick={() => { if (historyOpen) closeDrawer(true); else { navigationStore.entityHistoryEntityId = ent.id; openDrawer("entity_history"); } }}><VaultIcon name="history" size={12} /> {zh ? "历史" : "History"}</button>
              {#if !inRecycle}
                <button class="cp danger" onclick={() => { void doDelete(ent.id); }}><VaultIcon name="trash" size={12} /> {zh ? "移入回收站" : "Move to Trash"}</button>
              {:else}
                <button class="cp" onclick={() => { void doRestore(ent.id); }}>{zh ? "还原" : "Restore"}</button>
              {/if}
            {/if}
          </span>
        </div>
        <div class="d-meta-bar">
          <span class="tag">{entityTypeLabel(ent.entity_type)}</span>
          {#if ent.region_code}<span class="tag f-mono">{ent.region_code}</span>{/if}
          {#each (ent.group_ids ?? []) as gid (gid)}<span class="tag"><VaultIcon name="folder" size={10} /> {groupName(gid)}</span>{/each}
          {#each (ent.tags ?? []) as tg (tg)}<span class="tag tag-g"><VaultIcon name="tag" size={10} /> {tg}</span>{/each}
        </div>
        <div class="v-body v-detail">
          {#if normalizeEntityType(ent.entity_type) === "platform_account" || normalizeEntityType(ent.entity_type) === "cloud_account"}
            {@const isCloud = normalizeEntityType(ent.entity_type) === "cloud_account"}
            {@const pwdRef = (attrs["password_ref"] ?? attrs["root_credential_ref"]) as SecretRef | undefined}
            {@const pwdKey = `pwd-${ent.id}`}
            <div class="sh-row"><span class="sh-k">{zh ? "登录网址" : "URL"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["login_url"] ?? attrs["console_url"] ?? "—")}</span>{@render copyIcon(`vault:${ent.id}:url`, zh ? "复制网址" : "Copy URL", () => { void copyTextValue(String(attrs["login_url"] ?? attrs["console_url"] ?? ""), "url", ent.id); })}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "认证方式" : "Auth"}</span><span class="sh-cell">{attrs["login_method"] ? loginMethodLabel(String(attrs["login_method"])) : (attrs["service_type"] ? serviceTypeLabel(String(attrs["service_type"])) : "—")}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "用户名 / 邮箱" : "Account"}</span><span class="sh-cell"><span>{String(attrs["handle"] ?? attrs["account_id"] ?? "—")}</span>{@render copyIcon(`vault:${ent.id}:handle`, zh ? "复制账号" : "Copy account", () => { void copyTextValue(String(attrs["handle"] ?? attrs["account_id"] ?? ""), "handle", ent.id); })}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "密码 / 根凭据" : "Secret"}</span><span class="sh-cell">
              <span class="f-mono">{revealed[pwdKey] ?? (pwdRef ? "········" : "—")}</span>
              {#if pwdRef}
                {@render holdIcon(zh ? "按住显露密码" : "Hold to reveal", () => { void revealToKey(pwdRef.cold_blob_id, pwdKey, ent.id, "password"); }, () => hideKey(pwdKey))}
                {@render copyIcon(`vault:${ent.id}:password`, zh ? "隐私复制密码" : "Copy secret", () => { void copySecretBlob(pwdRef.cold_blob_id, ent.id, "password", "password", "password_copy"); })}
              {/if}
            </span></div>
            <div class="sh-row"><span class="sh-k">2FA</span><span class="sh-cell">
              {#if totpCode}
                <span class="f-mono">{appState.mask ? "······" : totpCode}</span><span class="f-mono t-left">{totpLeft}s</span>
                {@render copyIcon(`vault:${ent.id}:totp`, zh ? "复制动态码" : "Copy TOTP", () => { void copyTextValue(totpCode, "totp", ent.id); })}
              {:else}
                <span class="t-empty">{zh ? "未配置" : "Not set"}</span>
              {/if}
            </span></div>
            {#if attrs["primary_email_id"]}
              <div class="sh-row"><span class="sh-k">{zh ? "关联邮箱" : "Email"}</span><span class="sh-cell"><button class="link" onclick={() => jumpEntity(String(attrs["primary_email_id"]))}>{entityName(String(attrs["primary_email_id"]))}</button></span></div>
            {/if}
            {#if attrs["registration_identity_id"]}
              <div class="sh-row"><span class="sh-k">{zh ? "关联身份" : "Identity"}</span><span class="sh-cell"><button class="link" onclick={() => jumpEntity(String(attrs["registration_identity_id"]))}>{entityName(String(attrs["registration_identity_id"]))}</button></span></div>
            {/if}
            {#if isCloud}
              <div class="sh-row"><span class="sh-k">{zh ? "关联云主机" : "Servers"}</span><span class="sh-cell"><span class="f-mono">{zh ? `${cloudDraft.length} 台` : `${cloudDraft.length}`}</span></span></div>
              {#each cloudDraft as srv, i (i)}
                <div class="sh-row"><span class="sh-k f-mono">host {i + 1}</span><span class="sh-cell"><input class="sh-input" placeholder="host" bind:value={srv.host} /><input class="sh-input" placeholder="user" bind:value={srv.ssh_user} /><button class="cp" onclick={() => { cloudDraft = cloudDraft.filter((_, k) => k !== i); }}>{zh ? "删" : "Del"}</button></span></div>
              {/each}
              {#if !isPreview}
                <div class="sh-row"><span class="sh-k">—</span><span class="sh-cell"><button class="cp" onclick={() => { cloudDraft = [...cloudDraft, { host: "", ssh_user: "", port: 22 }]; }}>{zh ? "添加主机" : "Add"}</button><button class="cp" disabled={cloudSaving} onclick={() => { void saveCloudServers(); }}>{zh ? "保存主机" : "Save"}</button></span></div>
              {/if}
            {/if}
            <div class="sh-row"><span class="sh-k">{zh ? "归属分组" : "Group"}</span><span class="sh-cell">{(ent.group_ids ?? []).map(groupName).join("、") || "—"}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "地区" : "Region"}</span><span class="sh-cell"><span class="f-mono">{ent.region_code ?? "—"}</span>{#if !isPreview}<button class="cp" onclick={() => startInline("region_code", ent.region_code ?? "")} aria-label={zh ? "编辑" : "Edit"} title={zh ? "编辑" : "Edit"}><VaultIcon name="edit" size={12} /></button>{/if}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? "—")}</span>{@render copyIcon(`vault:${ent.id}:notes`, zh ? "复制备注" : "Copy notes", () => { void copyTextValue(String(attrs["notes"] ?? ""), "notes", ent.id); })}</span></div>
            {#if (detail.edges ?? []).length > 0}
              <div class="sh-row"><span class="sh-k">{zh ? "关联底座" : "Linked Assets"}</span><span class="sh-cell">
                {#each (detail.edges ?? []).slice(0, 6) as ed (ed.id)}
                  <button class="link" onclick={() => jumpEntity(ed.from_entity_id === ent.id ? ed.to_entity_id : ed.from_entity_id)}>{entityName(ed.from_entity_id === ent.id ? ed.to_entity_id : ed.from_entity_id)}</button>
                {/each}
              </span></div>
            {/if}
          {:else if normalizeEntityType(ent.entity_type) === "card"}
            {@const panRef = attrs["pan_ref"] as SecretRef | undefined}
            {@const cvvRef = attrs["cvv_ref"] as SecretRef | undefined}
            {@const panKey = `pan-${ent.id}`}
            {@const cvvKey = `cvv-${ent.id}`}
            {@const last4 = String(attrs["last4"] ?? "")}
            {@const expStr = typeof attrs["expiry_month"] === "number" ? `${String(attrs["expiry_month"]).padStart(2, "0")}/${String(attrs["expiry_year"] ?? "").slice(-2).padStart(2, "0")}` : "••/••"}
            {@const cardPhys = computePhysicalState(ent.status, detail.risk?.max_weight ?? 0, attrs["expiry_year"], attrs["expiry_month"])}
            <div class="vault-card-stage">
              <PaymentFlipCard
                cardId={`vault:${ent.id}`}
                label={String(attrs["label"] ?? ent.display_name)}
                {last4}
                panDisplay={revealed[panKey] ?? ""}
                expiry={expStr}
                cvvDisplay={revealed[cvvKey] ?? "•••"}
                zipDisplay={String(attrs["billing_postal_code"] ?? "•••••")}
                holderName={attrs["holder_identity_id"] ? entityName(String(attrs["holder_identity_id"])) : ""}
                currency={String(attrs["currency"] ?? "")}
                material={vaultCardMaterial(ent.id)}
                physicalState={cardPhys.state}
                expiringDays={cardPhys.expiringDays}
                onCopyField={(field: PaymentFieldKey, lbl: string) => {
                  const lk = `card:vault:${ent.id}:${field}`;
                  if (field === "pan" && panRef) void copySecretBlob(panRef.cold_blob_id, ent.id, "pan", lbl, "card_pan_copy", lk);
                  else if (field === "cvv" && cvvRef) void copySecretBlob(cvvRef.cold_blob_id, ent.id, "cvv", lbl, "cvv_copy", lk);
                  else if (field === "exp" && expStr !== "••/••") void copyTextValue(expStr, lbl, ent.id, lk);
                  else if (field === "zip" && attrs["billing_postal_code"]) void copyTextValue(String(attrs["billing_postal_code"]), lbl, ent.id, lk);
                }}
              />
            </div>
            <div class="sh-row"><span class="sh-k">{zh ? "发卡行 / 卡名" : "Label"}</span><span class="sh-cell"><b>{appState.mask ? "······" : String(attrs["label"] ?? ent.display_name)}</b></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "卡号" : "PAN"}</span><span class="sh-cell">
              <span class="f-mono secret-val" class:decoding={Boolean(decoding[panKey])} class:revealed={Boolean(revealed[panKey])}>
                <VaultIcon name={revealed[panKey] ? "unlock" : "lock"} size={12} />
                <span>{decoding[panKey] ?? revealed[panKey] ?? maskCardTail(last4)}</span>
              </span>
              {#if panRef}{@render holdIcon(zh ? "按住显露卡号" : "Hold to reveal PAN", () => { void revealToKey(panRef.cold_blob_id, panKey, ent.id, "pan"); }, () => hideKey(panKey))}
              {@render copyIcon(`card:vault:${ent.id}:pan`, zh ? "复制卡号" : "Copy PAN", () => { void copySecretBlob(panRef.cold_blob_id, ent.id, "pan", "pan", "card_pan_copy", `card:vault:${ent.id}:pan`); })}{/if}
            </span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "持卡人" : "Holder"}</span><span class="sh-cell">{#if attrs["holder_identity_id"]}<button class="link" onclick={() => jumpEntity(String(attrs["holder_identity_id"]))}>{entityName(String(attrs["holder_identity_id"]))}</button>{:else}—{/if}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "有效期" : "Expiry"}</span><span class="sh-cell"><span class="f-mono">{typeof attrs["expiry_month"] === "number" ? `${String(attrs["expiry_month"]).padStart(2, "0")}/${String(attrs["expiry_year"] ?? "").slice(-2).padStart(2, "0")}` : "—"}</span>{@render copyIcon(`card:vault:${ent.id}:exp`, zh ? "复制有效期" : "Copy expiry", () => { void copyTextValue(typeof attrs["expiry_month"] === "number" ? `${String(attrs["expiry_month"]).padStart(2, "0")}/${String(attrs["expiry_year"] ?? "")}` : "", "expiry", ent.id, `card:vault:${ent.id}:exp`); })}</span></div>
            <div class="sh-row"><span class="sh-k">CVV</span><span class="sh-cell">
              <span class="f-mono secret-val" class:decoding={Boolean(decoding[cvvKey])} class:revealed={Boolean(revealed[cvvKey])}>
                <VaultIcon name={revealed[cvvKey] ? "unlock" : "lock"} size={12} />
                <span>{decoding[cvvKey] ?? revealed[cvvKey] ?? (cvvRef ? "···" : "—")}</span>
              </span>
              {#if cvvRef}{@render holdIcon(zh ? "按住显露 CVV" : "Hold to reveal CVV", () => { void revealToKey(cvvRef.cold_blob_id, cvvKey, ent.id, "cvv"); }, () => hideKey(cvvKey))}
              {@render copyIcon(`card:vault:${ent.id}:cvv`, zh ? "复制 CVV" : "Copy CVV", () => { void copySecretBlob(cvvRef.cold_blob_id, ent.id, "cvv", "cvv", "cvv_copy", `card:vault:${ent.id}:cvv`); })}{/if}
            </span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "账单地址" : "Billing"}</span><span class="sh-cell">{#if attrs["billing_address_id"]}<button class="link" onclick={() => jumpEntity(String(attrs["billing_address_id"]))}>{entityName(String(attrs["billing_address_id"]))}</button>{:else}—{/if}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "归属分组" : "Group"}</span><span class="sh-cell">{(ent.group_ids ?? []).map(groupName).join("、") || "—"}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "地区 / 币种" : "Region"}</span><span class="sh-cell"><span class="f-mono">{ent.region_code ?? "—"}{attrs["currency"] ? ` · ${String(attrs["currency"])}` : ""}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? "—")}</span></span></div>
            {#if (detail.edges ?? []).length > 0}
              <div class="sh-row"><span class="sh-k">{zh ? "已绑账号" : "Bound Accounts"}</span><span class="sh-cell">{#each (detail.edges ?? []).slice(0, 8) as ed (ed.id)}<button class="link" onclick={() => jumpEntity(ed.from_entity_id === ent.id ? ed.to_entity_id : ed.from_entity_id)}>{entityName(ed.from_entity_id === ent.id ? ed.to_entity_id : ed.from_entity_id)}</button>{/each}</span></div>
            {/if}
          {:else if normalizeEntityType(ent.entity_type) === "email"}
            {@const emTotpRef = attrs["totp_secret_ref"] as SecretRef | undefined}
            {@const emBkRef = attrs["backup_codes_ref"] as SecretRef | undefined}
            {@const emBkKey = `embk-${ent.id}`}
            <div class="sh-row"><span class="sh-k">{zh ? "主邮箱" : "Email"}</span><span class="sh-cell"><b class="f-mono">{appState.mask ? "······" : String(attrs["address"] ?? ent.display_name)}</b>{@render copyIcon(`vault:${ent.id}:address`, zh ? "复制邮箱" : "Copy email", () => { void copyTextValue(String(attrs["address"] ?? ""), "address", ent.id); })}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "登录方式" : "Login"}</span><span class="sh-cell">{loginMethodLabel(String(attrs["login_method"] ?? "password"))}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "辅助恢复邮箱" : "Recovery Email"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["recovery_email"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "恢复手机号" : "Recovery Phone"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["recovery_phone"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "2FA 密钥" : "2FA Secret"}</span><span class="sh-cell">
              <span class="f-mono">{emTotpRef ? (zh ? "已加密托管" : "Encrypted") : "—"}</span>
              {#if emTotpRef}{@render copyIcon(`vault:${ent.id}:totp_secret`, zh ? "复制 2FA 密钥" : "Copy 2FA", () => { void copySecretBlob(emTotpRef.cold_blob_id, ent.id, "totp_secret", "2FA", "totp_copy"); })}{/if}
            </span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备用恢复码" : "Backup Codes"}</span><span class="sh-cell">
              <span class="f-mono secret-val" class:decoding={Boolean(decoding[emBkKey])} class:revealed={Boolean(revealed[emBkKey])}>{decoding[emBkKey] ?? revealed[emBkKey] ?? (emBkRef ? "········" : "—")}</span>
              {#if emBkRef}{@render holdIcon(zh ? "按住显露恢复码" : "Hold to reveal", () => { void revealToKey(emBkRef.cold_blob_id, emBkKey, ent.id, "backup_codes"); }, () => hideKey(emBkKey))}{/if}
            </span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "收件通道" : "Channel"}</span><span class="sh-cell"><VaultIcon name="email" size={13} /><span class="dot" style="background:var(--ok)"></span><span class="f-mono">{mailChannelFor(String(attrs["address"] ?? ""))}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "归属分组" : "Group"}</span><span class="sh-cell">{(ent.group_ids ?? []).map(groupName).join("、") || "—"}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "地区" : "Region"}</span><span class="sh-cell"><span class="f-mono">{ent.region_code ?? "—"}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? "—")}</span></span></div>
            {#if (detail.edges ?? []).length > 0}
              <div class="sh-row"><span class="sh-k">{zh ? "已绑账号" : "Bound Accounts"}</span><span class="sh-cell">{#each (detail.edges ?? []).slice(0, 8) as ed (ed.id)}<button class="link" onclick={() => jumpEntity(ed.from_entity_id === ent.id ? ed.to_entity_id : ed.from_entity_id)}>{entityName(ed.from_entity_id === ent.id ? ed.to_entity_id : ed.from_entity_id)}</button>{/each}</span></div>
            {/if}
          {:else if normalizeEntityType(ent.entity_type) === "identity"}
            {@const doc0 = Array.isArray(attrs["documents"]) && attrs["documents"].length > 0 ? (attrs["documents"][0] as Record<string, unknown>) : null}
            {@const idPhys = computePhysicalState(ent.status, detail.risk?.max_weight ?? 0, undefined, undefined, doc0?.["expiry_date"] ?? attrs["expiry_date"])}
            {@const fullEn = [attrs["first_name"], attrs["last_name"]].filter(Boolean).join(" ")}
            {@const linkedAddrs = identityAddressesFor(ent.id)}
            <div class="vault-card-stage">
              <IdentityFlipCard
                entityId={ent.id}
                displayName={ent.display_name}
                englishName={fullEn}
                regionCode={ent.region_code ?? "US"}
                docType={String(doc0?.["doc_type"] ?? "PASSPORT").toUpperCase()}
                docLast4={String(doc0?.["last4"] ?? "••••")}
                docNumber={String(doc0?.["number_masked"] ?? doc0?.["number"] ?? "")}
                dob={String(attrs["date_of_birth"] ?? "")}
                issueDate={String(doc0?.["issue_date"] ?? "")}
                expiryDate={String(doc0?.["expiry_date"] ?? "")}
                addresses={linkedAddrs.length > 0 ? linkedAddrs : (attrs["address_line"] ? [{ id: "main", label: zh ? "主址" : "Primary", line: String(attrs["address_line"]), postalCode: String(attrs["postal_code"] ?? "") }] : [])}
                hasColdScan={Boolean(doc0?.["scan_blob_id"] ?? attrs["scan_blob_id"])}
                physicalState={idPhys.state}
                expiringDays={idPhys.expiringDays}
                onCopyField={(val, leaseKey, lbl) => { void vaultCardCopyWithLease(leaseKey, val, lbl, ent.id); }}
                onOpenColdScan={() => { showToast(zh ? "需本地解锁冷块" : "Requires local unlock"); }}
              />
            </div>
            <div class="sh-row"><span class="sh-k">{zh ? "中文名 / 显示名" : "Name"}</span><span class="sh-cell"><b>{appState.mask ? "······" : ent.display_name}</b>{@render copyIcon(`vault:${ent.id}:name`, zh ? "复制姓名" : "Copy name", () => { void copyTextValue(ent.display_name, "display_name", ent.id, `vault:${ent.id}:name`); })}</span></div>
            <div class="sh-row"><span class="sh-k">First</span><span class="sh-cell"><span>{String(attrs["first_name"] ?? "—")}</span>{@render copyIcon(`vault:${ent.id}:first`, zh ? "复制名 (First)" : "Copy First", () => { void copyTextValue(String(attrs["first_name"] ?? ""), "First", ent.id, `vault:${ent.id}:first`); }, "F")}</span></div>
            <div class="sh-row"><span class="sh-k">Last</span><span class="sh-cell"><span>{String(attrs["last_name"] ?? "—")}</span>{@render copyIcon(`vault:${ent.id}:last`, zh ? "复制姓 (Last)" : "Copy Last", () => { void copyTextValue(String(attrs["last_name"] ?? ""), "Last", ent.id, `vault:${ent.id}:last`); }, "L")}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "公司 / 组织" : "Org"}</span><span class="sh-cell"><span>{String(attrs["chinese_name"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "出生日期" : "DOB"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["date_of_birth"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "证件尾号" : "Doc"}</span><span class="sh-cell"><span class="f-mono">{(() => { const d = attrs["documents"]; if (Array.isArray(d) && d.length > 0) return String((d[0] as Record<string, unknown>)["last4"] ?? "—"); return "—"; })()}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "地区" : "Region"}</span><span class="sh-cell"><span class="f-mono">{ent.region_code ?? "—"}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? "—")}</span></span></div>
          {:else if normalizeEntityType(ent.entity_type) === "address"}
            <div class="sh-row"><span class="sh-k">{zh ? "街道 1" : "Street 1"}</span><span class="sh-cell"><b>{appState.mask ? "······" : String(attrs["line1"] ?? ent.display_name)}</b></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "街道 2" : "Street 2"}</span><span class="sh-cell"><span>{String(attrs["line2"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "城市" : "City"}</span><span class="sh-cell"><span>{String(attrs["city"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "州省" : "State"}</span><span class="sh-cell"><span>{String(attrs["admin_area"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "邮编" : "ZIP"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["postal_code"] ?? "—")}</span>{@render copyIcon(`vault:${ent.id}:postal`, zh ? "复制邮编" : "Copy ZIP", () => { void copyTextValue(String(attrs["postal_code"] ?? ""), "postal", ent.id); })}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "国家" : "Country"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["country_code"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? "—")}</span></span></div>
          {:else if normalizeEntityType(ent.entity_type) === "phone"}
            {@const rawNum = String(attrs["number_digits"] ?? "")}
            {@const maskedNum = rawNum.length > 4 ? `${rawNum.slice(0, 3)} ••• ${rawNum.slice(-4)}` : (rawNum || "••• ••••")}
            {@const ltRaw = String(attrs["line_type"] ?? "esim").toLowerCase()}
            {@const ltBadge = ltRaw.includes("voip") ? "VoIP" : ltRaw.includes("esim") ? "eSIM" : "SIM"}
            {@const simPhys = computePhysicalState(ent.status, detail.risk?.max_weight ?? 0, undefined, undefined, attrs["keep_alive_due"])}
            <div class="vault-card-stage">
              <SimFlipCard
                entityId={ent.id}
                carrier={String(attrs["carrier"] ?? ent.display_name)}
                regionCode={ent.region_code ?? "US"}
                countryCode={String(attrs["country_code"] ?? "+1")}
                maskedNumber={maskedNum}
                rawNumber={digitsOnly(rawNum)}
                lineBadge={ltBadge}
                iccid={String(attrs["iccid"] ?? "")}
                eid={String(attrs["eid"] ?? "")}
                pin={String(attrs["pin"] ?? "")}
                puk={String(attrs["puk"] ?? "")}
                keepAliveCycle={String(attrs["keep_alive_cycle"] ?? (zh ? "90D 保号" : "90D Keep-Alive"))}
                linkedCount={(detail.edges ?? []).length}
                physicalState={simPhys.state}
                expiringDays={simPhys.expiringDays}
                onCopyField={(val, leaseKey, lbl) => { void vaultCardCopyWithLease(leaseKey, val, lbl, ent.id); }}
              />
            </div>
            <div class="sh-row"><span class="sh-k">{zh ? "国家区号" : "Code"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["country_code"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "号码" : "Number"}</span><span class="sh-cell"><span class="f-mono">{appState.mask ? "······" : String(attrs["number_digits"] ?? "")}</span>{@render copyIcon(`sim:${ent.id}:num`, zh ? "纯数字复制号码" : "Copy digits", () => { void copyTextValue(digitsOnly(String(attrs["number_digits"] ?? "")), "number", ent.id, `sim:${ent.id}:num`); })}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "运营商" : "Carrier"}</span><span class="sh-cell"><span>{String(attrs["carrier"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">VoIP</span><span class="sh-cell"><span>{lineTypeLabel(String(attrs["line_type"] ?? "—"))}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "地区" : "Region"}</span><span class="sh-cell"><span class="f-mono">{ent.region_code ?? "—"}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? "—")}</span></span></div>
          {:else if normalizeEntityType(ent.entity_type) === "proxy_node"}
            {@const pp = attrs["port"]}
            {@const pHost = String(attrs["host"] ?? "")}
            {@const pProto = String(attrs["protocol"] ?? "SOCKS5")}
            {@const pState = runtimeNodeState(ent)}
            {@const pRegion = ent.region_code ?? String(attrs["region_code"] ?? "US")}
            {@const pZip = String(attrs["target_postal_code"] ?? "")}
            {@const pSecretRef = attrs["password_ref"] as SecretRef | undefined}
            <div class="vault-card-stage">
              <RuntimeNodeFlipCard
                entityId={ent.id}
                title={ent.display_name}
                kindBadge={proxyKindBadge(attrs)}
                regionCode={pRegion}
                groupLabel={(ent.group_ids ?? []).map(groupName).join(" / ")}
                statusDotColor={runtimeNodeDotColor(pState)}
                endpointMasked={maskNodeEndpoint(pHost, pp, pProto)}
                endpointRaw={pHost ? (typeof pp === "number" ? `${pHost}:${pp}` : pHost) : ""}
                fingerprintLabel={zh ? "出口 / 邮编" : "Exit / ZIP"}
                fingerprintValue={pZip ? `${pRegion} · ${pZip}` : pRegion}
                secretLabel={zh ? "认证口令" : "Auth"}
                secretTail={pSecretRef ? "••••" : (zh ? "免密" : "None")}
                hasSecret={Boolean(pSecretRef)}
                material="titanium"
                physicalState={pState}
                leaseKeyFor={(f: RuntimeNodeField) =>
                  f === "endpoint" ? `vault:${ent.id}:host` : f === "fingerprint" ? `vault:${ent.id}:region` : `vault:${ent.id}:proxy_auth`
                }
                onCopyField={(f, raw, label, lk) => {
                  if (f === "secret" && pSecretRef) {
                    void copySecretBlob(pSecretRef.cold_blob_id, ent.id, "proxy_auth", label, "private_copy", lk);
                  } else {
                    const val = f === "endpoint" ? pHost : raw;
                    void copyTextValue(val, label, ent.id, lk);
                  }
                }}
              />
            </div>
            <div class="sh-row"><span class="sh-k">{zh ? "节点名称" : "Name"}</span><span class="sh-cell"><b>{appState.mask ? "······" : ent.display_name}</b></span></div>
            <div class="sh-row"><span class="sh-k">Host</span><span class="sh-cell"><span class="f-mono">{String(attrs["host"] ?? "—")}</span>{@render copyIcon(`vault:${ent.id}:host`, zh ? "复制主机" : "Copy host", () => { void copyTextValue(String(attrs["host"] ?? ""), "host", ent.id); })}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "端口 / 协议" : "Port"}</span><span class="sh-cell"><span class="f-mono">{typeof pp === "number" ? pp : "—"} · {proxyProtoLabel(String(attrs["protocol"] ?? "—"))}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "地区与邮编" : "Region"}</span><span class="sh-cell"><span class="f-mono">{ent.region_code ?? String(attrs["region_code"] ?? "—")} · {String(attrs["target_postal_code"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "风险备注" : "Risk"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "归属分组" : "Group"}</span><span class="sh-cell">{(ent.group_ids ?? []).map(groupName).join("、") || "—"}</span></div>
          {:else if normalizeEntityType(ent.entity_type) === "ssh_key"}
            {@const pkRef = attrs["private_key_ref"] as SecretRef | undefined}
            {@const pkKey = `pk-${ent.id}`}
            {@const sState = runtimeNodeState(ent)}
            {@const sAlgo = String(attrs["algorithm"] ?? "Ed25519")}
            {@const sPub = String(attrs["public_key"] ?? "")}
            {@const sFp = String(attrs["fingerprint"] ?? "—")}
            <div class="vault-card-stage">
              <RuntimeNodeFlipCard
                entityId={ent.id}
                title={ent.display_name}
                kindBadge="SSH"
                regionCode={sAlgo.toUpperCase()}
                groupLabel={(ent.group_ids ?? []).map(groupName).join(" / ")}
                statusDotColor={runtimeNodeDotColor(sState)}
                endpointMasked={sPub ? `${sAlgo} ··· ${sPub.slice(-10)}` : sAlgo}
                endpointRaw={sPub}
                fingerprintLabel={zh ? "密钥指纹" : "Fingerprint"}
                fingerprintValue={sFp}
                secretLabel={zh ? "私钥" : "Private"}
                secretTail={pkRef ? "••••" : "—"} 
                hasSecret={Boolean(pkRef)}
                material="obsidian"
                physicalState={sState}
                leaseKeyFor={(f: RuntimeNodeField) =>
                  f === "endpoint" ? `vault:${ent.id}:public_key` : f === "fingerprint" ? `vault:${ent.id}:fingerprint` : `vault:${ent.id}:private_key`
                }
                onCopyField={(f, raw, label, lk) => {
                  if (f === "secret" && pkRef) {
                    void copySecretBlob(pkRef.cold_blob_id, ent.id, "private_key", label, "private_copy", lk);
                  } else {
                    void copyTextValue(raw, label, ent.id, lk);
                  }
                }}
              />
            </div>
            <div class="sh-row"><span class="sh-k">{zh ? "名称" : "Name"}</span><span class="sh-cell"><b>{ent.display_name}</b></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "算法" : "Algo"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["algorithm"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "公钥" : "Public"}</span><span class="sh-cell"><span class="f-mono clip">{String(attrs["public_key"] ?? "—").slice(0, 42)}…</span>{@render copyIcon(`vault:${ent.id}:public_key`, zh ? "复制公钥" : "Copy public key", () => { void copyTextValue(String(attrs["public_key"] ?? ""), "public_key", ent.id); })}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "指纹" : "FP"}</span><span class="sh-cell"><span class="f-mono">{String(attrs["fingerprint"] ?? "—")}</span></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "私钥" : "Private"}</span><span class="sh-cell"><span class="f-mono">{revealed[pkKey] ?? (pkRef ? "········" : "—")}</span>
              {#if pkRef}{@render holdIcon(zh ? "按住显露私钥" : "Hold to reveal", () => { void revealToKey(pkRef.cold_blob_id, pkKey, ent.id, "private_key"); }, () => hideKey(pkKey))}
              {@render copyIcon(`vault:${ent.id}:private_key`, zh ? "复制私钥" : "Copy private key", () => { void copySecretBlob(pkRef.cold_blob_id, ent.id, "private_key", "private_key"); })}{/if}
            </span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "离线签名测试" : "Sign"}</span><span class="sh-cell"><input class="sh-input" bind:value={signChallenge} aria-label="challenge" /><button class="cp" disabled={signing} onclick={() => { void testSignFor(ent.id); }}>{zh ? "签名" : "Sign"}</button>{#if signResult}<span class="f-mono">{signResult}</span>{/if}</span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "绑定云主机" : "Bind"}</span><span class="sh-cell"><button class="cp" onclick={() => { void bindToCloud(ent.id); }}>{zh ? "绑定至云账户" : "Bind"}</button></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? attrs["comment"] ?? "—")}</span></span></div>
          {:else}
            <div class="sh-row"><span class="sh-k">{zh ? "名称" : "Name"}</span><span class="sh-cell"><b>{ent.display_name}</b></span></div>
            <div class="sh-row"><span class="sh-k">{zh ? "备注" : "Notes"}</span><span class="sh-cell"><span>{String(attrs["notes"] ?? attrs["profile_hint"] ?? "—")}</span></span></div>
          {/if}

          {#if editingField}
            <div class="sh-row edit-row"><span class="sh-k">{zh ? "编辑中" : "Editing"}</span><span class="sh-cell"><input class="sh-input" bind:value={editingValue} /><button class="cp" onclick={() => { void commitInline(); }}>{zh ? "保存" : "Save"}</button><button class="cp" onclick={cancelInline}>{zh ? "取消" : "Cancel"}</button></span></div>
          {/if}

        </div>
      {:else}
        <CategoryOverview
          category={selectedCat}
          {inRecycle}
          items={filtered.map((s) => ({ ...s, tags: summaryTags(s), attributes: {} as Entity["attributes"], created_at: s.updated_at }))}
          onCreate={!isPreview ? (preset) => openCreate(preset) : undefined}
          onSelectRegion={(rg) => { query = rg; }}
        />
      {/if}
    </section>
  </div>

  {#if drawerOpen}
    <button class="scrim" aria-label={zh ? "关闭抽屉" : "Close"} onclick={closeDrawerLocal}></button>
    <div class="drawer" role="dialog" aria-modal="false" aria-label={drawerMode === "create" ? (zh ? "新建资产" : "New") : (zh ? "编辑资产" : "Edit")}>
      <header class="dr-head">
        <b>{drawerMode === "create" ? (zh ? "新建资产" : "New asset") : (zh ? "编辑资产" : "Edit asset")}</b>
        <span class="tag">{entityTypeLabel(drawerType)}</span>
        <span class="dr-x"><button class="cp" onclick={closeDrawerLocal} aria-label={zh ? "关闭" : "Close"}><VaultIcon name="close" size={12} /></button></span>
      </header>
      <div class="dr-body">
        <details class="paste">
          <summary>{zh ? "剪贴板智能识别" : "Smart paste"}</summary>
          <textarea class="dr-area" rows={3} placeholder={zh ? "粘贴账号 / 邮箱 / 卡号 / 主机文本" : "Paste"} bind:value={pasteText}></textarea>
          <div class="paste-row"><button class="cp" disabled={pasteBusy} onclick={() => { void runPaste(); }}>{zh ? "识别并填入" : "Parse"}</button>{#if pasteHint}<span class="paste-hint">{pasteHint}</span>{/if}</div>
        </details>

        <label class="f-row"><span class="f-lbl">{zh ? "资产类型" : "Type"}</span>
          <select class="f-in f-mono" bind:value={drawerType} disabled={drawerMode === "edit"}>
            <option value="platform_account">{zh ? "平台账号" : "Account"}</option>
            <option value="cloud_account">{zh ? "云账号" : "Cloud"}</option>
            <option value="card">{zh ? "支付银行卡" : "Card"}</option>
            <option value="email">{zh ? "电子邮箱" : "Email"}</option>
            <option value="identity">{zh ? "主体身份" : "Identity"}</option>
            <option value="address">{zh ? "账单地址" : "Address"}</option>
            <option value="phone">{zh ? "验证手机" : "Phone"}</option>
            <option value="proxy_node">{zh ? "代理节点" : "Proxy"}</option>
            <option value="ssh_key">{zh ? "SSH 密钥" : "SSH Key"}</option>
            <option value="browser_container">{zh ? "浏览器容器" : "Container"}</option>
          </select>
        </label>

        {#if drawerType !== "email" && drawerType !== "address"}
          <label class="f-row"><span class="f-lbl">{drawerType === "identity" ? (zh ? "姓名（必填）" : "Name") : (zh ? "名称（必填）" : "Name")}</span>
            <input class="f-in" placeholder={zh ? "如 GitHub / 招商银行 / 张三" : "Name"} bind:value={form.displayName} />
          </label>
          {#if formErrors.displayName}<div class="f-err">{formErrors.displayName}</div>{/if}
        {/if}

        <div class="f-grid">
          <label class="f-row"><span class="f-lbl">{zh ? "地区码（选填）" : "Region"}</span><input class="f-in f-mono" placeholder="US / US-CA" bind:value={form.region} /></label>
          <label class="f-row"><span class="f-lbl">{zh ? "状态" : "Status"}</span><select class="f-in" bind:value={formStatus}><option value="normal">{zh ? "正常" : "OK"}</option><option value="expiring">{zh ? "将过期" : "Expiring"}</option><option value="appealing">{zh ? "申诉中" : "Appeal"}</option><option value="banned">{zh ? "封禁" : "Banned"}</option></select></label>
        </div>
        {#if formErrors.region}<div class="f-err">{formErrors.region}</div>{/if}

        <div class="f-sec">{zh ? "归属分组" : "Groups"}</div>
        <div class="chk-list">
          {#each groups as g (g.id)}
            <label class="chk"><input type="checkbox" checked={formGroupIds.includes(g.id)} onchange={(e) => { const on = e.currentTarget.checked; formGroupIds = on ? [...formGroupIds, g.id] : formGroupIds.filter((x) => x !== g.id); }} /><span>{g.name}</span></label>
          {/each}
          {#if groups.length === 0}<span class="muted">{zh ? "暂无分组" : "No groups"}</span>{/if}
        </div>

        <div class="f-row">
          <span class="f-lbl">{zh ? "标签" : "Tags"}</span>
          <TagPills bind:tags={formTags} suggestions={allVaultTags} />
        </div>

        {#if drawerType === "platform_account"}
          <div class="f-row">
            <span class="f-lbl">{zh ? "预设平台" : "Quick platform presets (or enter custom)"}</span>
            <div class="preset-cats">
              {#each PLATFORM_CATEGORIES as pc (pc.key)}
                <button type="button" class="pcat-b" class:on={presetCat === pc.key} onclick={() => { presetCat = pc.key; }}>{zh ? pc.zh : pc.en}</button>
              {/each}
            </div>
            <div class="preset-grid">
              {#each PLATFORM_PRESETS.filter((p) => p.category === presetCat) as p (p.id)}
                <button type="button" class="pitem-b" class:on={form.platformName === p.name} onclick={() => applyPlatformPreset(p)}>{p.name}</button>
              {/each}
            </div>
          </div>
          <label class="f-row"><span class="f-lbl">{zh ? "平台名" : "Platform"}</span><input class="f-in" placeholder="GitHub" bind:value={form.platformName} /></label>
          <label class="f-row"><span class="f-lbl">{zh ? "服务类型" : "Service"}</span><select class="f-in" bind:value={form.serviceType}><option value="cloud_servers">{zh ? "云与服务器" : "Cloud & Servers"}</option><option value="ai_compute">{zh ? "AI 与算力" : "AI & Compute"}</option><option value="finance_payments">{zh ? "金融与支付" : "Finance & Payments"}</option><option value="dev_ops">{zh ? "开发与运维" : "Dev & Ops"}</option><option value="subscriptions">{zh ? "订阅服务" : "Subscriptions"}</option><option value="network_proxies">{zh ? "网络与代理" : "Network & Proxies"}</option><option value="social_custom">{zh ? "社交与通用" : "Social & General"}</option></select></label>
          <label class="f-row"><span class="f-lbl">{zh ? "登录网址" : "URL"}</span><input class="f-in f-mono" placeholder="https://…" bind:value={form.loginUrl} /></label>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "认证方式" : "Auth"}</span><select class="f-in" bind:value={form.loginMethod}><option value="password">{zh ? "账密" : "Password"}</option><option value="google">Google</option><option value="github">GitHub</option><option value="passkey">Passkey</option></select></label>
            <label class="f-row"><span class="f-lbl">{zh ? "用户名 / 邮箱" : "Account"}</span><input class="f-in f-mono" placeholder="name@example.com" bind:value={form.handle} /></label>
          </div>
          <label class="f-row"><span class="f-lbl">{zh ? "密码（留空保留原值）" : "Password"}</span><input class="f-in f-mono" type="password" autocomplete="new-password" placeholder="·······" bind:value={form.password} /></label>
          <label class="f-row"><span class="f-lbl">{zh ? "2FA（留空保留）" : "2FA (blank keeps current)"}</span><input class="f-in f-mono" placeholder="JBSW…" bind:value={form.totp} /></label>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "关联邮箱" : "Email"}</span><select class="f-in" bind:value={form.primaryEmailId}><option value="">—</option>{#each entities.filter((e) => normalizeEntityType(e.entity_type) === "email") as em (em.id)}<option value={em.id}>{em.display_name}</option>{/each}</select></label>
            <label class="f-row"><span class="f-lbl">{zh ? "关联身份" : "Identity"}</span><select class="f-in" bind:value={form.regIdentityId}><option value="">—</option>{#each entities.filter((e) => normalizeEntityType(e.entity_type) === "identity") as im (im.id)}<option value={im.id}>{im.display_name}</option>{/each}</select></label>
          </div>
        {:else if drawerType === "cloud_account"}
          <label class="f-row"><span class="f-lbl">{zh ? "登录网址（必填）" : "Console URL"}</span><input class="f-in f-mono" placeholder="https://console…" bind:value={form.consoleUrl} /></label>
          {#if formErrors.consoleUrl}<div class="f-err">{formErrors.consoleUrl}</div>{/if}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">Account ID</span><input class="f-in f-mono" bind:value={form.accountId} /></label>
            <label class="f-row"><span class="f-lbl">Tenancy</span><input class="f-in f-mono" bind:value={form.tenancyId} /></label>
          </div>
          <label class="f-row"><span class="f-lbl">{zh ? "根凭据（留空保留）" : "Root secret"}</span><input class="f-in f-mono" type="password" autocomplete="new-password" placeholder="·······" bind:value={form.rootCred} /></label>
        {:else if drawerType === "card"}
          <label class="f-row">
            <span class="f-lbl">{zh ? "卡号" : "Card Number (4-digit format · 6-digit offline BIN)"}</span>
            <input
              class="f-in f-mono"
              inputmode="numeric"
              placeholder="4532 8810 2940 4821"
              value={form.pan}
              oninput={(e) => handlePanInput(e.currentTarget.value)}
            />
          </label>
          {#if binMatched}
            <div class="bin-chip f-mono">
              <VaultIcon name="check" size={12} />
              <span>BIN {binMatched.bin} · {binMatched.issuer} · {binMatched.brand.toUpperCase()} · {binMatched.country || "—"}</span>
            </div>
          {/if}
          {#if formErrors.pan}<div class="f-err">{formErrors.pan}</div>{/if}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "发卡行 / 卡名（可自动识别）" : "Issuer / Label"}</span><input class="f-in" placeholder={zh ? "输入前 6 位自动填充" : "Auto-filled via BIN"} bind:value={form.label} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "卡组织" : "Brand"}</span><select class="f-in" bind:value={form.brand}><option value="other">—</option><option value="visa">Visa</option><option value="mastercard">Mastercard</option><option value="amex">Amex</option><option value="unionpay">UnionPay</option><option value="jcb">JCB</option><option value="discover">Discover</option></select></label>
          </div>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "有效期 (MM/YY)" : "Expiry (MM/YY)"}</span><input class="f-in f-mono" placeholder="08/28" bind:value={form.expiry} /></label>
            <label class="f-row"><span class="f-lbl">CVV</span><input class="f-in f-mono" type="password" inputmode="numeric" placeholder="···" bind:value={form.cvv} /></label>
          </div>
          {#if formErrors.expiry}<div class="f-err">{formErrors.expiry}</div>{/if}
          {#if formErrors.cvv}<div class="f-err">{formErrors.cvv}</div>{/if}

          <div class="f-row">
            <div class="f-lbl-row">
              <span class="f-lbl">{zh ? "持卡人" : "Cardholder"}</span>
              {#if !isPreview}
                <button type="button" class="cp" onclick={() => { quickHolderOpen = !quickHolderOpen; }}>
                  <VaultIcon name="plus" size={11} /> {zh ? "快捷新建持卡人" : "New holder"}
                </button>
              {/if}
            </div>
            <select class="f-in" bind:value={form.holderId}>
              <option value="">—</option>
              {#each entities.filter((e) => normalizeEntityType(e.entity_type) === "identity") as im (im.id)}
                <option value={im.id}>{im.display_name}</option>
              {/each}
            </select>
            {#if quickHolderOpen}
              <div class="inline-subcard">
                <input class="f-in" placeholder={zh ? "持卡人显示名" : "Display name"} bind:value={quickHolderName} />
                <div class="f-grid">
                  <input class="f-in" placeholder={zh ? "名（选填）" : "First name"} bind:value={quickHolderFirst} />
                  <input class="f-in" placeholder={zh ? "姓（选填）" : "Last name"} bind:value={quickHolderLast} />
                </div>
                <div class="paste-row">
                  <button type="button" class="btn-gold" disabled={quickHolderSaving} onclick={() => void createQuickHolder()}>{zh ? "创建并选中" : "Create & Select"}</button>
                  <button type="button" class="cp" onclick={() => { quickHolderOpen = false; }}>{zh ? "取消" : "Cancel"}</button>
                </div>
              </div>
            {/if}
          </div>

          <div class="f-row">
            <div class="f-lbl-row">
              <span class="f-lbl">{zh ? "账单地址模式" : "Billing Address Mode"}</span>
              <div class="seg">
                <button type="button" class="seg-b" class:on={cardBillingMode === "card"} onclick={() => { cardBillingMode = "card"; }}>{zh ? "随卡账单地址" : "Card Billing"}</button>
                <button type="button" class="seg-b" class:on={cardBillingMode === "separate"} onclick={() => { cardBillingMode = "separate"; }}>{zh ? "独立地址簿" : "Separate"}</button>
              </div>
            </div>
            {#if cardBillingMode === "separate"}
              <select class="f-in" bind:value={form.billingId}>
                <option value="">— {zh ? "选择已有独立地址" : "Pick existing address"}</option>
                {#each entities.filter((e) => normalizeEntityType(e.entity_type) === "address") as ad (ad.id)}
                  <option value={ad.id}>{ad.display_name}</option>
                {/each}
              </select>
            {:else}
              <div class="inline-subcard">
                <input class="f-in" placeholder={zh ? "随卡街道地址（留空则沿用默认）" : "Street address (optional)"} bind:value={cardBillLine1} />
                <div class="f-grid">
                  <input class="f-in" placeholder={zh ? "城市" : "City"} bind:value={cardBillCity} />
                  <input class="f-in" placeholder={zh ? "州 / 省" : "State"} bind:value={cardBillState} />
                </div>
                <div class="f-grid">
                  <input class="f-in f-mono" placeholder={zh ? "邮编 (ZIP)" : "ZIP"} bind:value={cardBillPostal} />
                  <input class="f-in f-mono" placeholder={zh ? "国家码 (US)" : "Country (US)"} bind:value={cardBillCountry} />
                </div>
              </div>
            {/if}
          </div>
          <label class="f-row"><span class="f-lbl">{zh ? "币种" : "Currency"}</span><input class="f-in f-mono" placeholder="USD" bind:value={form.currency} /></label>
        {:else if drawerType === "email"}
          <label class="f-row"><span class="f-lbl">{zh ? "主邮箱地址（必填）" : "Primary Email (required)"}</span><input class="f-in f-mono" placeholder="name@example.com" bind:value={form.emailAddr} /></label>
          {#if formErrors.emailAddr}<div class="f-err">{formErrors.emailAddr}</div>{/if}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "辅助恢复邮箱" : "Recovery Email"}</span><input class="f-in f-mono" placeholder="backup@example.com" bind:value={form.recoveryEmail} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "恢复手机号" : "Recovery Phone"}</span><input class="f-in f-mono" placeholder="+1 …" bind:value={form.recoveryPhone} /></label>
          </div>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "登录方式" : "Login Method"}</span><select class="f-in" bind:value={form.emailMethod}><option value="password">{zh ? "密码" : "Password"}</option><option value="passkey">Passkey</option><option value="oauth_google">Google</option><option value="oauth_github">GitHub</option></select></label>
            <label class="f-row"><span class="f-lbl">{zh ? "归属身份" : "Owner Identity"}</span><select class="f-in" bind:value={form.ownerId}><option value="">—</option>{#each entities.filter((e) => normalizeEntityType(e.entity_type) === "identity") as im (im.id)}<option value={im.id}>{im.display_name}</option>{/each}</select></label>
          </div>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "账号创建日期" : "Created Date"}</span><input class="f-in f-mono" placeholder="2024-06" bind:value={form.emailCreatedDate} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "常用登录地区 / 设备" : "Usual Region / Device"}</span><input class="f-in" placeholder={zh ? "如 US-CA · MacBook" : "e.g. US-CA · MacBook"} bind:value={form.emailDeviceNote} /></label>
          </div>
          <label class="f-row"><span class="f-lbl">{zh ? "2FA 密钥（留空保留）" : "2FA Secret (optional)"}</span><input class="f-in f-mono" placeholder="JBSW…" bind:value={form.emailTotp} /></label>
          <label class="f-row"><span class="f-lbl">{zh ? "备用恢复码（加密托管）" : "Backup Recovery Codes"}</span><textarea class="dr-area f-mono" rows={2} placeholder={zh ? "每行或空格分隔 8 位恢复码" : "Space or newline separated codes"} bind:value={form.emailBackupCodes}></textarea></label>
        {:else if drawerType === "identity"}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "名" : "First Name"}</span><input class="f-in" bind:value={form.firstName} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "姓" : "Last Name"}</span><input class="f-in" bind:value={form.lastName} /></label>
          </div>
          <label class="f-row"><span class="f-lbl">{zh ? "公司 / 组织" : "Org"}</span><input class="f-in" bind:value={form.companyName} /></label>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "出生日期" : "DOB"}</span><input class="f-in f-mono" placeholder="1990-01-01" bind:value={form.dob} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "证件尾号" : "Doc last4"}</span><input class="f-in f-mono" placeholder="1234" bind:value={form.docLast4} /></label>
          </div>
        {:else if drawerType === "address"}
          <label class="f-row"><span class="f-lbl">{zh ? "街道 1（必填）" : "Street 1 (required)"}</span><input class="f-in" placeholder={zh ? "街道地址" : "Street address"} bind:value={form.line1} /></label>
          {#if formErrors.line1}<div class="f-err">{formErrors.line1}</div>{/if}
          <label class="f-row"><span class="f-lbl">{zh ? "街道 2" : "Street 2"}</span><input class="f-in" bind:value={form.line2} /></label>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "城市" : "City"}</span><input class="f-in" bind:value={form.city} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "州省" : "State"}</span><input class="f-in" bind:value={form.adminArea} /></label>
          </div>
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "邮编（必填）" : "ZIP (required)"}</span><input class="f-in f-mono" bind:value={form.postal} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "国家（必填）" : "Country (required)"}</span><input class="f-in f-mono" placeholder="US" bind:value={form.country} /></label>
          </div>
          {#if formErrors.postal}<div class="f-err">{formErrors.postal}</div>{/if}
          {#if formErrors.country}<div class="f-err">{formErrors.country}</div>{/if}
        {:else if drawerType === "phone"}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "区号" : "Code"}</span><input class="f-in f-mono" placeholder="+86" bind:value={form.countryCode} /></label>
            <label class="f-row"><span class="f-lbl">{zh ? "号码（必填）" : "Number"}</span><input class="f-in f-mono" inputmode="numeric" bind:value={form.phoneNumber} /></label>
          </div>
          {#if formErrors.phoneNumber}<div class="f-err">{formErrors.phoneNumber}</div>{/if}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "运营商" : "Carrier"}</span><input class="f-in" bind:value={form.carrier} /></label>
            <label class="f-row"><span class="f-lbl">VoIP</span><select class="f-in" bind:value={form.lineType}><option value="unknown">—</option><option value="physical_sim">{zh ? "实体 SIM" : "Physical SIM"}</option><option value="esim">eSIM</option><option value="voip">VoIP</option></select></label>
          </div>
        {:else if drawerType === "proxy_node"}
          <label class="f-row"><span class="f-lbl">Host</span><input class="f-in f-mono" placeholder="host / ip" bind:value={form.proxyHost} /></label>
          {#if formErrors.proxyHost}<div class="f-err">{formErrors.proxyHost}</div>{/if}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">Port</span><input class="f-in f-mono" inputmode="numeric" placeholder="1080" bind:value={form.proxyPort} /></label>
            <label class="f-row"><span class="f-lbl">Proto</span><select class="f-in" bind:value={form.proxyProto}><option value="socks5">SOCKS5</option><option value="http">HTTP</option><option value="wireguard">WireGuard</option><option value="other">{zh ? "其他" : "Other"}</option></select></label>
          </div>
          {#if formErrors.proxyPort}<div class="f-err">{formErrors.proxyPort}</div>{/if}
          <label class="f-row"><span class="f-lbl">{zh ? "对应邮编" : "ZIP"}</span><input class="f-in f-mono" bind:value={form.proxyPostal} /></label>
          <label class="f-row"><span class="f-lbl">{zh ? "风险备注" : "Risk note"}</span><input class="f-in" bind:value={form.proxyNotes} /></label>
        {:else if drawerType === "ssh_key"}
          <div class="f-grid">
            <label class="f-row"><span class="f-lbl">{zh ? "算法" : "Algo"}</span><select class="f-in f-mono" bind:value={form.sshAlgo}><option value="ed25519">ed25519</option><option value="rsa4096">rsa4096</option><option value="rsa2048">rsa2048</option><option value="ecdsa_p256">ecdsa_p256</option></select></label>
            <label class="f-row"><span class="f-lbl">{zh ? "备注" : "Comment"}</span><input class="f-in" bind:value={form.sshComment} /></label>
          </div>
          <label class="f-row"><span class="f-lbl">{zh ? "公钥" : "Public"}</span><textarea class="dr-area f-mono" rows={3} placeholder="ssh-ed25519 AAAA…" bind:value={form.sshPub}></textarea></label>
          {#if formErrors.sshPub}<div class="f-err">{formErrors.sshPub}</div>{/if}
          <label class="f-row"><span class="f-lbl">{zh ? "指纹" : "Fingerprint"}</span><input class="f-in f-mono" placeholder="SHA256:…" bind:value={form.sshFp} /></label>
          {#if formErrors.sshFp}<div class="f-err">{formErrors.sshFp}</div>{/if}
          <label class="f-row"><span class="f-lbl">{zh ? "私钥（留空保留）" : "Private"}</span><input class="f-in f-mono" type="password" autocomplete="new-password" placeholder="·······" bind:value={form.sshPriv} /></label>
        {:else}
          <label class="f-row"><span class="f-lbl">{zh ? "容器名" : "Label"}</span><input class="f-in" bind:value={form.containerLabel} /></label>
          <label class="f-row"><span class="f-lbl">Hint</span><input class="f-in f-mono" bind:value={form.profileHint} /></label>
        {/if}

        <label class="f-row"><span class="f-lbl">{zh ? "备注（选填）" : "Notes"}</span><textarea class="dr-area" rows={2} bind:value={form.notes}></textarea></label>
      </div>
      <footer class="dr-foot">
        {#if drawerMode === "create"}
          <button class="btn-ghost" disabled={saving} onclick={() => { void saveDrawer(true); }}>{zh ? "保存并继续" : "Save+New"}</button>
          <button class="btn-gold" disabled={saving} onclick={() => { void saveDrawer(false); }}>{saving ? (zh ? "保存中…" : "Saving") : (zh ? "保存资产" : "Save")}</button>
        {:else}
          <button class="btn-gold" disabled={saving} onclick={() => { void saveDrawer(false); }}>{saving ? (zh ? "保存中…" : "Saving") : (zh ? "保存修改" : "Update")}</button>
        {/if}
      </footer>
    </div>
  {/if}

  {#if historyOpen}
    <button class="scrim scrim-b" aria-label={zh ? "关闭历史" : "Close"} onclick={() => closeDrawer(true)}></button>
    <div class="drawer drawer-b" role="dialog" aria-label={zh ? "历史版本" : "History"}>
      <header class="dr-head"><b>{zh ? "历史版本" : "History"}</b><button class="cp" onclick={() => closeDrawer(true)} aria-label={zh ? "关闭" : "Close"}><VaultIcon name="close" size={12} /></button></header>
      <div class="dr-body">
        {#if historyLoading}<div class="muted">{zh ? "加载中…" : "Loading"}</div>{:else if historyList.length === 0}<div class="muted">{zh ? "暂无历史" : "Empty"}</div>{:else}
          {#each historyList as h (h.id)}
            <div class="h-row"><span class="f-mono h-f">{h.field_path}</span><span class="h-v">{h.new_value_masked ?? ""}</span><button class="cp" onclick={() => { void doRollback(h.id); }}>{zh ? "回滚" : "Back"}</button></div>
          {/each}
        {/if}
      </div>
    </div>
  {/if}

  {#if workshopOpen}
    <button class="scrim scrim-b" aria-label={zh ? "关闭工坊" : "Close"} onclick={() => closeDrawer(true)}></button>
    <div class="drawer drawer-b" role="dialog" aria-label="SSH">
      <header class="dr-head"><b>SSH {zh ? "工坊" : "Workshop"}</b><button class="cp" onclick={() => closeDrawer(true)} aria-label={zh ? "关闭" : "Close"}><VaultIcon name="close" size={12} /></button></header>
      <div class="dr-body">
        <label class="f-row"><span class="f-lbl">{zh ? "显示名" : "Name"}</span><input class="f-in" bind:value={wsName} /></label>
        <div class="f-grid">
          <label class="f-row"><span class="f-lbl">{zh ? "算法" : "Algo"}</span><select class="f-in f-mono" bind:value={wsAlgo}><option value="ed25519">ed25519</option><option value="rsa4096">rsa4096</option><option value="rsa2048">rsa2048</option><option value="ecdsa_p256">ecdsa_p256</option></select></label>
          <label class="f-row"><span class="f-lbl">{zh ? "地区" : "Region"}</span><input class="f-in f-mono" bind:value={wsRegion} /></label>
        </div>
        <label class="f-row"><span class="f-lbl">Comment</span><input class="f-in" bind:value={wsComment} /></label>
        <label class="f-row"><span class="f-lbl">{zh ? "分组" : "Group"}</span><select class="f-in" bind:value={wsGroup}><option value="">—</option>{#each groups as g (g.id)}<option value={g.id}>{g.name}</option>{/each}</select></label>
        <div class="paste-row"><button class="btn-gold" disabled={wsBusy} onclick={() => { void genWorkshopKey(); }}>{wsBusy ? (zh ? "生成中…" : "…") : (zh ? "生成并建档" : "Generate")}</button></div>
        {#if wsResult}<div class="f-mono clip">{wsResult.public_key.slice(0, 64)}…</div><div class="f-mono">{wsResult.fingerprint}</div>{/if}
        <div class="f-sec">{zh ? "离线签名测试" : "Sign test"}</div>
        <div class="paste-row"><input class="f-in f-mono" bind:value={signChallenge} aria-label="challenge" /><button class="cp" disabled={signing} onclick={() => { void testSign(); }}>{zh ? "签名" : "Sign"}</button>{#if signResult}<span class="f-mono">{signResult}</span>{/if}</div>
        <div class="f-sec">{zh ? "绑定云主机" : "Bind cloud"}</div>
        <div class="paste-row"><select class="f-in" bind:value={bindTargetId}><option value="">—</option>{#each entities.filter((e) => normalizeEntityType(e.entity_type) === "cloud_account") as c (c.id)}<option value={c.id}>{c.display_name}</option>{/each}</select><button class="cp" onclick={() => { if (wsResult?.entityId) void bindToCloud(wsResult.entityId); else if (selectedId) void bindToCloud(selectedId); }}>{zh ? "绑定" : "Bind"}</button></div>
      </div>
    </div>
  {/if}
</div>

<style>
  .va { display: flex; flex-direction: column; height: 100%; min-height: 0; background: var(--bg-0); color: var(--t-1); font-size: 0.925rem; }
  .va-subbar { height: 40px; min-height: 40px; max-height: 40px; display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 0 10px; border-bottom: 1px solid var(--l-1); background: var(--bg-1); overflow: visible; }
  .va-sub-left { display: flex; align-items: center; gap: 4px; min-width: 0; overflow: hidden; }
  .va-sub-right { display: flex; align-items: center; gap: 8px; flex-shrink: 0; }
  .va-search { height: 26px; width: 208px; padding: 0 8px; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-in); color: var(--t-1); font-size: 12px; outline: none; }
  .va-search:focus { border-color: var(--gold); }
  .cp.v-ico-btn { width: auto; min-width: 24px; padding: 0 6px; justify-content: center; }
  .cp.v-ico-btn.is-copied { min-width: 48px; border-color: var(--ok); color: var(--ok); }
  .cp-ttl { font-size: 10.5px; font-variant-numeric: tabular-nums; }
  .cp-tag { font-size: 10px; font-weight: 600; letter-spacing: 0.02em; }
  .btn-gold { height: 26px; padding: 0 10px; font-size: 12px; background: var(--gold); color: var(--gold-ink, #FAF7F1); font-weight: 600; border: 1px solid var(--gold); border-radius: 2px; white-space: nowrap; }
  .btn-ghost { height: 30px; padding: 0 10px; font-size: 12px; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-1); color: var(--t-1); }
  .cp { display: inline-flex; align-items: center; gap: 4px; min-height: 24px; padding: 0 7px; font-size: 12px; color: var(--t-2); border: 1px solid var(--l-1); border-radius: 2px; background: transparent; white-space: nowrap; }
  .cp:hover { border-color: var(--l-2); color: var(--t-1); }
  .cp.danger { color: var(--err); }
  .more-wrap { position: relative; }
  .more-btn { border-color: var(--l-2); }
  .more-menu { position: absolute; right: 0; top: calc(100% + 4px); z-index: 150; display: flex; flex-direction: column; min-width: 148px; background: var(--bg-2); border: 1px solid var(--l-g); border-radius: 2px; padding: 4px; box-shadow: 0 12px 32px rgba(0, 0, 0, 0.42); }
  .more-menu button { text-align: left; padding: 7px 8px; font-size: 12.5px; color: var(--t-1); border-radius: 2px; }
  .more-menu button:hover { background: var(--bg-in); }
  .va-matrix { border-bottom: 1px solid var(--l-1); background: var(--bg-1); padding: 8px 12px; display: flex; flex-direction: column; gap: 4px; }
  .m-title { font-size: 12.5px; font-weight: 600; }
  .m-head, .m-row { display: grid; grid-template-columns: 110px repeat(6, 64px); gap: 6px; align-items: center; font-size: 12px; }
  .m-cell { color: var(--t-2); }
  .va-cols { flex: 1; min-height: 0; display: grid; grid-template-columns: 204px 310px 1fr; }
  .v-col { min-height: 0; display: flex; flex-direction: column; border-right: 1px solid var(--l-1); background: var(--bg-0); }
  .v-col:last-child { border-right: none; }
  .v-col-head { height: 32px; min-height: 32px; display: flex; align-items: center; gap: 6px; padding: 0 10px; border-bottom: 1px solid var(--l-1); font-size: 12.5px; font-weight: 600; background: var(--bg-1); white-space: nowrap; overflow: hidden; }
  .v-count { font-size: 11.5px; color: var(--t-4); font-weight: 400; }
  .v-body { flex: 1; min-height: 0; overflow-y: auto; padding: 6px; display: flex; flex-direction: column; gap: 2px; }
  .g-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; min-height: 32px; padding: 0 8px; border: 1px solid transparent; border-radius: 2px; color: var(--t-2); font-size: 12.5px; text-align: left; }
  .g-row:hover { border-color: var(--l-1); }
  .g-row.on { color: var(--t-1); background: var(--bg-in); border-color: var(--l-2); box-shadow: inset 2px 0 0 var(--gold); }
  .g-name { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .g-cnt { font-size: 11.5px; color: var(--t-4); }
  .g-rec { margin-top: 6px; border-top: 1px solid var(--l-1); border-radius: 0; padding-top: 8px; }
  .v-row { display: grid; grid-template-columns: 22px minmax(0, 1fr) 14px 66px; align-items: center; gap: 8px; min-height: 38px; padding: 4px 8px; border: 1px solid transparent; border-radius: 2px; text-align: left; color: var(--t-1); background: transparent; width: 100%; }
  .v-row:hover { border-color: var(--l-1); }
  .v-row.on { background: var(--bg-in); border-color: var(--l-2); box-shadow: inset 2px 0 0 var(--gold); }
  .badge { width: 22px; height: 22px; min-width: 22px; display: inline-flex; align-items: center; justify-content: center; font-size: 12px; border: 1px solid var(--l-2); border-radius: 2px; color: var(--t-2); background: var(--bg-1); }
  .v-main { flex: 1; min-width: 0; display: flex; flex-direction: column; }
  .v-name { font-size: 0.96rem; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .v-sub { font-size: 0.885rem; color: var(--t-4); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .dot { width: 7px; height: 7px; min-width: 7px; min-height: 7px; border-radius: 50%; flex-shrink: 0; }
  .row-actions-reveal { opacity: 0; }
  .row-hover-host:hover .row-actions-reveal, .row-hover-host:focus-within .row-actions-reveal { opacity: 1; }
  .mini-copy { font-size: 11.5px; color: var(--t-3); border: 1px solid var(--l-2); border-radius: 2px; padding: 2px 5px; background: var(--bg-1); }
  .mini-copy:hover { color: var(--t-1); }
  .v-sync { align-self: flex-start; margin-left: 30px; }
  .v-table { display: flex; flex-direction: column; gap: 2px; }
  .v-trow { display: grid; grid-template-columns: 14px minmax(0, 1fr) auto 66px; align-items: center; gap: 8px; min-height: 32px; padding: 0 8px; border: 1px solid transparent; border-radius: 2px; text-align: left; width: 100%; }
  .v-trow.on { background: var(--bg-in); border-color: var(--l-2); box-shadow: inset 2px 0 0 var(--gold); }
  .v-tname { font-size: 12px; flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .v-tsub { font-size: 11.5px; color: var(--t-4); }
  .v-empty { padding: 18px 10px; color: var(--t-4); font-size: 12.5px; }
  .v-detail-head { gap: 6px; }
  .d-title { font-size: 0.96rem; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 260px; }
  .tag { font-size: 11.5px; border: 1px solid var(--l-2); border-radius: 2px; padding: 1px 5px; color: var(--t-3); background: var(--bg-in); white-space: nowrap; }
  .tag-w { color: var(--warn); border-color: var(--warn); }
  .d-ops { margin-left: auto; display: inline-flex; gap: 2px; }
  .v-detail { gap: 0; padding: 0 0 20px 0; }
  .sh-row { display: grid; grid-template-columns: 112px 1fr; gap: 8px; align-items: center; min-height: 32px; padding: 0 12px; border-bottom: 1px solid var(--l-1); }
  .sh-k { font-size: 0.885rem; color: var(--t-3); }
  .sh-cell { display: flex; align-items: center; gap: 6px; min-width: 0; font-size: 0.925rem; flex-wrap: wrap; padding: 4px 0; }
  .sh-cell b { font-weight: 600; }
  .f-mono { font-family: var(--font-mono); font-size: 0.885rem; }
  .clip { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 300px; }
  .link { color: var(--gold); font-size: 0.925rem; text-decoration: underline; text-underline-offset: 2px; }
  .t-left { color: var(--t-4); font-size: 0.885rem; }
  .t-empty { color: var(--t-4); font-size: 12px; }
  .sh-input { height: 24px; min-width: 90px; flex: 1; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-in); color: var(--t-1); font-size: 12px; padding: 0 6px; }
  .edit-row { background: var(--bg-1); }
  .scrim { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.55); z-index: 160; border: none; padding: 0; }
  .scrim-b { z-index: 158; }
  .drawer { position: fixed; top: 0; right: 0; bottom: 0; width: 460px; max-width: 94vw; z-index: 161; display: flex; flex-direction: column; background: var(--bg-1); border-left: 1px solid var(--l-2); animation: dr-in 200ms cubic-bezier(0.22, 1, 0.36, 1); }
  .drawer-b { z-index: 159; }
  @keyframes dr-in { from { transform: translateX(24px); opacity: 0.6; } to { transform: translateX(0); opacity: 1; } }
  .dr-head { height: 40px; min-height: 40px; display: flex; align-items: center; gap: 8px; padding: 0 12px; border-bottom: 1px solid var(--l-1); font-size: 13px; }
  .dr-x { margin-left: auto; }
  .dr-body { flex: 1; min-height: 0; overflow-y: auto; padding: 12px; display: flex; flex-direction: column; gap: 10px; }
  .dr-foot { display: flex; justify-content: flex-end; gap: 8px; padding: 10px 12px; border-top: 1px solid var(--l-1); background: var(--bg-0); position: sticky; bottom: 0; }
  .paste { border: 1px solid var(--l-1); border-radius: 2px; padding: 8px; }
  .paste summary { font-size: 12.5px; color: var(--t-2); cursor: pointer; }
  .dr-area { width: 100%; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-in); color: var(--t-1); font-size: 12px; padding: 6px; box-sizing: border-box; }
  .paste-row { display: flex; align-items: center; gap: 8px; margin-top: 6px; flex-wrap: wrap; }
  .paste-hint { font-size: 11.5px; color: var(--t-3); }
  .f-row { display: flex; flex-direction: column; gap: 5px; }
  .f-lbl { font-size: 12px; color: var(--t-3); }
  .f-in { height: 32px; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-in); color: var(--t-1); font-size: 12.5px; padding: 0 8px; width: 100%; box-sizing: border-box; }
  select.f-in { height: 32px; }
  textarea.dr-area { height: auto; min-height: 32px; }
  .f-in:focus { border-color: var(--gold); outline: none; }
  .f-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  .f-sec { font-size: 12.5px; font-weight: 600; border-top: 1px solid var(--l-1); padding-top: 8px; margin-top: 2px; }
  .f-err { font-size: 11.5px; color: var(--err); }
  .chk-list { display: flex; flex-wrap: wrap; gap: 6px; }
  .chk { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; border: 1px solid var(--l-1); border-radius: 2px; padding: 4px 7px; color: var(--t-2); }
  .muted { color: var(--t-4); font-size: 12px; }
  .h-row { display: flex; align-items: center; gap: 8px; min-height: 32px; border-bottom: 1px solid var(--l-1); font-size: 12px; }
  .h-f { color: var(--t-3); }
  .h-v { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--t-2); }
  .ico-mini { margin-left: auto; display: inline-flex; align-items: center; justify-content: center; width: 22px; height: 22px; border: 1px solid transparent; border-radius: 2px; background: transparent; color: var(--t-3); cursor: pointer; }
  .ico-mini:hover { color: var(--gold); border-color: var(--l-g); background: var(--hov); }
  .g-create { display: flex; align-items: center; gap: 4px; padding: 4px 2px 6px; }
  .g-in { flex: 1; min-width: 0; height: 26px; padding: 0 6px; font-size: 0.84rem; border: 1px solid var(--gold); border-radius: 2px; background: var(--bg-in); color: var(--t-1); outline: none; }
  .g-row-wrap { display: flex; flex-direction: column; }
  .g-row-wrap.dragging { opacity: 0.45; }
  .g-lhs { display: inline-flex; align-items: center; gap: 6px; min-width: 0; overflow: hidden; }
  .g-rhs { display: inline-flex; align-items: center; gap: 5px; flex-shrink: 0; }
  .g-grip { color: var(--t-4); cursor: grab; display: inline-flex; }
  .g-edit { color: var(--t-3); cursor: pointer; display: inline-flex; padding: 2px; }
  .g-edit:hover { color: var(--gold); }

  .v-dot-col { display: flex; align-items: center; justify-content: center; width: 14px; }
  .v-act-col { display: flex; align-items: center; justify-content: flex-end; width: 66px; overflow: hidden; }
  .v-tag { display: inline-flex; padding: 0 4px; margin-left: 4px; border: 1px solid var(--l-g); border-radius: 2px; color: var(--gold); font-size: 0.72rem; line-height: 1.4; }

  .v-board { display: flex; flex-direction: column; gap: 10px; padding: 2px; }
  .v-bgroup { border: 1px solid var(--l-1); border-radius: 2px; background: var(--bg-1); padding: 6px; display: flex; flex-direction: column; gap: 3px; }
  .v-bhead { display: flex; align-items: center; gap: 6px; font-size: 0.82rem; font-weight: 600; color: var(--gold); padding: 2px 4px 4px; border-bottom: 1px solid var(--l-1); }
  .v-brow { display: flex; align-items: center; gap: 7px; padding: 4px 6px; border: 1px solid transparent; border-radius: 2px; background: transparent; color: var(--t-1); text-align: left; font-size: 0.85rem; cursor: pointer; }
  .v-brow:hover { border-color: var(--l-1); background: var(--hov); }
  .v-brow.on { border-color: var(--l-2); background: var(--bg-in); box-shadow: inset 2px 0 0 var(--gold); }
  .v-bname { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .v-breg { font-size: 0.78rem; color: var(--t-4); }

  .d-meta-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; padding: 7px 12px; border-bottom: 1px solid var(--l-1); background: var(--bg-1); }
  .secret-val { display: inline-flex; align-items: center; gap: 5px; padding: 1px 6px; border-radius: 2px; border: 1px solid transparent; transition: border-color 0.14s, color 0.14s, background-color 0.14s; }
  .secret-val.decoding { color: var(--gold); border-color: var(--l-g); background: var(--act); letter-spacing: 0.08em; }
  .secret-val.revealed { color: var(--t-1); border-color: var(--l-2); background: var(--bg-in); }

  .f-lbl-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .bin-chip { display: inline-flex; align-items: center; gap: 6px; padding: 4px 8px; border: 1px solid var(--l-g); border-radius: 2px; background: var(--act); color: var(--gold); font-size: 0.8rem; }
  .inline-subcard { display: flex; flex-direction: column; gap: 7px; padding: 8px; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-0); }
  .preset-cats { display: flex; flex-wrap: wrap; gap: 4px; }
  .pcat-b { padding: 2px 7px; border: 1px solid var(--l-1); border-radius: 2px; background: var(--bg-0); color: var(--t-3); font-size: 0.78rem; cursor: pointer; }
  .pcat-b.on { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .preset-grid { display: flex; flex-wrap: wrap; gap: 4px; }
  .pitem-b { padding: 3px 8px; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-2); color: var(--t-2); font-size: 0.8rem; cursor: pointer; }
  .pitem-b:hover, .pitem-b.on { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .vault-card-stage {
    width: 100%;
    max-width: 312px;
    margin: 4px 0 14px;
  }
</style>
