<!-- Anchor Vault v4.4 注册台：真实装配 + 零抖动速拷闭环 -->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { invoke } from "@tauri-apps/api/core";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listEntities,
    listGroups,
    getEntity,
    saveRegistrationDraft,
    commitRegistration,
    upsertEntity,
    upsertEdge,
    sealSecret,
    refreshOverview,
    refreshGraphProjection,
    privateCopy,
    revealSecret,
    getActiveMailOtp,
    listRegistrationDrafts,
    clearConsoleInjection,
  } from "../stores/vaultStore.svelte";
  import { navigationStore, openTarget, registerEscHandler, requestVaultCreate } from "../stores/navigationStore.svelte";
  import type { Checklist, EntityDetail, EntitySummary, MailOtpBannerDto, RegistrationDraft } from "../types";
  import AnchoredPopover from "./shared/AnchoredPopover.svelte";
  import { createTimerBag } from "../motion/detent";
  import { clipboardLease, claimClipboardLease } from "../stores/clipboardLease.svelte";
  import { matchPreset, suggestedArchiveName } from "../register/presets";
  import {
    PLATFORM_CATEGORIES as TAXONOMY_CATS,
    PLATFORM_PRESETS as TAXONOMY_PRESETS,
    type PlatformCategoryKey,
  } from "../vault/platformPresets";
  import { generateHabitPassword, generatePhrasePassword, generateRandomPassword, digitsOnly } from "../register/password";
  import { tempSlotError } from "../register/validate";
  import { normalizeEntityType } from "../i18n";
  import VaultIcon from "./VaultIcon.svelte";

  type SlotKind = "email" | "phone" | "proxy" | "id" | "card" | "addr";
  type AuthMode = "password" | "google" | "github" | "passkey";
  type PwdMode = "habit" | "phrase" | "random";
  type FormPreset = "basic" | "full";
  type SourceTag = "manual" | "rule" | "assistant";

  const SLOT_KINDS: SlotKind[] = ["email", "phone", "proxy", "id", "card", "addr"];
  const SLOT_ASSET: Record<SlotKind, string> = {
    email: "email",
    phone: "phone",
    proxy: "ip_container",
    id: "identity",
    card: "card",
    addr: "billing_address",
  };

  const zh = $derived(appState.lang !== "en");
  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const entities = $derived<EntitySummary[]>(vaultStore.entities ?? []);
  const groups = $derived(vaultStore.groups ?? []);

  let platform = $state("GitHub");
  let platformTouchedLogin = $state(false);
  let platformTouchedName = $state(false);
  let groupId = $state("");
  let archiveName = $state(suggestedArchiveName("GitHub", appState.lang));
  let archiveNameTouched = $state(false);
  let loginUrl = $state("https://github.com/login");
  let handle = $state("");
  let authMode = $state<AuthMode>("password");
  let oauthAccountId = $state("");
  let pwdMode = $state<PwdMode>("habit");
  let password = $state(generateHabitPassword("GitHub"));
  let showPwd = $state(false);
  let dragSlot = $state<{ kind: SlotKind; id: string; name: string } | null>(null);
  let dropOver = $state(false);
  let showClone = $state(false);
  let cloneQuery = $state("");
  let cloning = $state(false);
  let showExtraFields = $state(false);
  let autoPrefilled = $state(false);
  let selectedPlatCat = $state<PlatformCategoryKey>("social");
  const catPresets = $derived(TAXONOMY_PRESETS.filter((p) => p.category === selectedPlatCat));

  function applyCategoryProfile(catKey: PlatformCategoryKey, presetName?: string): void {
    selectedPlatCat = catKey;
    const cat = TAXONOMY_CATS.find((c) => c.key === catKey);
    if (!cat) return;
    const rec = new Set(cat.recommendedSlots);
    for (const k of SLOT_KINDS) {
      checked[k] = rec.has(k);
    }
    const targetPreset = presetName
      ? TAXONOMY_PRESETS.find((p) => p.name === presetName)
      : TAXONOMY_PRESETS.find((p) => p.category === catKey);
    if (targetPreset) {
      platform = targetPreset.name;
      loginUrl = targetPreset.url;
      platformTouchedLogin = false;
      if (!archiveNameTouched) archiveName = suggestedArchiveName(targetPreset.name, appState.lang);
      password = pwdMode === "phrase" ? generatePhrasePassword() : pwdMode === "random" ? generateRandomPassword(16) : generateHabitPassword(targetPreset.name);
    }
    applyRule();
    showToast(
      zh
        ? `已按「${cat.zh}」档案模板生成注册配置${targetPreset ? ` · ${targetPreset.name}` : ""}`
        : `Generated "${cat.en}" registration profile${targetPreset ? ` · ${targetPreset.name}` : ""}`,
    );
  }

  let slots = $state<Record<SlotKind, string>>({ email: "", phone: "", proxy: "", id: "", card: "", addr: "" });
  let checked = $state<Record<SlotKind, boolean>>({ email: true, phone: true, proxy: true, id: true, card: true, addr: true });
  let formPreset = $state<FormPreset>("full");
  let source = $state<SourceTag>("manual");
  let tempOn = $state<Record<SlotKind, boolean>>({ email: false, phone: false, proxy: false, id: false, card: false, addr: false });
  let billMode = $state<"card" | "separate">("card");

  let tempEmail = $state("");
  let tempPhoneCc = $state("+86");
  let tempPhoneNum = $state("");
  let tempProxyLabel = $state("");
  let tempProxyEnd = $state("");
  let tempFirst = $state("");
  let tempLast = $state("");
  let tempCardLabel = $state("");
  let tempCardNum = $state("");
  let tempCardExp = $state("");
  let tempAddrLine1 = $state("");
  let tempAddrCity = $state("");
  let tempAddrZip = $state("");

  let openPop = $state<SlotKind | null>(null);
  let popQuery = $state("");
  let showDrafts = $state(false);
  let drafts = $state<RegistrationDraft[]>([]);
  let ruleMissing = $state<SlotKind[]>([]);
  let commitError = $state<string[] | null>(null);
  let committedId = $state<string | null>(null);
  let committing = $state(false);
  let showConfirm = $state(false);
  let confirmCount = $state(0);
  let confirmTimer: ReturnType<typeof setInterval> | null = null;

  let receiptTotp = $state("");
  let receiptAccount = $state("");
  let receiptNotes = $state("");

  let otp = $state<MailOtpBannerDto | null>(null);
  let otpTimer: ReturnType<typeof setInterval> | null = null;
  let otpNowMs = $state(Date.now());
  let otpTickTimer: ReturnType<typeof setInterval> | null = null;
  const regTimers = createTimerBag();

  // R5.2 · 邮箱中枢「漏录转草案」跨页预填脉冲（inset 2px，0px 布局抖动）
  let prefillPlatform = $state(false);
  let prefillEmail = $state(false);
  let prefillClearTimer: ReturnType<typeof setTimeout> | null = null;

  // R5.2 · 联 N 缩影浮卡与跨组/封禁高危底座长按豁免确认
  let openLinkSlot = $state<SlotKind | null>(null);
  let waivePopoverOpen = $state(false);
  let riskWaived = $state(false);
  let waiveCharging = $state(false);
  let waiveHoldTimer: ReturnType<typeof setTimeout> | null = null;

  let hydrated = $state<Record<string, EntityDetail>>({});
  let lastHandoffSeq = $state(0);
  let lastPasteSeq = $state(0);
  let lastInjectSeq = $state(0);
  let seqCounter = $state(0);

  const emails = $derived(entities.filter((e) => e.entity_type === "email"));
  const phones = $derived(entities.filter((e) => e.entity_type === "phone"));
  const proxies = $derived(entities.filter((e) => e.entity_type === "proxy_node"));
  const existingAccounts = $derived(
    entities.filter((e) => {
      const nt = normalizeEntityType(e.entity_type);
      return nt === "platform_account" || nt === "cloud_account";
    }),
  );
  const filteredCloneAccounts = $derived.by(() => {
    const q = cloneQuery.trim().toLowerCase();
    if (!q) return existingAccounts.slice(0, 20);
    return existingAccounts.filter((a) => a.display_name.toLowerCase().includes(q)).slice(0, 20);
  });

  // 进入注册台且库内有可用底座时，自动预选最干净的隔离组合（不覆盖用户手动选择）
  $effect(() => {
    if (autoPrefilled) return;
    if (entities.length === 0) return;
    const anySelected = SLOT_KINDS.some((k) => Boolean(slots[k]));
    if (!anySelected) {
      untrack(() => {
        autoPrefilled = true;
        applyRule();
      });
    } else {
      autoPrefilled = true;
    }
  });

  function startDragAsset(e: DragEvent, kind: SlotKind, item: EntitySummary): void {
    dragSlot = { kind, id: item.id, name: item.display_name };
    try {
      e.dataTransfer?.setData("application/x-anchor-slot", JSON.stringify({ kind, id: item.id }));
      if (e.dataTransfer) e.dataTransfer.effectAllowed = "copy";
    } catch { /* ignore */ }
  }

  function handleRightDragOver(e: DragEvent): void {
    e.preventDefault();
    if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
    dropOver = true;
  }

  function handleRightDrop(e: DragEvent): void {
    e.preventDefault();
    dropOver = false;
    let payload: { kind: SlotKind; id: string } | null = dragSlot ? { kind: dragSlot.kind, id: dragSlot.id } : null;
    if (!payload) {
      try {
        const raw = e.dataTransfer?.getData("application/x-anchor-slot");
        if (raw) payload = JSON.parse(raw);
      } catch { /* ignore */ }
    }
    dragSlot = null;
    if (!payload) return;
    checked[payload.kind] = true;
    tempOn[payload.kind] = false;
    pickSlot(payload.kind, payload.id);
    showToast(zh ? `已拖入装配 · ${slotLabel(payload.kind)}` : `Assembled · ${slotLabel(payload.kind)}`);
  }

  async function cloneFromAccount(acctId: string): Promise<void> {
    if (cloning) return;
    cloning = true;
    try {
      const det = await getEntity(acctId);
      if (!det) return;
      const ent = det.entity;
      const attrs = ent.attributes as unknown as Record<string, unknown>;
      if (ent.group_ids && ent.group_ids.length > 0) {
        groupId = ent.group_ids[0];
      }
      const nextSlots: Record<SlotKind, string> = { email: "", phone: "", proxy: "", id: "", card: "", addr: "" };
      if (typeof attrs["primary_email_id"] === "string") nextSlots.email = attrs["primary_email_id"];
      if (typeof attrs["registration_identity_id"] === "string") nextSlots.id = attrs["registration_identity_id"];
      for (const ed of det.edges ?? []) {
        const peerId = ed.from_entity_id === ent.id ? ed.to_entity_id : ed.from_entity_id;
        const peer = entities.find((x) => x.id === peerId);
        if (!peer) continue;
        const nt = normalizeEntityType(peer.entity_type);
        if (nt === "email" && !nextSlots.email) nextSlots.email = peer.id;
        else if (nt === "phone" && !nextSlots.phone) nextSlots.phone = peer.id;
        else if (nt === "proxy_node" && !nextSlots.proxy) nextSlots.proxy = peer.id;
        else if (nt === "identity" && !nextSlots.id) nextSlots.id = peer.id;
        else if (nt === "card" && !nextSlots.card) nextSlots.card = peer.id;
        else if (nt === "address" && !nextSlots.addr) nextSlots.addr = peer.id;
      }
      let clonedCount = 0;
      for (const k of SLOT_KINDS) {
        if (nextSlots[k]) {
          checked[k] = true;
          tempOn[k] = false;
          pickSlot(k, nextSlots[k]);
          clonedCount++;
        }
      }
      password = pwdMode === "phrase" ? generatePhrasePassword() : pwdMode === "random" ? generateRandomPassword(16) : generateHabitPassword(platform);
      showClone = false;
      cloneQuery = "";
      showToast(
        zh
          ? `已复刻「${ent.display_name}」的 ${clonedCount} 项底座，请调整目标平台与密码`
          : `Cloned ${clonedCount} base assets from "${ent.display_name}"`,
      );
    } catch {
      showToast(zh ? "复刻档案失败" : "Failed to clone account");
    } finally {
      cloning = false;
    }
  }

  function confirmItems(): Array<{ kind: SlotKind; label: string; value: string; isTemp: boolean }> {
    const out: Array<{ kind: SlotKind; label: string; value: string; isTemp: boolean }> = [];
    for (const k of SLOT_KINDS) {
      if (!checked[k]) continue;
      let val = "";
      if (tempOn[k]) {
        if (k === "email") val = tempEmail.trim();
        else if (k === "phone") val = `${tempPhoneCc} ${tempPhoneNum}`.trim();
        else if (k === "proxy") val = tempProxyLabel.trim() || tempProxyEnd.trim();
        else if (k === "id") val = `${tempFirst} ${tempLast}`.trim();
        else if (k === "card") val = tempCardLabel.trim() || (tempCardNum ? `•••• ${digitsOnly(tempCardNum).slice(-4)}` : "");
        else val = [tempAddrLine1, tempAddrCity, tempAddrZip].filter(Boolean).join(", ");
      } else {
        val = slots[k] ? displayOf(slots[k]) : "";
      }
      if (val) out.push({ kind: k, label: slotLabel(k), value: val, isTemp: tempOn[k] });
    }
    return out;
  }
  const identities = $derived(entities.filter((e) => e.entity_type === "identity"));
  const cards = $derived(entities.filter((e) => e.entity_type === "card"));
  const addresses = $derived(entities.filter((e) => e.entity_type === "address"));
  const oauthPool = $derived(entities.filter((e) => e.entity_type === "email" || e.entity_type === "platform_account"));

  function slotLabel(kind: SlotKind): string {
    if (kind === "email") return zh ? "注册邮箱" : "Email";
    if (kind === "phone") return zh ? "验证手机" : "Phone";
    if (kind === "proxy") return zh ? "注册 IP" : "Registration IP";
    if (kind === "id") return zh ? "主体身份" : "Identity";
    if (kind === "card") return zh ? "支付银行卡" : "Card";
    return zh ? "账单地址" : "Billing addr";
  }

  function displayOf(id: string): string {
    if (!id) return "—";
    const hit = entities.find((e) => e.id === id);
    if (hit && hit.display_name) return hit.display_name;
    return "—";
  }

  function riskOf(id: string): { score: number; banned: boolean } {
    if (!id) return { score: 0, banned: false };
    const hit = entities.find((e) => e.id === id);
    if (!hit) return { score: 0, banned: false };
    const banned = hit.status === "banned" || hit.status === "risk_hold";
    return { score: hit.risk_weight_max ?? 0, banned };
  }

  function riskBadge(id: string): { text: string; cls: string } | null {
    const r = riskOf(id);
    if (r.banned || r.score >= 3) return { text: `${zh ? "风险" : "Risk"} ${r.score}`, cls: "risk-err" };
    if (r.score >= 1) return { text: `${zh ? "风险" : "Risk"} ${r.score}`, cls: "risk-warn" };
    return null;
  }

  interface LinkedAccountPreview {
    id: string;
    name: string;
    status: string;
  }

  function linkedAccountsFor(entityId: string): LinkedAccountPreview[] {
    if (!entityId) return [];
    const edges = vaultStore.graphProjection?.edges ?? [];
    const entMap = new Map((vaultStore.entities ?? []).map((e) => [e.id, e]));
    const seen = new Set<string>();
    const out: LinkedAccountPreview[] = [];
    for (const edge of edges) {
      const otherId = edge.source === entityId ? edge.target : edge.target === entityId ? edge.source : "";
      if (!otherId || seen.has(otherId)) continue;
      const other = entMap.get(otherId);
      if (!other) continue;
      if (other.entity_type === "platform_account" || other.entity_type === "cloud_account") {
        seen.add(otherId);
        out.push({ id: other.id, name: other.display_name, status: other.status });
      }
    }
    return out;
  }

  interface BlockingRiskItem {
    kind: SlotKind;
    id: string;
    name: string;
    reason: "banned" | "cross_group";
  }

  const blockingRisks = $derived.by<BlockingRiskItem[]>(() => {
    const out: BlockingRiskItem[] = [];
    const kinds: SlotKind[] = ["email", "phone", "proxy", "id", "card", "addr"];
    const entMap = new Map((vaultStore.entities ?? []).map((e) => [e.id, e]));
    for (const kind of kinds) {
      if (!checked[kind] || tempOn[kind]) continue;
      const id = slots[kind];
      if (!id) continue;
      const ent = entMap.get(id);
      if (!ent) continue;
      if (ent.status === "banned") {
        out.push({ kind, id, name: ent.display_name, reason: "banned" });
        continue;
      }
      if (groupId && ent.group_ids && ent.group_ids.length > 0 && !ent.group_ids.includes(groupId)) {
        out.push({ kind, id, name: ent.display_name, reason: "cross_group" });
      }
    }
    return out;
  });

  const riskSignature = $derived(blockingRisks.map((r) => `${r.kind}:${r.id}:${r.reason}`).join("|"));
  let lastRiskSig = "";
  $effect(() => {
    const sig = riskSignature;
    if (sig !== lastRiskSig) {
      lastRiskSig = sig;
      riskWaived = false;
      waivePopoverOpen = false;
      cancelWaiveHold();
    }
  });

  function startWaiveHold(): void {
    cancelWaiveHold();
    waiveCharging = true;
    waiveHoldTimer = regTimers.setTimeout(() => {
      waiveCharging = false;
      riskWaived = true;
      waivePopoverOpen = false;
      showToast(zh ? "已记录高危底座豁免确认" : "High-risk base waiver confirmed");
    }, 520);
  }

  function cancelWaiveHold(): void {
    regTimers.clearTimeout(waiveHoldTimer);
    waiveHoldTimer = null;
    waiveCharging = false;
  }

  function triggerPrefillPulse(hitPlatform: boolean, hitEmail: boolean): void {
    regTimers.clearTimeout(prefillClearTimer);
    prefillPlatform = hitPlatform;
    prefillEmail = hitEmail;
    prefillClearTimer = regTimers.setTimeout(() => {
      prefillPlatform = false;
      prefillEmail = false;
    }, 1800);
  }

  function slotList(kind: SlotKind): EntitySummary[] {
    if (kind === "email") return emails;
    if (kind === "phone") return phones;
    if (kind === "proxy") return proxies;
    if (kind === "id") return identities;
    if (kind === "card") return cards;
    return addresses;
  }

  function filteredSlotList(kind: SlotKind): EntitySummary[] {
    const q = popQuery.trim().toLowerCase();
    const list = slotList(kind);
    if (!q) return list;
    return list.filter((e) => (e.display_name ?? "").toLowerCase().includes(q) || e.id.toLowerCase().includes(q));
  }

  function maskedText(v: string): string {
    if (!v) return "—";
    return appState.mask ? "••••••••••••" : v;
  }

  function maskPhone(v: string): string {
    if (!v || v === "—") return "—";
    if (appState.mask) return "••••••••";
    const m = v.match(/^(\+?\d{1,3}[\s-]?\d{2,3}).*?(\d{4})$/);
    if (m) return `${m[1]}•••${m[2]}`;
    return v.length > 6 ? `${v.slice(0, 3)}•••${v.slice(-4)}` : v;
  }

  function maskExpiry(v: string): string {
    if (!v || v === "—") return "—";
    return revealedCvv && !appState.mask ? v : "••/••";
  }

  function tempPayload(kind: SlotKind): string {
    if (kind === "email") return tempEmail.trim();
    if (kind === "phone") return `${tempPhoneCc.trim()} ${tempPhoneNum.trim()}`.trim();
    if (kind === "proxy") return tempProxyEnd.trim() || tempProxyLabel.trim();
    if (kind === "id") return `${tempFirst.trim()} ${tempLast.trim()}`.trim();
    if (kind === "card") return tempCardNum.trim();
    return `${tempAddrLine1.trim()} ${tempAddrCity.trim()} ${tempAddrZip.trim()}`.trim();
  }

  function tempError(kind: SlotKind): string | null {
    if (!checked[kind] || !tempOn[kind]) return null;
    const payload = tempPayload(kind);
    if (!payload) return zh ? "请填写临时资产内容" : "Enter temp asset value";
    if (kind === "phone") {
      const d = digitsOnly(`${tempPhoneCc}${tempPhoneNum}`);
      if (d.length < 4 || d.length > 20) return zh ? "手机号格式无效（需 4–20 位数字）" : "Invalid phone (4-20 digits)";
      return null;
    }
    if (kind === "id") {
      if (!tempFirst.trim() && !tempLast.trim()) return zh ? "请填写英文名（First / Last 至少一项）" : "Enter First or Last name";
      return null;
    }
    if (kind === "card") {
      const d = digitsOnly(tempCardNum);
      if (d.length < 13 || d.length > 19) return zh ? "银行卡号需为 13–19 位数字" : "Card number must be 13-19 digits";
      if (tempCardExp.trim()) {
        const m = tempCardExp.trim().match(/^(0[1-9]|1[0-2])\/(\d{2}|\d{4})$/);
        if (!m) return zh ? "有效期格式无效（例：08/28）" : "Invalid expiry (e.g. 08/28)";
      }
      return null;
    }
    if (kind === "addr") {
      if (!tempAddrLine1.trim() || !tempAddrCity.trim() || !tempAddrZip.trim())
        return zh ? "街道 / 城市 / 邮编均需填写" : "Line1, city and ZIP are required";
      return null;
    }
    if (kind === "proxy") {
      if (tempProxyEnd.trim()) return tempSlotError(kind, tempProxyEnd.trim(), appState.lang);
      return null;
    }
    return tempSlotError(kind, payload, appState.lang);
  }

  const hasTempError = $derived(SLOT_KINDS.some((k) => tempError(k) !== null));

  function detailOf(id: string): EntityDetail | undefined {
    if (!id) return undefined;
    return hydrated[id];
  }

  function phoneDigits(): string {
    if (!checked.phone) return "";
    if (tempOn.phone) return digitsOnly(`${tempPhoneCc}${tempPhoneNum}`);
    const d = detailOf(slots.phone);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    const raw = String(attrs?.number_digits ?? attrs?.number_formatted ?? "");
    if (raw) return digitsOnly(raw);
    return digitsOnly(displayOf(slots.phone));
  }

  function identityFirst(): string {
    if (!checked.id) return "";
    if (tempOn.id) return tempFirst.trim();
    const d = detailOf(slots.id);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    return String(attrs?.first_name ?? "");
  }

  function identityLast(): string {
    if (!checked.id) return "";
    if (tempOn.id) return tempLast.trim();
    const d = detailOf(slots.id);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    return String(attrs?.last_name ?? "");
  }

  function identityDob(): string {
    if (!checked.id) return "";
    const d = detailOf(slots.id);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    return String(attrs?.date_of_birth ?? "");
  }

  function cardLast4(): string {
    if (!checked.card) return "";
    if (tempOn.card) return digitsOnly(tempCardNum).slice(-4);
    const d = detailOf(slots.card);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    const last4 = String(attrs?.last4 ?? "");
    if (last4) return last4;
    return digitsOnly(displayOf(slots.card)).slice(-4);
  }

  function cardExpiry(): string {
    if (!checked.card) return "";
    if (tempOn.card) return tempCardExp.trim();
    const d = detailOf(slots.card);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    const mm = attrs?.expiry_month as number | undefined;
    const yy = attrs?.expiry_year as number | undefined;
    if (typeof mm === "number" && typeof yy === "number") {
      const ys = String(yy).slice(-2);
      return `${String(mm).padStart(2, "0")}/${ys}`;
    }
    return "";
  }

  function addrField(key: "line1" | "city" | "postal_code"): string {
    if (!checked.addr) return "";
    if (tempOn.addr) {
      if (key === "line1") return tempAddrLine1.trim();
      if (key === "city") return tempAddrCity.trim();
      return tempAddrZip.trim();
    }
    const activeId = billMode === "card" && slots.card && !tempOn.card ? linkedBillAddr() : slots.addr;
    const d = activeId ? detailOf(activeId) : undefined;
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    return String(attrs?.[key] ?? "");
  }

  function linkedBillAddr(): string {
    const d = detailOf(slots.card);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    const v = String(attrs?.billing_address_id ?? "");
    return v || slots.addr;
  }

  function proxyLabel(): string {
    if (!checked.proxy) return "";
    if (tempOn.proxy) return (tempProxyLabel.trim() || tempProxyEnd.trim() || "—");
    return displayOf(slots.proxy);
  }

  function isLeaseActive(key: string): boolean {
    return clipboardLease.activeId === key && clipboardLease.remainingSec > 0;
  }

  async function copyPlain(text: string, label: string, leaseKey?: string): Promise<void> {
    const body = (text ?? "").trim();
    if (!body || body === "—") {
      showToast(zh ? `${label}为空` : `${label} is empty`);
      return;
    }
    try {
      if (hasTauriRuntime()) {
        await privateCopy({ text: body, kind: "copy", context: "registration" }, label);
      } else if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(body);
      }
      if (leaseKey) claimClipboardLease(leaseKey, 30_000);
      showToast(`${label}${zh ? "已复制" : " copied"}`);
    } catch (e) {
      showToast(e instanceof Error ? e.message : String(e));
    }
  }

  async function copyEntityField(entityId: string, field: string, label: string, fallback: string, leaseKey?: string): Promise<void> {
    if (hasTauriRuntime() && entityId) {
      try {
        if (field === "pan_ref" || field === "cvv_ref") {
          const d = detailOf(entityId);
          const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
          const ref = attrs?.[field] as { cold_blob_id?: string } | undefined;
          const blobId = typeof ref?.cold_blob_id === "string" ? ref.cold_blob_id : "";
          if (blobId) {
            await privateCopy(
              {
                cold_blob_id: blobId,
                target_entity_id: entityId,
                target_field: field === "pan_ref" ? "pan" : "cvv",
                action: field === "pan_ref" ? "card_pan_copy" : "cvv_copy",
                context: "registration",
              },
              label,
            );
            if (leaseKey) claimClipboardLease(leaseKey, 30_000);
            showToast(`${label}${zh ? "已复制" : " copied"}`);
            return;
          }
          /* 无冷块指针时走明文兜底 */
        } else {
          await privateCopy({ target_entity_id: entityId, target_field: field, kind: "copy", context: "registration" }, label);
          if (leaseKey) claimClipboardLease(leaseKey, 30_000);
          showToast(`${label}${zh ? "已复制" : " copied"}`);
          return;
        }
      } catch {
        /* fall through to plaintext fallback */
      }
    }
    await copyPlain(fallback, label, leaseKey);
  }

  let revealedCvv = $state("");
  let cvvRevealSeq = 0;

  async function holdCvvReveal(): Promise<void> {
    cvvRevealSeq += 1;
    const seq = cvvRevealSeq;
    if (appState.mask || tempOn.card || !slots.card) return;
    const d = detailOf(slots.card);
    const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
    const ref = attrs?.cvv_ref as { cold_blob_id?: string } | undefined;
    const blobId = typeof ref?.cold_blob_id === "string" ? ref.cold_blob_id : "";
    if (!blobId || !hasTauriRuntime()) return;
    try {
      const r = await revealSecret({ cold_blob_id: blobId, target_entity_id: slots.card, target_field: "cvv" });
      if (seq !== cvvRevealSeq) return;
      revealedCvv = r.plaintext;
    } catch {
      if (seq === cvvRevealSeq) revealedCvv = "";
    }
  }

  function clearCvvReveal(): void {
    cvvRevealSeq += 1;
    revealedCvv = "";
  }

  function pickSlot(kind: SlotKind, id: string): void {
    slots[kind] = id;
    tempOn[kind] = false;
    source = "manual";
    openPop = null;
    popQuery = "";
  }

  function applyPresetPick(name: string): void {
    platform = name;
    const hit = matchPreset(name);
    if (hit) {
      if (!platformTouchedLogin) loginUrl = hit.loginUrl;
      if (!platformTouchedName) archiveName = suggestedArchiveName(name, appState.lang);
      if (!password || password.startsWith("Anchor_")) password = generateHabitPassword(name);
    }
  }

  function applyBasic(): void {
    formPreset = "basic";
    checked = { email: true, phone: true, proxy: true, id: false, card: false, addr: false };
  }

  function applyFull(): void {
    formPreset = "full";
    checked = { email: true, phone: true, proxy: true, id: true, card: true, addr: true };
  }

  function applyRule(): void {
    source = "rule";
    const missing: SlotKind[] = [];
    const next = { ...slots };
    for (const k of SLOT_KINDS) {
      if (!checked[k] || tempOn[k]) continue;
      const list = slotList(k);
      if (list.length === 0) {
        missing.push(k);
        continue;
      }
      let best = list[0];
      for (const c of list) {
        if ((c.risk_weight_max ?? 99) < (best.risk_weight_max ?? 99)) best = c;
      }
      next[k] = best.id;
    }
    slots = next;
    ruleMissing = missing;
    if (missing.length > 0) {
      showToast(zh ? `规则匹配缺少底座：${missing.map((k) => slotLabel(k)).join("、")}` : `Missing base assets: ${missing.join(", ")}`);
    } else {
      showToast(zh ? "已按规则选出最低风险候选" : "Lowest-risk candidates selected");
    }
  }

  function applyAssistant(): void {
    source = "assistant";
    const missing: SlotKind[] = [];
    const next = { ...slots };
    for (const k of SLOT_KINDS) {
      if (!checked[k] || tempOn[k]) continue;
      const list = slotList(k);
      if (list.length === 0) {
        missing.push(k);
        continue;
      }
      let best = list[0];
      for (const c of list) {
        if ((c.updated_at ?? 0) > (best.updated_at ?? 0)) best = c;
      }
      next[k] = best.id;
    }
    slots = next;
    ruleMissing = missing;
    if (missing.length > 0) {
      showToast(zh ? `助手匹配缺少底座：${missing.map((k) => slotLabel(k)).join("、")}` : `Assistant missing: ${missing.join(", ")}`);
    } else {
      showToast(zh ? "助手已按最近更新选出候选" : "Assistant candidates selected");
    }
  }

  function goSupplement(kind: SlotKind): void {
    if (kind === "email") requestVaultCreate("email");
    else if (kind === "phone") requestVaultCreate("phone");
    else if (kind === "proxy") requestVaultCreate("proxy_node");
    else if (kind === "id") requestVaultCreate("identity");
    else if (kind === "card") requestVaultCreate("card");
    else requestVaultCreate("address");
  }

  function buildChecklist(): Checklist {
    const one = (kind: SlotKind, asset: string) => ({
      checked: checked[kind],
      asset_id: tempOn[kind] ? undefined : slots[kind] || undefined,
      is_temporary: tempOn[kind] ? true : undefined,
      source,
    });
    return {
      email: one("email", SLOT_ASSET.email),
      phone: one("phone", SLOT_ASSET.phone),
      ip_container: one("proxy", SLOT_ASSET.proxy),
      identity: one("id", SLOT_ASSET.id),
      card: one("card", SLOT_ASSET.card),
      billing_address: one("addr", SLOT_ASSET.addr),
    };
  }

  function buildTempAssets(): Array<{ temp_id: string; asset_type: string; label: string; payload_masked?: string; created_at: number }> {
    seqCounter += 1;
    const now = Date.now();
    const out: Array<{ temp_id: string; asset_type: string; label: string; payload_masked?: string; created_at: number }> = [];
    for (const k of SLOT_KINDS) {
      if (!checked[k] || !tempOn[k]) continue;
      const err = tempError(k);
      if (err) throw new Error(err);
      const payload = tempPayload(k);
      if (!payload) throw new Error(zh ? "请填写临时资产内容" : "Enter temp asset value");
      const label = `${zh ? "临时" : "Temp"}${slotLabel(k)}`;
      out.push({
        temp_id: `draft-${k}-${now}-${seqCounter}`,
        asset_type: SLOT_ASSET[k],
        label,
        payload_masked: k === "card" ? digitsOnly(tempCardNum).slice(-4) : payload.slice(0, 120),
        created_at: now,
      });
    }
    return out;
  }

  async function sealPasswordField(): Promise<{ key: string; value_masked?: string; value_ref?: unknown; source: SourceTag } | null> {
    if (authMode !== "password") return null;
    const text = password.trim();
    if (!text) return null;
    const ref = await sealSecret({ kind: "password", plaintext: text, hint: `${platform} login` });
    return { key: "password", value_masked: "••••••", value_ref: ref, source };
  }

  async function persistDraft(): Promise<RegistrationDraft> {
    const tempAssets = buildTempAssets();
    const pw = await sealPasswordField();
    const fields = pw ? [{ key: pw.key, value_masked: pw.value_masked, value_ref: pw.value_ref as never, source: pw.source }] : [];
    return saveRegistrationDraft({
      title: archiveName.trim() || platform.trim() || (zh ? "未命名注册" : "Untitled"),
      target_platform_name: platform.trim(),
      checklist: buildChecklist(),
      form_mode: formPreset === "full" ? "full" : "basic",
      fields,
      temp_assets: tempAssets as never,
    });
  }

  async function loadDrafts(): Promise<void> {
    if (!hasTauriRuntime()) {
      drafts = [];
      return;
    }
    try {
      const page = await listRegistrationDrafts({});
      drafts = (page.items ?? []).filter((d) => d.status === "draft" || d.status === "ready").slice(0, 20);
    } catch {
      drafts = [];
    }
  }

  function continueDraft(d: RegistrationDraft): void {
    platform = d.target_platform_name || platform;
    archiveName = d.title || archiveName;
    archiveNameTouched = true;
    const c = d.checklist;
    if (c) {
      checked = {
        email: Boolean(c.email?.checked),
        phone: Boolean(c.phone?.checked),
        proxy: Boolean(c.ip_container?.checked),
        id: Boolean(c.identity?.checked),
        card: Boolean(c.card?.checked),
        addr: Boolean(c.billing_address?.checked),
      };
      slots = {
        email: c.email?.is_temporary ? "" : (c.email?.asset_id ?? ""),
        phone: c.phone?.is_temporary ? "" : (c.phone?.asset_id ?? ""),
        proxy: c.ip_container?.is_temporary ? "" : (c.ip_container?.asset_id ?? ""),
        id: c.identity?.is_temporary ? "" : (c.identity?.asset_id ?? ""),
        card: c.card?.is_temporary ? "" : (c.card?.asset_id ?? ""),
        addr: c.billing_address?.is_temporary ? "" : (c.billing_address?.asset_id ?? ""),
      };
      tempOn = {
        email: Boolean(c.email?.is_temporary),
        phone: Boolean(c.phone?.is_temporary),
        proxy: Boolean(c.ip_container?.is_temporary),
        id: Boolean(c.identity?.is_temporary),
        card: Boolean(c.card?.is_temporary),
        addr: Boolean(c.billing_address?.is_temporary),
      };
    }
    formPreset = d.form_mode === "basic" ? "basic" : "full";
    showDrafts = false;
    showToast(zh ? `已载入草稿：${d.title}` : `Draft loaded: ${d.title}`);
  }

  async function discardDraft(d: RegistrationDraft): Promise<void> {
    if (!hasTauriRuntime()) {
      drafts = drafts.filter((x) => x.id !== d.id);
      return;
    }
    try {
      await saveRegistrationDraft({
        id: d.id,
        title: d.title,
        target_platform_name: d.target_platform_name,
        checklist: d.checklist,
        form_mode: d.form_mode,
        status: "discarded",
      });
      await loadDrafts();
      showToast(zh ? "草稿已丢弃" : "Draft discarded");
    } catch (e) {
      showToast(e instanceof Error ? e.message : String(e));
    }
  }

  function authLabel(): string {
    if (authMode === "google") return "Google";
    if (authMode === "github") return "GitHub";
    if (authMode === "passkey") return "Passkey";
    return zh ? "账密" : "Password";
  }

  function clearConfirmTimer(): void {
    if (confirmTimer !== null) {
      clearInterval(confirmTimer);
      confirmTimer = null;
    }
  }

  function openConfirm(): void {
    if (showConfirm || committing || hasTempError) return;
    if (!platform.trim()) {
      showToast(zh ? "请先填写目标平台" : "Enter target platform first");
      return;
    }
    commitError = null;
    showConfirm = true;
    confirmCount = 3;
    clearConfirmTimer();
    confirmTimer = setInterval(() => {
      if (confirmCount <= 1) {
        confirmCount = 0;
        clearConfirmTimer();
        return;
      }
      confirmCount -= 1;
    }, 1000);
  }

  function closeConfirm(): void {
    showConfirm = false;
    confirmCount = 0;
    clearConfirmTimer();
  }

  async function commitReg(): Promise<void> {
    if (committing) return;
    committing = true;
    commitError = null;
    try {
      if (!hasTauriRuntime()) {
        showToast(zh ? "预览模式·不持久化" : "Preview mode: not persisted");
        return;
      }
      const tempErr = SLOT_KINDS.map((k) => tempError(k)).find((e) => e !== null);
      if (tempErr) throw new Error(tempErr);
      const draft = await persistDraft();
      const promoteIds = (draft.temp_assets ?? []).map((a) => a.temp_id).filter(Boolean);
      const res = await commitRegistration({
        draft_id: draft.id,
        promote_temp_asset_ids: promoteIds.length > 0 ? promoteIds : undefined,
        archive_remaining_temp_assets: true,
        group_id: groupId || undefined,
        note: `${source} / ${authMode} / ${pwdMode}`,
      });
      const platformEntity = res.platform_entity;
      if (!platformEntity?.id) throw new Error(zh ? "后端未返回平台实体" : "Backend returned no platform entity");

      const prev = (platformEntity.attributes ?? {}) as unknown as Record<string, unknown>;
      let totpRef: unknown = undefined;
      if (receiptTotp.trim()) {
        totpRef = await sealSecret({ kind: "totp_secret", plaintext: receiptTotp.trim(), hint: `${platform} totp` });
      }
      const prevPwRef = prev.password_ref as never;
      let pwRef: unknown = undefined;
      if (!prevPwRef && authMode === "password" && password.trim()) {
        try {
          pwRef = await sealSecret({ kind: "password", plaintext: password.trim(), hint: `${platform} login` });
        } catch {
          pwRef = undefined;
        }
      }
      const noteParts: string[] = [];
      if (receiptAccount.trim()) noteParts.push(`Account ID: ${receiptAccount.trim()}`);
      if (receiptNotes.trim()) noteParts.push(receiptNotes.trim());
      const loginMethod = authMode === "google" ? "google" : authMode === "github" ? "github" : authMode === "passkey" ? "passkey" : "password";
      const mergedAttributes = {
        ...(prev as object),
        kind: "platform_account",
        platform_name: platform.trim(),
        service_type: matchPreset(platform)?.serviceType ?? (prev.service_type as string) ?? "social_custom",
        login_url: loginUrl.trim() || undefined,
        login_method: loginMethod,
        handle: handle.trim() || undefined,
        primary_email_id: (checked.email && !tempOn.email && slots.email ? slots.email : undefined) ?? (prev.primary_email_id as string | undefined),
        password_ref: (prev.password_ref as never) ?? (pwRef as never) ?? undefined,
        totp_secret_ref: (totpRef as never) ?? (prev.totp_secret_ref as never) ?? undefined,
        notes: noteParts.length > 0 ? noteParts.join(" ｜ ") : (prev.notes as string | undefined),
      };
      await upsertEntity({
        id: platformEntity.id,
        display_name: archiveName.trim() || platform.trim(),
        group_ids: groupId ? [groupId] : (platformEntity.group_ids as string[] | undefined),
        attributes: mergedAttributes as never,
        note: `register: ${platform.trim()} / ${authLabel()}`,
      });
      if ((authMode === "google" || authMode === "github") && oauthAccountId) {
        try {
          await upsertEdge({
            from_entity_id: platformEntity.id,
            to_entity_id: oauthAccountId,
            relation: "bound_to",
            group_id: groupId || undefined,
          });
        } catch {
          /* oauth 关联边失败不阻塞主流程 */
        }
      }
      if (checked.proxy && !tempOn.proxy && slots.proxy) {
        try {
          await upsertEdge({
            from_entity_id: platformEntity.id,
            to_entity_id: slots.proxy,
            relation: "uses",
            group_id: groupId || undefined,
          });
        } catch {
          /* 代理使用边失败不阻塞主流程 */
        }
      }
      committedId = platformEntity.id;
      showToast(`${platform.trim()}${zh ? "已入库，资产库可见完整字段" : " committed"}`);
      await listEntities({}).catch(() => undefined);
      await refreshOverview().catch(() => undefined);
      await refreshGraphProjection().catch(() => undefined);
    } catch (raw) {
      const msg = raw instanceof Error ? raw.message : String(raw);
      commitError = [msg];
      showToast(`${zh ? "入库失败" : "Commit failed"} · ${msg}`);
    } finally {
      committing = false;
      closeConfirm();
    }
  }

  async function refreshOtp(): Promise<void> {
    if (!hasTauriRuntime() || !slots.email || tempOn.email) {
      otp = null;
      return;
    }
    try {
      otp = await getActiveMailOtp(slots.email);
    } catch {
      otp = null;
    }
  }

  function otpVisible(): boolean {
    if (!otp || !slots.email || tempOn.email) return false;
    if (otp.mailbox_entity_id !== slots.email) return false;
    const receivedAt = (otp as unknown as { received_at?: number }).received_at ?? (otp.expires_at - 300_000);
    // 超过 8 分钟自动收起，避免长期占屏
    return otpNowMs - receivedAt < 480_000;
  }

  function otpExpired(): boolean {
    if (!otp) return true;
    const receivedAt = (otp as unknown as { received_at?: number }).received_at ?? (otp.expires_at - 300_000);
    return otp.expires_at <= otpNowMs || (otpNowMs - receivedAt) >= 300_000;
  }

  function otpAgeText(): string {
    if (!otp) return "";
    const receivedAt = (otp as unknown as { received_at?: number }).received_at ?? (otp.expires_at - 300_000);
    const secs = Math.max(1, Math.floor((otpNowMs - receivedAt) / 1000));
    if (secs < 60) return `${secs}s`;
    const mins = Math.floor(secs / 60);
    return `${mins}m`;
  }

  // 语言热切换：仅在归档名称仍为默认建议值时同步，避免覆盖用户已编辑内容。
  let archiveNameLang = appState.lang;
  $effect(() => {
    const lang = appState.lang;
    if (lang === archiveNameLang) return;
    archiveNameLang = lang;
    if (!archiveNameTouched) archiveName = suggestedArchiveName(platform, lang);
  });

  onMount(() => {
    listGroups().catch(() => undefined);
    listEntities({}).catch(() => undefined);
    loadDrafts().catch(() => undefined);
    otpTimer = setInterval(() => {
      void refreshOtp();
    }, 5000);
    void refreshOtp();
    const unregisterEsc = registerEscHandler("register-view", () => {
      if (appState.locked) return false;
      if (showConfirm) {
        closeConfirm();
        return true;
      }
      if (openPop) {
        openPop = null;
        return true;
      }
      if (showDrafts) {
        showDrafts = false;
        return true;
      }
      return false;
    });
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape" || appState.locked) return;
      if (showConfirm) closeConfirm();
      else if (openPop) openPop = null;
      else if (showDrafts) showDrafts = false;
    };
    window.addEventListener("keydown", onKey, true);
    const onPointerDown = (ev: PointerEvent) => {
      const target = ev.target as HTMLElement | null;
      if (!target) return;
      if (showDrafts && !target.closest(".draft-pop") && !target.closest(".drafts-trigger")) {
        showDrafts = false;
      }
      if (openPop && !target.closest(".pop-box") && !target.closest(`[data-slot="${openPop}"]`)) {
        openPop = null;
      }
    };
    document.addEventListener("pointerdown", onPointerDown);
    return () => {
      unregisterEsc();
      window.removeEventListener("keydown", onKey, true);
      document.removeEventListener("pointerdown", onPointerDown);
      if (otpTimer !== null) clearInterval(otpTimer);
      clearConfirmTimer();
    };
  });

  onDestroy(() => {
    clearConfirmTimer();
    if (otpTimer !== null) clearInterval(otpTimer);
    if (otpTickTimer !== null) clearInterval(otpTickTimer);
    regTimers.clearAll();
  });

  $effect(() => {
    const h = navigationStore.registerHandoff;
    const seq = h?.seq ?? 0;
    if (!h || seq === 0 || seq === untrack(() => lastHandoffSeq)) return;
    untrack(() => {
      lastHandoffSeq = seq;
    });
    const np = (h.targetPlatformName ?? h.host ?? h.account ?? "").trim();
    if (np) {
      platform = np.slice(0, 80);
      const hit = matchPreset(np);
      if (hit) {
        loginUrl = h.loginUrl ?? hit.loginUrl;
        archiveName = suggestedArchiveName(np, appState.lang);
        archiveNameTouched = true;
      } else if (h.loginUrl) {
        loginUrl = h.loginUrl;
      }
    } else if (h.loginUrl) {
      loginUrl = h.loginUrl;
    }
    if (h.email) {
      const needle = h.email.trim().toLowerCase();
      const list = untrack(() => emails);
      const found = list.find((e) => (e.display_name ?? "").toLowerCase().includes(needle));
      if (found) {
        slots.email = found.id;
        checked.email = true;
        tempOn.email = false;
      }
    }
    if (h.account) handle = h.account.slice(0, 120);
    if (np || h.email) triggerPrefillPulse(Boolean(np), Boolean(h.email));
  });

  $effect(() => {
    if (!otp) {
      if (otpTickTimer !== null) { clearInterval(otpTickTimer); otpTickTimer = null; }
      return;
    }
    otpNowMs = Date.now();
    otpTickTimer = setInterval(() => { otpNowMs = Date.now(); }, 1000);
    return () => { if (otpTickTimer !== null) { clearInterval(otpTickTimer); otpTickTimer = null; } };
  });

  $effect(() => {
    const pre = vaultStore.pastePrefill;
    const seq = pre?.seq ?? 0;
    if (!pre || seq === 0 || seq === untrack(() => lastPasteSeq)) return;
    untrack(() => {
      lastPasteSeq = seq;
    });
    const np = (pre.targetPlatformName ?? pre.host ?? pre.account ?? "").trim();
    if (np) applyPresetPick(np.slice(0, 80));
  });

  $effect(() => {
    const inj = vaultStore.consoleInjection;
    const seq = inj?.seq ?? 0;
    if (!inj || seq === 0 || seq === untrack(() => lastInjectSeq)) return;
    untrack(() => {
      lastInjectSeq = seq;
    });
  });

  $effect(() => {
    const key = [slots.email, slots.phone, slots.proxy, slots.id, slots.card, slots.addr, billMode].join("|");
    if (!key || key === "||||||") return;
    const ids = untrack(() => ({ ...slots }));
    const cache = untrack(() => ({ ...hydrated }));
    const missing = Object.values(ids).filter((id) => id && !cache[id]);
    if (missing.length === 0) return;
    let cancelled = false;
    void (async () => {
      if (!hasTauriRuntime()) return;
      for (const id of missing.slice(0, 6)) {
        try {
          const d = await invoke<EntityDetail>("vault_get_entity", { entity_id: id });
          if (cancelled) return;
          if (d) {
            hydrated = { ...untrack(() => hydrated), [id]: d };
            const attrs = d.entity.attributes as unknown as Record<string, unknown> | undefined;
            const billId = typeof attrs?.billing_address_id === "string" ? (attrs.billing_address_id as string) : "";
            if (billId && !untrack(() => hydrated[billId])) {
              try {
                const bd = await invoke<EntityDetail>("vault_get_entity", { entity_id: billId });
                if (cancelled) return;
                if (bd) hydrated = { ...untrack(() => hydrated), [billId]: bd };
              } catch {
                /* 账单水合失败不阻塞 */
              }
            }
          }
        } catch {
          /* 单实体水合失败不阻塞 */
        }
      }
    })();
    return () => {
      cancelled = true;
    };
  });

  $effect(() => {
    void slots.card;
    untrack(() => {
      cvvRevealSeq += 1;
      revealedCvv = "";
    });
  });

  $effect(() => {
    void slots.email;
    void refreshOtp();
  });
</script>

<div class="reg" data-testid="register-workbench">
  {#snippet copyBtn(leaseKey: string, tip: string, onCopy: () => void, disabled = false)}
    {@const active = isLeaseActive(leaseKey)}
    <button
      type="button"
      class="cp cp-ico cp-lease"
      class:is-copied={active}
      {disabled}
      onclick={onCopy}
      title={tip}
      aria-label={tip}
    >
      {#if active}
        <span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>
        {#key clipboardLease.seq}<span class="ov-copy-bar" aria-hidden="true"></span>{/key}
      {:else}
        <VaultIcon name="copy" size={12} />
      {/if}
    </button>
  {/snippet}
  <!-- 次级顶栏 40px -->
  <div class="reg-top">
    <div class="top-left">
      <label class="top-item">
        <span class="top-k">{zh ? "平台" : "Platform"}</span>
        <input
          class="top-input"
          class:reg-prefill-pulse={prefillPlatform}
          list="reg-presets"
          value={platform}
          placeholder={zh ? "平台" : "Platform"}
          oninput={(e) => {
            platform = e.currentTarget.value.slice(0, 80);
          }}
          onchange={(e) => applyPresetPick(e.currentTarget.value)}
        />
        <datalist id="reg-presets">
          {#each TAXONOMY_PRESETS as p (p.id)}
            <option value={p.name}>{p.url}</option>
          {/each}
        </datalist>
      </label>
      <label class="top-item">
        <span class="top-k">{zh ? "分类" : "Cat"}</span>
        <select
          class="top-input top-select"
          value={selectedPlatCat}
          onchange={(e) => applyCategoryProfile(e.currentTarget.value as PlatformCategoryKey)}
        >
          {#each TAXONOMY_CATS as c (c.key)}
            <option value={c.key}>{zh ? c.zh : c.en}</option>
          {/each}
        </select>
      </label>
      <div class="preset-chips">
        {#each catPresets.slice(0, 5) as p (p.id)}
          <button class="chip" class:on={platform === p.name} onclick={() => applyCategoryProfile(p.category, p.name)} title={p.url}>{p.name}</button>
        {/each}
      </div>
      <label class="top-item">
        <span class="top-k">{zh ? "分组" : "Group"}</span>
        <select class="top-input top-select" value={groupId} onchange={(e) => (groupId = e.currentTarget.value)}>
          <option value="">{zh ? "未分组" : "None"}</option>
          {#each groups as g}
            <option value={g.id}>{g.name}</option>
          {/each}
        </select>
      </label>
    </div>
    <div class="top-right">
      <button
        class="btn btn-line btn-ico-txt"
        onclick={() => { showClone = !showClone; showDrafts = false; }}
        title={zh ? "从已有账号复刻底座" : "Clone base assets from account"}
        aria-label={zh ? "复刻已有账号" : "Clone account"}
      >
        <VaultIcon name="clone" size={12} />
        <span>{zh ? "复刻" : "Clone"}</span>
      </button>
      <button
        class="btn btn-line btn-ico-txt drafts-trigger"
        onclick={() => { showDrafts = !showDrafts; showClone = false; void loadDrafts(); }}
        title={zh ? "草稿箱" : "Drafts"}
        aria-label={zh ? `草稿箱 (${drafts.length})` : `Drafts (${drafts.length})`}
      >
        <VaultIcon name="draft" size={12} />
        <span class="f-mono">{drafts.length}</span>
      </button>
      <button
        class="btn btn-line btn-ico-only"
        onclick={() => void refreshOtp()}
        title={zh ? "刷新邮箱验证码" : "Refresh OTP"}
        aria-label={zh ? "刷新邮箱验证码" : "Refresh OTP"}
      >
        <VaultIcon name="refresh" size={13} />
      </button>
    </div>
    {#if showClone}
      <div class="draft-pop clone-pop" role="dialog" aria-label={zh ? "复刻已有账号" : "Clone existing account"}>
        <div class="draft-head">
          <span>{zh ? "从已有账号一键复刻底座" : "Clone base assets from account"}</span>
          <button class="mini" onclick={() => (showClone = false)}>{zh ? "关闭" : "Close"}</button>
        </div>
        <input
          class="pop-search"
          placeholder={zh ? "搜索已有账号名…" : "Search accounts…"}
          bind:value={cloneQuery}
        />
        <div class="pop-list">
          {#each filteredCloneAccounts as acct (acct.id)}
            <button class="pop-row" disabled={cloning} onclick={() => void cloneFromAccount(acct.id)}>
              <span class="pop-name">{acct.display_name}</span>
              <span class="f-mono pop-risk">{acct.region_code ?? "—"}</span>
            </button>
          {:else}
            <div class="pop-empty">{zh ? "暂无可复刻的已有账号" : "No existing accounts"}</div>
          {/each}
        </div>
      </div>
    {/if}
    {#if showDrafts}
      <div class="draft-pop" role="dialog" aria-label={zh ? "草稿列表" : "Drafts"}>
        <div class="draft-head">
          <span>{zh ? "草稿列表" : "Drafts"}</span>
          <button class="mini" onclick={() => (showDrafts = false)}>{zh ? "关闭" : "Close"}</button>
        </div>
        {#if drafts.length === 0}
          <div class="draft-empty">{zh ? "暂无草稿" : "No drafts"}</div>
        {:else}
          {#each drafts as d}
            <div class="draft-row">
              <span class="draft-title">{d.title}</span>
              <button class="mini" onclick={() => continueDraft(d)}>{zh ? "继续填表" : "Continue"}</button>
              <button class="mini danger" onclick={() => void discardDraft(d)}>{zh ? "丢弃" : "Discard"}</button>
            </div>
          {/each}
        {/if}
      </div>
    {/if}
  </div>

  {#if vaultStore.consoleInjection?.active}
    <div class="inject-bar" role="status">
      <span>{zh ? `助手预填 · ${vaultStore.consoleInjection.diffs.length}` : `Prefill · ${vaultStore.consoleInjection.diffs.length}`}</span>
      <button class="mini" onclick={() => clearConsoleInjection()}>{zh ? "关闭" : "Dismiss"}</button>
    </div>
  {/if}

  {#if ruleMissing.length > 0}
    <div class="missing-bar" role="alert">
      <span class="c-warn">{zh ? `缺底座：${ruleMissing.map((k) => slotLabel(k)).join(" / ")}` : `Missing: ${ruleMissing.map((k) => slotLabel(k)).join(", ")}`}</span>
      <button class="btn btn-xs btn-gold" onclick={() => goSupplement(ruleMissing[0])}>{zh ? "补录" : "Add"}</button>
    </div>
  {/if}

  <div class="reg-main">
    <!-- 左翼 1.04fr -->
    <section class="reg-left" aria-label={zh ? "资产装配" : "Assets"}>
      {#each SLOT_KINDS as kind}
        {@const list = slotList(kind)}
        {@const cur = slots[kind]}
        {@const badge = riskBadge(cur)}
        {@const err = tempError(kind)}
        <div class="block" data-slot={kind} class:unchecked={!checked[kind]}
          class:reg-prefill-pulse={kind === "email" && prefillEmail}>
          <div class="blk-head">
            <label class="blk-title">
              <input
                type="checkbox"
                checked={checked[kind]}
                onchange={() => {
                  checked[kind] = !checked[kind];
                  source = "manual";
                }}
              />
              <b>{slotLabel(kind)}</b>
            </label>
            {#if kind === "email" && prefillEmail}
              <span class="prefill-tag" title={zh ? "已由邮箱中枢自动预填" : "Prefilled from Mail Hub"}>
                <VaultIcon name="email" size={11} />
                <span>{zh ? "邮件预填" : "Prefilled"}</span>
              </span>
            {/if}
            {#if badge}
              <span class={badge.cls}>{badge.text}</span>
            {/if}
            {#if cur && !tempOn[kind]}
              {@const linkedList = linkedAccountsFor(cur)}
              {#if linkedList.length > 0}
                <AnchoredPopover
                  open={openLinkSlot === kind}
                  onClose={() => { if (openLinkSlot === kind) openLinkSlot = null; }}
                  placement="bottom-start"
                  width="256px"
                  ariaLabel={zh ? "关联账号" : "Linked accounts"}
                >
                  {#snippet trigger()}
                    <button
                      type="button"
                      class="link-badge f-mono"
                      onclick={(e) => { e.stopPropagation(); openLinkSlot = openLinkSlot === kind ? null : kind; }}
                      title={zh ? `查看已关联的 ${linkedList.length} 个账号` : `Inspect ${linkedList.length} linked accounts`}
                    >
                      {zh ? `联 ${linkedList.length}` : `Lnk ${linkedList.length}`}
                    </button>
                  {/snippet}
                  {#snippet content()}
                    <div class="lp-head">
                      <span>{zh ? `关联 · ${linkedList.length}` : `Linked · ${linkedList.length}`}</span>
                    </div>
                    <div class="lp-list">
                      {#each linkedList.slice(0, 6) as lk (lk.id)}
                        <div class="lp-row">
                          <span class={lk.status === "banned" ? "dot-err" : lk.status === "risk_hold" ? "dot-warn" : "dot-ok"}></span>
                          <span class="lp-name">{lk.name}</span>
                          <button
                            type="button"
                            class="cp cp-ico"
                            onclick={() => { openLinkSlot = null; openTarget({ view: "vault", entityId: lk.id }); }}
                            title={zh ? "直达资产库" : "Open in Vault"}
                            aria-label={zh ? `直达 ${lk.name}` : `Open ${lk.name}`}
                          >
                            <VaultIcon name="external_link" size={12} />
                          </button>
                        </div>
                      {/each}
                    </div>
                  {/snippet}
                </AnchoredPopover>
              {/if}
            {/if}
            {#if kind === "addr"}
              <span class="bill-toggle" role="group" aria-label={zh ? "账单模式" : "Billing mode"}>
                <button class:on={billMode === "card"} onclick={() => (billMode = "card")}>{zh ? "随卡" : "Card"}</button>
                <button class:on={billMode === "separate"} onclick={() => (billMode = "separate")}>{zh ? "独立" : "Custom"}</button>
              </span>
            {/if}
            <label class="temp-switch">
              <input
                type="checkbox"
                checked={tempOn[kind]}
                onchange={() => {
                  tempOn[kind] = !tempOn[kind];
                  source = "manual";
                }}
              />
              <span>{zh ? "临时" : "Temp"}</span>
            </label>
          </div>

          {#if !tempOn[kind]}
            <div class="pill-row">
              {#each list.slice(0, 3) as item}
                <button
                  class="pill draggable-pill"
                  class:on={cur === item.id}
                  draggable="true"
                  ondragstart={(e) => startDragAsset(e, kind, item)}
                  ondragend={() => { dragSlot = null; dropOver = false; }}
                  onclick={() => pickSlot(kind, item.id)}
                  title={zh ? `${kind === "phone" ? maskPhone(item.display_name) : item.display_name}（点击选用或拖到右侧装配）` : `${kind === "phone" ? maskPhone(item.display_name) : item.display_name} (click or drag right)`}
                >
                  <span class="pill-grip" aria-hidden="true"><VaultIcon name="grip" size={10} /></span>
                  <span>{kind === "phone" ? maskPhone(item.display_name) : item.display_name}</span>
                </button>
              {/each}
              <button
                class="pill all"
                onclick={() => {
                  openPop = openPop === kind ? null : kind;
                  popQuery = "";
                }}
              >
                {zh ? `全部 ${list.length}` : `All ${list.length}`}
              </button>
            </div>
            {#if openPop === kind}
              <div class="pop-box" role="dialog" aria-label={zh ? "搜索资产" : "Search assets"}>
                <input
                  class="pop-search"
                  value={popQuery}
                  placeholder={zh ? "关键字检索…" : "Search…"}
                  oninput={(e) => (popQuery = e.currentTarget.value)}
                />
                <div class="pop-list">
                  {#each filteredSlotList(kind).slice(0, 30) as item}
                    <button
                      class="pop-row"
                      class:on={cur === item.id}
                      draggable="true"
                      ondragstart={(e) => startDragAsset(e, kind, item)}
                      ondragend={() => { dragSlot = null; dropOver = false; }}
                      onclick={() => pickSlot(kind, item.id)}
                    >
                      <span class="pop-name">{kind === "phone" ? maskPhone(item.display_name) : item.display_name}</span>
                      {#if (item.risk_weight_max ?? 0) > 0}
                        <span class="pop-risk">{zh ? `关注 ${item.risk_weight_max}` : `Risk ${item.risk_weight_max}`}</span>
                      {/if}
                    </button>
                  {:else}
                    <div class="pop-empty">{zh ? "无匹配资产" : "No match"}</div>
                  {/each}
                </div>
              </div>
            {/if}
            <div class="slot-current f-mono" title={kind === "phone" ? maskPhone(displayOf(cur)) : maskedText(displayOf(cur))}>{kind === "phone" ? maskPhone(displayOf(cur)) : maskedText(displayOf(cur))}</div>
          {:else}
            <div class="temp-form">
              {#if kind === "email"}
                <label class="tf"><span>{zh ? "邮箱地址" : "Email"}</span><input value={tempEmail} placeholder="alias@mail.com" oninput={(e) => (tempEmail = e.currentTarget.value)} /></label>
              {:else if kind === "phone"}
                <label class="tf"><span>{zh ? "区号" : "Code"}</span><input value={tempPhoneCc} placeholder="+86" oninput={(e) => (tempPhoneCc = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "手机号码" : "Number"}</span><input value={tempPhoneNum} inputmode="numeric" placeholder="13800001111" oninput={(e) => (tempPhoneNum = e.currentTarget.value)} /></label>
              {:else if kind === "proxy"}
                <label class="tf"><span>{zh ? "节点名称" : "Node"}</span><input value={tempProxyLabel} placeholder={zh ? "如 香港家宽01" : "e.g. hk-home-01"} oninput={(e) => (tempProxyLabel = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "IP / 端口" : "IP / Port"}</span><input value={tempProxyEnd} placeholder="198.51.100.1:1080" oninput={(e) => (tempProxyEnd = e.currentTarget.value)} /></label>
              {:else if kind === "id"}
                <label class="tf"><span>{zh ? "名" : "First"}</span><input value={tempFirst} placeholder="Ada" oninput={(e) => (tempFirst = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "姓" : "Last"}</span><input value={tempLast} placeholder="Lovelace" oninput={(e) => (tempLast = e.currentTarget.value)} /></label>
              {:else if kind === "card"}
                <label class="tf"><span>{zh ? "卡名称" : "Label"}</span><input value={tempCardLabel} placeholder={zh ? "如 招行万事达" : "e.g. CMB MC"} oninput={(e) => (tempCardLabel = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "卡号" : "Number"}</span><input value={tempCardNum} inputmode="numeric" placeholder="6225888812345678" oninput={(e) => (tempCardNum = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "有效期" : "Expiry"}</span><input value={tempCardExp} placeholder="08/28" oninput={(e) => (tempCardExp = e.currentTarget.value)} /></label>
              {:else}
                <label class="tf"><span>{zh ? "街道" : "Line1"}</span><input value={tempAddrLine1} placeholder={zh ? "街道门牌" : "Street"} oninput={(e) => (tempAddrLine1 = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "城市" : "City"}</span><input value={tempAddrCity} placeholder={zh ? "城市" : "City"} oninput={(e) => (tempAddrCity = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "邮编" : "ZIP"}</span><input value={tempAddrZip} placeholder="100001" oninput={(e) => (tempAddrZip = e.currentTarget.value)} /></label>
              {/if}
              {#if err}
                <div class="temp-err" role="alert">{err}</div>
              {/if}
            </div>
          {/if}
        </div>
      {/each}
    </section>

    <!-- 右翼 1fr（支持接收左侧拖入资产即时装配） -->
    <section
      class="reg-right"
      class:drop-over={dropOver}
      aria-label={zh ? "预填速拷单" : "Copy sheet"}
      ondragover={handleRightDragOver}
      ondragleave={() => { dropOver = false; }}
      ondrop={handleRightDrop}
    >
      {#if dragSlot}
        <div class="drop-banner" role="status">
          <VaultIcon name="arrow_right" size={13} />
          <span>{zh ? `松开即可装配「${slotLabel(dragSlot.kind)}：${dragSlot.name}」` : `Release to assemble ${slotLabel(dragSlot.kind)}: ${dragSlot.name}`}</span>
        </div>
      {/if}
      <div class="sheet-head">
        <div class="seg" role="group" aria-label={zh ? "预设" : "Preset"}>
          <button class:on={formPreset === "basic"} onclick={applyBasic}>{zh ? "基础" : "Basic"}</button>
          <button class:on={formPreset === "full"} onclick={applyFull}>{zh ? "完整" : "Full"}</button>
        </div>
        <span class="sheet-mode f-mono">{authMode === "password" ? (zh ? "密码 · OTP" : "Pwd · OTP") : authLabel()}</span>
        <div class="seg" role="group" aria-label={zh ? "来源" : "Source"}>
          <button class:on={source === "manual"} onclick={() => (source = "manual")}>{zh ? "手动" : "Manual"}</button>
          <button class:on={source === "rule"} onclick={applyRule}>{zh ? "规则" : "Rule"}</button>
          <button class:on={source === "assistant"} onclick={applyAssistant}>{zh ? "助手" : "Assist"}</button>
        </div>
      </div>

      <div class="sheet-rows">
        <div class="sh-row">
          <span class="sh-k">{zh ? "认证" : "Auth"}</span>
          <div class="sh-cell">
            <div class="seg small">
              <button class:on={authMode === "password"} onclick={() => (authMode = "password")}>{zh ? "密码" : "Pwd"}</button>
              <button class:on={authMode === "google"} onclick={() => (authMode = "google")}>Google</button>
              <button class:on={authMode === "github"} onclick={() => (authMode = "github")}>GitHub</button>
              <button class:on={authMode === "passkey"} onclick={() => (authMode = "passkey")}>Passkey</button>
            </div>
          </div>
          <span class="sh-act"></span>
        </div>

        {#if authMode === "google" || authMode === "github"}
          <div class="sh-row">
            <span class="sh-k">{zh ? "主账号" : "Main"}</span>
            <div class="sh-cell">
              <select class="sh-select" value={oauthAccountId} onchange={(e) => (oauthAccountId = e.currentTarget.value)}>
                <option value="">{zh ? "选择主账号" : "Pick account"}</option>
                {#each oauthPool as o}
                  <option value={o.id}>{o.display_name}</option>
                {/each}
              </select>
            </div>
            <span class="sh-act">{@render copyBtn("reg:oauth", zh ? "复制主账号" : "Copy account", () => copyPlain(displayOf(oauthAccountId), zh ? "主账号" : "Account", "reg:oauth"))}</span>
          </div>
        {/if}

        <div class="sh-row">
          <span class="sh-k">{zh ? "名称" : "Name"}</span>
          <div class="sh-cell">
            <input class="sh-direct" value={appState.mask ? "••••••" : archiveName} readonly={appState.mask} oninput={(e) => { archiveNameTouched = true; archiveName = e.currentTarget.value; }} />
          </div>
          <span class="sh-act">{@render copyBtn("reg:archive", zh ? "复制名称" : "Copy name", () => copyPlain(archiveName, zh ? "名称" : "Name", "reg:archive"))}</span>
        </div>

        <div class="sh-row">
          <span class="sh-k">URL</span>
          <div class="sh-cell">
            <input class="sh-direct f-mono" value={appState.mask ? "••••••" : loginUrl} readonly={appState.mask} placeholder="https://…" oninput={(e) => { platformTouchedLogin = true; loginUrl = e.currentTarget.value; }} />
          </div>
          <span class="sh-act">{@render copyBtn("reg:url", zh ? "复制登录地址" : "Copy URL", () => copyPlain(loginUrl, "URL", "reg:url"))}</span>
        </div>

        <div class="sh-row">
          <span class="sh-k">{zh ? "账号" : "User"}</span>
          <div class="sh-cell">
            <input class="sh-direct" value={appState.mask ? "••••••" : handle} readonly={appState.mask} placeholder={zh ? "用户名" : "Username"} oninput={(e) => { handle = e.currentTarget.value; }} />
          </div>
          <span class="sh-act">{@render copyBtn("reg:handle", zh ? "复制用户名" : "Copy username", () => copyPlain(handle, zh ? "账号" : "User", "reg:handle"))}</span>
        </div>

        {#if checked.email}
          <div class="sh-row">
            <span class="sh-k">{zh ? "邮箱" : "Email"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(tempOn.email ? tempEmail : displayOf(slots.email))}</span></div>
            <span class="sh-act">{@render copyBtn("reg:email", zh ? "复制邮箱" : "Copy email", () => copyPlain(tempOn.email ? tempEmail : displayOf(slots.email), zh ? "邮箱" : "Email", "reg:email"))}</span>
          </div>
        {/if}

        {#if authMode === "password"}
          <div class="sh-row">
            <span class="sh-k">{zh ? "密码" : "Pass"}</span>
            <div class="sh-cell">
              <input class="sh-direct f-mono" type={showPwd && !appState.mask ? "text" : "password"} bind:value={password} readonly={appState.mask} autocomplete="new-password" />
              <button type="button" class="cp cp-ico eye-btn" onclick={() => { showPwd = !showPwd; }} title={showPwd ? (zh ? "隐藏密码" : "Hide password") : (zh ? "显示明文密码" : "Show password")} aria-label={showPwd ? (zh ? "隐藏密码" : "Hide password") : (zh ? "显示明文密码" : "Show password")}>
                <VaultIcon name={showPwd ? "eye_off" : "eye"} size={13} />
              </button>
              <span class="pwd-seg seg small">
                <button class:on={pwdMode === "habit"} onclick={() => { pwdMode = "habit"; password = generateHabitPassword(platform); }} title={zh ? "习惯公式" : "Habit pattern"}>{zh ? "公式" : "Rule"}</button>
                <button class:on={pwdMode === "phrase"} onclick={() => { pwdMode = "phrase"; password = generatePhrasePassword(); }} title={zh ? "易记词组" : "Passphrase"}>{zh ? "词组" : "Word"}</button>
                <button class:on={pwdMode === "random"} onclick={() => { pwdMode = "random"; password = generateRandomPassword(16); }} title={zh ? "随机强密" : "Random strong"}>{zh ? "随机" : "Rand"}</button>
              </span>
            </div>
            <span class="sh-act">
              {@render copyBtn("reg:pwd", zh ? "隐私复制密码（30s 自动清空）" : "Copy password", () => copyPlain(password, zh ? "密码" : "Password", "reg:pwd"))}
              <button class="cp cp-ico" onclick={() => { password = pwdMode === "phrase" ? generatePhrasePassword() : pwdMode === "random" ? generateRandomPassword(16) : generateHabitPassword(platform); }} title={zh ? "重新生成密码" : "Regenerate password"} aria-label={zh ? "重新生成密码" : "Regenerate password"}>
                <VaultIcon name="refresh" size={12} />
              </button>
            </span>
          </div>
        {/if}

        {#if checked.phone}
          <div class="sh-row">
            <span class="sh-k">{zh ? "手机" : "Phone"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskPhone(tempOn.phone ? `${tempPhoneCc} ${tempPhoneNum}`.trim() : displayOf(slots.phone))}</span></div>
            <span class="sh-act">{@render copyBtn("reg:phone", zh ? "纯数字复制手机号" : "Copy phone digits", () => copyPlain(phoneDigits(), zh ? "手机" : "Phone", "reg:phone"))}</span>
          </div>
        {/if}

        {#if checked.proxy}
          <div class="sh-row">
            <span class="sh-k">IP</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(proxyLabel())}</span></div>
            <span class="sh-act">{@render copyBtn("reg:proxy", zh ? "复制注册 IP" : "Copy IP", () => copyPlain(tempOn.proxy ? tempProxyEnd || tempProxyLabel : displayOf(slots.proxy), "IP", "reg:proxy"))}</span>
          </div>
        {/if}

        {#if checked.id}
          {@const cFirst = isLeaseActive("reg:first")}
          {@const cLast = isLeaseActive("reg:last")}
          <div class="sh-row">
            <span class="sh-k">{zh ? "姓名" : "Name"}</span>
            <div class="sh-cell"><span class="sh-val">{maskedText(`${identityFirst()} ${identityLast()}`.trim() || "—")}</span></div>
            <span class="sh-act">
              <button class="cp cp-lease" class:is-copied={cFirst} onclick={() => copyPlain(identityFirst(), "First", "reg:first")} title={zh ? "复制 First Name" : "Copy First Name"}>{#if cFirst}<span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>{#key clipboardLease.seq}<span class="ov-copy-bar" aria-hidden="true"></span>{/key}{:else}First{/if}</button>
              <button class="cp cp-lease" class:is-copied={cLast} onclick={() => copyPlain(identityLast(), "Last", "reg:last")} title={zh ? "复制 Last Name" : "Copy Last Name"}>{#if cLast}<span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>{#key clipboardLease.seq}<span class="ov-copy-bar" aria-hidden="true"></span>{/key}{:else}Last{/if}</button>
            </span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "生日" : "DOB"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(identityDob() || "—")}</span></div>
            <span class="sh-act">{@render copyBtn("reg:dob", zh ? "复制出生日期" : "Copy DOB", () => copyPlain(identityDob(), "DOB", "reg:dob"))}</span>
          </div>
        {/if}

        {#if checked.card}
          <div class="sh-row">
            <span class="sh-k">{zh ? "卡号" : "PAN"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{appState.mask || !revealedCvv ? (cardLast4() ? `•••• •••• •••• ${cardLast4()}` : "—") : (tempOn.card ? tempCardNum : `•••• ${cardLast4()}`)}</span></div>
            <span class="sh-act">{@render copyBtn("reg:pan", zh ? "纯数字隐私复制卡号" : "Copy card PAN", () => copyEntityField(tempOn.card ? "" : slots.card, "pan_ref", zh ? "卡号" : "PAN", tempOn.card ? digitsOnly(tempCardNum) : cardLast4(), "reg:pan"))}</span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "效期" : "EXP"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskExpiry(cardExpiry())}</span></div>
            <span class="sh-act">{@render copyBtn("reg:exp", zh ? "复制有效期" : "Copy expiry", () => copyPlain(cardExpiry(), "EXP", "reg:exp"))}</span>
          </div>
          <div class="sh-row">
            <span class="sh-k">CVV</span>
            <div class="sh-cell"><span class="sh-val f-mono">{revealedCvv || "•••"}</span></div>
            <span class="sh-act">
              <button class="cp cp-ico" onpointerdown={() => { void holdCvvReveal(); }} onpointerup={() => clearCvvReveal()} onpointerleave={() => clearCvvReveal()} title={zh ? "按住显露效期与 CVV，松手复掩" : "Hold to reveal EXP & CVV"} aria-label={zh ? "按住显露效期与 CVV" : "Hold to reveal EXP & CVV"}>
                <VaultIcon name="eye" size={12} />
              </button>
              {@render copyBtn("reg:cvv", zh ? "隐私复制 CVV" : "Copy CVV", () => copyEntityField(tempOn.card ? "" : slots.card, "cvv_ref", "CVV", "", "reg:cvv"))}
            </span>
          </div>
        {/if}

        {#if checked.addr}
          <div class="sh-row">
            <span class="sh-k">{zh ? "街道" : "Line1"}</span>
            <div class="sh-cell"><span class="sh-val">{maskedText(addrField("line1") || "—")}</span></div>
            <span class="sh-act">{@render copyBtn("reg:line1", zh ? "复制街道" : "Copy street", () => copyPlain(addrField("line1"), zh ? "街道" : "Line1", "reg:line1"))}</span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "城市" : "City"}</span>
            <div class="sh-cell"><span class="sh-val">{maskedText(addrField("city") || "—")}</span></div>
            <span class="sh-act">{@render copyBtn("reg:city", zh ? "复制城市" : "Copy city", () => copyPlain(addrField("city"), zh ? "城市" : "City", "reg:city"))}</span>
          </div>
          <div class="sh-row">
            <span class="sh-k">ZIP</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(addrField("postal_code") || "—")}</span></div>
            <span class="sh-act">{@render copyBtn("reg:zip", zh ? "复制邮编" : "Copy ZIP", () => copyPlain(addrField("postal_code"), "ZIP", "reg:zip"))}</span>
          </div>
        {/if}
      </div>

      {#if otpVisible()}
        {@const isExp = otpExpired()}
        <div class="otp-strip" class:is-expired={isExp} class:is-yielded={waivePopoverOpen} role="status">
          <span class="otp-k f-mono">OTP</span>
          <span class="otp-v f-mono">{otp?.masked_code ?? ""}</span>
          <span class="otp-age f-mono">{isExp ? (zh ? "过期" : "EXP") : otpAgeText()}</span>
          {@render copyBtn("reg:otp", zh ? "隐私复制验证码" : "Copy OTP", () => copyPlain(otp?.masked_code ?? "", "OTP", "reg:otp"), isExp)}
        </div>
      {/if}

      {#if committedId || showExtraFields}
        <div class="extra-panel">
          <div class="extra-head">
            <span>{zh ? "附加信息（选填）" : "Additional Info (Optional)"}</span>
            <button class="mini" onclick={() => (showExtraFields = false)}>{zh ? "收起" : "Hide"}</button>
          </div>
          <div class="sh-row">
            <span class="sh-k">2FA</span>
            <div class="sh-cell">
              <input class="sh-direct f-mono" bind:value={receiptTotp} placeholder="JBSW…" />
            </div>
            <span class="sh-act"></span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "账号 ID" : "Account ID"}</span>
            <div class="sh-cell">
              <input class="sh-direct f-mono" bind:value={receiptAccount} placeholder={zh ? "平台分配的唯一编号" : "Platform account ID"} />
            </div>
            <span class="sh-act">
              {#if receiptAccount}
                <button class="cp" onclick={() => copyPlain(receiptAccount, "Account ID")}>{zh ? "复制" : "Copy"}</button>
              {/if}
            </span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "备注" : "Notes"}</span>
            <div class="sh-cell">
              <input class="sh-direct" bind:value={receiptNotes} placeholder={zh ? "补充记录" : "Optional notes"} />
            </div>
            <span class="sh-act"></span>
          </div>
        </div>
      {/if}

      {#if commitError}
        <div class="err-box" role="alert">
          {#each commitError as reason}
            <div>{reason}</div>
          {/each}
          <button class="mini" onclick={() => (commitError = null)}>{zh ? "关闭" : "Close"}</button>
        </div>
      {/if}

      {#if committedId}
        <div class="ok-box" role="status">
          <span>{zh ? "已入库" : "Committed"}</span>
          <button class="mini" onclick={() => openTarget({ view: "vault", entityId: committedId ?? undefined })}>{zh ? "资产库" : "Vault"}</button>
        </div>
      {/if}

      {#if isPreview}
        <div class="preview-note">{zh ? "预览模式 · 非持久化" : "Preview · non-persistent"}</div>
      {/if}

      {#if blockingRisks.length > 0 && !riskWaived}
        {@const hasBanned = blockingRisks.some((r) => r.reason === "banned")}
        <div class="risk-block-bar" role="alert">
          <span class="rb-msg">
            <VaultIcon name="warn" size={13} />
            <span>{zh ? `${hasBanned ? "高危冲突" : "跨组冲突"} · ${blockingRisks.length}` : `${hasBanned ? "Risk" : "Conflict"} · ${blockingRisks.length}`}</span>
          </span>
          <AnchoredPopover
            open={waivePopoverOpen}
            onClose={() => { waivePopoverOpen = false; cancelWaiveHold(); }}
            placement="top-end"
            width="276px"
            ariaLabel={zh ? "冲突底座豁免" : "Waive conflict"}
          >
            {#snippet trigger()}
              <button
                type="button"
                class="mini danger"
                onclick={() => { waivePopoverOpen = !waivePopoverOpen; }}
                title={zh ? "查看冲突底座并长按豁免" : "Inspect conflicts and hold to waive"}
              >{zh ? "豁免" : "Waive"}</button>
            {/snippet}
            {#snippet content()}
              <div class="waive-pop">
                <div class="waive-title">{zh ? "冲突底座" : "Conflicts"}</div>
                <ul class="waive-list">
                  {#each blockingRisks as r (r.kind + r.id)}
                    <li>
                      <span class="f-mono">{r.name}</span>
                      <span class="waive-tag">{r.reason === "banned" ? (zh ? "封禁" : "Banned") : (zh ? "跨组" : "Cross")}</span>
                    </li>
                  {/each}
                </ul>
                <button
                  type="button"
                  class="waive-hold-btn"
                  class:is-charging={waiveCharging}
                  onpointerdown={startWaiveHold}
                  onpointerup={cancelWaiveHold}
                  onpointerleave={cancelWaiveHold}
                  onpointercancel={cancelWaiveHold}
                >
                  <span>{waiveCharging ? (zh ? "松手取消…" : "Holding…") : (zh ? "长按豁免" : "Hold waive")}</span>
                  <span class="waive-fill" aria-hidden="true"></span>
                </button>
              </div>
            {/snippet}
          </AnchoredPopover>
        </div>
      {/if}

      <div class="sheet-foot">
        {#if !showExtraFields && !committedId}
          <button class="btn btn-line btn-ico-txt extra-toggle" onclick={() => (showExtraFields = true)}>
            <VaultIcon name="plus" size={12} />
            <span>{zh ? "2FA/备注" : "2FA/Note"}</span>
          </button>
        {/if}
        <button
          class="btn btn-line"
          disabled={committing}
          onclick={() => {
            void (async () => {
              try {
                const d = await persistDraft();
                await loadDrafts();
                showToast(zh ? `草稿已存：${d.title}` : `Saved: ${d.title}`);
              } catch (e) {
                showToast(e instanceof Error ? e.message : String(e));
              }
            })();
          }}
        >
          {zh ? "存草稿" : "Draft"}
        </button>
        <button
          class="btn btn-gold btn-ico-txt"
          disabled={committing || hasTempError || (blockingRisks.length > 0 && !riskWaived)}
          onclick={openConfirm}
        >
          {#if hasTempError}
            {zh ? "修正临时项" : "Fix temp"}
          {:else if blockingRisks.length > 0 && !riskWaived}
            <VaultIcon name="lock" size={12} />
            <span>{zh ? "已阻断" : "Blocked"}</span>
          {:else}
            {zh ? "确认入库" : "Commit"}
          {/if}
        </button>
      </div>
    </section>
  </div>

  {#if showConfirm}
    {@const items = confirmItems()}
    <div class="overlay" role="presentation" onclick={(e) => { if (e.target === e.currentTarget) closeConfirm(); }}>
      <div class="modal" role="dialog" aria-modal="true" aria-label={zh ? "入库核对" : "Review commit"}>
        <header class="modal-head">
          <strong class="f-serif">{zh ? "入库核对清单" : "Commit Checklist"}</strong>
          <button class="ico-btn" onclick={closeConfirm} aria-label={zh ? "关闭" : "Close"}><VaultIcon name="close" size={13} /></button>
        </header>
        <div class="modal-list">
          <div class="m-item"><span class="m-k">{zh ? "归档名称" : "Archive"}</span><b class="m-v">{archiveName}</b></div>
          <div class="m-item"><span class="m-k">{zh ? "登录地址" : "Login URL"}</span><span class="m-v f-mono">{loginUrl || "—"}</span></div>
          <div class="m-item"><span class="m-k">{zh ? "认证方式" : "Auth"}</span><span class="m-v">{authLabel()}</span></div>
          {#if groupId}
            <div class="m-item"><span class="m-k">{zh ? "归属分组" : "Group"}</span><span class="m-v">{groups.find((g) => g.id === groupId)?.name ?? "—"}</span></div>
          {/if}
        </div>
        {#if riskWaived && blockingRisks.length > 0}
          <div class="modal-waive-trace" role="note">
            <span class="waive-tag">{zh ? `已豁免高危底座 · ${blockingRisks.length} 项` : `Risk waived · ${blockingRisks.length}`}</span>
            <span>{blockingRisks.map((r) => r.name).join(" / ")}</span>
          </div>
        {/if}
        <div class="modal-sec">{zh ? `将建立关联底座（${items.length} 项）` : `Linked Base Assets (${items.length})`}</div>
        <ul class="modal-edges">
          {#each items as it (it.kind)}
            <li>
              <span class="m-ek">{it.label}</span>
              <span class="m-ev f-mono">{maskedText(it.value)}</span>
              {#if it.isTemp}<span class="tag tag-g">{zh ? "新建" : "New"}</span>{/if}
            </li>
          {:else}
            <li class="m-empty">{zh ? "无关联底座" : "No linked base"}</li>
          {/each}
        </ul>
        <footer class="modal-foot">
          <button class="btn btn-line" onclick={closeConfirm}>{zh ? "返回修改" : "Back"}</button>
          <button class="btn btn-gold" disabled={committing} onclick={() => void commitReg()}>
            {committing ? (zh ? "写入中…" : "Writing…") : zh ? "确认入库" : "Confirm Commit"}
          </button>
        </footer>
      </div>
    </div>
  {/if}
</div>

<style>
  .reg { display: flex; flex-direction: column; height: 100%; min-height: 0; font-size: 12.5px; color: var(--t-1); background: var(--bg-1); }
  .f-mono { font-family: var(--font-mono, "JetBrains Mono", monospace); font-variant-numeric: tabular-nums; }
  .reg-top { height: 40px; min-height: 40px; display: flex; align-items: center; gap: 10px; padding: 0 12px; border-bottom: 1px solid var(--l-1); background: var(--bg-1); position: relative; }
  .top-left { display: flex; align-items: center; gap: 10px; flex: 1; min-width: 0; }
  .top-item { display: flex; align-items: center; gap: 6px; font-size: 12.5px; }
  .top-k { color: var(--t-3); font-size: 12px; white-space: nowrap; }
  .top-input { height: 24px; min-width: 170px; max-width: 230px; background: var(--bg-in); border: 1px solid var(--l-1); border-radius: 3px; color: var(--t-1); font-size: 12.5px; padding: 0 8px; }
  .top-select { min-width: 130px; }
  .preset-chips { display: flex; align-items: center; gap: 4px; overflow: hidden; }
  .chip { height: 24px; padding: 0 8px; font-size: 11.5px; background: transparent; border: 1px solid var(--l-1); border-radius: 20px; color: var(--t-2); cursor: pointer; white-space: nowrap; }
  .chip.on { border-color: var(--gold); color: var(--gold); box-shadow: inset 2px 0 0 var(--gold); }
  .top-right { display: flex; align-items: center; gap: 8px; }
  .btn { height: 24px; padding: 0 10px; font-size: 12px; border-radius: 3px; cursor: pointer; border: 1px solid var(--l-1); background: var(--bg-2); color: var(--t-1); }
  .btn:disabled { opacity: 0.45; cursor: default; }
  .btn-line { background: transparent; }
  .btn-gold { border-color: var(--gold); color: var(--gold); background: transparent; }
  .btn-xs { height: 22px; font-size: 11.5px; }
  .mini { height: 22px; padding: 0 8px; font-size: 11.5px; background: transparent; border: 1px solid var(--l-1); border-radius: 3px; color: var(--t-2); cursor: pointer; }
  .mini.danger { color: var(--err); border-color: var(--err); }
  .draft-pop { position: absolute; top: 42px; right: 12px; width: 340px; max-height: 320px; overflow: auto; background: var(--bg-2); border: 1px solid var(--l-1); border-radius: 4px; z-index: 40; padding: 8px; }
  .draft-head { display: flex; align-items: center; justify-content: space-between; font-size: 12.5px; margin-bottom: 6px; }
  .draft-row { display: flex; align-items: center; gap: 6px; padding: 5px 0; border-top: 1px solid var(--l-1); }
  .draft-title { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12.5px; }
  .draft-empty { color: var(--t-3); font-size: 12px; padding: 8px 2px; }
  .inject-bar, .missing-bar { display: flex; align-items: center; gap: 10px; min-height: 32px; padding: 4px 12px; border-bottom: 1px solid var(--l-1); font-size: 12px; }
  .missing-bar { background: var(--bg-2); }
  .c-warn { color: var(--warn); }
  .reg-main { flex: 1; min-height: 0; display: grid; grid-template-columns: 1.04fr 1fr; gap: 0; }
  .reg-left { border-right: 1px solid var(--l-1); overflow: auto; padding: 10px 12px 20px; display: flex; flex-direction: column; gap: 8px; }
  .block { border: 1px solid var(--l-1); border-radius: 4px; background: var(--bg-1); padding: 8px 10px; }
  .block.unchecked { opacity: 0.55; }
  .blk-head { display: flex; align-items: center; gap: 8px; min-height: 24px; }
  .blk-title { display: flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer; white-space: nowrap; flex-shrink: 0; }
  .blk-title input { width: 14px; height: 14px; accent-color: var(--gold); }
  .risk-err { font-size: 11.5px; color: var(--err); border: 1px solid var(--err); border-radius: 2px; padding: 0 5px; line-height: 18px; white-space: nowrap; }
  .risk-warn { font-size: 11.5px; color: var(--warn); border: 1px solid var(--warn); border-radius: 2px; padding: 0 5px; line-height: 18px; white-space: nowrap; }
  .bill-toggle { display: inline-flex; border: 1px solid var(--l-1); border-radius: 3px; overflow: hidden; margin-left: 2px; }
  .bill-toggle button { height: 22px; padding: 0 8px; font-size: 11.5px; background: transparent; border: 0; color: var(--t-3); cursor: pointer; }
  .bill-toggle button.on { color: var(--gold); box-shadow: inset 2px 0 0 var(--gold); }
  .temp-switch { margin-left: auto; display: flex; align-items: center; gap: 5px; font-size: 11.5px; color: var(--t-2); }
  .temp-switch input { width: 13px; height: 13px; accent-color: var(--gold); }
  .pill-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
  .pill { min-height: 24px; padding: 2px 10px; font-size: 12px; border: 1px solid var(--l-1); border-radius: 20px; background: var(--bg-2); color: var(--t-1); cursor: pointer; max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pill.on { border-color: var(--gold); color: var(--gold); box-shadow: inset 2px 0 0 var(--gold); }
  .pill.all { border-style: dashed; color: var(--t-2); }
  .pop-box { margin-top: 6px; border: 1px solid var(--l-1); border-radius: 4px; background: var(--bg-in); padding: 6px; }
  .pop-search { width: 100%; height: 24px; background: var(--bg-1); border: 1px solid var(--l-1); border-radius: 3px; color: var(--t-1); font-size: 12px; padding: 0 8px; }
  .pop-list { max-height: 170px; overflow: auto; margin-top: 6px; display: flex; flex-direction: column; }
  .pop-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 28px; padding: 3px 8px; background: transparent; border: 0; border-top: 1px solid var(--l-1); color: var(--t-1); font-size: 12px; cursor: pointer; text-align: left; }
  .pop-row.on { box-shadow: inset 2px 0 0 var(--gold); }
  .pop-name { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .pop-risk { font-family: var(--font-mono, "JetBrains Mono", monospace); font-size: 11.5px; color: var(--t-3); }
  .pop-empty { padding: 8px; font-size: 12px; color: var(--t-3); }
  .slot-current { margin-top: 6px; font-size: 11.5px; color: var(--t-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .temp-form { display: flex; flex-direction: column; gap: 6px; margin-top: 8px; }
  .tf { display: grid; grid-template-columns: 86px 1fr; align-items: center; gap: 8px; font-size: 12px; }
  .tf span { color: var(--t-3); font-size: 11.5px; }
  .tf input { height: 24px; background: var(--bg-in); border: 1px solid var(--l-1); border-radius: 3px; color: var(--t-1); font-size: 12.5px; padding: 0 8px; width: 100%; }
  .temp-err { color: var(--err); font-size: 11.5px; line-height: 1.45; }
  .reg-right { position: relative; display: flex; flex-direction: column; min-height: 0; min-width: 0; }
  .sheet-head { height: 40px; min-height: 40px; display: flex; align-items: center; justify-content: space-between; gap: 8px; padding: 0 12px; border-bottom: 1px solid var(--l-1); }
  .seg { display: inline-flex; border: 1px solid var(--l-1); border-radius: 3px; overflow: hidden; }
  .seg button { height: 24px; padding: 0 10px; font-size: 12px; background: transparent; border: 0; color: var(--t-3); cursor: pointer; white-space: nowrap; }
  .seg button.on { color: var(--gold); box-shadow: inset 2px 0 0 var(--gold); }
  .seg.small button { height: 22px; font-size: 11.5px; padding: 0 7px; }
  .sheet-rows { flex: 1; overflow: auto; padding: 6px 12px; }
  .sh-row { display: grid; grid-template-columns: 92px 1fr auto; align-items: center; gap: 8px; height: 32px; min-height: 32px; border-bottom: 1px solid var(--l-1); }
  .sh-k { font-size: 12px; color: var(--t-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .sh-cell { display: flex; align-items: center; gap: 8px; min-width: 0; height: 32px; }
  .sh-val { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12.5px; color: var(--t-1); }
  .sh-input, .sh-select { height: 24px; width: 100%; background: var(--bg-in); border: 1px solid var(--gold); border-radius: 3px; color: var(--t-1); font-size: 12.5px; padding: 0 8px; }
  .sh-act { display: flex; align-items: center; gap: 4px; }
  .cp { height: 22px; padding: 0 7px; font-size: 11.5px; background: transparent; border: 1px solid var(--l-1); border-radius: 3px; color: var(--t-2); cursor: pointer; display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
  .pwd-seg { flex-shrink: 0; }
  .otp-strip { position: absolute; left: 12px; right: 12px; bottom: 54px; z-index: 25; display: flex; align-items: center; gap: 8px; min-height: 34px; padding: 4px 10px; background: var(--bg-2); border: 1px solid var(--gold); border-radius: 3px; font-size: 12px; box-shadow: 0 6px 18px rgba(0,0,0,0.32); }
  .otp-strip.is-expired { opacity: 0.62; border-color: var(--l-2); }
  .otp-age { margin-left: auto; font-size: 11px; color: var(--t-3); white-space: nowrap; }
  .otp-k { color: var(--t-3); font-size: 11.5px; }
  .otp-v { font-size: 13px; letter-spacing: 0.08em; }
  .err-box, .ok-box, .preview-note { margin: 8px 12px 0; border: 1px solid var(--l-1); border-radius: 4px; padding: 6px 10px; font-size: 12px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .err-box { color: var(--err); border-color: var(--err); }
  .ok-box { color: var(--t-1); }
  .preview-note { color: var(--t-3); font-size: 11.5px; }
  .sheet-foot { min-height: 48px; display: flex; align-items: center; justify-content: flex-end; gap: 8px; padding: 8px 12px; border-top: 1px solid var(--l-1); background: var(--bg-1); position: sticky; bottom: 0; }
  .overlay { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.55); display: flex; align-items: center; justify-content: center; z-index: 160; }
  .clone-pop { right: 92px; width: 320px; }
  .draggable-pill { display: inline-flex; align-items: center; gap: 5px; cursor: grab; }
  .draggable-pill:active { cursor: grabbing; }
  .pill-grip { color: var(--t-4); display: inline-flex; }

  .reg-right { position: relative; transition: box-shadow 140ms ease; }
  .reg-right.drop-over { box-shadow: inset 0 0 0 1.5px var(--gold); background: var(--hov); }
  .drop-banner {
    display: flex; align-items: center; gap: 7px;
    padding: 6px 12px; border-bottom: 1px solid var(--l-g);
    background: var(--act); color: var(--gold); font-size: 0.85rem; font-weight: 500;
  }

  .sh-direct {
    flex: 1; min-width: 0; height: 24px; padding: 0 6px;
    border: 1px solid transparent; border-radius: 2px;
    background: transparent; color: var(--t-1);
    font-size: 0.9rem; outline: none;
    transition: border-color 0.13s, background-color 0.13s;
  }
  .sh-direct:hover { border-color: var(--l-1); background: var(--hov); }
  .sh-direct:focus { border-color: var(--gold); background: var(--bg-in); }
  .eye-btn { padding: 0 6px; color: var(--t-3); }
  .eye-btn:hover { color: var(--gold); }

  .extra-toggle { margin-right: auto; }
  .extra-panel {
    margin: 8px 12px 0; padding: 6px 10px 8px;
    border: 1px solid var(--l-1); border-radius: 2px; background: var(--bg-0);
  }
  .extra-head {
    display: flex; align-items: center; justify-content: space-between;
    font-size: 0.82rem; font-weight: 600; color: var(--t-3);
    padding-bottom: 4px; border-bottom: 1px solid var(--l-1);
  }

  .modal { width: 460px; max-width: calc(100vw - 48px); background: var(--bg-1); border: 1px solid var(--l-g); border-radius: 3px; padding: 0; overflow: hidden; }
  .modal-head { display: flex; align-items: center; justify-content: space-between; padding: 12px 16px; border-bottom: 1px solid var(--l-1); background: var(--bg-0); font-size: 1rem; color: var(--t-1); }
  .modal-list { padding: 8px 16px; display: flex; flex-direction: column; }
  .m-item { display: grid; grid-template-columns: 88px 1fr; gap: 10px; align-items: center; min-height: 28px; border-bottom: 1px solid var(--l-1); font-size: 0.88rem; }
  .m-k { color: var(--t-3); }
  .m-v { color: var(--t-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .modal-sec { padding: 10px 16px 4px; font-size: 0.82rem; font-weight: 600; color: var(--gold); }
  .modal-edges { list-style: none; padding: 0 16px 12px; display: flex; flex-direction: column; gap: 4px; max-height: 190px; overflow-y: auto; }
  .modal-edges li { display: flex; align-items: center; gap: 8px; min-height: 26px; padding: 2px 8px; border: 1px solid var(--l-1); border-radius: 2px; background: var(--bg-2); font-size: 0.85rem; }
  .m-ek { color: var(--t-3); min-width: 72px; }
  .m-ev { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--t-1); }
  .m-empty { color: var(--t-4); justify-content: center; }
  .modal-foot { padding: 10px 16px; border-top: 1px solid var(--l-1); background: var(--bg-0); display: flex; justify-content: flex-end; gap: 8px; }

  /* R5.2 · 跨页预填脉冲、联 N 浮卡、高危阻断与长按豁免 */
  .reg-prefill-pulse {
    box-shadow: inset 2px 0 0 var(--gold) !important;
    background: var(--act) !important;
  }
  .link-badge {
    height: 20px; padding: 0 6px; font-size: 11px;
    border: 1px solid var(--l-2); border-radius: 2px;
    background: var(--bg-2); color: var(--t-2); cursor: pointer;
    white-space: nowrap;
  }
  .link-badge:hover { border-color: var(--gold); color: var(--gold); }
  .lp-head { font-size: 11.5px; font-weight: 600; color: var(--t-2); padding-bottom: 6px; border-bottom: 1px solid var(--l-1); margin-bottom: 6px; }
  .lp-list { display: flex; flex-direction: column; gap: 5px; }
  .lp-row { display: flex; align-items: center; gap: 6px; font-size: 12px; }
  .lp-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; color: var(--t-1); }

  .risk-block-bar {
    margin: 6px 12px 0; padding: 6px 10px;
    border: 1px solid var(--err); border-radius: 3px;
    background: var(--bg-2);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    font-size: 12px; color: var(--err);
  }
  .rb-msg { flex: 1; min-width: 0; }
  .waive-pop { display: flex; flex-direction: column; gap: 8px; }
  .waive-title { font-size: 12px; font-weight: 600; color: var(--err); }
  .waive-list { list-style: none; padding: 0; margin: 0; display: flex; flex-direction: column; gap: 4px; font-size: 11.5px; }
  .waive-list li { display: flex; align-items: center; justify-content: space-between; gap: 6px; color: var(--t-1); }
  .waive-tag { font-size: 10.5px; font-weight: 600; color: var(--err); border: 1px solid var(--err); border-radius: 2px; padding: 1px 5px; white-space: nowrap; }
  .waive-hold-btn {
    position: relative; overflow: hidden;
    height: 28px; width: 100%; border-radius: 2px;
    border: 1px solid var(--err); background: transparent;
    color: var(--err); font-size: 12px; font-weight: 600; cursor: pointer;
  }
  .waive-fill {
    position: absolute; left: 0; right: 0; bottom: 0; height: 2px;
    background: var(--err); transform: scaleX(0); transform-origin: left center;
    pointer-events: none;
  }
  .waive-hold-btn.is-charging .waive-fill {
    animation: waive-charge 520ms linear forwards;
  }
  @keyframes waive-charge {
    from { transform: scaleX(0); }
    to   { transform: scaleX(1); }
  }
  .modal-waive-trace {
    display: flex; align-items: center; gap: 8px; margin: 6px 0 8px;
    padding: 5px 8px; border: 1px solid var(--err); border-radius: 2px;
    font-size: 11.5px; color: var(--t-2);
  }
  .btn-ico-txt { display: inline-flex; align-items: center; gap: 5px; white-space: nowrap; }
  .btn-ico-only { display: inline-flex; align-items: center; justify-content: center; width: 26px; padding: 0; color: var(--t-2); }
  .btn-ico-only:hover { color: var(--t-1); border-color: var(--l-2); }
  .cp-ico { min-width: 26px; padding: 0 6px; justify-content: center; color: var(--t-2); }
  .cp-ico:hover { color: var(--t-1); border-color: var(--l-2); }
  .sheet-mode { font-size: 11px; color: var(--t-3); white-space: nowrap; }
  .prefill-tag {
    display: inline-flex; align-items: center; gap: 4px;
    height: 19px; padding: 0 6px; font-size: 11px;
    border: 1px solid var(--gold); border-radius: 2px;
    color: var(--gold); background: var(--act); white-space: nowrap;
  }
  .otp-strip.is-yielded { opacity: 0; pointer-events: none; }
  .rb-msg { flex: 1; min-width: 0; display: inline-flex; align-items: center; gap: 6px; font-weight: 600; }
  .cp-lease { position: relative; overflow: hidden; min-width: 44px; justify-content: center; }
  .cp-lease.is-copied { min-width: 56px; }
  .cp-lease.is-copied { border-color: var(--ok); color: var(--ok); }
  .lease-tick { color: var(--ok); font-weight: 600; }
  .ov-copy-bar {
    position: absolute; left: 0; right: 0; bottom: 0; height: 1.5px;
    background: var(--ok); transform-origin: left center; pointer-events: none;
    animation: reg-drain 30s linear forwards;
  }
  @keyframes reg-drain {
    from { transform: scaleX(1); }
    to   { transform: scaleX(0); }
  }
  :global(html[data-theme="light"]) .otp-strip {
    border: 1px solid var(--t-1);
    box-shadow: 2px 3px 0 #1A1917;
  }
  @media (prefers-reduced-motion: reduce) {
    .ov-copy-bar, .waive-hold-btn.is-charging .waive-fill { animation: none !important; }
  }
</style>