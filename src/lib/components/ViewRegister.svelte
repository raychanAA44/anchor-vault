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
  import { PLATFORM_PRESETS, matchPreset, suggestedArchiveName } from "../register/presets";
  import { generateHabitPassword, generatePhrasePassword, generateRandomPassword, digitsOnly } from "../register/password";
  import { tempSlotError } from "../register/validate";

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
  let peekPwd = $state(false);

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

  let editingField = $state<string | null>(null);
  let editValue = $state("");
  let otp = $state<MailOtpBannerDto | null>(null);
  let otpTimer: ReturnType<typeof setInterval> | null = null;

  let hydrated = $state<Record<string, EntityDetail>>({});
  let lastHandoffSeq = $state(0);
  let lastPasteSeq = $state(0);
  let lastInjectSeq = $state(0);
  let seqCounter = $state(0);

  const emails = $derived(entities.filter((e) => e.entity_type === "email"));
  const phones = $derived(entities.filter((e) => e.entity_type === "phone"));
  const proxies = $derived(entities.filter((e) => e.entity_type === "proxy_node"));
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

  function edgeSummary(): string {
    const parts: string[] = [];
    for (const k of SLOT_KINDS) {
      if (!checked[k]) continue;
      const name = tempOn[k] ? `${tempPayload(k)} (${zh ? "临时" : "temp"})` : displayOf(slots[k]) || slots[k].slice(0, 8);
      parts.push(`${slotLabel(k)}·${name || "—"}`);
    }
    if ((authMode === "google" || authMode === "github") && oauthAccountId) {
      parts.push(`${authLabel()}·${displayOf(oauthAccountId) || oauthAccountId.slice(0, 8)}`);
    }
    return parts.length > 0 ? parts.join(" ｜ ") : "—";
  }

  async function copyPlain(text: string, label: string): Promise<void> {
    const body = (text ?? "").trim();
    if (!body || body === "—") {
      showToast(zh ? `${label}为空，无法复制` : `${label} is empty`);
      return;
    }
    try {
      if (hasTauriRuntime()) {
        await privateCopy({ text: body, kind: "copy", context: "registration" }, label);
      } else if (typeof navigator !== "undefined" && navigator.clipboard) {
        await navigator.clipboard.writeText(body);
      }
      showToast(`${label}${zh ? "已复制" : " copied"}`);
    } catch (e) {
      showToast(e instanceof Error ? e.message : String(e));
    }
  }

  async function copyEntityField(entityId: string, field: string, label: string, fallback: string): Promise<void> {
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
            showToast(`${label}${zh ? "已复制" : " copied"}`);
            return;
          }
          /* 无冷块指针时走明文兜底 */
        } else {
          await privateCopy({ target_entity_id: entityId, target_field: field, kind: "copy", context: "registration" }, label);
          showToast(`${label}${zh ? "已复制" : " copied"}`);
          return;
        }
      } catch {
        /* fall through to plaintext fallback */
      }
    }
    await copyPlain(fallback, label);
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

  function startEdit(field: string, current: string): void {
    editingField = field;
    editValue = current === "—" ? "" : current;
  }

  function cancelEdit(): void {
    editingField = null;
    editValue = "";
  }

  function commitEdit(): void {
    const f = editingField;
    const v = editValue.trim();
    if (!f) return;
    if (f === "archive") {
      archiveName = v || archiveName;
      archiveNameTouched = true;
    }
    else if (f === "loginUrl") loginUrl = v;
    else if (f === "handle") handle = v;
    else if (f === "receiptTotp") receiptTotp = v;
    else if (f === "receiptAccount") receiptAccount = v;
    else if (f === "receiptNotes") receiptNotes = v;
    editingField = null;
    editValue = "";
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

  function otpValid(): boolean {
    if (!otp || !slots.email || tempOn.email) return false;
    if (otp.mailbox_entity_id !== slots.email) return false;
    return otp.expires_at > Date.now();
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
  <!-- 次级顶栏 40px -->
  <div class="reg-top">
    <div class="top-left">
      <label class="top-item">
        <span class="top-k">{zh ? "目标平台" : "Platform"}</span>
        <input
          class="top-input"
          list="reg-presets"
          value={platform}
          placeholder={zh ? "输入或选择平台" : "Type or pick"}
          oninput={(e) => {
            platform = e.currentTarget.value.slice(0, 80);
          }}
          onchange={(e) => applyPresetPick(e.currentTarget.value)}
        />
        <datalist id="reg-presets">
          {#each PLATFORM_PRESETS as p}
            <option value={p.name}>{appState.lang === "zh" ? p.hint.zh : p.hint.en}</option>
          {/each}
        </datalist>
      </label>
      <div class="preset-chips">
        {#each PLATFORM_PRESETS.slice(0, 6) as p}
          <button class="chip" class:on={platform === p.name} onclick={() => applyPresetPick(p.name)} title={p.loginUrl}>{p.name}</button>
        {/each}
      </div>
      <label class="top-item">
        <span class="top-k">{zh ? "归属分组" : "Group"}</span>
        <select class="top-input top-select" value={groupId} onchange={(e) => (groupId = e.currentTarget.value)}>
          <option value="">{zh ? "未分组" : "Ungrouped"}</option>
          {#each groups as g}
            <option value={g.id}>{g.name}</option>
          {/each}
        </select>
      </label>
    </div>
    <div class="top-right">
      <button class="btn btn-line drafts-trigger" onclick={() => { showDrafts = !showDrafts; void loadDrafts(); }}>
        {zh ? "草稿" : "Drafts"} ({drafts.length})
      </button>
      <button class="btn btn-line" onclick={() => void refreshOtp()}>{zh ? "刷新验证码" : "Refresh OTP"}</button>
    </div>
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
      <span>{zh ? `数字助手预填 ${vaultStore.consoleInjection.diffs.length} 项差异（被动呈现，不自动覆写）` : `Assistant prefill: ${vaultStore.consoleInjection.diffs.length} diffs (shown for review, not auto-applied)`}</span>
      <button class="mini" onclick={() => clearConsoleInjection()}>{zh ? "知晓并关闭" : "Dismiss"}</button>
    </div>
  {/if}

  {#if ruleMissing.length > 0}
    <div class="missing-bar" role="alert">
      <span class="c-warn">{zh ? `规则匹配缺少底座：${ruleMissing.map((k) => slotLabel(k)).join("、")}` : `Missing base assets: ${ruleMissing.map((k) => slotLabel(k)).join(", ")}`}</span>
      <button class="btn btn-xs btn-gold" onclick={() => goSupplement(ruleMissing[0])}>{zh ? "去补录" : "Add now"}</button>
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
        <div class="block" data-slot={kind} class:unchecked={!checked[kind]}>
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
            {#if badge}
              <span class={badge.cls}>{badge.text}</span>
            {/if}
            {#if kind === "addr"}
              <span class="bill-toggle" role="group" aria-label={zh ? "账单模式" : "Billing mode"}>
                <button class:on={billMode === "card"} onclick={() => (billMode = "card")}>{zh ? "随卡账单" : "On-card"}</button>
                <button class:on={billMode === "separate"} onclick={() => (billMode = "separate")}>{zh ? "独立地址" : "Separate"}</button>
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
              <span>{zh ? "临时填写" : "Temp"}</span>
            </label>
          </div>

          {#if !tempOn[kind]}
            <div class="pill-row">
              {#each list.slice(0, 3) as item}
                <button class="pill" class:on={cur === item.id} onclick={() => pickSlot(kind, item.id)} title={item.display_name}>
                  {item.display_name}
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
                    <button class="pop-row" class:on={cur === item.id} onclick={() => pickSlot(kind, item.id)}>
                      <span class="pop-name">{item.display_name}</span>
                      <span class="pop-risk">{item.risk_weight_max ?? 0}</span>
                    </button>
                  {:else}
                    <div class="pop-empty">{zh ? "无匹配资产" : "No match"}</div>
                  {/each}
                </div>
              </div>
            {/if}
            <div class="slot-current">{zh ? "当前：" : "Current: "}{maskedText(displayOf(cur))}</div>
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
                <label class="tf"><span>First</span><input value={tempFirst} placeholder="Ada" oninput={(e) => (tempFirst = e.currentTarget.value)} /></label>
                <label class="tf"><span>Last</span><input value={tempLast} placeholder="Lovelace" oninput={(e) => (tempLast = e.currentTarget.value)} /></label>
              {:else if kind === "card"}
                <label class="tf"><span>{zh ? "卡名称" : "Label"}</span><input value={tempCardLabel} placeholder={zh ? "如 招行万事达" : "e.g. CMB MC"} oninput={(e) => (tempCardLabel = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "卡号" : "Number"}</span><input value={tempCardNum} inputmode="numeric" placeholder="6225888812345678" oninput={(e) => (tempCardNum = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "有效期" : "Expiry"}</span><input value={tempCardExp} placeholder="08/28" oninput={(e) => (tempCardExp = e.currentTarget.value)} /></label>
              {:else}
                <label class="tf"><span>{zh ? "街道" : "Line1"}</span><input value={tempAddrLine1} placeholder={zh ? "街道门牌" : "Street"} oninput={(e) => (tempAddrLine1 = e.currentTarget.value)} /></label>
                <label class="tf"><span>{zh ? "城市" : "City"}</span><input value={tempAddrCity} placeholder={zh ? "城市" : "City"} oninput={(e) => (tempAddrCity = e.currentTarget.value)} /></label>
                <label class="tf"><span>ZIP</span><input value={tempAddrZip} placeholder="100001" oninput={(e) => (tempAddrZip = e.currentTarget.value)} /></label>
              {/if}
              {#if err}
                <div class="temp-err" role="alert">{err}</div>
              {/if}
            </div>
          {/if}
        </div>
      {/each}
    </section>

    <!-- 右翼 1fr -->
    <section class="reg-right" aria-label={zh ? "预填速拷单" : "Copy sheet"}>
      <div class="sheet-head">
        <div class="seg" role="group" aria-label={zh ? "勾选预设" : "Preset"}>
          <button class:on={formPreset === "basic"} onclick={applyBasic}>{zh ? "基础注册" : "Basic"}</button>
          <button class:on={formPreset === "full"} onclick={applyFull}>{zh ? "完整档案" : "Full"}</button>
        </div>
        <div class="seg" role="group" aria-label={zh ? "来源" : "Source"}>
          <button class:on={source === "manual"} onclick={() => (source = "manual")}>{zh ? "手动" : "Manual"}</button>
          <button class:on={source === "rule"} onclick={applyRule}>{zh ? "规则" : "Rule"}</button>
          <button class:on={source === "assistant"} onclick={applyAssistant}>{zh ? "助手" : "Assist"}</button>
        </div>
      </div>

      <div class="sheet-rows">
        <div class="sh-row">
          <span class="sh-k">{zh ? "认证方式" : "Auth"}</span>
          <div class="sh-cell">
            <div class="seg small">
              <button class:on={authMode === "password"} onclick={() => (authMode = "password")}>{zh ? "账密" : "Pwd"}</button>
              <button class:on={authMode === "google"} onclick={() => (authMode = "google")}>Google</button>
              <button class:on={authMode === "github"} onclick={() => (authMode = "github")}>GitHub</button>
              <button class:on={authMode === "passkey"} onclick={() => (authMode = "passkey")}>Passkey</button>
            </div>
          </div>
          <span class="sh-act"></span>
        </div>

        {#if authMode === "google" || authMode === "github"}
          <div class="sh-row">
            <span class="sh-k">{zh ? "关联主账号" : "Main acct"}</span>
            <div class="sh-cell">
              <select class="sh-select" value={oauthAccountId} onchange={(e) => (oauthAccountId = e.currentTarget.value)}>
                <option value="">{zh ? "请选择库内主账号" : "Pick account"}</option>
                {#each oauthPool as o}
                  <option value={o.id}>{o.display_name}</option>
                {/each}
              </select>
            </div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(displayOf(oauthAccountId), zh ? "主账号" : "Account")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
        {/if}

        <div class="sh-row">
          <span class="sh-k">{zh ? "归档名称" : "Archive"}</span>
          <div class="sh-cell">
            {#if editingField === "archive"}
              <input class="sh-input" value={editValue} oninput={(e) => (editValue = e.currentTarget.value)} onkeydown={(e) => { if (e.key === "Enter") commitEdit(); if (e.key === "Escape") cancelEdit(); }} />
            {:else}
              <span class="sh-val">{maskedText(archiveName)}</span>
            {/if}
          </div>
          <span class="sh-act">
            {#if editingField === "archive"}
              <button class="cp" onclick={commitEdit}>{zh ? "保存" : "Save"}</button>
              <button class="cp" onclick={cancelEdit}>{zh ? "取消" : "Cancel"}</button>
            {:else}
              <button class="cp" onclick={() => startEdit("archive", archiveName)} aria-label={zh ? "编辑" : "Edit"}>
                <svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1"><path d="M8.5 1.5 10.5 3.5 4 10l-2.5.5L2 8z" /></svg>
              </button>
              <button class="cp" onclick={() => copyPlain(archiveName, zh ? "归档名称" : "Archive")}>{zh ? "复制" : "Copy"}</button>
            {/if}
          </span>
        </div>

        <div class="sh-row">
          <span class="sh-k">{zh ? "登录地址" : "Login URL"}</span>
          <div class="sh-cell">
            {#if editingField === "loginUrl"}
              <input class="sh-input" value={editValue} oninput={(e) => (editValue = e.currentTarget.value)} onkeydown={(e) => { if (e.key === "Enter") commitEdit(); if (e.key === "Escape") cancelEdit(); }} />
            {:else}
              <span class="sh-val f-mono">{maskedText(loginUrl)}</span>
            {/if}
          </div>
          <span class="sh-act">
            {#if editingField === "loginUrl"}
              <button class="cp" onclick={commitEdit}>{zh ? "保存" : "Save"}</button>
              <button class="cp" onclick={cancelEdit}>{zh ? "取消" : "Cancel"}</button>
            {:else}
              <button class="cp" onclick={() => { platformTouchedLogin = true; startEdit("loginUrl", loginUrl); }} aria-label={zh ? "编辑" : "Edit"}>
                <svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1"><path d="M8.5 1.5 10.5 3.5 4 10l-2.5.5L2 8z" /></svg>
              </button>
              <button class="cp" onclick={() => copyPlain(loginUrl, zh ? "登录地址" : "Login URL")}>{zh ? "复制" : "Copy"}</button>
            {/if}
          </span>
        </div>

        <div class="sh-row">
          <span class="sh-k">{zh ? "用户名" : "Handle"}</span>
          <div class="sh-cell">
            {#if editingField === "handle"}
              <input class="sh-input" value={editValue} oninput={(e) => (editValue = e.currentTarget.value)} onkeydown={(e) => { if (e.key === "Enter") commitEdit(); if (e.key === "Escape") cancelEdit(); }} />
            {:else}
              <span class="sh-val">{maskedText(handle || "—")}</span>
            {/if}
          </div>
          <span class="sh-act">
            {#if editingField === "handle"}
              <button class="cp" onclick={commitEdit}>{zh ? "保存" : "Save"}</button>
              <button class="cp" onclick={cancelEdit}>{zh ? "取消" : "Cancel"}</button>
            {:else}
              <button class="cp" onclick={() => startEdit("handle", handle)} aria-label={zh ? "编辑" : "Edit"}>
                <svg viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" stroke-width="1"><path d="M8.5 1.5 10.5 3.5 4 10l-2.5.5L2 8z" /></svg>
              </button>
              <button class="cp" onclick={() => copyPlain(handle, zh ? "用户名" : "Handle")}>{zh ? "复制" : "Copy"}</button>
            {/if}
          </span>
        </div>

        {#if checked.email}
          <div class="sh-row">
            <span class="sh-k">{zh ? "注册邮箱" : "Email"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(tempOn.email ? tempEmail : displayOf(slots.email))}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(tempOn.email ? tempEmail : displayOf(slots.email), zh ? "注册邮箱" : "Email")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
        {/if}

        {#if authMode === "password"}
          <div class="sh-row">
            <span class="sh-k">{zh ? "登录密码" : "Password"}</span>
            <div class="sh-cell">
              <span class="sh-val f-mono">{peekPwd ? password : "••••••••••••"}</span>
              <span class="pwd-seg seg small">
                <button class:on={pwdMode === "habit"} onclick={() => { pwdMode = "habit"; password = generateHabitPassword(platform); }}>{zh ? "习惯公式" : "Habit"}</button>
                <button class:on={pwdMode === "phrase"} onclick={() => { pwdMode = "phrase"; password = generatePhrasePassword(); }}>{zh ? "易记词组" : "Phrase"}</button>
                <button class:on={pwdMode === "random"} onclick={() => { pwdMode = "random"; password = generateRandomPassword(16); }}>{zh ? "随机强密" : "Random"}</button>
              </span>
            </div>
            <span class="sh-act">
              <button
                class="cp"
                onpointerdown={() => (peekPwd = true)}
                onpointerup={() => (peekPwd = false)}
                onpointerleave={() => (peekPwd = false)}
              >
                {zh ? "按住显露" : "Hold"}
              </button>
              <button class="cp" onclick={() => copyPlain(password, zh ? "登录密码" : "Password")}>{zh ? "隐私复制" : "Copy"}</button>
              <button
                class="cp"
                onclick={() => {
                  password = pwdMode === "phrase" ? generatePhrasePassword() : pwdMode === "random" ? generateRandomPassword(16) : generateHabitPassword(platform);
                }}
              >
                {zh ? "换一个" : "New"}
              </button>
            </span>
          </div>
        {/if}

        {#if checked.phone}
          <div class="sh-row">
            <span class="sh-k">{zh ? "验证手机" : "Phone"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(tempOn.phone ? `${tempPhoneCc} ${tempPhoneNum}`.trim() : displayOf(slots.phone))}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(phoneDigits(), zh ? "验证手机" : "Phone")}>{zh ? "纯数字复制" : "Digits"}</button></span>
          </div>
        {/if}

        {#if checked.proxy}
          <div class="sh-row">
            <span class="sh-k">{zh ? "注册 IP" : "Registration IP"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(proxyLabel())}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(tempOn.proxy ? tempProxyEnd || tempProxyLabel : displayOf(slots.proxy), zh ? "注册 IP" : "Registration IP")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
        {/if}

        {#if checked.id}
          <div class="sh-row">
            <span class="sh-k">{zh ? "英文姓名" : "Name"}</span>
            <div class="sh-cell"><span class="sh-val">{maskedText(`${identityFirst()} ${identityLast()}`.trim() || "—")}</span></div>
            <span class="sh-act">
              <button class="cp" onclick={() => copyPlain(identityFirst(), "First")}>{zh ? "复制 First" : "Copy First"}</button>
              <button class="cp" onclick={() => copyPlain(identityLast(), "Last")}>{zh ? "复制 Last" : "Copy Last"}</button>
            </span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "出生日期" : "DOB"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(identityDob() || "—")}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(identityDob(), zh ? "出生日期" : "DOB")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
        {/if}

        {#if checked.card}
          <div class="sh-row">
            <span class="sh-k">{zh ? "卡号" : "PAN"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{appState.mask || !revealedCvv ? (cardLast4() ? `•••• •••• •••• ${cardLast4()}` : "—") : (tempOn.card ? tempCardNum : `•••• ${cardLast4()}`)}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyEntityField(tempOn.card ? "" : slots.card, "pan_ref", zh ? "卡号" : "PAN", tempOn.card ? digitsOnly(tempCardNum) : cardLast4())}>{zh ? "纯数字复制" : "Digits"}</button></span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "有效期" : "Expiry"}</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(cardExpiry() || "—")}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(cardExpiry(), zh ? "有效期" : "Expiry")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
          <div class="sh-row">
            <span class="sh-k">CVV</span>
            <div class="sh-cell"><span class="sh-val f-mono">{revealedCvv || "•••"}</span></div>
            <span class="sh-act">
              <button
                class="cp"
                onpointerdown={() => { void holdCvvReveal(); }}
                onpointerup={() => clearCvvReveal()}
                onpointerleave={() => clearCvvReveal()}
              >
                {zh ? "按住显露" : "Hold"}
              </button>
              <button class="cp" onclick={() => copyEntityField(tempOn.card ? "" : slots.card, "cvv_ref", "CVV", "")}>{zh ? "复制" : "Copy"}</button>
            </span>
          </div>
        {/if}

        {#if checked.addr}
          <div class="sh-row">
            <span class="sh-k">{zh ? "街道" : "Line1"}</span>
            <div class="sh-cell"><span class="sh-val">{maskedText(addrField("line1") || "—")}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(addrField("line1"), zh ? "街道" : "Line1")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "城市" : "City"}</span>
            <div class="sh-cell"><span class="sh-val">{maskedText(addrField("city") || "—")}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(addrField("city"), zh ? "城市" : "City")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
          <div class="sh-row">
            <span class="sh-k">ZIP</span>
            <div class="sh-cell"><span class="sh-val f-mono">{maskedText(addrField("postal_code") || "—")}</span></div>
            <span class="sh-act"><button class="cp" onclick={() => copyPlain(addrField("postal_code"), "ZIP")}>{zh ? "复制" : "Copy"}</button></span>
          </div>
        {/if}
      </div>

      {#if otpValid()}
        <div class="otp-strip" role="status">
          <span class="otp-k">{zh ? "邮箱验证码" : "OTP"}</span>
          <span class="otp-v f-mono">{otp?.masked_code ?? ""}</span>
          <button class="cp" onclick={() => copyPlain(otp?.masked_code ?? "", zh ? "验证码" : "OTP")}>{zh ? "复制" : "Copy"}</button>
        </div>
      {/if}

      <details class="receipt">
        <summary>{zh ? "注册回执（2FA 密钥 / Account ID / 备注）" : "Receipt (2FA / Account ID / notes)"}</summary>
        <div class="rc-grid">
          <div class="sh-row">
            <span class="sh-k">2FA</span>
            <div class="sh-cell">
              {#if editingField === "receiptTotp"}
                <input class="sh-input" value={editValue} oninput={(e) => (editValue = e.currentTarget.value)} onkeydown={(e) => { if (e.key === "Enter") commitEdit(); if (e.key === "Escape") cancelEdit(); }} />
              {:else}
                <span class="sh-val f-mono">{receiptTotp ? "••••••" : "—"}</span>
              {/if}
            </div>
            <span class="sh-act">
              {#if editingField === "receiptTotp"}
                <button class="cp" onclick={commitEdit}>{zh ? "保存" : "Save"}</button>
              {:else}
                <button class="cp" onclick={() => startEdit("receiptTotp", receiptTotp)}>{receiptTotp ? (zh ? "修改" : "Edit") : (zh ? "登记" : "Add")}</button>
              {/if}
            </span>
          </div>
          <div class="sh-row">
            <span class="sh-k">Account ID</span>
            <div class="sh-cell">
              {#if editingField === "receiptAccount"}
                <input class="sh-input" value={editValue} oninput={(e) => (editValue = e.currentTarget.value)} onkeydown={(e) => { if (e.key === "Enter") commitEdit(); if (e.key === "Escape") cancelEdit(); }} />
              {:else}
                <span class="sh-val f-mono">{maskedText(receiptAccount || "—")}</span>
              {/if}
            </div>
            <span class="sh-act">
              {#if editingField === "receiptAccount"}
                <button class="cp" onclick={commitEdit}>{zh ? "保存" : "Save"}</button>
              {:else}
                <button class="cp" onclick={() => startEdit("receiptAccount", receiptAccount)}>{receiptAccount ? (zh ? "修改" : "Edit") : (zh ? "登记" : "Add")}</button>
                {#if receiptAccount}
                  <button class="cp" onclick={() => copyPlain(receiptAccount, "Account ID")}>{zh ? "复制" : "Copy"}</button>
                {/if}
              {/if}
            </span>
          </div>
          <div class="sh-row">
            <span class="sh-k">{zh ? "备注" : "Notes"}</span>
            <div class="sh-cell">
              {#if editingField === "receiptNotes"}
                <input class="sh-input" value={editValue} oninput={(e) => (editValue = e.currentTarget.value)} onkeydown={(e) => { if (e.key === "Enter") commitEdit(); if (e.key === "Escape") cancelEdit(); }} />
              {:else}
                <span class="sh-val">{maskedText(receiptNotes || "—")}</span>
              {/if}
            </div>
            <span class="sh-act">
              {#if editingField === "receiptNotes"}
                <button class="cp" onclick={commitEdit}>{zh ? "保存" : "Save"}</button>
              {:else}
                <button class="cp" onclick={() => startEdit("receiptNotes", receiptNotes)}>{receiptNotes ? (zh ? "修改" : "Edit") : (zh ? "登记" : "Add")}</button>
              {/if}
            </span>
          </div>
        </div>
      </details>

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
          <span>{zh ? "已入库，资产库可见完整字段与关联边" : "Committed with full fields and edges"}</span>
          <button class="mini" onclick={() => openTarget({ view: "vault", entityId: committedId ?? undefined })}>{zh ? "直达资产库" : "Open vault"}</button>
        </div>
      {/if}

      {#if isPreview}
        <div class="preview-note">{zh ? "预览模式·操作不持久化" : "Preview mode: no persistence"}</div>
      {/if}

      <div class="sheet-foot">
        <button
          class="btn btn-line"
          disabled={committing}
          onclick={() => {
            void (async () => {
              try {
                const d = await persistDraft();
                await loadDrafts();
                showToast(zh ? `草稿已保存：${d.title}` : `Draft saved: ${d.title}`);
              } catch (e) {
                showToast(e instanceof Error ? e.message : String(e));
              }
            })();
          }}
        >
          {zh ? "存为草稿" : "Save draft"}
        </button>
        <button class="btn btn-gold" disabled={committing || hasTempError} onclick={openConfirm}>
          {hasTempError ? (zh ? "先修正临时填写" : "Fix temp first") : zh ? "确认入库" : "Commit"}
        </button>
      </div>
    </section>
  </div>

  {#if showConfirm}
    <div class="overlay" role="presentation" onclick={(e) => { if (e.target === e.currentTarget) closeConfirm(); }}>
      <div class="modal" role="dialog" aria-modal="true" aria-label={zh ? "入库核对" : "Review"}>
        <div class="modal-title">{zh ? "入库核对" : "Review commit"}</div>
        <div class="modal-rows">
          <div><span>{zh ? "账号" : "Account"}：</span><b>{archiveName}</b></div>
          <div><span>{zh ? "登录地址" : "URL"}：</span><span class="f-mono">{loginUrl || "—"}</span></div>
          <div><span>{zh ? "认证" : "Auth"}：</span><b>{authLabel()}</b></div>
          <div><span>{zh ? "关联边" : "Edges"}：</span><span>{edgeSummary()}</span></div>
        </div>
        <div class="modal-foot">
          <span class="cd f-mono">{confirmCount > 0 ? `${confirmCount}s` : zh ? "就绪" : "Ready"}</span>
          <button class="btn btn-line" onclick={closeConfirm}>Esc</button>
          <button class="btn btn-gold" disabled={confirmCount > 0 || committing} onclick={() => void commitReg()}>
            {committing ? (zh ? "写入中…" : "Writing…") : zh ? "确认写入" : "Confirm"}
          </button>
        </div>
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
  .blk-title { display: flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer; }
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
  .reg-right { display: flex; flex-direction: column; min-height: 0; min-width: 0; }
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
  .otp-strip { display: flex; align-items: center; gap: 8px; min-height: 32px; margin: 6px 12px 0; padding: 4px 10px; border: 1px solid var(--l-1); border-radius: 4px; font-size: 12px; }
  .otp-k { color: var(--t-3); font-size: 11.5px; }
  .otp-v { font-size: 13px; letter-spacing: 0.08em; }
  .receipt { margin: 8px 12px 0; border: 1px solid var(--l-1); border-radius: 4px; }
  .receipt summary { height: 32px; display: flex; align-items: center; padding: 0 10px; font-size: 12.5px; cursor: pointer; }
  .rc-grid { padding: 2px 10px 8px; }
  .err-box, .ok-box, .preview-note { margin: 8px 12px 0; border: 1px solid var(--l-1); border-radius: 4px; padding: 6px 10px; font-size: 12px; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .err-box { color: var(--err); border-color: var(--err); }
  .ok-box { color: var(--t-1); }
  .preview-note { color: var(--t-3); font-size: 11.5px; }
  .sheet-foot { min-height: 48px; display: flex; align-items: center; justify-content: flex-end; gap: 8px; padding: 8px 12px; border-top: 1px solid var(--l-1); background: var(--bg-1); position: sticky; bottom: 0; }
  .overlay { position: fixed; inset: 0; background: rgba(0, 0, 0, 0.55); display: flex; align-items: center; justify-content: center; z-index: 160; }
  .modal { width: 420px; max-width: calc(100vw - 48px); background: var(--bg-2); border: 1px solid var(--l-1); border-radius: 6px; padding: 14px; }
  .modal-title { font-size: 14px; margin-bottom: 8px; }
  .modal-rows { display: flex; flex-direction: column; gap: 6px; font-size: 12.5px; margin-bottom: 12px; }
  .modal-foot { display: flex; align-items: center; justify-content: flex-end; gap: 8px; }
  .cd { margin-right: auto; font-size: 12.5px; color: var(--t-2); }
</style>
