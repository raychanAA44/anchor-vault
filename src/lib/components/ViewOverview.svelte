<!-- Anchor Vault v4.4 · 总览视图（S1）
     视觉权威源：mm4.4..html Overview 段
     布局：二段式 grid-rows(1fr / 158px)
       上半：左翼无框清单 (1.15fr) + 右翼拟态卡包 (1.05fr)
       下半：三联行为遥测带
     P1A-FE-WIRE：全量接真实 vaultStore，0 假数据；空库诚实空态。
-->
<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    getEntity,
    listEntities,
    refreshOverview,
    revealSecret,
    recordUsageEvent,
    privateCopy,
  } from "../stores/vaultStore.svelte";
  import { entityTypeLabel, t } from "../i18n";
  import { openTarget, requestVaultCreate } from "../stores/navigationStore.svelte";
  import EmptyState from "./EmptyState.svelte";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import PaymentFlipCard, { type PaymentFieldKey } from "./cards/PaymentFlipCard.svelte";
  import type { CardMaterial, PhysicalCardState } from "./cards/FlipCardFrame.svelte";
  import type { OverviewConflictItem } from "../types";
  import { createTimerBag } from "../motion/detent";
  import {
    clipboardLease,
    claimClipboardLease,
    clearClipboardLease,
  } from "../stores/clipboardLease.svelte";

  // ---- 本地 UI 状态 ----
  let activeOwner = $state("all");
  let activeCardId = $state<string | null>(null);
  let fieldsRevealed = $state(false);
  let cardFlipped = $state(false);
  let revealedPan = $state<string | null>(null);
  let revealedCvv = $state<string | null>(null);
  let cardExp = $state<string | null>(null);
  let cardZip = $state<string | null>(null);
  // P1B-UX-DEPTH: holder map (cardId -> holder_identity_id), TOTP ring, wallet copy feedback, ledger cursor
  let cardHolder = $state<Record<string, string | undefined>>({});
  let nowMs = $state(Date.now());
  let totpCode = $state<string | null>(null);
  let totpAccountId = $state<string | null>(null);
  let totpLeftCache = $state(30);
  // P1B-FIX: 当前展示码所属的 30s 周期序号（跨周期即作废，绝不留过期码）
  let totpStep = $state<number | null>(null);
  let totpReqSeq = 0;             // 异步取码序号：切账号/跨周期后丢弃迟到结果
  let totpRefreshPending = false; // 跨周期自动补拉重入护栏
  let focusZone = $state<"ledger" | "wallet">("ledger");
  let hoveredQuadId = $state<string | null>(null);
  let ledgerIdx = $state(0);
  const timers = createTimerBag();
  let fieldsRevealTimer: ReturnType<typeof setTimeout> | null = null;
  let flipTimer: ReturnType<typeof setTimeout> | null = null;

  const groupNameMap = $derived.by(() => {
    const m = new Map<string, string>();
    for (const g of vaultStore.groups ?? []) m.set(g.id, g.name);
    return m;
  });

  function groupLabelFor(ids: string[] | undefined): string {
    if (!ids || ids.length === 0) return appState.lang === "zh" ? "默认组" : "Default";
    return ids.map((id) => groupNameMap.get(id) ?? (appState.lang === "zh" ? "隔离组" : "Group")).join(" / ");
  }

  function openAddCard(): void {
    requestVaultCreate("card");
  }

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const entities = $derived(vaultStore.entities);
  const emailCnt = $derived(entities.filter((e) => e.entity_type === "email").length);
  const proxyCnt = $derived(entities.filter((e) => e.entity_type === "proxy_node").length);
  const overview = $derived(vaultStore.overview);

  const accounts = $derived(
    entities.filter((e) => e.entity_type === "platform_account" || e.entity_type === "cloud_account"),
  );
  const cards = $derived.by(() => {
    const list = entities.filter((e) => e.entity_type === "card");
    if (activeOwner === "all") return list;
    // 真实持卡主体二级过滤：cardHolder 由 getEntity(holder_identity_id) 水合，未就绪卡片暂不展示
    const known = list.filter((c) => cardHolder[c.id] !== undefined);
    const hasKnown = known.length > 0;
    const base = hasKnown ? known : list;
    const out = base.filter((c) => (cardHolder[c.id] ?? "") === activeOwner);
    // 若水合后无命中但存在未知卡，保留未知卡避免闪空；全已知且无命中则诚实空
    if (out.length === 0 && !hasKnown) return list.filter(() => false);
    if (out.length === 0 && hasKnown) {
      const unknown = list.filter((c) => cardHolder[c.id] === undefined);
      if (unknown.length > 0) return unknown;
    }
    return out;
  });
  const identities = $derived(entities.filter((e) => e.entity_type === "identity"));

  const useCounts = $derived.by(() => {
    const m = new Map<string, number>();
    for (const u of overview?.recent_usage ?? []) {
      m.set(u.target_entity_id, (m.get(u.target_entity_id) ?? 0) + 1);
    }
    return m;
  });

  const activeCard = $derived(
    cards.find((c) => c.id === activeCardId) ?? cards[0] ?? null,
  );
  $effect(() => {
    if (!activeCardId && cards[0]) activeCardId = cards[0].id;
    if (activeCardId && !cards.some((c) => c.id === activeCardId)) {
      activeCardId = cards[0]?.id ?? null;
    }
  });

  const stack = $derived.by(() => {
    if (!activeCard) return [];
    return [...cards.filter((c) => c.id !== activeCard.id), activeCard];
  });

  // R5.1 · 上半焦点与下半三联遥测实时共振（零重建 SVG DOM）
  const focusedAccount = $derived(accounts[ledgerIdx] ?? accounts[0] ?? null);
  const focusedEntity = $derived(focusZone === "wallet" ? activeCard : focusedAccount);
  const focusedEntityId = $derived(focusedEntity?.id ?? null);
  const focusedUses = $derived(focusedEntityId ? (useCounts.get(focusedEntityId) ?? 0) : 0);

  $effect(() => {
    if (ledgerIdx >= accounts.length && accounts.length > 0) {
      ledgerIdx = accounts.length - 1;
    }
  });

  const pulse: number[] = $derived.by(() => {
    const raw = overview?.usage_pulse_60d ?? [];
    const out = Array.from({ length: 60 }, (_, i) => raw[i] ?? 0);
    return out;
  });
  const maxPulse = $derived(Math.max(16, ...pulse));
  const conflicts = $derived(overview?.cross_group_conflicts ?? 0);
  const conflictItems = $derived(overview?.conflict_items ?? []);
  const ttlAlerts = $derived(overview?.cookie_ttl_alerts ?? []);

  function conflictTargetId(item: OverviewConflictItem): string | null {
    return item.source_entity_ids[0] ?? item.affected_entity_ids[0] ?? null;
  }
  function jumpConflict(item: OverviewConflictItem, view: "vault" | "graph") {
    const id = conflictTargetId(item);
    if (!id) return;
    openTarget({ view, entityId: id });
  }
  function conflictTagClass(severity: string): string {
    if (severity === "err" || severity === "critical") return "tag-r";
    if (severity === "warn") return "tag-w";
    return "";
  }
  function formatDay(ts: number): string {
    const d = new Date(ts);
    if (Number.isNaN(d.getTime())) return "—";
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function matFor(id: string): CardMaterial {
    const mats: CardMaterial[] = ["obsidian", "sapphire", "champagne", "garnet", "titanium", "jade"];
    let h = 0;
    for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) % 997;
    return mats[h % mats.length];
  }
  function cardStateFor(c: { status?: string; risk_weight_max?: number }): PhysicalCardState {
    if (c.status === "banned" || c.status === "suspended") return "frozen";
    if ((c.risk_weight_max ?? 0) >= 60) return "conflict";
    return "normal";
  }
  let lastWheelTs = 0;
  function onStackWheel(e: WheelEvent) {
    if (cards.length < 2) return;
    e.preventDefault();
    const now = Date.now();
    if (now - lastWheelTs < 180) return;
    lastWheelTs = now;
    focusZone = "wallet";
    cycleCard(e.deltaY > 0 ? 1 : -1);
  }
  function overviewCardLeaseKey(cardId: string, f: PaymentFieldKey): string {
    const map: Record<PaymentFieldKey, string> = { pan: "c_num", exp: "c_exp", cvv: "c_cvv", zip: "c_zip" };
    return cardLeaseId(cardId, map[f]);
  }
  function onCardFlipState(next: boolean) {
    cardFlipped = next;
    if (next && activeCard && !appState.mask) {
      focusZone = "wallet";
      void loadCardSecrets(activeCard.id);
    } else if (!next && !fieldsRevealed) {
      revealedPan = null;
      revealedCvv = null;
    }
  }
  function codeFor(name: string): string {
    const clean = name.replace(/[^A-Za-z]/g, "").toUpperCase();
    return (clean.slice(0, 2) || "··").padEnd(2, "·");
  }

  const ownerTabItems = $derived([
    { key: "all", label: `${t("all_cards")} (${cards.length})` },
    ...identities.map((id) => ({
      key: id.id,
      label: appState.mask ? "••••••" : id.display_name,
    })),
  ]);

  function acctLeaseId(entityId: string, slot: "pwd" | "totp"): string {
    return `ov:acct:${entityId}:${slot}`;
  }

  function cardLeaseId(cardId: string, slot: string): string {
    return `ov:card:${cardId}:${slot}`;
  }

  function isLeaseActive(id: string): boolean {
    return clipboardLease.activeId === id && clipboardLease.remainingSec > 0;
  }

  function b32Decode(s: string): Uint8Array {
    const alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    const clean = s.trim().replace(/=+$/, "").toUpperCase().replace(/[^A-Z2-7]/g, "");
    let bits = 0; let val = 0; const out: number[] = [];
    for (const ch of clean) {
      val = (val << 5) | alpha.indexOf(ch);
      bits += 5;
      if (bits >= 8) { out.push((val >>> (bits - 8)) & 0xff); bits -= 8; }
    }
    return new Uint8Array(out);
  }

  async function deriveTotp(base32Secret: string, atMs: number): Promise<string> {
    const keyBytes = b32Decode(base32Secret);
    if (keyBytes.length === 0) throw new Error("empty secret");
    const counter = Math.floor(atMs / 1000 / 30);
    const msg = new Uint8Array(8);
    let c = counter;
    for (let i = 7; i >= 0; i -= 1) { msg[i] = c & 0xff; c = Math.floor(c / 256); }
    const subtle = (window.crypto as unknown as { subtle: SubtleCrypto }).subtle;
    const key = await subtle.importKey("raw", keyBytes as unknown as BufferSource, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
    const sig = new Uint8Array(await subtle.sign("HMAC", key, msg as unknown as BufferSource));
    const off = sig[sig.length - 1] & 0x0f;
    const bin = ((sig[off] & 0x7f) << 24) | (sig[off + 1] << 16) | (sig[off + 2] << 8) | sig[off + 3];
    return String(bin % 1000000).padStart(6, "0");
  }

  async function loadTotpFor(accountId: string) {
    const req = ++totpReqSeq;
    if (appState.mask || appState.locked || !hasTauriRuntime()) { totpCode = null; totpStep = null; return; }
    // 切账号即刻作废屏上旧码，避免旧账号码滞留
    if (totpAccountId !== null && totpAccountId !== accountId) { totpCode = null; totpStep = null; totpAccountId = null; }
    try {
      const d = await getEntity(accountId);
      const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
      const ref = attrs?.["totp_secret_ref"] as { cold_blob_id?: string } | undefined;
      const blob = ref?.cold_blob_id;
      if (req !== totpReqSeq) return;
      if (!blob) { totpCode = null; totpStep = null; totpAccountId = null; return; }
      const r = await revealSecret({ cold_blob_id: blob, target_entity_id: accountId, target_field: "totp" });
      if (req !== totpReqSeq) return;
      const at = Date.now();
      const code = await deriveTotp(r.plaintext, at);
      // 回填前再次核对：被更新请求取代或期间已遮蔽/锁屏则丢弃结果
      if (req !== totpReqSeq || appState.mask || appState.locked) return;
      totpAccountId = accountId;
      totpCode = code;
      totpStep = Math.floor(at / 1000 / 30);
    } catch {
      if (req !== totpReqSeq) return;
      totpCode = null; totpStep = null; totpAccountId = null;
    }
  }

  async function copyTotp(accountId: string, label: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    try {
      const d = await getEntity(accountId);
      const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
      const ref = attrs?.["totp_secret_ref"] as { cold_blob_id?: string } | undefined;
      if (!ref?.cold_blob_id) { showToast(appState.lang === "zh" ? "该账号无 TOTP" : "No TOTP for this account"); return; }
      const res = await privateCopy(
        {
          cold_blob_id: ref.cold_blob_id,
          target_entity_id: accountId,
          target_field: "attributes.totp_secret_ref",
          action: "totp_copy",
          kind: "totp_copy",
          context: "overview",
        },
        `${t("copied")}: ${label}`,
      );
      if (res || !hasTauriRuntime()) {
        claimClipboardLease(acctLeaseId(accountId, "totp"), 30_000);
      }
      if (res && totpAccountId === accountId) {
        void loadTotpFor(accountId);
      }
    } catch { showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed"); }
  }

  function cycleCard(delta: number): void {
    if (cards.length <= 1) return;
    const curIdx = Math.max(0, cards.findIndex((c) => c.id === activeCard?.id));
    const nextIdx = (curIdx + delta + cards.length) % cards.length;
    endReveal();
    activeCardId = cards[nextIdx].id;
  }

  function isEditableTarget(target: EventTarget | null): boolean {
    const el = target as HTMLElement | null;
    if (!el) return false;
    return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable;
  }

  /** R5.1 · 总览 3 秒取用全局键盘肌肉记忆（↑/↓ 切换，←/→ 切翼，1/2/3/4 隐私直拷） */
  function onOverviewKey(e: KeyboardEvent): void {
    if (appState.page !== "overview") return;
    if (appState.locked || appState.paletteOpen || appState.keymapOpen || appState.settingsOpen || appState.importWizardOpen || appState.coldStartOpen) return;
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (isEditableTarget(e.target) || isEditableTarget(document.activeElement)) return;

    if (e.key === "ArrowRight" && cards.length > 0) {
      e.preventDefault();
      focusZone = "wallet";
      return;
    }
    if (e.key === "ArrowLeft" && accounts.length > 0) {
      e.preventDefault();
      focusZone = "ledger";
      return;
    }

    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const delta = e.key === "ArrowDown" ? 1 : -1;
      if (focusZone === "wallet" && cards.length > 0) {
        cycleCard(delta);
      } else if (accounts.length > 0) {
        focusZone = "ledger";
        const next = Math.max(0, Math.min(accounts.length - 1, ledgerIdx + delta));
        ledgerIdx = next;
        const rowEl = document.querySelectorAll(".ledger .l-row")[next] as HTMLElement | undefined;
        rowEl?.scrollIntoView({ block: "nearest" });
        if (!appState.mask && accounts[next]) void loadTotpFor(accounts[next].id);
      }
      return;
    }

    if (focusZone === "wallet" && activeCard) {
      if (e.key === "1") { e.preventDefault(); void copyCardField("pan", t("c_num")); }
      else if (e.key === "2") { e.preventDefault(); void copyCardField("exp", t("c_exp")); }
      else if (e.key === "3") { e.preventDefault(); void copyCardField("cvv", t("c_cvv")); }
      else if (e.key === "4") { e.preventDefault(); void copyCardField("zip", t("c_zip")); }
    } else if (focusedAccount) {
      if (e.key === "1") { e.preventDefault(); void copyAccountPassword(focusedAccount.id, `${focusedAccount.display_name} ${t("copy_pwd")}`); }
      else if (e.key === "2") { e.preventDefault(); void copyTotp(focusedAccount.id, "TOTP"); }
      else if (e.key === "3") { e.preventDefault(); openTarget({ view: "vault", entityId: focusedAccount.id }); }
    }
  }

  function onLedgerKey(e: KeyboardEvent, idx: number, accountId: string) {
    if (e.key === "Enter") {
      e.preventDefault();
      focusZone = "ledger";
      ledgerIdx = idx;
      openTarget({ view: "vault", entityId: accountId });
    }
  }

  function onWalletKey(_e: KeyboardEvent) {
    focusZone = "wallet";
  }

  // 持卡主体水合：仅在 Tauri 下按需 getEntity，使用 untrack 严防 cardHolder 读写自激死循环
  $effect(() => {
    const list = entities.filter((e) => e.entity_type === "card");
    const masked = appState.mask;
    if (list.length === 0) {
      untrack(() => {
        if (Object.keys(cardHolder).length > 0) cardHolder = {};
      });
      return;
    }
    if (!hasTauriRuntime() || masked) return;
    const missing = untrack(() => list.filter((c) => cardHolder[c.id] === undefined));
    if (missing.length === 0) return;
    let cancelled = false;
    void (async () => {
      const patch: Record<string, string> = {};
      for (const c of missing) {
        if (cancelled) return;
        try {
          const d = await getEntity(c.id);
          if (cancelled) return;
          const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
          patch[c.id] = typeof attrs?.["holder_identity_id"] === "string" ? String(attrs["holder_identity_id"]) : "";
        } catch {
          patch[c.id] = "";
        }
      }
      if (!cancelled && Object.keys(patch).length > 0) {
        cardHolder = { ...untrack(() => cardHolder), ...patch };
      }
    })();
    return () => { cancelled = true; };
  });

  // P1B-FIX: TOTP 30s 跨周期即时作废 + 护栏内自动补拉（1s 计时器推进 nowMs；锁屏/遮蔽即作废）
  $effect(() => {
    const stepNow = Math.floor(nowMs / 1000 / 30);
    const shownStep = totpStep;
    const accountId = totpAccountId;
    const code = totpCode;
    if (appState.mask || appState.locked || !hasTauriRuntime()) {
      // 遮蔽/锁屏/预览：立刻作废码与周期，保留选中账号供解除后补拉
      if (code !== null) totpCode = null;
      if (shownStep !== null) totpStep = null;
      return;
    }
    if (accountId === null) return;
    if (shownStep !== null && stepNow === shownStep) return; // 本周期内有效
    // 已跨 30s 周期或码已作废：先清屏再补拉当前周期
    if (code !== null) totpCode = null;
    if (shownStep !== null) totpStep = null;
    if (totpRefreshPending) return;
    totpRefreshPending = true;
    void loadTotpFor(accountId).finally(() => { totpRefreshPending = false; });
  });

  const totpLeft = $derived(30 - (Math.floor(nowMs / 1000) % 30));
  const totpFrac = $derived(totpLeft / 30);

  onMount(() => {
    if (hasTauriRuntime()) {
      void listEntities({}).catch(() => {});
      void refreshOverview().catch(() => {});
    }
    // 墙钟秒边界对齐的单链计时器：30s 跨界作废误差 < 1 个事件循环，卸载即清除
    let tickTimer: ReturnType<typeof setTimeout> | null = null;
    const arm = () => {
      tickTimer = setTimeout(() => {
        nowMs = Date.now();
        totpLeftCache = 30 - (Math.floor(nowMs / 1000) % 30);
        arm();
      }, 1000 - (Date.now() % 1000));
    };
    arm();
    return () => { if (tickTimer) clearTimeout(tickTimer); tickTimer = null; };
  });
  $effect(() => {
    if (appState.locked) {
      endReveal();
      clearClipboardLease();
    } else if (appState.mask) {
      endReveal();
    }
  });

  $effect(() => {
    if (typeof window === "undefined") return;
    const onHide = () => { if (document.hidden) endReveal(); };
    const onBlur = () => { endReveal(); };
    document.addEventListener("visibilitychange", onHide);
    window.addEventListener("blur", onBlur);
    return () => {
      document.removeEventListener("visibilitychange", onHide);
      window.removeEventListener("blur", onBlur);
    };
  });

  onDestroy(() => {
    timers.clearAll();
    endReveal();
    totpReqSeq += 1; // 作废在途取码，防止卸载后回填
    totpCode = null; totpStep = null; totpAccountId = null;
  });

  // ---- 隐私复制（Tauri 内经 vault_private_copy，密文不进 WebView JS；预览态由 store 回退） ----
  async function copySecret(
    blobId: string | undefined,
    entityId: string,
    field: string,
    action: "password_copy" | "card_pan_copy" | "cvv_copy" | "totp_copy" | "private_copy",
    label: string,
  ) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    if (!blobId) {
      showToast(appState.lang === "zh" ? "该字段暂无密文" : "No secret for this field");
      return;
    }
    try {
      await privateCopy({ cold_blob_id: blobId, target_entity_id: entityId, target_field: field, action, context: "overview" }, `${t("copied")}: ${label}`);
    } catch {
      showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed");
    }
  }

  async function copyAccountPassword(entityId: string, label: string) {
    try {
      const detail = await getEntity(entityId);
      const attrs = detail?.entity.attributes;
      const ref = attrs && attrs.kind === "platform_account" ? attrs.password_ref
        : attrs && attrs.kind === "cloud_account" ? attrs.root_credential_ref : undefined;
      const blob = typeof ref === "string" ? undefined : ref?.cold_blob_id;
      await copySecret(blob, entityId, "password", "password_copy", label);
      if (blob || !hasTauriRuntime()) claimClipboardLease(acctLeaseId(entityId, "pwd"), 30_000);
    } catch {
      showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed");
    }
  }

  async function loadCardSecrets(cardId: string) {
    revealedPan = null;
    revealedCvv = null;
    cardExp = null;
    cardZip = null;
    try {
      const detail = await getEntity(cardId);
      const attrs = detail?.entity.attributes;
      if (!attrs || attrs.kind !== "card") return;
      if (attrs.expiry_month && attrs.expiry_year) {
        cardExp = `${String(attrs.expiry_month).padStart(2, "0")}/${String(attrs.expiry_year).slice(-2)}`;
      }
      if (attrs.billing_address_id) {
        try {
          const addrDetail = await getEntity(attrs.billing_address_id);
          const addrAttrs = addrDetail?.entity.attributes;
          if (addrAttrs && addrAttrs.kind === "address" && addrAttrs.postal_code) {
            cardZip = addrAttrs.postal_code;
          }
        } catch { /* ignore */ }
      }
      if (!appState.mask) {
        if (attrs.pan_ref) {
          try {
            const r = await revealSecret({ cold_blob_id: attrs.pan_ref.cold_blob_id, target_entity_id: cardId, target_field: "pan" });
            revealedPan = r.plaintext;
          } catch { revealedPan = null; }
        }
        if (attrs.cvv_ref) {
          try {
            const r = await revealSecret({ cold_blob_id: attrs.cvv_ref.cold_blob_id, target_entity_id: cardId, target_field: "cvv" });
            revealedCvv = r.plaintext;
          } catch { revealedCvv = null; }
        }
        try {
          await recordUsageEvent({ action: "reveal", target_entity_id: cardId, context: "overview" });
        } catch { /* ignore */ }
      }
    } catch { /* 详情加载失败保持遮码 */ }
  }

  /** 右上角「按住显露」：仅瞬时显露右侧 4 格，松手或 5s 自动复掩，不触发实体卡翻面 */
  function startFieldsReveal() {
    if (appState.mask || !activeCard) return;
    focusZone = "wallet";
    fieldsRevealed = true;
    timers.clearTimeout(fieldsRevealTimer);
    fieldsRevealTimer = timers.setTimeout(() => { endFieldsReveal(); }, 5000);
    void loadCardSecrets(activeCard.id);
  }
  function endFieldsReveal() {
    timers.clearTimeout(fieldsRevealTimer);
    fieldsRevealTimer = null;
    fieldsRevealed = false;
    if (!cardFlipped) {
      revealedPan = null;
      revealedCvv = null;
    }
  }

  /** 卡面单击翻面：纯物理仪式查看背面 CVV，5s/切后台/失焦自动翻回正面 */
  function endReveal() {
    timers.clearTimeout(fieldsRevealTimer);
    timers.clearTimeout(flipTimer);
    fieldsRevealTimer = null;
    flipTimer = null;
    fieldsRevealed = false;
    cardFlipped = false;
    revealedPan = null;
    revealedCvv = null;
  }

  const copyFields = $derived.by(() => {
    if (!activeCard) return [];
    const last4 = activeCard.display_name.slice(-4);
    return [
      { key: "c_num", kind: "pan" as const, display: fieldsRevealed && revealedPan ? revealedPan : `•••• •••• •••• ${last4}` },
      { key: "c_exp", kind: "exp" as const, display: fieldsRevealed && cardExp ? cardExp : "••/••" },
      { key: "c_cvv", kind: "cvv" as const, display: fieldsRevealed && revealedCvv ? revealedCvv : "•••" },
      { key: "c_zip", kind: "zip" as const, display: fieldsRevealed && cardZip ? cardZip : "•••••" },
    ];
  });

  async function copyCardField(kind: "pan" | "exp" | "cvv" | "zip", label: string) {
    if (!activeCard) return;
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    if (kind === "exp") {
      if (!cardExp) await loadCardSecrets(activeCard.id);
      const v = cardExp;
      if (!v) { showToast(appState.lang === "zh" ? "暂无有效期" : "No expiry"); return; }
      await privateCopy({ text: v, target_entity_id: activeCard.id, target_field: "exp", action: "private_copy", context: "overview" }, `${t("copied")}: ${label}`);
      claimClipboardLease(cardLeaseId(activeCard.id, "c_exp"), 30_000);
      return;
    }
    if (kind === "zip") {
      if (!cardZip) { showToast(appState.lang === "zh" ? "暂无邮编" : "No postal code"); return; }
      await privateCopy({ text: cardZip, target_entity_id: activeCard.id, target_field: "postal", action: "address_copy", context: "overview" }, `${t("copied")}: ${label}`);
      claimClipboardLease(cardLeaseId(activeCard.id, "c_zip"), 30_000);
      return;
    }
    try {
      const detail = await getEntity(activeCard.id);
      const attrs = detail?.entity.attributes;
      if (!attrs || attrs.kind !== "card") return;
      const ref = kind === "pan" ? attrs.pan_ref : attrs.cvv_ref;
      await copySecret(ref?.cold_blob_id, activeCard.id, kind, kind === "pan" ? "card_pan_copy" : "cvv_copy", label);
      claimClipboardLease(cardLeaseId(activeCard.id, kind === "pan" ? "c_num" : "c_cvv"), 30_000);
    } catch {
      showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed");
    }
  }
</script>

<svelte:window onkeydown={onOverviewKey} />

<!-- 总览二段式容器 -->
<div class="ov av-stagger-enter">
  {#if !isPreview && entities.length === 0}
    <div class="ov-empty-host">
      <EmptyState view="overview" />
    </div>
  {:else}
  <!-- 上半：左翼清单 + 右翼拟态卡包 -->
  <div class="ov-up">

    <!-- 左翼：无框印刷清单（互斥焦点翼） -->
    <section
      class="ov-left"
      class:is-focused-wing={focusZone === "ledger"}
      class:is-unfocused-wing={focusZone !== "ledger"}
      onmouseenter={() => { focusZone = "ledger"; }}
      aria-label={t("qa_title")}
    >
      <div class="sub-bar">
        <span class="sub-title">{t("qa_title")}</span>
        <span class="sub-hint kbd-strip f-mono" title={appState.lang === "zh" ? "↑↓ 切换条目或卡片 · ←→ 切换左右翼 · 1–4 快捷隐私复制" : "↑↓ Switch item · ←→ Switch wing · 1–4 Quick private copy"}><kbd>↑↓</kbd><kbd>←→</kbd><kbd>1–4</kbd></span>
        {#if isPreview}
          <span class="sub-hint">· {appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent"}</span>
        {/if}
      </div>
      {#if conflictItems.length > 0 || ttlAlerts.length > 0}
        <section
          class="ov-alerts"
          aria-label={appState.lang === "zh" ? "冲突源与 Cookie 到期告警" : "Conflicts and cookie expiry alerts"}
        >
          {#each conflictItems as item (item.id)}
            {@const cid = conflictTargetId(item)}
            <div class="alert-row">
              <span class="tag {conflictTagClass(item.severity)}">{item.severity.toUpperCase()}</span>
              <span class="alert-main">
                <span class="alert-label">{item.label}</span>
                <span class="alert-meta f-mono">{item.category}</span>
              </span>
              <button
                class="cp"
                disabled={cid === null}
                onclick={() => jumpConflict(item, "vault")}
                aria-label={`${item.label} · ${appState.lang === "zh" ? "资产库" : "Vault"}`}
              >{appState.lang === "zh" ? "资产" : "Vault"}</button>
              <button
                class="cp"
                disabled={cid === null}
                onclick={() => jumpConflict(item, "graph")}
                aria-label={`${item.label} · ${appState.lang === "zh" ? "关联图谱" : "Graph"}`}
              >{appState.lang === "zh" ? "图谱" : "Graph"}</button>
            </div>
          {/each}
          {#each ttlAlerts as alert (alert.entity_id)}
            <div class="alert-row">
              <span class="tag tag-w">Cookie</span>
              <span class="alert-main">
                <span class="alert-label">{appState.mask ? "••••••" : alert.display_name}</span>
                <span class="alert-meta f-mono">
                  <span>{entityTypeLabel(alert.entity_type)}</span>
                  <span style={alert.expired_count > 0 ? "color:var(--err);" : "color:var(--t-3);"}>{appState.lang === "zh" ? "到期" : "Exp"} {alert.expired_count}</span>
                  <span style={alert.expiring_soon_count > 0 ? "color:var(--warn);" : "color:var(--t-3);"}>{appState.lang === "zh" ? "临期" : "Soon"} {alert.expiring_soon_count}</span>
                  <span style="color:var(--t-3);">{appState.lang === "zh" ? "会话" : "Sess"} {alert.session_only_count}</span>
                  {#if alert.earliest_expires_at !== undefined}
                    <span class="alert-date">{formatDay(alert.earliest_expires_at)}</span>
                  {/if}
                </span>
              </span>
              <button
                class="cp"
                onclick={() => openTarget({ view: "vault", entityId: alert.entity_id })}
                aria-label={`${alert.display_name} · ${appState.lang === "zh" ? "资产库" : "Vault"}`}
              >{appState.lang === "zh" ? "直达" : "Open"}</button>
            </div>
          {/each}
        </section>
      {/if}
      <div class="ledger" role="listbox" aria-label={t("qa_title")}>
        {#each accounts as a, idx (a.id)}
          {@const uses = useCounts.get(a.id) ?? 0}
          {@const pwdCopied = isLeaseActive(acctLeaseId(a.id, "pwd"))}
          {@const totpCopied = isLeaseActive(acctLeaseId(a.id, "totp"))}
          <div
            class="l-row av-detent-item row-hover-host"
            class:is-active={focusZone === "ledger" && ledgerIdx === idx}
            class:has-lease={isLeaseActive(acctLeaseId(a.id, "pwd")) || isLeaseActive(acctLeaseId(a.id, "totp"))}
            class:cursor={ledgerIdx === idx}
            role="option"
            aria-selected={ledgerIdx === idx}
            tabindex="0"
            onkeydown={(e) => onLedgerKey(e, idx, a.id)}
            onfocus={() => { focusZone = "ledger"; ledgerIdx = idx; if (!appState.mask) void loadTotpFor(a.id); }}
            onclick={() => { focusZone = "ledger"; ledgerIdx = idx; if (!appState.mask) void loadTotpFor(a.id); }}
          >
            <!-- 双字母等宽索引牌（R5.1b 保留） -->
            <span class="monogram" aria-hidden="true">{codeFor(a.display_name)}</span>

            <!-- L3 主名 + 语义形状（非颜色冗余） -->
            <div class="l-info">
              <div class="l-name">
                <span class="mask-target">{appState.mask ? "••••••" : a.display_name}</span>
                {#if a.region_code}<span class="l-region f-mono">{a.region_code}</span>{/if}
                {#if a.status === "banned"}
                  <span class="stat-ico" title={t("risk_banned")} aria-label={t("risk_banned")}><svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 4 L21 20 H3 Z" fill="var(--err)" stroke="var(--err)" stroke-width="1.25" stroke-linejoin="round" /><line x1="12" y1="10" x2="12" y2="14" stroke="var(--bg-0)" stroke-width="1.6" stroke-linecap="round" /><circle cx="12" cy="17" r="1" fill="var(--bg-0)" /></svg></span>
                {:else if a.status === "expiring" || a.status === "appealing" || a.status === "risk_hold"}
                  <span class="stat-ico" title={t("risk_dormant")} aria-label={t("risk_dormant")}><svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="6.5" y="6.5" width="11" height="11" transform="rotate(45 12 12)" fill="none" stroke="var(--warn)" stroke-width="1.25" stroke-dasharray="3 2" /></svg></span>
                {:else}
                  <span class="dot-ok" title={t("risk_ok")} aria-label={t("risk_ok")}></span>
                {/if}
              </div>
              <!-- L5 业务类型 / 归属分组 / 频次 -->
              <div class="l-sub">{entityTypeLabel(a.entity_type)} · {groupLabelFor(a.group_ids)} · <span class="f-mono">{uses}x</span></div>
              <!-- P1B-FIX: 跨周期补拉期间保留固定行高，以中性占位替换过期码（0px 抖动，绝不留过期码） -->
              {#if totpAccountId === a.id}
                <div class="l-totp f-mono"><span aria-label="TOTP">{appState.mask ? "••••••" : (totpCode ?? "······")}</span><span class="l-totp-left">{totpLeft}s</span></div>
              {/if}
            </div>

            <!-- RFC6238 离线 TOTP 倒计时微环（30s 同步，无假静态码） -->
            <span class="totp-ring" title="TOTP 30s" aria-label={`TOTP ${totpLeft}s`}>
              <svg width="24" height="24" viewBox="0 0 22 22" aria-hidden="true">
                <circle cx="11" cy="11" r="8" fill="none" stroke="var(--l-1)" stroke-width="1.5" />
                <circle cx="11" cy="11" r="8" fill="none" stroke="var(--gold)" stroke-width="1.5" stroke-dasharray={`${(totpFrac * 50.26).toFixed(1)} 50.26`} transform="rotate(-90 11 11)" stroke-linecap="round" />
                <text x="11" y="14.2" text-anchor="middle" font-size="12" fill="var(--t-2)" font-family="var(--font-mono)">{totpLeft}</text>
              </svg>
            </span>
            <span class="l-uses f-mono">{uses}x</span>

            <div class="l-actions row-actions-reveal">
              <button
                class="cp cp-lease"
                class:is-copied={pwdCopied}
                onclick={(e) => { e.stopPropagation(); focusZone = "ledger"; ledgerIdx = idx; void copyAccountPassword(a.id, `${a.display_name} ${t("copy_pwd")}`); }}
                aria-label={`${t("masked_copy")} · ${a.display_name} ${appState.lang === "zh" ? "密码" : "password"}`}
              >
                {#if pwdCopied}
                  <span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>
                  {#key clipboardLease.seq}<span class="ov-copy-bar" aria-hidden="true"></span>{/key}
                {:else}
                  <span class="kbd-hint f-mono">1</span>{t("copy_pwd")}
                {/if}
              </button>
              <button
                class="cp cp-lease"
                class:is-copied={totpCopied}
                onclick={(e) => { e.stopPropagation(); focusZone = "ledger"; ledgerIdx = idx; void copyTotp(a.id, "TOTP"); }}
                aria-label={`TOTP ${t("masked_copy")} · ${a.display_name}`}
                title={appState.lang === "zh" ? "RFC6238 离线 TOTP · 一键隐私复制" : "RFC6238 offline TOTP · private copy"}
              >
                {#if totpCopied}
                  <span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>
                  {#key clipboardLease.seq}<span class="ov-copy-bar" aria-hidden="true"></span>{/key}
                {:else}
                  <span class="kbd-hint f-mono">2</span>TOTP
                {/if}
              </button>
              <button
                class="cp"
                onclick={(e) => { e.stopPropagation(); openTarget({ view: "vault", entityId: a.id }); }}
                aria-label={`${a.display_name} · ${appState.lang === "zh" ? "详情" : "Detail"}`}
              ><span class="kbd-hint f-mono">3</span>{appState.lang === "zh" ? "详情" : "Open"}</button>
            </div>
          </div>
        {/each}
      </div>
    </section>

    <!-- 右翼：多主体拟态层叠卡包（互斥焦点翼） -->
    <section
      class="wallet-wing"
      class:is-focused-wing={focusZone === "wallet"}
      class:is-unfocused-wing={focusZone !== "wallet"}
      onmouseenter={() => { if (cards.length > 0) focusZone = "wallet"; }}
      aria-label={appState.lang === "zh" ? "拟态卡包" : "Mimetic card wallet"}
    >

      <!-- 拟态次级工具栏：Owner 切换 + 按住显露 -->
      <div class="sub-bar">
        <!-- Owner 分段切换（接入 VernierTabs 游标卡尺滑轨） -->
        <VernierTabs
          items={ownerTabItems}
          activeKey={activeOwner}
          onSelect={(k) => { activeOwner = k; focusZone = "wallet"; }}
          ariaLabel={appState.lang === "zh" ? "持卡主体筛选" : "Cardholder filter"}
          size="compact"
        />

        <!-- 按住显露右侧 4 格（松手或 5s 自动复掩；与卡面单击翻面解耦） -->
        {#if cards.length > 0}
          <button
            class="cp gold"
            class:is-holding={fieldsRevealed}
            onpointerdown={startFieldsReveal}
            onpointerup={endFieldsReveal}
            onpointerleave={endFieldsReveal}
            onpointercancel={endFieldsReveal}
            title={appState.lang === "zh" ? "按住显露右侧 4 格（松手/5s 复掩）· 单击实体卡面翻面查 CVV" : "Hold to reveal 4 fields (5s auto-remask) · Click card to flip for CVV"}
            aria-label={t("hold_reveal")}
            aria-pressed={fieldsRevealed}
          >{fieldsRevealed ? (appState.lang === "zh" ? "显露中" : "Revealing") : t("hold_reveal")}</button>
        {/if}
      </div>

      <!-- 卡包舞台 -->
      {#if cards.length === 0}
        <div class="wallet-empty">
          <svg width="40" height="28" viewBox="0 0 40 28" fill="none" aria-hidden="true">
            <rect class="av-emblem-path" x="1" y="1" width="38" height="26" rx="4" stroke="var(--l-g)" stroke-width="1"/>
            <line x1="1" y1="9" x2="39" y2="9" stroke="var(--l-2)" stroke-width="1"/>
            <rect x="6" y="14" width="9" height="6" rx="1" stroke="var(--gold)" stroke-width="1"/>
          </svg>
          <strong>{appState.lang === "zh" ? "尚未收录实体或虚拟银行卡" : "No cards in wallet yet"}</strong>
          <span>{appState.lang === "zh" ? "添加银行卡后可在此直接抽卡、翻面查 CVV 并按序速拷。" : "Add a card to fan, flip for CVV, and copy fields in sequence."}</span>
          <button class="btn btn-xs btn-gold" onclick={openAddCard}>
            {appState.lang === "zh" ? "+ 添加首张卡片" : "+ Add first card"}
          </button>
        </div>
      {:else}
      <div class="wallet-stage">

        <!-- 左：Stack & Draw 物理层叠实体卡 + 卡袋前唇（点击后排或滚轮抽卡，点击主卡 Lift-Flip-Settle 翻面） -->
        <div
          class="pocket-zone"
          aria-label={appState.lang === "zh" ? "实体卡堆叠" : "Physical card stack"}
          onwheel={onStackWheel}
        >
          <div class="card-stack" style={`height:${Math.max(158, 138 + Math.max(0, stack.length - 1) * 24)}px;`}>
            {#each stack as c, idx (c.id)}
              {@const isFront = activeCard !== null && c.id === activeCard.id}
              {@const depthFromFront = stack.length - 1 - idx}
              {@const yOff = idx * 24}
              {@const scaleVal = isFront ? 1 : Math.max(0.93, 1 - depthFromFront * 0.028)}
              <div
                class="stack-slot"
                class:is-front={isFront}
                class:is-tucked={!isFront}
                style={`transform: translate3d(0, ${yOff}px, 0) scale(${scaleVal}); z-index: ${idx + 1};`}
              >
                <PaymentFlipCard
                  cardId={`ov:${c.id}`}
                  label={c.display_name}
                  panDisplay={isFront && fieldsRevealed && revealedPan ? revealedPan : ""}
                  expiry={isFront && (fieldsRevealed || cardFlipped) && cardExp ? cardExp : "••/••"}
                  cvvDisplay={isFront && cardFlipped && revealedCvv ? revealedCvv : "•••"}
                  zipDisplay={isFront && (fieldsRevealed || cardFlipped) && cardZip ? cardZip : "•••••"}
                  material={matFor(c.id)}
                  physicalState={cardStateFor(c)}
                  flipped={isFront ? cardFlipped : false}
                  disabled={!isFront}
                  tucked={!isFront}
                  leaseKeyFor={(f) => overviewCardLeaseKey(c.id, f)}
                  onFlipChange={(next) => { if (isFront) onCardFlipState(next); }}
                  onDrawClick={() => { focusZone = "wallet"; endReveal(); activeCardId = c.id; }}
                  onCopyField={(field, lbl) => { focusZone = "wallet"; void copyCardField(field, lbl); }}
                />
              </div>
            {/each}
          </div>

          <!-- 卡袋前唇（物理拟态弧形 SVG） -->
          <div class="pocket-lip" aria-hidden="true">
            <svg width="100%" height="42" viewBox="0 0 240 42" preserveAspectRatio="none" style="display:block;">
              <path
                d="M0 8 Q0 2 6 2 L84 2 C98 2 102 18 120 18 C138 18 142 2 156 2 L234 2 Q240 2 240 8 L240 36 Q240 42 234 42 L6 42 Q0 42 0 36 Z"
                fill="var(--pocket-bg)" stroke="var(--pocket-edge)" stroke-width="1"
              />
              <path
                d="M8 9 Q8 5 12 5 L86 5 C97 5 103 15 120 15 C137 15 143 5 154 5 L228 5 Q232 5 232 9 L232 34 Q232 38 228 38 L12 38 Q8 38 8 34 Z"
                fill="none" stroke="var(--pocket-stitch)" stroke-width="1" stroke-dasharray="4 3"
              />
            </svg>
          </div>
        </div>

        <!-- 右：速拷区 -->
        <div class="card-ins" aria-label={appState.lang === "zh" ? "卡片字段速拷" : "Card field quick copy"}>
          <div class="card-ins-title mask-target">
            {activeCard ? `${appState.mask ? "••••••" : activeCard.display_name}` : "—"}
          </div>
          <div class="copy-grid" role="group" aria-label={appState.lang === "zh" ? "四槽顺序速拷：1 卡号 2 有效期 3 安全码 4 邮编" : "4-slot sequential copy: 1 PAN 2 EXP 3 CVV 4 ZIP"}>
            {#each copyFields as field, fIdx (field.key)}
              {@const slotCopied = activeCard !== null && isLeaseActive(cardLeaseId(activeCard.id, field.key))}
              <button
                class="cm-btn"
                class:copied={slotCopied}
                onclick={() => { focusZone = "wallet"; void copyCardField(field.kind, t(field.key)); }}
                onkeydown={onWalletKey}
                aria-label={`${t("masked_copy")} ${t(field.key)}`}
              >
                <div class="cm-label">
                  <span>{#if focusZone === "wallet"}<span class="kbd-hint f-mono">{fIdx + 1}</span>{/if}{t(field.key)}</span>
                  {#if slotCopied}
                    <span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>
                  {/if}
                </div>
                <div class="f-mono cm-val mask-target">{field.display}</div>
                {#if slotCopied}
                  {#key clipboardLease.seq}
                    <span class="ov-copy-bar" aria-hidden="true"></span>
                  {/key}
                {/if}
              </button>
            {/each}
          </div>
        </div>
      </div>
      {/if}
    </section>
  </div>

  <!-- 下半：三联行为遥测带 -->
  <section class="telemetry" aria-label={appState.lang === "zh" ? "行为遥测带" : "Behavior telemetry"}>

    <!-- 1. 60 日取用脉冲标尺 -->
    <div class="t-cell">
      <div class="t-head">
        <strong class="t-title">{t("tel_pulse")}</strong>
        <span class="f-mono t-val" style="color:var(--gold);">
          {#if focusedEntity}
            <span class="tel-focus-chip">{appState.mask ? "•••" : focusedEntity.display_name.slice(0, 10)} {focusedUses}x</span>
          {/if}
          {appState.lang === "zh" ? `今日 ${pulse[59]} 次` : `TODAY ${pulse[59]}x`}
        </span>
      </div>
      <svg width="100%" height="100%" viewBox="0 0 420 96" preserveAspectRatio="none" aria-hidden="true">
        <line x1="6" y1="84" x2="414" y2="84" stroke="var(--l-2)"/>
        {#each pulse as v, i}
          {@const x = 6 + (i / 59) * 408}
          {@const h = Math.max(4, (v / maxPulse) * 68)}
          <line
            x1={x.toFixed(1)} y1="84"
            x2={x.toFixed(1)} y2={(84 - h).toFixed(1)}
            stroke={i === 59 ? "var(--gold)" : "var(--t-4)"}
            stroke-width={i === 59 ? 2 : 1.4}
          />
        {/each}
      </svg>
    </div>

    <!-- 2. 频次 × 关联象限仪 -->
    <div class="t-cell">
      <div class="t-head">
        <strong class="t-title">{t("tel_quad")}</strong>
        <span class="f-mono t-val" style="color:var(--t-3);">30D</span>
      </div>
      <svg width="100%" height="100%" viewBox="0 0 300 104" aria-hidden="true">
        <line x1="26" y1="84" x2="286" y2="84" stroke="var(--l-2)"/>
        <line x1="26" y1="12" x2="26"  y2="84" stroke="var(--l-2)"/>
        <line x1="156" y1="12" x2="156" y2="84" stroke="var(--l-1)" stroke-dasharray="3 3"/>
        <line x1="26" y1="48" x2="286" y2="48" stroke="var(--l-1)" stroke-dasharray="3 3"/>
        <text x="284" y="98" text-anchor="end" font-size="10.5" fill="var(--t-3)" font-family="var(--font-sans)">{appState.lang === "zh" ? "高频使用 →" : "High freq →"}</text>
        <text x="32" y="16" font-size="10.5" fill="var(--t-3)" font-family="var(--font-sans)">{appState.lang === "zh" ? "高关联" : "High link"}</text>
        {#each accounts.slice(0, 8) as a, idx (a.id)}
          {@const uses = useCounts.get(a.id) ?? 0}
          {@const colSlot = idx % 4}
          {@const rowSlot = Math.floor(idx / 4)}
          {@const baseX = uses > 0 ? 44 + Math.min(200, uses * 18) : 46 + colSlot * 52}
          {@const baseY = uses > 0 ? 74 - Math.min(6, a.risk_weight_max) * 7.2 : 36 + (colSlot % 2) * 24 + rowSlot * 14}
          {@const cx = Math.max(36, Math.min(268, baseX + (uses > 0 ? (idx % 3) * 16 : 0)))}
          {@const cy = Math.max(26, Math.min(76, baseY))}
          {@const flipLeft = cx > 195}
          {@const isFocused = focusZone === "ledger" && a.id === focusedEntityId}
          {@const showLabel = isFocused || hoveredQuadId === a.id || (focusedEntityId === null && idx === 0)}
          {@const dimmed = focusZone === "ledger" && focusedEntityId !== null && !isFocused && hoveredQuadId !== a.id}
          <g
            class="tel-node"
            class:is-dim={dimmed}
            class:is-lit={isFocused || hoveredQuadId === a.id}
            role="button"
            tabindex="0"
            aria-label={appState.mask ? "•••" : a.display_name}
            onmouseenter={() => { hoveredQuadId = a.id; }}
            onmouseleave={() => { if (hoveredQuadId === a.id) hoveredQuadId = null; }}
            onfocus={() => { hoveredQuadId = a.id; }}
            onblur={() => { if (hoveredQuadId === a.id) hoveredQuadId = null; }}
            onclick={() => { focusZone = "ledger"; ledgerIdx = idx; }}
            onkeydown={(e) => { if (e.key === "Enter" || e.key === " ") { focusZone = "ledger"; ledgerIdx = idx; } }}
          >
            {#if isFocused || hoveredQuadId === a.id}
              <circle cx={cx} cy={cy} r="7.2" fill="none" stroke="var(--gold)" stroke-width="1.25" />
            {/if}
            <circle cx={cx} cy={cy} r={isFocused ? 4.4 : 3.6} fill={a.status === "banned" ? "var(--err)" : "var(--gold)"} />
            {#if showLabel}
              <text
                x={flipLeft ? cx - 4 : cx + 4}
                y={cy > 32 ? cy - 10 : cy + 16}
                text-anchor={flipLeft ? "end" : "start"}
                font-size="10.5"
                font-weight="600"
                fill="var(--t-1)"
                font-family="var(--font-sans)"
              >{appState.mask ? "•••" : a.display_name.slice(0, 14)}</text>
            {/if}
          </g>
        {/each}
      </svg>
    </div>

    <!-- 3. 枢纽承重弦流 -->
    <div class="t-cell" style="border-right:none;">
      <div class="t-head">
        <strong class="t-title">{t("tel_hub")}</strong>
        <span class="f-mono t-val" style="color:{conflicts > 0 ? 'var(--err)' : 'var(--t-3)'};">{conflicts} {appState.lang === "zh" ? "冲突" : "Conflict"}</span>
      </div>
      <svg width="100%" height="100%" viewBox="0 0 320 104" aria-hidden="true">
        <circle cx="76" cy="22" r="3" fill={conflicts > 0 ? "var(--err)" : "var(--ok)"} />
        <circle cx="76" cy="52" r="3" fill="var(--gold)" />
        <circle cx="76" cy="82" r="3" fill="var(--t-3)" />
        <text x="68" y="26" text-anchor="end" font-size="10.5" fill="var(--t-2)" font-family="var(--font-sans)">{appState.lang === "zh" ? "邮箱" : "Email"} {emailCnt}</text>
        <text x="68" y="56" text-anchor="end" font-size="10.5" fill="var(--t-2)" font-family="var(--font-sans)">{appState.lang === "zh" ? "卡源" : "Cards"} {cards.length}</text>
        <text x="68" y="86" text-anchor="end" font-size="10.5" fill="var(--t-2)" font-family="var(--font-sans)">{appState.lang === "zh" ? "节点" : "Nodes"} {proxyCnt}</text>

        <!-- 真实数据连线：核心账号连线按源数量渲染；风险冲突 = 0 时严格零连线接入 -->
        {#if emailCnt > 0 && accounts.length > 0}
          <path class="tel-chord" class:is-dim={focusZone === "wallet"} d="M 79 22 C 145 22, 165 36, 224 38" fill="none" stroke="var(--ok)" stroke-width={Math.min(3, 1.2 + emailCnt * 0.15)} />
        {/if}
        {#if cards.length > 0 && accounts.length > 0}
          <path class="tel-chord" d="M 79 52 C 148 52, 162 38, 224 38" fill="none" stroke="var(--gold)" stroke-width={focusZone === "wallet" ? Math.min(3.6, 1.8 + cards.length * 0.2) : Math.min(3.0, 1.3 + cards.length * 0.18)} />
        {/if}
        {#if proxyCnt > 0 && accounts.length > 0}
          <path class="tel-chord" class:is-dim={focusZone === "wallet"} d="M 79 82 C 145 82, 165 44, 224 38" fill="none" stroke="var(--t-3)" stroke-width={Math.min(2.6, 1.1 + proxyCnt * 0.14)} />
        {/if}
        {#if conflicts > 0}
          {#if emailCnt > 0}
            <path class="tel-chord" class:is-dim={focusZone === "wallet"} d="M 79 22 C 142 22, 162 66, 224 68" fill="none" stroke="var(--err)" stroke-width="1.2" stroke-dasharray="3 3" />
          {/if}
          {#if cards.length > 0}
            <path class="tel-chord" class:is-dim={focusZone === "ledger"} d="M 79 52 C 148 52, 162 68, 224 68" fill="none" stroke="var(--err)" stroke-width="1.4" />
          {/if}
          {#if proxyCnt > 0}
            <path class="tel-chord" class:is-dim={focusZone === "wallet"} d="M 79 82 C 145 82, 165 68, 224 68" fill="none" stroke="var(--err)" stroke-width="1.2" />
          {/if}
        {/if}

        {#if focusZone === "wallet"}
          <circle cx="76" cy="52" r="6.5" fill="none" stroke="var(--gold)" stroke-width="1.2" />
        {:else if focusedEntityId}
          <circle cx="227" cy="38" r="6.8" fill="none" stroke="var(--gold)" stroke-width="1.2" />
        {/if}
        <circle cx="227" cy="38" r="3.5" fill="var(--gold)" />
        <circle cx="227" cy="68" r={conflicts > 0 ? 3.5 : 2.5} fill={conflicts > 0 ? "var(--err)" : "var(--t-4)"} />
        <text x="236" y="42" font-size="10.5" fill="var(--t-1)" font-family="var(--font-mono)">{appState.lang === "zh" ? "核心账号" : "Accounts"} {accounts.length}</text>
        <text x="236" y="72" font-size="10.5" fill="var(--t-3)" font-family="var(--font-mono)">{appState.lang === "zh" ? "风险冲突" : "Conflicts"} {conflicts}</text>
      </svg>
    </div>
  </section>
  {/if}
</div>

<style>
/* ---- 总览二段布局 ---- */
.ov {
  display: grid;
  grid-template-rows: minmax(0, 1fr) 148px;
  height: 100%; overflow: hidden;
}
.ov-up {
  display: grid;
  grid-template-columns: 1.15fr 1.05fr;
  min-height: 0; border-bottom: 1px solid var(--l-1);
}

/* ---- 左翼：清单 ---- */
.ov-left {
  display: flex; flex-direction: column;
  min-height: 0; border-right: 1px solid var(--l-1);
}
.sub-title { font-size: 14px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); }
.sub-hint  { font-size: 12px; line-height: 1.45; color: var(--t-4); font-family: var(--font-mono); font-variant-numeric: tabular-nums; }

/* ---- 冲突源 / Cookie TTL 告警（左翼紧凑滚动区，发丝线分区） ---- */
.ov-alerts {
  flex-shrink: 0;
  max-height: 110px;
  overflow-y: auto; overflow-x: hidden;
  border-bottom: 1px solid var(--l-1);
  background: var(--bg-1);
}
.alert-row {
  display: flex; align-items: center; gap: 8px;
  padding: 5px 14px;
  border-bottom: 1px solid var(--l-1);
}
.alert-row:last-child { border-bottom: none; }
.alert-main { flex: 1; min-width: 0; display: flex; flex-direction: column; gap: 1px; }
.alert-label {
  font-size: 12px; line-height: 1.45; color: var(--t-2);
  overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
}
.alert-meta {
  display: flex; flex-wrap: wrap; gap: 0 8px;
  font-size: 12px; line-height: 1.45; color: var(--t-4);
}
.alert-meta > span { white-space: nowrap; }
.alert-date { color: var(--t-3); }
.ov-alerts .tag { font-size: 12px; flex-shrink: 0; }
.ov-alerts .cp  { font-size: 12px; flex-shrink: 0; }
.ov-alerts .cp:disabled { opacity: 0.45; cursor: not-allowed; }
.ov-alerts .cp:disabled:hover { border-color: var(--l-1); color: var(--t-3); background: transparent; }

.ledger { flex: 1; overflow-y: auto; }

.l-row {
  display: grid;
  grid-template-columns: 26px minmax(0,1fr) auto auto auto;
  align-items: center; gap: 10px;
  padding: 9px 14px;
  border-bottom: 1px solid var(--l-1);
  cursor: pointer; transition: background 0.13s;
}
.l-row:hover { background: var(--hov); }
.l-row.hit   { background: var(--act); box-shadow: inset 2px 0 0 var(--gold); }

.monogram {
  width: 24px; height: 24px;
  display: inline-flex; align-items: center; justify-content: center;
  font-family: var(--font-mono); font-size: 11.5px; font-weight: 600;
  line-height: 1; font-variant-numeric: tabular-nums; color: var(--t-2);
  border: 1px solid var(--l-2); border-radius: 2px; flex-shrink: 0;
}
.l-row.is-active .monogram { color: var(--gold); border-color: var(--gold); background: var(--act); }
.l-info  { min-width: 0; }
.l-name  { display: flex; align-items: center; gap: 6px; color: var(--t-1); font-size: 13px; font-weight: 500; }
.l-region { font-size: 12px; line-height: 1.45; font-family: var(--font-mono); font-variant-numeric: tabular-nums; color: var(--t-4); }
.l-sub   { font-size: 12px; line-height: 1.45; font-family: var(--font-mono); font-variant-numeric: tabular-nums; color: var(--t-4); }
.l-uses  { font-size: 12px; line-height: 1.45; font-family: var(--font-mono); font-variant-numeric: tabular-nums; color: var(--t-4); white-space: nowrap; }
.l-totp { font-size: 12px; line-height: 1.45; color: var(--t-1); letter-spacing: 0.08em; }
.l-totp-left { color: var(--gold); margin-left: 6px; }
.totp-ring { display: inline-flex; flex-shrink: 0; }
.l-row.cursor { background: var(--hov); }
.l-row:focus-visible, .cm-btn:focus-visible { outline: 1px solid var(--gold); outline-offset: -1px; }
.l-actions {
  display: flex; gap: 4px;
  opacity: 0; pointer-events: none;
  transition: opacity 130ms var(--ease-detent);
}
.l-row:hover .l-actions,
.l-row:focus-within .l-actions,
.l-row.is-active .l-actions,
.l-row.has-lease .l-actions {
  opacity: 1; pointer-events: auto;
}
.kbd-strip { display: inline-flex; align-items: center; gap: 4px; margin-left: 6px; }
.kbd-strip kbd {
  display: inline-flex; align-items: center; justify-content: center;
  height: 16px; padding: 0 4px; font-size: 10px; line-height: 1;
  color: var(--t-3); border: 1px solid var(--l-1); border-radius: 2px;
  background: var(--bg-2); font-family: var(--font-mono);
}

/* ---- 右翼：拟态卡包 ---- */
.wallet-wing {
  display: grid; grid-template-rows: 40px 1fr;
  min-height: 0; background: var(--bg-1); overflow: hidden;
}
.wallet-stage {
  display: grid; grid-template-columns: 256px 1fr;
  min-height: 0; overflow: hidden;
}
.pocket-zone {
  padding: 18px 18px 16px 20px;
  border-right: 1px solid var(--l-1);
  display: flex; flex-direction: column; justify-content: center; min-height: 0;
}
.card-stack { position: relative; flex: 0 0 auto; }

.ov-empty-host {
  grid-row: 1 / -1;
  display: flex;
  min-height: 0;
}
.wallet-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  text-align: center;
  gap: 8px;
  padding: 24px 20px;
}
.wallet-empty strong { font-size: 13.5px; color: var(--t-1); font-weight: 600; }
.wallet-empty span { font-size: 12px; color: var(--t-3); max-width: 300px; line-height: 1.5; }

/* 拟态卡面（3D 原地翻面 + 悬停抽卡） */
.stack-slot {
  position: absolute;
  left: 0;
  right: 0;
  top: 0;
  transform-origin: center top;
  transition: transform 280ms cubic-bezier(0.22, 1, 0.36, 1);
  will-change: transform;
}
.stack-slot.is-tucked:hover {
  filter: brightness(1.04);
}
.pocket-lip {
  position: relative; z-index: 20;
  height: 42px; margin-top: -8px;
  pointer-events: none; flex-shrink: 0;
}

/* 右：速拷区 */
.card-ins {
  padding: 10px 14px;
  display: flex; flex-direction: column; gap: 8px; overflow-y: auto;
}
.card-ins-title { font-size: 14px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); }

.copy-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 5px; }
.cm-btn {
  position: relative; overflow: hidden;
  padding: 5px 8px; border-radius: 2px;
  border: 1px solid var(--l-1); background: var(--bg-2);
  text-align: left; cursor: pointer;
  transition: background-color 140ms var(--ease-detent), border-color 140ms var(--ease-detent);
}
.cm-btn:hover { border-color: var(--l-g); background: var(--act); }
.cm-label {
  display: flex; align-items: center; justify-content: space-between; gap: 6px;
  font-size: 12px; line-height: 1.45; font-family: var(--font-mono);
  font-variant-numeric: tabular-nums; color: var(--t-3); margin-bottom: 2px;
}
.cm-btn.copied { border-color: var(--ok); }
.cm-val   { font-size: 12px; color: var(--t-1); }

/* ---- 三联遥测带 ---- */
.telemetry {
  display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(0, 0.95fr) minmax(0, 1fr);
  background: var(--bg-0);
  min-height: 0; overflow: hidden;
}
.t-cell {
  padding: 9px 18px 8px;
  border-right: 1px solid var(--l-1);
  display: flex; flex-direction: column; min-height: 0;
}
.t-head { display: flex; justify-content: space-between; align-items: center; font-size: 12px; margin-bottom: 4px; flex-shrink: 0; }
.t-title { font-size: 14px; font-weight: 600; font-family: var(--font-serif); color: var(--t-1); }
.t-val   { font-size: 12px; line-height: 1.45; font-family: var(--font-mono); font-variant-numeric: tabular-nums; }

/* R5.1.1 · 互斥焦点翼聚光 + 非活动翼键帽隐藏 + 全局剪贴板零跳动按钮 */
.is-focused-wing > .sub-bar {
  box-shadow: inset 0 1.5px 0 var(--gold);
}
.kbd-hint {
  display: inline-flex; align-items: center; justify-content: center;
  min-width: 15px; height: 15px; padding: 0 3px; margin-right: 4px;
  font-size: 10px; line-height: 1; color: var(--t-3);
  border: 1px solid var(--l-2); border-radius: 2px;
  vertical-align: middle;
  transition: opacity 140ms var(--ease-detent), color 140ms var(--ease-detent), border-color 140ms var(--ease-detent);
}
.is-focused-wing .l-row.is-active .kbd-hint,
.is-focused-wing .cm-btn .kbd-hint {
  color: var(--gold);
  border-color: var(--gold);
  background: var(--act);
  font-weight: 600;
}
.is-unfocused-wing .kbd-hint {
  opacity: 0;
  border-color: transparent;
}
.l-row { position: relative; overflow: hidden; }
.l-actions .cp { white-space: nowrap; }
.cp-lease {
  position: relative;
  overflow: hidden;
  min-width: 62px;
  justify-content: center;
}
.cp-lease.is-copied {
  border-color: var(--ok);
  color: var(--ok);
}
.lease-tick {
  color: var(--ok);
  font-weight: 600;
  font-variant-numeric: tabular-nums;
  white-space: nowrap;
}

@keyframes ov-drain {
  from { transform: scaleX(1); }
  to   { transform: scaleX(0); }
}
.ov-copy-bar {
  position: absolute; left: 0; right: 0; bottom: 0; height: 1.5px;
  background: var(--ok);
  transform-origin: left center;
  pointer-events: none;
  animation: ov-drain 30s linear forwards;
}

.tel-focus-chip {
  display: inline-block; margin-right: 8px; padding: 0 5px;
  border: 1px solid var(--l-2); border-radius: 2px;
  color: var(--t-2); font-size: 11px; white-space: nowrap;
}
.tel-node, .tel-chord { transition: opacity 140ms var(--ease-detent); }
.tel-node.is-dim  { opacity: 0.78; }
.tel-node.is-lit  { opacity: 1; }
.tel-chord.is-dim { opacity: 0.34; }

/* 日间版报纸×安德森：拟态卡面改为 0px 模糊硬墨边投影 */

:global(html[data-theme="light"]) .l-row.is-active {
  box-shadow: inset 3px 0 0 var(--gold);
}

@media (prefers-reduced-motion: reduce) {
  .stack-slot, .tel-node, .tel-chord, .cm-btn { transition: none !important; }
  .ov-copy-bar { animation: none !important; }
}
</style>
