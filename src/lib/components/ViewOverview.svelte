<!-- Anchor Vault v4.4 · 总览视图（S1）
     视觉权威源：mm4.4..html Overview 段
     布局：二段式 grid-rows(1fr / 158px)
       上半：左翼无框清单 (1.15fr) + 右翼拟态卡包 (1.05fr)
       下半：三联行为遥测带
     P1A-FE-WIRE：全量接真实 vaultStore，0 假数据；空库诚实空态。
-->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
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
  import { t } from "../i18n";
  import { openTarget } from "../stores/navigationStore.svelte";
  import type { OverviewConflictItem } from "../types";

  // ---- 本地 UI 状态 ----
  let activeOwner = $state("all");
  let activeCardId = $state<string | null>(null);
  let revealing = $state(false);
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
  let copiedSlot = $state<string | null>(null);
  let ledgerIdx = $state(0);
  let copyTimer: ReturnType<typeof setTimeout> | null = null;

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const entities = $derived(vaultStore.entities);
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

  function matFor(id: string): string {
    const mats = ["mat-obsidian", "mat-carbon", "mat-forest", "mat-burgundy", "mat-navy", "mat-bronze", "mat-slate", "mat-parchment"];
    let h = 0;
    for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) % 997;
    return mats[h % mats.length];
  }
  function codeFor(name: string): string {
    const clean = name.replace(/[^A-Za-z]/g, "").toUpperCase();
    return (clean.slice(0, 2) || "··").padEnd(2, "·");
  }

  function markCopied(slot: string) {
    copiedSlot = slot;
    if (copyTimer) clearTimeout(copyTimer);
    copyTimer = setTimeout(() => { copiedSlot = null; }, 1400);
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
      if (totpAccountId !== accountId || !totpCode) await loadTotpFor(accountId);
      if (!totpCode || totpAccountId !== accountId) { showToast(appState.lang === "zh" ? "该账号无 TOTP" : "No TOTP for this account"); return; }
      let freshAt = 0; // 与 fresh 同步的取码时刻（0 = 未重新派生，不改周期标记）
      const fresh = await (async () => {
        const d = await getEntity(accountId);
        const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
        const ref = attrs?.["totp_secret_ref"] as { cold_blob_id?: string } | undefined;
        if (!ref?.cold_blob_id) return totpCode;
        const r = await revealSecret({ cold_blob_id: ref.cold_blob_id, target_entity_id: accountId, target_field: "totp" });
        freshAt = Date.now();
        return await deriveTotp(r.plaintext, freshAt);
      })();
      const res = await privateCopy({ text: fresh, target_entity_id: accountId, target_field: "totp", action: "totp_copy", kind: "totp_copy", context: "overview" }, `${t("copied")}: ${label}`);
      if (res) { totpCode = fresh; if (freshAt > 0) totpStep = Math.floor(freshAt / 1000 / 30); }
    } catch { showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed"); }
  }

  function onLedgerKey(e: KeyboardEvent, idx: number, accountId: string) {
    const tag = (e.target as HTMLElement | null)?.tagName ?? "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const next = e.key === "ArrowDown" ? Math.min(accounts.length - 1, idx + 1) : Math.max(0, idx - 1);
      ledgerIdx = next;
      const el = document.querySelectorAll(".ledger .l-row")[next] as HTMLElement | undefined;
      el?.focus();
    } else if (e.key === "1") {
      e.preventDefault();
      void copyAccountPassword(accountId, `${accountId} ${t("copy_pwd")}`);
    } else if (e.key === "2") {
      e.preventDefault();
      void copyTotp(accountId, "TOTP");
    } else if (e.key === "3") {
      e.preventDefault();
      void loadTotpFor(accountId);
    }
  }

  function onWalletKey(e: KeyboardEvent) {
    const tag = (e.target as HTMLElement | null)?.tagName ?? "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
    if (e.key === "1") { e.preventDefault(); void copyCardField("pan", t("c_num")); }
    else if (e.key === "2") { e.preventDefault(); void copyCardField("exp", t("c_exp")); }
    else if (e.key === "3") { e.preventDefault(); void copyCardField("cvv", t("c_cvv")); }
    else if (e.key === "4") { e.preventDefault(); void copyCardField("zip", t("c_zip")); }
  }

  // 持卡主体水合：仅在 Tauri 下按需 getEntity，entities 清空即重置
  $effect(() => {
    const list = entities.filter((e) => e.entity_type === "card");
    if (list.length === 0) {
      if (Object.keys(cardHolder).length > 0) cardHolder = {};
      return;
    }
    if (!hasTauriRuntime() || appState.mask) return;
    let cancelled = false;
    void (async () => {
      for (const c of list) {
        if (cancelled) return;
        if (cardHolder[c.id] !== undefined) continue;
        try {
          const d = await getEntity(c.id);
          if (cancelled) return;
          const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
          const hid = typeof attrs?.["holder_identity_id"] === "string" ? String(attrs["holder_identity_id"]) : "";
          cardHolder = { ...cardHolder, [c.id]: hid || undefined };
        } catch { /* 保持未知，不过滤 */ }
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
  onDestroy(() => {
    if (copyTimer) clearTimeout(copyTimer);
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

  function startReveal() {
    if (appState.mask || !activeCard) return;
    revealing = true;
    void loadCardSecrets(activeCard.id);
  }
  function endReveal() {
    revealing = false;
    revealedPan = null;
    revealedCvv = null;
  }

  const copyFields = $derived.by(() => {
    if (!activeCard) return [];
    const last4 = activeCard.display_name.slice(-4);
    return [
      { key: "c_num", kind: "pan" as const, display: revealing && revealedPan ? revealedPan : `•••• •••• •••• ${last4}` },
      { key: "c_exp", kind: "exp" as const, display: revealing && cardExp ? cardExp : "••/••" },
      { key: "c_cvv", kind: "cvv" as const, display: revealing && revealedCvv ? revealedCvv : "•••" },
      { key: "c_zip", kind: "zip" as const, display: cardZip ?? "•••••" },
    ];
  });

  async function copyCardField(kind: "pan" | "exp" | "cvv" | "zip", label: string) {
    if (!activeCard) return;
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    if (kind === "exp") {
      if (!cardExp) await loadCardSecrets(activeCard.id);
      const v = cardExp ?? (revealing ? cardExp : null);
      if (!v) { showToast(appState.lang === "zh" ? "暂无有效期" : "No expiry"); return; }
      await privateCopy({ text: v, target_entity_id: activeCard.id, target_field: "exp", action: "private_copy", context: "overview" }, `${t("copied")}: ${label}`);
      markCopied("c_exp");
      return;
    }
    if (kind === "zip") {
      if (!cardZip) { showToast(appState.lang === "zh" ? "暂无邮编" : "No postal code"); return; }
      await privateCopy({ text: cardZip, target_entity_id: activeCard.id, target_field: "postal", action: "address_copy", context: "overview" }, `${t("copied")}: ${label}`);
      markCopied("c_zip");
      return;
    }
    try {
      const detail = await getEntity(activeCard.id);
      const attrs = detail?.entity.attributes;
      if (!attrs || attrs.kind !== "card") return;
      const ref = kind === "pan" ? attrs.pan_ref : attrs.cvv_ref;
      await copySecret(ref?.cold_blob_id, activeCard.id, kind, kind === "pan" ? "card_pan_copy" : "cvv_copy", label);
      markCopied(kind === "pan" ? "c_num" : "c_cvv");
    } catch {
      showToast(appState.lang === "zh" ? "解封失败" : "Reveal failed");
    }
  }
</script>

<!-- 总览二段式容器 -->
<div class="ov">
  {#if !isPreview && entities.length === 0}
    <div class="ov-empty" role="status">
      <strong>{appState.lang === "zh" ? "暂无资产 · 从注册台开始" : "No assets yet · start at Register"}</strong>
      <span>{appState.lang === "zh" ? "当前库为空，前往注册台新建第一条资产，或去资产库查看。" : "Library is empty. Create your first asset at Register or visit Vault."}</span>
      <div class="ov-empty-actions">
        <button class="btn btn-xs" onclick={() => { appState.page = "register"; }}>{appState.lang === "zh" ? "前往注册台" : "Go Register"}</button>
        <button class="btn btn-xs" onclick={() => { appState.page = "vault"; }}>{appState.lang === "zh" ? "前往资产库" : "Go Vault"}</button>
      </div>
    </div>
  {:else}
  <!-- 上半：左翼清单 + 右翼拟态卡包 -->
  <div class="ov-up">

    <!-- 左翼：无框印刷清单 -->
    <section class="ov-left" aria-label={t("qa_title")}>
      <div class="sub-bar">
        <span class="sub-title">{t("qa_title")}</span>
        <span class="sub-hint">{t("qa_sub")}</span>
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
                  <span>{alert.entity_type}</span>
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
          <div
            class="l-row"
            class:hit={activeCard !== null && a.id === activeCard.id}
            class:cursor={ledgerIdx === idx}
            role="option"
            aria-selected={ledgerIdx === idx}
            tabindex="0"
            onkeydown={(e) => onLedgerKey(e, idx, a.id)}
            onfocus={() => { ledgerIdx = idx; if (!appState.mask) void loadTotpFor(a.id); }}
            onclick={() => { ledgerIdx = idx; if (!appState.mask) void loadTotpFor(a.id); }}
          >
            <!-- 字母印章 -->
            <span class="monogram" aria-hidden="true">{codeFor(a.display_name)}</span>

            <!-- L3 主名 + 语义形状（非颜色冗余） -->
            <div class="l-info">
              <div class="l-name">
                <span>{appState.mask ? "••••••" : a.display_name}</span>
                {#if a.region_code}<span class="l-region f-mono">{a.region_code}</span>{/if}
                {#if a.status === "banned"}
                  <span class="stat-ico" title={t("risk_banned")} aria-label={t("risk_banned")}><svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M12 4 L21 20 H3 Z" fill="var(--err)" stroke="var(--err)" stroke-width="1.25" stroke-linejoin="round" /><line x1="12" y1="10" x2="12" y2="14" stroke="var(--bg-0)" stroke-width="1.6" stroke-linecap="round" /><circle cx="12" cy="17" r="1" fill="var(--bg-0)" /></svg></span>
                {:else if a.status === "expiring" || a.status === "appealing" || a.status === "risk_hold"}
                  <span class="stat-ico" title={t("risk_dormant")} aria-label={t("risk_dormant")}><svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true"><rect x="6.5" y="6.5" width="11" height="11" transform="rotate(45 12 12)" fill="none" stroke="var(--warn)" stroke-width="1.25" stroke-dasharray="3 2" /></svg></span>
                {:else}
                  <span class="stat-ico" title={t("risk_ok")} aria-label={t("risk_ok")}><svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" /></svg></span>
                {/if}
              </div>
              <!-- L5 频次 / 地区：12px mono tabular-nums -->
              <div class="l-sub f-mono">{a.entity_type} · {(a.group_ids ?? []).join(", ") || "—"} · {uses}x</div>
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

            <!-- 速拷按钮 -->
            <div class="l-actions">
              <button
                class="cp"
                onclick={() => copyAccountPassword(a.id, `${a.display_name} ${t("copy_pwd")}`)}
                aria-label={`${t("masked_copy")} · ${a.display_name} 密码`}
              >{t("copy_pwd")}</button>
              <button
                class="cp"
                onclick={() => void copyTotp(a.id, "TOTP")}
                aria-label={`TOTP ${t("masked_copy")} · ${a.display_name}`}
                title="RFC6238 离线 TOTP · 一键隐私复制"
              >TOTP</button>
            </div>
          </div>
        {/each}
      </div>
    </section>

    <!-- 右翼：多主体拟态层叠卡包 -->
    <section class="wallet-wing" aria-label="拟态卡包">

      <!-- 拟态次级工具栏：Owner 切换 + 按住显露 -->
      <div class="sub-bar">
        <!-- Owner 分段切换 -->
        <div class="seg" role="tablist" aria-label="持卡主体筛选">
          <button
            class="seg-b"
            class:on={activeOwner === "all"}
            role="tab"
            aria-selected={activeOwner === "all"}
            onclick={() => { activeOwner = "all"; }}
          >{t("all_cards")} ({cards.length})</button>
          {#each identities as id (id.id)}
            <button
              class="seg-b"
              class:on={activeOwner === id.id}
              role="tab"
              aria-selected={activeOwner === id.id}
              onclick={() => { activeOwner = id.id; }}
            >{appState.mask ? "••••••" : id.display_name}</button>
          {/each}
        </div>

        <!-- 按住显露 -->
        <button
          class="cp gold"
          onmousedown={startReveal}
          onmouseup={endReveal}
          onmouseleave={endReveal}
          ontouchstart={startReveal}
          ontouchend={endReveal}
          aria-label={t("hold_reveal")}
        >{t("hold_reveal")}</button>
      </div>

      <!-- 卡包舞台 -->
      <div class="wallet-stage">

        <!-- 左：层叠实体卡 + 卡袋前唇 -->
        <div class="pocket-zone" aria-label="实体卡堆叠">
          <div class="card-stack">
            {#each stack as c, idx (c.id)}
              {@const isFront = activeCard !== null && c.id === activeCard.id}
              <div
                class="phys-card {matFor(c.id)}"
                class:tucked={!isFront}
                style="top:{idx * 24}px; z-index:{idx + 1};"
                onclick={() => { activeCardId = c.id; }}
                role="button"
                tabindex="0"
                aria-label="{c.display_name}"
                onkeydown={(e) => { if (e.key === "Enter" || e.key === " ") activeCardId = c.id; }}
              >
                <!-- 卡头 -->
                <div class="card-head">
                  <span class="card-bank">{appState.mask ? "••••••" : c.display_name}</span>
                  <span class="f-mono card-last4">*{c.display_name.slice(-4)}</span>
                </div>
                <!-- 45° 切角 EMV 芯片（线性 1.25px，无渐变） -->
                <svg class="emv" width="34" height="26" viewBox="0 0 34 26" fill="none" aria-hidden="true">
                  <polygon points="6,1 28,1 33,6 33,20 28,25 6,25 1,20 1,6" fill="none" stroke="currentColor" stroke-width="1.25" stroke-linejoin="round" />
                  <line x1="1" y1="9" x2="33" y2="9" stroke="currentColor" stroke-width="1" />
                  <line x1="1" y1="17" x2="33" y2="17" stroke="currentColor" stroke-width="1" />
                  <line x1="12" y1="1" x2="12" y2="9" stroke="currentColor" stroke-width="1" />
                  <line x1="12" y1="17" x2="12" y2="25" stroke="currentColor" stroke-width="1" />
                  <line x1="22" y1="1" x2="22" y2="9" stroke="currentColor" stroke-width="1" />
                  <line x1="22" y1="17" x2="22" y2="25" stroke="currentColor" stroke-width="1" />
                </svg>
                {#if isFront}
                  <!-- 卡号（高敏字段：常态遮码，按住显露） -->
                  <div class="f-mono card-num">
                    {revealing && revealedPan ? revealedPan : `•••• •••• •••• ${c.display_name.slice(-4)}`}
                  </div>
                  <!-- 效期 + CVV -->
                  <div class="card-footer f-mono">
                    <span>EXP {revealing && cardExp ? cardExp : "••/••"}</span>
                    <span>CVV {revealing && revealedCvv ? revealedCvv : "•••"}</span>
                  </div>
                {/if}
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
        <div class="card-ins" aria-label="卡片字段速拷">
          <div class="card-ins-title">
            {activeCard ? `${appState.mask ? "••••••" : activeCard.display_name}` : "—"}
          </div>
          <div class="copy-grid" role="group" aria-label="4-slot sequential copy: 1 PAN 2 EXP 3 CVV 4 ZIP">
            {#each copyFields as field (field.key)}
              <button
                class="cm-btn"
                class:copied={copiedSlot === field.key}
                onclick={() => copyCardField(field.kind, t(field.key))}
                onkeydown={onWalletKey}
                aria-label={`${t("masked_copy")} ${t(field.key)}`}
              >
                <div class="cm-label">{t(field.key)} · {field.key === "c_num" ? "1" : field.key === "c_exp" ? "2" : field.key === "c_cvv" ? "3" : "4"}</div>
                <div class="f-mono cm-val">
                  {#if copiedSlot === field.key}
                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true" style="vertical-align:-1px;"><path d="M5 12.5 L10 17.5 L19 7" fill="none" stroke="var(--ok)" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" /></svg>
                  {/if}
                  {field.display}
                </div>
              </button>
            {/each}
          </div>
        </div>
      </div>
    </section>
  </div>

  <!-- 下半：三联行为遥测带 -->
  <section class="telemetry" aria-label="行为遥测带">

    <!-- 1. 60 日取用脉冲标尺 -->
    <div class="t-cell">
      <div class="t-head">
        <strong class="t-title">{t("tel_pulse")}</strong>
        <span class="f-mono t-val" style="color:var(--gold);">TODAY {pulse[59]}x</span>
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
        <span class="f-mono t-val" style="color:var(--t-4);">30D</span>
      </div>
      <svg width="100%" height="100%" viewBox="0 0 280 96" aria-hidden="true">
        <line x1="18" y1="82" x2="268" y2="82" stroke="var(--l-2)"/>
        <line x1="18" y1="10" x2="18"  y2="82" stroke="var(--l-2)"/>
        {#each accounts as a}
          {@const uses = useCounts.get(a.id) ?? 0}
          <circle
            cx={24 + Math.min(230, uses * 5)}
            cy={78 - Math.min(6, a.risk_weight_max) * 10}
            r="3.6"
            fill={a.status === "banned" ? "var(--err)" : "var(--gold)"}
          />
        {/each}
      </svg>
    </div>

    <!-- 3. 枢纽承重弦流 -->
    <div class="t-cell" style="border-right:none;">
      <div class="t-head">
        <strong class="t-title">{t("tel_hub")}</strong>
        <span class="f-mono t-val" style="color:{conflicts > 0 ? 'var(--err)' : 'var(--t-3)'};">{conflicts} Conflict</span>
      </div>
      <svg width="100%" height="100%" viewBox="0 0 300 96" aria-hidden="true">
        <path d="M 88 24 C 150 24, 150 24, 212 24" fill="none" stroke={conflicts > 0 ? "var(--err)" : "var(--l-2)"}  stroke-width="1.4" stroke-dasharray="4 3"/>
        <path d="M 88 48 C 150 48, 150 48, 212 48" fill="none" stroke="var(--gold)" stroke-width="1.4"/>
        <path d="M 88 72 C 150 72, 150 72, 212 72" fill="none" stroke="var(--l-2)" stroke-width="1.4"/>
      </svg>
    </div>
  </section>
  {/if}
</div>

<style>
/* ---- 总览二段布局 ---- */
.ov {
  display: grid;
  grid-template-rows: 1fr 158px;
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
  font-family: var(--font-mono); font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; color: var(--t-3);
  border: 1px solid var(--l-1); border-radius: 2px; flex-shrink: 0;
}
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
.l-actions { display: flex; gap: 4px; }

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
  padding: 10px 14px 10px 18px;
  border-right: 1px solid var(--l-1);
  display: flex; flex-direction: column; min-height: 0;
}
.card-stack { position: relative; flex: 1; min-height: 0; }

/* 拟态卡面 */
.phys-card {
  position: absolute; left: 0; right: 0; height: 132px;
  border-radius: 10px; padding: 12px 13px;
  cursor: pointer; user-select: none;
  display: flex; flex-direction: column; justify-content: space-between;
  box-shadow:
    inset 0 1px 0 rgba(255,255,255,0.22),
    0 -4px 14px rgba(0,0,0,0.55),
    0 6px 16px rgba(0,0,0,0.4);
  transition: transform 0.24s ease, top 0.24s ease;
  overflow: hidden;
}
.phys-card:focus-visible { outline: 1.5px solid var(--gold); outline-offset: 2px; }
.tucked:hover { transform: translateY(-7px); }

/* 八种实色哑光工艺材质（零渐变 · 顶部 1px 高光棱线 · 层叠阴影由 .phys-card 统一承载） */
.mat-obsidian { background: #1C1915; border: 1px solid rgba(202,168,98,0.42); color: #F2EDE2; }
.mat-carbon { background: #232327; border: 1px solid rgba(180,180,195,0.30); color: #ECECEF; }
.mat-forest { background: #1B2E27; border: 1px solid rgba(110,185,150,0.34); color: #E6F2EC; }
.mat-burgundy { background: #2E1D20; border: 1px solid rgba(224,107,107,0.38); color: #F3E6E4; }
.mat-navy { background: #1C2431; border: 1px solid rgba(150,170,200,0.36); color: #E6ECF3; }
.mat-bronze { background: #2B2117; border: 1px solid rgba(202,168,98,0.50); color: #F0E6D2; }
.mat-slate { background: #27292E; border: 1px solid rgba(180,180,195,0.32); color: #E9E9EC; }
.mat-parchment { background: #E7DFCF; border: 1px solid rgba(60,50,35,0.45); color: #1C1A16; }

.card-head  { display: flex; justify-content: space-between; font-size: 12px; font-weight: 600; }
.card-bank  { font-size: 12px; font-weight: 600; }
.card-last4 { font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; opacity: 0.85; }
.emv { color: inherit; opacity: 0.9; margin: 2px 0; }
.card-num   { font-size: 12.5px; letter-spacing: 0.1em; }
.card-footer {
  display: flex; justify-content: space-between;
  font-size: 12px; line-height: 1.45; font-variant-numeric: tabular-nums; opacity: 0.9;
}

/* 卡袋前唇 */
.pocket-lip {
  position: relative; z-index: 20;
  height: 42px; margin-top: -22px;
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
  padding: 5px 8px; border-radius: 2px;
  border: 1px solid var(--l-1); background: var(--bg-2);
  text-align: left; cursor: pointer; transition: all 0.13s;
}
.cm-btn:hover { border-color: var(--l-g); background: var(--act); }
.cm-label { font-size: 12px; line-height: 1.45; font-family: var(--font-mono); font-variant-numeric: tabular-nums; color: var(--t-4); margin-bottom: 2px; }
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
</style>
