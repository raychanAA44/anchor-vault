<!-- Anchor Vault v4.4 · 总览视图（S1）
     视觉权威源：mm4.4..html Overview 段
     布局：二段式 grid-rows(1fr / 158px)
       上半：左翼无框清单 (1.15fr) + 右翼拟态卡包 (1.05fr)
       下半：三联行为遥测带
     P1A-FE-WIRE：全量接真实 vaultStore，0 假数据；空库诚实空态。
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    getEntity,
    listEntities,
    refreshOverview,
    revealSecret,
    recordUsageEvent,
  } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";

  // ---- 本地 UI 状态 ----
  let activeOwner = $state("all");
  let activeCardId = $state<string | null>(null);
  let revealing = $state(false);
  let revealedPan = $state<string | null>(null);
  let revealedCvv = $state<string | null>(null);
  let cardExp = $state<string | null>(null);
  let cardZip = $state<string | null>(null);

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const entities = $derived(vaultStore.entities);
  const overview = $derived(vaultStore.overview);

  const accounts = $derived(
    entities.filter((e) => e.entity_type === "platform_account" || e.entity_type === "cloud_account"),
  );
  const cards = $derived.by(() => {
    const list = entities.filter((e) => e.entity_type === "card");
    if (activeOwner === "all") return list;
    const ownerIds = entities
      .filter((e) => e.entity_type === "identity" && e.id === activeOwner)
      .map((e) => e.id);
    void ownerIds;
    // 持卡主体：卡详情 holder_identity_id 需 getEntity；列表先按全部展示，详情就绪后过滤
    return list;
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

  function matFor(id: string): string {
    const mats = ["mat-carbon", "mat-obsidian", "mat-forest"];
    let h = 0;
    for (const ch of id) h = (h * 31 + ch.charCodeAt(0)) % 997;
    return mats[h % mats.length];
  }
  function codeFor(name: string): string {
    const clean = name.replace(/[^A-Za-z]/g, "").toUpperCase();
    return (clean.slice(0, 2) || "··").padEnd(2, "·");
  }

  onMount(() => {
    if (hasTauriRuntime()) {
      void listEntities({}).catch(() => {});
      void refreshOverview().catch(() => {});
    }
  });

  // ---- 隐私复制（高敏字段经 revealSecret 解封，用后即清） ----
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
      const plain = await revealSecret({ cold_blob_id: blobId, target_entity_id: entityId, target_field: field });
      const text = plain.plaintext;
      await navigator.clipboard?.writeText(text).catch(() => {});
      showToast(`${t("copied")}: ${label}`);
      try {
        await recordUsageEvent({ action, target_entity_id: entityId, target_field: field, context: "overview" });
      } catch { /* 遥测失败不打断复制 */ }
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
      await navigator.clipboard?.writeText(v).catch(() => {});
      showToast(`${t("copied")}: ${label}`);
      return;
    }
    if (kind === "zip") {
      if (!cardZip) { showToast(appState.lang === "zh" ? "暂无邮编" : "No postal code"); return; }
      await navigator.clipboard?.writeText(cardZip).catch(() => {});
      showToast(`${t("copied")}: ${label}`);
      return;
    }
    try {
      const detail = await getEntity(activeCard.id);
      const attrs = detail?.entity.attributes;
      if (!attrs || attrs.kind !== "card") return;
      const ref = kind === "pan" ? attrs.pan_ref : attrs.cvv_ref;
      await copySecret(ref?.cold_blob_id, activeCard.id, kind, kind === "pan" ? "card_pan_copy" : "cvv_copy", label);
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
      <div class="ledger" role="list">
        {#each accounts as a (a.id)}
          {@const uses = useCounts.get(a.id) ?? 0}
          <div
            class="l-row"
            class:hit={activeCard !== null && a.id === activeCard.id}
            role="listitem"
          >
            <!-- 字母印章 -->
            <span class="monogram" aria-hidden="true">{codeFor(a.display_name)}</span>

            <!-- 名称 + 状态 -->
            <div class="l-info">
              <div class="l-name">
                <span>{appState.mask ? "••••••" : a.display_name}</span>
                {#if a.region_code}<span class="l-region f-mono">{a.region_code}</span>{/if}
                {#if a.status === "banned"}
                  <span class="dot-err" title={t("risk_banned")}></span>
                {:else if a.status === "expiring" || a.status === "appealing" || a.status === "risk_hold"}
                  <span class="dot-warn" title={t("risk_dormant")}></span>
                {/if}
              </div>
              <div class="l-sub">{a.entity_type} · {(a.group_ids ?? []).join(", ")}</div>
            </div>

            <!-- 使用次数 -->
            <span class="l-uses f-mono">{uses}x</span>

            <!-- 速拷按钮 -->
            <div class="l-actions">
              <button
                class="cp"
                onclick={() => copyAccountPassword(a.id, `${a.display_name} ${t("copy_pwd")}`)}
                aria-label={`${t("masked_copy")} · ${a.display_name} 密码`}
              >{t("copy_pwd")}</button>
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
                fill="var(--pocket-bg)" stroke="var(--pocket-edge)"
              />
            </svg>
          </div>
        </div>

        <!-- 右：速拷区 -->
        <div class="card-ins" aria-label="卡片字段速拷">
          <div class="card-ins-title">
            {activeCard ? `${appState.mask ? "••••••" : activeCard.display_name}` : "—"}
          </div>
          <div class="copy-grid">
            {#each copyFields as field (field.key)}
              <button
                class="cm-btn"
                onclick={() => copyCardField(field.kind, t(field.key))}
                aria-label={`${t("masked_copy")} ${t(field.key)}`}
              >
                <div class="cm-label">{t(field.key)}</div>
                <div class="f-mono cm-val">{field.display}</div>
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
        <span class="f-mono t-val" style="color:var(--err);">{conflicts} Conflict</span>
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
.sub-title { font-weight: 600; color: var(--t-1); font-size: 12px; }
.sub-hint  { font-size: 11px; color: var(--t-4); }

.ledger { flex: 1; overflow-y: auto; }

.l-row {
  display: grid;
  grid-template-columns: 26px 1fr auto auto;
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
  font-family: var(--font-mono); font-size: 10px; color: var(--t-3);
  border: 1px solid var(--l-1); border-radius: 2px; flex-shrink: 0;
}
.l-info  { min-width: 0; }
.l-name  { display: flex; align-items: center; gap: 6px; color: var(--t-1); font-weight: 500; }
.l-region { font-size: 10px; color: var(--t-4); }
.l-sub   { font-size: 11px; color: var(--t-4); }
.l-uses  { font-size: 11px; color: var(--t-4); white-space: nowrap; }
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
  border-radius: 10px; padding: 11px 13px;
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

/* 三种材质 */
.mat-obsidian {
  background: linear-gradient(135deg, #1E1C18 0%, #11100E 65%, #1A1712 100%);
  border: 1px solid rgba(202,168,98,0.42); color: #F2EDE2;
}
.mat-carbon {
  background: linear-gradient(135deg, #222226 0%, #121215 65%, #1D1D22 100%);
  border: 1px solid rgba(180,180,195,0.28); color: #ECECEF;
}
.mat-forest {
  background: linear-gradient(135deg, #172B24 0%, #0E1B16 68%, #1D352C 100%);
  border: 1px solid rgba(110,185,150,0.32); color: #E6F2EC;
}

.card-head  { display: flex; justify-content: space-between; font-size: 12px; font-weight: 600; }
.card-bank  { font-size: 12px; font-weight: 600; }
.card-last4 { font-size: 10.5px; opacity: 0.8; }
.card-num   { font-size: 12.5px; letter-spacing: 0.1em; }
.card-footer {
  display: flex; justify-content: space-between;
  font-size: 10px; opacity: 0.85;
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
.card-ins-title { font-size: 13px; font-weight: 600; color: var(--t-1); }

.copy-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 5px; }
.cm-btn {
  padding: 5px 8px; border-radius: 2px;
  border: 1px solid var(--l-1); background: var(--bg-2);
  text-align: left; cursor: pointer; transition: all 0.13s;
}
.cm-btn:hover { border-color: var(--l-g); background: var(--act); }
.cm-label { font-size: 10px; color: var(--t-4); margin-bottom: 2px; }
.cm-val   { font-size: 11.5px; color: var(--t-1); }

/* ---- 三联遥测带 ---- */
.telemetry {
  display: grid; grid-template-columns: 1.35fr 0.95fr 1fr;
  background: var(--bg-0);
  min-height: 0;
}
.t-cell {
  padding: 9px 18px 8px;
  border-right: 1px solid var(--l-1);
  display: flex; flex-direction: column; min-height: 0;
}
.t-head { display: flex; justify-content: space-between; align-items: center; font-size: 11.5px; margin-bottom: 4px; flex-shrink: 0; }
.t-title { color: var(--t-1); }
.t-val   { font-size: 11px; }
</style>
