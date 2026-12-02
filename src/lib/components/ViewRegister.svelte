<!-- Anchor Vault v4.4 · 注册台视图（S3）
     布局/交互参照：注册区.html（v4.3）
     视觉 Token 参照：mm4.4..html（v4.4，含 --ivory / --pocket-* 变量）
     规格书：CH-03 §3.3
     P1A-FE-WIRE：全量接真实 vaultStore，0 假数据；OTP 初始 null，无命中隐藏。

     布局：左右二分（1.04fr / 1fr）
       左翼：6 类常驻可勾选资产底座 + 风险三梯队选择器 + IP 健康体检仪表 + 联N透视徽标
       右翼：预填清单 + 密码策略切换 + OTP 被动展示条 + 3秒关联边核对摘要 + 确认入库
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listEntities,
    listGroups,
    listIpSnapshots,
    listMailMessages,
    getEntity,
    preflightScore,
    saveRegistrationDraft,
    commitRegistration,
    sealSecret,
    revealSecret,
    refreshOverview,
    refreshGraphProjection,
  } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";
  import type { EntitySummary } from "../types";

  // ---- 注册台 UI 状态 ----
  let platform = $state("Oracle Cloud");
  let regGroup = $state("");
  let source = $state<"manual"|"rule"|"ai">("manual");
  let authMode = $state<"password"|"google"|"github"|"passkey">("password");
  let pwdMode = $state<"habit"|"phrase"|"random">("habit");
  let isFullPreset = $state(true);

  // 6 类勾选状态（永不隐藏任何块）
  let checked = $state({ email: true, phone: true, proxy: true, id: true, card: true, addr: true });

  // 6 类当前选中槽位（真实 entity id，无则 ""）
  let slots = $state({ email: "", phone: "", proxy: "", id: "", card: "", addr: "" });

  // 账单地址联动：默认随卡账单锁定
  let addrLockedToCard = $state(true);

  // 展开选择器
  let expandedSlot = $state<string|null>(null);

  // 被动 OTP 条：初始 null，无真实命中隐藏渲染
  let liveOtp = $state<{ code: string; from: string } | null>(null);

  // 确认入库摘要弹出
  let showConfirm = $state(false);

  // [临时] 勾选与归档语义
  let tempMarks = $state({ email: false, phone: false, proxy: false, id: false, card: false, addr: false });
  let archiveTemp = $state(true);

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const entities: EntitySummary[] = $derived(vaultStore.entities);
  const groups = $derived(vaultStore.groups);
  const preflight = $derived(vaultStore.preflight);
  let ipSnaps = $state<Array<{ id: string; exact_ip: string; cidr: string; country_code: string; risk_score: number }>>([]);

  function byType(type: string): EntitySummary[] {
    return entities.filter((e) => e.entity_type === type);
  }
  const emails = $derived(byType("email"));
  const phones = $derived(byType("phone"));
  const proxies = $derived(byType("proxy_node"));
  const identities = $derived(byType("identity"));
  const cards = $derived(byType("card"));
  const addresses = $derived(byType("address"));

  function labelOf(id: string): string {
    return entities.find((e) => e.id === id)?.display_name ?? "—";
  }
  function linkedOf(id: string): number {
    if (!id) return 0;
    const e = entities.find((x) => x.id === id);
    const g = e?.group_ids?.[0];
    if (!g) return 0;
    return entities.filter((x) => x.group_ids?.includes(g)).length;
  }
  function riskOf(id: string): number {
    return entities.find((x) => x.id === id)?.risk_weight_max ?? 0;
  }

  // 默认选中每类首个
  $effect(() => {
    if (!slots.email && emails[0]) slots.email = emails[0].id;
    if (!slots.phone && phones[0]) slots.phone = phones[0].id;
    if (!slots.proxy && proxies[0]) slots.proxy = proxies[0].id;
    if (!slots.id && identities[0]) slots.id = identities[0].id;
    if (!slots.card && cards[0]) slots.card = cards[0].id;
    if (!slots.addr && addresses[0]) slots.addr = addresses[0].id;
  });

  // 随卡账单 SSOT：选卡且启用随卡账单时自动定位卡的 billing_address_id
  $effect(() => {
    if (!addrLockedToCard || !slots.card || !hasTauriRuntime()) return;
    let cancelled = false;
    void getEntity(slots.card).then((d) => {
      if (cancelled) return;
      const attrs = d?.entity.attributes as unknown as Record<string, unknown> | undefined;
      const bid = typeof attrs?.["billing_address_id"] === "string" ? String(attrs["billing_address_id"]) : "";
      if (bid && entities.some((e) => e.id === bid)) {
        slots.addr = bid;
      }
    });
    return () => { cancelled = true; };
  });

  // 风险分 / 三梯队 / IP 快照：真实 IPC
  async function refreshRisk() {
    if (!hasTauriRuntime()) return;
    const ids = [slots.email, slots.phone, slots.proxy, slots.id, slots.card, slots.addr].filter(Boolean);
    try {
      await preflightScore({
        target_platform_name: platform,
        group_id: regGroup || undefined,
        candidate_entity_ids: ids,
      });
    } catch { /* 保持空态 */ }
    try {
      const pg = await listIpSnapshots({});
      ipSnaps = (pg.items ?? []).map((s) => ({ id: s.id, exact_ip: s.exact_ip, cidr: s.cidr, country_code: s.country_code, risk_score: s.risk_score }));
    } catch { /* 保持空态 */ }
  }

  async function refreshOtp() {
    liveOtp = null;
    if (!hasTauriRuntime()) return;
    try {
      const page = await listMailMessages({});
      const now = Date.now();
      const items = [...(page.items ?? [])]
        .filter((m) => m.verification_code_ref)
        .sort((a, b) => (b.received_at ?? 0) - (a.received_at ?? 0));
      for (const m of items) {
        if (m.verification_expires_at && m.verification_expires_at <= now) continue;
        const ref = m.verification_code_ref;
        if (!ref) continue;
        try {
          const plain = await revealSecret({ cold_blob_id: ref.cold_blob_id });
          const code = plain.plaintext.trim();
          if (!code) continue;
          const from = m.from && typeof m.from === "object"
            ? String((m.from as { address?: unknown }).address ?? "")
            : "";
          liveOtp = { code, from };
          return;
        } catch { continue; }
      }
    } catch { liveOtp = null; }
  }

  onMount(() => {
    if (!hasTauriRuntime()) return;
    void listGroups().catch(() => {});
    void listEntities({}).catch(() => {});
    void refreshOtp();
    void refreshRisk();
  });

  $effect(() => {
    void slots.email; void slots.phone; void slots.proxy;
    void slots.id; void slots.card; void slots.addr;
    void platform; void regGroup;
    void refreshRisk();
  });

  // ---- 密码生成（本地习惯公式，不写盘） ----
  function genPassword(plat: string, mode: string): string {
    const slug = plat.replace(/[^a-zA-Z0-9]/g, "").slice(0, 5);
    const cap = slug.charAt(0).toUpperCase() + slug.slice(1).toLowerCase();
    if (mode === "habit")  return `Anchor_${cap}#2026`;
    if (mode === "phrase") return `Cedar-${cap}-84`;
    return `k9$M2p!xQ7@${cap.slice(0, 2)}`;
  }
  const password = $derived(genPassword(platform, pwdMode));

  // ---- 防窥辅助 ----
  function masked(v: string): string { return appState.mask ? "••••••" : v; }

  // ---- 风险颜色 ----
  function riskColor(risk: number): string {
    if (risk <= 10) return "ok";
    if (risk <= 20) return "warn";
    return "err";
  }
  function riskTag(risk: number): string {
    if (risk <= 10) return "tag-ok";
    if (risk <= 20) return "tag-w";
    return "tag-r";
  }
  function linkBadgeClass(linked: number, risk: number): string {
    if (risk > 20) return "lin-badge err";
    if (risk > 10) return "lin-badge warn";
    return "lin-badge";
  }

  // ---- 预设切换 ----
  function applyPreset(full: boolean) {
    isFullPreset = full;
    if (full) {
      checked = { email: true, phone: true, proxy: true, id: true, card: true, addr: true };
    } else {
      checked = { email: true, phone: true, proxy: true, id: false, card: false, addr: false };
    }
  }

  function slotList(kind: "email"|"phone"|"proxy"|"id"|"card"|"addr"): EntitySummary[] {
    if (kind === "email") return emails;
    if (kind === "phone") return phones;
    if (kind === "proxy") return proxies;
    if (kind === "id") return identities;
    if (kind === "card") return cards;
    return addresses;
  }

  // ---- 保存草稿 ----
  async function saveDraft(fields: Array<{ key: string; value_masked?: string; value_ref?: Awaited<ReturnType<typeof sealSecret>>; source: "manual" | "rule" | "assistant" }> = []) {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·草稿不持久化" : "Preview · draft not persisted");
      return null;
    }
    try {
      const draft = await saveRegistrationDraft({
        title: platform,
        target_platform_name: platform,
        checklist: {
          email: { checked: checked.email, asset_id: slots.email || undefined, is_temporary: tempMarks.email, source: source === "manual" ? "manual" : source === "rule" ? "rule" : "assistant" },
          phone: { checked: checked.phone, asset_id: slots.phone || undefined, is_temporary: tempMarks.phone },
          ip_container: { checked: checked.proxy, asset_id: slots.proxy || undefined, is_temporary: tempMarks.proxy },
          identity: { checked: checked.id, asset_id: slots.id || undefined, is_temporary: tempMarks.id },
          card: { checked: checked.card, asset_id: slots.card || undefined, is_temporary: tempMarks.card },
          billing_address: { checked: checked.addr, asset_id: slots.addr || undefined, is_temporary: tempMarks.addr },
        },
        form_mode: isFullPreset ? "full" : "basic",
        fields,
      });
      showToast(appState.lang === "zh" ? "草稿已保存" : "Draft saved");
      return draft;
    } catch {
      showToast(appState.lang === "zh" ? "草稿保存失败" : "Draft save failed");
      return null;
    }
  }

  // ---- 确认入库（账密模式经 sealSecret 封装密码再转正） ----
  async function commitReg() {
    if (!hasTauriRuntime()) {
      showToast(appState.lang === "zh" ? "预览模式·不持久化" : "Preview · not persisted");
      showConfirm = false;
      return;
    }
    try {
      const srcTag = source === "manual" ? "manual" : source === "rule" ? "rule" : "assistant";
      const fields: Array<{ key: string; value_masked?: string; value_ref?: Awaited<ReturnType<typeof sealSecret>>; source: "manual" | "rule" | "assistant" }> = [];
      if (authMode === "password" && password) {
        const pwRef = await sealSecret({ kind: "password", plaintext: password, hint: `${platform} login` });
        fields.push({ key: "password", value_masked: "••••••", value_ref: pwRef, source: srcTag });
      }
      const draft = await saveDraft(fields);
      if (!draft) { showConfirm = false; return; }
      const tempIds = Object.entries(tempMarks)
        .filter(([, v]) => v)
        .map(([k]) => slots[k as keyof typeof slots])
        .filter(Boolean);
      await commitRegistration({
        draft_id: draft.id,
        promote_temp_asset_ids: tempIds,
        archive_remaining_temp_assets: archiveTemp,
        group_id: regGroup || undefined,
        note: `${source} / ${authMode} / ${pwdMode}`,
      });
      showToast(`${platform} → ${appState.lang === "zh" ? "已入库" : "Committed"}`);
      await listEntities({}).catch(() => {});
      await refreshOverview().catch(() => {});
      await refreshGraphProjection().catch(() => {});
    } catch {
      showToast(appState.lang === "zh" ? "入库失败" : "Commit failed");
    }
    showConfirm = false;
  }

  const tier = $derived(preflight?.overall_tier ?? null);
  const tierScore = $derived(preflight?.overall_score ?? null);
</script>

<div class="reg">
  <div class="sub-bar">
    <strong class="sub-title">{t("nav_re")}</strong>
    <span class="sub-hint">{appState.lang === "zh" ? "六槽位 · 真实资产" : "Six slots · live assets"}</span>
    {#if isPreview}
      <span class="sub-hint">· {appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent"}</span>
    {/if}
    <span style="flex:1;"></span>
    <button class="btn btn-xs" onclick={() => { void saveDraft(); }}>{appState.lang === "zh" ? "保存草稿" : "Save draft"}</button>
    <button class="btn btn-xs" onclick={() => { void refreshOtp(); }}>{appState.lang === "zh" ? "刷新 OTP" : "Refresh OTP"}</button>
  </div>

  <div class="reg-split">
    <!-- 左翼：6 槽位 -->
    <section class="compose-pane">
      <div class="sync-bar">
        <button class="seg-b" class:on={isFullPreset} onclick={() => applyPreset(true)}>{appState.lang === "zh" ? "完整档案" : "Full"}</button>
        <button class="seg-b" class:on={!isFullPreset} onclick={() => applyPreset(false)}>{appState.lang === "zh" ? "基础注册" : "Basic"}</button>
        {#if tier}
          <span class={riskTag(tierScore ?? 0)}>{tier} · {tierScore}</span>
        {/if}
      </div>

      {#each (["email","phone","proxy","id","card","addr"] as Array<"email"|"phone"|"proxy"|"id"|"card"|"addr">) as kind}
        {@const list = slotList(kind)}
        {@const cur = slots[kind]}
        {@const rk = riskOf(cur)}
        {@const lk = linkedOf(cur)}
        <div class="block" class:unchecked={!checked[kind]}>
          <div class="blk-head">
            <label class="blk-title">
              <input type="checkbox" checked={checked[kind]} onchange={() => { checked[kind] = !checked[kind]; }} />
              <b>{kind}</b>
            </label>
            {#if preflight?.candidates?.some((c) => c.entity_id === cur)}
              <span class={linkBadgeClass(lk, rk)}>联 {lk}</span>
            {:else if cur}
              <span class={linkBadgeClass(lk, rk)}>联 {lk}</span>
            {/if}
            <span class={riskTag(rk)}>{rk}</span>
            <span style="flex:1;"></span>
            <label class="temp-check" title="[临时]">
              <input type="checkbox" checked={tempMarks[kind]} onchange={() => { tempMarks[kind] = !tempMarks[kind]; }} />
              [{appState.lang === "zh" ? "临时" : "temp"}]
            </label>
            <button class="lnk btn-xs" onclick={() => { expandedSlot = expandedSlot === kind ? null : kind; }}>
              {masked(labelOf(cur))}
            </button>
          </div>
          {#if expandedSlot === kind}
            <div class="blk-pills">
              {#each list as item (item.id)}
                <button class="cp pill-dashed"
                  onclick={() => { slots[kind] = item.id; expandedSlot = null; }}>
                  <span>{masked(item.display_name)}</span>
                  <span class="f-mono" style="color:var(--t-4);font-size:10px;">{item.entity_type} · {item.risk_weight_max}</span>
                </button>
              {/each}
              {#if list.length === 0}
                <span class="c-warn">{appState.lang === "zh" ? "暂无该类资产" : "No assets of this kind"}</span>
              {/if}
            </div>
          {/if}
        </div>
      {/each}

      <!-- IP 快照体检 -->
      <div class="ip-meter" aria-label="IP 健康体检结果">
        <div class="blk-head">
          <b>{appState.lang === "zh" ? "IP 快照体检" : "IP snapshots"}</b>
          <span class="f-mono" style="font-size:10px;color:var(--t-4);">{ipSnaps.length}</span>
        </div>
        {#each ipSnaps.slice(0, 3) as snap (snap.id)}
          <div class="ip-row">
            <span class="f-mono">{snap.exact_ip}</span>
            <span class="f-mono" style="color:var(--t-4);">{snap.cidr} · {snap.country_code} · {snap.risk_score}</span>
          </div>
        {/each}
        {#if ipSnaps.length === 0}
          <span class="c-warn">{appState.lang === "zh" ? "暂无 IP 快照" : "No IP snapshots"}</span>
        {/if}
      </div>

      {#if checked.card && addrLockedToCard}
        <div class="addr-locked">{appState.lang === "zh" ? "账单地址随卡账单锁定" : "Billing locked to card"}</div>
      {/if}
      <button class="lnk btn-xs" onclick={() => { addrLockedToCard = !addrLockedToCard; }}>
        {addrLockedToCard ? t("custom_addr") : t("card_bill")}
      </button>
    </section>

    <!-- 右翼：预填清单 + 确认 -->
    <section class="sheet-pane">
      <div class="sh-group">
        <span>platform</span>
        <span class="sh-acts"><input class="plat-input" bind:value={platform} /></span>
      </div>
      <div class="sh-group">
        <span>group</span>
        <span class="sh-acts">
        <select class="sh-select" bind:value={regGroup}>
          <option value="">—</option>
          {#each groups as g (g.id)}
            <option value={g.id}>{g.name}</option>
          {/each}
        </select>
        </span>
        <span>source</span>
        <span class="sh-acts">
        <select class="sh-select" bind:value={source}>
          <option value="manual">{appState.lang === "zh" ? "手动" : "Manual"}</option>
          <option value="rule">{appState.lang === "zh" ? "规则" : "Rule"}</option>
          <option value="ai">{appState.lang === "zh" ? "助手" : "Assistant"}</option>
        </select>
        </span>
      </div>
      <div class="sh-group">
        <span>auth</span>
        <span class="sh-acts">
        <select class="sh-select" bind:value={authMode}>
          <option value="password">password</option>
          <option value="google">google</option>
          <option value="github">github</option>
          <option value="passkey">passkey</option>
        </select>
        {#if authMode === "password"}
          <select class="sh-select" bind:value={pwdMode}>
            <option value="habit">{t("pwd_habit")}</option>
            <option value="phrase">{t("pwd_phrase")}</option>
            <option value="random">{t("pwd_random")}</option>
          </select>
        {/if}
        </span>
        {#if authMode === "password"}
          <span class="f-mono">{masked(password)}</span>
        {/if}
      </div>

      <div class="cs-body">
        <div class="cs-head"><span>checklist</span></div>
        <div class="cs-row"><span class="cs-k">email</span><span>{masked(labelOf(slots.email))}</span></div>
        <div class="cs-row"><span class="cs-k">card</span><span>{masked(labelOf(slots.card))}</span></div>
        <div class="cs-row"><span class="cs-k">proxy</span><span>{masked(labelOf(slots.proxy))}</span></div>
        <div class="cs-row"><span class="cs-k">{t(`pwd_${pwdMode}`)}</span><span class="f-mono">{masked(password)}</span></div>
        <label class="cs-row" style="cursor:pointer;">
          <input type="checkbox" checked={archiveTemp} onchange={() => { archiveTemp = !archiveTemp; }} />
          <span class="cs-k">{appState.lang === "zh" ? "归档其余临时资产" : "Archive remaining temp assets"}</span>
        </label>
      </div>

      {#if liveOtp}
        <div class="otp-hint" role="status" aria-live="polite">
          <span class="f-mono" style="font-size:15px;letter-spacing:0.12em;">
            {appState.mask ? "••••••" : liveOtp.code}
          </span>
          <span style="color:var(--t-4);font-size:11px;margin-left:6px;">({liveOtp.from})</span>
          <span style="flex:1;"></span>
          <button class="cp"
            onclick={() => { if (!appState.mask && liveOtp) { navigator.clipboard?.writeText(liveOtp.code).catch(() => {}); showToast("OTP 已复制"); } }}>
            {t("va_copy")}
          </button>
        </div>
      {/if}

      <div class="cs-actions">
        <button class="btn btn-xs btn-gold" onclick={() => { showConfirm = true; }}>{t("commit_reg")}</button>
      </div>

      {#if showConfirm}
        <div class="confirm-summary" role="dialog" aria-label="关联边核对摘要">
          <div class="cs-row"><span class="cs-k">platform</span><b>{platform}</b></div>
          <div class="cs-row"><span class="cs-k">group</span><b>{regGroup || "—"}</b></div>
          <div class="cs-row"><span class="cs-k">tier</span><b>{tier ?? "—"}{tierScore !== null && tierScore !== undefined ? ` · ${tierScore}` : ""}</b></div>
          <div class="cs-actions">
            <button class="btn btn-xs btn-gold" onclick={() => { void commitReg(); }}>{t("commit_reg")}</button>
            <button class="btn btn-xs" onclick={() => { showConfirm = false; }}>✕</button>
          </div>
        </div>
      {/if}
    </section>
  </div>
</div>

<style>
/* ---- 次级工具栏内元素 ---- */
.sub-title  { font-size: 12px; font-weight: 600; color: var(--t-1); }
.plat-input {
  width: 140px; height: var(--h-cell);
  padding: 0 8px; font-size: 12px; font-family: var(--font-serif);
  background: var(--bg-in); border: 1px solid var(--l-2); border-radius: 2px;
  color: var(--t-1); outline: none;
}
.plat-input:focus { border-color: var(--gold); }
.plat-input.invalid { border-color: var(--err); }

.field-err-pop {
  position: absolute; left: 92px; top: 37px; z-index: 8;
  padding: 3px 8px; background: var(--bg-1);
  border: 1px solid var(--err); border-left-width: 2px;
  font-size: 11.5px; color: var(--err); white-space: nowrap;
}

/* ---- 注册台主体布局 ---- */
.reg-split {
  display: grid; grid-template-columns: 1.04fr 1fr;
  flex: 1; min-height: 0; overflow: hidden;
}

/* ---- 左翼：常驻资产底座 ---- */
.compose-pane {
  display: flex; flex-direction: column;
  min-height: 0; overflow-y: auto;
  padding: 10px 22px 14px;
  border-right: 1px solid var(--l-1);
}

.sync-bar {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding: 5px 10px; margin-bottom: 6px;
  border-left: 2px solid var(--gold);
  background: var(--bg-1); font-size: 11.5px; color: var(--t-3);
}

/* 资产块：永不隐藏 */
.block {
  position: relative; padding: 8px 0 9px 10px; margin-left: -10px;
  border-bottom: 1px solid var(--l-1);
  transition: background 0.2s, box-shadow 0.2s, opacity 0.15s;
}
.block.unchecked         { opacity: 0.48; }
.block.unchecked:hover   { opacity: 0.85; }

.blk-head {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  margin-bottom: 5px;
}
.blk-title {
  font-size: 12px; font-weight: 600; color: var(--t-2);
  letter-spacing: 0.03em;
  display: flex; align-items: center; gap: 7px;
  cursor: pointer; user-select: none;
}
.blk-title input[type="checkbox"] { accent-color: var(--gold); cursor: pointer; }

.blk-pills { display: flex; align-items: center; gap: 5px; flex-wrap: wrap; padding-left: 20px; }
.pill-dashed { border-style: dashed; color: var(--t-4); }

/* 联N徽标 */
.lin-badge {
  display: inline-flex; align-items: center; gap: 3px;
  height: 20px; padding: 0 6px; border-radius: 2px;
  border: 1px solid var(--l-1); background: transparent;
  font-family: var(--font-mono); font-size: 10.5px; color: var(--t-4);
  cursor: pointer;
}
.lin-badge:hover { border-color: var(--gold); color: var(--gold); }
.lin-badge.warn  { border-color: rgba(221,160,59,0.45); color: var(--warn); }
.lin-badge.err   { border-color: rgba(212,91,91,0.45);  color: var(--err); }

/* IP 健康体检仪表 */
.ip-meter {
  margin-top: 6px; padding: 5px 9px; padding-left: 20px;
  background: var(--bg-1); border: 1px solid var(--l-1); border-radius: 2px;
  display: flex; gap: 14px; font-size: 11px; flex-wrap: wrap;
}
.c-ok   { color: var(--ok); }
.c-warn { color: var(--warn); }
.c-err  { color: var(--err); }

.addr-locked { font-size: 11.5px; color: var(--t-3); padding-left: 20px; margin-top: 4px; }

/* ---- 右翼：预填注册单 ---- */
.sheet-pane {
  display: flex; flex-direction: column; min-height: 0;
  padding: 10px 20px; background: var(--bg-1);
}
.sheet-head {
  display: flex; align-items: center; justify-content: space-between; gap: 8px;
  padding-bottom: 8px; border-bottom: 1px solid var(--l-1); flex-shrink: 0;
}
.sheet-list { flex: 1; overflow-y: auto; }

.sh-group {
  font-size: 10px; font-family: var(--font-mono); color: var(--t-4); letter-spacing: 0.08em;
  padding: 7px 2px 3px; border-bottom: 1px solid var(--l-1);
  display: flex; justify-content: space-between; align-items: center;
}

/* sh-row 已在 app.css 定义，此处仅补充 sh-acts */
.sh-acts { display: flex; align-items: center; gap: 3px; flex-shrink: 0; }
.sh-acts .sh-select { width: 92px; flex: 0 0 auto; font-size: 11px; }

/* OTP 被动条 */
.otp-hint {
  margin-top: 6px; padding: 5px 10px;
  border: 1px solid var(--l-g); background: var(--act);
  border-radius: 2px; display: flex; align-items: center; justify-content: space-between;
  font-size: 11.5px; flex-shrink: 0;
}

/* 确认入库核对摘要（内联非弹窗） */
.confirm-summary {
  margin-top: 8px; border: 1px solid var(--l-g); border-radius: 2px;
  background: var(--bg-0); flex-shrink: 0; overflow: hidden;
}
.cs-head {
  padding: 6px 10px; font-size: 11px; font-weight: 600; color: var(--gold);
  border-bottom: 1px solid var(--l-1); background: var(--act);
}
.cs-body { padding: 4px 0; }
.cs-row {
  display: grid; grid-template-columns: 60px 1fr; gap: 8px; align-items: center;
  padding: 4px 10px; border-bottom: 1px solid var(--l-1);
  font-size: 11.5px; color: var(--t-2);
}
.cs-k { font-size: 10.5px; color: var(--t-4); }
.cs-actions {
  display: flex; justify-content: flex-end; gap: 6px;
  padding: 6px 10px; border-top: 1px solid var(--l-1);
}
</style>
