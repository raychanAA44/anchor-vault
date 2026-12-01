<!-- Anchor Vault v4.4 · 注册台视图（S3）
     布局/交互参照：注册区.html（v4.3）
     视觉 Token 参照：mm4.4..html（v4.4，含 --ivory / --pocket-* 变量）
     规格书：CH-03 §3.3

     布局：左右二分（1.04fr / 1fr）
       左翼：6 类常驻可勾选资产底座 + 风险三梯队选择器 + IP 健康体检仪表 + 联N透视徽标
       右翼：预填清单 + 密码策略切换 + OTP 被动展示条 + 3秒关联边核对摘要 + 确认入库
-->
<script lang="ts">
  import { appState, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";

  // ---- 数据类型 ----
  interface SlotItem { id: string; label: string; region: string; risk: number; linked: number; }

  // ---- Mock 底座数据（后续由 Rust IPC 替换） ----
  const mockEmails: SlotItem[] = [
    { id: "em-3", label: "ops@anchor.studio",  region: "US-DE",  risk: 4,  linked: 3 },
    { id: "em-1", label: "rayyy@gmail.com",    region: "US-CA",  risk: 19, linked: 5 },
    { id: "em-2", label: "jinnan@outlook.jp",  region: "JP-TYO", risk: 11, linked: 2 },
  ];
  const mockPhones: SlotItem[] = [
    { id: "ph-2", label: "+1 (302) 555-0194",  region: "US-DE",  risk: 4,  linked: 2 },
    { id: "ph-1", label: "+1 (805) 555-8821",  region: "US-CA",  risk: 19, linked: 4 },
    { id: "ph-3", label: "+1 (415) 555-0019",  region: "US-CA",  risk: 35, linked: 3 }, // VoIP
  ];
  const mockProxies: SlotItem[] = [
    { id: "px-2", label: "特拉华家宽 68.132.44.91", region: "US-DE",  risk: 4,  linked: 2 },
    { id: "px-3", label: "东京家宽 103.144.22.19",  region: "JP-TYO", risk: 11, linked: 1 },
    { id: "px-1", label: "美西住宅 76.170.82.11",   region: "US-CA",  risk: 19, linked: 5 },
  ];
  const mockIdentities: SlotItem[] = [
    { id: "id-3", label: "Anchor Studio LLC · US-DE",  region: "US-DE",  risk: 4,  linked: 3 },
    { id: "id-1", label: "Ray Chen · US-CA",           region: "US-CA",  risk: 19, linked: 6 },
    { id: "id-2", label: "Kenji Sato · JP-TYO",        region: "JP-TYO", risk: 11, linked: 2 },
  ];
  const mockCards: SlotItem[] = [
    { id: "c-6", label: "Brex Corporate *1185",  region: "US-DE",  risk: 4,  linked: 3 },
    { id: "c-4", label: "Wise Japan *9910",       region: "JP-TYO", risk: 11, linked: 1 },
    { id: "c-1", label: "Mercury Visa *4829",     region: "US-CA",  risk: 25, linked: 5 },
  ];
  const mockAddresses: SlotItem[] = [
    { id: "ad-2", label: "Dover DE 19901",        region: "US-DE",  risk: 4,  linked: 2 },
    { id: "ad-1", label: "Oxnard CA 93035",       region: "US-CA",  risk: 19, linked: 3 },
    { id: "ad-3", label: "Tokyo 150-0043",        region: "JP-TYO", risk: 11, linked: 1 },
  ];

  // ---- 注册台 UI 状态 ----
  let platform = $state("Oracle Cloud");
  let regGroup  = $state("海外业务 A");
  let source    = $state<"manual"|"rule"|"ai">("manual");
  let authMode  = $state<"password"|"google"|"github"|"passkey">("password");
  let pwdMode   = $state<"habit"|"phrase"|"random">("habit");
  let isFullPreset = $state(true);

  // 6 类勾选状态（永不隐藏任何块）
  let checked = $state({ email: true, phone: true, proxy: true, id: true, card: true, addr: true });

  // 6 类当前选中槽位
  let slots = $state({ email: "em-3", phone: "ph-2", proxy: "px-2", id: "id-3", card: "c-6", addr: "ad-2" });

  // 账单地址联动：默认随卡账单锁定
  let addrLockedToCard = $state(true);

  // 展开选择器
  let expandedSlot = $state<string|null>(null);

  // 被动 OTP 条（模拟实时命中）
  let liveOtp = $state<{ code: string; from: string } | null>({ code: "749208", from: "noreply@oracle.com" });

  // 确认入库摘要弹出
  let showConfirm = $state(false);

  // IP 健康体检结果（模拟）
  const proxyHealth = {
    "px-2": { kind: "ISP 原生家宽", asn: "AS7922 Comcast", risk: 4,  city: "Dover, DE",   zip_ok: true  },
    "px-3": { kind: "ISP 原生家宽", asn: "AS17676 SoftBank", risk: 11, city: "Tokyo",      zip_ok: true  },
    "px-1": { kind: "ISP 原生家宽", asn: "AS20001 Charter",  risk: 19, city: "Oxnard, CA", zip_ok: false },
  } as Record<string, { kind: string; asn: string; risk: number; city: string; zip_ok: boolean }>;

  // ---- 密码生成 ----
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

  // ---- 联N徽标（使用该底座的账号数） ----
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

  // ---- 确认入库 ----
  function commitReg() {
    showToast(`${platform} → 已入库`);
    showConfirm = false;
  }
</script>

<!-- 次级工具栏 40px -->
<div class="sub-bar">
  <div style="display:flex;align-items:center;gap:10px;">
    <strong class="sub-title">{t("nav_re")}</strong>
    <input
      class="plat-input"
      class:invalid={appState.demoFieldError}
      bind:value={platform}
      placeholder="目标平台"
      aria-label={t("reg_plat")}
      oninput={() => { appState.demoFieldError = false; }}
    />
    <span class="tag">{regGroup}</span>
    {#if appState.demoFieldError}
      <span class="field-err-pop" role="alert">{t("err_field_platform")}</span>
    {/if}
  </div>
  <div style="display:flex;gap:6px;">
    <span class="tag" style="color:var(--t-4);">规格已就绪</span>
  </div>
</div>

<!-- 注册台主体：左右二分 -->
<div class="reg-split">

  <!-- 左翼：6 类常驻资产底座 -->
  <section class="compose-pane" aria-label="6 类资产配装台">

    <!-- 三源同步指示条 -->
    <div class="sync-bar">
      <span>数据源</span>
      <div class="seg" role="tablist">
        {#each [["manual", t("src_manual")], ["rule", t("src_rule")], ["ai", t("src_ai")]] as [k, l] (k)}
          <button class="seg-b" class:on={source === k}
            role="tab" aria-selected={source === k}
            onclick={() => { source = k as typeof source; }}>
            {l}
          </button>
        {/each}
      </div>
    </div>

    <!-- 01 邮箱 -->
    <div class="block" class:unchecked={!checked.email}>
      <div class="blk-head">
        <label class="blk-title">
          <input type="checkbox" bind:checked={checked.email} aria-label="启用邮箱槽位" />
          <span>{t("slot_email")}</span>
        </label>
        {#if checked.email}
          {@const sel = mockEmails.find(e => e.id === slots.email)}
          {#if sel}
            <span class="lin-badge {linkBadgeClass(sel.linked, sel.risk)}"
              title="{t('link_badge')}{sel.linked} 个关联账号">
              {t("link_badge")}{sel.linked}
            </span>
          {/if}
        {/if}
      </div>
      <div class="blk-pills">
        {#each mockEmails as e (e.id)}
          <button class="pill" class:on={slots.email === e.id && checked.email}
            onclick={() => { slots.email = e.id; checked.email = true; source = "manual"; }}
            aria-label="{e.label} · 风险{e.risk}">
            <span class="dot-{riskColor(e.risk)}"></span>
            {masked(e.label)}
          </button>
        {/each}
        <button class="pill pill-dashed" title="临时新建邮箱">+ 新建</button>
      </div>
    </div>

    <!-- 02 手机 -->
    <div class="block" class:unchecked={!checked.phone}>
      <div class="blk-head">
        <label class="blk-title">
          <input type="checkbox" bind:checked={checked.phone} aria-label="启用手机槽位" />
          <span>{t("slot_phone")}</span>
        </label>
      </div>
      <div class="blk-pills">
        {#each mockPhones as p (p.id)}
          <button class="pill" class:on={slots.phone === p.id && checked.phone}
            onclick={() => { slots.phone = p.id; checked.phone = true; source = "manual"; }}>
            <span class="dot-{riskColor(p.risk)}"></span>
            {masked(p.label)}
          </button>
        {/each}
        <button class="pill pill-dashed">+ 新建</button>
      </div>
    </div>

    <!-- 03 出口 IP 与容器 + IP 健康体检仪表 -->
    <div class="block" class:unchecked={!checked.proxy}>
      <div class="blk-head">
        <label class="blk-title">
          <input type="checkbox" bind:checked={checked.proxy} aria-label="启用出口IP槽位" />
          <span>{t("slot_proxy")}</span>
        </label>
        <button class="cp btn-xs" onclick={() => showToast("IP 健康探测中…（联网沙盒）")}>
          检测 IP 健康
        </button>
      </div>
      <div class="blk-pills">
        {#each mockProxies as px (px.id)}
          <button class="pill" class:on={slots.proxy === px.id && checked.proxy}
            onclick={() => { slots.proxy = px.id; checked.proxy = true; source = "manual"; }}>
            <span class="dot-{riskColor(px.risk)}"></span>
            {px.label}
          </button>
        {/each}
      </div>
      <!-- IP 健康体检仪表（选中代理时显示） -->
      {#if checked.proxy && proxyHealth[slots.proxy]}
        {@const h = proxyHealth[slots.proxy]}
        <div class="ip-meter" aria-label="IP 健康体检结果">
          <span class="f-mono">{h.kind}</span>
          <span class="f-mono" style="color:var(--t-3);">{h.asn}</span>
          <span class="f-mono {h.risk <= 10 ? 'c-ok' : h.risk <= 20 ? 'c-warn' : 'c-err'}">
            风险分 {h.risk}
          </span>
          <span class="f-mono" style="color:var(--t-3);">{h.city}</span>
          <span class="f-mono {h.zip_ok ? 'c-ok' : 'c-warn'}">
            邮编校准 {h.zip_ok ? "吻合" : "偏差"}
          </span>
        </div>
      {/if}
    </div>

    <!-- 04 主体 -->
    <div class="block" class:unchecked={!checked.id}>
      <div class="blk-head">
        <label class="blk-title">
          <input type="checkbox" bind:checked={checked.id} aria-label="启用主体槽位" />
          <span>{t("slot_entity")}</span>
        </label>
      </div>
      <div class="blk-pills">
        {#each mockIdentities as id (id.id)}
          <button class="pill" class:on={slots.id === id.id && checked.id}
            onclick={() => { slots.id = id.id; checked.id = true; source = "manual"; }}>
            <span class="dot-{riskColor(id.risk)}"></span>
            {masked(id.label)}
          </button>
        {/each}
      </div>
    </div>

    <!-- 05 银行卡 -->
    <div class="block" class:unchecked={!checked.card}>
      <div class="blk-head">
        <label class="blk-title">
          <input type="checkbox" bind:checked={checked.card} aria-label="启用银行卡槽位" />
          <span>{t("slot_card")}</span>
        </label>
      </div>
      <div class="blk-pills">
        {#each mockCards as c (c.id)}
          <button class="pill" class:on={slots.card === c.id && checked.card}
            onclick={() => { slots.card = c.id; checked.card = true; source = "manual"; }}>
            <span class="dot-{riskColor(c.risk)}"></span>
            {c.label}
          </button>
        {/each}
      </div>
    </div>

    <!-- 06 账单地址 -->
    <div class="block" class:unchecked={!checked.addr}>
      <div class="blk-head">
        <label class="blk-title">
          <input type="checkbox" bind:checked={checked.addr} aria-label="启用账单地址槽位" />
          <span>{t("slot_addr")}</span>
          {#if checked.card && addrLockedToCard}
            <span class="tag tag-g">{t("card_bill")}</span>
          {/if}
        </label>
        {#if checked.card}
          <button class="cp btn-xs"
            onclick={() => { addrLockedToCard = !addrLockedToCard; }}>
            {addrLockedToCard ? t("custom_addr") : t("card_bill")}
          </button>
        {/if}
      </div>
      {#if !addrLockedToCard || !checked.card}
        <div class="blk-pills">
          {#each mockAddresses as a (a.id)}
            <button class="pill" class:on={slots.addr === a.id && checked.addr}
              onclick={() => { slots.addr = a.id; checked.addr = true; source = "manual"; }}>
              {masked(a.label)}
            </button>
          {/each}
        </div>
      {:else}
        <!-- 随卡账单：显示绑定地址 -->
        {@const cd = mockCards.find(c => c.id === slots.card)}
        {#if cd}
          {@const ad = mockAddresses.find(a => a.id === slots.addr)}
          <div class="addr-locked f-mono">{ad ? masked(ad.label) : "—"}</div>
        {/if}
      {/if}
    </div>

  </section>

  <!-- 右翼：预填注册单 -->
  <section class="sheet-pane" aria-label="预填注册单">

    <!-- 右翼顶部：预设 + 数据源切换 -->
    <div class="sheet-head">
      <div class="seg" role="group" aria-label="注册预设">
        <button class="seg-b" class:on={!isFullPreset}
          onclick={() => applyPreset(false)}>{t("reg_basic")}</button>
        <button class="seg-b" class:on={isFullPreset}
          onclick={() => applyPreset(true)}>{t("reg_full")}</button>
      </div>
      <div class="seg" role="group" aria-label="数据来源">
        {#each [["manual", t("src_manual")], ["rule", t("src_rule")], ["ai", t("src_ai")]] as [k, l] (k)}
          <button class="seg-b" class:on={source === k}
            onclick={() => { source = k as typeof source; }}>
            {l}
          </button>
        {/each}
      </div>
    </div>

    <!-- 字段清单 -->
    <div class="sheet-list">

      <!-- AUTH 组 -->
      <div class="sh-group">
        <span>AUTH</span>
        <div style="display:flex;gap:3px;">
          {#each [["password", t("auth_pwd")], ["google", "Google"], ["github", "GitHub"], ["passkey", "Passkey"]] as [k, l] (k)}
            <button class="cp" class:gold={authMode === k}
              style="height:18px;font-size:10px;"
              onclick={() => { authMode = k as typeof authMode; }}>
              {l}
            </button>
          {/each}
        </div>
      </div>

      <!-- Email -->
      {#if checked.email}
        {@const em = mockEmails.find(e => e.id === slots.email)}
        {#if em}
          <div class="sh-row">
            <span class="sh-k">Email</span>
            <div class="sh-cell">
              <span class="sh-val">{masked(em.label)}</span>
            </div>
            <button class="cp" onclick={() => !appState.mask && navigator.clipboard?.writeText(em.label)}>
              {t("va_copy")}
            </button>
          </div>
        {/if}
      {/if}

      <!-- 密码（仅账密模式） -->
      {#if authMode === "password"}
        <div class="sh-row">
          <span class="sh-k">{t("copy_pwd")}</span>
          <div class="sh-cell">
            <span class="sh-val f-mono">••••••••••••</span>
          </div>
          <div class="sh-acts">
            <!-- 密码策略选择 -->
            <select class="sh-select" bind:value={pwdMode} aria-label="密码策略">
              <option value="habit">{t("pwd_habit")}</option>
              <option value="phrase">{t("pwd_phrase")}</option>
              <option value="random">{t("pwd_rand")}</option>
            </select>
            <button class="cp gold" onclick={() => !appState.mask && navigator.clipboard?.writeText(password)}>
              {t("va_copy")}
            </button>
          </div>
        </div>
      {/if}

      <!-- 银行卡 -->
      {#if checked.card}
        {@const cd = mockCards.find(c => c.id === slots.card)}
        {#if cd}
          <div class="sh-row">
            <span class="sh-k">Card</span>
            <div class="sh-cell">
              <span class="sh-val f-mono">•••• •••• •••• {cd.label.slice(-4)}</span>
            </div>
            <span class="tag">{t("masked_copy")}</span>
          </div>
        {/if}
      {/if}

      <!-- 账单地址 ZIP -->
      {#if checked.addr}
        {@const ad = mockAddresses.find(a => a.id === slots.addr)}
        {#if ad}
          <div class="sh-row">
            <span class="sh-k">ZIP</span>
            <div class="sh-cell">
              <span class="sh-val f-mono">{masked(ad.label)}</span>
            </div>
            <button class="cp" onclick={() => !appState.mask && navigator.clipboard?.writeText(ad.label)}>
              {t("va_copy")}
            </button>
          </div>
        {/if}
      {/if}

      <!-- 手机 -->
      {#if checked.phone}
        {@const ph = mockPhones.find(p => p.id === slots.phone)}
        {#if ph}
          <div class="sh-row">
            <span class="sh-k">Phone</span>
            <div class="sh-cell">
              <span class="sh-val">{masked(ph.label)}</span>
            </div>
            <button class="cp" onclick={() => !appState.mask && navigator.clipboard?.writeText(ph.label)}>
              {t("va_copy")}
            </button>
          </div>
        {/if}
      {/if}

    </div>
    <!-- end sheet-list -->

    <!-- 被动 OTP 验证码条（严格解耦，仅当命中时显示） -->
    {#if liveOtp}
      <div class="otp-hint" role="status" aria-live="polite">
        <span>
          OTP：<strong class="f-mono" style="color:var(--t-1);">
            {appState.mask ? "••••••" : liveOtp.code}
          </strong>
          <span style="color:var(--t-4);font-size:11px;margin-left:6px;">({liveOtp.from})</span>
        </span>
        <button class="cp gold"
          onclick={() => !appState.mask && (navigator.clipboard?.writeText(liveOtp!.code), showToast("OTP 已复制"))}>
          {t("va_copy")}
        </button>
      </div>
    {/if}

    <!-- 确认入库按钮 + 3 秒核对摘要 -->
    {#if !showConfirm}
      <div style="margin-top:8px;">
        <button class="btn btn-gold" style="width:100%;justify-content:center;"
          onclick={() => { showConfirm = true; }}>
          {t("commit_reg")}
        </button>
      </div>
    {:else}
      <!-- 3 秒核对摘要（内联展开，非居中弹窗） -->
      <div class="confirm-summary" role="dialog" aria-label="关联边核对摘要">
        <div class="cs-head">3 秒核对摘要 — 即将建立关联边</div>
        <div class="cs-body">
          <div class="cs-row">
            <span class="f-mono cs-k">平台</span>
            <span>{platform} · {regGroup}</span>
          </div>
          {#if checked.email}
            <div class="cs-row">
              <span class="f-mono cs-k">邮箱</span>
              <span>{masked(mockEmails.find(e => e.id === slots.email)?.label ?? "—")}</span>
            </div>
          {/if}
          {#if checked.card}
            <div class="cs-row">
              <span class="f-mono cs-k">银行卡</span>
              <span>{mockCards.find(c => c.id === slots.card)?.label ?? "—"}</span>
            </div>
          {/if}
          {#if checked.proxy}
            <div class="cs-row">
              <span class="f-mono cs-k">出口 IP</span>
              <span>{mockProxies.find(p => p.id === slots.proxy)?.label ?? "—"}</span>
            </div>
          {/if}
          <div class="cs-row">
            <span class="f-mono cs-k">密码策略</span>
            <span>{t(`pwd_${pwdMode}`)}</span>
          </div>
        </div>
        <div class="cs-actions">
          <button class="btn btn-xs" onclick={() => { showConfirm = false; }}>返回修改</button>
          <button class="btn btn-xs btn-gold" onclick={commitReg}>{t("commit_reg")}</button>
        </div>
      </div>
    {/if}

  </section>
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
