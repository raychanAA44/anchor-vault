<!-- Anchor Vault v4.4 · 总览视图（S1）
     视觉权威源：mm4.4..html Overview 段
     布局：二段式 grid-rows(1fr / 158px)
       上半：左翼无框清单 (1.15fr) + 右翼拟态卡包 (1.05fr)
       下半：三联行为遥测带
-->
<script lang="ts">
  import { appState, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";

  // ---- Mock 数据（开发态，后续由 Rust IPC 替换） ----
  const mockAccounts = [
    { id: "a-1", code: "ST", name: "Stripe · DE",     cat: "Finance", region: "US-DE", group: "Overseas A", cardId: "c-6", status: "ok",     uses: 29, deg: 5, val: "Anchor_Stri#2026", key: "rk_live_51Pq" },
    { id: "a-2", code: "AW", name: "AWS · us-east-1", cat: "Cloud",   region: "US-CA", group: "Overseas A", cardId: "c-1", status: "ok",     uses: 34, deg: 6, val: "Anchor_Aws#2026",  key: "AKIAIOSFODNN7" },
    { id: "a-3", code: "OA", name: "OpenAI · Main",   cat: "AI",      region: "US-CA", group: "Daily",      cardId: "c-1", status: "err",    uses: 42, deg: 5, val: "Anchor_Open#2026", key: "sk-proj-9aK4" },
    { id: "a-4", code: "OC", name: "Oracle · Tokyo",  cat: "Cloud",   region: "JP-TYO",group: "APAC Node",  cardId: "c-4", status: "warn",   uses: 18, deg: 4, val: "Anchor_Orac#2026", key: "138.2.44.19" },
    { id: "a-5", code: "OB", name: "Oracle · Old-US", cat: "Cloud",   region: "US-CA", group: "Overseas A", cardId: "c-1", status: "banned", uses: 0,  deg: 4, val: "Old_Banned#24",   key: "" },
  ];

  const mockCards = [
    { id: "c-6", owner: "id-3", bank: "Brex Corporate", last4: "1185", num: "5412 7534 9081 1185", exp: "07/29", cvv: "921", zip: "19901", mat: "mat-carbon",  status: "ok" },
    { id: "c-1", owner: "id-1", bank: "Mercury Visa",   last4: "4829", num: "4532 8810 4920 4829", exp: "12/26", cvv: "842", zip: "93035", mat: "mat-obsidian", status: "err" },
    { id: "c-4", owner: "id-2", bank: "Wise Japan",     last4: "9910", num: "5289 3014 7721 9910", exp: "01/28", cvv: "319", zip: "150-0043", mat: "mat-forest", status: "ok" },
  ];

  const mockIdentities = [
    { id: "id-3", name: "Anchor LLC"  },
    { id: "id-1", name: "Ray Chen"    },
    { id: "id-2", name: "Kenji Sato"  },
  ];

  // 60 日取用脉冲数据（开发 Mock）
  const pulse60: number[] = Array.from({ length: 60 }, (_, i) =>
    i === 59 ? 12 : Math.round(3 + (Math.sin(i * 0.45) + 1) * 4 + ((i * 13) % 6))
  );

  // ---- 本地 UI 状态 ----
  let activeOwner = $state("all");
  let activeCardId = $state("c-6");

  // 按 owner 过滤卡片
  const cards = $derived(
    activeOwner === "all" ? mockCards : mockCards.filter(c => c.owner === activeOwner)
  );
  const activeCard = $derived(
    cards.find(c => c.id === activeCardId) ?? cards[0]
  );
  // 堆叠顺序：非激活在下、激活在最上
  const stack = $derived([
    ...cards.filter(c => c.id !== activeCard.id),
    activeCard,
  ]);

  const maxPulse = $derived(Math.max(16, ...pulse60));

  // ---- 防窥辅助 ----
  function masked(v: string): string {
    return appState.mask ? "••••••" : v;
  }

  // ---- 隐私复制 ----
  function copyText(val: string, label: string) {
    if (appState.mask) { showToast(t("mask_blocked")); return; }
    navigator.clipboard?.writeText(val).catch(() => {});
    showToast(`${t("copied")}: ${label}`);
    // 未来接 IPC 更新 pulse60[59]
  }

  // ---- 按住显露（高敏字段：卡号/CVV/邮编，常态均默认遮码） ----
  let revealing = $state(false);
  function startReveal() { if (!appState.mask) revealing = true; }
  function endReveal()   { revealing = false; }

  // 四个速拷格：display 随 revealing / appState.mask 响应式更新
  const copyFields = $derived([
    { key: "c_num", val: activeCard.num,  display: revealing ? activeCard.num : `•••• •••• •••• ${activeCard.last4}` },
    { key: "c_exp", val: activeCard.exp,  display: revealing ? activeCard.exp : "••/••" },
    { key: "c_cvv", val: activeCard.cvv,  display: revealing ? activeCard.cvv : "•••"   },
    { key: "c_zip", val: activeCard.zip,  display: revealing ? activeCard.zip : "•••••" },
  ]);
</script>

<!-- 总览二段式容器 -->
<div class="ov">

  <!-- 上半：左翼清单 + 右翼拟态卡包 -->
  <div class="ov-up">

    <!-- 左翼：无框印刷清单 -->
    <section class="ov-left" aria-label={t("qa_title")}>
      <div class="sub-bar">
        <span class="sub-title">{t("qa_title")}</span>
        <span class="sub-hint">{t("qa_sub")}</span>
      </div>
      <div class="ledger" role="list">
        {#each mockAccounts as a (a.id)}
          <div
            class="l-row"
            class:hit={a.cardId === activeCard.id}
            role="listitem"
          >
            <!-- 字母印章 -->
            <span class="monogram" aria-hidden="true">{a.code}</span>

            <!-- 名称 + 状态 -->
            <div class="l-info">
              <div class="l-name">
                <span>{masked(a.name)}</span>
                <span class="l-region f-mono">{a.region}</span>
                {#if a.status === "err" || a.status === "banned"}
                  <span class="dot-err" title={t("risk_banned")}></span>
                {:else if a.status === "warn"}
                  <span class="dot-warn" title={t("risk_dormant")}></span>
                {/if}
              </div>
              <div class="l-sub">{a.cat} · {a.group}</div>
            </div>

            <!-- 使用次数 -->
            <span class="l-uses f-mono">{a.uses}x</span>

            <!-- 速拷按钮 -->
            <div class="l-actions">
              <button
                class="cp"
                onclick={() => copyText(a.val, `${a.name} ${t("copy_pwd")}`)}
                aria-label={`${t("masked_copy")} · ${a.name} 密码`}
              >{t("copy_pwd")}</button>
              {#if a.key}
                <button
                  class="cp"
                  onclick={() => copyText(a.key, `${a.name} ${t("copy_key")}`)}
                  aria-label={`${t("masked_copy")} · ${a.name} 密钥`}
                >{t("copy_key")}</button>
              {/if}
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
            onclick={() => { activeOwner = "all"; activeCardId = cards[0]?.id ?? activeCardId; }}
          >{t("all_cards")} ({mockCards.length})</button>
          {#each mockIdentities as id (id.id)}
            <button
              class="seg-b"
              class:on={activeOwner === id.id}
              role="tab"
              aria-selected={activeOwner === id.id}
              onclick={() => { activeOwner = id.id; activeCardId = cards[0]?.id ?? activeCardId; }}
            >{masked(id.name)}</button>
          {/each}
        </div>

        <!-- 按住显露 -->
        <button
          class="cp gold"
          onmousedown={startReveal}
          onmouseup={endReveal}
          onmouseleave={endReveal}
          aria-label={t("hold_reveal")}
        >{t("hold_reveal")}</button>
      </div>

      <!-- 卡包舞台 -->
      <div class="wallet-stage">

        <!-- 左：层叠实体卡 + 卡袋前唇 -->
        <div class="pocket-zone" aria-label="实体卡堆叠">
          <div class="card-stack">
            {#each stack as c, idx (c.id)}
              {@const isFront = c.id === activeCard.id}
              <div
                class="phys-card {c.mat}"
                class:tucked={!isFront}
                style="top:{idx * 24}px; z-index:{idx + 1};"
                onclick={() => { activeCardId = c.id; }}
                role="button"
                tabindex="0"
                aria-label="{c.bank} 末四位 {c.last4}"
                onkeydown={(e) => { if (e.key === "Enter" || e.key === " ") activeCardId = c.id; }}
              >
                <!-- 卡头 -->
                <div class="card-head">
                  <span class="card-bank">{c.bank}</span>
                  <span class="f-mono card-last4">*{c.last4}</span>
                </div>

                {#if isFront}
                  <!-- 卡号（高敏字段：常态遮码，按住显露） -->
                  <div class="f-mono card-num">
                    {revealing ? c.num : `•••• •••• •••• ${c.last4}`}
                  </div>
                  <!-- 效期 + CVV -->
                  <div class="card-footer f-mono">
                    <span>EXP {revealing ? c.exp : "••/••"}</span>
                    <span>CVV {revealing ? c.cvv : "•••"}</span>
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
            {activeCard.bank} · {activeCard.last4}
          </div>
          <div class="copy-grid">
            {#each copyFields as field (field.key)}
              <button
                class="cm-btn"
                onclick={() => copyText(field.val, t(field.key))}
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
        <span class="f-mono t-val" style="color:var(--gold);">TODAY {pulse60[59]}x</span>
      </div>
      <svg width="100%" height="100%" viewBox="0 0 420 96" preserveAspectRatio="none" aria-hidden="true">
        <line x1="6" y1="84" x2="414" y2="84" stroke="var(--l-2)"/>
        {#each pulse60 as v, i}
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
        {#each mockAccounts as a}
          <circle
            cx={24 + Math.min(230, a.uses * 5)}
            cy={78 - a.deg * 10}
            r="3.6"
            fill={a.status === "err" || a.status === "banned" ? "var(--err)" : "var(--gold)"}
          />
        {/each}
      </svg>
    </div>

    <!-- 3. 枢纽承重弦流 -->
    <div class="t-cell" style="border-right:none;">
      <div class="t-head">
        <strong class="t-title">{t("tel_hub")}</strong>
        <span class="f-mono t-val" style="color:var(--err);">1 Conflict</span>
      </div>
      <svg width="100%" height="100%" viewBox="0 0 300 96" aria-hidden="true">
        <path d="M 88 24 C 150 24, 150 24, 212 24" fill="none" stroke="var(--err)"  stroke-width="1.4" stroke-dasharray="4 3"/>
        <path d="M 88 24 C 150 24, 150 54, 212 54" fill="none" stroke="var(--gold)" stroke-opacity="0.7" stroke-width="1.3"/>
        <path d="M 88 64 C 150 64, 150 78, 212 78" fill="none" stroke="var(--gold)" stroke-opacity="0.5" stroke-width="1.1"/>
        <text x="82"  y="28" text-anchor="end" fill="var(--t-2)" font-size="10.5" font-family="JetBrains Mono, monospace">Mercury *4829</text>
        <text x="82"  y="68" text-anchor="end" fill="var(--t-2)" font-size="10.5" font-family="JetBrains Mono, monospace">Brex *1185</text>
        <text x="218" y="28" fill="var(--t-3)" font-size="10.5">AI</text>
        <text x="218" y="58" fill="var(--t-3)" font-size="10.5">Cloud</text>
        <text x="218" y="82" fill="var(--t-3)" font-size="10.5">Finance</text>
      </svg>
    </div>
  </section>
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
