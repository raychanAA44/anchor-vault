<!-- Anchor Vault v4.4 · 五大视图空状态（S6）
     规格书 CH-08 §8.4：空态不隐藏分类骨架，避免全 0 刻度像故障。
     总览隐藏三联遥测；资产库保留三级目录计数 0；注册台保留 6 类槽位；
     图谱节点 <5 时静态居中，不启用星海物理。
-->
<script lang="ts">
  import { appState, showToast, type Page } from "../stores/appState.svelte";
  import { openImportWizard } from "../stores/navigationStore.svelte";
  import { t } from "../i18n";

  let { view }: { view: Page } = $props();

  function create() {
    appState.demoEmpty = false;
    if (view === "overview") appState.page = "vault";
    showToast(t("empty_ov_create"));
  }
  function importBase() {
    appState.demoEmpty = false;
    openImportWizard();
  }
  function toRegister() {
    appState.demoEmpty = false;
    appState.page = "register";
  }
</script>

{#if view === "overview"}
  <div class="empty-root es-overview">
    <section class="es-left">
      <div class="es-head">
        <h2>{t("qa_title")}</h2>
        <span class="f-mono es-count">0</span>
      </div>
      <p class="es-sub">{t("qa_sub")}</p>
      <div class="es-lines">
        {#each [1, 2, 3, 4] as i (i)}
          <div class="es-faint-row"><span></span><span></span><span></span></div>
        {/each}
        <div class="es-empty-center">
          <div class="es-empty-copy">{t("empty_ov_title")} · {t("empty_ov_desc")}</div>
          <div class="es-actions">
            <button class="btn btn-gold" onclick={create}>{t("empty_ov_create")}</button>
            <button class="btn" onclick={importBase}>{t("empty_ov_import")}</button>
          </div>
        </div>
      </div>
    </section>

    <section class="es-right">
      <div class="es-stack" aria-hidden="true">
        <div class="es-card back-2"></div>
        <div class="es-card back-1"></div>
        <div class="es-card front">
          <span class="es-card-chip"></span>
          <span class="es-card-num f-mono">•••• •••• •••• ••••</span>
          <span class="es-card-brand f-mono">SAMPLE SLOT</span>
        </div>
      </div>
      <div class="es-right-copy">
        <b>{t("all_cards")} · 0</b>
        <span>{t("empty_ov_desc")}</span>
      </div>
    </section>
  </div>

{:else if view === "vault"}
  <div class="empty-root es-vault">
    <aside class="es-col es-dirs">
      <div class="es-col-head f-mono">{t("va_dirs")}</div>
      {#each ["BASE DATA", "SERVICES", "CUSTOM GROUPS"] as cat, i (cat)}
        <div class="es-dir" class:on={i === 0}>
          <span>{cat}</span>
          <span class="f-mono">0</span>
        </div>
        {#if i === 0}
          {#each ["Identities", "Addresses", "Cards", "Phones", "Emails", "Proxies"] as sub (sub)}
            <div class="es-subdir"><span></span>{sub}<b class="f-mono">0</b></div>
          {/each}
        {/if}
      {/each}
    </aside>

    <section class="es-col es-list">
      <div class="es-col-head f-mono">{t("va_list")} · 0</div>
      {#each [1, 2, 3, 4, 5, 6] as i (i)}
        <div class="es-list-row"><span class="es-dot"></span><span></span><span></span></div>
      {/each}
      <div class="es-list-note">{t("empty_va_desc")}</div>
    </section>

    <section class="es-col es-detail">
      <div class="es-detail-art" aria-hidden="true">
        <svg width="76" height="92" viewBox="0 0 76 92" fill="none">
          <path d="M12 4h38l14 14v70H12V4Z" stroke="var(--l-g)" stroke-width="1.2"/>
          <path d="M50 4v14h14" stroke="var(--l-g)" stroke-width="1.2"/>
          <path d="M22 58h32M22 66h32M22 74h20" stroke="var(--l-2)" stroke-width="1"/>
          <circle cx="38" cy="36" r="10" stroke="var(--l-2)" stroke-width="1"/>
          <path d="M38 30v12M32 36h12" stroke="var(--l-2)" stroke-width="1"/>
        </svg>
      </div>
      <h2>{t("empty_va_title")}</h2>
      <p>{t("empty_va_hint")}</p>
      <div class="es-actions center">
        <button class="btn btn-gold" onclick={create}>{t("empty_va_add")}</button>
        <button class="btn" onclick={importBase}>{t("empty_ov_import")}</button>
      </div>
    </section>
  </div>

{:else if view === "register"}
  <div class="empty-root es-reg">
    <section class="es-reg-left">
      <div class="es-sync-line"><span class="tag tag-g">{t("empty_re_desc")}</span></div>
      {#each [
        [t("slot_email"), "ops@anchor.studio"],
        [t("slot_phone"), "+1 302 ••• 0194"],
        [t("slot_proxy"), "unbound"],
        [t("slot_entity"), "Anchor Studio LLC"],
        [t("slot_card"), "Brex *1185"],
        [t("slot_addr"), "Dover DE 19901"],
      ] as slot (slot[0])}
        <div class="es-reg-block">
          <div class="es-reg-title">
            <span class="es-check" class:off={true}></span>
            <b>{slot[0]}</b>
          </div>
          <div class="es-reg-pill">
            {t("empty_re_slot")}
          </div>
        </div>
      {/each}
    </section>

    <section class="es-reg-right">
      <div class="es-sheet-head">
        <span class="f-mono">PREFILL SHEET</span>
        <span class="tag">{t("empty_re_title")}</span>
      </div>
      <div class="es-sheet-copy">
        <h2>{t("empty_re_title")}</h2>
        <p>{t("empty_re_hint")}</p>
        <div class="es-actions">
          <button class="btn btn-gold" onclick={importBase}>{t("empty_re_import")}</button>
          <button class="btn" onclick={toRegister}>{t("empty_ov_create")}</button>
        </div>
      </div>
      {#each [1, 2, 3, 4, 5, 6, 7, 8] as i (i)}
        <div class="es-sheet-row" class:short={i % 3 === 0}><span></span><span></span></div>
      {/each}
    </section>
  </div>

{:else if view === "mail"}
  <div class="empty-root es-graph">
    <div class="es-graph-copy">
      <h2>{appState.lang === "zh" ? "邮箱中枢尚未接入通道" : "No mail channels connected"}</h2>
      <p>{appState.lang === "zh" ? "可接入只读 IMAP（需绑定独立代理）、本地 Proton Bridge，或离线导入 .eml。" : "Connect read-only IMAP (proxy required), local Proton Bridge, or import offline .eml files."}</p>
      <div class="es-actions center">
        <button class="btn btn-gold" onclick={() => { appState.demoEmpty = false; appState.page = "mail"; }}>
          {appState.lang === "zh" ? "进入邮箱中枢" : "Open Mail Hub"}
        </button>
      </div>
    </div>
  </div>

{:else}
  <div class="empty-root es-graph">
    <svg class="es-constellation" viewBox="0 0 520 300" fill="none" aria-hidden="true">
      <circle cx="260" cy="150" r="118" stroke="var(--l-1)" stroke-width="1"/>
      <circle cx="260" cy="150" r="78" stroke="var(--l-1)" stroke-width="1" stroke-dasharray="2 5"/>
      <path d="M178 116 238 88 322 112 358 178 286 216 204 198 178 116Z" stroke="var(--l-2)" stroke-width="1"/>
      <path d="M238 88 204 198M238 88l84 24M322 112l36 66M358 178l-72 38" stroke="var(--l-1)" stroke-width="1"/>
      <circle cx="238" cy="88" r="5" stroke="var(--ok)" stroke-width="1.3"/>
      <circle cx="322" cy="112" r="5" stroke="var(--warn)" stroke-width="1.3"/>
      <circle cx="286" cy="216" r="5" stroke="var(--err)" stroke-width="1.3"/>
      <circle cx="204" cy="198" r="4" stroke="var(--t-4)" stroke-width="1"/>
    </svg>
    <div class="es-graph-copy">
      <h2>{t("empty_gr_title")}</h2>
      <p>{t("empty_gr_desc")}</p>
      <div class="es-graph-note f-mono">{t("empty_gr_note")}</div>
      <div class="es-actions center">
        <button class="btn btn-gold" onclick={() => { appState.demoEmpty = false; appState.page = "vault"; }}>{t("empty_gr_action")}</button>
      </div>
    </div>
  </div>
{/if}

<style>
  .empty-root { flex: 1; min-height: 0; overflow: hidden; background: var(--bg-0); }

  /* ── 总览 ─────────────────────────────────────────────── */
  .es-overview { display: grid; grid-template-columns: 1.15fr 1.05fr; }
  .es-left { display: flex; flex-direction: column; padding: 18px 26px; border-right: 1px solid var(--l-1); min-height: 0; }
  .es-head { display: flex; align-items: baseline; justify-content: space-between; gap: 12px; }
  .es-head h2 { font-size: 14px; font-weight: 600; color: var(--t-1); letter-spacing: 0.04em; }
  .es-count { font-size: 10px; color: var(--t-4); }
  .es-sub { font-size: 10.5px; color: var(--t-4); margin-top: 3px; }
  .es-lines { flex: 1; min-height: 0; margin-top: 16px; position: relative; }
  .es-faint-row { height: 37px; display: flex; align-items: center; gap: 12px; border-bottom: 1px solid var(--l-1); opacity: 0.3; }
  .es-faint-row span:nth-child(1) { width: 22px; height: 22px; border: 1px solid var(--l-2); }
  .es-faint-row span:nth-child(2) { width: 150px; height: 6px; background: var(--l-2); }
  .es-faint-row span:nth-child(3) { margin-left: auto; width: 60px; height: 6px; background: var(--l-1); }
  .es-empty-center {
    position: absolute; left: 50%; top: 48%; transform: translate(-50%, -50%);
    display: flex; flex-direction: column; align-items: center; gap: 13px; width: 90%;
  }
  .es-empty-copy {
    font-family: var(--font-serif); font-size: 12.5px; color: var(--t-4);
    text-align: center; line-height: 1.7; width: 100%;
  }
  .es-actions { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; justify-content: center; }
  .es-actions.center { justify-content: center; }

  .es-right {
    display: flex; flex-direction: column; align-items: center; justify-content: center;
    gap: 20px; padding: 20px; min-height: 0;
  }
  .es-stack { position: relative; width: 250px; height: 150px; }
  .es-card {
    position: absolute; left: 0; top: 0; width: 250px; height: 150px;
    border-radius: 10px; background: var(--pocket-bg); border: 1px solid var(--pocket-edge);
  }
  .es-card.back-2 { transform: translate(16px, -12px) rotate(2deg); opacity: 0.34; }
  .es-card.back-1 { transform: translate(6px, 6px) rotate(-1.5deg); opacity: 0.6; }
  .es-card.front { display: flex; flex-direction: column; padding: 14px 16px; }
  .es-card-chip { width: 26px; height: 20px; border: 1px solid var(--pocket-stitch); border-radius: 2px; margin-top: 12px; }
  .es-card-num { font-size: 12px; color: var(--t-3); letter-spacing: 0.14em; margin-top: 13px; }
  .es-card-brand { margin-top: auto; font-size: 8px; color: var(--t-4); letter-spacing: 0.12em; }
  .es-right-copy { text-align: center; display: flex; flex-direction: column; gap: 3px; }
  .es-right-copy b { font-size: 11px; color: var(--t-2); font-weight: 500; }
  .es-right-copy span { font-size: 10px; color: var(--t-4); max-width: 280px; line-height: 1.5; }

  /* ── 资产库 ───────────────────────────────────────────── */
  .es-vault { display: grid; grid-template-columns: 210px 300px 1fr; }
  .es-col { min-height: 0; border-right: 1px solid var(--l-1); overflow: hidden; }
  .es-col:last-child { border-right: none; }
  .es-col-head {
    height: 30px; display: flex; align-items: center; padding: 0 12px;
    font-size: 9px; letter-spacing: 0.1em; color: var(--t-4);
    border-bottom: 1px solid var(--l-1); background: var(--bg-1);
  }
  .es-dirs { background: var(--bg-1); }
  .es-dir {
    height: 31px; display: flex; align-items: center; justify-content: space-between;
    padding: 0 12px; font-size: 12.5px; color: var(--t-3); opacity: 0.75;
  }
  .es-dir.on { color: var(--t-1); box-shadow: inset 2px 0 0 var(--gold); background: var(--act); opacity: 1; }
  .es-dir .f-mono { font-size: 10px; color: var(--t-4); }
  .es-subdir { height: 25px; display: flex; align-items: center; gap: 6px; padding-left: 27px; font-size: 11px; color: var(--t-4); }
  .es-subdir span { width: 4px; height: 4px; border: 1px solid var(--t-4); }
  .es-subdir b { margin-left: auto; padding-right: 12px; font-size: 9px; font-weight: 400; }
  .es-list { background: var(--bg-0); display: flex; flex-direction: column; }
  .es-list-row { height: 36px; display: flex; align-items: center; gap: 8px; padding: 0 12px; border-bottom: 1px solid var(--l-1); opacity: 0.3; }
  .es-list-row span:nth-child(2) { width: 110px; height: 5px; background: var(--l-2); }
  .es-list-row span:nth-child(3) { margin-left: auto; width: 42px; height: 5px; background: var(--l-1); }
  .es-dot { width: 6px; height: 6px; border: 1px solid var(--t-4); border-radius: 50%; }
  .es-list-note { margin-top: auto; padding: 10px 12px; font-size: 9.5px; color: var(--t-4); line-height: 1.5; border-top: 1px solid var(--l-1); }
  .es-detail { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 9px; padding: 24px; text-align: center; }
  .es-detail h2 { font-size: 18px; font-weight: 600; color: var(--t-2); }
  .es-detail p { font-size: 11.5px; color: var(--t-4); line-height: 1.6; max-width: 340px; }

  /* ── 注册台 ───────────────────────────────────────────── */
  .es-reg { display: grid; grid-template-columns: 1.04fr 1fr; }
  .es-reg-left { border-right: 1px solid var(--l-1); padding: 12px 22px; overflow-y: auto; }
  .es-sync-line { padding-bottom: 6px; border-bottom: 1px solid var(--l-1); margin-bottom: 5px; }
  .es-reg-block { padding: 8px 0; border-bottom: 1px solid var(--l-1); }
  .es-reg-title { display: flex; align-items: center; gap: 7px; margin-bottom: 5px; }
  .es-check { width: 11px; height: 11px; border: 1px solid var(--ok); display: inline-block; }
  .es-check.off { border-color: var(--t-4); opacity: 0.4; }
  .es-reg-title b { font-size: 12px; font-weight: 600; color: var(--t-2); }
  .es-reg-pill {
    display: inline-flex; align-items: center; height: 23px; padding: 0 9px;
    border: 1px dashed var(--l-2); color: var(--t-4); font-size: 10.5px; margin-left: 18px;
  }
  .es-reg-right { display: flex; flex-direction: column; min-height: 0; background: var(--bg-1); }
  .es-sheet-head { height: 34px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between; padding: 0 14px; border-bottom: 1px solid var(--l-1); }
  .es-sheet-head span:first-child { font-size: 9px; color: var(--gold); letter-spacing: 0.08em; }
  .es-sheet-row { height: 31px; display: flex; align-items: center; gap: 10px; padding: 0 14px; border-bottom: 1px solid var(--l-1); opacity: 0.34; }
  .es-sheet-row span:first-child { width: 52px; height: 5px; background: var(--l-2); }
  .es-sheet-row span:last-child { flex: 1; height: 8px; background: var(--l-1); }
  .es-sheet-row.short span:last-child { max-width: 120px; }
  .es-sheet-copy { padding: 12px 16px 13px; border-bottom: 1px solid var(--l-1); }
  .es-sheet-copy h2 { font-size: 18px; font-weight: 600; color: var(--t-2); }
  .es-sheet-copy p { font-size: 11px; color: var(--t-4); line-height: 1.55; margin: 5px 0 12px; }

  /* ── 图谱 ─────────────────────────────────────────────── */
  .es-graph { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 4px; position: relative; }
  .es-constellation { width: 520px; max-width: 60%; height: auto; opacity: 0.8; }
  .es-graph-copy { display: flex; flex-direction: column; align-items: center; text-align: center; gap: 5px; margin-top: -10px; }
  .es-graph-copy h2 { font-size: 18px; font-weight: 600; color: var(--t-2); }
  .es-graph-copy p { font-size: 11.5px; color: var(--t-4); line-height: 1.6; max-width: 420px; }
  .es-graph-note { font-size: 9px; color: var(--t-4); letter-spacing: 0.02em; margin: 3px 0 10px; max-width: 480px; }
</style>
