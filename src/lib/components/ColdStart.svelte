<!-- Anchor Vault v4.4 · 冷启动五步态（S6）
     规格书 CH-08 §8.1–8.4：
     01 主题与语言（可跳过）→ 02 主密码铸造（不可跳过）→ 03 恢复短语强制验证（不可跳过）
     → 04 一次性信任证明（可跳过）→ 05 首条资产引导（可跳过）
     本文件是纯视觉/交互壳，主密码与恢复短语仅存在于组件内存，不写盘、不联网。
-->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { appState, setTheme, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";

  let step = $state(1);
  let previewExit = true;

  // ── 01 主题与语言 ──────────────────────────────────────────
  let chosenTheme = $state<"dark" | "light">(appState.theme);
  let chosenLang = $state<"zh" | "en">(appState.lang);

  function pickTheme(theme: "dark" | "light") {
    chosenTheme = theme;
    setTheme(theme);
  }
  function pickLang(lang: "zh" | "en") {
    chosenLang = lang;
    appState.lang = lang;
  }

  // ── 02 主密码 ──────────────────────────────────────────────
  let master = $state("");
  let confirm = $state("");
  let revealMaster = $state(false);
  let weakAck = $state(false);

  const mixCount = $derived(
    [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(master)).length,
  );
  const noCommon = $derived(master.length > 0 && !/^(.)\1+$/.test(master) && !/password|qwerty|123456|letmein|admin/i.test(master));
  const entropy = $derived.by(() => {
    let score = 0;
    if (master.length >= 12) score++;
    if (master.length >= 16) score++;
    if (mixCount >= 3) score++;
    if (master.length >= 20 && mixCount >= 3) score++;
    return Math.min(4, score);
  });
  const entropyLabel = $derived(
    entropy <= 1 ? t("cold_entropy_weak") : entropy === 2 ? t("cold_entropy_medium") : entropy === 3 ? t("cold_entropy_strong") : t("cold_entropy_very"),
  );
  const masterValid = $derived(
    master.length >= 12 && master === confirm && noCommon && (entropy >= 2 || weakAck),
  );

  // ── 03 恢复短语 ────────────────────────────────────────────
  const phrase = [
    "anchor", "cedar", "harbor", "copper", "willow", "signal",
    "quartz", "meadow", "lantern", "cipher", "violet", "summit",
    "silver", "orchard", "beacon", "marble", "hollow", "nectar",
    "pillar", "canyon", "ember", "fusion", "garden", "tunnel",
  ];
  let wordsMasked = $state(true);
  let verifying = $state(false);
  let challengePositions = $state<number[]>([3, 11, 19]);
  let bank = $state<string[]>([]);
  let picks = $state<string[]>([]);
  let wrongPick = $state(false);
  let countdown = $state(10);
  let countdownTimer: ReturnType<typeof setInterval> | null = null;
  let wrongTimer: ReturnType<typeof setTimeout> | null = null;

  const recoveryReady = $derived(picks.length === 3 && countdown <= 0);

  function shuffle<T>(arr: T[]): T[] {
    const out = [...arr];
    for (let i = out.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1));
      [out[i], out[j]] = [out[j], out[i]];
    }
    return out;
  }

  function startVerify() {
    const all = Array.from({ length: 24 }, (_, i) => i + 1);
    challengePositions = shuffle(all).slice(0, 3).sort((a, b) => a - b);
    const correct = challengePositions.map((p) => phrase[p - 1]);
    const decoys = shuffle(phrase.filter((w) => !correct.includes(w))).slice(0, 9);
    bank = shuffle([...correct, ...decoys]);
    picks = [];
    wrongPick = false;
    wordsMasked = false;
    verifying = true;
    if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
    countdown = 10;
  }

  function pickWord(word: string) {
    if (picks.length >= 3) return;
    const expected = phrase[challengePositions[picks.length] - 1];
    if (word === expected) {
      picks = [...picks, word];
      wrongPick = false;
      if (picks.length === 3) startCountdown();
    } else {
      wrongPick = true;
      if (wrongTimer) clearTimeout(wrongTimer);
      wrongTimer = setTimeout(() => { wrongPick = false; }, 1100);
    }
  }

  function startCountdown() {
    if (countdownTimer) clearInterval(countdownTimer);
    countdown = 10;
    countdownTimer = setInterval(() => {
      countdown = Math.max(0, countdown - 1);
      if (countdown <= 0 && countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
    }, 1000);
  }

  function resetVerify() {
    if (countdownTimer) { clearInterval(countdownTimer); countdownTimer = null; }
    picks = [];
    countdown = 10;
    wrongPick = false;
    startVerify();
  }

  // ── 04 信任证明 ────────────────────────────────────────────
  let trustAck = $state(false);

  // ── 导航 ──────────────────────────────────────────────────
  function next() {
    if (step === 2 && !masterValid) return;
    if (step === 3 && !recoveryReady) return;
    if (step === 5) { finish(); return; }
    step += 1;
  }

  function back() {
    if (step > 1) step -= 1;
  }

  function skip() {
    if (step === 1) {
      pickTheme("dark");
      pickLang("zh");
      step = 2;
    } else if (step === 4) {
      step = 5;
    } else if (step === 5) {
      appState.demoEmpty = true;
      finish();
    }
  }

  function finish() {
    if (countdownTimer) clearInterval(countdownTimer);
    appState.coldStartOpen = false;
    appState.page = "overview";
    showToast(t("cold_done"));
  }

  function firstCard() {
    appState.demoEmpty = false;
    finish();
    appState.page = "vault";
  }
  function importVault() {
    appState.demoEmpty = false;
    finish();
    showToast(t("empty_ov_import"));
  }

  function closePreview() {
    appState.coldStartOpen = false;
    showToast(t("cold_preview_exit"));
  }

  function onKey(e: KeyboardEvent) {
    if (!appState.coldStartOpen) return;
    if (e.key === "Escape" && previewExit) closePreview();
  }

  onDestroy(() => {
    if (countdownTimer) clearInterval(countdownTimer);
    if (wrongTimer) clearTimeout(wrongTimer);
  });

  const steps = $derived([
    { n: 1, title: t("cold_step1"), desc: t("cold_step1_desc") },
    { n: 2, title: t("cold_step2"), desc: t("cold_step2_desc") },
    { n: 3, title: t("cold_step3"), desc: t("cold_step3_desc") },
    { n: 4, title: t("cold_step4"), desc: t("cold_step4_desc") },
    { n: 5, title: t("cold_step5"), desc: t("cold_step5_desc") },
  ]);
</script>

<svelte:window onkeydown={onKey} />

{#if appState.coldStartOpen}
  <div class="cold-start" role="dialog" aria-modal="true" aria-label={t("cold_title")}>
    <header class="cs-head">
      <div class="cs-brand">
        <svg width="17" height="17" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
          <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
        </svg>
        <span>Anchor Vault</span>
        <span class="cs-badge f-mono">LOCAL · 0 NETWORK</span>
      </div>
      <div class="cs-head-right">
        <span class="f-mono cs-stepcount">{t("cold_step_n", { n: step })}</span>
        {#if previewExit}
          <button class="lnk btn-xs" onclick={closePreview}>{t("cold_preview_exit")} · Esc</button>
        {/if}
      </div>
    </header>

    <div class="cs-body">
      <aside class="cs-rail" aria-label={t("cold_title")}>
        {#each steps as s (s.n)}
          <div class="cs-stepitem" class:on={step === s.n} class:done={step > s.n}>
            <span class="cs-stepno f-mono">{String(s.n).padStart(2, "0")}</span>
            <span class="cs-steptext">
              <b>{s.title}</b>
              <small>{s.desc}</small>
            </span>
          </div>
        {/each}
        <div class="cs-rail-note f-mono">
          <span class="dot-ok"></span> Argon2id · SQLCipher · WAL
        </div>
      </aside>

      <section class="cs-panel">
        <div class="cs-content">
        {#if step === 1}
          <div class="cs-eyebrow f-mono">01 · {t("cold_step1")}</div>
          <h1>{t("cold_theme_title")}</h1>
          <p class="cs-lead">{t("cold_theme_desc")}</p>
          <div class="theme-grid">
            <button class="theme-card" class:on={chosenTheme === "dark"} onclick={() => pickTheme("dark")}>
              <span class="theme-swatch dark">
                <i style="background:#0A0908"></i>
                <i style="background:#131210"></i>
                <i style="background:#CAA862"></i>
                <i style="background:#EFECE4"></i>
              </span>
              <b>{t("theme_dark")}</b>
              <small class="f-mono">#0C0B0A / #CAA862</small>
            </button>
            <button class="theme-card" class:on={chosenTheme === "light"} onclick={() => pickTheme("light")}>
              <span class="theme-swatch light">
                <i style="background:#F4F0E7"></i>
                <i style="background:#ECE7DC"></i>
                <i style="background:#8F6922"></i>
                <i style="background:#1C1A16"></i>
              </span>
              <b>{t("theme_light")}</b>
              <small class="f-mono">#F4F0E7 / #8F6922</small>
            </button>
          </div>

          <h2>{t("cold_lang_title")}</h2>
          <p class="cs-lead">{t("cold_lang_desc")}</p>
          <div class="lang-grid">
            <button class="lang-card" class:on={chosenLang === "zh"} onclick={() => pickLang("zh")}>
              <b>中文 · zh-CN</b><small>总览 / 资产库 / 注册台 / 关联图谱</small>
            </button>
            <button class="lang-card" class:on={chosenLang === "en"} onclick={() => pickLang("en")}>
              <b>English · en-US</b><small>Overview / Vault / Registration / Graph</small>
            </button>
          </div>

        {:else if step === 2}
          <div class="cs-eyebrow f-mono">02 · {t("cold_step2")}</div>
          <h1>{t("cold_master_title")}</h1>
          <p class="cs-lead">{t("cold_master_desc")}</p>

          <label class="cs-field">
            <span class="cs-field-label">{t("cold_master_placeholder")}</span>
            <div class="cs-input-wrap">
              <input
                class="cs-input f-mono"
                type={revealMaster ? "text" : "password"}
                bind:value={master}
                placeholder={t("cold_master_placeholder")}
                autocomplete="new-password"
              />
              <button class="cs-eye" onclick={() => { revealMaster = !revealMaster; }}>
                {revealMaster ? t("cold_hide") : t("cold_show")}
              </button>
            </div>
          </label>

          <label class="cs-field">
            <span class="cs-field-label">{t("cold_confirm_placeholder")}</span>
            <div class="cs-input-wrap">
              <input
                class="cs-input f-mono"
                type={revealMaster ? "text" : "password"}
                bind:value={confirm}
                placeholder={t("cold_confirm_placeholder")}
                autocomplete="new-password"
              />
            </div>
          </label>
          {#if confirm.length > 0 && master !== confirm}
            <div class="cs-error">{t("cold_mismatch")}</div>
          {/if}

          <div class="entropy-box">
            <div class="entropy-head">
              <span class="f-mono">ENTROPY</span>
              <b class:weak={entropy <= 1} class:medium={entropy === 2} class:strong={entropy === 3} class:very={entropy >= 4}>{entropyLabel}</b>
            </div>
            <div class="entropy-bars">
              {#each [1, 2, 3, 4] as i (i)}
                <span class="ebar" class:filled={entropy >= i} class:weak={entropy <= 1} class:medium={entropy === 2} class:strong={entropy === 3} class:very={entropy >= 4}></span>
              {/each}
            </div>
            <div class="entropy-rules">
              <span class:pass={master.length >= 12}><i></i>{t("cold_rule_len")}</span>
              <span class:pass={mixCount >= 3}><i></i>{t("cold_rule_mix")}</span>
              <span class:pass={noCommon}><i></i>{t("cold_rule_common")}</span>
            </div>
          </div>

          {#if entropy < 2 && master.length >= 12}
            <label class="weak-ack">
              <input type="checkbox" bind:checked={weakAck} />
              <span>{t("cold_weak_ack")}</span>
            </label>
          {/if}

          {#if !masterValid}
            <div class="cs-security-note f-mono">
              <span class="dot-warn"></span> {t("cold_master_required")}
            </div>
          {/if}

        {:else if step === 3}
          <div class="cs-eyebrow f-mono">03 · {t("cold_step3")}</div>
          <h1>{t("cold_recovery_title")}</h1>
          <p class="cs-lead">{t("cold_recovery_desc")}</p>

          <div class="phrase-head">
            <span class="f-mono">BIP-39 · 24 WORDS</span>
            <button class="btn btn-xs" onclick={() => { wordsMasked = !wordsMasked; }}>
              {wordsMasked ? t("cold_recovery_show") : t("cold_recovery_mask")}
            </button>
          </div>
          <div class="phrase-grid">
            {#each phrase as word, i (word)}
              <span class="phrase-cell">
                <i class="f-mono">{String(i + 1).padStart(2, "0")}</i>
                <b class="f-mono">{wordsMasked ? "••••••" : word}</b>
              </span>
            {/each}
          </div>

          {#if !verifying}
            <button class="btn btn-gold cs-verify-btn" onclick={startVerify}>{t("cold_recovery_verify")}</button>
          {:else}
            <div class="verify-box">
              <div class="verify-head">
                <span class="cs-field-label">
                  {t("cold_recovery_pick", { a: challengePositions[0], b: challengePositions[1], c: challengePositions[2] })}
                </span>
                <span class="f-mono verify-count">{picks.length} / 3</span>
              </div>
              <div class="verify-picks">
                {#each [0, 1, 2] as i (i)}
                  <span class="pick-slot" class:filled={picks[i]}>
                    <i class="f-mono">{challengePositions[i]}</i>
                    {picks[i] ?? "—"}
                  </span>
                {/each}
              </div>
              {#if wrongPick}<div class="cs-error">{t("cold_recovery_wrong")}</div>{/if}
              <div class="word-bank">
                {#each bank as word (word)}
                  <button class="word-chip f-mono" class:used={picks.includes(word)} onclick={() => pickWord(word)} disabled={picks.includes(word)}>
                    {word}
                  </button>
                {/each}
              </div>
              <div class="verify-actions">
                <button class="lnk btn-xs" onclick={resetVerify}>{t("cold_recovery_reset")}</button>
                {#if picks.length === 3}
                  <span class="tag tag-ok">{t("cold_recovery_ok")}</span>
                {/if}
              </div>
            </div>
          {/if}

          {#if picks.length === 3}
            <div class="countdown-card" class:ready={countdown <= 0}>
              <div class="countdown-head">
                <span class="f-mono">10s DELAY</span>
                <b>{countdown > 0 ? t("cold_countdown", { s: countdown }) : t("cold_recovery_ok")}</b>
              </div>
              <p>{t("cold_countdown_note")}</p>
              <div class="cd-track"><span style={`width:${(10 - countdown) * 10}%`}></span></div>
              {#if countdown > 0}<span class="cd-wait f-mono">{t("cold_recovery_wait")}</span>{/if}
            </div>
          {/if}

        {:else if step === 4}
          <div class="cs-eyebrow f-mono">04 · {t("cold_step4")}</div>
          <h1>{t("cold_trust_title")}</h1>
          <p class="cs-lead">{t("cold_trust_desc")}</p>

          <div class="trust-hero">
            <div class="trust-zero f-mono">0</div>
            <div class="trust-zero-copy">
              <b>{t("cold_trust_conn")}</b>
              <span class="f-mono">NETSTAT · ESTABLISHED = 0</span>
            </div>
          </div>

          <div class="trust-rows">
            <div class="trust-row">
              <span class="dot-ok"></span>
              <span>{t("cold_trust_db")}</span>
              <b class="f-mono">{t("cold_trust_ready")} · vault.db</b>
            </div>
            <div class="trust-row">
              <span class="dot-ok"></span>
              <span>{t("cold_trust_key")}</span>
              <b class="f-mono">{t("cold_trust_forged")} · 64 MiB</b>
            </div>
            <div class="trust-row">
              <span class="dot-ok"></span>
              <span>Ollama / BYOK</span>
              <b class="f-mono">disabled · user-initiated</b>
            </div>
          </div>

          <div class="airgap-sample">
            <div class="ag-sample-label f-mono">{t("cold_trust_airgap")}</div>
            <div class="ag-sample">
              <span class="ag-shield">
                <svg width="10" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" stroke="currentColor" stroke-width="1.7"/>
                </svg>
              </span>
              <span class="f-mono">LOCAL · 0 EGRESS</span>
              <span>password / PAN / CVV / OTP hard-blocked</span>
            </div>
          </div>

          <label class="weak-ack">
            <input type="checkbox" bind:checked={trustAck} />
            <span>{t("cold_trust_ack")}</span>
          </label>

        {:else}
          <div class="cs-eyebrow f-mono">05 · {t("cold_step5")}</div>
          <h1>{t("cold_first_title")}</h1>
          <p class="cs-lead">{t("cold_first_desc")}</p>

          <div class="first-card-stage">
            <div class="first-card">
              <div class="fc-top">
                <span class="fc-brand">BREX</span>
                <span class="fc-kind f-mono">CORPORATE · VISA</span>
              </div>
              <div class="fc-chip" aria-hidden="true"></div>
              <div class="fc-number f-mono">•••• •••• •••• 1185</div>
              <div class="fc-bottom">
                <span class="f-mono">ANCHOR STUDIO LLC</span>
                <span class="f-mono">09/29</span>
              </div>
              <div class="fc-watermark f-mono">{t("cold_first_card")}</div>
            </div>
            <div class="fc-side">
              <div class="fc-side-row"><span>GROUP</span><b>Overseas A</b></div>
              <div class="fc-side-row"><span>ADDRESS</span><b>Dover DE 19901</b></div>
              <div class="fc-side-row"><span>EGRESS</span><b>68.132.44.91</b></div>
              <div class="fc-side-row"><span>ZIP</span><b class="ok">matched</b></div>
            </div>
          </div>

          <div class="first-actions">
            <button class="btn btn-gold" onclick={firstCard}>{t("cold_first_create")}</button>
            <button class="btn" onclick={importVault}>{t("cold_first_import")}</button>
            <button class="lnk btn-xs" onclick={skip}>{t("cold_first_skip")}</button>
          </div>
        {/if}
        </div>

        <aside class="cs-ledger" aria-label={t("cold_ledger_label")}>
          <div class="lg-head">
            <span class="f-mono">{t("cold_ledger_label")}</span>
            <b class="f-mono">0{step} / 05</b>
          </div>

          {#if step === 1}
            <h3>{t("cold_ledger_1_title")}</h3>
            <p>{t("cold_ledger_1_p")}</p>
            <div class="lg-rows f-mono">
              <div><span>NETWORK</span><b>0 outgoing</b></div>
              <div><span>DATABASE</span><b>SQLCipher · WAL</b></div>
              <div><span>MASTER KEY</span><b>Argon2id · 64 MiB</b></div>
              <div><span>TELEMETRY</span><b>local only</b></div>
            </div>
          {:else if step === 2}
            <h3>{t("cold_ledger_2_title")}</h3>
            <p>{t("cold_ledger_2_p")}</p>
            <div class="lg-scale">
              <div class="lgs weak"><i></i><span>{t("cold_ledger_scale_weak")}</span></div>
              <div class="lgs medium"><i></i><span>{t("cold_ledger_scale_medium")}</span></div>
              <div class="lgs strong"><i></i><span>{t("cold_ledger_scale_strong")}</span></div>
              <div class="lgs very"><i></i><span>{t("cold_ledger_scale_very")}</span></div>
            </div>
          {:else if step === 3}
            <h3>{t("cold_ledger_3_title")}</h3>
            <p>{t("cold_ledger_3_p")}</p>
            <div class="lg-list f-mono">
              <div><span>01</span>{t("cold_ledger_3_rule1")}</div>
              <div><span>02</span>{t("cold_ledger_3_rule2")}</div>
              <div><span>03</span>{t("cold_ledger_3_rule3")}</div>
            </div>
          {:else if step === 4}
            <h3>{t("cold_ledger_4_title")}</h3>
            <p>{t("cold_ledger_4_p")}</p>
            <div class="lg-rows f-mono">
              <div><span>NETSTAT</span><b class="ok">0 ESTABLISHED</b></div>
              <div><span>VAULT.DB</span><b>created</b></div>
              <div><span>ARGON2ID</span><b>forged</b></div>
              <div><span>OLLAMA</span><b>disabled</b></div>
            </div>
          {:else}
            <h3>{t("cold_ledger_5_title")}</h3>
            <p>{t("cold_ledger_5_p")}</p>
            <div class="lg-list f-mono">
              <div><span>01</span>SAMPLE ONLY · NOT WRITTEN</div>
              <div><span>02</span>4-FIELD SEQUENCE COPY</div>
              <div><span>03</span>DOVER DE 19901 · ZIP MATCH</div>
            </div>
          {/if}

          <div class="lg-foot f-mono">
            <span class="dot-ok"></span>{t("cold_ledger_foot")}
          </div>
        </aside>
      </section>
    </div>

    <footer class="cs-foot">
      <div class="cs-progress">
        {#each steps as s (s.n)}
          <span class="cp-seg" class:on={step >= s.n}></span>
        {/each}
      </div>
      <div class="cs-foot-actions">
        {#if step > 1}
          <button class="btn btn-xs" onclick={back}>{t("cold_back")}</button>
        {/if}
        {#if step === 1 || step === 4 || step === 5}
          <button class="lnk btn-xs" onclick={skip}>{t("cold_skip")}</button>
        {/if}
        <button
          class="btn btn-xs btn-gold cs-next"
          onclick={next}
          disabled={(step === 2 && !masterValid) || (step === 3 && !recoveryReady)}
        >
          {step === 5 ? t("cold_finish") : t("cold_next")}
        </button>
      </div>
    </footer>
  </div>
{/if}

<style>
  .cold-start {
    position: fixed; inset: 0; z-index: 250;
    display: grid; grid-template-rows: 52px 1fr 44px;
    background: var(--bg-0); color: var(--t-2);
  }

  .cs-head {
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 0 22px; border-bottom: 1px solid var(--l-1); background: var(--bg-0);
  }
  .cs-brand { display: flex; align-items: center; gap: 8px; font-size: 14px; font-weight: 600; color: var(--t-1); letter-spacing: 0.06em; }
  .cs-badge {
    font-size: 8px; color: var(--gold); border: 1px solid var(--l-g);
    padding: 1px 5px; border-radius: 2px; letter-spacing: 0.08em; margin-left: 5px;
  }
  .cs-head-right { display: flex; align-items: center; gap: 12px; }
  .cs-stepcount { font-size: 9.5px; color: var(--t-4); letter-spacing: 0.08em; }

  .cs-body { display: grid; grid-template-columns: 268px 1fr; min-height: 0; }

  .cs-rail {
    border-right: 1px solid var(--l-1); background: var(--bg-1);
    padding: 26px 20px; display: flex; flex-direction: column; gap: 3px;
  }
  .cs-stepitem { display: flex; gap: 10px; padding: 9px 0; opacity: 0.55; border-left: 1px solid transparent; padding-left: 9px; }
  .cs-stepitem.on { opacity: 1; border-left-color: var(--gold); }
  .cs-stepitem.done { opacity: 0.78; }
  .cs-stepno { font-size: 10px; color: var(--t-4); width: 18px; flex-shrink: 0; padding-top: 1px; }
  .cs-stepitem.on .cs-stepno { color: var(--gold); }
  .cs-steptext { display: flex; flex-direction: column; gap: 1px; }
  .cs-steptext b { font-size: 12.5px; font-weight: 600; color: var(--t-2); }
  .cs-stepitem.on .cs-steptext b { color: var(--t-1); }
  .cs-steptext small { font-size: 10px; color: var(--t-4); }
  .cs-rail-note {
    margin-top: auto; font-size: 8.5px; color: var(--t-4);
    display: flex; align-items: center; gap: 5px; padding-top: 18px; border-top: 1px solid var(--l-1);
  }

  .cs-panel {
    overflow-y: auto; padding: 32px 40px 40px;
    max-width: 1180px; width: 100%;
    display: grid; grid-template-columns: minmax(0, 1fr) 242px;
    gap: 42px; align-items: start;
  }
  .cs-content { min-width: 0; }
  .cs-eyebrow { font-size: 9px; letter-spacing: 0.16em; color: var(--gold); margin-bottom: 8px; }
  .cs-panel h1 { font-size: 24px; line-height: 1.25; font-weight: 600; color: var(--t-1); letter-spacing: 0.01em; }
  .cs-panel h2 { font-size: 14px; font-weight: 600; color: var(--t-1); margin: 22px 0 4px; }
  .cs-lead { font-size: 12px; line-height: 1.65; color: var(--t-3); max-width: 620px; margin-top: 7px; }

  /* 01 */
  .theme-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 16px; max-width: 620px; }
  .theme-card {
    display: flex; flex-direction: column; gap: 7px; align-items: flex-start;
    padding: 10px; border: 1px solid var(--l-1); background: var(--bg-1);
    border-radius: 2px; cursor: pointer; text-align: left;
    transition: border-color 0.13s, background 0.13s;
  }
  .theme-card:hover { border-color: var(--l-2); }
  .theme-card.on { border-color: var(--gold); background: var(--act); }
  .theme-swatch { width: 100%; height: 66px; display: grid; grid-template-columns: repeat(4, 1fr); border: 1px solid var(--l-1); }
  .theme-swatch i { display: block; }
  .theme-card b { font-size: 12.5px; color: var(--t-1); font-weight: 600; }
  .theme-card small { font-size: 8.5px; color: var(--t-4); }
  .lang-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 10px; max-width: 620px; }
  .lang-card {
    display: flex; flex-direction: column; gap: 3px; padding: 9px 11px;
    border: 1px solid var(--l-1); background: var(--bg-1); border-radius: 2px;
    cursor: pointer; text-align: left;
  }
  .lang-card.on { border-color: var(--gold); background: var(--act); }
  .lang-card b { font-size: 12px; color: var(--t-1); font-weight: 600; }
  .lang-card small { font-size: 9.5px; color: var(--t-4); }

  /* 02 */
  .cs-field { display: flex; flex-direction: column; gap: 4px; margin-top: 14px; max-width: 520px; }
  .cs-field-label { font-size: 10.5px; color: var(--t-3); }
  .cs-input-wrap { display: flex; align-items: center; border: 1px solid var(--l-2); background: var(--bg-in); }
  .cs-input-wrap:focus-within { border-color: var(--gold); }
  .cs-input {
    flex: 1; border: none; background: transparent; color: var(--t-1);
    font-size: 12px; padding: 7px 9px; outline: none;
  }
  .cs-eye {
    border: none; background: transparent; color: var(--t-4);
    font-family: var(--font-serif); font-size: 10.5px; padding: 0 8px; cursor: pointer;
  }
  .cs-eye:hover { color: var(--gold); }
  .cs-error { font-size: 11.5px; color: var(--err); margin-top: 5px; }

  .entropy-box { margin-top: 16px; max-width: 520px; border: 1px solid var(--l-1); background: var(--bg-1); padding: 9px 11px; }
  .entropy-head { display: flex; align-items: center; justify-content: space-between; font-size: 9px; color: var(--t-4); letter-spacing: 0.08em; }
  .entropy-head b { font-size: 10.5px; font-weight: 600; letter-spacing: 0.03em; }
  .entropy-head b.weak { color: var(--err); }
  .entropy-head b.medium { color: var(--warn); }
  .entropy-head b.strong, .entropy-head b.very { color: var(--ok); }
  .entropy-bars { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3px; margin: 6px 0 8px; }
  .ebar { height: 4px; background: var(--l-1); }
  .ebar.filled.weak { background: var(--err); }
  .ebar.filled.medium { background: var(--warn); }
  .ebar.filled.strong, .ebar.filled.very { background: var(--ok); }
  .entropy-rules { display: flex; flex-direction: column; gap: 3px; }
  .entropy-rules span { display: flex; align-items: center; gap: 6px; font-size: 10px; color: var(--t-4); }
  .entropy-rules span i { width: 4px; height: 4px; border: 1px solid var(--t-4); display: inline-block; transform: rotate(45deg); }
  .entropy-rules span.pass { color: var(--t-2); }
  .entropy-rules span.pass i { background: var(--ok); border-color: var(--ok); }
  .weak-ack { display: flex; align-items: flex-start; gap: 7px; margin-top: 12px; max-width: 560px; font-size: 10.5px; color: var(--warn); line-height: 1.5; }
  .weak-ack input { margin-top: 2px; accent-color: var(--gold); }
  .cs-security-note { display: flex; align-items: center; gap: 6px; margin-top: 12px; font-size: 9px; color: var(--t-4); }

  /* 03 */
  .phrase-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-top: 14px; max-width: 640px; }
  .phrase-head span { font-size: 9px; color: var(--gold); letter-spacing: 0.1em; }
  .phrase-grid { display: grid; grid-template-columns: repeat(6, 1fr); gap: 1px; background: var(--l-1); border: 1px solid var(--l-1); margin-top: 6px; max-width: 640px; }
  .phrase-cell { background: var(--bg-1); display: flex; align-items: center; gap: 6px; padding: 5px 7px; min-width: 0; }
  .phrase-cell i { font-style: normal; font-size: 8px; color: var(--t-4); width: 13px; flex-shrink: 0; }
  .phrase-cell b { font-size: 10px; font-weight: 400; color: var(--t-2); overflow: hidden; text-overflow: ellipsis; }
  .cs-verify-btn { margin-top: 13px; }
  .verify-box { margin-top: 13px; max-width: 640px; border: 1px solid var(--l-g); background: var(--bg-1); padding: 10px 11px; }
  .verify-head { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; }
  .verify-count { font-size: 9px; color: var(--gold); }
  .verify-picks { display: grid; grid-template-columns: repeat(3, 1fr); gap: 5px; margin: 7px 0; }
  .pick-slot { display: flex; align-items: center; gap: 6px; border: 1px dashed var(--l-2); padding: 5px 7px; font-size: 10.5px; color: var(--t-4); }
  .pick-slot.filled { border-style: solid; border-color: var(--ok); color: var(--t-1); background: rgba(74,166,120,0.06); }
  .pick-slot i { font-style: normal; font-size: 8px; color: var(--t-4); }
  .word-bank { display: flex; flex-wrap: wrap; gap: 4px; }
  .word-chip {
    border: 1px solid var(--l-1); background: var(--bg-0); color: var(--t-2);
    font-size: 9.5px; padding: 2px 6px; border-radius: 2px; cursor: pointer;
  }
  .word-chip:hover { border-color: var(--l-g); color: var(--gold); }
  .word-chip.used { opacity: 0.28; text-decoration: line-through; cursor: default; }
  .verify-actions { display: flex; align-items: center; gap: 8px; margin-top: 7px; }
  .countdown-card { margin-top: 13px; max-width: 640px; border: 1px solid var(--warn); background: var(--bg-1); padding: 9px 11px; }
  .countdown-card.ready { border-color: var(--ok); }
  .countdown-head { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; }
  .countdown-head span { font-size: 8.5px; color: var(--warn); letter-spacing: 0.08em; }
  .countdown-head b { font-size: 11.5px; color: var(--t-1); font-weight: 600; }
  .countdown-card p { font-size: 10px; line-height: 1.5; color: var(--t-3); margin: 4px 0 6px; }
  .cd-track { height: 2px; background: var(--l-1); }
  .cd-track span { display: block; height: 100%; background: var(--gold); transition: width 0.35s linear; }
  .cd-wait { display: block; font-size: 8.5px; color: var(--t-4); margin-top: 4px; }

  /* 04 */
  .trust-hero {
    display: flex; align-items: center; gap: 18px; margin-top: 16px;
    border: 1px solid var(--l-g); background: var(--bg-1); padding: 14px 18px; max-width: 620px;
  }
  .trust-zero { font-size: 46px; line-height: 1; color: var(--ok); letter-spacing: -0.04em; }
  .trust-zero-copy { display: flex; flex-direction: column; gap: 2px; }
  .trust-zero-copy b { font-size: 12px; color: var(--t-1); font-weight: 600; }
  .trust-zero-copy span { font-size: 8.5px; color: var(--t-4); letter-spacing: 0.06em; }
  .trust-rows { margin-top: 10px; max-width: 620px; border-top: 1px solid var(--l-1); }
  .trust-row { display: flex; align-items: center; gap: 7px; min-height: 28px; border-bottom: 1px solid var(--l-1); font-size: 11px; color: var(--t-2); }
  .trust-row b { margin-left: auto; font-size: 9.5px; font-weight: 400; color: var(--t-4); }
  .airgap-sample { margin-top: 14px; max-width: 620px; }
  .ag-sample-label { font-size: 8.5px; color: var(--t-4); letter-spacing: 0.08em; margin-bottom: 4px; }
  .ag-sample {
    height: 24px; display: flex; align-items: center; gap: 8px; padding: 0 9px;
    border: 1px solid var(--l-g); background: var(--bg-0); font-size: 9px; color: var(--t-4);
  }
  .ag-sample .ag-shield { color: var(--ok); display: inline-flex; }
  .ag-sample span:nth-child(2) { color: var(--gold); }

  /* 05 */
  .first-card-stage { display: flex; gap: 18px; align-items: flex-start; margin-top: 18px; flex-wrap: wrap; }
  .first-card {
    position: relative; width: 300px; height: 180px; padding: 14px 16px;
    background: var(--pocket-bg); border: 1px solid var(--pocket-edge);
    border-radius: 10px; overflow: hidden;
    box-shadow: 0 18px 40px rgba(0,0,0,0.35);
    display: flex; flex-direction: column;
  }
  .fc-top { display: flex; align-items: center; justify-content: space-between; }
  .fc-brand { font-size: 15px; font-weight: 600; letter-spacing: 0.16em; color: var(--t-1); }
  .fc-kind { font-size: 7.5px; color: var(--t-4); letter-spacing: 0.1em; }
  .fc-chip { width: 30px; height: 23px; margin-top: 16px; border: 1px solid var(--pocket-stitch); border-radius: 3px; }
  .fc-number { font-size: 15px; color: var(--t-1); letter-spacing: 0.1em; margin-top: 15px; }
  .fc-bottom { display: flex; align-items: center; justify-content: space-between; margin-top: auto; font-size: 8.5px; color: var(--t-3); }
  .fc-watermark {
    position: absolute; left: 16px; bottom: 30px; font-size: 8px;
    color: var(--warn); border: 1px solid var(--warn); padding: 1px 4px;
    letter-spacing: 0.05em; opacity: 0.85;
  }
  .fc-side { display: flex; flex-direction: column; min-width: 210px; border-top: 1px solid var(--l-1); }
  .fc-side-row { display: flex; align-items: baseline; justify-content: space-between; gap: 14px; padding: 6px 0; border-bottom: 1px solid var(--l-1); }
  .fc-side-row span { font-family: var(--font-mono); font-size: 8.5px; color: var(--t-4); letter-spacing: 0.06em; }
  .fc-side-row b { font-size: 10.5px; font-weight: 400; color: var(--t-2); }
  .fc-side-row b.ok { color: var(--ok); }
  .first-actions { display: flex; align-items: center; gap: 8px; margin-top: 20px; flex-wrap: wrap; }

  /* footer */
  .cs-foot {
    display: flex; align-items: center; justify-content: space-between; gap: 16px;
    padding: 0 22px; border-top: 1px solid var(--l-1); background: var(--bg-0);
  }
  .cs-progress { display: flex; gap: 4px; }
  .cp-seg { width: 22px; height: 1.5px; background: var(--l-2); display: block; }
  .cp-seg.on { background: var(--gold); }
  .cs-foot-actions { display: flex; align-items: center; gap: 8px; }
  .cs-next { min-width: 82px; justify-content: center; }
  .cs-next:disabled {
    opacity: 0.55; cursor: default;
    background: var(--bg-2); border-color: var(--l-2); color: var(--t-4);
  }

  /* ---- 右侧本机信任账本 ---- */
  .cs-ledger {
    border-left: 1px solid var(--l-1); padding: 4px 0 0 20px;
    align-self: stretch; min-height: 360px;
    display: flex; flex-direction: column;
    position: sticky; top: 0;
  }
  .lg-head {
    display: flex; align-items: baseline; justify-content: space-between; gap: 8px;
    padding-bottom: 6px; border-bottom: 1px solid var(--l-1);
    font-size: 8px; color: var(--gold); letter-spacing: 0.12em;
  }
  .lg-head b { font-size: 8px; font-weight: 400; color: var(--t-4); }
  .cs-ledger h3 { font-size: 12.5px; font-weight: 600; color: var(--t-1); margin-top: 13px; }
  .cs-ledger p { font-size: 10px; line-height: 1.6; color: var(--t-4); margin-top: 5px; }

  .lg-rows { margin-top: 11px; border-top: 1px solid var(--l-1); }
  .lg-rows > div {
    display: flex; align-items: baseline; justify-content: space-between; gap: 8px;
    min-height: 24px; padding: 4px 0; border-bottom: 1px solid var(--l-1);
    font-size: 8.5px;
  }
  .lg-rows span { color: var(--t-4); letter-spacing: 0.05em; }
  .lg-rows b { font-weight: 400; color: var(--t-2); text-align: right; }
  .lg-rows b.ok { color: var(--ok); }

  .lg-scale { margin-top: 11px; display: flex; flex-direction: column; gap: 5px; }
  .lgs { display: flex; align-items: center; gap: 7px; font-size: 9.5px; color: var(--t-3); }
  .lgs i { width: 4px; height: 4px; display: inline-block; flex-shrink: 0; }
  .lgs.weak i { background: var(--err); }
  .lgs.medium i { background: var(--warn); }
  .lgs.strong i { background: var(--ok); }
  .lgs.very i { background: var(--gold); }

  .lg-list { margin-top: 11px; display: flex; flex-direction: column; gap: 5px; }
  .lg-list > div {
    display: flex; gap: 7px; font-size: 8.5px; color: var(--t-3); line-height: 1.5;
    padding-bottom: 4px; border-bottom: 1px solid var(--l-1);
  }
  .lg-list span { color: var(--gold); flex-shrink: 0; }

  .lg-foot {
    margin-top: auto; padding-top: 18px; border-top: 1px solid var(--l-1);
    display: flex; align-items: center; gap: 5px;
    font-size: 8px; color: var(--t-4); letter-spacing: 0.04em;
  }

  @media (max-width: 1180px) {
    .cs-panel { grid-template-columns: minmax(0, 1fr); max-width: 860px; }
    .cs-ledger { display: none; }
  }
</style>
