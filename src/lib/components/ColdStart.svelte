<!-- Anchor Vault v4.4 · 冷启动五步态（S6）
     规格书 CH-08 §8.1–8.4：
     01 主题与语言（可跳过）→ 02 主密码铸造（不可跳过）→ 03 恢复短语强制验证（不可跳过）
     → 04 一次性信任证明（可跳过）→ 05 首条资产引导（可跳过）
     本文件是纯视觉/交互壳，主密码与恢复短语仅存在于组件内存，不写盘、不联网。
-->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { appState, setTheme, showToast } from "../stores/appState.svelte";
  import { openImportWizard } from "../stores/navigationStore.svelte";
  import {
    bootstrap,
    checkPassphraseStrength,
    forgeMasterKey,
    hasTauriRuntime,
    probeEnvelope,
    refreshSecurityStatus,
    vaultStore,
  } from "../stores/vaultStore.svelte";
  import type { CheckPassphraseStrengthResponse } from "../types";
  import { t } from "../i18n";

  let step = $state(1);
  let forgedInSession = $state(false);

  const isDevMigration = $derived(
    hasTauriRuntime() && vaultStore.probeStatus?.envelope_status === "dev_migration_needed",
  );
  const isMandatorySetup = $derived(
    hasTauriRuntime() &&
      (vaultStore.probeStatus?.envelope_status === "uninitialized" ||
        vaultStore.probeStatus?.envelope_status === "dev_migration_needed") &&
      !forgedInSession,
  );
  const previewExit = $derived(!hasTauriRuntime() || vaultStore.initialized);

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
  // CH-14：下一步将一次性展示 24 词 BIP-39 恢复短语并强制抄写备份；同时遗忘主口令与 24 词将永久锁定数据（forge 时 confirm_weak_ack 恒为 false）。
  let lossAck = $state(false);
  let forging = $state(false);
  let forgeError = $state<string | null>(null);
  let strengthReport = $state<CheckPassphraseStrengthResponse | null>(null);
  let strengthSeq = 0;
  // ── 03 24 词一次性展示与抽检（Phase 3A · CH-14） ──
  let forgedWords = $state<string[]>([]);
  let quizPositions = $state<number[]>([]);
  let quizAnswers = $state<string[]>(["", "", ""]);
  let cooldownSecs = $state(0);
  let showWords = $state(true);
  let cooldownTimer: ReturnType<typeof setInterval> | null = null;
  let step3CountdownDone = $state(false);

  function clearStep3Cooldown(): void {
    if (cooldownTimer) {
      clearInterval(cooldownTimer);
      cooldownTimer = null;
    }
  }

  function startStep3Cooldown(): void {
    if (step3CountdownDone) return;
    if (cooldownTimer) return;
    clearStep3Cooldown();
    cooldownSecs = 10;
    cooldownTimer = setInterval(() => {
      if (cooldownSecs > 0) cooldownSecs -= 1;
      if (cooldownSecs <= 0) {
        cooldownSecs = 0;
        step3CountdownDone = true;
        clearStep3Cooldown();
      }
    }, 1000);
  }

  function pickQuizPositions(): void {
    const picked = new Set<number>();
    while (picked.size < 3) {
      picked.add(Math.floor(Math.random() * 24) + 1);
    }
    quizPositions = [...picked].sort((a, b) => a - b);
    quizAnswers = ["", "", ""];
  }

  function wipeStep3Secrets(): void {
    forgedWords = [];
    quizAnswers = ["", "", ""];
    quizPositions = [];
    showWords = true;
  }

  function wipeAllSecrets(): void {
    master = "";
    confirm = "";
    strengthReport = null;
    wipeStep3Secrets();
    lossAck = false;
  }

  onDestroy(() => {
    clearStep3Cooldown();
    wipeAllSecrets();
  });

  // Tauri 内实时走后端强度评估（含序列护栏防乱序）；纯预览回退本地启发式。
  $effect(() => {
    const pwd = master;
    if (!hasTauriRuntime() || pwd.length === 0) {
      strengthReport = null;
      return;
    }
    const seq = ++strengthSeq;
    const timer = setTimeout(() => {
      void checkPassphraseStrength(pwd).then((res) => {
        if (seq === strengthSeq) strengthReport = res;
      }).catch(() => {
        if (seq === strengthSeq) strengthReport = null;
      });
    }, 220);
    return () => clearTimeout(timer);
  });

  const mixCount = $derived(
    [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(master)).length,
  );
  const noCommon = $derived(master.length > 0 && !/^(.)\1+$/.test(master) && !/password|qwerty|123456|letmein|admin/i.test(master));
  const backendLevel = $derived(strengthReport?.report.level ?? null);
  const entropy = $derived.by(() => {
    if (backendLevel === "weak") return 1;
    if (backendLevel === "medium") return 2;
    if (backendLevel === "strong") return 3;
    if (backendLevel === "very_strong") return 4;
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
  const backendMeetsMinimum = $derived(
    !hasTauriRuntime() ? true : (strengthReport?.report.meets_minimum ?? false),
  );
  const backendWarnings = $derived(strengthReport?.report.warnings ?? []);
  const masterValid = $derived(
    master.length >= 12 &&
      master === confirm &&
      noCommon &&
      backendMeetsMinimum &&
      lossAck &&
      !forging,
  );

  // ── 03 24 词强制验证（Phase 3A · CH-14） ──
  let recoveryAck = $state(false);
  const hasRealWords = $derived(forgedWords.length === 24);
  const quizAllMatch = $derived.by(() => {
    if (forgedWords.length !== 24 || quizPositions.length !== 3) return false;
    for (let i = 0; i < 3; i++) {
      const pos = quizPositions[i];
      const expected = (forgedWords[pos - 1] ?? "").trim().toLowerCase();
      const got = (quizAnswers[i] ?? "").trim().toLowerCase();
      if (!got || got !== expected) return false;
    }
    return true;
  });
  const recoveryReady = $derived(
    hasRealWords ? cooldownSecs === 0 && quizAllMatch : recoveryAck,
  );

  // ── 04 信任证明 ────────────────────────────────────────────
  let trustAck = $state(false);

  // 挂载即取后端真实安全状态（预览态不伪造，保持空态与诚实说明）。
  onMount(() => {
    if (!hasTauriRuntime()) return;
    void refreshSecurityStatus().catch(() => {});
  });

  // 进入第 4 步时再取一次，确保展示的是可达的最新后端状态。
  $effect(() => {
    if (step === 4 && hasTauriRuntime()) {
      void refreshSecurityStatus().catch(() => {});
    }
  });

  // 进入 Step 3 且持有真实 24 词时启动 10s 不可跳过倒计时；离开 Step 3 即清理。
  $effect(() => {
    if (step === 3 && forgedWords.length === 24) {
      if (!step3CountdownDone && cooldownSecs === 0 && !cooldownTimer) {
        startStep3Cooldown();
      }
    } else if (step !== 3) {
      clearStep3Cooldown();
      cooldownSecs = 0;
      step3CountdownDone = false;
    }
  });

  type SecRow = { label: string; value: string; tone: "ok" | "warn" | "err" };

  /** 据实映射 vaultStore.securityStatus；无数据时不输出任何「已完成」断言。 */
  const securityRows = $derived.by<SecRow[]>(() => {
    const s = vaultStore.securityStatus;
    const zh = appState.lang === "zh";
    if (!s) {
      return [{
        label: zh ? "后端安全状态" : "Security status",
        value: hasTauriRuntime()
          ? (zh ? "未取得 · 解锁后重试" : "unavailable · unlock and retry")
          : (zh ? "预览模式 · 非持久化" : "preview mode · non-persistent"),
        tone: "warn",
      }];
    }
    return [
      {
        label: t("cold_trust_db"),
        value: zh
          ? `预写日志 ${s.sqlcipher_wal ? "已启用" : "未启用"} · 完整性${s.cipher_integrity ? "已验证" : "待检查"} · 结构版本 v${s.schema_version ?? "—"}`
          : `WAL ${s.sqlcipher_wal ? "on" : "off"} · integrity ${s.cipher_integrity ? "verified" : "pending"} · schema v${s.schema_version ?? "—"}`,
        tone: s.sqlcipher_wal ? "ok" : "warn",
      },
      {
        label: zh ? "运行模式" : "Run mode",
        value: zh
          ? `${s.dev_mode ? "开发模式" : "正式模式"} · ${s.locked ? "已锁定" : "已解锁"}`
          : `${s.dev_mode ? "Development" : "Production"} · ${s.locked ? "Locked" : "Unlocked"}`,
        tone: !s.dev_mode && !s.locked ? "ok" : "warn",
      },
      {
        label: t("cold_trust_conn"),
        value: zh
          ? `${s.outbound_connections} 个连接 · 策略 ${s.csp_connect_src}`
          : `${s.outbound_connections} connections · policy ${s.csp_connect_src}`,
        tone: s.outbound_connections === 0 ? "ok" : "err",
      },
      {
        label: t("cold_trust_key"),
        value: `v${s.envelope_version ?? "—"} · ${envelopeStatusLabel(s.envelope_status, zh)} · ${argonParamsLabel(s, zh)}`,
        tone: s.envelope_status === "unlocked" ? "ok" : "warn",
      },
    ];
  });

  /** 信封状态 → 用户可读标签（无技术黑话断言） */
  function envelopeStatusLabel(status: string, zh: boolean): string {
    if (status === "unlocked") return zh ? "已解锁" : "Unlocked";
    if (status === "locked") return zh ? "已锁定" : "Locked";
    if (status === "dev_migration_needed") return zh ? "待迁移" : "Migration pending";
    if (status === "integrity_unchecked") return zh ? "待校验" : "Unchecked";
    if (status === "uninitialized") return zh ? "未铸造" : "Not forged";
    return status;
  }

  /** Argon2 参数 → 用户可读标签（保留真实数值） */
  function argonParamsLabel(s: NonNullable<typeof vaultStore.securityStatus>, zh: boolean): string {
    const p = s.argon2_params;
    if (!p) return "—";
    const mib = Math.round(p.memory_kib / 1024);
    return zh
      ? `密钥派生保护 · 内存 ${mib}MiB · 迭代 ${p.iterations} · 并发 ${p.parallelism}`
      : `key derivation · memory ${mib}MiB · t=${p.iterations} · p=${p.parallelism}`;
  }

  // ── 导航 ──────────────────────────────────────────────────
  async function next() {
    if (step === 2) {
      if (!masterValid || forging) return;
      // 信封已铸造（重放冷启动）时直接前进，不重复铸造。
      if (!isMandatorySetup && hasTauriRuntime()) {
        step += 1;
        return;
      }
      if (!hasTauriRuntime()) {
        step += 1;
        return;
      }
      forging = true;
      forgeError = null;
      const passphrase = master;
      try {
        const res = await forgeMasterKey({
          passphrase,
          confirm_weak_ack: false,
          strength_check: strengthReport?.report,
          migrate_dev_vault: isDevMigration,
        });
        forgedWords = [...(res.recovery_phrase_words ?? [])];
        if (forgedWords.length === 24) {
          pickQuizPositions();
          showWords = true;
          recoveryAck = false;
          step3CountdownDone = false;
        }
        master = "";
        confirm = "";
        strengthReport = null;
        forgedInSession = true;
        await probeEnvelope().catch(() => null);
        await refreshSecurityStatus().catch(() => null);
        step += 1;
        if (forgedWords.length === 24 && !step3CountdownDone) startStep3Cooldown();
      } catch (raw) {
        const err = raw as { message?: string };
        forgeError = err.message ?? (appState.lang === "zh" ? "铸造失败" : "Forge failed");
      } finally {
        forging = false;
      }
      return;
    }
    if (step === 3) {
      if (!recoveryReady) return;
      if (forgedWords.length === 24) {
        clearStep3Cooldown();
        cooldownSecs = 0;
        wipeStep3Secrets();
      }
      step += 1;
      return;
    }
    if (step === 5) {
      await finish();
      return;
    }
    step += 1;
  }

  function back() {
    if (step === 3) {
      clearStep3Cooldown();
      cooldownSecs = 0;
      step3CountdownDone = false;
    }
    if (step > 1) step -= 1;
  }

  function skip() {
    if (isMandatorySetup) return;
    if (step === 1) {
      pickTheme("dark");
      pickLang("zh");
      step = 2;
    } else if (step === 4) {
      step = 5;
    } else if (step === 5) {
      appState.demoEmpty = true;
      void finish();
    }
  }

  async function finish() {
    if (hasTauriRuntime()) {
      try {
        await bootstrap();
      } catch {
        /* 保持冷启动开启，由 Notice 呈现错误 */
        return;
      }
      await probeEnvelope().catch(() => null);
      await refreshSecurityStatus().catch(() => null);
      appState.locked = false;
    }
    clearStep3Cooldown();
    cooldownSecs = 0;
    step3CountdownDone = false;
    wipeAllSecrets();
    recoveryAck = false;
    trustAck = false;
    appState.coldStartOpen = false;
    appState.page = "overview";
    showToast(t("cold_done"));
  }

  function firstCard() {
    appState.demoEmpty = false;
    void finish();
    appState.page = "vault";
  }
  async function importVault() {
    appState.demoEmpty = false;
    await finish();
    openImportWizard();
  }

  function closePreview() {
    clearStep3Cooldown();
    cooldownSecs = 0;
    step3CountdownDone = false;
    wipeAllSecrets();
    recoveryAck = false;
    trustAck = false;
    appState.coldStartOpen = false;
    showToast(t("cold_preview_exit"));
  }

  function onKey(e: KeyboardEvent) {
    if (!appState.coldStartOpen) return;
    if (e.key === "Escape" && previewExit) closePreview();
  }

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
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path class="av-emblem-path" d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.3"/>
          <circle class="av-emblem-path" cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.2"/>
        </svg>
        <span>Anchor Vault</span>
      </div>
      <div class="cs-head-right">
        <span class="f-mono cs-stepcount">{t("cold_step_n", { n: step })}</span>
        {#if previewExit}
          <button class="lnk btn-xs" onclick={closePreview}>{t("cold_preview_exit")} · Esc</button>
        {/if}
      </div>
    </header>

    {#if isDevMigration}
      <div class="cs-migrate f-mono" role="status">
        <span class="dot-warn"></span>
        {appState.lang === "zh" ? "接管现有开发库 · 旧口令文件将迁移至加密信封并粉碎原文件" : "Migrate dev vault · legacy passphrase file moves into the encrypted envelope and the original is shredded"}
      </div>
    {/if}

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
        <div class="cs-rail-note">
          <span class="dot-ok"></span> {appState.lang === "zh" ? "离线本机加密" : "Offline local vault"}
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
              <b>{appState.lang === "zh" ? "中文 · zh-CN" : "Chinese (zh-CN)"}</b><small>{appState.lang === "zh" ? "总览 / 资产库 / 注册台 / 邮箱中枢 / 关联图谱" : "Overview / Vault / Registration / Mail Hub / Relation Graph"}</small>
            </button>
            <button class="lang-card" class:on={chosenLang === "en"} onclick={() => pickLang("en")}>
              <b>English · en-US</b><small>Overview / Vault / Registration / Mail Hub / Graph</small>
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

          {#if !isMandatorySetup && hasTauriRuntime()}
            <div class="cs-security-note f-mono">
              <span class="dot-ok"></span>
              {appState.lang === "zh" ? "信封已铸造，可直接继续，无需重复铸造。" : "Envelope already forged · you may continue without re-forging."}
            </div>
          {/if}

          {#if backendWarnings.length > 0}
            <div class="cs-warnings f-mono" role="status">
              {#each backendWarnings as w (w)}
                <span>{w}</span>
              {/each}
            </div>
          {/if}

          <label class="weak-ack">
            <input type="checkbox" bind:checked={lossAck} />
            <span style="font-size:11.5px;line-height:1.45;">{appState.lang === "zh" ? "下一步将一次性展示 24 词 BIP-39 恢复短语，请离线抄写备份；同时遗忘主口令与 24 词将永久锁定数据" : "The next step shows your 24-word BIP-39 recovery phrase once — back it up offline; losing both passphrase and 24 words locks data permanently"}</span>
          </label>

          {#if forgeError}
            <div class="cs-error" role="alert">{forgeError}</div>
          {/if}

          {#if !masterValid}
            <div class="cs-security-note f-mono">
              <span class="dot-warn"></span> {t("cold_master_required")}
            </div>
          {/if}

        {:else if step === 3}
          <div class="cs-eyebrow f-mono">03 · {t("cold_step3")}</div>
          <h1>{t("cold_recovery_title")}</h1>
          {#if hasRealWords}
            <p class="cs-lead">{appState.lang === "zh" ? "已生成 24 词 BIP-39 恢复短语，仅本步一次性内存展示，不落盘。请离线抄写后完成抽检验证。" : "Your 24-word BIP-39 phrase is shown once in memory only and never written to disk. Copy it offline, then pass the spot check."}</p>
            <div class="cs-mem-note f-mono">
              <span class="dot-warn"></span>
              {appState.lang === "zh" ? "仅本步一次性内存展示，不落盘 · 遮挡肩窥可切换隐藏" : "One-time memory-only display · never written to disk · toggle to hide from shoulder-surfing"}
            </div>
            <div class="cs-actions-row">
              <button class="btn btn-xs" onclick={() => { showWords = !showWords; }}>
                {showWords ? (appState.lang === "zh" ? "隐藏助记词" : "Hide words") : (appState.lang === "zh" ? "显示助记词" : "Show words")}
              </button>
              <span class="cs-countdown f-mono" role="status">
                {appState.lang === "zh" ? `抄写倒计时 ${cooldownSecs}s` : `Copy countdown ${cooldownSecs}s`}
              </span>
            </div>
            <div class="cs-word-grid" aria-label={appState.lang === "zh" ? "24 词恢复短语" : "24-word recovery phrase"}>
              {#each forgedWords as w, i (i)}
                <div class="cs-word-cell f-mono">
                  <span class="cs-word-no">{String(i + 1).padStart(2, "0")}</span>
                  <span class="cs-word-val">{showWords ? w : "••••••"}</span>
                </div>
              {/each}
            </div>
            <div class="cs-quiz">
              <div class="cs-quiz-title f-mono">
                {appState.lang === "zh" ? "抽检验证：输入以下位置的单词（不区分大小写）" : "Spot check: type the words at these positions (case-insensitive)"}
              </div>
              {#each quizPositions as pos, qi (pos)}
                <label class="cs-quiz-row">
                  <span class="f-mono">#{pos}</span>
                  <input
                    class="cs-input f-mono"
                    type="text"
                    bind:value={quizAnswers[qi]}
                    placeholder={appState.lang === "zh" ? `第 ${pos} 个词` : `Word #${pos}`}
                    autocomplete="off"
                    autocapitalize="off"
                    spellcheck={false}
                  />
                </label>
              {/each}
              {#if cooldownSecs > 0}
                <div class="cs-security-note f-mono" role="status">
                  <span class="dot-warn"></span>
                  {appState.lang === "zh" ? `请先完成抄写，剩余 ${cooldownSecs}s 后可验证继续` : `Finish copying first · continue after ${cooldownSecs}s`}
                </div>
              {:else if !quizAllMatch}
                <div class="cs-security-note f-mono" role="status">
                  <span class="dot-warn"></span>
                  {appState.lang === "zh" ? "请输入 3 个抽检词的正确拼写后继续" : "Type the 3 checked words exactly to continue"}
                </div>
              {/if}
            </div>
          {:else}
            <p class="cs-lead">{appState.lang === "zh" ? "当前为预览或已铸造重放：无新的 24 词需备份，确认后可继续。" : "Preview or already-forged replay: no new 24 words to back up · confirm to continue."}</p>
            <div class="countdown-card ready">
              <div class="countdown-head">
                <span class="f-mono">{appState.lang === "zh" ? "预览 · 演示数据" : "PREVIEW · DEMO DATA"}</span>
                <b>{appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent"}</b>
              </div>
              <p>{appState.lang === "zh" ? "预览或已铸造重放不展示真实助记词，不做伪验证；桌面端真实铸造将一次性展示 24 词并强制 10 秒抄写与 3 词抽检。" : "Preview or replay shows no real words and performs no mock check; a real desktop forge shows 24 words once with a 10s copy window and 3-word spot check."}</p>
              <label class="st-lab-row" style="cursor:pointer;">
                <input type="checkbox" checked={recoveryAck} onchange={(e) => { recoveryAck = (e.target as HTMLInputElement).checked; }} />
                <span>{appState.lang === "zh" ? "我已知晓：预览不持久化；已铸造重放无需重复备份" : "I understand: preview is non-persistent; replay needs no re-backup"}</span>
              </label>
            </div>
          {/if}

        {:else if step === 4}
          <div class="cs-eyebrow f-mono">04 · {t("cold_step4")}</div>
          <h1>{t("cold_trust_title")}</h1>
          <p class="cs-lead">{t("cold_trust_desc")}</p>

          <div class="trust-hero">
            <div class="trust-zero f-mono">{vaultStore.securityStatus ? String(vaultStore.securityStatus.outbound_connections) : "—"}</div>
            <div class="trust-zero-copy">
              <b>{t("cold_trust_conn")}</b>
              <span class="f-mono">{appState.lang === "zh" ? `外部连接数 = ${vaultStore.securityStatus ? vaultStore.securityStatus.outbound_connections : "—"}` : `External connections = ${vaultStore.securityStatus ? vaultStore.securityStatus.outbound_connections : "—"}`}</span>
            </div>
          </div>

          <div class="trust-rows">
            {#each securityRows as row (row.label)}
              <div class="trust-row">
                <span class={row.tone === "ok" ? "dot-ok" : row.tone === "err" ? "dot-err" : "dot-warn"}></span>
                <span>{row.label}</span>
                <b class="f-mono">{row.value}</b>
              </div>
            {/each}
          </div>

          <div class="airgap-sample">
            <div class="ag-sample-label f-mono">{t("cold_trust_airgap")}</div>
            <div class="ag-sample">
              <span class="ag-shield">
                <svg width="10" height="11" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path d="M12 3l7 3v5c0 4.5-3 8-7 10-4-2-7-5.5-7-10V6l7-3Z" stroke="currentColor" stroke-width="1.7"/>
                </svg>
              </span>
              <span class="f-mono">{appState.lang === "zh" ? `本地 · 外部连接 = ${vaultStore.securityStatus ? vaultStore.securityStatus.outbound_connections : "—"}` : `LOCAL · EXTERNAL = ${vaultStore.securityStatus ? vaultStore.securityStatus.outbound_connections : "—"}`}</span>
              <span>{appState.lang === "zh" ? "密码 / 卡号 / 安全码 / 验证码禁止外传" : "Passwords / card numbers / CVV / OTP never leave this device"}</span>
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
              <div><span>{appState.lang === "zh" ? "网络连接" : "NETWORK"}</span><b>{appState.lang === "zh" ? "默认零外连" : "0 outgoing"}</b></div>
              <div><span>{appState.lang === "zh" ? "数据存储" : "STORAGE"}</span><b>{appState.lang === "zh" ? "本机全库加密" : "Local encrypted"}</b></div>
              <div><span>{appState.lang === "zh" ? "主密钥" : "MASTER KEY"}</span><b>{appState.lang === "zh" ? "本地高强度派生" : "Local derived"}</b></div>
              <div><span>{appState.lang === "zh" ? "行为统计" : "TELEMETRY"}</span><b>{appState.lang === "zh" ? "仅限本机" : "Local only"}</b></div>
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
              <div><span>{appState.lang === "zh" ? "外部连接" : "EXTERNAL"}</span><b class="ok">{vaultStore.securityStatus ? vaultStore.securityStatus.outbound_connections : "—"}</b></div>
              <div><span>{appState.lang === "zh" ? "本地加密数据库" : "LOCAL VAULT DB"}</span><b>{appState.lang === "zh" ? (vaultStore.securityStatus?.sqlcipher_wal ? "已就绪" : "待检查") : (vaultStore.securityStatus?.sqlcipher_wal ? "ready" : "pending")}</b></div>
              <div><span>{appState.lang === "zh" ? "密钥派生保护" : "KEY DERIVATION"}</span><b>{appState.lang === "zh" ? "已铸造" : "forged"}</b></div>
              <div><span>{appState.lang === "zh" ? "本地模型" : "LOCAL MODEL"}</span><b>{appState.lang === "zh" ? "已禁用" : "disabled"}</b></div>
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
          <button class="btn btn-xs" onclick={back} disabled={forging}>{t("cold_back")}</button>
        {/if}
        {#if (step === 1 || step === 4 || step === 5) && !isMandatorySetup}
          <button class="lnk btn-xs" onclick={skip} disabled={forging}>{t("cold_skip")}</button>
        {/if}
        <button
          class="btn btn-xs btn-gold cs-next"
          onclick={() => void next()}
          disabled={(step === 2 && !masterValid) || (step === 3 && !recoveryReady) || forging}
        >
          {forging ? (appState.lang === "zh" ? "铸造中" : "Forging") : step === 5 ? t("cold_finish") : t("cold_next")}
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
  .cs-head-right { display: flex; align-items: center; gap: 12px; }
  .cs-stepcount { font-size: 11.5px; color: var(--t-4); letter-spacing: 0.08em; }

  .cs-migrate {
    display: flex; align-items: center; gap: 8px;
    padding: 8px 22px; border-bottom: 1px solid var(--l-g);
    background: var(--bg-1); color: var(--warn);
    font-size: 11.5px; line-height: 1.45;
  }
  .cs-warnings {
    display: flex; flex-direction: column; gap: 4px;
    margin-top: 8px; font-size: 11.5px; line-height: 1.45; color: var(--warn);
  }

  .cs-body { display: grid; grid-template-columns: 268px 1fr; min-height: 0; }

  .cs-rail {
    border-right: 1px solid var(--l-1); background: var(--bg-1);
    padding: 26px 20px; display: flex; flex-direction: column; gap: 3px;
  }
  .cs-stepitem { display: flex; gap: 10px; padding: 9px 0; opacity: 0.55; border-left: 1px solid transparent; padding-left: 9px; }
  .cs-stepitem.on { opacity: 1; border-left-color: var(--gold); }
  .cs-stepitem.done { opacity: 0.78; }
  .cs-stepno { font-size: 11.5px; color: var(--t-4); width: 18px; flex-shrink: 0; padding-top: 1px; }
  .cs-stepitem.on .cs-stepno { color: var(--gold); }
  .cs-steptext { display: flex; flex-direction: column; gap: 1px; }
  .cs-steptext b { font-size: 12.5px; font-weight: 600; color: var(--t-2); }
  .cs-stepitem.on .cs-steptext b { color: var(--t-1); }
  .cs-steptext small { font-size: 11.5px; color: var(--t-4); }
  .cs-rail-note {
    margin-top: auto; font-size: 11.5px; color: var(--t-4);
    display: flex; align-items: center; gap: 5px; padding-top: 18px; border-top: 1px solid var(--l-1);
  }

  .cs-panel {
    overflow-y: auto; padding: 32px 40px 40px;
    max-width: 1180px; width: 100%;
    display: grid; grid-template-columns: minmax(0, 1fr) 242px;
    gap: 42px; align-items: start;
  }
  .cs-content { min-width: 0; }
  .cs-eyebrow { font-size: 11.5px; letter-spacing: 0.16em; color: var(--gold); margin-bottom: 8px; }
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
  .theme-card small { font-size: 11.5px; color: var(--t-4); }
  .lang-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-top: 10px; max-width: 620px; }
  .lang-card {
    display: flex; flex-direction: column; gap: 3px; padding: 9px 11px;
    border: 1px solid var(--l-1); background: var(--bg-1); border-radius: 2px;
    cursor: pointer; text-align: left;
  }
  .lang-card.on { border-color: var(--gold); background: var(--act); }
  .lang-card b { font-size: 12px; color: var(--t-1); font-weight: 600; }
  .lang-card small { font-size: 11.5px; color: var(--t-4); }

  /* 02 */
  .cs-field { display: flex; flex-direction: column; gap: 4px; margin-top: 14px; max-width: 520px; }
  .cs-field-label { font-size: 11.5px; color: var(--t-3); }
  .cs-input-wrap { display: flex; align-items: center; border: 1px solid var(--l-2); background: var(--bg-in); }
  .cs-input-wrap:focus-within { border-color: var(--gold); }
  .cs-input {
    flex: 1; border: none; background: transparent; color: var(--t-1);
    font-size: 12px; padding: 7px 9px; outline: none;
  }
  .cs-eye {
    border: none; background: transparent; color: var(--t-4);
    font-family: var(--font-serif); font-size: 11.5px; padding: 0 8px; cursor: pointer;
  }
  .cs-eye:hover { color: var(--gold); }
  .cs-error { font-size: 11.5px; color: var(--err); margin-top: 5px; }

  .entropy-box { margin-top: 16px; max-width: 520px; border: 1px solid var(--l-1); background: var(--bg-1); padding: 9px 11px; }
  .entropy-head { display: flex; align-items: center; justify-content: space-between; font-size: 11.5px; color: var(--t-4); letter-spacing: 0.08em; }
  .entropy-head b { font-size: 11.5px; font-weight: 600; letter-spacing: 0.03em; }
  .entropy-head b.weak { color: var(--err); }
  .entropy-head b.medium { color: var(--warn); }
  .entropy-head b.strong, .entropy-head b.very { color: var(--ok); }
  .entropy-bars { display: grid; grid-template-columns: repeat(4, 1fr); gap: 3px; margin: 6px 0 8px; }
  .ebar { height: 4px; background: var(--l-1); }
  .ebar.filled.weak { background: var(--err); }
  .ebar.filled.medium { background: var(--warn); }
  .ebar.filled.strong, .ebar.filled.very { background: var(--ok); }
  .entropy-rules { display: flex; flex-direction: column; gap: 3px; }
  .entropy-rules span { display: flex; align-items: center; gap: 6px; font-size: 11.5px; color: var(--t-4); }
  .entropy-rules span i { width: 4px; height: 4px; border: 1px solid var(--t-4); display: inline-block; transform: rotate(45deg); }
  .entropy-rules span.pass { color: var(--t-2); }
  .entropy-rules span.pass i { background: var(--ok); border-color: var(--ok); }
  .weak-ack { display: flex; align-items: flex-start; gap: 7px; margin-top: 12px; max-width: 560px; font-size: 11.5px; color: var(--warn); line-height: 1.5; }
  .weak-ack input { margin-top: 2px; accent-color: var(--gold); }
  .cs-security-note { display: flex; align-items: center; gap: 6px; margin-top: 12px; font-size: 11.5px; color: var(--t-4); }

  /* 03 · Phase 3 honest notice reuses .countdown-card below */
  .countdown-card { margin-top: 13px; max-width: 640px; border: 1px solid var(--warn); background: var(--bg-1); padding: 9px 11px; }
  .countdown-card.ready { border-color: var(--ok); }
  .countdown-head { display: flex; align-items: baseline; justify-content: space-between; gap: 10px; }
  .countdown-head span { font-size: 11.5px; color: var(--warn); letter-spacing: 0.08em; }
  .countdown-head b { font-size: 11.5px; color: var(--t-1); font-weight: 600; }
  .countdown-card p { font-size: 11.5px; line-height: 1.5; color: var(--t-3); margin: 4px 0 6px; }
  .cs-mem-note { display: flex; align-items: center; gap: 6px; margin-top: 10px; font-size: 11.5px; color: var(--t-3); line-height: 1.45; }
  .cs-actions-row { display: flex; align-items: center; gap: 10px; margin-top: 10px; }
  .cs-countdown { font-size: 11.5px; color: var(--warn); line-height: 1.45; }
  .cs-word-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 6px; margin-top: 10px; max-width: 640px; }
  .cs-word-cell { display: flex; align-items: center; gap: 6px; border: 1px solid var(--l-1); background: var(--bg-1); padding: 6px 8px; min-height: 32px; }
  .cs-word-no { font-size: 11.5px; color: var(--t-4); }
  .cs-word-val { font-size: 12px; color: var(--t-1); }
  .cs-quiz { display: flex; flex-direction: column; gap: 6px; margin-top: 12px; max-width: 640px; }
  .cs-quiz-title { font-size: 11.5px; color: var(--t-2); line-height: 1.45; }
  .cs-quiz-row { display: flex; align-items: center; gap: 8px; font-size: 11.5px; color: var(--t-2); min-height: 32px; }
  .cs-quiz-row .cs-input { flex: 1; border: 1px solid var(--l-1); background: var(--bg-0); color: var(--t-1); font-size: 12px; padding: 6px 8px; outline: none; min-height: 32px; }

  /* 04 */
  .trust-hero {
    display: flex; align-items: center; gap: 18px; margin-top: 16px;
    border: 1px solid var(--l-g); background: var(--bg-1); padding: 14px 18px; max-width: 620px;
  }
  .trust-zero { font-size: 46px; line-height: 1; color: var(--ok); letter-spacing: -0.04em; }
  .trust-zero-copy { display: flex; flex-direction: column; gap: 2px; }
  .trust-zero-copy b { font-size: 12px; color: var(--t-1); font-weight: 600; }
  .trust-zero-copy span { font-size: 11.5px; color: var(--t-4); letter-spacing: 0.06em; }
  .trust-rows { margin-top: 10px; max-width: 620px; border-top: 1px solid var(--l-1); }
  .trust-row { display: flex; align-items: center; gap: 7px; min-height: 28px; border-bottom: 1px solid var(--l-1); font-size: 11.5px; color: var(--t-2); }
  .trust-row b { margin-left: auto; font-size: 11.5px; font-weight: 400; color: var(--t-4); max-width: 64%; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .airgap-sample { margin-top: 14px; max-width: 620px; }
  .ag-sample-label { font-size: 11.5px; color: var(--t-4); letter-spacing: 0.08em; margin-bottom: 4px; }
  .ag-sample {
    height: 24px; display: flex; align-items: center; gap: 8px; padding: 0 9px;
    border: 1px solid var(--l-g); background: var(--bg-0); font-size: 11.5px; color: var(--t-4);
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
  .fc-kind { font-size: 11.5px; color: var(--t-4); letter-spacing: 0.1em; }
  .fc-chip { width: 30px; height: 23px; margin-top: 16px; border: 1px solid var(--pocket-stitch); border-radius: 3px; }
  .fc-number { font-size: 15px; color: var(--t-1); letter-spacing: 0.1em; margin-top: 15px; }
  .fc-bottom { display: flex; align-items: center; justify-content: space-between; margin-top: auto; font-size: 11.5px; color: var(--t-3); }
  .fc-watermark {
    position: absolute; left: 16px; bottom: 30px; font-size: 11.5px;
    color: var(--warn); border: 1px solid var(--warn); padding: 1px 4px;
    letter-spacing: 0.05em; opacity: 0.85;
  }
  .fc-side { display: flex; flex-direction: column; min-width: 210px; border-top: 1px solid var(--l-1); }
  .fc-side-row { display: flex; align-items: baseline; justify-content: space-between; gap: 14px; padding: 6px 0; border-bottom: 1px solid var(--l-1); }
  .fc-side-row span { font-family: var(--font-mono); font-size: 11.5px; color: var(--t-4); letter-spacing: 0.06em; }
  .fc-side-row b { font-size: 11.5px; font-weight: 400; color: var(--t-2); }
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
    cursor: default;
    background: var(--bg-2); border-color: var(--l-1); color: var(--t-4);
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
    font-size: 11.5px; color: var(--gold); letter-spacing: 0.12em;
  }
  .lg-head b { font-size: 11.5px; font-weight: 400; color: var(--t-4); }
  .cs-ledger h3 { font-size: 12.5px; font-weight: 600; color: var(--t-1); margin-top: 13px; }
  .cs-ledger p { font-size: 11.5px; line-height: 1.6; color: var(--t-4); margin-top: 5px; }

  .lg-rows { margin-top: 11px; border-top: 1px solid var(--l-1); }
  .lg-rows > div {
    display: flex; align-items: baseline; justify-content: space-between; gap: 8px;
    min-height: 24px; padding: 4px 0; border-bottom: 1px solid var(--l-1);
    font-size: 11.5px;
  }
  .lg-rows span { color: var(--t-4); letter-spacing: 0.05em; }
  .lg-rows b { font-weight: 400; color: var(--t-2); text-align: right; }
  .lg-rows b.ok { color: var(--ok); }

  .lg-scale { margin-top: 11px; display: flex; flex-direction: column; gap: 5px; }
  .lgs { display: flex; align-items: center; gap: 7px; font-size: 11.5px; color: var(--t-3); }
  .lgs i { width: 4px; height: 4px; display: inline-block; flex-shrink: 0; }
  .lgs.weak i { background: var(--err); }
  .lgs.medium i { background: var(--warn); }
  .lgs.strong i { background: var(--ok); }
  .lgs.very i { background: var(--gold); }

  .lg-list { margin-top: 11px; display: flex; flex-direction: column; gap: 5px; }
  .lg-list > div {
    display: flex; gap: 7px; font-size: 11.5px; color: var(--t-3); line-height: 1.5;
    padding-bottom: 4px; border-bottom: 1px solid var(--l-1);
  }
  .lg-list span { color: var(--gold); flex-shrink: 0; }

  .lg-foot {
    margin-top: auto; padding-top: 18px; border-top: 1px solid var(--l-1);
    display: flex; align-items: center; gap: 5px;
    font-size: 11.5px; color: var(--t-4); letter-spacing: 0.04em;
  }

  @media (max-width: 1180px) {
    .cs-panel { grid-template-columns: minmax(0, 1fr); max-width: 860px; }
    .cs-ledger { display: none; }
  }
</style>
