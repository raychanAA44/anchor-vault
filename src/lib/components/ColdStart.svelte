<!-- Anchor Vault v0.8 · R6.2 30 秒 3 步无键盘冷启动快配向导
     Step 1：主密码 + 强度条 + 默认防窥展示模式（私人露头尾 vs 公共全掩码）+ 生物识别本地就绪开关
     Step 2：主档案名称 + 默认结算币种 + 1 个常用邮箱/手机号（均可跳过）
     Step 3：双轨起步 —— 拖拽导入 CSV/1Password/Bitwarden + 12 个热门 BrandLogo 平台瓷砖点选
-->
<script lang="ts">
  import { onDestroy, onMount, tick } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import {
    appState,
    setEmergencyKitStatus,
    setMaskingMode,
    setTheme,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../stores/appState.svelte";
  import {
    confirmEmergencyKitVerified,
    exportEmergencyKitPdf,
    extractR5TrustErrorMessage,
    type EmergencyKitPaperSize,
    type ExportEmergencyKitPdfResponse,
  } from "../ipc/r5TrustBridge";
  import {
    enrollBiometricV6,
    getBiometricStatusV6,
    type BiometricStatusDto,
  } from "../ipc/v6Bridge";
  import { openImportWizard } from "../stores/navigationStore.svelte";
  import {
    bootstrap,
    checkPassphraseStrength,
    completeQuickSetup,
    forgeMasterKey,
    hasTauriRuntime,
    privateCopy,
    probeEnvelope,
    refreshSecurityStatus,
    saveFile,
    vaultStore,
  } from "../stores/vaultStore.svelte";
  import { getPlatformSpec } from "../registry/platformRegistry";
  import { claimClipboardLease } from "../stores/clipboardLease.svelte";
  import type {
    CheckPassphraseStrengthResponse,
    CurrencyCode,
    MaskingMode,
  } from "../types";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import VaultIcon from "./VaultIcon.svelte";
  import { EquilibriumSweep, isReducedMotionActive } from "../shared-ux/shared-ui";
  import { PHYSICS_TIMING_MS } from "../shared-ux/shared-tokens/physics";

  const zh = $derived(appState.lang === "zh");

  let step = $state<1 | 2 | 3>(1);
  let forgedInSession = $state(false);
  let sweepActive = $state(false);
  let sweepKey = $state(0);
  let sweepTimer: ReturnType<typeof setTimeout> | null = null;
  let completeExitTimer: ReturnType<typeof setTimeout> | null = null;
  let primaryActionEl = $state<HTMLButtonElement | null>(null);
  let stepPaneEl = $state<HTMLElement | null>(null);
  let stepTitleEl = $state<HTMLElement | null>(null);
  let stepLiveMessage = $state("");
  let focusSeq = 0;
  let lastFocusView = "";

  let recoveryVerified = $state(false);
  const isFirstRunSetup = $derived(
    hasTauriRuntime() &&
      (vaultStore.probeStatus?.envelope_status === "uninitialized" ||
        vaultStore.probeStatus?.envelope_status === "dev_migration_needed"),
  );

  // ── Step 1：主密码 + 防窥模式 + 生物识别 ─────────────────────
  let master = $state("");
  let confirm = $state("");
  let revealMaster = $state(false);
  let chosenMaskMode = $state<MaskingMode>(appState.maskingMode);
  let biometricStatusDto = $state<BiometricStatusDto | null>(null);
  let biometricReady = $state(!hasTauriRuntime());
  const biometricHardwareAvailable = $derived(
    !hasTauriRuntime() ||
      biometricStatusDto?.status === "available_not_enrolled" ||
      biometricStatusDto?.status === "available_enrolled",
  );
  let forging = $state(false);
  let forgeError = $state<string | null>(null);
  let strengthReport = $state<CheckPassphraseStrengthResponse | null>(null);
  let strengthSeq = 0;

  onMount(() => {
    if (!hasTauriRuntime()) return;
    void getBiometricStatusV6()
      .then((res) => {
        biometricStatusDto = res;
        if (res.status === "available_enrolled") {
          biometricReady = true;
        }
      })
      .catch(() => {
        biometricStatusDto = null;
      });
  });

  $effect(() => {
    const pwd = master;
    if (!hasTauriRuntime() || pwd.length === 0) {
      strengthReport = null;
      return;
    }
    const seq = ++strengthSeq;
    const timer = setTimeout(() => {
      void checkPassphraseStrength(pwd)
        .then((res) => {
          if (seq === strengthSeq) strengthReport = res;
        })
        .catch(() => {
          if (seq === strengthSeq) strengthReport = null;
        });
    }, 200);
    return () => clearTimeout(timer);
  });

  const mixCount = $derived(
    [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(master)).length,
  );
  const entropy = $derived.by(() => {
    const lvl = strengthReport?.report.level;
    if (lvl === "weak") return 1;
    if (lvl === "medium") return 2;
    if (lvl === "strong") return 3;
    if (lvl === "very_strong") return 4;
    if (!master) return 0;
    let score = 1;
    if (master.length >= 10) score = 2;
    if (master.length >= 14 && mixCount >= 2) score = 3;
    if (master.length >= 16 && mixCount >= 3) score = 4;
    return score;
  });
  const entropyLabel = $derived(
    entropy === 0
      ? (zh ? "等待输入" : "Waiting")
      : entropy === 1
        ? (zh ? "偏弱" : "Weak")
        : entropy === 2
          ? (zh ? "中等" : "Medium")
          : entropy === 3
            ? (zh ? "强" : "Strong")
            : (zh ? "极强" : "Very Strong"),
  );
  const masterMatches = $derived(master.length >= 8 && master === confirm);

  // ── Step 2：基础档案 + 币种 + 常用联系方式 ────────────────────
  let profileName = $state("主档案");
  let currency = $state<CurrencyCode>("CNY");
  let primaryContact = $state("");
  const CURRENCIES: CurrencyCode[] = ["CNY", "USD", "JPY", "EUR", "HKD"];

  // ── Step 3：双轨起步（CSV/1Pux 导入 + 12 热门平台瓷砖） ────────
  const HOT_TILE_IDS = [
    "wechat",
    "alipay",
    "github",
    "notion",
    "apple",
    "openai",
    "claude",
    "netflix",
    "bilibili",
    "taobao",
    "steam",
    "cloudflare",
  ] as const;

  const hotTiles = $derived(
    HOT_TILE_IDS.map((id) => getPlatformSpec(id)).filter((s): s is NonNullable<typeof s> => Boolean(s)),
  );
  let selectedTileIds = $state<string[]>(["github", "openai", "notion"]);
  let dropHover = $state(false);

  function toggleTile(id: string) {
    if (selectedTileIds.includes(id)) {
      selectedTileIds = selectedTileIds.filter((x) => x !== id);
    } else {
      selectedTileIds = [...selectedTileIds, id];
    }
  }

  const PREVIEW_RECOVERY_WORDS = [
    "anchor", "harbor", "copper", "lantern", "summit", "quartz",
    "cedar", "voyage", "prism", "velvet", "cipher", "beacon",
    "granite", "orbit", "timber", "solstice", "compass", "silver",
    "meadow", "cobalt", "falcon", "zenith", "horizon", "bastion",
  ];
  const VERIFY_INDICES = [4, 12, 21] as const;

  let recoveryGateOpen = $state(false);
  let recoveryWords = $state<string[]>([]);
  let recoveryAck = $state(false);
  let recoveryVerifyInputs = $state<Record<number, string>>({ 4: "", 12: "", 21: "" });
  let recoveryVerifyError = $state<string | null>(null);
  let recoveryDrillEnabled = $state(false);
  let recoveryWiped = $state(false);
  const recoveryGateVisible = $derived(recoveryGateOpen && recoveryWords.length > 0);
  const isMandatorySetup = $derived((isFirstRunSetup || forgedInSession) && !recoveryVerified);
  const canSkipToHome = $derived(!isMandatorySetup && !recoveryGateVisible);
  const recoveryCheckPassed = $derived.by(() => {
    if (!recoveryAck || recoveryWords.length < 24) return false;
    return VERIFY_INDICES.every((idx) => {
      const expected = (recoveryWords[idx - 1] ?? "").trim().toLowerCase();
      const got = (recoveryVerifyInputs[idx] ?? "").trim().toLowerCase();
      return expected.length > 0 && got === expected;
    });
  });

  // W2-06：换步 / 恢复短语视图切换后自动移焦步骤主标题，并通过 aria-live 播报进度
  $effect(() => {
    const isOpen = appState.coldStartOpen;
    const currentStep = step;
    const gate = recoveryGateVisible;
    const langZh = zh;
    if (!isOpen) {
      lastFocusView = "";
      stepLiveMessage = "";
      focusSeq += 1;
      return;
    }
    const viewKey = gate ? "recovery" : `step-${currentStep}`;
    stepLiveMessage = gate
      ? (langZh ? "恢复短语封缄：24 词备份与 3 词核验" : "Recovery phrase seal: 24-word backup and 3-word verification")
      : currentStep === 1
        ? (langZh ? "第 1 步，共 3 步：设置本地主密码与防窥模式" : "Step 1 of 3: Set master passphrase and masking")
        : currentStep === 2
          ? (langZh ? "第 2 步，共 3 步：建立主档案与默认结算币种" : "Step 2 of 3: Primary profile and currency")
          : (langZh ? "第 3 步，共 3 步：导入旧密码库或选择常用平台" : "Step 3 of 3: Import vault or pick starter platforms");
    if (viewKey === lastFocusView) return;
    lastFocusView = viewKey;
    const seq = ++focusSeq;
    void tick().then(() => {
      if (seq !== focusSeq) return;
      stepTitleEl?.focus({ preventScroll: true });
    });
  });

  let kitMode = $state<"pdf" | "manual">("manual");
  let kitPaperSize = $state<EmergencyKitPaperSize>("a4");
  let kitDeferAck = $state(false);
  let kitReauthPassphrase = $state("");
  let kitBusy = $state(false);
  let kitProgressLabel = $state("");
  let kitError = $state<string | null>(null);
  let kitReceipt = $state<ExportEmergencyKitPdfResponse | null>(null);
  let unlistenKitProgress: UnlistenFn | null = null;
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  function triggerEquilibriumSweep(): void {
    if (isReducedMotionActive()) return;
    sweepKey += 1;
    sweepActive = true;
    if (sweepTimer) clearTimeout(sweepTimer);
    // 单次 T4=360ms 平衡扫光，禁止循环
    sweepTimer = setTimeout(() => {
      sweepActive = false;
      sweepTimer = null;
    }, PHYSICS_TIMING_MS.T4);
  }

  function transitionStep(next: 1 | 2 | 3): void {
    if (step === next) return;
    const forward = next > step;
    step = next;
    if (forward) triggerEquilibriumSweep();
  }

  function wipeRecoveryWords() {
    const arr = recoveryWords;
    for (let i = 0; i < arr.length; i++) arr[i] = "";
    arr.length = 0;
    recoveryWords = [];
    recoveryAck = false;
    recoveryVerifyInputs = { 4: "", 12: "", 21: "" };
    recoveryVerifyError = null;
    recoveryGateOpen = false;
    recoveryWiped = true;
    kitDeferAck = false;
    kitReauthPassphrase = "";
    kitError = null;
    kitProgressLabel = "";
  }

  async function copyRecoveryPhraseWithLease(): Promise<void> {
    if (recoveryWords.length === 0) return;
    const joined = recoveryWords.join(" ");
    try {
      const res = await privateCopy({
        text: joined,
        target_field: "recovery_phrase",
        action: "private_copy",
        context: "system",
        ttl_secs: 30,
      });
      if (!res) {
        showToast(zh ? "24 词复制失败，未写入剪贴板" : "Failed to copy 24-word phrase");
        return;
      }
      claimClipboardLease("coldstart:recovery-24", 30_000, zh ? "24 词恢复助记词" : "24-word recovery phrase");
      showToast(zh ? "24 词已复制（30s 自动清空剪贴板）" : "24 words copied (30s auto-clear)");
    } catch {
      showToast(zh ? "24 词复制失败，未写入剪贴板" : "Failed to copy 24-word phrase");
    }
  }

  function confirmRecoveryBackup() {
    if (!recoveryAck) {
      recoveryVerifyError = zh ? "请先勾选「我已离线抄写妥当」" : "Please confirm offline backup first";
      return;
    }
    for (const idx of VERIFY_INDICES) {
      const expected = (recoveryWords[idx - 1] ?? "").trim().toLowerCase();
      const got = (recoveryVerifyInputs[idx] ?? "").trim().toLowerCase();
      if (!expected || got !== expected) {
        recoveryVerifyError = zh
          ? `第 #${String(idx).padStart(2, "0")} 词核验不匹配，请核对抄写内容`
          : `Word #${String(idx).padStart(2, "0")} mismatch`;
        return;
      }
    }
    recoveryVerified = true;
    wipeRecoveryWords();
    void confirmEmergencyKitVerified()
      .then((st) => setEmergencyKitStatus(st))
      .catch(() => null);
    transitionStep(2);
    showToast(zh ? "24 词主权封缄完成 · 前端内存已清零" : "24-word backup sealed & wiped");
  }

  async function handleSaveEmergencyKitPdf(): Promise<void> {
    if (kitBusy || recoveryWords.length === 0) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("导出急救卡", "Export emergency kit");
      return;
    }
    const pass = master.trim() || kitReauthPassphrase.trim();
    if (!pass) {
      kitError = zh ? "请输入主口令以完成身份核验" : "Enter master passphrase to verify";
      return;
    }
    kitBusy = true;
    kitError = null;
    kitProgressLabel = "";
    try {
      const saved = await saveFile({
        title: zh ? "保存离线矢量 PDF 急救卡" : "Save Offline Emergency Kit PDF",
        default_file_name: "AnchorVault-Emergency-Kit.pdf",
        default_extension: "pdf",
        filters: [{ name: "PDF", extensions: ["pdf"] }],
      });
      if (!saved?.path) {
        return;
      }
      const res = await exportEmergencyKitPdf({
        output_path: saved.path,
        recovery_phrase_words: [...recoveryWords],
        paper_size: kitPaperSize,
        reauth: {
          method: "passphrase",
          passphrase: pass,
          reason: zh ? "核验身份以生成离线急救卡" : "Verify identity to generate offline emergency kit",
        },
        confirm_verified: false,
      });
      kitReceipt = res;
      kitReauthPassphrase = "";
      setEmergencyKitStatus({
        exported_at_ms: res.exported_at_ms,
        verified_at_ms: res.verified_at_ms ?? null,
      });
      showToast(zh ? "离线矢量 PDF 急救卡已保存" : "Offline Emergency Kit PDF saved");
    } catch (err) {
      kitError = extractR5TrustErrorMessage(
        err,
        zh ? "生成离线急救卡失败" : "Failed to export emergency kit PDF",
      );
    } finally {
      kitBusy = false;
    }
  }

  function enterVaultAfterKit(): void {
    if (!kitReceipt || !recoveryCheckPassed) return;
    recoveryVerified = true;
    master = "";
    confirm = "";
    kitReceipt = null;
    wipeRecoveryWords();
    void confirmEmergencyKitVerified()
      .then((st) => setEmergencyKitStatus(st))
      .catch(() => null);
    transitionStep(2);
  }

  onMount(() => {
    if (hasTauriRuntime()) {
      void listen<{ stage?: string; percent?: number }>(
        "vault://emergency-kit-progress",
        (ev) => {
          const st = ev.payload?.stage ?? "";
          if (st === "reauth_verified") {
            kitProgressLabel = zh ? "已核验身份…" : "Verified…";
          } else if (st === "rendering_vector_pdf") {
            kitProgressLabel = zh ? "生成矢量 PDF…" : "Rendering PDF…";
          } else if (st === "writing_atomic") {
            kitProgressLabel = zh ? "写入目标位置…" : "Writing file…";
          } else if (st === "done") {
            kitProgressLabel = zh ? "急救卡已保存" : "Saved";
          }
        },
      )
        .then((fn) => {
          unlistenKitProgress = fn;
        })
        .catch(() => {});
    }
  });

  function wipeSecrets() {
    master = "";
    confirm = "";
    strengthReport = null;
    forgeError = null;
    for (let i = 0; i < recoveryWords.length; i++) recoveryWords[i] = "";
    recoveryWords.length = 0;
    recoveryWords = [];
    recoveryAck = false;
    recoveryVerifyInputs = { 4: "", 12: "", 21: "" };
    recoveryVerifyError = null;
    recoveryGateOpen = false;
    kitDeferAck = false;
    kitReauthPassphrase = "";
    kitReceipt = null;
    kitError = null;
    kitProgressLabel = "";
  }

  onDestroy(() => {
    unlistenKitProgress?.();
    unlistenKitProgress = null;
    if (sweepTimer) {
      clearTimeout(sweepTimer);
      sweepTimer = null;
    }
    if (completeExitTimer) {
      clearTimeout(completeExitTimer);
      completeExitTimer = null;
    }
    sweepActive = false;
    wipeSecrets();
  });

  // Tauri IpcError 是普通对象 { code, message, detail }，String(err) 只会得到 [object Object]。
  function formatIpcError(err: unknown): string {
    if (err instanceof Error && err.message) return err.message;
    if (typeof err === "string" && err.trim()) return err;
    if (err && typeof err === "object") {
      const e = err as { message?: unknown; code?: unknown; detail?: unknown };
      const parts = [e.message, e.code, e.detail].filter(
        (v): v is string => typeof v === "string" && v.trim().length > 0,
      );
      if (parts.length) return parts.join(" · ");
    }
    return "";
  }

  async function handleStep1Next() {
    forgeError = null;
    setMaskingMode(chosenMaskMode);
    if (isMandatorySetup) {
      recoveryVerified = false;
      if (!masterMatches) {
        forgeError = zh ? "请输入至少 8 位主密码并两次一致" : "Enter at least 8 characters and match both fields";
        return;
      }
      forging = true;
      try {
        const forged = await forgeMasterKey({
          passphrase: master,
          confirm_weak_ack: false,
          migrate_dev_vault: vaultStore.probeStatus?.envelope_status === "dev_migration_needed",
        });
        forgedInSession = true;
        await probeEnvelope().catch(() => null);
        await refreshSecurityStatus().catch(() => null);
        await bootstrap().catch(() => null);
        if (
          hasTauriRuntime() &&
          biometricHardwareAvailable &&
          biometricReady &&
          biometricStatusDto?.status !== "available_enrolled"
        ) {
          try {
            biometricStatusDto = await enrollBiometricV6();
            showToast(zh ? "已绑定 Windows Hello 快速解锁" : "Windows Hello quick unlock enabled");
          } catch {
            showToast(
              zh
                ? "金库已创建，可稍后在设置中启用 Windows Hello"
                : "Vault created; you can enable Windows Hello later in Settings",
            );
          }
        }
        const words = forged?.recovery_phrase_words ?? [];
        if (words.length >= 24) {
          recoveryWords = [...words];
          recoveryGateOpen = true;
          recoveryWiped = false;
          return;
        }
        transitionStep(2);
      } catch (err) {
        forgeError = formatIpcError(err) || "锻造主密钥失败，请重试";
      } finally {
        forging = false;
      }
      return;
    }
    if (recoveryDrillEnabled) {
      recoveryWords = [...PREVIEW_RECOVERY_WORDS];
      recoveryGateOpen = true;
      recoveryWiped = false;
      return;
    }
    transitionStep(2);
  }

  let completing = $state(false);
  async function handleComplete(): Promise<void> {
    if (completeExitTimer || completing) return;
    completing = true;
    forgeError = null;
    try {
      setMaskingMode(chosenMaskMode);
      await completeQuickSetup({
        profile_name: profileName.trim() || (zh ? "主档案" : "Primary"),
        default_currency: currency,
        primary_contact: primaryContact.trim() || undefined,
        masking_mode: chosenMaskMode,
        selected_platform_ids: selectedTileIds,
      });
    } catch (err) {
      completing = false;
      const msg = formatIpcError(err);
      forgeError = zh ? `快配写入失败：${msg}` : "Quick setup failed to save; please retry";
      showToast(forgeError);
      return;
    }
    completing = false;
    wipeSecrets();
    triggerEquilibriumSweep();
    const finishExit = () => {
      completeExitTimer = null;
      appState.coldStartOpen = false;
      appState.page = "overview";
      showToast(
        zh
          ? `冷启动快配完成 · 已就绪 ${selectedTileIds.length} 个常用平台`
          : `Quick setup ready · ${selectedTileIds.length} platforms seeded`,
      );
    };
    if (isReducedMotionActive()) {
      finishExit();
    } else {
      completeExitTimer = setTimeout(finishExit, 360);
    }
  }

  function handleSkip() {
    if (!canSkipToHome) return;
    setMaskingMode(chosenMaskMode);
    wipeSecrets();
    appState.coldStartOpen = false;
    appState.page = "overview";
  }

  function triggerImportFromDrop(fileName?: string) {
    appState.coldStartOpen = false;
    openImportWizard();
    showToast(
      fileName
        ? (zh ? `已接管导入文件：${fileName}` : `Opening import for ${fileName}`)
        : (zh ? "已打开批量导入向导" : "Import wizard opened"),
    );
  }

  function handleDrop(e: DragEvent) {
    e.preventDefault();
    dropHover = false;
    const f = e.dataTransfer?.files?.[0];
    triggerImportFromDrop(f?.name);
  }

  const TABBABLE_SELECTOR =
    'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

  function isEditableTarget(el: Element | null): boolean {
    if (!(el instanceof HTMLElement)) return false;
    const tag = el.tagName;
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || el.isContentEditable;
  }

  function isInteractiveTarget(el: Element | null): boolean {
    if (!(el instanceof HTMLElement)) return false;
    return Boolean(el.closest('a[href], button, input, select, textarea, [role="button"]'));
  }

  function focusPrimaryAction(): boolean {
    const btn = primaryActionEl;
    if (!btn || btn.disabled) return false;
    btn.focus({ preventScroll: true });
    return typeof document === "undefined" || document.activeElement === btn;
  }

  function runPrimaryAction(): void {
    if (!appState.coldStartOpen || appState.locked) return;
    if (recoveryGateVisible) {
      if (!recoveryCheckPassed) return;
      if (kitMode === "pdf") {
        if (!kitReceipt || !kitDeferAck || kitBusy) return;
        enterVaultAfterKit();
      } else {
        confirmRecoveryBackup();
      }
      return;
    }
    if (step === 1) {
      if (forging) return;
      void handleStep1Next();
      return;
    }
    if (step === 2) {
      transitionStep(3);
      return;
    }
    handleComplete();
  }

  function handleKeydown(e: KeyboardEvent) {
    if (!appState.coldStartOpen) return;
    if (e.isComposing) return;
    if (e.key === "Escape" && canSkipToHome) {
      e.preventDefault();
      handleSkip();
      return;
    }
    if (e.altKey && !e.ctrlKey && !e.metaKey && e.key === "Enter") {
      e.preventDefault();
      runPrimaryAction();
      return;
    }
    if (e.key !== "Tab" || e.shiftKey || e.altKey || e.ctrlKey || e.metaKey) return;
    if (e.defaultPrevented) return;
    const active =
      typeof document !== "undefined" && document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    if (isEditableTarget(active)) return;
    if (active && isInteractiveTarget(active)) {
      if (!stepPaneEl || !stepPaneEl.contains(active)) return;
      const focusables = Array.from(
        stepPaneEl.querySelectorAll<HTMLElement>(TABBABLE_SELECTOR),
      ).filter((el) => el.offsetParent !== null || el === document.activeElement);
      const idx = focusables.indexOf(active);
      if (idx < 0 || idx < focusables.length - 1) return;
      if (focusPrimaryAction()) e.preventDefault();
      return;
    }
    const inStepRoot =
      !active ||
      active === document.body ||
      active === document.documentElement ||
      Boolean(stepPaneEl && (stepPaneEl === active || stepPaneEl.contains(active)));
    if (!inStepRoot) return;
    if (focusPrimaryAction()) e.preventDefault();
  }
</script>

<svelte:window onkeydown={handleKeydown} />

{#if appState.coldStartOpen}
  <div class="cs-backdrop" role="dialog" aria-modal="true" aria-label={zh ? "冷启动快配向导" : "Quick setup wizard"}>
    <div
      class="cs-shell"
      data-cs-reduced-motion={isReducedMotionActive() ? "true" : "false"}
      data-cs-sweep-active={sweepActive ? "true" : "false"}
    >
      <div class="cs-sr" role="status" aria-live="polite" data-cs-step-live="true">{stepLiveMessage}</div>
      <!-- 顶部导航条 -->
      <header class="cs-head">
        <div class="cs-brand">
          <span class="cs-brand-ico"><VaultIcon name="vault" size={18} /></span>
          <span class="cs-brand-title">Anchor Vault</span>
          <span class="cs-step-pill f-mono">{step} / 3</span>
        </div>

        <div class="cs-steps" aria-label={zh ? "步骤进度" : "Progress"}>
          <button type="button" class="cs-dot-step" class:active={step === 1} class:done={step > 1} onclick={() => transitionStep(1)}>
            <span class="cs-num f-mono">1</span>
            <span>{zh ? "安全偏好" : "Security"}</span>
          </button>
          <span class="cs-sep"></span>
          <button
            type="button"
            class="cs-dot-step"
            class:active={step === 2}
            class:done={step > 2}
            disabled={isMandatorySetup}
            onclick={() => { if (!isMandatorySetup) transitionStep(2); }}
          >
            <span class="cs-num f-mono">2</span>
            <span>{zh ? "基础档案" : "Profile"}</span>
          </button>
          <span class="cs-sep"></span>
          <button
            type="button"
            class="cs-dot-step"
            class:active={step === 3}
            disabled={isMandatorySetup}
            onclick={() => { if (!isMandatorySetup) transitionStep(3); }}
          >
            <span class="cs-num f-mono">3</span>
            <span>{zh ? "双轨起步" : "Start"}</span>
          </button>
        </div>

        <div class="cs-head-actions">
          <button
            type="button"
            class="cs-mini-btn"
            onclick={() => setTheme(appState.theme === "dark" ? "light" : "dark")}
            title={zh ? "切换主题" : "Toggle theme"}
          >
            <VaultIcon name={appState.theme === "dark" ? "sun" : "moon"} size={14} />
          </button>
          <button
            type="button"
            class="cs-mini-btn f-mono"
            onclick={() => { appState.lang = zh ? "en" : "zh"; }}
          >{zh ? "EN" : "中"}</button>
          {#if canSkipToHome}
            <button type="button" class="cs-skip-btn" onclick={handleSkip}>
              {zh ? "跳过直达首页" : "Skip to Home"}
            </button>
          {/if}
        </div>
      </header>

      <!-- 主内容区 -->
      <div class="cs-body" data-cs-recovery-wiped={recoveryWiped ? "true" : "false"} data-cs-recovery-len={recoveryWords.length}>
        {#if recoveryGateVisible}
          <section class="cs-pane" data-cs-recovery-gate="true" bind:this={stepPaneEl}>
            <div class="cs-rec-hd">
              <div>
                <h2 class="cs-title" tabindex="-1" bind:this={stepTitleEl} data-cs-step-title="recovery">{zh ? "24 词主权恢复短语封缄" : "Seal 24-Word Recovery Phrase"}</h2>
                <div class="cs-rec-sub">
                  {zh ? "唯一离线急救凭据，严禁截图或上传云盘；封缄后内存立即清零。" : "Offline emergency key only. Wipes from memory once sealed."}
                </div>
              </div>
              {#if kitMode === "manual"}
                <button type="button" class="cs-rec-copy" onclick={copyRecoveryPhraseWithLease}>
                  <VaultIcon name="copy" size={12} />
                  <span>{zh ? "复制 24 词（30s 租约）" : "Copy (30s lease)"}</span>
                </button>
              {/if}
            </div>

            <div class="cs-kit-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={kitMode === "pdf"}
                class="cs-kit-tab"
                class:on={kitMode === "pdf"}
                onclick={() => { kitMode = "pdf"; }}
              >
                {zh ? "一键生成离线急救卡（推荐）" : "Offline PDF Kit (Recommended)"}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={kitMode === "manual"}
                class="cs-kit-tab"
                class:on={kitMode === "manual"}
                onclick={() => { kitMode = "manual"; }}
              >
                {zh ? "现场手抄核验" : "Manual 3-Word Check"}
              </button>
            </div>

            {#if kitMode === "pdf"}
              <div class="cs-kit-panel" data-cs-kit-mode="pdf">
                <p class="cs-kit-desc">
                  {zh
                    ? "纯离线生成单页矢量 PDF（含 24 词备份表、指纹校验与离线恢复指引），不落系统临时目录。"
                    : "Generates a single-page offline vector PDF with 24 words, vault fingerprint, and recovery steps."}
                </p>

                <div class="cs-kit-row">
                  <span class="cs-kit-lbl">{zh ? "纸张规格" : "Paper"}</span>
                  <div class="cs-kit-pills">
                    <button
                      type="button"
                      class="cs-kit-pill"
                      class:on={kitPaperSize === "a4"}
                      onclick={() => { kitPaperSize = "a4"; }}
                    >A4</button>
                    <button
                      type="button"
                      class="cs-kit-pill"
                      class:on={kitPaperSize === "letter"}
                      onclick={() => { kitPaperSize = "letter"; }}
                    >Letter</button>
                  </div>
                </div>

                {#if !master.trim()}
                  <div class="cs-kit-row">
                    <label class="cs-kit-lbl" for="cs-kit-pass">{zh ? "主口令核验" : "Passphrase"}</label>
                    <input
                      id="cs-kit-pass"
                      type="password"
                      class="cs-input f-mono"
                      bind:value={kitReauthPassphrase}
                      placeholder={zh ? "输入主口令确认导出" : "Enter passphrase to export"}
                      autocomplete="current-password"
                    />
                  </div>
                {/if}

                <label class="cs-rec-ack">
                  <input type="checkbox" bind:checked={kitDeferAck} />
                  <span>
                    {zh
                      ? "我已妥善保管急救卡，并完成下方 3 词核验"
                      : "I saved the emergency kit and completed the 3-word check below"}
                  </span>
                </label>

                <div class="cs-kit-actions">
                  <button
                    type="button"
                    class="cs-btn-primary"
                    disabled={kitBusy}
                    onclick={() => void handleSaveEmergencyKitPdf()}
                  >
                    {kitBusy ? (zh ? "生成中" : "Saving") : (zh ? "保存急救卡" : "Save Kit")}
                  </button>
                  {#if kitProgressLabel}
                    <span class="cs-kit-prog f-mono">{kitProgressLabel}</span>
                  {/if}
                </div>

                {#if kitReceipt}
                  <div class="cs-kit-receipt f-mono" role="status">
                    <div>{zh ? "已保存：" : "Saved: "}{kitReceipt.output_path}</div>
                    <div>{zh ? "指纹：" : "Fingerprint: "}{kitReceipt.vault_fingerprint}</div>
                  </div>
                {/if}
                {#if kitError}
                  <div class="cs-rec-err">{kitError}</div>
                {/if}
              </div>
            {:else}
              <div data-cs-kit-mode="manual">
                <div class="cs-rec-grid" data-cs-recovery-grid="true">
                  {#each recoveryWords as word, idx (idx)}
                    <div class="cs-rec-cell f-mono">
                      <span class="cs-rec-idx">{String(idx + 1).padStart(2, "0")}</span>
                      <span class="cs-rec-word">{word}</span>
                    </div>
                  {/each}
                </div>
              </div>
            {/if}

            <div class="cs-rec-verify">
              <div class="cs-rec-v-title">{zh ? "3 词抽查核验（确认离线抄写准确）" : "3-Word Verification Check"}</div>
              <div class="cs-rec-v-row">
                {#each VERIFY_INDICES as vIdx (vIdx)}
                  <label class="cs-rec-v-item">
                    <span class="f-mono">#{String(vIdx).padStart(2, "0")}</span>
                    <input
                      type="text"
                      class="cs-input f-mono"
                      data-cs-verify-word={vIdx}
                      value={recoveryVerifyInputs[vIdx] ?? ""}
                      oninput={(e) => {
                        recoveryVerifyInputs = { ...recoveryVerifyInputs, [vIdx]: (e.currentTarget as HTMLInputElement).value };
                        recoveryVerifyError = null;
                      }}
                      placeholder={zh ? `输入第 ${vIdx} 词` : `Word #${vIdx}`}
                      autocomplete="off"
                    />
                  </label>
                {/each}
              </div>
              <label class="cs-rec-ack">
                <input type="checkbox" bind:checked={recoveryAck} data-cs-recovery-ack="true" />
                <span>{zh ? "我已离线抄写全部 24 个恢复词并妥善封存" : "I have written down all 24 recovery words offline"}</span>
              </label>
              {#if recoveryVerifyError}
                <div class="cs-rec-err">{recoveryVerifyError}</div>
              {/if}
            </div>
          </section>
        {:else if step === 1}
          <section class="cs-pane" data-cs-step-pane="1" bind:this={stepPaneEl}>
            <h2 class="cs-title" tabindex="-1" bind:this={stepTitleEl} data-cs-step-title="1">{zh ? "设置本地主密码与防窥模式" : "Set Master Passphrase & Masking"}</h2>

            <div class="cs-form-grid">
              <div class="cs-field">
                <label class="cs-label" for="cs-master">{zh ? "主密码" : "Master Passphrase"}</label>
                <div class="cs-pwd-wrap">
                  <input
                    id="cs-master"
                    class="cs-input f-mono"
                    type={revealMaster ? "text" : "password"}
                    bind:value={master}
                    placeholder={zh ? "输入至少 8 位本地主密码" : "At least 8 characters"}
                    autocomplete="new-password"
                  />
                  <button
                    type="button"
                    class="cs-eye-btn"
                    onclick={() => { revealMaster = !revealMaster; }}
                    aria-label={zh ? "显示或隐藏密码" : "Toggle visibility"}
                  >
                    <VaultIcon name={revealMaster ? "eye_off" : "eye"} size={14} />
                  </button>
                </div>
                <div class="cs-strength-row">
                  <div class="cs-bars" aria-hidden="true">
                    {#each [1, 2, 3, 4] as idx (idx)}
                      <span class="cs-bar" class:on={entropy >= idx} class:strong={entropy >= 3}></span>
                    {/each}
                  </div>
                  <span class="cs-strength-txt f-mono">{entropyLabel}</span>
                </div>
              </div>

              <div class="cs-field">
                <label class="cs-label" for="cs-confirm">{zh ? "确认主密码" : "Confirm Passphrase"}</label>
                <input
                  id="cs-confirm"
                  class="cs-input f-mono"
                  type={revealMaster ? "text" : "password"}
                  bind:value={confirm}
                  placeholder={zh ? "再次输入确认" : "Repeat passphrase"}
                  autocomplete="new-password"
                />
              </div>
            </div>

            {#if forgeError}
              <div class="cs-err" role="alert">{forgeError}</div>
            {/if}

            <div class="cs-section-label">{zh ? "默认列表展示模式" : "Default Masking Mode"}</div>
            <div class="cs-mode-grid">
              <button
                type="button"
                class="cs-mode-card"
                class:active={chosenMaskMode === "head_tail"}
                onclick={() => { chosenMaskMode = "head_tail"; }}
              >
                <div class="cs-mode-top">
                  <VaultIcon name="eye" size={15} />
                  <span class="cs-mode-name">{zh ? "私人露头尾记忆" : "Head-Tail Preview"}</span>
                  <span class="cs-mode-badge">{zh ? "推荐" : "Default"}</span>
                </div>
                <div class="cs-mode-sample f-mono">K••••••••9! · al•••@gmail.com</div>
              </button>

              <button
                type="button"
                class="cs-mode-card"
                class:active={chosenMaskMode === "full"}
                onclick={() => { chosenMaskMode = "full"; }}
              >
                <div class="cs-mode-top">
                  <VaultIcon name="eye_off" size={15} />
                  <span class="cs-mode-name">{zh ? "公共全掩码防窥" : "Full Public Mask"}</span>
                </div>
                <div class="cs-mode-sample f-mono">•••••••• · ••••@••••</div>
              </button>
            </div>

            {#if biometricHardwareAvailable}
              <label class="cs-toggle-row" title={zh ? "支持 Touch ID / Windows Hello 快速解锁" : "Supports Touch ID / Windows Hello quick unlock"}>
                <input type="checkbox" bind:checked={biometricReady} />
                <VaultIcon name="shield" size={15} />
                <span>{zh ? "启用本机生物识别快速解锁" : "Enable local biometric quick unlock"}</span>
              </label>
            {/if}

            {#if !hasTauriRuntime()}
              <label class="cs-drill-row">
                <input type="checkbox" bind:checked={recoveryDrillEnabled} data-cs-recovery-drill="true" />
                <span>{zh ? "演练 24 词恢复短语封缄" : "Practice 24-word recovery seal"}</span>
              </label>
            {/if}
          </section>
        {:else if step === 2}
          <section class="cs-pane" data-cs-step-pane="2" bind:this={stepPaneEl}>
            <h2 class="cs-title" tabindex="-1" bind:this={stepTitleEl} data-cs-step-title="2">{zh ? "建立主档案与默认结算币种" : "Primary Profile & Currency"}</h2>

            <div class="cs-form-grid">
              <div class="cs-field">
                <label class="cs-label" for="cs-prof">{zh ? "主档案名称" : "Primary Profile Name"}</label>
                <input
                  id="cs-prof"
                  class="cs-input"
                  type="text"
                  bind:value={profileName}
                  placeholder={zh ? "主档案" : "Primary"}
                />
              </div>

              <div class="cs-field">
                <label class="cs-label" for="cs-contact">{zh ? "常用邮箱或手机号（选填）" : "Primary Email or Phone (Optional)"}</label>
                <input
                  id="cs-contact"
                  class="cs-input f-mono"
                  type="text"
                  bind:value={primaryContact}
                  placeholder="alex@domain.com / +86 13800138000"
                />
              </div>
            </div>

            <div class="cs-section-label">{zh ? "订阅记账默认折算币种" : "Default Billing Currency"}</div>
            <div class="cs-curr-row">
              {#each CURRENCIES as c (c)}
                <button
                  type="button"
                  class="cs-curr-pill f-mono"
                  class:active={currency === c}
                  onclick={() => { currency = c; }}
                >{c}</button>
              {/each}
            </div>
          </section>
        {:else}
          <section class="cs-pane" data-cs-step-pane="3" bind:this={stepPaneEl}>
            <h2 class="cs-title" tabindex="-1" bind:this={stepTitleEl} data-cs-step-title="3">{zh ? "导入旧密码库，或点选常用平台直接起步" : "Import Vault or Pick Starter Platforms"}</h2>

            <div
              class="cs-dropzone"
              class:hover={dropHover}
              role="button"
              tabindex="0"
              ondragover={(e) => { e.preventDefault(); dropHover = true; }}
              ondragleave={() => { dropHover = false; }}
              ondrop={handleDrop}
              onclick={() => triggerImportFromDrop()}
              onkeydown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); triggerImportFromDrop(); } }}
            >
              <VaultIcon name="upload" size={18} />
              <div class="cs-drop-copy">
                <span class="cs-drop-title">{zh ? "拖入 FIDO CXF / 1Password / Bitwarden / CSV 导出的 .json / .1pux / .csv" : "Drop .json / .1pux / .csv from FIDO CXF, 1Password, Bitwarden or CSV"}</span>
                <span class="cs-drop-sub">{zh ? "点击亦可直接打开本地离线导入向导" : "Or click to launch offline import wizard"}</span>
                <span class="cs-drop-cxf f-mono" data-cs-cxf-compatible="true">{zh ? "FIDO CXF v1.0 · 2 步迁移兼容" : "FIDO CXF v1.0 · 2-step migration ready"}</span>
              </div>
            </div>

            <div class="cs-section-row">
              <span class="cs-section-label">{zh ? "点选 3–5 个常用平台立即预置首页" : "Pick 3–5 platforms to seed Home"}</span>
              <span class="cs-picked-count f-mono">{zh ? `已选 ${selectedTileIds.length}` : `${selectedTileIds.length} selected`}</span>
            </div>

            <div class="cs-tile-grid">
              {#each hotTiles as spec (spec.id)}
                {@const picked = selectedTileIds.includes(spec.id)}
                <button
                  type="button"
                  class="cs-tile"
                  class:picked
                  onclick={() => toggleTile(spec.id)}
                  aria-pressed={picked}
                >
                  <BrandLogo platformId={spec.id} size="sm" />
                  <span class="cs-tile-name">{spec.display_name}</span>
                  {#if picked}
                    <span class="cs-tile-check"><VaultIcon name="check" size={11} /></span>
                  {/if}
                </button>
              {/each}
            </div>
          </section>
        {/if}
      </div>

      <!-- 底栏动作 -->
      <footer class="cs-foot">
        {#if step > 1}
          <button type="button" class="cs-btn-ghost" onclick={() => transitionStep((step - 1) as 1 | 2)}>
            {zh ? "上一步" : "Back"}
          </button>
        {:else}
          <span class="cs-foot-meta f-mono">{zh ? "100% 本地离线 · 零云端回传" : "100% Local Offline"}</span>
        {/if}

        <div class="cs-foot-right">
          {#if recoveryGateVisible}
            {#if kitMode === "pdf"}
              <button
                type="button"
                class="cs-btn-primary"
                disabled={!kitReceipt || !kitDeferAck || !recoveryCheckPassed}
                title={zh ? "完成 3 词抽查核验后清空内存并继续" : "Complete 3-word verification to enter"}
                onclick={enterVaultAfterKit}
                bind:this={primaryActionEl}
                data-cs-primary-action="true"
                aria-keyshortcuts="Alt+Enter"
              >
                <VaultIcon name="check" size={14} />
                <span>{zh ? "进入工作台" : "Enter Vault"}</span>
                <kbd class="cs-kbd f-mono" data-cs-key-hint="true">{zh ? "继续 [Tab]" : "Continue [Tab]"}</kbd>
              </button>
            {:else}
              <button
                type="button"
                class="cs-btn-primary"
                data-cs-recovery-confirm="true"
                disabled={!recoveryCheckPassed}
                title={zh ? "完成 3 词抽查核验后确认封缄" : "Complete 3-word verification to confirm seal"}
                onclick={confirmRecoveryBackup}
                bind:this={primaryActionEl}
                data-cs-primary-action="true"
                aria-keyshortcuts="Alt+Enter"
              >
                <VaultIcon name="check" size={14} />
                <span>{zh ? "确认封缄" : "Confirm Seal"}</span>
                <kbd class="cs-kbd f-mono" data-cs-key-hint="true">{zh ? "继续 [Tab]" : "Continue [Tab]"}</kbd>
              </button>
            {/if}
          {:else if step === 1}
            <button
              type="button"
              class="cs-btn-primary"
              disabled={forging}
              title={zh ? "下一步：建立基础档案" : "Next: Set up primary profile"}
              onclick={() => void handleStep1Next()}
              bind:this={primaryActionEl}
              data-cs-primary-action="true"
              aria-keyshortcuts="Alt+Enter"
            >
              <span>{forging ? (zh ? "铸造中…" : "Forging…") : (zh ? "下一步" : "Next")}</span>
              <kbd class="cs-kbd f-mono" data-cs-key-hint="true">{zh ? "继续 [Tab]" : "Continue [Tab]"}</kbd>
              <VaultIcon name="arrow_right" size={14} />
            </button>
          {:else if step === 2}
            <button
              type="button"
              class="cs-btn-primary"
              title={zh ? "下一步：选择常用平台" : "Next: Pick starter platforms"}
              onclick={() => transitionStep(3)}
              bind:this={primaryActionEl}
              data-cs-primary-action="true"
              aria-keyshortcuts="Alt+Enter"
            >
              <span>{zh ? "下一步" : "Next"}</span>
              <kbd class="cs-kbd f-mono" data-cs-key-hint="true">{zh ? "继续 [Tab]" : "Continue [Tab]"}</kbd>
              <VaultIcon name="arrow_right" size={14} />
            </button>
          {:else}
            <button
              type="button"
              class="cs-btn-primary"
              title={zh ? "完成初始化并进入首页" : "Finish setup and open Home"}
              onclick={handleComplete}
              bind:this={primaryActionEl}
              data-cs-primary-action="true"
              aria-keyshortcuts="Alt+Enter"
            >
              <VaultIcon name="check" size={14} />
              <span>{zh ? "完成进入" : "Finish"}</span>
              <kbd class="cs-kbd f-mono" data-cs-key-hint="true">{zh ? "继续 [Tab]" : "Continue [Tab]"}</kbd>
            </button>
          {/if}
        </div>
      </footer>
      <EquilibriumSweep active={sweepActive} triggerKey={sweepKey} theme={appState.theme} />
    </div>
  </div>
{/if}

<style>
  .cs-sr {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }

  .cs-backdrop {
    position: fixed;
    inset: 0;
    z-index: 210;
    background: rgba(12, 11, 10, 0.84);
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 20px;
  }
  :global([data-theme="light"]) .cs-backdrop {
    background: rgba(236, 231, 220, 0.9);
  }
  .cs-shell {
    position: relative;
    width: 100%;
    max-width: 780px;
    background: var(--bg-1);
    border: 1px solid var(--l-2);
    border-radius: 6px;
    box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  :global([data-theme="light"]) .cs-shell {
    background: #F5F1E8;
    border: 1px solid rgba(26, 25, 23, 0.16);
    box-shadow: 6px 6px 0 rgba(20, 18, 16, 0.16);
  }

  .cs-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 12px 18px;
    border-bottom: 1px solid var(--l-1);
    background: var(--bg-2);
  }
  .cs-brand {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .cs-brand-ico {
    color: var(--gold);
    display: inline-flex;
  }
  .cs-brand-title {
    font-family: var(--font-serif);
    font-weight: 600;
    font-size: 15px;
    color: var(--t-1);
  }
  .cs-step-pill {
    font-size: 11px;
    padding: 1px 6px;
    border-radius: 7px;
    border: 1px solid var(--l-1);
    color: var(--t-3);
  }

  .cs-steps {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .cs-dot-step {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    border: none;
    background: transparent;
    color: var(--t-3);
    font-size: 12px;
    cursor: pointer;
    padding: 2px 4px;
  }
  .cs-dot-step.active {
    color: var(--gold);
    font-weight: 600;
  }
  .cs-dot-step.done {
    color: var(--t-1);
  }
  .cs-num {
    width: 18px;
    height: 18px;
    border-radius: 99px;
    border: 1px solid currentColor;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    font-size: 11px;
  }
  .cs-sep {
    width: 18px;
    height: 1px;
    background: var(--l-1);
  }

  .cs-head-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .cs-mini-btn {
    height: 26px;
    min-width: 26px;
    padding: 0 7px;
    border: 1px solid var(--l-1);
    border-radius: 3px;
    background: var(--bg-1);
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .cs-mini-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }
  .cs-skip-btn {
    height: 26px;
    padding: 0 10px;
    border: 1px solid var(--l-1);
    border-radius: 3px;
    background: transparent;
    color: var(--t-2);
    font-size: 12px;
    cursor: pointer;
  }
  .cs-skip-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }

  .cs-body {
    padding: 22px 24px;
    min-height: 368px;
  }
  .cs-pane {
    display: flex;
    flex-direction: column;
    gap: 16px;
  }
  .cs-title {
    margin: 0;
    font-family: var(--font-serif);
    font-size: 20px;
    font-weight: 600;
    color: var(--t-1);
  }
  .cs-title:focus {
    outline: none;
  }

  .cs-form-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 14px;
  }
  .cs-field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .cs-label,
  .cs-section-label {
    font-size: 12px;
    font-weight: 500;
    color: var(--t-2);
  }
  .cs-pwd-wrap {
    position: relative;
    display: flex;
    align-items: center;
  }
  .cs-input {
    width: 100%;
    height: 36px;
    padding: 0 10px;
    border: 1px solid var(--l-2);
    border-radius: 4px;
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 13px;
  }
  .cs-pwd-wrap .cs-input {
    padding-right: 34px;
  }
  .cs-input:focus {
    outline: none;
    border-color: var(--gold);
  }
  .cs-eye-btn {
    position: absolute;
    right: 6px;
    width: 26px;
    height: 26px;
    border: none;
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
  }
  .cs-eye-btn:hover {
    color: var(--gold);
  }

  .cs-strength-row {
    display: flex;
    align-items: center;
    gap: 8px;
    margin-top: 2px;
  }
  .cs-bars {
    flex: 1;
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 4px;
  }
  .cs-bar {
    height: 4px;
    border-radius: 7px;
    background: var(--l-1);
  }
  .cs-bar.on {
    background: var(--warn, #D49B4B);
  }
  .cs-bar.on.strong {
    background: var(--ok, #4F9A6A);
  }
  .cs-strength-txt {
    font-size: 11px;
    color: var(--t-3);
  }
  .cs-err {
    padding: 8px 10px;
    border: 1px solid var(--err);
    border-radius: 4px;
    color: var(--err);
    font-size: 12px;
  }

  .cs-mode-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 12px;
  }
  .cs-mode-card {
    padding: 12px 14px;
    border: 1px solid var(--l-2);
    border-radius: 5px;
    background: var(--bg-2);
    text-align: left;
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 8px;
    color: var(--t-1);
    transition: border-color 0.14s, background-color 0.14s;
  }
  .cs-mode-card:hover {
    border-color: var(--gold);
  }
  .cs-mode-card.active {
    border-color: var(--gold);
    background: var(--act);
  }
  .cs-mode-top {
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .cs-mode-name {
    font-size: 13px;
    font-weight: 600;
  }
  .cs-mode-badge {
    margin-left: auto;
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 7px;
    background: var(--gold);
    color: var(--gold-ink);
    font-weight: 600;
  }
  .cs-mode-sample {
    font-size: 12px;
    color: var(--t-3);
  }

  .cs-toggle-row {
    display: flex;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    color: var(--t-2);
    cursor: pointer;
    padding-top: 2px;
  }

  .cs-curr-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
  }
  .cs-curr-pill {
    height: 32px;
    padding: 0 14px;
    border: 1px solid var(--l-2);
    border-radius: 4px;
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .cs-curr-pill.active {
    border-color: var(--gold);
    background: var(--gold);
    color: var(--gold-ink);
  }

  .cs-dropzone {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 14px;
    border: 1px solid var(--l-2);
    border-radius: 5px;
    background: var(--bg-2);
    color: var(--t-2);
    cursor: pointer;
    transition: border-color 0.14s, background-color 0.14s;
  }
  .cs-dropzone:hover,
  .cs-dropzone.hover {
    border-color: var(--gold);
    background: var(--act);
    color: var(--t-1);
  }
  .cs-drop-copy {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .cs-drop-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
  }
  .cs-drop-sub {
    font-size: 11.5px;
    color: var(--t-3);
  }
  .cs-drop-cxf {
    font-size: 10.5px;
    font-weight: 500;
    color: var(--gold);
  }

  .cs-section-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .cs-picked-count {
    font-size: 11.5px;
    color: var(--gold);
  }

  .cs-tile-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }
  .cs-tile {
    position: relative;
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 4px;
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 12px;
    font-weight: 500;
    cursor: pointer;
    text-align: left;
    transition: border-color 0.13s, background-color 0.13s;
  }
  .cs-tile:hover {
    border-color: var(--gold);
  }
  .cs-tile.picked {
    border-color: var(--gold);
    background: var(--act);
  }
  .cs-tile-name {
    flex: 1;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .cs-tile-check {
    width: 16px;
    height: 16px;
    border-radius: 99px;
    background: var(--gold);
    color: var(--gold-ink);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
  }

  .cs-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 12px 18px;
    border-top: 1px solid var(--l-1);
    background: var(--bg-2);
  }
  .cs-foot-meta {
    font-size: 11px;
    color: var(--t-3);
  }
  .cs-foot-right {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .cs-btn-ghost {
    height: 32px;
    padding: 0 12px;
    border: 1px solid var(--l-2);
    border-radius: 4px;
    background: transparent;
    color: var(--t-1);
    font-size: 12.5px;
    cursor: pointer;
  }
  .cs-btn-ghost:hover {
    border-color: var(--gold);
    color: var(--gold);
  }
  .cs-btn-primary {
    height: 32px;
    padding: 0 14px;
    border: 1px solid var(--gold);
    border-radius: 4px;
    background: var(--gold);
    color: var(--gold-ink);
    font-size: 12.5px;
    font-weight: 600;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 6px;
  }
  .cs-btn-primary:hover {
    opacity: 0.92;
  }
  .cs-btn-primary:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .cs-kbd {
    flex-shrink: 0;
    padding: 2px 5px;
    border-radius: 3px;
    border: 1px solid color-mix(in srgb, var(--gold-ink) 32%, transparent);
    background: color-mix(in srgb, var(--gold-ink) 12%, transparent);
    color: var(--gold-ink);
    font-size: 10px;
    font-weight: 500;
    line-height: 1;
    letter-spacing: 0;
    white-space: nowrap;
  }
  .cs-rec-hd { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; }
  .cs-rec-sub { font-size: 11.5px; color: var(--t-3); margin-top: 2px; }
  .cs-rec-copy {
    display: inline-flex; align-items: center; gap: 5px; height: 26px; padding: 0 9px;
    border-radius: 4px; border: 1px solid var(--l-1); background: var(--bg-2); color: var(--t-1);
    font-size: 11px; cursor: pointer; white-space: nowrap; flex-shrink: 0;
  }
  .cs-rec-copy:hover { border-color: var(--gold); color: var(--gold); }
  .cs-rec-grid {
    display: grid; grid-template-columns: repeat(6, minmax(0, 1fr)); gap: 6px; margin: 10px 0;
  }
  .cs-rec-cell {
    display: flex; align-items: center; gap: 5px; padding: 5px 7px;
    border: 1px solid var(--l-1); border-radius: 4px; background: var(--bg-0); font-size: 11.5px;
  }
  .cs-rec-idx { color: var(--t-4); font-size: 10px; }
  .cs-rec-word { color: var(--t-1); font-weight: 500; overflow: hidden; text-overflow: ellipsis; }
  .cs-rec-verify {
    display: flex; flex-direction: column; gap: 7px; padding: 9px 11px;
    border: 1px solid color-mix(in srgb, var(--gold) 40%, var(--l-1));
    border-radius: 5px; background: color-mix(in srgb, var(--gold) 6%, var(--bg-1));
  }
  .cs-rec-v-title { font-size: 11.5px; font-weight: 600; color: var(--gold); }
  .cs-rec-v-row { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 8px; }
  .cs-rec-v-item { display: flex; flex-direction: column; gap: 3px; font-size: 11px; color: var(--t-2); }
  .cs-rec-ack, .cs-drill-row {
    display: inline-flex; align-items: center; gap: 7px; font-size: 12px; color: var(--t-2); cursor: pointer; margin-top: 4px;
  }
  .cs-rec-err { font-size: 11.5px; color: var(--err); font-weight: 500; }
  .cs-kit-tabs {
    display: flex;
    gap: 8px;
    margin: 8px 0 12px;
  }
  .cs-kit-tab {
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    font-size: 12px;
    padding: 5px 12px;
    border-radius: 7px;
    cursor: pointer;
  }
  .cs-kit-tab.on {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .cs-kit-panel {
    display: flex;
    flex-direction: column;
    gap: 12px;
    padding: 14px;
    border-radius: 10px;
    border: 1px solid var(--l-1);
    background: var(--bg-2);
  }
  .cs-kit-desc {
    margin: 0;
    font-size: 12px;
    line-height: 1.5;
    color: var(--t-2);
  }
  .cs-kit-row {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .cs-kit-lbl {
    font-size: 12px;
    color: var(--t-3);
    min-width: 72px;
  }
  .cs-kit-pills {
    display: flex;
    gap: 6px;
  }
  .cs-kit-pill {
    border: 1px solid var(--l-2);
    background: transparent;
    color: var(--t-2);
    font-size: 11.5px;
    padding: 3px 10px;
    border-radius: 5px;
    cursor: pointer;
  }
  .cs-kit-pill.on {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .cs-kit-actions {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .cs-kit-prog {
    font-size: 11.5px;
    color: var(--gold);
  }
  .cs-kit-receipt {
    padding: 8px 10px;
    border-radius: 6px;
    border: 1px solid var(--ok);
    background: var(--bg-1);
    font-size: 11px;
    color: var(--t-2);
    word-break: break-all;
  }

  @media (prefers-reduced-motion: reduce) {
    .cs-mode-card,
    .cs-dropzone,
    .cs-tile {
      transition: none;
    }
  }
</style>
