<!-- Anchor Vault v4.4 · 单画布主壳
     S0：四段骨架 / 双主题 / 隐私遮蔽 / ⌘J IDE 控制台外壳 / 中英切换
     S6：全局快捷键 / ⌘K 本地秒搜 / 按键图谱 / 冷启动与空状态 / 错误通知条 / 锁屏
     Zero-Sidebar：所有导航均为顶栏内五主视图，无前端 Router。
-->
<script lang="ts">
  import { onMount, untrack } from "svelte";

  // ---- 视图组件 ----
  import TopBar       from "./lib/components/TopBar.svelte";
  import BottomBar    from "./lib/components/BottomBar.svelte";
  import IdeConsole   from "./lib/components/IdeConsole.svelte";
  import ViewOverview from "./lib/components/ViewOverview.svelte";
  import ViewVault    from "./lib/components/ViewVault.svelte";
  import ViewRegister from "./lib/components/ViewRegister.svelte";
  import ViewMail     from "./lib/components/ViewMail.svelte";
  import ViewGraph    from "./lib/components/ViewGraph.svelte";
  import Toast        from "./lib/components/Toast.svelte";
  import EmptyState   from "./lib/components/EmptyState.svelte";
  import VaultIcon    from "./lib/components/VaultIcon.svelte";
  import AnchoredSelect from "./lib/components/shared/AnchoredSelect.svelte";

  // ---- S6 浮层 ----
  import NoticeBar       from "./lib/components/NoticeBar.svelte";
  import KeymapOverlay   from "./lib/components/KeymapOverlay.svelte";
  import CommandPalette  from "./lib/components/CommandPalette.svelte";
  import SettingsPanel   from "./lib/components/SettingsPanel.svelte";
  import ImportWizard    from "./lib/components/ImportWizard.svelte";
  import ColdStart       from "./lib/components/ColdStart.svelte";
  import LockScreen      from "./lib/components/LockScreen.svelte";
  import QuickAddModal   from "./lib/components/QuickAddModal.svelte";
  import SecurityAuditDrawer from "./lib/components/SecurityAuditDrawer.svelte";
  import SyncChannelDrawer from "./lib/components/settings/SyncChannelDrawer.svelte";
  import SshWorkshopDrawer from "./lib/components/vault/SshWorkshopDrawer.svelte";
  import DocumentPrivacyDrawer from "./lib/components/vault/DocumentPrivacyDrawer.svelte";
  import NhiRotationDrawer from "./lib/components/vault/NhiRotationDrawer.svelte";
  import { clearNhiTransientState } from "./lib/stores/nhiState.svelte";

  // ---- 全局共享状态（Svelte 5 Runes） ----
  import {
    appState,
    clearNotice,
    closeQuickAdd,
    closeSecurityAudit,
    closeSshWorkshop,
    closeSyncChannelDrawer,
    registerVaultLockHandler,
    registerLockStateCleanupHandler,
    setAuditIntegrityAlert,
    setEmergencyKitStatus,
    setMaskingMode,
    showNotice,
    showToast,
    togglePrivacyMask,
  } from "./lib/stores/appState.svelte";
  import {
    getAuditChainStatus,
    getEmergencyKitStatus,
    type AuditIntegrityAlertDto,
  } from "./lib/ipc/r5TrustBridge";
  import { fromRustV6MaskingMode } from "./lib/ipc/v6Bridge";
  import {
    clearMcpTransientState,
    notifyMcpStatusChanged,
    pushMcpAuthRequest,
    type McpAuthRequestedEvent,
    type McpHostStatusDto,
  } from "./lib/ipc/mcpBridge";
  import { clearClipboardLease } from "./lib/stores/clipboardLease.svelte";
  import { applyPhysicsCssVars } from "./lib/shared-ux/shared-tokens";
  import {
    dispatchBehavior,
    getAudioContextCreationCount,
    getMotionBudgetHistory,
    getMotionBudgetViolationCount,
    overlayStackState,
    sharedOverlayCoordinator,
  } from "./lib/shared-ux/shared-ui";
  import {
    advanceAuditClockDays,
    auditDispositionState,
    resetAllAuditDispositions, simulateAuditSnapshotDrift,
  } from "./lib/stores/auditDispositionStore.svelte";
  import {
    navigationStore,
    openDrawer,
    closeDrawer,
    returnToOrigin,
    handleTopmostEsc,
    openImportWizard,
  } from "./lib/stores/navigationStore.svelte";
  import { entityTypeLabel, t } from "./lib/i18n";
  import {
    applyMutationReceipt,
    bootstrap,
    clearPasteCompile,
    commitPasteSlot,
    compilePaste,
    extractMutationReceipt,
    hasTauriRuntime,
    vaultStore,
    probeEnvelope,
    lockVault,
    touchActivity,
    requestPasteRegisterPrefill,
    reset as resetVaultStore,
    setActiveMailOtp,
    setVaultSubView,
  } from "./lib/stores/vaultStore.svelte";
  import type { MailOtpBannerDto } from "./lib/types";
  import { emit, listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import { enterLockMode, enterMainMode, getWindowMode, subscribeCloseRequested, subscribeVisibilityBlur } from "./lib/windowMode";
  import {
    disposeLifecycleGuard,
    handleBeforeWindowClose,
    handleVisibilityOrBlurChange,
    getActiveDirtyGuards,
    type CloseGuardPromptState,
  } from "./lib/lifecycle/lifecycleGuard";

  let isMac = false;

  // R4.1 · Tauri 环境下首帧即保持锁定透明态，避免闪现黑底、启动遮罩或顶底栏
  if (hasTauriRuntime()) {
    appState.locked = true;
    if (typeof document !== "undefined") {
      document.documentElement.classList.add("av-launcher");
    }
  }
  let showBootSplash = $state(!hasTauriRuntime());

  /** 全局禁用原生右键：仅 input / textarea / 可编辑区保留原生菜单 */
  function handleContextMenu(e: MouseEvent): void {
    const el = e.target as Element | null;
    if (el && typeof el.closest === "function" && el.closest('input, textarea, [contenteditable="true"]')) return;
    e.preventDefault();
  }

  // 同步 <html data-lang>：字体系统按语言切换 Inter 首选
  $effect(() => {
    document.documentElement.setAttribute("data-lang", appState.lang);
  });

  // R5-1 · 主窗 -> 悬浮快取条 跨窗主题与语言实时广播（零 localStorage）
  $effect(() => {
    const theme = appState.theme;
    const lang = appState.lang;
    if (hasTauriRuntime()) {
      void emit("vault://ui-prefs-changed", { theme, lang }).catch(() => {});
    }
  });

  // R5-1 · 解封进入工作台时静默拉取防篡改审计链与急救卡灾备状态（正常态零弹窗）
  let trustStatusSynced = $state(false);
  $effect(() => {
    if (appState.locked) {
      trustStatusSynced = false;
      return;
    }
    if (!appState.coldStartOpen && vaultStore.initialized && !trustStatusSynced) {
      trustStatusSynced = true;
      if (hasTauriRuntime()) {
        void Promise.all([
          getAuditChainStatus().then((a) => setAuditIntegrityAlert(a)).catch(() => {}),
          getEmergencyKitStatus().then((s) => setEmergencyKitStatus(s)).catch(() => {}),
        ]);
      }
    }
  });

  // R6.3 · 原独立图谱路由无缝重定向至「资产 → 关联」视角，统一 4 主导航心智
  $effect(() => {
    if (appState.page === "graph") {
      setVaultSubView("graph");
      appState.page = "vault";
    }
  });

  // P3B-FE-A · 导入向导双向桥接：抽屉态与 appState 镜像互锁（Esc 退栈走统一栈）。
  $effect(() => {
    const open = navigationStore.activeDrawer === "import_wizard";
    if (appState.importWizardOpen !== open) appState.importWizardOpen = open;
  });
  let lastHeartbeat = 0;

  const isRealEmptyVault = $derived(
    hasTauriRuntime() &&
      vaultStore.initialized &&
      vaultStore.entities.length === 0 &&
      vaultStore.essentials.length === 0,
  );
  const showEmptyStage = $derived(
    appState.demoEmpty ||
      (appState.page === "overview" && isRealEmptyVault && !appState.emptyStageSkipped),
  );

  /** 真锁 + 前端内存/DOM 擦除：卸载主视图，清空暂存与浮层，并缩回单窗口透明启动器。 */
  let mainStageEl = $state<HTMLElement | null>(null);
  let closeGuardEl = $state<HTMLElement | null>(null);
  let closeGuardPrompt = $state<CloseGuardPromptState>({ open: false, dirtyLabels: [] });

  $effect(() => {
    sharedOverlayCoordinator.attachBackgroundStage(mainStageEl);
    return () => {
      sharedOverlayCoordinator.attachBackgroundStage(null);
    };
  });

  $effect(() => {
    const hardGate = appState.locked || (appState.coldStartOpen && hasTauriRuntime() && !vaultStore.initialized);
    if (hardGate) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "vault-hard-gate",
        dismissibleByEsc: false,
        triggersStageRetreat: false,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("vault-hard-gate", tok);
      };
    }
  });

  $effect(() => {
    if (closeGuardPrompt.open) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "close-guard-modal",
        containerEl: closeGuardEl,
        triggersStageRetreat: true,
        onRequestClose: () => {
          closeGuardPrompt = { open: false, dirtyLabels: [] };
        },
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("close-guard-modal", tok);
      };
    }
  });

  function handleVaultLocked(morphWindow = true): void {
    appState.locked = true;
    appState.settingsOpen = false;
    appState.importWizardOpen = false;
    appState.paletteOpen = false;
    appState.keymapOpen = false;
    appState.quickAddContext = { open: false };
    appState.securityAuditOpen = false;
    appState.sshWorkshopOpen = false;
    appState.syncChannelDrawerOpen = false;
    appState.consoleOpen = false;
    appState.toastVisible = false;
    appState.privacyCurtainActive = false;
    closeGuardPrompt = { open: false, dirtyLabels: [] };
    appState.focusVaultId = null;
    appState.consoleDraft = "";
    clearClipboardLease();
    clearMcpTransientState();
    clearNhiTransientState();
    setAuditIntegrityAlert(null);
    setEmergencyKitStatus(null);
    sharedOverlayCoordinator.clearAllOverlays();
    resetAllAuditDispositions();
    clearNotice();
    vaultReset();
    if (morphWindow) {
      void enterLockMode();
    }
  }

  const lifecycleHandlers = {
    onLockAndErase: async (morphWindow: boolean): Promise<boolean> => {
      // 严守唯一锁定总线：关窗托盘与落锁退出均走 triggerManualLock() 等待后端确认，绝不吞错假锁
      return triggerManualLock(morphWindow);
    },
    onPromptCloseConfirm: (dirtyLabels: string[]) => {
      closeGuardPrompt = { open: true, dirtyLabels };
    },
    onTouchActivity: () => {
      if (hasTauriRuntime() && !appState.locked && !appState.coldStartOpen) {
        void touchActivity().then((res) => {
          if (res?.locked) handleVaultLocked();
        }).catch(() => {});
      }
    },
  };

  async function confirmDiscardAndClose(): Promise<void> {
    closeGuardPrompt = { open: false, dirtyLabels: [] };
    await handleBeforeWindowClose(lifecycleHandlers, { forceDiscard: true });
  }

  function vaultReset(): void {
    // 经 vaultStore.reset() 统一清空（含 probeStatus / clipboard / overview 全量）。
    resetVaultStore();
  }

  /** 锁定请求在途标记：防连按 ⌘L / Ctrl+L 重复派发 vault_lock。 */
  let lockInFlight = false;

  /** 统一锁定总线执行器：Tauri 内必须以后端落锁确认为准；失败绝不吞异常，也绝不用假锁屏盖住错误。 */
  async function triggerManualLock(morphWindow = true): Promise<boolean> {
    if (lockInFlight) return false;
    lockInFlight = true;
    try {
      if (!hasTauriRuntime()) {
        // 纯浏览器预览：无后端可调，沿用前端落锁擦除 + 既有提示键。
        handleVaultLocked(morphWindow);
        return true;
      }
      let failure = "";
      try {
        const res = await lockVault();
        if (res?.locked === true) {
          handleVaultLocked(morphWindow);
          return true;
        }
        failure = res
          ? (appState.lang === "zh" ? "金库未能确认锁定，请重试" : "Vault did not confirm lock, please retry")
          : (appState.lang === "zh" ? "后端未返回落锁结果" : "Backend returned no lock result");
      } catch (raw) {
        failure = raw && typeof raw === "object" && "message" in raw
          ? String((raw as { message: unknown }).message)
          : String(raw ?? "");
      }
      const reason = failure || (appState.lang === "zh" ? "锁定请求失败" : "Lock request failed");
      // 失败态保持未锁定：NoticeBar z-index 120 < LockScreen z-index 240，假锁屏会盖住错误条。
      showNotice({
        tone: "error",
        title: appState.lang === "zh" ? "锁定失败" : "Lock failed",
        message: reason,
        retry: true,
      });
      showToast(`${appState.lang === "zh" ? "锁定失败" : "Lock failed"} · ${reason}`);
      return false;
    } finally {
      lockInFlight = false;
    }
  }

  let unlistenLocked: UnlistenFn | null = null;
  let unlistenMailOtp: UnlistenFn | null = null;
  let unlistenTrayRestore: UnlistenFn | null = null;
  let unlistenClipboardLease: UnlistenFn | null = null;
  let unlistenPrivacyMask: UnlistenFn | null = null;
  let unlistenMcpAuth: UnlistenFn | null = null;
  let unlistenMcpStatus: UnlistenFn | null = null;
  let unlistenUnlocked: UnlistenFn | null = null;
  let unlistenNativeWake: UnlistenFn | null = null;
  let unlistenAuditAlert: UnlistenFn | null = null;
  let unlistenUiPrefsReq: UnlistenFn | null = null;

  /** 被动验证码横幅：严格按后端会话纪元过滤，丢弃旧会话 / 锁屏态事件，零明文落前端。 */
  function handleMailOtpEvent(payload: MailOtpBannerDto): void {
    if (appState.locked) return;
    if (!payload || typeof payload.session_epoch !== "number") return;
    if (!payload.cold_blob_id || !payload.mailbox_entity_id) return;
    if (typeof payload.expires_at === "number" && payload.expires_at <= Date.now()) return;
    setActiveMailOtp(payload);
  }

  onMount(() => {
    isMac = /Mac|iPhone|iPad|iPod/.test(navigator.platform || navigator.userAgent);
    applyPhysicsCssVars(document.documentElement, "desktop");
    registerVaultLockHandler(async () => { await triggerManualLock(true); });
    registerLockStateCleanupHandler(() => {
      clearClipboardLease();
      clearMcpTransientState();
      clearNhiTransientState();
      vaultStore.reset();
    });
    const unsubVisBlur = subscribeVisibilityBlur((hidden) => {
      if (hidden) {
        clearClipboardLease();
      }
      void handleVisibilityOrBlurChange(hidden, lifecycleHandlers);
    });
    const unsubCloseReq = subscribeCloseRequested(() => {
      void handleBeforeWindowClose(lifecycleHandlers);
    });
    const onBeforeUnload = (ev: BeforeUnloadEvent) => {
      clearClipboardLease();
      if (!appState.locked && getActiveDirtyGuards().length > 0) {
        ev.preventDefault();
        ev.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    if (typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
      showBootSplash = false;
    } else {
      window.setTimeout(() => { showBootSplash = false; }, 520);
    }
    const cleanupAll = () => {
      registerVaultLockHandler(null);
      registerLockStateCleanupHandler(null);
      unsubVisBlur();
      unsubCloseReq();
      disposeLifecycleGuard();
      window.removeEventListener("beforeunload", onBeforeUnload);
      unlistenLocked?.();
      unlistenLocked = null;
      unlistenMailOtp?.();
      unlistenMailOtp = null;
      unlistenTrayRestore?.();
      unlistenTrayRestore = null;
      unlistenClipboardLease?.();
      unlistenClipboardLease = null;
      unlistenPrivacyMask?.();
      unlistenPrivacyMask = null;
      unlistenMcpAuth?.();
      unlistenMcpAuth = null;
      unlistenMcpStatus?.();
      unlistenMcpStatus = null;
      unlistenUnlocked?.();
      unlistenUnlocked = null;
      unlistenNativeWake?.();
      unlistenNativeWake = null;
      unlistenAuditAlert?.();
      unlistenAuditAlert = null;
      unlistenUiPrefsReq?.();
      unlistenUiPrefsReq = null;
    };
    if (!hasTauriRuntime()) {
      // 纯浏览器预览：不强制锁屏/冷启动，直接渲染四视图 + 控制台。
      appState.locked = false;
      (window as unknown as Record<string, unknown>).__ANCHOR_R7B_DIAG__ = {
        getMotionBudgetViolationCount,
        getMotionBudgetHistory,
        getAudioContextCreationCount,
        advanceAuditClockDays,
        resetAllAuditDispositions,
        getAuditDispositions: () => auditDispositionState.dispositions,
        simulateAuditSnapshotDrift,
        getOverlaySnapshot: () => sharedOverlayCoordinator.getSnapshot(),
        testSessionTokenIsolation: async (windowMs = 120) => {
          const id = "recovery-reveal:session-token-probe";
          let staleFired = false;
          const tok1 = sharedOverlayCoordinator.pushOverlay({ id, triggersStageRetreat: false, dismissibleByEsc: false, onRequestClose: () => {} });
          sharedOverlayCoordinator.scheduleSessionTimeout(id, tok1, windowMs, () => { staleFired = true; });
          sharedOverlayCoordinator.popOverlay(id, tok1);
          const tok2 = sharedOverlayCoordinator.pushOverlay({ id, triggersStageRetreat: false, dismissibleByEsc: false, onRequestClose: () => {} });
          await new Promise((r) => setTimeout(r, windowMs + 70));
          const newOverlayStillOpen = sharedOverlayCoordinator.getSnapshot().ids.includes(id);
          sharedOverlayCoordinator.popOverlay(id, tok2);
          return { tok1, tok2, staleTimerBlocked: !staleFired, newOverlayStillOpen };
        },
      };
      return cleanupAll;
    }
    void listen("vault://locked", () => {
      handleVaultLocked();
    }).then((fn) => {
      unlistenLocked = fn;
    }).catch(() => {});
    void listen<MailOtpBannerDto>("vault://mail-otp", (event) => {
      handleMailOtpEvent(event.payload);
    }).then((fn) => {
      unlistenMailOtp = fn;
    }).catch(() => {});
    void listen("vault://tray-restore", () => {
      if (appState.locked && getWindowMode() !== "lock") {
        void enterLockMode();
      }
    }).then((fn) => {
      unlistenTrayRestore = fn;
    }).catch(() => {});
    void listen<{ active?: boolean; cleared?: boolean; ttl_secs?: number }>(
      "vault://clipboard-lease-changed",
      (event) => {
        const payload = event.payload;
        if (!payload || payload.cleared === true || payload.active === false) {
          clearClipboardLease();
        }
      },
    ).then((fn) => {
      unlistenClipboardLease = fn;
    }).catch(() => {});
    void listen<{ mode?: string; masking_mode?: string; enabled?: boolean }>(
      "vault://privacy-mask-changed",
      (event) => {
        const payload = event.payload;
        const rawMode = payload?.masking_mode ?? payload?.mode;
        if (typeof rawMode === "string") {
          setMaskingMode(fromRustV6MaskingMode(rawMode), { skipIpc: true });
        } else if (typeof payload?.enabled === "boolean") {
          setMaskingMode(payload.enabled ? "full" : "head_tail", { skipIpc: true });
        }
      },
    ).then((fn) => {
      unlistenPrivacyMask = fn;
    }).catch(() => {});
    void listen<McpAuthRequestedEvent>("vault://mcp-auth-requested", (event) => {
      if (appState.locked) return;
      pushMcpAuthRequest(event.payload);
    }).then((fn) => {
      unlistenMcpAuth = fn;
    }).catch(() => {});
    void listen<McpHostStatusDto>("vault://mcp-status-changed", (event) => {
      if (appState.locked) return;
      notifyMcpStatusChanged(event.payload);
    }).then((fn) => {
      unlistenMcpStatus = fn;
    }).catch(() => {});
    void listen("vault://unlocked", () => {
      if (appState.locked) {
        appState.locked = false;
        void bootstrap().catch(() => {});
      }
    }).then((fn) => {
      unlistenUnlocked = fn;
    }).catch(() => {});
    void listen("vault://native-wake-requested", () => {
      const win = getCurrentWindow();
      void win.unminimize().then(() => win.show()).then(() => win.setFocus()).catch(() => {});
    }).then((fn) => {
      unlistenNativeWake = fn;
    }).catch(() => {});
    void listen<AuditIntegrityAlertDto>("vault://audit-integrity-alert", (event) => {
      if (appState.locked) return;
      if (event.payload?.status === "broken") {
        setAuditIntegrityAlert(event.payload);
      }
    }).then((fn) => {
      unlistenAuditAlert = fn;
    }).catch(() => {});
    void listen("vault://ui-prefs-request", () => {
      void emit("vault://ui-prefs-changed", {
        theme: appState.theme,
        lang: appState.lang,
      }).catch(() => {});
    }).then((fn) => {
      unlistenUiPrefsReq = fn;
    }).catch(() => {});
    // 冷启动路由：不开库探测信封状态，绝不先开 DB。
    void probeEnvelope().then((probe) => {
      if (!probe) {
        handleVaultLocked(false);
        showNotice({
          tone: "error",
          title: appState.lang === "zh" ? "信封探测失败" : "Envelope probe failed",
          message: appState.lang === "zh" ? "无法探测保险库信封，已保持锁定。" : "Unable to probe vault envelope; staying locked.",
          retry: true,
        });
        return;
      }
      const st = probe.envelope_status;
      if (st === "uninitialized" || st === "dev_migration_needed") {
        void enterMainMode().then(() => {
          appState.locked = false;
          appState.coldStartOpen = true;
        });
        return;
      }
      if (st === "locked" || st === "integrity_unchecked") {
        handleVaultLocked(false);
        return;
      }
      // unlocked
      void enterMainMode().then(() => {
        appState.locked = false;
        appState.coldStartOpen = false;
      });
      bootstrap().catch((raw) => {
        const msg = raw && typeof raw === "object" && "message" in raw
          ? String((raw as { message: unknown }).message)
          : String(raw ?? "");
        showNotice({
          tone: "error",
          title: appState.lang === "zh" ? "保险库加载失败" : "Vault load failed",
          message: msg,
          retry: true,
        });
      });
    }).catch(() => {
      handleVaultLocked(false);
      showNotice({
        tone: "error",
        title: appState.lang === "zh" ? "保险库加载失败" : "Vault load failed",
        message: appState.lang === "zh" ? "无法探测保险库信封，已保持锁定。" : "Unable to probe vault envelope; staying locked.",
        retry: true,
      });
    });
    return cleanupAll;
  });

  // 节流用户活跃心跳：Tauri 内、未锁定、非冷启动时每 ~10s 上报一次。
  function noteActivity(): void {
    if (!hasTauriRuntime() || appState.locked || appState.coldStartOpen) return;
    const now = Date.now();
    if (now - lastHeartbeat < 10000) return;
    lastHeartbeat = now;
    void touchActivity().then((res) => {
      if (res?.locked) handleVaultLocked();
    }).catch(() => {});
  }

  // 视图切换时滚动到顶部（无动画——避免 layout shift）
  $effect(() => {
    const _page = appState.page;
    const stage = document.getElementById("main-stage");
    if (stage) stage.scrollTop = 0;
  });

  // 隐私遮蔽微动效：切换遮蔽时触发单次 280ms 纯合成层扫描波（R7-A）
  let pulseSweep = $state(false);
  let privacyWaveSeq = $state(0);
  let privacyWaveActive = $state(false);
  let _sweepTimer: ReturnType<typeof setTimeout> | null = null;
  function triggerTopSweep(): void {
    pulseSweep = false;
    privacyWaveActive = false;
    queueMicrotask(() => {
      pulseSweep = true;
      if (appState.mask) {
        privacyWaveSeq += 1;
        privacyWaveActive = true;
        clearClipboardLease();
        dispatchBehavior("lock", { target: "privacy-shield" });
      } else {
        dispatchBehavior("restore", { target: "privacy-shield" });
      }
      if (_sweepTimer) clearTimeout(_sweepTimer);
      _sweepTimer = setTimeout(() => {
        pulseSweep = false;
        privacyWaveActive = false;
      }, 300);
    });
  }

  let _prevMask: boolean | null = null;
  $effect(() => {
    document.documentElement.setAttribute("data-theme", appState.theme);
    document.body.classList.toggle("masked", appState.mask);
    if (_prevMask !== null && _prevMask !== appState.mask) {
      untrack(() => triggerTopSweep());
    }
    _prevMask = appState.mask;
  });

  // 30s 隐私复制倒计时底线
  let copyBarActive = $state(false);
  let _copyBarTimer: ReturnType<typeof setTimeout> | null = null;
  $effect(() => {
    const seq = appState.copyPulseSeq;
    const ttl = Math.max(5, appState.copyPulseTtlSecs || 30);
    if (seq <= 0) return;
    untrack(() => {
      copyBarActive = false;
      queueMicrotask(() => {
        copyBarActive = true;
        if (_copyBarTimer) clearTimeout(_copyBarTimer);
        _copyBarTimer = setTimeout(() => { copyBarActive = false; }, ttl * 1000);
      });
    });
  });

  function editable(target: EventTarget | null): boolean {
    const el = target as HTMLElement | null;
    if (!el) return false;
    return el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT" || el.isContentEditable;
  }

  /** 全局粘贴编译：输入框内原生粘贴 100% 放行，仅捕获非输入区粘贴并送后端编译。 */
  async function handleGlobalPaste(e: ClipboardEvent): Promise<void> {
    if (appState.locked || appState.coldStartOpen) return;
    if (editable(e.target as EventTarget | null) || editable(document.activeElement)) return;
    const text = e.clipboardData?.getData("text/plain") ?? "";
    if (!text || !text.trim()) return;
    e.preventDefault();
    try {
      await compilePaste({ raw_text: text, now_secs: Math.floor(Date.now() / 1000) });
    } catch { /* 错误已记入 vaultStore.error */ }
  }

  let pasteCommitting = $state(false);
  let pasteTargetId = $state("new");
  let pasteError = $state<string | null>(null);

  /** 可绑定目标：仅浏览器容器与平台账号两类实体。 */
  let pasteCandidates = $derived(
    vaultStore.entities.filter(
      (e) => e.entity_type === "browser_container" || e.entity_type === "platform_account",
    ),
  );

  function shortEntityId(id: string): string {
    if (!id) return "";
    return id.length > 6 ? id.slice(-6) : id;
  }

  /** 非密 prefill 标签：仅展示白名单非密字段，超长由 CSS 省略。 */
  function pastePrefillTags(prefill: NonNullable<NonNullable<typeof vaultStore.pasteCompileResult>["prefill"]>): Array<{ label: string; value: string }> {
    const out: Array<{ label: string; value: string }> = [];
    const push = (label: string, v: unknown) => {
      if (typeof v === "string" && v.trim() !== "") out.push({ label, value: v.trim() });
    };
    push(appState.lang === "zh" ? "平台" : "platform", prefill.platform_name);
    push(appState.lang === "zh" ? "账号" : "account", prefill.account_identifier);
    push("email", prefill.email_address);
    push("host", prefill.host);
    push("user", prefill.username);
    push("domain", prefill.domain);
    return out;
  }

  function pasteErrorMessage(raw: unknown): string {
    if (raw && typeof raw === "object" && "message" in raw) {
      const m = String((raw as { message: unknown }).message ?? "").trim();
      if (m !== "") return m;
    }
    if (typeof raw === "string" && raw.trim() !== "") return raw.trim();
    return appState.lang === "zh" ? "送入待审失败" : "Staging failed";
  }

  async function commitPasteToStaging(): Promise<void> {
    const slot = vaultStore.pasteCompileResult?.slot_id;
    if (!slot || pasteCommitting) return;
    pasteCommitting = true;
    pasteError = null;
    try {
      const isNew = pasteTargetId === "new";
      const res = await commitPasteSlot(
        isNew
          ? { slot_id: slot, create_staging_proposal: true }
          : { slot_id: slot, target_entity_id: pasteTargetId, create_staging_proposal: false },
      );
      if (!res) {
        const msg = appState.lang === "zh" ? "后端未返回提交结果" : "Backend returned no commit result";
        pasteError = msg;
        showToast(msg);
        return;
      }
      await applyMutationReceipt(extractMutationReceipt(res), ["staging", "entities", "overview", "graph"]).catch(
        () => undefined,
      );
      pasteTargetId = "new";
      showToast(appState.lang === "zh" ? "已送入待审提案" : "Sent to staging");
    } catch (raw) {
      const msg = pasteErrorMessage(raw);
      pasteError = msg;
      showToast(msg);
    } finally {
      pasteCommitting = false;
    }
  }

  function closePasteBar(): void {
    pasteTargetId = "new";
    pasteError = null;
    clearPasteCompile();
  }

  // 新粘贴槽到达时重置目标选择与错误；槽清空时同步复位。
  $effect(() => {
    const slot = vaultStore.pasteCompileResult?.slot_id ?? null;
    untrack(() => {
      if (slot === null || slot === undefined) {
        pasteTargetId = "new";
        pasteError = null;
        return;
      }
      if (pasteTargetId !== "new") {
        const stillThere = vaultStore.entities.some((e) => e.id === pasteTargetId);
        if (!stillThere) pasteTargetId = "new";
      }
    });
  });

  // 设置抽屉双向桥接：settingsOpen 与 navigationStore.activeDrawer 互斥同步。
  $effect(() => {
    const wantOpen = appState.settingsOpen;
    const drawer = navigationStore.activeDrawer;
    if (wantOpen && drawer !== "settings") {
      const el = untrack(() => (document.activeElement instanceof HTMLElement ? document.activeElement : null));
      openDrawer("settings", { triggerEl: el });
    } else if (!wantOpen && drawer === "settings") {
      untrack(() => closeDrawer(true));
    }
  });

  function isMaskCombo(e: KeyboardEvent): boolean {
    const mod = e.metaKey || e.ctrlKey;
    return isMac ? mod && e.key === "." : mod && e.altKey && e.key.toLowerCase() === "l";
  }

  function closeTopmost(): boolean {
    if (appState.locked) return true;            // 锁定态不可用 Esc 绕过
    if (closeGuardPrompt.open) {
      closeGuardPrompt = { open: false, dirtyLabels: [] };
      return true;
    }
    if (appState.coldStartOpen) {
      if (hasTauriRuntime() && !vaultStore.initialized) return true; // 强制冷启动完成前禁止 Esc 绕过
      appState.coldStartOpen = false;
      return true;
    }
    if (appState.quickAddContext.open) { closeQuickAdd(); return true; }
    if (appState.syncChannelDrawerOpen) { closeSyncChannelDrawer(); return true; }
    if (appState.sshWorkshopOpen) { closeSshWorkshop(); return true; }
    if (appState.securityAuditOpen) { closeSecurityAudit(); return true; }
    if (appState.paletteOpen) { appState.paletteOpen = false; return true; }
    if (appState.keymapOpen) { appState.keymapOpen = false; return true; }
    if (appState.notice) { clearNotice(); return true; }
    if (handleTopmostEsc()) return true;
    if (appState.consoleOpen) { appState.consoleOpen = false; return true; }
    return false;
  }

  /** 读取当前活跃被动验证码（零明文）：仅用 store 横幅的 cold_blob 私拷。 */
  function readActiveOtp(): { coldBlobId: string; mailboxEntityId: string; messageId: string } | null {
    const otp = vaultStore.activeMailOtp;
    if (!otp) return null;
    if (appState.locked) return null;
    if (typeof otp.expires_at === "number" && otp.expires_at <= Date.now()) return null;
    if (!otp.cold_blob_id || !otp.mailbox_entity_id) return null;
    return { coldBlobId: otp.cold_blob_id, mailboxEntityId: otp.mailbox_entity_id, messageId: otp.message_id };
  }

  function handleKeydown(e: KeyboardEvent) {
    const mod = e.metaKey || e.ctrlKey;
    const inField = editable(e.target);

    // 用户活跃心跳（节流 ~10s；锁屏/冷启动态由 noteActivity 内部短路）。
    noteActivity();

    // Esc 统一退栈（若 OverlayCoordinator 已在捕获阶段消费，禁止二次退栈）
    if (e.key === "Escape") {
      if (e.defaultPrevented) return;
      if (closeTopmost()) { e.preventDefault(); return; }
      if (!inField) { appState.consoleOpen = false; return; }
    }

    if (appState.locked || appState.coldStartOpen) return;

    // ⌘/Ctrl + K · 本地秒搜
    if (mod && !e.shiftKey && e.key.toLowerCase() === "k") {
      e.preventDefault();
      appState.paletteOpen = !appState.paletteOpen;
      appState.keymapOpen = false;
      return;
    }

    // ⌘/Ctrl + J · 底部控制台
    if (mod && !e.shiftKey && e.key.toLowerCase() === "j") {
      e.preventDefault();
      appState.consoleOpen = !appState.consoleOpen;
      return;
    }

    // ⌘/Ctrl + / 或非输入区 ? · 快捷键一览（兼容 Windows/macOS 与不同键盘布局）
    if ((mod && (e.key === "/" || e.code === "Slash")) || (!mod && !inField && e.key === "?")) {
      e.preventDefault();
      appState.keymapOpen = !appState.keymapOpen;
      appState.paletteOpen = false;
      return;
    }

    // ⌘/Ctrl + L · 立即锁定（Windows 的 Ctrl+Alt+L 留给隐私遮蔽）
    if (mod && !e.shiftKey && !e.altKey && e.key.toLowerCase() === "l") {
      e.preventDefault();
      void triggerManualLock();
      return;
    }

    // ⌘/Ctrl + 1…5 · 主视图；⌘/Ctrl + Shift + 1…3 · 控制台标签
    if (mod && /^Digit[1-5]$/.test(e.code)) {
      const n = Number(e.code.slice(-1));
      e.preventDefault();
      if (e.shiftKey) {
        if (n <= 3) {
          appState.consoleTab = (["cmd", "tools", "mcp"] as const)[n - 1];
          appState.consoleOpen = true;
        }
      } else {
        appState.page = (["overview", "vault", "register", "mail", "graph"] as const)[n - 1];
      }
      return;
    }

    // 隐私遮蔽（同步分级掩码 maskingMode ↔ appState.mask，触发翻转卡自动回正）
    if (isMaskCombo(e)) {
      e.preventDefault();
      togglePrivacyMask();
      return;
    }

    // ⌘/Ctrl + Shift + C · 复制当前活跃被动验证码（零明文 · cold_blob 私拷）
    if (mod && e.shiftKey && e.key.toLowerCase() === "c" && !inField) {
      e.preventDefault();
      if (!appState.mask) {
        const otp = readActiveOtp();
        if (otp) {
          const ctx = appState.page === "mail" ? "mail_hub" : "registration";
          void vaultStore.privateCopy(
            {
              cold_blob_id: otp.coldBlobId,
              target_entity_id: otp.mailboxEntityId,
              target_field: "verification_code",
              action: "totp_copy",
              kind: "otp_copy",
              context: ctx,
            },
            t("copied"),
            { id: `mail:row:${otp.messageId}`, durationMs: 30_000, label: "otp" },
          ).then((res) => {
            if (res?.copied !== true) {
              showToast(appState.lang === "zh" ? "复制失败" : "Copy failed");
            }
          }).catch((raw) => {
            const err = raw as { message?: string };
            showToast(err?.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
          });
        } else {
          showToast(t("mail_no_otp"));
        }
      } else {
        showToast(t("mask_blocked"));
      }
      return;
    }

    // ⌘/Ctrl + Z · 撤销指令台注入（输入框内保留原生文本撤销）
    if (mod && !e.shiftKey && e.key.toLowerCase() === "z" && !inField) {
      e.preventDefault();
      appState.consoleUndoSeq++;
      return;
    }
  }

  // R6.2 · 全局拖拽导入（.csv / .json / .1pux）
  let fileDragOver = $state(false);
  function hasDraggedFiles(e: DragEvent): boolean {
    const types = e.dataTransfer?.types;
    if (!types) return false;
    return Array.from(types).includes("Files");
  }
  function handleGlobalDragOver(e: DragEvent): void {
    if (appState.locked || appState.coldStartOpen) return;
    if (!hasDraggedFiles(e)) return;
    e.preventDefault();
    fileDragOver = true;
  }
  function handleGlobalDragLeave(e: DragEvent): void {
    if (e.relatedTarget === null) {
      fileDragOver = false;
    }
  }
  function handleGlobalDrop(e: DragEvent): void {
    if (!fileDragOver && !hasDraggedFiles(e)) return;
    e.preventDefault();
    fileDragOver = false;
    if (appState.locked || appState.coldStartOpen) return;
    const f = e.dataTransfer?.files?.[0];
    const name = f?.name ?? "";
    if (!name || /\.(csv|json|1pux)$/i.test(name)) {
      openImportWizard();
      showToast(
        name
          ? (appState.lang === "zh" ? `已接管导入文件：${name}` : `Ready to import: ${name}`)
          : (appState.lang === "zh" ? "已打开本地导入向导" : "Import wizard opened"),
      );
    } else {
      showToast(appState.lang === "zh" ? "支持拖入 .csv / .json / .1pux 密码库文件" : "Drop .csv / .json / .1pux vault files");
    }
  }
</script>

<svelte:window onkeydown={handleKeydown} onpointerdown={noteActivity} onwheel={noteActivity} onpaste={handleGlobalPaste} oncontextmenu={handleContextMenu} ondragover={handleGlobalDragOver} ondragleave={handleGlobalDragLeave} ondrop={handleGlobalDrop} />

<!-- 四段骨架: 44px / 1fr / auto / 28px -->
<div
  id="app"
  data-theme={appState.theme}
  class:masked={appState.mask}
  class:launcher-locked={appState.locked}
  class:av-unlock-anim={appState.unlockAnimSeq > 0}
>
  {#if showBootSplash && !appState.locked}
    <div class="av-boot-splash" aria-hidden="true">
      <div class="av-boot-ring">
        <VaultIcon name="vault" size={34} strokeWidth={1.5} />
      </div>
      <span class="av-boot-label">ANCHOR VAULT</span>
    </div>
  {/if}
  <!-- 进度脉冲条 / 顶沿 1.5px 暗金流光 -->
  <div id="pulse-line" class:active={vaultStore.pasteCompiling} class:sweep={pulseSweep}></div>
  {#if privacyWaveActive}
    {#key privacyWaveSeq}
      <div class="av-privacy-wave" data-privacy-wave="active" aria-hidden="true"></div>
    {/key}
  {/if}
  <span class="av-sr-live" aria-live="polite" aria-atomic="true">{appState.privacyAnnouncement}</span>
  {#if copyBarActive}
    {#key appState.copyPulseSeq}
      <div class="copy-ttl-bar" style={`--copy-ttl:${appState.copyPulseTtlSecs || 30}s`} aria-hidden="true"></div>
    {/key}
  {/if}

  {#if !appState.locked}
  <!-- 顶栏 44px -->
  <TopBar />
  <NoticeBar />

  <!-- 主舞台 1fr（行2）· 顶部含返回沿（行内 24px，不占顶栏预算） -->
  <main id="main-stage" bind:this={mainStageEl} class:av-stage-retreated={overlayStackState.stageRetreatActive} data-overlay-depth={overlayStackState.depth}>
    {#if navigationStore.returnStack.length > 0 && !appState.locked}
      <div class="return-rail" role="status">
        <span class="return-dot" aria-hidden="true"></span>
        <span class="return-hint">{appState.lang === "zh" ? "存在可返回的来源视图" : "Returnable origin available"}</span>
        <span style="flex:1;"></span>
        <button
          class="btn btn-xs return-btn"
          onclick={() => { returnToOrigin(); }}
        >{appState.lang === "zh" ? "返回邮件重试" : "Back to mail retry"}</button>
      </div>
    {/if}
    {#if !appState.locked && !(hasTauriRuntime() && appState.coldStartOpen && vaultStore.probeStatus?.envelope_status !== "unlocked")}
    {#if showEmptyStage}
      <EmptyState view={appState.page} />
    {:else if appState.page === "overview"}
      <ViewOverview />
    {:else if appState.page === "vault"}
      <ViewVault />
    {:else if appState.page === "register"}
      <ViewRegister />
    {:else if appState.page === "mail"}
      <ViewMail />
    {:else if appState.page === "graph"}
      <ViewGraph />
    {:else}
      <div class="stage-fallback f-mono">
        {appState.page}
      </div>
    {/if}
    {/if}
  </main>

  <!-- 粘贴编译条 Grid 行3：相对定位单行 32px，绝不 fixed 压盖控制台 -->
  {#if vaultStore.pasteCompileResult && !appState.locked}
    {@const pr = vaultStore.pasteCompileResult}
    {@const prefillTags = pr.prefill ? pastePrefillTags(pr.prefill) : []}
    <div class="paste-bar" role="status" aria-live="polite">
      <span class="tag tag-g f-mono">{pr.format}</span>
      <span class="paste-summary">{pr.summary}</span>
      <span class="f-mono paste-meta">{pr.fields.length} fields</span>
      {#if pr.cookie_ttl}
        <span class="f-mono paste-meta">cookies {pr.cookie_ttl.valid_persistent_count}/{pr.cookie_ttl.total_cookies}</span>
      {/if}
      {#each prefillTags as tag (tag.label)}
        <span class="tag paste-prefill-tag" title="{tag.label}: {tag.value}"><span class="paste-prefill-key f-mono">{tag.label}</span><span class="paste-prefill-val">{tag.value}</span></span>
      {/each}
      <label class="paste-target-wrap f-mono paste-meta" for="paste-target-select">{appState.lang === "zh" ? "目标" : "Target"}</label>
      <AnchoredSelect
        id="paste-target-select"
        class="paste-select"
        size="sm"
        options={[
          {
            value: "new",
            label: `${appState.lang === "zh" ? "新建提案（新资产）" : "New proposal (new asset)"}${pr.suggested_display_name ? ` · ${pr.suggested_display_name}` : ""}`,
          },
          ...pasteCandidates.map((ent) => ({
            value: ent.id,
            label: `${ent.display_name} · ${entityTypeLabel(ent.entity_type)} · ${shortEntityId(ent.id)}`,
          })),
        ]}
        bind:value={pasteTargetId}
        disabled={pasteCommitting}
        ariaLabel={appState.lang === "zh" ? "粘贴目标实体" : "Paste target entity"}
      />
      {#if pasteError}
        <span class="f-mono paste-error" role="alert">{pasteError}</span>
      {/if}
      <span style="flex:1;"></span>
      <button
        class="btn btn-xs"
        disabled={pr.format === "unknown"}
        onclick={() => { requestPasteRegisterPrefill(pr); }}
      >{appState.lang === "zh" ? "回填注册台" : "Fill register"}</button>
      <button
        class="btn btn-xs"
        disabled={!pr.slot_id || pasteCommitting}
        onclick={() => { void commitPasteToStaging(); }}
      >{pasteCommitting ? (appState.lang === "zh" ? "送入中" : "Sending") : (appState.lang === "zh" ? "送入待审提案" : "To staging")}</button>
      <button
        class="btn btn-xs"
        onclick={() => { closePasteBar(); }}
        aria-label={appState.lang === "zh" ? "关闭" : "Close"}
      ><VaultIcon name="close" size={12} /></button>
    </div>
  {/if}

  <!-- 底部 IDE 控制台 Grid 行4（高度由 IdeConsole 自身管理；锁屏 / Tauri 硬冷启动态整块卸载 DOM） -->
  {#if !appState.locked && !(hasTauriRuntime() && appState.coldStartOpen && vaultStore.probeStatus?.envelope_status !== "unlocked")}
  <IdeConsole />
  {/if}

  <!-- 底栏 28px -->
  <BottomBar />
  {/if}

  <Toast otpDockActive={appState.page === "register" && (Boolean(vaultStore.activeMailOtp) || !hasTauriRuntime())} consoleOpen={appState.consoleOpen} consoleHeight={appState.consoleH} />

  <!-- S6 浮层 -->
  <SettingsPanel />
  <ImportWizard />
  <CommandPalette />
  <KeymapOverlay />
  <QuickAddModal />
  <SecurityAuditDrawer />
  <SyncChannelDrawer />
  <SshWorkshopDrawer />
  <DocumentPrivacyDrawer />
  <NhiRotationDrawer />
  <ColdStart />
  <LockScreen />

  <!-- R6.6 切后台纯色防窥幕布（零业务信息、零模糊滤镜） -->
  {#if appState.privacyCurtainActive && !appState.locked}
    <!-- svelte-ignore a11y_click_events_have_key_events a11y_no_noninteractive_element_interactions -->
    <div
      class="av-privacy-curtain"
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      aria-label={appState.lang === "zh" ? "后台防窥幕布" : "Background privacy shield"}
      data-privacy-curtain="active"
      onclick={() => { appState.privacyCurtainActive = false; }}
    >
      <div class="av-curtain-core">
        <span class="av-curtain-ico"><VaultIcon name="shield" size={28} /></span>
        <div class="av-curtain-title">Anchor Vault</div>
        <div class="av-curtain-sub">
          {appState.lang === "zh" ? "已启用后台防窥 · 点击返回" : "Background Privacy Active · Click to Resume"}
        </div>
      </div>
    </div>
  {/if}

  <!-- R6.6 窗口关闭前未保存草稿拦截确认浮卡 -->
  {#if closeGuardPrompt.open}
    <div class="av-close-guard-bg" role="presentation">
      <div
        bind:this={closeGuardEl}
        class="av-close-guard-card"
        role="alertdialog"
        aria-modal="true"
        aria-label={appState.lang === "zh" ? "未保存更改确认" : "Unsaved changes"}
        data-close-guard-modal="true"
      >
        <div class="av-cg-head">
          <VaultIcon name="warn" size={16} />
          <span>{appState.lang === "zh" ? "存在未保存更改" : "Unsaved Changes Detected"}</span>
        </div>
        <p class="av-cg-body">
          {appState.lang === "zh"
            ? `以下表单尚有未提交内容：${closeGuardPrompt.dirtyLabels.join("、")}。关闭或隐藏窗口可能丢失当前编辑。`
            : `Unsaved input in: ${closeGuardPrompt.dirtyLabels.join(", ")}. Closing may discard your edits.`}
        </p>
        <div class="av-cg-acts">
          <button
            type="button"
            class="btn btn-xs btn-gold"
            data-close-guard-stay="true"
            onclick={() => { closeGuardPrompt = { open: false, dirtyLabels: [] }; }}
          >
            {appState.lang === "zh" ? "保留返回" : "Keep Editing"}
          </button>
          <button
            type="button"
            class="btn btn-xs"
            data-close-guard-discard="true"
            onclick={() => void confirmDiscardAndClose()}
          >
            {appState.lang === "zh" ? "放弃并继续" : "Discard & Continue"}
          </button>
        </div>
      </div>
    </div>
  {/if}

  {#if fileDragOver}
    <div class="av-drop-overlay" role="status" aria-live="polite">
      <div class="av-drop-card">
        <VaultIcon name="upload" size={26} />
        <div class="av-drop-title">{appState.lang === "zh" ? "松开以导入密码库文件" : "Drop to import vault file"}</div>
        <div class="av-drop-sub f-mono">.csv · .json · .1pux</div>
      </div>
    </div>
  {/if}
</div>

<style>
  /* App.svelte 只负责宿主容器不含任何 token 定义 */
  :global(html[data-theme="dark"])  { color-scheme: dark; }
  :global(html[data-theme="light"]) { color-scheme: light; }
  #app.launcher-locked { background: transparent !important; }

  /* Grid 显式行位：TopBar(1) / 主舞台(2) / 粘贴条(3) / 控制台(4) / 底栏(5) */
  .paste-bar { grid-row: 3; }
  :global(#app > .ide-console) { grid-row: 4; }
  :global(#app > #foot) { grid-row: 5; }
  :global(#app > #top) { grid-row: 1; }
  :global(#app > #main-stage) { grid-row: 2; }

  .stage-fallback {
    display: flex; align-items: center; justify-content: center;
    height: 100%; color: var(--t-4); font-size: 12px;
  }

  #pulse-line.active { width: 100%; opacity: 1; }

  .paste-bar {
    position: relative; left: auto; right: auto; bottom: auto;
    height: 32px; min-height: 32px; max-height: 32px;
    display: flex; align-items: center; gap: 8px; padding: 0 12px;
    background: var(--bg-2); border-top: 1px solid var(--l-g);
    font-size: 12px; line-height: 1.5; color: var(--t-2); z-index: 30;
    overflow: hidden; white-space: nowrap; flex-shrink: 0;
  }
  .paste-summary {
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    max-width: 22vw; color: var(--t-2);
    font-size: 12px; line-height: 1.5; flex-shrink: 1;
  }
  .paste-meta { font-size: 12px; line-height: 1.45; color: var(--t-4); white-space: nowrap; }
  .paste-bar .btn { min-height: 24px; font-size: 12px; line-height: 1.45; }
  :global(.paste-select) {
    height: 24px; max-width: 240px;
    background: var(--bg-1); color: var(--t-2);
    border: 1px solid var(--l-2); border-radius: 5px;
    font-size: 12px; line-height: 1.45;
    padding: 0 6px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    flex-shrink: 0;
  }
  .paste-target-wrap { display: inline-flex; align-items: center; flex-shrink: 0; }
  .paste-prefill-tag {
    max-width: 180px; overflow: hidden;
    font-size: 12px; line-height: 1.45;
  }
  .paste-prefill-key { color: var(--t-4); margin-right: 4px; font-size: 12px; line-height: 1.45; }
  .paste-prefill-val {
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
    color: var(--t-2); font-size: 12px; line-height: 1.45;
  }
  .paste-error {
    color: var(--err); font-size: 12px; line-height: 1.45;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 220px;
  }

  /* 主舞台顶部返回沿：24px 轻提示条，不占顶栏 44px 预算 */
  .return-rail {
    display: flex; align-items: center; gap: 8px;
    height: 24px; min-height: 24px; max-height: 24px; flex-shrink: 0;
    padding: 0 12px;
    background: var(--bg-1); border-bottom: 1px solid var(--l-1);
    font-size: 12px; line-height: 1.45; color: var(--t-3);
    overflow: hidden; white-space: nowrap;
  }
  .return-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--gold); flex-shrink: 0; }
  .return-hint { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .return-btn { flex-shrink: 0; }

  .av-drop-overlay {
    position: fixed;
    inset: 0;
    z-index: 230;
    background: rgba(12, 11, 10, 0.78);
    display: flex;
    align-items: center;
    justify-content: center;
    pointer-events: none;
  }
  .av-drop-card {
    padding: 24px 36px;
    border: 1.5px dashed var(--gold);
    border-radius: 6px;
    background: var(--bg-1);
    color: var(--t-1);
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 8px;
  }
  .av-drop-title { font-size: 15px; font-weight: 600; }
  .av-drop-sub { font-size: 12px; color: var(--t-3); }

  .av-privacy-curtain {
    position: fixed;
    inset: 0;
    z-index: 235;
    background: #0A0908;
    display: flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    user-select: none;
  }
  :global([data-theme="light"]) .av-privacy-curtain {
    background: #ECE7DC;
  }
  .av-curtain-core {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    text-align: center;
  }
  .av-curtain-ico {
    color: var(--gold);
    display: inline-flex;
  }
  .av-curtain-title {
    font-family: var(--font-serif);
    font-size: 18px;
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--t-1);
  }
  .av-curtain-sub {
    font-size: 12.5px;
    color: var(--t-3);
  }

  .av-close-guard-bg {
    position: fixed;
    inset: 0;
    z-index: 238;
    background: rgba(10, 9, 8, 0.64);
    display: flex;
    align-items: center;
    justify-content: center;
  }
  :global([data-theme="light"]) .av-close-guard-bg {
    background: rgba(24, 22, 18, 0.42);
  }
  .av-close-guard-card {
    width: min(420px, 90vw);
    padding: 16px 18px;
    border-radius: 6px;
    border: 1px solid var(--gold);
    background: var(--bg-1);
    color: var(--t-1);
    display: flex;
    flex-direction: column;
    gap: 10px;
    box-shadow: 0 12px 32px rgba(0, 0, 0, 0.42);
  }
  .av-cg-head {
    display: flex;
    align-items: center;
    gap: 8px;
    color: var(--gold);
    font-size: 13.5px;
    font-weight: 600;
  }
  .av-cg-body {
    margin: 0;
    font-size: 12.5px;
    line-height: 1.5;
    color: var(--t-2);
  }
  .av-cg-acts {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    margin-top: 4px;
  }

  /* R7-A · OverlayCoordinator 零模糊舞台退避（纯 transform + opacity，严格 0 零毛玻璃） */
  :global(#app) {
    overflow: hidden;
  }
  :global(#app > #main-stage) {
    transform-origin: center center;
    transition:
      transform var(--av-t3, 260ms) var(--av-ease-retreat, cubic-bezier(0.24, 0.88, 0.32, 1)),
      opacity var(--av-t3, 260ms) var(--av-ease-retreat, cubic-bezier(0.24, 0.88, 0.32, 1));
  }
  :global(#app > #main-stage.av-stage-retreated) {
    transform: scale(var(--av-stage-retreat-scale, 0.986));
    opacity: 0.92;
  }

  /* R7-A · ⌘. 单次 280ms 公共防窥细光扫描波（纯合成层） */
  .av-privacy-wave {
    pointer-events: none;
    position: fixed;
    inset: 0;
    z-index: 234;
    overflow: hidden;
  }
  .av-privacy-wave::after {
    content: "";
    position: absolute;
    left: 0;
    right: 0;
    top: 0;
    height: 3px;
    background: var(--gold, #caa862);
    transform: translate3d(-100%, 0, 0);
    opacity: 0;
    animation: av-privacy-sweep 280ms cubic-bezier(0.22, 1, 0.36, 1) 1 forwards;
  }
  :global([data-theme="light"]) .av-privacy-wave::after {
    background: #73500e;
  }
  @keyframes av-privacy-sweep {
    0% { transform: translate3d(-100%, 0, 0); opacity: 0; }
    20% { opacity: 0.95; }
    85% { opacity: 0.85; }
    100% { transform: translate3d(100%, 0, 0); opacity: 0; }
  }
  .av-sr-live {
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
  @media (prefers-reduced-motion: reduce) {
    :global(#app > #main-stage) { transition: none; }
    :global(#app > #main-stage.av-stage-retreated) { transform: none; opacity: 0.96; }
    .av-privacy-wave::after { animation: none; opacity: 0; }
  }
</style>
