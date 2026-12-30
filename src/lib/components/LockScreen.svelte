<!-- Anchor Vault v0.8 · R4.1 透明悬浮机械锁 HUD -->
<script lang="ts">
  import { onDestroy, tick, untrack } from "svelte";
  import { fade } from "svelte/transition";
  import { appState, setSoundPreference, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";
  import {
    closeLauncherWindow,
    enterMainMode,
    minimizeWindow,
    subscribeWindowFocus,
  } from "../windowMode";
  import { isMac } from "../platform";
  import { getBiometricStatusV6, type BiometricStatusDto } from "../ipc/v6Bridge";
  import { isImeComposing } from "../attachments/uxGuards";
  import VaultIcon from "./VaultIcon.svelte";
  import {
    bootstrap,
    getEnvelopeInfo,
    hasTauriRuntime,
    pickFile,
    probeEnvelope,
    restoreAvBackup,
    restorePreviewSeedsIfNeeded,
    unlockWithBiometricV6,
    unlockVault,
    unlockWithRecovery,
    vaultStore,
  } from "../stores/vaultStore.svelte";

  const zh = $derived(appState.lang === "zh");

  const VISIBLE_RAILS = 8;
  const CELL_H = 26;
  const GLYPH_POOL = ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "A", "B", "C", "D", "E", "F"];
  const LOOP_LEN = GLYPH_POOL.length;
  const LOOP_PX = LOOP_LEN * CELL_H;
  const SPIN_LOCK_MS = 150;
  const ERROR_DETACH_MS = 220;
  const ERROR_EXIT_MS = 760;

  // 阶段 1（双层锁芯自检）→ 阶段 2（八轨滚轮阵）→ 解锁旋开退场
  let stage = $state<"splash" | "hud" | "unlocked">("splash");
  let dialSnapped = $state(false);
  let hudExiting = $state(false);

  let password = $state("");
  let showRealInput = $state(false);
  const muted = $derived(!appState.soundEnabled);
  let inputEl = $state<HTMLInputElement | null>(null);
  let biometricBtnEl = $state<HTMLButtonElement | null>(null);
  let biometricState = $state<BiometricStatusDto | null>(null);
  const showBiometricBtn = $derived(
    !hasTauriRuntime() || biometricState?.status === "available_enrolled",
  );
  let unlocking = $state(false);
  let errorMsg = $state<string | null>(null);
  let errorShake = $state(false);
  let failedAttempts = $state(0);
  let cooldownSecs = $state(0);

  // 角标辅助模式：主锁 / 24 词恢复 / .avbackup 恢复
  let mode = $state<"hud" | "recovery" | "avbackup">("hud");
  let recoveryPhrase = $state("");
  let newPass = $state("");
  let confirmNewPass = $state("");
  let recovering = $state(false);
  let backupPath = $state("");
  let credMode = $state<"passphrase" | "recovery_phrase">("passphrase");
  let avPassphrase = $state("");
  let avRecoveryPhrase = $state("");
  let confirmReplace = $state(false);
  let restoring = $state(false);

  // 静态滚轮字符带（只读，不参与逐帧响应）
  function makeStrip(seed: number): string[] {
    const base: string[] = [];
    for (let i = 0; i < LOOP_LEN; i++) {
      base.push(GLYPH_POOL[(i * 5 + seed * 3) % LOOP_LEN]);
    }
    return [...base, ...base];
  }

  const RAIL_STRIPS: string[][] = Array.from({ length: VISIBLE_RAILS }, (_, i) => makeStrip(i + 1));

  // 高频物理状态完全脱离 Svelte $state，rAF 内直写 DOM transform: translate3d(...)
  interface RailPhysics {
    y: number;
    baseSpeed: number;
    speed: number;
    spinUntil: number;
  }

  function createPhysics(): RailPhysics[] {
    return Array.from({ length: VISIBLE_RAILS }, (_, i) => {
      const dir = i % 2 === 0 ? 1 : -1;
      const spd = (14 + ((i * 7 + 5) % 13)) * dir;
      return {
        y: -((i * 41) % LOOP_PX),
        baseSpeed: spd,
        speed: spd,
        spinUntil: 0,
      };
    });
  }

  let railPhys: RailPhysics[] = createPhysics();
  let stripEls: (HTMLDivElement | null)[] = Array.from({ length: VISIBLE_RAILS }, () => null);

  // 离散咬合态（仅在敲键/急停/脱扣时变更，零逐帧重渲）
  function randomHexPair(): string {
    const a = GLYPH_POOL[Math.floor(Math.random() * LOOP_LEN)];
    const b = GLYPH_POOL[Math.floor(Math.random() * LOOP_LEN)];
    return a + b;
  }

  let slotSettled = $state<boolean[]>(Array.from({ length: VISIBLE_RAILS }, () => false));
  let slotCodes = $state<string[]>(Array.from({ length: VISIBLE_RAILS }, () => randomHexPair()));
  let slotPulseSeq = $state<number[]>(Array.from({ length: VISIBLE_RAILS }, () => 0));

  // 统一句柄托管：rAF / 错密定时器 / 轨道急停定时器 / 粘贴级联定时器 / 生命周期定时器 / 冷却计时器
  let rafId: number | null = null;
  let lastTs = 0;
  let prevLen = 0;
  let reducedMotion = false;
  let cooldownTimer: ReturnType<typeof setInterval> | null = null;
  let unsubFocus: (() => void) | null = null;
  const errorTimers = new Set<ReturnType<typeof setTimeout>>();
  const cascadeTimers = new Set<ReturnType<typeof setTimeout>>();
  const lifecycleTimers = new Set<ReturnType<typeof setTimeout>>();
  const railTimers: (ReturnType<typeof setTimeout> | null)[] = Array.from({ length: VISIBLE_RAILS }, () => null);

  // 轻机械咔哒音效（纯离线 Web Audio 合成，静音或减弱动效时不发声）
  let audioCtx: AudioContext | null = null;
  $effect(() => {
    if (muted && audioCtx) {
      const ctx = audioCtx;
      audioCtx = null;
      void ctx.close().catch(() => {});
    }
  });
  function playDetentSound(kind: "lock" | "release" | "error" | "unlock"): void {
    if (muted || !appState.soundEnabled || reducedMotion || typeof window === "undefined") return;
    try {
      const Ctx = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
      if (!Ctx) return;
      if (!audioCtx) audioCtx = new Ctx();
      if (audioCtx.state === "suspended") void audioCtx.resume().catch(() => {});
      const now = audioCtx.currentTime;
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = kind === "error" ? "sawtooth" : "triangle";
      const freq = kind === "lock" ? 920 : kind === "release" ? 420 : kind === "unlock" ? 1180 : 190;
      const dur = kind === "error" ? 0.08 : kind === "unlock" ? 0.09 : 0.022;
      osc.frequency.setValueAtTime(freq, now);
      osc.frequency.exponentialRampToValueAtTime(Math.max(80, freq * 0.45), now + dur);
      gain.gain.setValueAtTime(kind === "error" ? 0.04 : 0.024, now);
      gain.gain.exponentialRampToValueAtTime(0.0001, now + dur);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start(now);
      osc.stop(now + dur + 0.005);
    } catch { /* ignore */ }
  }

  function scheduleIn(bag: Set<ReturnType<typeof setTimeout>>, fn: () => void, ms: number): ReturnType<typeof setTimeout> {
    const id = setTimeout(() => {
      bag.delete(id);
      fn();
    }, ms);
    bag.add(id);
    return id;
  }

  function clearTimerSet(bag: Set<ReturnType<typeof setTimeout>>): void {
    for (const id of bag) clearTimeout(id);
    bag.clear();
  }

  function clearRailTimer(idx: number): void {
    const id = railTimers[idx];
    if (id !== null) {
      clearTimeout(id);
      railTimers[idx] = null;
    }
  }

  function clearAllRailTimers(): void {
    for (let i = 0; i < VISIBLE_RAILS; i++) clearRailTimer(i);
  }

  function clearErrorTimers(): void {
    clearTimerSet(errorTimers);
  }

  function clearAllTimers(): void {
    clearErrorTimers();
    clearTimerSet(cascadeTimers);
    clearTimerSet(lifecycleTimers);
    clearAllRailTimers();
  }

  function clearCooldown(): void {
    if (cooldownTimer) {
      clearInterval(cooldownTimer);
      cooldownTimer = null;
    }
  }

  function resetSettledSlots(): void {
    for (let i = 0; i < VISIBLE_RAILS; i++) {
      slotSettled[i] = false;
    }
  }

  // 长口令：保持 8 轨常驻，>8 位时激活准星停在第 8 轨并继续触发第 8 轨冲量与微码刷新
  const activeSlotIdx = $derived(Math.min(password.length, VISIBLE_RAILS - 1));
  const integrityAlert = $derived.by(() => {
    const s = vaultStore.securityStatus;
    if (!s || s.locked) return false;
    return s.cipher_integrity === false;
  });

  function applyRailTransforms(): void {
    for (let i = 0; i < VISIBLE_RAILS; i++) {
      const el = stripEls[i];
      if (el) {
        el.style.transform = `translate3d(0, ${railPhys[i].y.toFixed(1)}px, 0)`;
      }
    }
  }

  function startLoop(): void {
    if (rafId !== null || reducedMotion) return;
    lastTs = performance.now();
    const tickFrame = (now: number) => {
      const dt = Math.min(0.05, (now - lastTs) / 1000);
      lastTs = now;
      if (stage === "hud" && appState.locked && mode === "hud") {
        for (let i = 0; i < VISIBLE_RAILS; i++) {
          const p = railPhys[i];
          const settled = slotSettled[i] && !errorShake;
          if (settled && now >= p.spinUntil) {
            const snapTarget = -Math.round(-p.y / CELL_H) * CELL_H;
            p.y += (snapTarget - p.y) * Math.min(1, dt * 20);
            p.speed = p.baseSpeed;
          } else if (now < p.spinUntil) {
            p.y += p.speed * dt;
          } else {
            p.speed += (p.baseSpeed - p.speed) * Math.min(1, dt * 4.5);
            p.y += p.speed * dt;
          }
          if (p.y <= -LOOP_PX) p.y += LOOP_PX;
          if (p.y > 0) p.y -= LOOP_PX;

          const el = stripEls[i];
          if (el) {
            el.style.transform = `translate3d(0, ${p.y.toFixed(1)}px, 0)`;
          }
        }
      }
      rafId = requestAnimationFrame(tickFrame);
    };
    rafId = requestAnimationFrame(tickFrame);
  }

  function stopLoop(): void {
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  }

  /** 若处于错密冷却态且用户立即键入新字符，第一时间终止所有错密定时器并退出错误态，彻底杜绝吞首字 */
  function abortErrorState(): void {
    if (!errorShake && errorTimers.size === 0 && !errorMsg) return;
    clearErrorTimers();
    errorShake = false;
    errorMsg = null;
  }

  /** 触发单轨 150ms 狂转 + 邻轨扰动 → 阻尼急停咬合（严禁暴露密码明文） */
  function triggerRailEngagement(targetIdx: number): void {
    const idx = Math.max(0, Math.min(VISIBLE_RAILS - 1, targetIdx));
    clearRailTimer(idx);

    const now = performance.now();
    const p = railPhys[idx];
    const dir = p.baseSpeed >= 0 ? 1 : -1;

    // 超过 8 位重复命中第 8 轨时，先短暂脱扣再以高速冲量重新咬合，刷新 2 位脱敏微码
    slotSettled[idx] = false;
    p.speed = dir * 480;
    p.spinUntil = now + SPIN_LOCK_MS;

    // 邻轨机械扰动
    if (idx > 0 && !slotSettled[idx - 1]) {
      railPhys[idx - 1].speed = railPhys[idx - 1].baseSpeed * 3.4;
    }
    for (let j = idx + 1; j < VISIBLE_RAILS; j++) {
      if (!slotSettled[j]) {
        railPhys[j].speed = railPhys[j].baseSpeed * (j === idx + 1 ? 4.4 : 2.6);
      }
    }

    if (reducedMotion) {
      slotCodes[idx] = randomHexPair();
      slotSettled[idx] = true;
      slotPulseSeq[idx] += 1;
      return;
    }

    railTimers[idx] = setTimeout(() => {
      railTimers[idx] = null;
      if (errorShake || !appState.locked) return;
      if (password.length > idx || (idx === VISIBLE_RAILS - 1 && password.length >= VISIBLE_RAILS)) {
        slotCodes[idx] = randomHexPair();
        slotSettled[idx] = true;
        slotPulseSeq[idx] += 1;
        playDetentSound("lock");
      }
    }, SPIN_LOCK_MS);
  }

  /** 键盘输入同步物理咬合、超 8 位续转、批量粘贴级联与退格脱扣 */
  function handlePassInput(nextVal: string): void {
    const wasInError = errorShake || errorTimers.size > 0;
    if (wasInError) {
      abortErrorState();
      clearTimerSet(cascadeTimers);
      clearAllRailTimers();
      resetSettledSlots();
      prevLen = 0;
    } else {
      errorMsg = null;
    }

    const nextLen = nextVal.length;

    if (nextLen > prevLen) {
      const added = nextLen - prevLen;
      if (added === 1) {
        const targetIdx = Math.min(nextLen - 1, VISIBLE_RAILS - 1);
        triggerRailEngagement(targetIdx);
      } else {
        // 批量粘贴：按 24ms 级联依次咬合可视轨道
        clearTimerSet(cascadeTimers);
        const startSlot = Math.min(prevLen, VISIBLE_RAILS - 1);
        const endSlot = Math.min(nextLen - 1, VISIBLE_RAILS - 1);
        let step = 0;
        for (let slot = startSlot; slot <= endSlot; slot++) {
          const capturedSlot = slot;
          const delay = reducedMotion ? 0 : step * 24;
          step += 1;
          if (delay === 0) {
            triggerRailEngagement(capturedSlot);
          } else {
            scheduleIn(cascadeTimers, () => {
              if (!errorShake && password.length > capturedSlot) {
                triggerRailEngagement(capturedSlot);
              }
            }, delay);
          }
        }
      }
    } else if (nextLen < prevLen) {
      clearTimerSet(cascadeTimers);
      // 退格释放被删除位对应的轨道（若仍 >= 8 位，第 8 轨刷新微码提示仍在超长区间）
      if (nextLen >= VISIBLE_RAILS) {
        triggerRailEngagement(VISIBLE_RAILS - 1);
      } else {
        const fromIdx = Math.max(0, nextLen);
        for (let i = fromIdx; i < VISIBLE_RAILS; i++) {
          clearRailTimer(i);
          slotSettled[i] = false;
          railPhys[i].spinUntil = 0;
          railPhys[i].speed = railPhys[i].baseSpeed * 3.0;
        }
      }
      playDetentSound("release");
    }

    prevLen = nextLen;
  }

  /** 口令错误 → 托管定时器执行朱红震荡散脱（220ms 脱扣清空，760ms 退出错误态），随时可被新输入抢占取消 */
  function triggerErrorScatter(): void {
    clearErrorTimers();
    clearTimerSet(cascadeTimers);
    clearAllRailTimers();

    const now = performance.now();
    errorShake = true;
    playDetentSound("error");

    for (let i = 0; i < VISIBLE_RAILS; i++) {
      const dir = i % 2 === 0 ? 1 : -1;
      railPhys[i].speed = dir * (310 + (i % 3) * 75);
      railPhys[i].spinUntil = now + 420;
    }

    scheduleIn(errorTimers, () => {
      resetSettledSlots();
      password = "";
      prevLen = 0;
      showRealInput = false;
      if (inputEl) inputEl.value = "";
    }, reducedMotion ? 0 : ERROR_DETACH_MS);

    scheduleIn(errorTimers, () => {
      errorShake = false;
      tick().then(() => focusHudInput());
    }, reducedMotion ? 16 : ERROR_EXIT_MS);
  }

  function startCooldown(secs: number): void {
    clearCooldown();
    cooldownSecs = secs > 0 ? secs : 0;
    if (cooldownSecs <= 0) return;
    cooldownTimer = setInterval(() => {
      cooldownSecs -= 1;
      if (cooldownSecs <= 0) {
        cooldownSecs = 0;
        clearCooldown();
      }
    }, 1000);
  }

  function parseDetail(raw: unknown): Record<string, unknown> | null {
    try {
      if (typeof raw === "string" && raw.trim().startsWith("{")) return JSON.parse(raw);
    } catch { /* ignore */ }
    return null;
  }

  function clearAllSecrets(): void {
    password = "";
    prevLen = 0;
    showRealInput = false;
    if (inputEl) inputEl.value = "";
    recoveryPhrase = "";
    newPass = "";
    confirmNewPass = "";
    avPassphrase = "";
    avRecoveryPhrase = "";
    backupPath = "";
    confirmReplace = false;
    errorMsg = null;
    resetSettledSlots();
  }

  let biometricBusy = $state(false);
  let biometricHint = $state<string | null>(null);

  function handleHudEscape(): void {
    if (mode !== "hud") {
      clearAllSecrets();
      mode = "hud";
      tick().then(() => focusHudInput());
      return;
    }
    if (password.length > 0) {
      password = "";
      errorMsg = null;
      biometricHint = null;
      railPhys = createPhysics();
      tick().then(() => {
        applyRailTransforms();
        focusHudInput();
      });
      return;
    }
    void minimizeWindow();
    if (!hasTauriRuntime()) {
      biometricHint = zh ? "已最小化至后台（保持锁定）" : "Minimized (locked)";
    }
  }

  function handleMinimizeLauncher(): void {
    void minimizeWindow();
    if (!hasTauriRuntime()) {
      biometricHint = zh ? "已最小化至后台（保持锁定）" : "Minimized (locked)";
    }
  }

  function dismissLauncher(): void {
    if (mode !== "hud") {
      mode = "hud";
      errorMsg = null;
      tick().then(() => focusHudInput());
      return;
    }
    clearAllSecrets();
    void closeLauncherWindow();
  }

  async function unlockWithBiometric(): Promise<void> {
    if (biometricBusy || unlocking || stage !== "hud") return;
    biometricBusy = true;
    errorMsg = null;
    biometricHint = null;
    try {
      if (!hasTauriRuntime()) {
        restorePreviewSeedsIfNeeded();
        await completeUnlockSequence();
        return;
      }
      try {
        const res = await unlockWithBiometricV6();
        if (res.unlocked) {
          await completeUnlockSequence();
          return;
        }
      } catch {
        biometricHint = zh
          ? `${isMac ? "Touch ID" : "Windows Hello"} 已取消或未通过，请输入主口令解锁`
          : `${isMac ? "Touch ID" : "Windows Hello"} cancelled or failed; enter master passphrase`;
        tick().then(() => focusHudInput());
        return;
      }
      biometricHint = zh
        ? `${isMac ? "Touch ID" : "Windows Hello"} 已取消或未通过，请输入主口令解锁`
        : `${isMac ? "Touch ID" : "Windows Hello"} cancelled or failed; enter master passphrase`;
      tick().then(() => focusHudInput());
    } finally {
      biometricBusy = false;
    }
  }

  function focusHudInput(): void {
    if (appState.locked && mode === "hud" && stage === "hud" && !hudExiting) {
      inputEl?.focus();
    }
  }

  function focusDefaultHudTarget(): void {
    if (
      appState.locked &&
      mode === "hud" &&
      stage === "hud" &&
      !hudExiting &&
      hasTauriRuntime() &&
      biometricState?.status === "available_enrolled" &&
      biometricBtnEl
    ) {
      biometricBtnEl.focus();
      return;
    }
    focusHudInput();
  }

  $effect(() => {
    const isLocked = appState.locked;
    untrack(() => {
    if (isLocked) {
      document.documentElement.classList.add("av-launcher");
      reducedMotion =
        typeof window !== "undefined" &&
        typeof window.matchMedia === "function" &&
        window.matchMedia("(prefers-reduced-motion: reduce)").matches;

      clearAllTimers();
      clearAllSecrets();
      errorShake = false;
      hudExiting = false;
      mode = "hud";
      railPhys = createPhysics();
      stage = "splash";
      dialSnapped = false;
      biometricState = null;

      if (hasTauriRuntime()) {
        void getBiometricStatusV6()
          .then((s) => {
            if (appState.locked) {
              biometricState = s;
              if (stage === "hud" && s.status === "available_enrolled") {
                void tick().then(() => focusDefaultHudTarget());
              }
            }
          })
          .catch(() => {
            biometricState = null;
          });
      }

      unsubFocus?.();
      unsubFocus = subscribeWindowFocus(() => {
        focusDefaultHudTarget();
      });

      if (reducedMotion) {
        dialSnapped = true;
        stage = "hud";
        tick().then(() => {
          applyRailTransforms();
          focusDefaultHudTarget();
        });
      } else {
        scheduleIn(lifecycleTimers, () => {
          dialSnapped = true;
        }, 620);
        scheduleIn(lifecycleTimers, () => {
          stage = "hud";
          tick().then(() => {
            applyRailTransforms();
            startLoop();
            focusDefaultHudTarget();
          });
        }, 860);
      }

      failedAttempts = vaultStore.probeStatus?.failed_attempts ?? 0;
      const retry = vaultStore.probeStatus?.retry_after_secs ?? 0;
      if (retry > 0 && hasTauriRuntime()) startCooldown(retry);
      else { cooldownSecs = 0; clearCooldown(); }
    } else {
      unsubFocus?.();
      unsubFocus = null;
      stopLoop();
      clearAllTimers();
      clearCooldown();
      cooldownSecs = 0;
      errorShake = false;
      hudExiting = false;
      clearAllSecrets();
    }
    });
  });

  onDestroy(() => {
    unsubFocus?.();
    unsubFocus = null;
    stopLoop();
    clearAllTimers();
    clearCooldown();
    clearAllSecrets();
    if (audioCtx) {
      void audioCtx.close().catch(() => {});
      audioCtx = null;
    }
  });

  /** 解锁成功序列：锁芯旋开 + HUD 退场淡出完成 → 再执行单窗口原生形态变身（杜绝白闪/黑边） */
  async function completeUnlockSequence(): Promise<void> {
    stopLoop();
    clearAllTimers();
    clearCooldown();
    playDetentSound("unlock");
    stage = "unlocked";
    for (let i = 0; i < VISIBLE_RAILS; i++) slotSettled[i] = true;

    if (!reducedMotion) {
      await new Promise((r) => scheduleIn(lifecycleTimers, () => r(undefined), 180));
      hudExiting = true;
      await new Promise((r) => scheduleIn(lifecycleTimers, () => r(undefined), 220));
    } else {
      hudExiting = true;
    }

    restorePreviewSeedsIfNeeded();
    await enterMainMode();
    appState.unlockAnimSeq += 1;
    appState.locked = false;
    showToast(t("lock_unlocked_toast"));
  }

  async function unlock(): Promise<void> {
    const attempt = password;
    // 触发后端解锁前立即清空前端输入缓冲，严禁滞留明文
    password = "";
    prevLen = 0;
    showRealInput = false;
    if (inputEl) inputEl.value = "";

    if (!attempt.trim()) {
      resetSettledSlots();
      focusHudInput();
      return;
    }
    if (!hasTauriRuntime()) {
      failedAttempts = 0;
      errorMsg = null;
      showToast(zh ? "预览演示模式（非真实加密解锁）" : "Preview demo mode (no cryptographic unlock)");
      await completeUnlockSequence();
      return;
    }
    if (unlocking || cooldownSecs > 0) return;
    unlocking = true;
    errorMsg = null;
    try {
      const res = await unlockVault({ passphrase: attempt });
      if (!res.unlocked) {
        errorMsg = res.message ?? (zh ? "主口令错误" : "Wrong passphrase");
        triggerErrorScatter();
        return;
      }
      failedAttempts = 0;
      clearCooldown();
      cooldownSecs = 0;
      errorMsg = null;
      await bootstrap();
      await completeUnlockSequence();
    } catch (raw) {
      const err = raw as { code?: string; message?: string; detail?: unknown };
      if (err.code === "rate_limited") {
        const info = parseDetail(err.detail);
        const retry = Number(info?.["retry_after_secs"] ?? 0);
        failedAttempts = Number(info?.["failed_attempts"] ?? failedAttempts);
        if (retry > 0) startCooldown(retry);
        errorMsg = err.message ?? (zh ? "尝试过于频繁，请稍后重试" : "Too many attempts");
      } else if (err.code === "crypto_locked") {
        const info = parseDetail(err.detail);
        const n = Number(info?.["failed_attempts"]);
        if (Number.isFinite(n)) failedAttempts = n;
        errorMsg = err.message ?? (zh ? "主口令错误" : "Wrong passphrase");
      } else {
        errorMsg = err.message ?? (zh ? "解锁失败" : "Unlock failed");
      }
      triggerErrorScatter();
    } finally {
      unlocking = false;
    }
  }

  function switchMode(next: "hud" | "recovery" | "avbackup"): void {
    mode = mode === next ? "hud" : next;
    showRealInput = false;
    errorMsg = null;
    if (mode === "hud") {
      tick().then(() => {
        applyRailTransforms();
        focusHudInput();
      });
    }
  }

  async function unlockByRecovery(): Promise<void> {
    const phrase = recoveryPhrase.trim();
    const np = newPass;
    const cn = confirmNewPass;
    recoveryPhrase = "";
    newPass = "";
    confirmNewPass = "";
    if (!phrase) { errorMsg = zh ? "请输入 24 词恢复短语" : "Enter 24-word recovery phrase"; return; }
    if ((np || cn) && (np.length < 12 || np !== cn)) {
      errorMsg = zh ? "新口令需至少 12 位且两次一致" : "New passphrase must be 12+ chars and match";
      return;
    }
    if (!hasTauriRuntime()) {
      errorMsg = zh ? "预览模式：未连接本地金库" : "Preview mode: local vault offline";
      showToast(errorMsg);
      return;
    }
    if (recovering) return;
    recovering = true;
    errorMsg = null;
    try {
      const req: { recovery_phrase: string; new_passphrase?: string } =
        np ? { recovery_phrase: phrase, new_passphrase: np } : { recovery_phrase: phrase };
      const startEpoch = vaultStore.sessionEpoch;
      const res = await unlockWithRecovery(req);
      if (!res.unlocked) { errorMsg = res.message ?? (zh ? "恢复失败" : "Recovery failed"); return; }
      failedAttempts = 0;
      clearCooldown();
      cooldownSecs = 0;
      await bootstrap();
      if (vaultStore.sessionEpoch !== startEpoch || vaultStore.error !== null || !vaultStore.initialized) {
        appState.locked = true;
        errorMsg = vaultStore.error?.message ?? (zh ? "会话加载失败" : "Session load failed");
        return;
      }
      await getEnvelopeInfo().catch(() => null);
      await completeUnlockSequence();
    } catch (raw) {
      const err = raw as { message?: string };
      errorMsg = err.message ?? (zh ? "恢复失败" : "Recovery failed");
    } finally {
      recovering = false;
    }
  }

  async function pickBackupFile(): Promise<void> {
    if (!hasTauriRuntime()) {
      errorMsg = zh ? "预览模式 · 需桌面端选择备份" : "Preview mode · desktop required";
      return;
    }
    try {
      const res = await pickFile({ title: t("native_pick_backup"), filters: [{ name: "Anchor Vault Backup", extensions: ["avbackup"] }] });
      if (res.cancelled || !res.path) return;
      backupPath = res.path;
      errorMsg = null;
    } catch { /* ignore */ }
  }

  async function restoreFromBackup(): Promise<void> {
    const path = backupPath.trim();
    const credPass = avPassphrase;
    const credRec = avRecoveryPhrase.trim();
    avPassphrase = "";
    avRecoveryPhrase = "";
    if (!path) { errorMsg = zh ? "请选择 .avbackup 备份文件" : "Pick .avbackup file"; return; }
    if (!confirmReplace) { errorMsg = zh ? "请先勾选确认覆盖本地金库" : "Confirm overwrite first"; return; }
    if (credMode === "passphrase" && !credPass) { errorMsg = zh ? "请输入主口令" : "Enter master passphrase"; return; }
    if (credMode === "recovery_phrase" && !credRec) { errorMsg = zh ? "请输入 24 词恢复短语" : "Enter 24-word recovery phrase"; return; }
    if (!hasTauriRuntime()) {
      errorMsg = zh ? "预览模式：未连接本地金库" : "Preview mode: local vault offline";
      showToast(errorMsg);
      return;
    }
    if (restoring) return;
    restoring = true;
    errorMsg = null;
    try {
      const res = await restoreAvBackup({
        backup_path: path,
        passphrase: credMode === "passphrase" ? credPass : undefined,
        recovery_phrase: credMode === "recovery_phrase" ? credRec : undefined,
        confirm_replace: true,
      });
      const probe = await probeEnvelope().catch(() => null);
      if (probe && !probe.locked) {
        await bootstrap();
        await getEnvelopeInfo().catch(() => null);
        await completeUnlockSequence();
      } else {
        mode = "hud";
        showToast(zh ? `已恢复 ${res.restored_blob_count} 条记录 · 请输入主口令解锁` : `Restored ${res.restored_blob_count} records · enter passphrase`);
        failedAttempts = 0;
        tick().then(() => focusHudInput());
      }
    } catch (raw) {
      const err = raw as { message?: string };
      errorMsg = err.message ?? (zh ? "恢复失败" : "Restore failed");
    } finally {
      restoring = false;
    }
  }
</script>

{#if appState.locked}
  <!-- svelte-ignore a11y_click_events_have_key_events a11y_no_noninteractive_element_interactions -->
  <div
    class="hud-root"
    class:exiting={hudExiting}
    data-tauri-drag-region
    role="dialog"
    aria-modal="true"
    tabindex="-1"
    aria-label={t("lock_title")}
    onclick={focusHudInput}
  >
    <div class="hud-canvas" data-tauri-drag-region>
      <!-- 右上角独立最小化与关闭角标（不参与拖拽） -->
      {#if stage === "hud"}
        <button
          type="button"
          class="hud-min"
          data-lock-minimize="true"
          onclick={(e) => { e.stopPropagation(); handleMinimizeLauncher(); }}
          title={zh ? "最小化" : "Minimize"}
          aria-label={zh ? "最小化" : "Minimize"}
        >
          <VaultIcon name="minimize" size={13} />
        </button>
        <button
          type="button"
          class="hud-close"
          data-lock-close="true"
          onclick={(e) => { e.stopPropagation(); dismissLauncher(); }}
          title={mode === "hud" ? (zh ? "退出" : "Quit") : (zh ? "返回" : "Back")}
          aria-label={mode === "hud" ? (zh ? "退出" : "Quit") : (zh ? "返回" : "Back")}
        >
          <VaultIcon name="close" size={13} />
        </button>
      {/if}

      <!-- 镂空双层机械刻度锁芯（含静态暗色底描边，浅色壁纸清晰可读） -->
      <div
        class="dial-host"
        class:compact={stage !== "splash"}
        class:snapped={dialSnapped}
        class:opened={stage === "unlocked"}
        aria-hidden="true"
      >
        <svg class="dial-svg" width={stage === "splash" ? 104 : 40} height={stage === "splash" ? 104 : 40} viewBox="0 0 104 104" fill="none">
          <g class="dial-outer">
            <circle cx="52" cy="52" r="45" stroke="rgba(10, 9, 8, 0.58)" stroke-width="3.2" stroke-dasharray="22 8 6 8" />
            <circle cx="52" cy="52" r="45" stroke="var(--gold)" stroke-width="1.35" stroke-dasharray="22 8 6 8" stroke-opacity="0.92" />
            {#each Array(12) as _, idx (idx)}
              <line
                x1="52" y1="6" x2="52" y2={idx % 3 === 0 ? "13" : "10"}
                stroke="rgba(10, 9, 8, 0.58)"
                stroke-width={idx % 3 === 0 ? "3.2" : "2.4"}
                transform={`rotate(${idx * 30} 52 52)`}
              />
              <line
                x1="52" y1="6" x2="52" y2={idx % 3 === 0 ? "13" : "10"}
                stroke="var(--gold)"
                stroke-width={idx % 3 === 0 ? "1.6" : "1.1"}
                transform={`rotate(${idx * 30} 52 52)`}
              />
            {/each}
          </g>
          <g class="dial-inner">
            <path d="M 59 23 A 30 30 0 1 1 45 23" stroke="rgba(10, 9, 8, 0.58)" stroke-width="3.4" stroke-linecap="round" />
            <path d="M 59 23 A 30 30 0 1 1 45 23" stroke="var(--gold)" stroke-width="1.6" stroke-linecap="round" />
            <circle cx="52" cy="52" r="19" stroke="rgba(10, 9, 8, 0.45)" stroke-width="2.2" stroke-dasharray="4 6" />
            <circle cx="52" cy="52" r="19" stroke="var(--t-1)" stroke-width="1" stroke-opacity="0.58" stroke-dasharray="4 6" />
          </g>
          <path d="M52 16 L52 24" stroke="rgba(10, 9, 8, 0.62)" stroke-width="3.4" stroke-linecap="round" />
          <path d="M52 16 L52 24" stroke="var(--gold)" stroke-width="1.8" stroke-linecap="round" />
          <circle cx="52" cy="52" r="4.2" fill="rgba(10, 9, 8, 0.55)" />
          <circle cx="52" cy="52" r="3.1" fill="var(--gold)" />
        </svg>

        {#if stage === "splash" && integrityAlert}
          <button
            type="button"
            class="hud-alert-btn"
            onclick={(e) => { e.stopPropagation(); stage = "hud"; mode = "avbackup"; }}
          >
            {zh ? "完整性异常 · 恢复最近快照" : "Integrity alert · restore backup"}
          </button>
        {/if}
      </div>

      <!-- 阶段 2：主锁滚轮阵 或 居中微面板（严禁超出 680×420 边界） -->
      {#if stage !== "splash"}
        {#if mode === "hud"}
          <div
            class="tumbler-zone"
            class:err={errorShake}
            class:unlocking={stage === "unlocked"}
            in:fade={{ duration: 200 }}
          >
            <input
              bind:this={inputEl}
              class="ghost-input"
              type="password"
              bind:value={password}
              autocomplete="current-password"
              aria-label={t("lock_placeholder")}
              oninput={(e) => handlePassInput(e.currentTarget.value)}
              onkeydown={(e) => {
                if (e.key === "Enter") { if (isImeComposing(e)) return; e.preventDefault(); void unlock(); }
                else if (e.key === "Escape") { e.preventDefault(); handleHudEscape(); }
              }}
            />

            <!-- 中央横向卡扣准星轴线（├ …… ┤） -->
            <div class="reticle-axis" aria-hidden="true">
              <span class="caliper-cap left"></span>
              <span class="axis-line"></span>
              <span class="caliper-cap right"></span>
            </div>

            <!-- 8 轨常驻透明机械滚轮阵 -->
            <div class="rails-grid">
              {#each RAIL_STRIPS as strip, idx (idx)}
                {@const isSettled = (slotSettled[idx] && !errorShake) || stage === "unlocked"}
                {@const isActive = idx === activeSlotIdx && stage === "hud" && !errorShake}
                <div class="rail" class:locked={isSettled} class:active={isActive}>
                  <!-- 滚轮视口：锁定态淡隐至 opacity: 0，彻底消除叠影 -->
                  <div class="tumbler-viewport" class:hidden={isSettled} aria-hidden="true">
                    <div class="rail-strip f-mono" bind:this={stripEls[idx]}>
                      {#each strip as ch, ci (ci)}
                        <span class="rail-glyph">{ch}</span>
                      {/each}
                    </div>
                  </div>

                  <!-- 锁定态亮金菱形 + 2 位脱敏微码（零密码明文） -->
                  {#if isSettled}
                    {#key slotPulseSeq[idx]}
                      <div class="locked-core" aria-hidden="true">
                        <span class="lock-diamond">◆</span>
                        <span class="lock-code f-mono">{slotCodes[idx]}</span>
                      </div>
                    {/key}
                  {/if}

                  <!-- 激活槽位镂空四角准星括号（⌜ ⌝ ⌞ ⌟） -->
                  {#if isActive}
                    <span class="corner tl" aria-hidden="true"></span>
                    <span class="corner tr" aria-hidden="true"></span>
                    <span class="corner bl" aria-hidden="true"></span>
                    <span class="corner br" aria-hidden="true"></span>
                  {/if}
                  {#if isSettled}
                    <span class="tick-top" aria-hidden="true"></span>
                    <span class="tick-bot" aria-hidden="true"></span>
                  {/if}
                </div>
              {/each}
            </div>

            {#if password.length > VISIBLE_RAILS}
              <span class="len-badge f-mono" title={zh ? `已输入 ${password.length} 位` : `${password.length} chars`}>
                +{password.length - VISIBLE_RAILS}
              </span>
            {/if}
          </div>

          <!-- R6.6 紧凑生物识别秒开入口 -->
          {#if stage === "hud" && showBiometricBtn}
            <div class="hud-bio-wrap" role="presentation" onclick={(e) => e.stopPropagation()}>
              <button
                bind:this={biometricBtnEl}
                type="button"
                class="hud-bio-btn"
                data-lock-biometric="true"
                disabled={biometricBusy || unlocking}
                onclick={() => void unlockWithBiometric()}
              >
                <VaultIcon name="shield" size={12} />
                <span>{isMac ? "Touch ID" : "Windows Hello"}</span>
                {#if !hasTauriRuntime()}
                  <span class="hud-bio-sim f-mono">{zh ? "本地模拟" : "Sim"}</span>
                {/if}
              </button>
            </div>
          {/if}

          <!-- 中轴下方极简状态行（tabular-nums 精确计数） -->
          <div class="hud-subbar">
            {#if errorMsg}
              <span class="hud-err f-mono" role="alert">{errorMsg}</span>
            {:else if biometricHint}
              <span class="hud-warn f-mono" data-lock-hint="true">{biometricHint}</span>
            {:else if cooldownSecs > 0}
              <span class="hud-warn f-mono">{zh ? `限流冷却 ${cooldownSecs}s` : `COOLDOWN ${cooldownSecs}s`}</span>
            {:else if showRealInput && password.length > 0}
              <span class="hud-plain f-mono">{password}</span>
            {:else if failedAttempts > 0}
              <span class="hud-warn f-mono">{zh ? `已失败 ${failedAttempts} 次` : `FAILED ${failedAttempts}X`}</span>
            {:else}
              <span class="hud-hint f-mono">
                {password.length === 0
                  ? (zh ? "键入主口令 · Enter 解锁" : "TYPE PASSPHRASE · ENTER")
                  : (zh ? `${password.length} 位已咬合 · Enter 解锁` : `${password.length} DETENTS LOCKED · ENTER`)}
              </span>
            {/if}
          </div>
        {:else if mode === "recovery"}
          <div class="micro-panel" role="presentation" onclick={(e) => e.stopPropagation()} in:fade={{ duration: 160 }}>
            <div class="mp-head">
              <span>{zh ? "24 词恢复短语" : "24-Word Recovery"}</span>
              <button type="button" class="mp-x" onclick={() => switchMode("hud")} aria-label={zh ? "关闭" : "Close"}>
                <VaultIcon name="close" size={12} />
              </button>
            </div>
            <textarea
              class="mp-area f-mono"
              bind:value={recoveryPhrase}
              rows={2}
              placeholder={zh ? "空格分隔 24 个恢复词" : "24 space-separated words"}
            ></textarea>
            <div class="mp-grid">
              <input class="mp-in f-mono" type="password" bind:value={newPass} placeholder={zh ? "新口令（选填 12+ 位）" : "New passphrase (optional)"} />
              <input
                class="mp-in f-mono"
                type="password"
                bind:value={confirmNewPass}
                placeholder={zh ? "确认新口令" : "Confirm new passphrase"}
                onkeydown={(e) => { if (e.key === "Enter" && !isImeComposing(e)) void unlockByRecovery(); }}
              />
            </div>
            {#if errorMsg}
              <div class="mp-err f-mono" role="alert">{errorMsg}</div>
            {/if}
            <div class="mp-foot">
              <button type="button" class="mp-btn" onclick={() => switchMode("hud")}>{zh ? "取消" : "Cancel"}</button>
              <button type="button" class="mp-btn mp-btn-gold" disabled={recovering} onclick={() => void unlockByRecovery()}>
                {recovering ? (zh ? "恢复中…" : "Recovering…") : (zh ? "验证并解锁" : "Unlock")}
              </button>
            </div>
          </div>
        {:else if mode === "avbackup"}
          <div class="micro-panel" role="presentation" onclick={(e) => e.stopPropagation()} in:fade={{ duration: 160 }}>
            <div class="mp-head">
              <span>{zh ? "从 .avbackup 恢复" : "Restore .avbackup"}</span>
              <button type="button" class="mp-x" onclick={() => switchMode("hud")} aria-label={zh ? "关闭" : "Close"}>
                <VaultIcon name="close" size={12} />
              </button>
            </div>
            <div class="mp-row">
              <input class="mp-in f-mono" type="text" bind:value={backupPath} placeholder={zh ? "选择本地 .avbackup 备份文件路径" : "Select local .avbackup file path"} />
              <button type="button" class="mp-btn" onclick={() => void pickBackupFile()}>{zh ? "选文件" : "Browse"}</button>
            </div>
            <div class="mp-tabs">
              <button type="button" class="mp-tab" class:on={credMode === "passphrase"} onclick={() => { credMode = "passphrase"; }}>
                {zh ? "主口令" : "Passphrase"}
              </button>
              <button type="button" class="mp-tab" class:on={credMode === "recovery_phrase"} onclick={() => { credMode = "recovery_phrase"; }}>
                {zh ? "24 词恢复" : "24-Word Phrase"}
              </button>
            </div>
            {#if credMode === "passphrase"}
              <input class="mp-in f-mono" type="password" bind:value={avPassphrase} placeholder={t("lock_placeholder")} />
            {:else}
              <textarea class="mp-area f-mono" bind:value={avRecoveryPhrase} rows={2} placeholder={zh ? "空格分隔 24 个恢复词" : "24 space-separated words"}></textarea>
            {/if}
            <label class="mp-chk">
              <input type="checkbox" bind:checked={confirmReplace} />
              <span>{zh ? "确认覆盖当前本地金库" : "Confirm overwrite local vault"}</span>
            </label>
            {#if errorMsg}
              <div class="mp-err f-mono" role="alert">{errorMsg}</div>
            {/if}
            <div class="mp-foot">
              <button type="button" class="mp-btn" onclick={() => switchMode("hud")}>{zh ? "取消" : "Cancel"}</button>
              <button type="button" class="mp-btn mp-btn-gold" disabled={restoring || !confirmReplace} onclick={() => void restoreFromBackup()}>
                {restoring ? (zh ? "恢复中…" : "Restoring…") : (zh ? "确认恢复" : "Restore")}
              </button>
            </div>
          </div>
        {/if}

        <!-- 右下角 4 枚紧凑线性 SVG 角标（显露 / 24 词恢复 / 备份恢复 / 静音） -->
        <div class="hud-corners" role="presentation" onclick={(e) => e.stopPropagation()}>
          <button
            type="button"
            class="corner-ico"
            class:on={showRealInput}
            onclick={() => { showRealInput = !showRealInput; focusHudInput(); }}
            title={showRealInput ? (zh ? "隐藏输入" : "Hide input") : (zh ? "显露输入" : "Reveal input")}
            aria-label={showRealInput ? (zh ? "隐藏输入" : "Hide input") : (zh ? "显露输入" : "Reveal input")}
          >
            <VaultIcon name={showRealInput ? "eye_off" : "eye"} size={13} />
          </button>
          <button
            type="button"
            class="corner-ico"
            class:on={mode === "recovery"}
            onclick={() => switchMode("recovery")}
            title={zh ? "24 词恢复" : "24-word recovery"}
            aria-label={zh ? "24 词恢复" : "24-word recovery"}
          >
            <VaultIcon name="key" size={13} />
          </button>
          <button
            type="button"
            class="corner-ico"
            class:on={mode === "avbackup"}
            onclick={() => switchMode("avbackup")}
            title={zh ? "备份恢复" : "Restore backup"}
            aria-label={zh ? "备份恢复" : "Restore backup"}
          >
            <VaultIcon name="history" size={13} />
          </button>
          <button
            type="button"
            class="corner-ico"
            class:on={muted}
            onclick={() => { setSoundPreference(!appState.soundEnabled); focusHudInput(); }}
            title={muted ? (zh ? "开启机械音效" : "Unmute audio") : (zh ? "静音" : "Mute audio")}
            aria-label={muted ? (zh ? "开启机械音效" : "Unmute audio") : (zh ? "静音" : "Mute audio")}
          >
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M11 5 6 9H3v6h3l5 4V5Z" />
              {#if muted}
                <path d="M16 9l5 6M21 9l-5 6" />
              {:else}
                <path d="M15.5 8.5a5 5 0 0 1 0 7M18.5 6a8.5 8.5 0 0 1 0 12" />
              {/if}
            </svg>
          </button>
        </div>
      {/if}
    </div>
  </div>
{/if}

<style>
  :global(html.av-launcher),
  :global(html.av-launcher body) {
    background: transparent !important;
  }

  .hud-root {
    position: fixed;
    inset: 0;
    z-index: 240;
    display: flex;
    align-items: center;
    justify-content: center;
    background: transparent;
    user-select: none;
    opacity: 1;
    transition: opacity 220ms ease;
  }
  .hud-root.exiting {
    opacity: 0;
    pointer-events: none;
  }

  .hud-canvas {
    position: relative;
    width: min(660px, 98vw);
    height: min(404px, 98vh);
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    background: transparent;
    padding: 12px 20px;
  }

  .hud-min {
    position: absolute;
    top: 8px;
    right: 42px;
    width: 26px;
    height: 26px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid rgba(202, 168, 98, 0.42);
    border-radius: 7px;
    background: rgba(14, 13, 11, 0.36);
    color: var(--t-2);
    cursor: pointer;
    z-index: 10;
    transition: opacity 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  .hud-min:hover {
    color: var(--gold);
    border-color: var(--gold);
  }
  .hud-bio-wrap {
    margin-top: 6px;
    display: flex;
    justify-content: center;
    z-index: 10;
  }
  .hud-bio-btn {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 26px;
    padding: 0 11px;
    border-radius: 999px;
    border: 1px solid rgba(202, 168, 98, 0.48);
    background: rgba(14, 13, 11, 0.72);
    color: #e6dcc6;
    font-size: 11.5px;
    cursor: pointer;
    transition: border-color 140ms ease, color 140ms ease;
  }
  .hud-bio-btn:hover {
    border-color: var(--gold);
    color: var(--gold);
  }
  .hud-bio-sim {
    font-size: 9.5px;
    padding: 0 4px;
    border-radius: 3px;
    border: 1px solid rgba(202, 168, 98, 0.36);
    color: var(--gold);
  }

  .hud-close {
    position: absolute;
    top: 8px;
    right: 10px;
    width: 26px;
    height: 26px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid rgba(202, 168, 98, 0.42);
    border-radius: 7px;
    background: rgba(14, 13, 11, 0.36);
    color: var(--t-2);
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    box-shadow: 0 0 0 1px rgba(10, 9, 8, 0.42);
    transition: opacity 140ms ease, color 140ms ease, border-color 140ms ease;
  }
  .hud-close:hover {
    color: var(--gold);
    border-color: var(--gold);
  }

  /* 镂空双层机械锁芯 */
  .dial-host {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 10px;
    pointer-events: none;
    transition: transform 260ms var(--ease-vault);
  }
  .dial-host.compact {
    margin-bottom: 8px;
  }
  .dial-outer {
    transform-origin: 52px 52px;
    animation: hud-cw 3.6s linear infinite;
  }
  .dial-inner {
    transform-origin: 52px 52px;
    animation: hud-ccw 2.8s linear infinite;
  }
  .dial-host.snapped .dial-outer,
  .dial-host.snapped .dial-inner {
    animation: none;
    transform: rotate(0deg);
    transition: transform 220ms var(--ease-vault);
  }
  .dial-host.opened .dial-inner {
    transform: rotate(45deg);
    transition: transform 180ms var(--ease-vault);
  }
  @keyframes hud-cw  { from { transform: rotate(0deg); } to { transform: rotate(360deg); } }
  @keyframes hud-ccw { from { transform: rotate(360deg); } to { transform: rotate(0deg); } }

  .hud-alert-btn {
    pointer-events: auto;
    border: 1px solid var(--err);
    border-radius: 7px;
    background: rgba(16, 15, 13, 0.88);
    color: var(--err);
    padding: 5px 12px;
    font-size: 12px;
    cursor: pointer;
    white-space: nowrap;
  }

  /* 8 轨透明机械滚轮阵（零实心黑框） */
  .tumbler-zone {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 0 26px;
    height: 168px;
    background: transparent;
  }
  .tumbler-zone.err {
    animation: hud-shake 320ms ease both;
  }
  @keyframes hud-shake {
    0%, 100% { transform: translate3d(0, 0, 0); }
    20%      { transform: translate3d(-8px, 0, 0); }
    45%      { transform: translate3d(7px, 0, 0); }
    70%      { transform: translate3d(-4px, 0, 0); }
  }

  .ghost-input {
    position: absolute;
    inset: 0;
    width: 100%;
    height: 100%;
    opacity: 0;
    z-index: 6;
    cursor: text;
    border: none;
    background: transparent;
  }

  /* 中央横向卡扣准星轴线（静态微描边兜底浅色壁纸可读性） */
  .reticle-axis {
    position: absolute;
    left: 0;
    right: 0;
    top: 50%;
    transform: translate3d(0, -50%, 0);
    display: flex;
    align-items: center;
    pointer-events: none;
    z-index: 2;
  }
  .axis-line {
    flex: 1;
    height: 1px;
    background: rgba(202, 168, 98, 0.56);
    box-shadow: 0 0 0 1px rgba(10, 9, 8, 0.42);
    transition: opacity 160ms ease;
  }
  .tumbler-zone.err .axis-line {
    background: var(--err);
  }
  .tumbler-zone.unlocking .axis-line {
    background: var(--gold);
  }

  .caliper-cap {
    width: 8px;
    height: 16px;
    flex-shrink: 0;
    border-top: 1.5px solid var(--gold);
    border-bottom: 1.5px solid var(--gold);
    box-shadow: 0 0 0 1px rgba(10, 9, 8, 0.45);
  }
  .caliper-cap.left  { border-left: 1.5px solid var(--gold); }
  .caliper-cap.right { border-right: 1.5px solid var(--gold); }
  .tumbler-zone.err .caliper-cap { border-color: var(--err); }

  .rails-grid {
    display: flex;
    align-items: center;
    gap: 10px;
    position: relative;
    z-index: 3;
    pointer-events: none;
  }

  .rail {
    position: relative;
    flex-shrink: 0;
    width: 40px;
    height: 164px;
    display: flex;
    align-items: center;
    justify-content: center;
    background: transparent;
  }

  /* 滚轮视口：静态上下淡出遮罩，进入锁定态后 opacity 淡隐至 0 彻底去残影 */
  .tumbler-viewport {
    position: absolute;
    inset: 0;
    overflow: hidden;
    display: flex;
    align-items: center;
    justify-content: center;
    opacity: 1;
    transition: opacity 130ms ease;
    -webkit-mask-image: linear-gradient(to bottom, transparent, black 28%, black 72%, transparent);
    mask-image: linear-gradient(to bottom, transparent, black 28%, black 72%, transparent);
  }
  .tumbler-viewport.hidden {
    opacity: 0;
  }

  .rail-strip {
    display: flex;
    flex-direction: column;
    align-items: center;
    will-change: transform;
    opacity: 0.34;
    color: var(--gold);
    transition: opacity 150ms ease;
  }
  .rail.active .rail-strip {
    opacity: 0.68;
  }
  .tumbler-zone.err .rail-strip {
    color: var(--err);
    opacity: 0.78;
  }

  .rail-glyph {
    height: 26px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    line-height: 1.35;
    font-size: 16px;
    font-weight: 500;
    letter-spacing: 0.04em;
    text-shadow: 0 1px 2px rgba(10, 9, 8, 0.75), 0 0 1px rgba(10, 9, 8, 0.85);
  }

  /* 锁定态亮金菱形 + 2 位脱敏微码 */
  .locked-core {
    position: relative;
    z-index: 4;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: 2px;
    color: var(--gold);
    animation: hud-snap 140ms var(--ease-vault) both;
  }
  @keyframes hud-snap {
    from { transform: translate3d(0, 0, 0) scale(1.22); opacity: 0.35; }
    to   { transform: translate3d(0, 0, 0) scale(1); opacity: 1; }
  }
  .lock-diamond {
    font-size: 17px;
    line-height: 1;
    color: var(--gold);
    text-shadow: 0 1px 3px rgba(10, 9, 8, 0.88), 0 0 1px rgba(10, 9, 8, 0.92);
  }
  .lock-code {
    font-size: 9.5px;
    line-height: 1.1;
    letter-spacing: 0.06em;
    color: #efe7d4;
    font-variant-numeric: tabular-nums;
    text-shadow: 0 1px 2px rgba(10, 9, 8, 0.92), 0 0 1px rgba(10, 9, 8, 0.95);
  }

  /* 激活槽位镂空四角准星括号（⌜ ⌝ ⌞ ⌟） */
  .corner {
    position: absolute;
    width: 7px;
    height: 7px;
    pointer-events: none;
    z-index: 5;
  }
  .corner.tl { top: 58px; left: 1px;  border-top: 1.5px solid var(--gold); border-left: 1.5px solid var(--gold); box-shadow: -1px -1px 0 rgba(10, 9, 8, 0.55); }
  .corner.tr { top: 58px; right: 1px; border-top: 1.5px solid var(--gold); border-right: 1.5px solid var(--gold); box-shadow: 1px -1px 0 rgba(10, 9, 8, 0.55); }
  .corner.bl { bottom: 58px; left: 1px;  border-bottom: 1.5px solid var(--gold); border-left: 1.5px solid var(--gold); box-shadow: -1px 1px 0 rgba(10, 9, 8, 0.55); }
  .corner.br { bottom: 58px; right: 1px; border-bottom: 1.5px solid var(--gold); border-right: 1.5px solid var(--gold); box-shadow: 1px 1px 0 rgba(10, 9, 8, 0.55); }

  /* 锁定槽位上下卡齿 */
  .tick-top, .tick-bot {
    position: absolute;
    left: 50%;
    width: 12px;
    height: 2px;
    transform: translate3d(-50%, 0, 0);
    background: var(--gold);
    box-shadow: 0 0 0 1px rgba(10, 9, 8, 0.52);
    z-index: 5;
  }
  .tick-top { top: 61px; }
  .tick-bot { bottom: 61px; }

  .len-badge {
    position: absolute;
    right: 2px;
    bottom: 52px;
    font-size: 10px;
    font-variant-numeric: tabular-nums;
    color: var(--gold);
    background: rgba(14, 13, 11, 0.55);
    border: 1px solid rgba(202, 168, 98, 0.52);
    padding: 0 4px;
    border-radius: 7px;
    text-shadow: 0 1px 2px rgba(10, 9, 8, 0.9);
    white-space: nowrap;
  }

  /* 极简状态提示行 */
  .hud-subbar {
    height: 24px;
    margin-top: 4px;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 11.5px;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
    pointer-events: none;
  }
  .hud-hint {
    color: #e6dcc6;
    letter-spacing: 0.06em;
    font-variant-numeric: tabular-nums;
    text-shadow: 0 1px 3px rgba(10, 9, 8, 0.9), 0 0 2px rgba(10, 9, 8, 0.85);
  }
  .hud-err {
    color: #ff6b6b;
    font-weight: 500;
    text-shadow: 0 1px 3px rgba(10, 9, 8, 0.92), 0 0 2px rgba(10, 9, 8, 0.9);
  }
  .hud-warn {
    color: #f0b857;
    font-variant-numeric: tabular-nums;
    text-shadow: 0 1px 3px rgba(10, 9, 8, 0.92), 0 0 2px rgba(10, 9, 8, 0.9);
  }
  .hud-plain {
    color: var(--t-1);
    padding: 1px 8px;
    border: 1px solid rgba(202, 168, 98, 0.55);
    background: rgba(14, 13, 11, 0.82);
    border-radius: 7px;
    max-width: 440px;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  /* 右下角 4 枚紧凑线性 SVG 角标 */
  .hud-corners {
    position: absolute;
    right: 10px;
    bottom: 8px;
    display: inline-flex;
    align-items: center;
    gap: 6px;
    z-index: 10;
  }
  .corner-ico {
    width: 26px;
    height: 26px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid rgba(202, 168, 98, 0.42);
    border-radius: 7px;
    background: rgba(14, 13, 11, 0.48);
    color: #d6cdb8;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
    box-shadow: 0 0 0 1px rgba(10, 9, 8, 0.45);
    transition: color 140ms ease, border-color 140ms ease, opacity 140ms ease;
  }
  .corner-ico:hover,
  .corner-ico.on {
    color: var(--gold);
    border-color: var(--gold);
  }

  /* 恢复 / 备份半透微面板（严控在 680×420 透明窗安全边界内） */
  .micro-panel {
    width: min(460px, 92vw);
    max-height: 276px;
    overflow-y: auto;
    margin-top: 2px;
    z-index: 12;
    padding: 11px 13px;
    border: 1px solid rgba(202, 168, 98, 0.55);
    border-radius: 7px;
    background: rgba(14, 13, 11, 0.92);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .mp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
  }
  .mp-x {
    border: none;
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 22px;
    height: 22px;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .mp-x:hover { color: var(--gold); }
  .mp-area {
    width: 100%;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    padding: 5px 8px;
    font-size: 11.5px;
    line-height: 1.4;
    resize: none;
  }
  .mp-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
  }
  .mp-row {
    display: flex;
    gap: 6px;
    align-items: center;
  }
  .mp-tabs {
    display: flex;
    gap: 6px;
  }
  .mp-tab {
    height: 24px;
    padding: 0 9px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: transparent;
    color: var(--t-3);
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
  }
  .mp-tab.on {
    color: var(--gold);
    border-color: var(--gold);
  }
  .mp-in {
    flex: 1;
    min-width: 0;
    height: 28px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-in);
    color: var(--t-1);
    padding: 0 8px;
    font-size: 11.5px;
  }
  .mp-chk {
    display: flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    color: var(--t-2);
    cursor: pointer;
    white-space: nowrap;
  }
  .mp-err {
    font-size: 11px;
    color: var(--err);
  }
  .mp-foot {
    display: flex;
    justify-content: flex-end;
    gap: 6px;
  }
  .mp-btn {
    height: 26px;
    padding: 0 11px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: transparent;
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .mp-btn:hover:not(:disabled) {
    color: var(--t-1);
    border-color: var(--gold);
  }
  .mp-btn-gold {
    border-color: var(--gold);
    background: rgba(202, 168, 98, 0.14);
    color: var(--gold);
  }
  .mp-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  @media (prefers-reduced-motion: reduce) {
    .hud-root,
    .dial-host,
    .dial-outer,
    .dial-inner,
    .tumbler-viewport,
    .rail-strip {
      transition: none !important;
    }
    .dial-outer,
    .dial-inner,
    .tumbler-zone.err,
    .locked-core {
      animation: none !important;
    }
  }
</style>
