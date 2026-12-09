<!-- Anchor Vault v0.7 · R5.4 通用物理 3D 翻转卡牌底盘（Lift-Flip-Settle）
     硬约束：
     1. 严禁 Hover-to-Flip：仅显式点击卡面（或获焦按 Space/Enter）触发翻面；
     2. 纯合成层 3D 曲线（380ms cubic-bezier(0.22, 1, 0.36, 1)），无 transition: all / background-position / box-shadow 动画；
     3. 高 DPI 防发虚与点击隔离：背面不可见时 pointer-events: none + aria-hidden + inert；
     4. 安全时钟：翻至背面 5000ms 自动回翻（1.5px scaleX 消耗条），失焦/切后台/隐私遮蔽/切卡/卸载瞬间回正，全屏单实例翻面仲裁；
     5. 双主题差异化材质：深色哑光拉丝金属（≤±4° rAF 倾角 + 掠光），日间活字厚卡（≤±1.5° + 静态硬墨阴影位移）。
-->
<script module lang="ts">
  // 全局单实例翻面仲裁器：同屏任意时刻最多仅 1 张卡处于背面态
  let activeFlippedCardId: string | null = null;
  const resetListeners = new Map<string, () => void>();

  export function claimFlippedCard(cardId: string, onReset: () => void): void {
    if (activeFlippedCardId && activeFlippedCardId !== cardId) {
      const prevReset = resetListeners.get(activeFlippedCardId);
      prevReset?.();
    }
    activeFlippedCardId = cardId;
    resetListeners.set(cardId, onReset);
  }

  export function releaseFlippedCard(cardId: string): void {
    if (activeFlippedCardId === cardId) {
      activeFlippedCardId = null;
    }
    resetListeners.delete(cardId);
  }
</script>

<script lang="ts">
  import type { Snippet } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import { createTimerBag, prefersReducedMotion } from "../../motion/detent";
  import VaultIcon from "../VaultIcon.svelte";

  export type CardMaterial = "obsidian" | "titanium" | "champagne" | "sapphire" | "garnet" | "jade";
  export type PhysicalCardState = "normal" | "expired" | "frozen" | "conflict" | "expiring";

  let {
    cardId,
    flipped = $bindable(false),
    disabled = false,
    material = "obsidian",
    physicalState = "normal",
    expiringDays = null,
    ariaLabel,
    autoFlipMs = 5000,
    clickToFlip = true,
    aspectRatio = "",
    minHeight = "",
    onFlipChange,
    onDrawClick,
    front,
    back,
  }: {
    cardId: string;
    flipped?: boolean;
    disabled?: boolean;
    material?: CardMaterial;
    physicalState?: PhysicalCardState;
    expiringDays?: number | null;
    ariaLabel: string;
    autoFlipMs?: number;
    clickToFlip?: boolean;
    aspectRatio?: string;
    minHeight?: string;
    onFlipChange?: (next: boolean) => void;
    onDrawClick?: () => void;
    front: Snippet;
    back: Snippet<[{ extendGrace: () => void; closeCard: () => void }]>;
  } = $props();

  const timers = createTimerBag();
  let stageEl: HTMLDivElement | null = $state(null);
  let tiltEl: HTMLDivElement | null = $state(null);
  let sheenEl: HTMLDivElement | null = $state(null);

  let graceSeq = $state(0);
  let autoFlipTimer: ReturnType<typeof setTimeout> | null = null;
  let tiltRaf: number | null = null;
  let pendingRx = 0;
  let pendingRy = 0;
  let pendingSx = 0;
  let pendingSy = 0;
  let lastCardId = "";

  const zh = $derived(appState.lang === "zh");
  const isLight = $derived(appState.theme === "light");
  const reducedMotion = $derived(prefersReducedMotion());

  function clearAutoFlipTimer() {
    if (autoFlipTimer !== null) {
      timers.clearTimeout(autoFlipTimer);
      autoFlipTimer = null;
    }
  }

  function resetTiltNow() {
    if (tiltRaf !== null) {
      timers.cancelAnimationFrame(tiltRaf);
      tiltRaf = null;
    }
    if (tiltEl) tiltEl.style.transform = "";
    if (sheenEl) {
      sheenEl.style.opacity = "0";
      sheenEl.style.transform = "translate3d(-30%, -30%, 0)";
    }
  }

  function forceFront() {
    clearAutoFlipTimer();
    if (flipped) {
      flipped = false;
      onFlipChange?.(false);
    }
    releaseFlippedCard(cardId);
  }

  function startAutoFlipClock() {
    clearAutoFlipTimer();
    graceSeq += 1;
    autoFlipTimer = timers.setTimeout(() => {
      autoFlipTimer = null;
      forceFront();
    }, autoFlipMs);
  }

  function extendGrace() {
    if (!flipped) return;
    startAutoFlipClock();
  }

  function setFlipped(next: boolean) {
    if (disabled && next) return;
    if (appState.mask && next) return;
    if (next === flipped) return;

    resetTiltNow();
    if (next) {
      claimFlippedCard(cardId, () => {
        clearAutoFlipTimer();
        if (flipped) {
          flipped = false;
          onFlipChange?.(false);
        }
      });
      flipped = true;
      onFlipChange?.(true);
      startAutoFlipClock();
    } else {
      forceFront();
    }
  }

  function handleSurfaceClick(e: MouseEvent) {
    const target = e.target as HTMLElement | null;
    if (target?.closest("button, a, input, [data-no-flip]")) return;
    if (disabled) {
      onDrawClick?.();
      return;
    }
    if (!clickToFlip && !flipped) return;
    setFlipped(!flipped);
  }

  function handleKeydown(e: KeyboardEvent) {
    const target = e.target as HTMLElement | null;
    if (target && target !== stageEl && target.closest("button, a, input, [data-no-flip]")) return;
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      if (disabled) {
        onDrawClick?.();
      } else if (clickToFlip || flipped) {
        setFlipped(!flipped);
      }
    } else if (e.key === "Escape" && flipped) {
      e.preventDefault();
      forceFront();
    }
  }

  // rAF 直写合成层倾角：深色 ≤ ±4°，日间 ≤ ±1.5°，背面态与低动效禁用
  function handlePointerMove(e: PointerEvent) {
    if (disabled || flipped || reducedMotion || !stageEl || !tiltEl) return;
    const rect = stageEl.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;

    const nx = ((e.clientX - rect.left) / rect.width) * 2 - 1; // -1 .. 1
    const ny = ((e.clientY - rect.top) / rect.height) * 2 - 1;
    const maxDeg = isLight ? 1.4 : 3.8;
    pendingRy = Math.max(-maxDeg, Math.min(maxDeg, nx * maxDeg));
    pendingRx = Math.max(-maxDeg, Math.min(maxDeg, -ny * maxDeg));
    pendingSx = nx * 26;
    pendingSy = ny * 22;

    if (tiltRaf === null) {
      tiltRaf = timers.requestAnimationFrame(() => {
        tiltRaf = null;
        if (!tiltEl || flipped || disabled) return;
        if (isLight) {
          tiltEl.style.transform = `translate3d(-2px, -2px, 0) rotateX(${pendingRx.toFixed(2)}deg) rotateY(${pendingRy.toFixed(2)}deg)`;
        } else {
          tiltEl.style.transform = `rotateX(${pendingRx.toFixed(2)}deg) rotateY(${pendingRy.toFixed(2)}deg) translateZ(4px)`;
          if (sheenEl) {
            sheenEl.style.opacity = "1";
            sheenEl.style.transform = `translate3d(${pendingSx.toFixed(1)}%, ${pendingSy.toFixed(1)}%, 0)`;
          }
        }
      });
    }
  }

  function handlePointerLeave() {
    resetTiltNow();
  }

  // 切卡时强制回正
  $effect(() => {
    const cur = cardId;
    if (lastCardId && lastCardId !== cur) {
      releaseFlippedCard(lastCardId);
      clearAutoFlipTimer();
      if (flipped) {
        flipped = false;
        onFlipChange?.(false);
      }
      resetTiltNow();
    }
    lastCardId = cur;
  });

  // 全局隐私遮蔽开启瞬间强制回正
  $effect(() => {
    if (appState.mask && flipped) {
      forceFront();
    }
  });

  // 外部受控 flipped=true 时同步启动安全时钟与单实例仲裁
  $effect(() => {
    if (flipped) {
      claimFlippedCard(cardId, () => {
        clearAutoFlipTimer();
        if (flipped) {
          flipped = false;
          onFlipChange?.(false);
        }
      });
      if (autoFlipTimer === null) startAutoFlipClock();
    } else {
      clearAutoFlipTimer();
      releaseFlippedCard(cardId);
    }
  });

  // 窗口失焦 / 切后台 / 卸载瞬间无延迟回正
  $effect(() => {
    const onBlur = () => forceFront();
    const onVis = () => { if (document.hidden) forceFront(); };
    window.addEventListener("blur", onBlur);
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.removeEventListener("blur", onBlur);
      document.removeEventListener("visibilitychange", onVis);
      timers.clearAll();
      releaseFlippedCard(cardId);
    };
  });
</script>

<div
  bind:this={stageEl}
  class={`fc-stage mat-${material} state-${physicalState}`}
  class:is-flipped={flipped}
  class:is-disabled={disabled}
  class:is-reduced={reducedMotion}
  class:no-click-flip={!clickToFlip && !flipped}
  style={[aspectRatio ? `aspect-ratio:${aspectRatio}` : "", minHeight ? `min-height:${minHeight}` : ""].filter(Boolean).join(";") || undefined}
  role="button"
  tabindex="0"
  aria-label={ariaLabel}
  aria-pressed={flipped}
  data-card-id={cardId}
  data-flipped={flipped ? "true" : "false"}
  onclick={handleSurfaceClick}
  onkeydown={handleKeydown}
  onpointermove={handlePointerMove}
  onpointerleave={handlePointerLeave}
>
  <!-- 日间活字厚卡静态硬墨阴影底座（不动画化 box-shadow，由上层位移产生浮起感） -->
  <div class="fc-paper-shadow" aria-hidden="true"></div>

  <div class="fc-tilt" bind:this={tiltEl}>
    <div class="fc-rotator" class:is-flipped={flipped}>
      <!-- 正面 -->
      <div
        class="fc-face fc-front"
        aria-hidden={flipped}
        inert={flipped}
      >
        <div class="fc-grain" aria-hidden="true"></div>
        <div class="fc-sheen" bind:this={sheenEl} aria-hidden="true"></div>

        {#if physicalState === "frozen" || physicalState === "conflict"}
          <div class="fc-hazard" aria-hidden="true"></div>
          <span class="fc-lock-badge" title={physicalState === "conflict" ? (zh ? "跨组冲突" : "Cross-group conflict") : (zh ? "已冻结" : "Frozen")}>
            <VaultIcon name="lock" size={11} />
          </span>
        {/if}

        {#if physicalState === "expiring" && expiringDays !== null}
          <span class="fc-expiring-pill f-mono">{expiringDays}D</span>
        {/if}

        <div class="fc-content" class:is-desat={physicalState === "expired"}>
          {@render front()}
        </div>

        {#if physicalState === "expired"}
          <div class="fc-expired-stamp f-mono" aria-label={zh ? "已过期" : "EXPIRED"}>
            {zh ? "已过期" : "EXPIRED"}
          </div>
        {/if}
      </div>

      <!-- 背面 -->
      <div
        class="fc-face fc-back"
        aria-hidden={!flipped}
        inert={!flipped}
      >
        {#if physicalState === "frozen" || physicalState === "conflict"}
          <div class="fc-hazard" aria-hidden="true"></div>
        {/if}

        <div class="fc-content">
          {@render back({ extendGrace, closeCard: forceFront })}
        </div>

        <!-- 5s 自动回翻消耗条（纯合成层 scaleX(1 -> 0)） -->
        {#if flipped}
          {#key graceSeq}
            <div
              class="fc-autoflip-bar"
              style={`animation-duration:${autoFlipMs}ms;`}
              aria-hidden="true"
            ></div>
          {/key}
        {/if}
      </div>
    </div>
  </div>
</div>

<style>
  .fc-stage {
    position: relative;
    width: 100%;
    aspect-ratio: 1.586 / 1;
    perspective: 1000px;
    cursor: pointer;
    user-select: none;
    outline: none;
    --fc-bg: linear-gradient(142deg, #1f1d19 0%, #141210 56%, #0c0b09 100%);
    --fc-border: rgba(212, 180, 118, 0.34);
    --fc-fg: #f3ede0;
    --fc-muted: rgba(243, 237, 224, 0.62);
    --fc-accent: #d4b476;
    --fc-chip: rgba(212, 180, 118, 0.72);
    --fc-stripe: rgba(8, 7, 6, 0.84);
  }
  .fc-stage:focus-visible .fc-face {
    outline: 1.5px solid var(--gold);
    outline-offset: 2px;
  }

  /* 深渊墨金材质族（克制低饱和哑光金属） */
  .fc-stage.mat-obsidian {
    --fc-bg: linear-gradient(142deg, #211f1b 0%, #141310 58%, #0c0b09 100%);
    --fc-border: rgba(212, 180, 118, 0.36);
  }
  .fc-stage.mat-titanium {
    --fc-bg: linear-gradient(142deg, #27292c 0%, #1a1c1f 58%, #111214 100%);
    --fc-border: rgba(196, 202, 210, 0.32);
    --fc-accent: #c8cfd8;
  }
  .fc-stage.mat-champagne {
    --fc-bg: linear-gradient(142deg, #2b2419 0%, #1d1810 58%, #120f0a 100%);
    --fc-border: rgba(216, 178, 108, 0.44);
  }
  .fc-stage.mat-sapphire {
    --fc-bg: linear-gradient(142deg, #192330 0%, #121a24 58%, #0b1017 100%);
    --fc-border: rgba(132, 170, 212, 0.36);
    --fc-accent: #9bbde0;
  }
  .fc-stage.mat-garnet {
    --fc-bg: linear-gradient(142deg, #2d1a1d 0%, #1f1215 58%, #140b0d 100%);
    --fc-border: rgba(214, 140, 146, 0.38);
    --fc-accent: #dfb0a8;
  }
  .fc-stage.mat-jade {
    --fc-bg: linear-gradient(142deg, #182725 0%, #111c1b 58%, #0a1211 100%);
    --fc-border: rgba(114, 186, 178, 0.36);
    --fc-accent: #8dc9c2;
  }

  /* 日间「报纸 × 安德森」重磅活字厚卡：去金属反光，保留压印温润纸卡与硬墨边 */
  :global([data-theme="light"]) .fc-stage {
    --fc-bg: #f5f0e4;
    --fc-border: #2a2620;
    --fc-fg: #1d1b17;
    --fc-muted: #5c5549;
    --fc-accent: #73500e;
    --fc-chip: #73500e;
    --fc-stripe: #2a2620;
  }
  :global([data-theme="light"]) .fc-stage.mat-sapphire {
    --fc-bg: #eef2f4;
    --fc-accent: #226260;
    --fc-chip: #226260;
  }
  :global([data-theme="light"]) .fc-stage.mat-garnet {
    --fc-bg: #f6ede9;
    --fc-accent: #7e4f05;
    --fc-chip: #7e4f05;
  }
  :global([data-theme="light"]) .fc-stage.mat-jade {
    --fc-bg: #edf3f0;
    --fc-accent: #226260;
    --fc-chip: #226260;
  }
  :global([data-theme="light"]) .fc-stage.mat-champagne {
    --fc-bg: #f6efe0;
    --fc-accent: #73500e;
    --fc-chip: #73500e;
  }

  /* 静态硬墨阴影底座（仅日间显现，严禁动画化 box-shadow） */
  .fc-paper-shadow {
    display: none;
  }
  :global([data-theme="light"]) .fc-paper-shadow {
    display: block;
    position: absolute;
    inset: 0;
    border-radius: 7px;
    background: #1d1b17;
    transform: translate3d(3px, 3px, 0);
    pointer-events: none;
    opacity: 0.88;
  }
  :global([data-theme="light"]) .fc-stage.is-disabled .fc-paper-shadow {
    opacity: 0.45;
    transform: translate3d(2px, 2px, 0);
  }

  .fc-tilt {
    position: absolute;
    inset: 0;
    transform-style: preserve-3d;
    transition: transform 180ms cubic-bezier(0.22, 1, 0.36, 1);
    will-change: transform;
  }

  /* Lift-Flip-Settle：纯合成层 3D 翻转（380ms 临界阻尼，零回弹） */
  .fc-rotator {
    position: relative;
    width: 100%;
    height: 100%;
    transform-style: preserve-3d;
    transform: rotateY(0deg) translateZ(0px) scale(1);
    transition: transform 380ms cubic-bezier(0.22, 1, 0.36, 1);
    will-change: transform;
  }
  .fc-rotator.is-flipped {
    transform: rotateY(180deg) translateZ(18px) scale(1.015);
  }

  .fc-face {
    position: absolute;
    inset: 0;
    border-radius: 7px;
    overflow: hidden;
    background: var(--fc-bg);
    border: 1px solid var(--fc-border);
    color: var(--fc-fg);
    backface-visibility: hidden;
    -webkit-backface-visibility: hidden;
    display: flex;
    flex-direction: column;
  }
  .fc-front {
    transform: rotateY(0deg);
  }
  .fc-back {
    transform: rotateY(180deg);
  }

  /* 点击穿透隔离：背面不可见时完全不响应点击 */
  .fc-stage.is-flipped .fc-front {
    pointer-events: none;
  }
  .fc-stage:not(.is-flipped) .fc-back {
    pointer-events: none;
  }

  /* 细微拉丝 / 纸纹质感（静态层，零动画） */
  .fc-grain {
    position: absolute;
    inset: 0;
    pointer-events: none;
    background: repeating-linear-gradient(
      90deg,
      rgba(255, 255, 255, 0.014) 0px,
      rgba(255, 255, 255, 0.014) 1px,
      transparent 1px,
      transparent 3px
    );
  }
  :global([data-theme="light"]) .fc-grain {
    background: repeating-linear-gradient(
      0deg,
      rgba(29, 27, 23, 0.018) 0px,
      rgba(29, 27, 23, 0.018) 1px,
      transparent 1px,
      transparent 4px
    );
  }

  /* 香槟金低对比掠光叠层（仅深色正面，仅操作 transform + opacity） */
  .fc-sheen {
    position: absolute;
    inset: -35%;
    pointer-events: none;
    opacity: 0;
    background: radial-gradient(
      ellipse 46% 36% at 50% 50%,
      rgba(228, 198, 138, 0.14) 0%,
      rgba(228, 198, 138, 0.04) 42%,
      transparent 72%
    );
    transform: translate3d(-30%, -30%, 0);
    transition: opacity 180ms ease;
    will-change: transform, opacity;
  }
  :global([data-theme="light"]) .fc-sheen {
    display: none;
  }

  .fc-content {
    position: relative;
    z-index: 2;
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    padding: 12px 14px;
  }
  .fc-content.is-desat {
    filter: saturate(0.35);
    opacity: 0.84;
  }

  /* 物理状态编码 1：已过期（朱砂红双线活字印章，-12°） */
  .fc-expired-stamp {
    position: absolute;
    top: 14px;
    right: 12px;
    z-index: 5;
    padding: 2px 7px;
    border: 1.5px double #d94b3d;
    color: #e86355;
    background: rgba(20, 12, 11, 0.72);
    font-size: 10.5px;
    font-weight: 700;
    letter-spacing: 0.12em;
    transform: rotate(-12deg);
    pointer-events: none;
  }
  :global([data-theme="light"]) .fc-expired-stamp {
    border-color: #a8271e;
    color: #a8271e;
    background: rgba(246, 240, 228, 0.92);
  }

  /* 物理状态编码 2：冻结 / 跨组冲突（1px 朱红警线 + 极淡斜向发丝警戒纹 + 线性锁标） */
  .fc-stage.state-frozen .fc-face,
  .fc-stage.state-conflict .fc-face {
    border-color: var(--err);
  }
  .fc-hazard {
    position: absolute;
    inset: 0;
    z-index: 1;
    pointer-events: none;
    background: repeating-linear-gradient(
      -45deg,
      rgba(196, 59, 45, 0.08) 0px,
      rgba(196, 59, 45, 0.08) 2px,
      transparent 2px,
      transparent 10px
    );
  }
  .fc-lock-badge {
    position: absolute;
    top: 9px;
    right: 10px;
    z-index: 5;
    width: 20px;
    height: 20px;
    border-radius: 3px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    color: var(--err);
    border: 1px solid var(--err);
    background: rgba(24, 14, 13, 0.78);
    pointer-events: none;
  }
  :global([data-theme="light"]) .fc-lock-badge {
    background: rgba(251, 236, 235, 0.94);
  }

  /* 物理状态编码 3：临期观察（深赭石/琥珀色等宽天数读数） */
  .fc-expiring-pill {
    position: absolute;
    top: 9px;
    right: 10px;
    z-index: 5;
    padding: 1px 6px;
    border-radius: 2px;
    font-size: 10px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    color: var(--warn);
    border: 1px solid var(--warn);
    background: rgba(28, 21, 12, 0.76);
    pointer-events: none;
  }
  :global([data-theme="light"]) .fc-expiring-pill {
    background: rgba(248, 240, 224, 0.95);
  }

  /* 5s 安全回翻消耗条（纯合成层 scaleX） */
  .fc-autoflip-bar {
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 1.5px;
    z-index: 6;
    background: var(--gold);
    transform-origin: left center;
    animation-name: fc-drain;
    animation-timing-function: linear;
    animation-fill-mode: forwards;
    pointer-events: none;
  }
  :global([data-theme="light"]) .fc-autoflip-bar {
    background: #226260;
  }

  @keyframes fc-drain {
    from { transform: scaleX(1); }
    to { transform: scaleX(0); }
  }

  /* 无障碍降级：prefers-reduced-motion 关闭 3D 旋转，改为 120ms opacity 交叉淡变 */
  @media (prefers-reduced-motion: reduce) {
    .fc-tilt { transition: none; transform: none !important; }
    .fc-rotator,
    .fc-rotator.is-flipped {
      transition: none;
      transform: none;
    }
    .fc-face {
      transform: none;
      transition: opacity 120ms ease;
    }
    .fc-stage:not(.is-flipped) .fc-front { opacity: 1; }
    .fc-stage:not(.is-flipped) .fc-back { opacity: 0; }
    .fc-stage.is-flipped .fc-front { opacity: 0; }
    .fc-stage.is-flipped .fc-back { opacity: 1; }
  }
</style>
