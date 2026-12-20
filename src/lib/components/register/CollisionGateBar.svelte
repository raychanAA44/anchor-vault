<!-- Anchor Vault v0.8 R6.5b · 注册防撞车与 2026 政策风控阻断条（单行 <= 18 字 + 650ms 物理摩擦豁免） -->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { appState } from "../../stores/appState.svelte";
  import type { RegistrationCollisionItem } from "../../stores/vaultStore.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  interface Props {
    issues: RegistrationCollisionItem[];
    bypassed: boolean;
    policyRedline?: string;
    onBypassConfirmed: () => void;
    onRegeneratePassword: () => void;
    onLinkKyc?: () => void;
    onHoldProgress?: (progress: number) => void;
  }

  let {
    issues,
    bypassed,
    policyRedline = "",
    onBypassConfirmed,
    onRegeneratePassword,
    onLinkKyc,
    onHoldProgress,
  }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const blocks = $derived(issues.filter((i) => i.level === "block"));
  const warns = $derived(issues.filter((i) => i.level === "warn"));
  const hasPwdWarn = $derived(warns.some((w) => w.kind === "password_reuse"));
  const hasKycWarn = $derived(warns.some((w) => w.kind === "kyc_identity_missing"));

  const HOLD_MS = 650;
  let holding = $state(false);
  let holdProgress = $state(0);
  let holdStart = 0;
  let rafId: number | null = null;

  function cancelHold(): void {
    holding = false;
    holdProgress = 0;
    onHoldProgress?.(0);
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  }

  function stepHold(now: number): void {
    if (!holding) return;
    const elapsed = now - holdStart;
    const ratio = Math.min(1, elapsed / HOLD_MS);
    holdProgress = ratio;
    onHoldProgress?.(ratio);
    if (ratio >= 1) {
      holding = false;
      rafId = null;
      onHoldProgress?.(0);
      onBypassConfirmed();
      return;
    }
    rafId = requestAnimationFrame(stepHold);
  }

  function startHold(ev: PointerEvent): void {
    if (bypassed || blocks.length === 0) return;
    ev.preventDefault();
    holding = true;
    holdStart = performance.now();
    holdProgress = 0;
    rafId = requestAnimationFrame(stepHold);
  }

  $effect(() => {
    if (!holding) return;
    const onHoldBlur = () => cancelHold();
    const onHoldKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") cancelHold();
    };
    window.addEventListener("blur", onHoldBlur);
    window.addEventListener("keydown", onHoldKey, true);
    return () => {
      window.removeEventListener("blur", onHoldBlur);
      window.removeEventListener("keydown", onHoldKey, true);
    };
  });

  onDestroy(() => {
    cancelHold();
  });
</script>

{#if issues.length > 0}
  <div class="cgate-stack" role="alert" data-collision-gate>
    {#if warns.length > 0}
      <div class="cgate-bar warn" data-collision-warn>
        <div class="cgate-head">
          <VaultIcon name="warn" size={13} />
          <div class="cgate-lines">
            {#each warns as w (w.id)}
              <span class="cgate-line" data-collision-item={w.kind}>
                {zh ? w.title_zh : w.title_en}
              </span>
            {/each}
          </div>
          <div class="cgate-actions">
            {#if hasKycWarn && onLinkKyc}
              <button
                type="button"
                class="cgate-btn warn-btn"
                onclick={onLinkKyc}
                data-collision-link-kyc
              >
                {zh ? "关联档案" : "Link KYC"}
              </button>
            {/if}
            {#if hasPwdWarn}
              <button
                type="button"
                class="cgate-btn warn-btn"
                onclick={onRegeneratePassword}
                data-collision-regen-pwd
              >
                {zh ? "重生成" : "Regenerate"}
              </button>
            {/if}
          </div>
        </div>
      </div>
    {/if}

    {#if blocks.length > 0}
      <div
        class="cgate-bar block"
        class:is-bypassed={bypassed}
        data-collision-block
        data-collision-bypassed={bypassed ? "true" : "false"}
      >
        <div class="cgate-head">
          <VaultIcon name={bypassed ? "check" : "shield"} size={14} />
          <div class="cgate-lines">
            {#each blocks as b (b.id)}
              <span class="cgate-line" data-collision-item={b.kind}>
                {zh ? b.title_zh : b.title_en}
              </span>
            {/each}
          </div>

          {#if bypassed}
            <span class="cgate-bypassed-pill">
              {zh ? "已豁免 · 允许入库" : "Bypassed"}
            </span>
          {:else}
            <button
              type="button"
              class="cgate-hold-btn"
              onpointerdown={startHold}
              onpointerup={cancelHold}
              onpointerleave={cancelHold}
              onpointercancel={cancelHold}
              data-collision-hold-btn
            >
              <span
                class="hold-fill"
                style={`transform: scaleX(${holdProgress});`}
                aria-hidden="true"
              ></span>
              <span class="hold-label">
                {holding
                  ? zh ? `充能中 ${Math.round(holdProgress * 100)}%` : `${Math.round(holdProgress * 100)}%`
                  : zh ? "长按 650ms 强行豁免" : "Hold 650ms to Bypass"}
              </span>
            </button>
          {/if}
        </div>

        {#if policyRedline && !bypassed}
          <div class="cgate-redline" data-collision-redline>
            {policyRedline}
          </div>
        {/if}
      </div>
    {/if}
  </div>
{/if}

<style>
  .cgate-stack {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .cgate-bar {
    border-radius: 10px;
    padding: 10px 13px;
    border: none;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .cgate-bar.warn {
    background: color-mix(in srgb, var(--warn) 10%, var(--bg-1));
    color: var(--t-1);
  }
  .cgate-bar.block {
    background: color-mix(in srgb, var(--err) 11%, var(--bg-1));
    color: var(--t-1);
  }
  .cgate-bar.block.is-bypassed {
    background: color-mix(in srgb, var(--ok) 10%, var(--bg-1));
  }
  .cgate-head {
    display: flex;
    align-items: center;
    gap: 9px;
  }
  .cgate-lines {
    flex: 1;
    min-width: 0;
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .cgate-line {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .cgate-actions {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    flex-shrink: 0;
  }
  .cgate-btn {
    height: 26px;
    padding: 0 10px;
    border-radius: 7px;
    border: none;
    background: color-mix(in srgb, var(--warn) 16%, var(--bg-0));
    color: var(--t-1);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
  }
  .cgate-hold-btn {
    position: relative;
    overflow: hidden;
    height: 28px;
    min-width: 142px;
    padding: 0 12px;
    border-radius: 7px;
    border: 1px solid color-mix(in srgb, var(--err) 42%, transparent);
    background: var(--bg-0);
    color: var(--err);
    font-size: 11px;
    font-weight: 600;
    font-variant-numeric: tabular-nums;
    text-align: center;
    cursor: pointer;
    white-space: nowrap;
    user-select: none;
    touch-action: none;
    flex-shrink: 0;
  }
  .hold-fill {
    position: absolute;
    inset: 0;
    background: color-mix(in srgb, var(--err) 22%, transparent);
    transform-origin: left center;
    pointer-events: none;
  }
  .hold-label {
    position: relative;
    z-index: 1;
    font-variant-numeric: tabular-nums;
  }
  .cgate-bypassed-pill {
    font-size: 11px;
    font-weight: 600;
    color: var(--ok);
    padding: 2px 8px;
    border-radius: 5px;
    border: none;
    background: color-mix(in srgb, var(--ok) 12%, transparent);
    white-space: nowrap;
    flex-shrink: 0;
  }
  .cgate-redline {
    font-size: 11px;
    color: var(--t-2);
    padding-top: 5px;
    border-top: 1px solid color-mix(in srgb, var(--err) 18%, transparent);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
</style>
