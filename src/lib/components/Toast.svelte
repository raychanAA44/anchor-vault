<!-- Anchor Vault v0.8 R6.6 · 全局右下角安全区 Toast（自动避让底栏、展开态 IdeConsole 与注册台 36px 验证码条，支持点击撤销） -->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState } from "../stores/appState.svelte";

  interface Props {
    otpDockActive?: boolean;
    consoleOpen?: boolean;
    consoleHeight?: number;
  }

  let { otpDockActive = false, consoleOpen = false, consoleHeight = 0 }: Props = $props();

  let actionLabel = $state<string | null>(null);
  let actionHandler = $state<(() => void) | null>(null);
  let actionForText = $state<string>("");

  const bottomOffsetPx = $derived.by(() => {
    const baseBottom = consoleOpen ? Math.max(120, consoleHeight) + 28 + 14 : 42;
    return otpDockActive ? baseBottom + 40 : baseBottom;
  });

  onMount(() => {
    const onToastAction = (ev: Event) => {
      const detail = (ev as CustomEvent<{ toastText?: string; label?: string; onClick?: () => void }>).detail;
      if (!detail?.label || typeof detail.onClick !== "function") return;
      actionLabel = detail.label;
      actionHandler = detail.onClick;
      actionForText = detail.toastText ?? appState.toastText;
    };
    window.addEventListener("vault://toast-action", onToastAction);
    return () => {
      window.removeEventListener("vault://toast-action", onToastAction);
    };
  });

  $effect(() => {
    if (!appState.toastVisible || (actionForText && appState.toastText !== actionForText)) {
      actionLabel = null;
      actionHandler = null;
      actionForText = "";
    }
  });

  function handleActionClick(): void {
    const fn = actionHandler;
    actionLabel = null;
    actionHandler = null;
    actionForText = "";
    if (fn) {
      fn();
    } else {
      appState.toastVisible = false;
    }
  }
</script>

{#if appState.toastVisible}
  <div
    id="toast"
    class="show toast-br"
    class:above-otp={otpDockActive}
    class:above-console={consoleOpen}
    style={`bottom:${bottomOffsetPx}px`}
    role="status"
    aria-live="polite"
    data-toast-anchor="bottom-right"
    data-toast-above-otp={otpDockActive ? "true" : "false"}
    data-toast-above-console={consoleOpen ? "true" : "false"}
  >
    <span class="toast-msg">{appState.toastText}</span>
    {#if actionLabel && actionHandler}
      <button
        type="button"
        class="toast-undo-btn"
        onclick={handleActionClick}
        data-toast-undo="true"
      >
        {actionLabel}
      </button>
    {/if}
  </div>
{/if}

<style>
  #toast.toast-br {
    position: fixed;
    right: 16px;
    left: auto;
    top: auto;
    bottom: 42px;
    transform: none;
    z-index: 220;
    display: inline-flex;
    align-items: center;
    gap: 10px;
    max-width: min(460px, calc(100vw - 32px));
    padding: 8px 13px;
    pointer-events: auto;
  }

  .toast-msg {
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .toast-undo-btn {
    flex-shrink: 0;
    height: 22px;
    padding: 0 9px;
    border-radius: 5px;
    border: 1px solid color-mix(in srgb, var(--gold, #E8B857) 65%, transparent);
    background: color-mix(in srgb, var(--gold, #E8B857) 18%, transparent);
    color: var(--gold, #E8B857);
    font-size: 11px;
    font-weight: 600;
    cursor: pointer;
    white-space: nowrap;
    transition: background-color 140ms ease, border-color 140ms ease;
  }

  .toast-undo-btn:hover {
    background: color-mix(in srgb, var(--gold, #E8B857) 28%, transparent);
    border-color: var(--gold, #E8B857);
  }
</style>
