<script lang="ts">
  import {
    mobileState,
    dismissMobileToast,
    triggerToastUndo,
  } from "@mobile/stores/mobileState.svelte";

  interface Props {
    otpDockActive?: boolean;
  }

  let { otpDockActive = false }: Props = $props();

  const bottomOffset = $derived(
    otpDockActive || mobileState.registerOtpDockActive
      ? "calc(154px + var(--safe-bottom))"
      : "calc(88px + var(--safe-bottom))",
  );
</script>

{#if mobileState.toast.visible && !mobileState.locked}
  <div
    class="fixed left-4 right-4 z-[65] pointer-events-none flex justify-center"
    style="bottom: {bottomOffset};"
    role="status"
    aria-live="polite"
    data-testid="mobile-toast"
    data-toast-otp-avoid={otpDockActive || mobileState.registerOtpDockActive ? "true" : "false"}
  >
    <div
      class="pointer-events-auto max-w-full min-h-[48px] rounded-[var(--mr-well,14px)] border-[0.5px] pl-4 pr-2 py-0.5 text-[12.5px] font-medium flex items-center gap-2 m3-effects"
      style="
        background-color: var(--surface-elevated);
        border-color: {mobileState.toast.tone === 'error'
          ? 'var(--err-soft)'
          : mobileState.toast.tone === 'warn'
            ? 'var(--warn-soft)'
            : mobileState.toast.tone === 'success'
              ? 'var(--ok-soft)'
              : 'var(--hairline)'};
        color: var(--ink);
        box-shadow: inset 0 1px 0 var(--specular-lip), var(--dock-shadow);
      "
    >
      <button
        type="button"
        class="min-h-[48px] flex-1 flex items-center gap-2 min-w-0 text-left py-1.5"
        onclick={dismissMobileToast}
      >
        <span
          class="h-2 w-2 rounded-full shrink-0"
          style="background-color: {mobileState.toast.tone === 'error'
            ? 'var(--err)'
            : mobileState.toast.tone === 'warn'
              ? 'var(--warn)'
              : mobileState.toast.tone === 'success'
                ? 'var(--ok)'
                : 'var(--accent)'};"
        ></span>
        <span class="truncate">{mobileState.toast.message}</span>
      </button>
      {#if mobileState.toast.hasUndo}
        <button
          type="button"
          class="touch-target px-3 rounded-xl text-[12px] font-semibold shrink-0 m3-press"
          style="background-color: var(--accent-soft); color: var(--accent);"
          onclick={triggerToastUndo}
          data-toast-undo
        >
          撤销
        </button>
      {/if}
    </div>
  </div>
{/if}
