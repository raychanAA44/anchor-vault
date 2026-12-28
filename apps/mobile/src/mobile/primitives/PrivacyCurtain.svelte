<script lang="ts">
  import { mobileState } from "@mobile/stores/mobileState.svelte";

  function dismissCurtain(): void {
    mobileState.privacyCurtainActive = false;
  }
</script>

{#if mobileState.privacyCurtainActive && !mobileState.locked}
  <button
    type="button"
    class="fixed inset-0 z-[90] flex flex-col items-center justify-center gap-3 px-6 text-center"
    style="background-color: var(--curtain-bg); color: var(--ink); backdrop-filter: none; -webkit-backdrop-filter: none;"
    data-privacy-curtain="active"
    aria-label="后台防窥幕布已激活，轻触返回"
    onclick={dismissCurtain}
  >
    <div
      class="h-14 w-14 rounded-2xl border flex items-center justify-center"
      style="background-color: var(--surface); border-color: var(--hairline-strong); color: var(--accent);"
    >
      <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision">
        <path d="M12 2 4 5v6c0 5.5 3.4 9.7 8 11 4.6-1.3 8-5.5 8-11V5l-8-3Z" />
        <rect x="9.5" y="10.5" width="5" height="4" rx="1" />
        <path d="M10.5 10.5V9a1.5 1.5 0 0 1 3 0v1.5" />
      </svg>
    </div>
    <div class="text-[16px] font-semibold tracking-wide">Anchor Vault</div>
    <div class="text-[12px]" style="color: var(--ink-muted);">
      已启用后台防窥护盾 · 轻触返回
    </div>
  </button>
{/if}
