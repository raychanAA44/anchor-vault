<script lang="ts">
  import type { AnchorThemeMode } from "../../shared-tokens/physics";

  /**
   * Single-shot 360ms (T4) hairline equilibrium sweep.
   * Strictly non-looping (animation-iteration-count: 1), pure transform + opacity only.
   * Dual-theme optical split: Dark gold rgba(202,168,98,0.30) vs Light bronze rgba(115,80,14,0.22).
   */
  let {
    triggerKey = 0,
    active = false,
    theme = "dark",
    class: className = "",
  }: {
    triggerKey?: number | string;
    active?: boolean;
    theme?: AnchorThemeMode;
    class?: string;
  } = $props();
</script>

{#if active}
  {#key triggerKey}
    <span
      class={`av-equilibrium-sweep ${className}`}
      data-av-theme={theme}
      aria-hidden="true"
    ></span>
  {/key}
{/if}

<style>
  .av-equilibrium-sweep {
    pointer-events: none;
    position: absolute;
    inset: 0;
    z-index: 10;
    overflow: hidden;
    border-radius: inherit;
    --av-eq-beam-color: rgba(202, 168, 98, 0.3);
  }

  .av-equilibrium-sweep[data-av-theme="light"],
  :global([data-theme="light"]) .av-equilibrium-sweep,
  :global([data-av-theme="light"]) .av-equilibrium-sweep {
    --av-eq-beam-color: rgba(115, 80, 14, 0.22);
  }

  .av-equilibrium-sweep::after {
    content: "";
    position: absolute;
    top: 0;
    bottom: 0;
    left: 0;
    width: 42%;
    background: linear-gradient(
      90deg,
      transparent 0%,
      var(--av-eq-beam-color) 50%,
      transparent 100%
    );
    transform: translateX(-120%);
    opacity: 0;
    animation: av-eq-beam var(--av-t4, 360ms) var(--av-ease-sweep, cubic-bezier(0.25, 0.1, 0.25, 1)) 1 forwards;
  }

  @keyframes av-eq-beam {
    0% {
      transform: translateX(-120%);
      opacity: 0;
    }
    25% {
      opacity: 1;
    }
    85% {
      opacity: 0.85;
    }
    100% {
      transform: translateX(260%);
      opacity: 0;
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .av-equilibrium-sweep::after {
      animation: none;
      opacity: 0;
    }
  }
</style>
