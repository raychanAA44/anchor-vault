<script lang="ts">
  import type { Snippet } from "svelte";
  import { PHYSICS_OPTICS, type AnchorThemeMode } from "../../shared-tokens/physics";

  let {
    theme = "dark",
    brandColor = "",
    elevated = false,
    interactive = false,
    padding = "16px",
    radius = "16px",
    class: className = "",
    children,
  }: {
    theme?: AnchorThemeMode;
    brandColor?: string;
    elevated?: boolean;
    interactive?: boolean;
    padding?: string;
    radius?: string;
    class?: string;
    children?: Snippet;
  } = $props();

  const resolvedBrand = $derived(
    brandColor ||
      (theme === "light" ? PHYSICS_OPTICS.light.accentGold : PHYSICS_OPTICS.dark.accentGold),
  );
  const glowAlpha = $derived(
    theme === "light"
      ? PHYSICS_OPTICS.light.brandGlowMaxAlpha
      : PHYSICS_OPTICS.dark.brandGlowAlpha,
  );
  const ridgeAlpha = $derived(
    theme === "light" ? PHYSICS_OPTICS.light.debossAlpha : PHYSICS_OPTICS.dark.ridgeAlpha,
  );
</script>

<div
  class={`av-artifact-surface ${interactive ? "is-interactive" : ""} ${elevated ? "is-elevated" : ""} ${className}`}
  data-av-theme={theme}
  style:--av-surface-pad={padding}
  style:--av-surface-radius={radius}
  style:--av-brand-color={resolvedBrand}
  style:--av-glow-alpha={glowAlpha}
  style:--av-ridge-alpha={ridgeAlpha}
>
  <span class="av-artifact-glow" aria-hidden="true"></span>
  <span class="av-artifact-ridge" aria-hidden="true"></span>
  <div class="av-artifact-body">
    {@render children?.()}
  </div>
</div>

<style>
  .av-artifact-surface {
    position: relative;
    overflow: hidden;
    border-radius: var(--av-surface-radius, 16px);
    padding: var(--av-surface-pad, 16px);
    background-color: #161411;
    color: #f2eee5;
    border: 1px solid rgba(255, 248, 235, 0.08);
    transition:
      transform var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }

  .av-artifact-surface.is-elevated {
    background-color: #1d1a16;
  }

  .av-artifact-surface[data-av-theme="light"] {
    background-color: #f5f1e8;
    color: #1a1917;
    border: 1px solid rgba(26, 25, 23, var(--av-ridge-alpha, 0.14));
  }

  .av-artifact-surface[data-av-theme="light"].is-elevated {
    background-color: #faf7f0;
  }

  .av-artifact-surface.is-interactive:active {
    transform: scale(0.992);
  }

  .av-artifact-glow {
    pointer-events: none;
    position: absolute;
    inset: 0;
    background: radial-gradient(
      110% 75% at 14% 0%,
      color-mix(in srgb, var(--av-brand-color, #caa862) calc(var(--av-glow-alpha, 0.08) * 100%), transparent),
      transparent 72%
    );
  }

  .av-artifact-ridge {
    pointer-events: none;
    position: absolute;
    top: 0;
    left: 0;
    right: 0;
    height: 1px;
    background: linear-gradient(
      90deg,
      transparent 0%,
      rgba(255, 248, 235, var(--av-ridge-alpha, 0.1)) 20%,
      rgba(255, 248, 235, var(--av-ridge-alpha, 0.1)) 80%,
      transparent 100%
    );
  }

  .av-artifact-surface[data-av-theme="light"] .av-artifact-ridge {
    background: linear-gradient(
      90deg,
      transparent 0%,
      rgba(26, 25, 23, 0.06) 20%,
      rgba(26, 25, 23, 0.06) 80%,
      transparent 100%
    );
  }

  .av-artifact-body {
    position: relative;
    z-index: 1;
  }

  @media (prefers-reduced-motion: reduce) {
    .av-artifact-surface {
      transition: none;
    }
    .av-artifact-surface.is-interactive:active {
      transform: none;
    }
  }

  @media (prefers-reduced-transparency: reduce) {
    .av-artifact-surface {
      background-color: #161411;
      border-color: #3d3830;
    }
    .av-artifact-surface[data-av-theme="light"] {
      background-color: #f5f1e8;
      border-color: #2b2926;
    }
    .av-artifact-glow {
      opacity: 0;
    }
  }
</style>
