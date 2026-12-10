<!-- Anchor Vault v0.8 · R6.1 通用真实平台 Brand Logo 渲染组件
     硬约束：
     1. 100% 本地内联矢量 SVG（严禁外链图片 URL）；
     2. 支持 xs / sm / md / lg（18 / 24 / 32 / 40px）；
     3. 深渊墨金（Dark）与报纸 × 安德森（Light）双主题自适应对比度，低对比纯黑/纯白自动配柔和底托；
     4. 未命中注册表的冷门/自建域名按域名哈希生成确定性色相单字母微标，零破图、零空框。
-->
<script lang="ts">
  import { getPlatformSpec, resolvePlatformByDomainOrName } from "../../registry/platformRegistry";
  import type { PlatformSpec } from "../../types";

  export type BrandLogoSize = "xs" | "sm" | "md" | "lg";

  let {
    platformId = "",
    domain = "",
    name = "",
    spec = undefined,
    size = "md",
  }: {
    platformId?: string;
    domain?: string;
    name?: string;
    spec?: PlatformSpec;
    size?: BrandLogoSize;
  } = $props();

  const SIZE_PX: Record<BrandLogoSize, number> = {
    xs: 18,
    sm: 24,
    md: 32,
    lg: 40,
  };

  const FALLBACK_PALETTE = [
    "#226260",
    "#73500E",
    "#3B6EA5",
    "#7E4F05",
    "#5B528E",
    "#2E6F5E",
    "#9E4332",
    "#4B6478",
  ];

  function hashString(input: string): number {
    let h = 2166136261;
    for (let i = 0; i < input.length; i += 1) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return Math.abs(h);
  }

  function hexLuminance(hex: string): number {
    const clean = hex.replace("#", "").trim();
    if (clean.length !== 6) return 0.4;
    const r = parseInt(clean.slice(0, 2), 16) / 255;
    const g = parseInt(clean.slice(2, 4), 16) / 255;
    const b = parseInt(clean.slice(4, 6), 16) / 255;
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  }

  const resolvedSpec = $derived.by(() => {
    if (spec) return spec;
    if (platformId) {
      const hit = getPlatformSpec(platformId) ?? resolvePlatformByDomainOrName(platformId);
      if (hit) return hit;
    }
    if (domain) {
      const hit = resolvePlatformByDomainOrName(domain);
      if (hit) return hit;
    }
    if (name) {
      const hit = resolvePlatformByDomainOrName(name);
      if (hit) return hit;
    }
    return undefined;
  });

  const px = $derived(SIZE_PX[size] ?? 32);
  const iconPx = $derived(Math.round(px * 0.62));
  const brandColor = $derived(resolvedSpec?.brand_color ?? "");
  const lum = $derived(brandColor ? hexLuminance(brandColor) : 0.4);
  const isVeryDark = $derived(lum < 0.16);
  const isVeryLight = $derived(lum > 0.62);

  const fallbackSeed = $derived((domain || name || platformId || "A").trim().toLowerCase());
  const fallbackBg = $derived(FALLBACK_PALETTE[hashString(fallbackSeed) % FALLBACK_PALETTE.length]);
  const fallbackLetter = $derived.by(() => {
    const clean = (name || domain || platformId || "A")
      .replace(/^https?:\/\//i, "")
      .replace(/^www\./i, "")
      .trim();
    const ch = clean.charAt(0).toUpperCase();
    return ch || "A";
  });

  const ariaLabel = $derived(resolvedSpec?.display_name || name || domain || platformId || "Platform");
</script>

<span
  class="bl-badge"
  class:is-very-dark={isVeryDark}
  class:is-very-light={isVeryLight}
  class:is-fallback={!resolvedSpec}
  style={`width:${px}px;height:${px}px;--bl-color:${resolvedSpec ? brandColor : fallbackBg};`}
  role="img"
  aria-label={ariaLabel}
  title={ariaLabel}
  data-platform-id={resolvedSpec?.id ?? "fallback"}
>
  {#if resolvedSpec}
    <svg
      class="bl-svg"
      width={iconPx}
      height={iconPx}
      viewBox={resolvedSpec.logo_viewbox ?? "0 0 24 24"}
      fill="none"
      aria-hidden="true"
    >
      <path
        d={resolvedSpec.logo_svg_path}
        fill="currentColor"
        stroke="currentColor"
        stroke-width="0.9"
        stroke-linecap="round"
        stroke-linejoin="round"
      />
    </svg>
  {:else}
    <span class="bl-letter" style={`font-size:${Math.max(10, Math.round(px * 0.46))}px;`}>{fallbackLetter}</span>
  {/if}
</span>

<style>
  .bl-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    border-radius: 6px;
    background: color-mix(in srgb, var(--bl-color) 16%, var(--bg-2, #181613));
    border: 1px solid color-mix(in srgb, var(--bl-color) 36%, transparent);
    color: var(--bl-color);
    user-select: none;
    line-height: 1;
  }

  /* 暗色主题下极暗品牌色（如 Apple/Notion/GitHub/X/Vercel）自动配柔和浅底托确保高对比 */
  .bl-badge.is-very-dark {
    background: #ece6d8;
    border-color: rgba(236, 230, 216, 0.55);
    color: #161512;
  }

  /* 日间主题下适配报纸 × 安德森高对比 */
  :global([data-theme="light"]) .bl-badge {
    background: color-mix(in srgb, var(--bl-color) 13%, #fffdf8);
    border-color: color-mix(in srgb, var(--bl-color) 38%, #2a2620);
  }
  :global([data-theme="light"]) .bl-badge.is-very-dark {
    background: #f2ece0;
    border-color: rgba(29, 27, 23, 0.28);
    color: #1d1b17;
  }
  /* 极亮品牌色（如 Wise/美团黄）在日间底托加深，防止白底吃字 */
  :global([data-theme="light"]) .bl-badge.is-very-light {
    background: #1f1d19;
    border-color: #1f1d19;
    color: var(--bl-color);
  }

  .bl-badge.is-fallback {
    background: var(--bl-color);
    border-color: color-mix(in srgb, var(--bl-color) 70%, #000);
    color: #fbf8f0;
  }
  :global([data-theme="light"]) .bl-badge.is-fallback {
    background: var(--bl-color);
    border-color: #2a2620;
    color: #fbf8f0;
  }

  .bl-svg {
    display: block;
    flex-shrink: 0;
  }

  .bl-letter {
    font-family: "DejaVu Sans Mono", ui-monospace, SFMono-Regular, Menlo, monospace;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
</style>
