<!-- Anchor Vault Mobile · M3.5 移动端高锐度品牌徽标原语 (MobileBrandBadge)
     - 只读复用 @shared/registry/platformRegistry（48 平台本地内联矢量，零外链）
     - 三档移动端清晰尺寸：sm (28/18px) / md (40/24px) / lg (48/28px)，彻底消灭 < 16px SVG
     - 纯 fill="currentColor" + shape-rendering="geometricPrecision"，零 0.9px 溢墨糊边
     - Dark/Light 双主题高对比度分治背板，全量保证图标对比度 >= 4.5:1 且无融底风险
-->
<script lang="ts">
  import {
    getPlatformSpec,
    resolvePlatformByDomainOrName,
  } from "@shared/registry/platformRegistry";
  import type { PlatformSpec } from "@shared/types";
  import { mobileState } from "@mobile/stores/mobileState.svelte";

  export type MobileBadgeSize = "sm" | "md" | "lg";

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
    size?: MobileBadgeSize;
  } = $props();

  const DIM_MAP: Record<MobileBadgeSize, { box: number; svg: number; radius: number; font: number }> = {
    sm: { box: 28, svg: 18, radius: 8, font: 12 },
    md: { box: 40, svg: 24, radius: 12, font: 15 },
    lg: { box: 48, svg: 28, radius: 14, font: 18 },
  };

  const FALLBACK_PALETTE = [
    "#1F6B68",
    "#73500E",
    "#2F5F96",
    "#8A4B08",
    "#55498A",
    "#236B58",
    "#9E3B2B",
    "#3E5B70",
  ];

  function hashString(input: string): number {
    let h = 2166136261;
    for (let i = 0; i < input.length; i += 1) {
      h ^= input.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return Math.abs(h);
  }

  function hexToRgb(hex: string): [number, number, number] {
    const clean = hex.replace("#", "").trim();
    if (clean.length !== 6) return [115, 80, 14];
    return [
      parseInt(clean.slice(0, 2), 16),
      parseInt(clean.slice(2, 4), 16),
      parseInt(clean.slice(4, 6), 16),
    ];
  }

  function rgbToHex(r: number, g: number, b: number): string {
    const clamp = (n: number) => Math.max(0, Math.min(255, Math.round(n)));
    return (
      "#" +
      [clamp(r), clamp(g), clamp(b)]
        .map((v) => v.toString(16).padStart(2, "0"))
        .join("")
    );
  }

  function relLum(rgb: [number, number, number]): number {
    const f = (v: number) => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * f(rgb[0]) + 0.7152 * f(rgb[1]) + 0.0722 * f(rgb[2]);
  }

  function contrast(a: [number, number, number], b: [number, number, number]): number {
    const l1 = relLum(a);
    const l2 = relLum(b);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  }

  function mixRgb(
    a: [number, number, number],
    b: [number, number, number],
    t: number,
  ): [number, number, number] {
    return [
      a[0] + (b[0] - a[0]) * t,
      a[1] + (b[1] - a[1]) * t,
      a[2] + (b[2] - a[2]) * t,
    ];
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

  const dims = $derived(DIM_MAP[size] ?? DIM_MAP.md);
  const fallbackSeed = $derived((domain || name || platformId || "A").trim().toLowerCase());
  const baseHex = $derived(
    resolvedSpec?.brand_color || FALLBACK_PALETTE[hashString(fallbackSeed) % FALLBACK_PALETTE.length],
  );

  const fallbackLetter = $derived.by(() => {
    const clean = (name || domain || platformId || "A")
      .replace(/^https?:\/\//i, "")
      .replace(/^www\./i, "")
      .trim();
    return clean.charAt(0).toUpperCase() || "A";
  });

  const palette = $derived.by(() => {
    const rgb = hexToRgb(baseHex);
    const lum = relLum(rgb);
    const isDarkTheme = mobileState.theme === "dark";

    if (isDarkTheme) {
      // 深色主题：极暗品牌给暖象牙高对比底板；其余给清晰深炭器物底板并保障前景 >= 5.0:1
      if (lum < 0.12) {
        return {
          bg: "#ECE6D8",
          fg: "#161512",
          border: "rgba(255, 248, 235, 0.28)",
        };
      }
      const plateRgb: [number, number, number] = [44, 40, 34]; // #2C2822 (vs #131210 surface >= 1.35:1)
      let fgRgb = rgb;
      // 若品牌色在深炭底上对比度不足 5.0，沿暖白方向线性提亮至清晰锐利
      for (let t = 0.15; t <= 0.85 && contrast(fgRgb, plateRgb) < 5.2; t += 0.1) {
        fgRgb = mixRgb(rgb, [248, 244, 236], t);
      }
      return {
        bg: "#2C2822",
        fg: rgbToHex(fgRgb[0], fgRgb[1], fgRgb[2]),
        border: "rgba(255, 248, 235, 0.18)",
      };
    }

    // 日间暖宣纸主题：
    // 1. 极暗品牌（GitHub/Notion/Apple/X）用压印暖纸实底 + 深墨图标
    if (lum < 0.12) {
      return {
        bg: "#DDD5C5",
        fg: "#1A1815",
        border: "rgba(26, 24, 21, 0.24)",
      };
    }
    // 2. 极亮品牌（如亮黄）用实心品牌底 + 深墨图标
    if (lum > 0.62) {
      return {
        bg: baseHex,
        fg: "#1A1815",
        border: "rgba(26, 24, 21, 0.22)",
      };
    }
    // 3. 彩色品牌用高饱和实心品牌底板 + 纯白图标（必要时微压暗底色保障白字 >= 4.6:1）
    const whiteRgb: [number, number, number] = [255, 255, 255];
    let solidBg = rgb;
    for (let t = 0.1; t <= 0.65 && contrast(whiteRgb, solidBg) < 4.6; t += 0.08) {
      solidBg = mixRgb(rgb, [18, 16, 14], t);
    }
    return {
      bg: rgbToHex(solidBg[0], solidBg[1], solidBg[2]),
      fg: "#FFFFFF",
      border: "rgba(26, 24, 21, 0.14)",
    };
  });

  const ariaLabel = $derived(resolvedSpec?.display_name || name || domain || platformId || "Platform");
</script>

<span
  class="mbb-badge"
  style="
    width: {dims.box}px;
    height: {dims.box}px;
    border-radius: {dims.radius}px;
    background-color: {palette.bg};
    color: {palette.fg};
    border: 1px solid {palette.border};
  "
  role="img"
  aria-label={ariaLabel}
  title={ariaLabel}
  data-brand-logo="true"
  data-platform-id={resolvedSpec?.id ?? "fallback"}
>
  {#if resolvedSpec}
    <svg
      width={dims.svg}
      height={dims.svg}
      viewBox={resolvedSpec.logo_viewbox ?? "0 0 24 24"}
      fill="none"
      shape-rendering="geometricPrecision"
      aria-hidden="true"
    >
      <path d={resolvedSpec.logo_svg_path} fill="currentColor" />
    </svg>
  {:else}
    <span class="mbb-letter" style="font-size: {dims.font}px;">{fallbackLetter}</span>
  {/if}
</span>

<style>
  .mbb-badge {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    flex-shrink: 0;
    user-select: none;
    line-height: 1;
  }

  .mbb-letter {
    font-weight: 800;
    letter-spacing: -0.02em;
    line-height: 1;
  }
</style>
