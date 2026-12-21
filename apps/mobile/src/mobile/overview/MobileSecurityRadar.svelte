<script lang="ts">
  /**
   * Anchor Vault Mobile · M4-B 6-Axis Precision Chronometer Security Radar
   *
   * Portrait 412px pure inline SVG:
   * - shape-rendering="geometricPrecision", all strokes >= 1.5px, all labels >= 12px
   * - 6 deterministic rules matching PC R7-B
   * - Dark Obsidian Ink-Gold vs Light Warm Linen high-contrast optical split
   * - Pure transform / opacity transitions with prefers-reduced-motion static fallback
   */

  export interface MobileRadarAxisMetric {
    rule: string;
    label: string;
    integrity: number; // 0..1
    activeCount: number;
    hasHigh: boolean;
  }

  let {
    axes = [],
    score = 100,
    equilibrium = false,
    statusLabel = "",
    theme = "dark",
  }: {
    axes: MobileRadarAxisMetric[];
    score: number;
    equilibrium: boolean;
    statusLabel: string;
    theme?: "dark" | "light";
  } = $props();

  const CX = 180;
  const CY = 132;
  const R_MAX = 72;
  const R_BEZEL = 84;
  const R_LABEL = 104;

  const isLight = $derived(theme === "light");
  const accentColor = $derived(
    equilibrium
      ? isLight
        ? "#1D6B42"
        : "#5DB882"
      : isLight
        ? "#73500E"
        : "#CAA862",
  );
  const gridColor = $derived(isLight ? "rgba(26, 24, 21, 0.14)" : "rgba(242, 238, 229, 0.14)");
  const bezelColor = $derived(isLight ? "rgba(26, 24, 21, 0.22)" : "rgba(242, 238, 229, 0.22)");
  const fillWash = $derived(
    equilibrium
      ? isLight
        ? "rgba(29, 107, 66, 0.16)"
        : "rgba(93, 184, 130, 0.18)"
      : isLight
        ? "rgba(115, 80, 14, 0.14)"
        : "rgba(202, 168, 98, 0.16)",
  );
  const labelColor = $derived(isLight ? "#141210" : "#EAE6DF");
  const riskHighColor = $derived(isLight ? "#B52A2A" : "#E05A5A");
  const riskWarnColor = $derived(isLight ? "#8C5808" : "#DDA346");

  function polar(angleDeg: number, radius: number): { x: number; y: number } {
    const rad = ((angleDeg - 90) * Math.PI) / 180;
    return {
      x: Number((CX + Math.cos(rad) * radius).toFixed(2)),
      y: Number((CY + Math.sin(rad) * radius).toFixed(2)),
    };
  }

  const normalizedAxes = $derived.by(() => {
    const list = axes.slice(0, 6);
    return list.map((ax, i) => {
      const angle = i * 60;
      const clamped = Math.max(0.24, Math.min(1, ax.integrity));
      const pt = polar(angle, R_MAX * clamped);
      const outer = polar(angle, R_MAX);
      const labelPos = polar(angle, R_LABEL);
      const anchor =
        angle === 0 || angle === 180
          ? "middle"
          : angle > 0 && angle < 180
            ? "start"
            : "end";
      const dx = angle === 0 || angle === 180 ? 0 : angle < 180 ? 4 : -4;
      const dy = angle === 0 ? -4 : angle === 180 ? 12 : 4;
      return {
        ...ax,
        angle,
        pt,
        outer,
        labelX: Number((labelPos.x + dx).toFixed(2)),
        labelY: Number((labelPos.y + dy).toFixed(2)),
        anchor,
      };
    });
  });

  const polygonPoints = $derived(
    normalizedAxes.map((a) => `${a.pt.x},${a.pt.y}`).join(" "),
  );

  const rings = [0.35, 0.68, 1].map((ratio) => {
    const pts = Array.from({ length: 6 }, (_, i) => {
      const p = polar(i * 60, R_MAX * ratio);
      return `${p.x},${p.y}`;
    }).join(" ");
    return { ratio, pts };
  });

  // 24 precision chronometer bezel ticks (stroke-width >= 1.5px for M3.5 zero-thin-stroke compliance)
  const bezelTicks = Array.from({ length: 24 }, (_, i) => {
    const angle = i * 15;
    const major = i % 4 === 0;
    const p1 = polar(angle, major ? R_BEZEL - 5 : R_BEZEL - 2.5);
    const p2 = polar(angle, R_BEZEL);
    return { x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y, major };
  });
</script>

<div
  class="rounded-[var(--mr-card,20px)] px-3 pt-2.5 pb-3 space-y-1.5"
  style="
    background-color: var(--surface-elevated);
  "
  data-mobile-security-radar="true"
  data-radar-equilibrium={equilibrium ? "true" : "false"}
>
  <svg
    viewBox="0 0 360 264"
    width="100%"
    height="244"
    class="block mx-auto max-w-[360px]"
    shape-rendering="geometricPrecision"
    role="img"
    aria-label="六轴本地安全秩序雷达"
  >
    <!-- 精密时计外圈刻度 -->
    <circle
      cx={CX}
      cy={CY}
      r={R_BEZEL}
      fill="none"
      stroke={bezelColor}
      stroke-width="1.5"
    />
    {#each bezelTicks as tick}
      <line
        x1={tick.x1}
        y1={tick.y1}
        x2={tick.x2}
        y2={tick.y2}
        stroke={tick.major ? accentColor : bezelColor}
        stroke-width={tick.major ? "1.8" : "1.5"}
        stroke-linecap="round"
      />
    {/each}

    <!-- 六边形同心网格 -->
    {#each rings as ring}
      <polygon
        points={ring.pts}
        fill="none"
        stroke={gridColor}
        stroke-width="1.5"
      />
    {/each}

    <!-- 六条径向轴线 -->
    {#each normalizedAxes as ax (ax.rule)}
      <line
        x1={CX}
        y1={CY}
        x2={ax.outer.x}
        y2={ax.outer.y}
        stroke={gridColor}
        stroke-width="1.5"
      />
    {/each}

    <!-- 数据多边形 -->
    <polygon
      points={polygonPoints}
      fill={fillWash}
      stroke={accentColor}
      stroke-width="2"
      stroke-linejoin="round"
      class="mr-poly"
    />

    <!-- 六轴顶点 + 标签（严格 >= 12px） -->
    {#each normalizedAxes as ax (ax.rule)}
      {@const dotColor =
        ax.activeCount === 0
          ? accentColor
          : ax.hasHigh
            ? riskHighColor
            : riskWarnColor}
      <circle
        cx={ax.pt.x}
        cy={ax.pt.y}
        r={ax.activeCount > 0 ? "4.5" : "3.5"}
        fill={dotColor}
        stroke={isLight ? "#F5F1E8" : "#141417"}
        stroke-width="1.5"
        data-radar-axis={ax.rule}
        data-radar-integrity={ax.integrity.toFixed(2)}
      />
      <text
        x={ax.labelX}
        y={ax.labelY}
        text-anchor={ax.anchor}
        fill={ax.activeCount > 0 ? dotColor : labelColor}
        font-size="12"
        font-weight={ax.activeCount > 0 ? "700" : "600"}
        data-radar-axis-label={ax.rule}
      >
        {ax.activeCount > 0 ? `${ax.label} (${ax.activeCount})` : ax.label}
      </text>
    {/each}

    <!-- 中心表盘秩序读数 -->
    <circle
      cx={CX}
      cy={CY}
      r="24"
      fill={isLight ? "#F5F1E8" : "#111114"}
      stroke={accentColor}
      stroke-width="1.6"
    />
    <text
      x={CX}
      y={CY + 1}
      text-anchor="middle"
      fill={accentColor}
      font-size="17"
      font-weight="700"
      class="mono"
      data-radar-score
    >
      {score}
    </text>
    <text
      x={CX}
      y={CY + 15}
      text-anchor="middle"
      fill={isLight ? "#4A443C" : "#B0ABA2"}
      font-size="12"
      font-weight="600"
    >
      秩序
    </text>
  </svg>

  <div class="flex justify-center">
    <span
      class="inline-flex items-center gap-1.5 rounded-[6px] px-3 py-1 text-[12px] font-semibold"
      style="
        background-color: {equilibrium ? 'var(--ok-soft)' : 'var(--surface)'};
        color: {equilibrium ? 'var(--ok)' : 'var(--ink-secondary)'};
      "
      data-radar-status-label
    >
      <span
        class="h-2 w-2 rounded-full shrink-0"
        style="background-color: {equilibrium ? 'var(--ok)' : accentColor};"
      ></span>
      <span>{statusLabel}</span>
    </span>
  </div>
</div>

<style>
  .mr-poly {
    transition: opacity 220ms cubic-bezier(0.22, 1, 0.36, 1);
  }
  @media (prefers-reduced-motion: reduce) {
    .mr-poly {
      transition: none;
    }
  }
</style>
