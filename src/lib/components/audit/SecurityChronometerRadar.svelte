<!-- Anchor Vault v0.8 · R7-B 瑞士天文台表盘风格 6 轴秩序收束雷达（SecurityChronometerRadar）
     - 纯本地内联 SVG（shape-rendering="geometricPrecision"），零外链，零 backdrop-filter
     - 映射 6 条本地确定性规则轴：密码强度 / 跨站复用 / 支付卡效期 / 档案隔离 / 找回备援 / 多因护盾
     - 风险轴向圆心内收并标注精密微点；处置或修复后平滑向外复位至满格正六边形
     - 双主题光学分流：Dark 暖金 #CAA862 / Light 青铜 #73500E；支持 prefers-reduced-motion 静态降级
-->
<script lang="ts">
  import type { AnchorThemeMode } from "../../shared-ux/shared-tokens";

  export interface RadarAxisPoint {
    ruleId: string;
    labelZh: string;
    labelEn: string;
    /** 0.28 (high risk pulled inward) .. 1.0 (healthy full perimeter) */
    integrity: number;
    needsActionCount: number;
    hasHighRisk: boolean;
  }

  let {
    axes,
    score = 100,
    needsActionCount = 0,
    statusLabel = "",
    theme = "dark",
    lang = "zh",
  }: {
    axes: RadarAxisPoint[];
    score?: number;
    needsActionCount?: number;
    statusLabel?: string;
    theme?: AnchorThemeMode;
    lang?: "zh" | "en";
  } = $props();

  const zh = $derived(lang === "zh");
  const isLight = $derived(theme === "light");
  const isEquilibrium = $derived(needsActionCount === 0);

  const CX = 160;
  const CY = 128;
  const OUTER_R = 74;
  const RINGS = [0.34, 0.67, 1.0];

  const TICKS = Array.from({ length: 36 }, (_, i) => {
    const angle = (i * 10 - 90) * (Math.PI / 180);
    const major = i % 6 === 0;
    const r1 = OUTER_R + (major ? 4 : 5.5);
    const r2 = OUTER_R + 9.5;
    return {
      x1: CX + Math.cos(angle) * r1,
      y1: CY + Math.sin(angle) * r1,
      x2: CX + Math.cos(angle) * r2,
      y2: CY + Math.sin(angle) * r2,
      major,
    };
  });

  const axisCount = $derived(Math.max(3, axes.length));

  function polar(idx: number, ratio: number, count: number): { x: number; y: number } {
    const angle = (idx * (360 / count) - 90) * (Math.PI / 180);
    return {
      x: CX + Math.cos(angle) * OUTER_R * ratio,
      y: CY + Math.sin(angle) * OUTER_R * ratio,
    };
  }

  function polyPoints(ratio: number, count: number): string {
    return Array.from({ length: count }, (_, i) => {
      const p = polar(i, ratio, count);
      return `${p.x.toFixed(1)},${p.y.toFixed(1)}`;
    }).join(" ");
  }

  const normalizedAxes = $derived.by(() => {
    const list = axes;
    const count = Math.max(3, list.length);
    return list.map((ax, i) => {
      const clamped = Math.max(0.28, Math.min(1, ax.integrity));
      const pt = polar(i, clamped, count);
      const outer = polar(i, 1, count);
      const lbl = polar(i, 1.28, count);
      const sinVal = Math.sin((i * (360 / count) - 90) * (Math.PI / 180));
      const anchor =
        Math.abs(lbl.x - CX) < 12
          ? "middle"
          : lbl.x > CX
            ? "start"
            : "end";
      const dy = sinVal < -0.75 ? -4 : sinVal > 0.75 ? 10 : 4;
      return {
        ...ax,
        index: i,
        clamped,
        x: pt.x,
        y: pt.y,
        ox: outer.x,
        oy: outer.y,
        lx: lbl.x + (anchor === "start" ? 4 : anchor === "end" ? -4 : 0),
        ly: lbl.y + dy,
        anchor,
      };
    });
  });

  const dataPolygon = $derived(
    normalizedAxes.map((a) => `${a.x.toFixed(1)},${a.y.toFixed(1)}`).join(" "),
  );

  const accentStroke = $derived(
    isEquilibrium
      ? (isLight ? "#2E6F47" : "#4F9A6A")
      : (isLight ? "#73500E" : "#CAA862"),
  );
  const accentFill = $derived(
    isEquilibrium
      ? (isLight ? "rgba(46, 111, 71, 0.14)" : "rgba(79, 154, 106, 0.16)")
      : (isLight ? "rgba(115, 80, 14, 0.14)" : "rgba(202, 168, 98, 0.16)"),
  );
  const gridStroke = $derived(
    isLight ? "rgba(29, 27, 23, 0.16)" : "rgba(240, 236, 227, 0.13)",
  );
  const tickMajorStroke = $derived(
    isLight ? "rgba(115, 80, 14, 0.45)" : "rgba(202, 168, 98, 0.42)",
  );
  const tickMinorStroke = $derived(
    isLight ? "rgba(29, 27, 23, 0.18)" : "rgba(240, 236, 227, 0.16)",
  );
  const riskDotColor = $derived(isLight ? "#B91C1C" : "#E05252");
  const warnDotColor = $derived(isLight ? "#A16207" : "#E0A44B");
</script>

<div
  class="scr-wrap"
  class:is-eq={isEquilibrium}
  data-security-radar="true"
  data-radar-equilibrium={isEquilibrium ? "true" : "false"}
  data-radar-theme={theme}
>
  <svg
    class="scr-svg"
    viewBox="0 0 320 256"
    width="320"
    height="256"
    shape-rendering="geometricPrecision"
    role="img"
    aria-label={zh ? `本地安全 ${axisCount} 轴秩序雷达，评分 ${score}` : `Local ${axisCount}-axis security radar, score ${score}`}
  >
    <!-- 瑞士天文台精密刻度外环 -->
    <circle
      cx={CX}
      cy={CY}
      r={OUTER_R + 10}
      fill="none"
      stroke={gridStroke}
      stroke-width="0.75"
    />
    {#each TICKS as tk, ti (ti)}
      <line
        x1={tk.x1.toFixed(1)}
        y1={tk.y1.toFixed(1)}
        x2={tk.x2.toFixed(1)}
        y2={tk.y2.toFixed(1)}
        stroke={tk.major ? tickMajorStroke : tickMinorStroke}
        stroke-width={tk.major ? "1.1" : "0.7"}
      />
    {/each}

    <!-- 同心多边形校准网格 -->
    {#each RINGS as r, ri (ri)}
      <polygon
        points={polyPoints(r, axisCount)}
        fill="none"
        stroke={gridStroke}
        stroke-width={ri === 2 ? "1" : "0.75"}
        stroke-dasharray={ri === 2 ? undefined : "2.5 2.5"}
      />
    {/each}

    <!-- 6 轴径向刻度线 -->
    {#each normalizedAxes as ax (ax.ruleId)}
      <line
        x1={CX}
        y1={CY}
        x2={ax.ox.toFixed(1)}
        y2={ax.oy.toFixed(1)}
        stroke={gridStroke}
        stroke-width="0.75"
      />
    {/each}

    <!-- 秩序收束多边形 -->
    <polygon
      class="scr-poly"
      points={dataPolygon}
      fill={accentFill}
      stroke={accentStroke}
      stroke-width="1.65"
      stroke-linejoin="round"
    />

    <!-- 顶点风险微点 -->
    {#each normalizedAxes as ax (ax.ruleId)}
      {@const dotFill =
        ax.needsActionCount > 0
          ? (ax.hasHighRisk ? riskDotColor : warnDotColor)
          : accentStroke}
      <g
        class="scr-vertex"
        data-radar-axis={ax.ruleId}
        data-radar-integrity={ax.clamped.toFixed(2)}
        style={`transform: translate(${ax.x.toFixed(1)}px, ${ax.y.toFixed(1)}px);`}
      >
        {#if ax.needsActionCount > 0}
          <circle cx="0" cy="0" r="6" fill={dotFill} opacity="0.18" />
        {/if}
        <circle cx="0" cy="0" r={ax.needsActionCount > 0 ? "3.2" : "2.5"} fill={dotFill} />
      </g>
    {/each}

    <!-- 中心表盘读数 -->
    <circle
      cx={CX}
      cy={CY}
      r="24"
      fill={isLight ? "#F6F2E9" : "#151310"}
      stroke={accentStroke}
      stroke-width="1"
      opacity="0.96"
    />
    <text
      x={CX}
      y={CY + 3}
      text-anchor="middle"
      class="scr-score f-mono"
      fill={accentStroke}
    >
      {score}
    </text>
    <text
      x={CX}
      y={CY + 14}
      text-anchor="middle"
      class="scr-unit f-mono"
      fill={isLight ? "#5B5449" : "#9A9080"}
    >
      {zh ? "秩序" : "ORDER"}
    </text>

    <!-- 6 轴外沿标签 -->
    {#each normalizedAxes as ax (ax.ruleId)}
      <text
        x={ax.lx.toFixed(1)}
        y={ax.ly.toFixed(1)}
        text-anchor={ax.anchor}
        class="scr-lbl"
        class:has-risk={ax.needsActionCount > 0}
      >
        {zh ? ax.labelZh : ax.labelEn}{ax.needsActionCount > 0 ? ` (${ax.needsActionCount})` : ""}
      </text>
    {/each}
  </svg>

  {#if statusLabel}
    <div class="scr-caption" class:is-eq={isEquilibrium} data-radar-status-label>
      <span class="scr-cap-dot" aria-hidden="true"></span>
      <span>{statusLabel}</span>
    </div>
  {/if}
</div>

<style>
  .scr-wrap {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 6px;
    padding: 12px 10px 12px;
    background: transparent;
    border-bottom: 1px solid var(--l-1);
    position: relative;
  }
  :global([data-theme="light"]) .scr-wrap {
    background: transparent;
    border-bottom-color: var(--l-1);
  }

  .scr-svg {
    width: 100%;
    max-width: 320px;
    height: auto;
    display: block;
    overflow: visible;
  }

  .scr-poly {
    transition: opacity var(--av-t3, 260ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }

  .scr-vertex {
    transition:
      transform var(--av-t3, 260ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1)),
      opacity var(--av-t2, 165ms) var(--av-ease-settle, cubic-bezier(0.22, 1, 0.36, 1));
  }

  .scr-score {
    font-size: 14px;
    font-weight: 700;
    font-variant-numeric: tabular-nums;
  }

  .scr-unit {
    font-size: 10px;
    letter-spacing: 0.12em;
  }

  .scr-lbl {
    font-size: 10.5px;
    font-weight: 500;
    fill: var(--t-2);
    font-variant-numeric: tabular-nums;
  }
  .scr-lbl.has-risk {
    fill: var(--t-1);
    font-weight: 600;
  }

  .scr-caption {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-size: 11.5px;
    color: var(--t-2);
    padding: 4px 11px;
    border-radius: 7px;
    margin-top: 8px;
    border: none;
    background: var(--act);
  }
  .scr-caption.is-eq {
    color: var(--ok);
    background: color-mix(in srgb, var(--ok) 12%, transparent);
  }
  .scr-cap-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    background: var(--gold);
  }
  .scr-caption.is-eq .scr-cap-dot {
    background: var(--ok);
  }

  @media (prefers-reduced-motion: reduce) {
    .scr-poly,
    .scr-vertex {
      transition: none;
    }
  }
</style>
