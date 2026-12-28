/**
 * Anchor Vault Mobile · M00 Physics v1.0 离手结算弹簧与渐近阻尼纯函数
 * 零外部依赖：渐近橡胶带 + 欠阻尼解析误差方程 19 点 CSS linear() 采样。
 */

/** M00 冻结移动端弹簧参数（stiffness / damping / mass） */
const SPRING_K = 340;
const SPRING_C = 28;
const SPRING_M = 1;

const LINEAR_SAMPLES = 19;
const SETTLE_BAND = 0.015;
const MIN_DURATION_MS = 220;
const MAX_DURATION_MS = 360;

const OMEGA_N = Math.sqrt(SPRING_K / SPRING_M);
const ZETA = SPRING_C / (2 * Math.sqrt(SPRING_K * SPRING_M));
const OMEGA_D = OMEGA_N * Math.sqrt(1 - ZETA * ZETA);

/**
 * 渐近阻尼橡胶带（彻底取代 log1p 硬墙）。
 * 初段斜率 = coefficient，位移单调趋近 dimension，永不越界。
 */
export function computeAsymptoticRubberBand(
  rawOvershootPx: number,
  dimension = 120,
  coefficient = 0.55,
): number {
  if (!Number.isFinite(rawOvershootPx) || rawOvershootPx === 0) return 0;
  const sign = Math.sign(rawOvershootPx);
  const magnitude = Math.abs(rawOvershootPx);
  const dim = Math.max(1, dimension);
  const coef = Math.max(0.01, coefficient);
  return sign * dim * (1 - 1 / (1 + (magnitude * coef) / dim));
}

/**
 * 欠阻尼解析误差方程（t 单位为秒）：
 * y(t) / y0 = e^(-ζωn t) · [cos(ωd t) + ((u0 + ζωn) / ωd) · sin(ωd t)]
 * 其中 u0 = y'(0) / y0 为归一化初速（1/s，正值代表远离目标）。
 */
function displacementRatio(tSec: number, u0: number): number {
  const decay = Math.exp(-ZETA * OMEGA_N * tSec);
  const phase = OMEGA_D * tSec;
  return decay * (Math.cos(phase) + ((u0 + ZETA * OMEGA_N) / OMEGA_D) * Math.sin(phase));
}

function roundSample(value: number): string {
  const rounded = Math.round(value * 10000) / 10000;
  return String(Object.is(rounded, -0) ? 0 : rounded);
}

/**
 * 离手速度弹簧：k = 340, c = 28, m = 1（ωn = 18.439, ζ = 0.7593，零初速微咬合 2.56%）。
 * velocityPxPerMs 为正表示朝目标方向运动，负值代表反向甩出。
 * 返回 CSS linear(...) 19 点采样曲线与夹限在 [220, 360]ms 的时长（严守 <= T4 = 360ms）。
 */
export function buildVelocitySpringLinear(
  distancePx: number,
  velocityPxPerMs: number,
): { easing: string; durationMs: number } {
  const safeDistance = Number.isFinite(distancePx) && distancePx !== 0 ? Math.abs(distancePx) : 1;
  const safeVelocity = Number.isFinite(velocityPxPerMs) ? velocityPxPerMs : 0;
  // px/ms -> px/s 归一化初速（1/s），正速度朝目标 → u0 为负（远离目标位移收敛）
  const u0 = (-safeVelocity * 1000) / safeDistance;

  // 从 1.2s 反向扫描最后一次越出 ±1.5% 误差带的时间点，作为自然沉降时长
  let settleMs = MIN_DURATION_MS;
  for (let t = 1200; t >= 0; t -= 1) {
    if (Math.abs(displacementRatio(t / 1000, u0)) > SETTLE_BAND) {
      settleMs = t + 10;
      break;
    }
  }
  const durationMs = Math.max(MIN_DURATION_MS, Math.min(MAX_DURATION_MS, Math.round(settleMs)));

  const samples: string[] = [];
  for (let i = 0; i < LINEAR_SAMPLES; i += 1) {
    const tSec = ((i / (LINEAR_SAMPLES - 1)) * durationMs) / 1000;
    if (i === 0) {
      samples.push("0");
    } else if (i === LINEAR_SAMPLES - 1) {
      samples.push("1");
    } else {
      samples.push(roundSample(1 - displacementRatio(tSec, u0)));
    }
  }

  return { easing: `linear(${samples.join(", ")})`, durationMs };
}
