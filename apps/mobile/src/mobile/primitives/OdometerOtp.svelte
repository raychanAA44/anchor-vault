<script lang="ts">
  /**
   * 稳态 TOTP 动态码原语（M4-A · 消除 DRIFT-03 滚动 TOTP 违规）
   * 内部直接委托至共享 @anchor/shared-ui CountdownNumber，6 位主数字零抖动、仅以高锐度 SVG 弧环指示剩余秒数。
   */
  import { CountdownNumber } from "@anchor/shared-ui";
  import { mobileState } from "@mobile/stores/mobileState.svelte";

  let {
    code = "649218",
    remainingSec = 24,
    totalSec = 30,
    masked = false,
  }: {
    code?: string;
    remainingSec?: number;
    totalSec?: number;
    masked?: boolean;
  } = $props();

  const displayCode = $derived.by(() => {
    if (masked) return "••• •••";
    const digits = code.replace(/\s+/g, "").slice(0, 6);
    return digits.length === 6 ? `${digits.slice(0, 3)} ${digits.slice(3)}` : digits;
  });
</script>

<span class="inline-flex items-center" data-otp-code-display>
  <CountdownNumber
    value={displayCode}
    {remainingSec}
    periodSec={totalSec}
    ringSize={26}
    density="touch"
    theme={mobileState.theme}
    class="text-[17px] mono"
  />
</span>
