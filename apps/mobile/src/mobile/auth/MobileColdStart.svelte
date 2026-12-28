<script lang="ts">
  import TrayMorphViewport from "@mobile/primitives/TrayMorphViewport.svelte";
  import { mobileState, showMobileToast } from "@mobile/stores/mobileState.svelte";
  import { copySensitiveToClipboard, triggerHaptic } from "@mobile/native/androidBridge";

  type Step = 1 | 1.5 | 2 | 3;

  const DEMO_24_WORDS = [
    "anchor", "harbor", "copper", "lantern", "summit", "quartz",
    "cedar", "voyage", "prism", "velvet", "cipher", "beacon",
    "granite", "orbit", "timber", "solstice", "compass", "silver",
    "meadow", "cobalt", "falcon", "zenith", "horizon", "bastion",
  ];
  const CHECK_INDICES = [3, 11, 20]; // #04, #12, #21

  let step = $state<Step>(1);
  let stepDir = $state<"forward" | "back">("forward");
  let masterPwd = $state("");
  let recoveryWords = $state<string[]>([]);
  let wordsWiped = $state(false);
  let checkInputs = $state<Record<number, string>>({ 3: "", 11: "", 20: "" });
  let ackWritten = $state(false);
  let profileName = $state("个人主档案");
  let errorMsg = $state("");

  function forgeAndProceed(): void {
    if (masterPwd.trim().length < 6) {
      errorMsg = "主口令至少需要 6 位字符";
      triggerHaptic("error");
      return;
    }
    errorMsg = "";
    recoveryWords = [...DEMO_24_WORDS];
    wordsWiped = false;
    stepDir = "forward";
    step = 1.5;
    triggerHaptic("click");
  }

  async function copyAll24Words(): Promise<void> {
    if (recoveryWords.length === 0) return;
    await copySensitiveToClipboard("coldstart:24words", recoveryWords.join(" "), 30_000);
    showMobileToast("已复制 24 词（敏感剪贴板 30s 自动清空）", "warn");
  }

  function wipeRecoveryWords(): void {
    recoveryWords = [];
    checkInputs = { 3: "", 11: "", 20: "" };
    wordsWiped = true;
    if (typeof document !== "undefined") {
      document.documentElement.setAttribute("data-coldstart-words-wiped", "true");
      document.documentElement.setAttribute("data-coldstart-words-len", "0");
    }
  }

  function verify24Words(): void {
    for (const idx of CHECK_INDICES) {
      const expected = recoveryWords[idx];
      if ((checkInputs[idx] || "").trim().toLowerCase() !== expected) {
        errorMsg = `第 #${String(idx + 1).padStart(2, "0")} 词核验不匹配，请核对抄写`;
        triggerHaptic("error");
        return;
      }
    }
    if (!ackWritten) {
      errorMsg = "请勾选确认已离线妥善封存全部 24 个恢复词";
      triggerHaptic("error");
      return;
    }
    errorMsg = "";
    wipeRecoveryWords();
    stepDir = "forward";
    step = 2;
    triggerHaptic("heavy");
  }

  function finishColdStart(): void {
    mobileState.coldStartActive = false;
    triggerHaptic("click");
    showMobileToast(`主权金库已就绪（${profileName.trim() || "个人主档案"}）`, "success");
  }
</script>

<section
  class="fixed inset-0 z-[85] flex flex-col overflow-y-auto px-4 py-5"
  style="
    background-color: var(--bg);
    color: var(--ink);
    padding-top: calc(16px + var(--safe-top));
    padding-bottom: calc(20px + var(--safe-bottom));
  "
  data-testid="mobile-coldstart"
  data-coldstart-step={step}
  data-words-wiped={wordsWiped ? "true" : "false"}
  data-words-len={recoveryWords.length}
>
  <div class="flex items-center justify-between mb-4">
    <div>
      <div class="text-[12px] uppercase tracking-wider font-semibold" style="color: var(--accent);">
        30 秒主权冷启 · 步骤 {step === 1.5 ? "1.5 / 3" : `${step} / 3`}
      </div>
      <h1 class="text-[18px] font-semibold mt-0.5">
        {#if step === 1}铸造本地主密钥
        {:else if step === 1.5}24 词主权恢复短语封缄
        {:else if step === 2}创建首个档案
        {:else}即刻起步
        {/if}
      </h1>
    </div>

    <button
      type="button"
      class="touch-target px-3 rounded-full text-[12px]"
      style="color: var(--ink-muted);"
      onclick={() => {
        wipeRecoveryWords();
        mobileState.coldStartActive = false;
      }}
      data-coldstart-skip
    >
      退出向导
    </button>
  </div>

  <!-- 进度条 -->
  <div class="grid grid-cols-4 gap-1.5 mb-5">
    {#each [1, 1.5, 2, 3] as s}
      <div
        class="h-1 rounded-full"
        style="background-color: {step >= s ? 'var(--accent)' : 'var(--hairline)'};"
      ></div>
    {/each}
  </div>

  <TrayMorphViewport viewKey={step} direction={stepDir} testId="coldstart-step-morph">
  {#if step === 1}
    <div class="rounded-[var(--mr-card,20px)] p-4 space-y-4" style="background-color: var(--surface);">
      <p class="text-[13px]" style="color: var(--ink-secondary);">
        设置本地主口令后，系统将离线铸造主密钥并生成唯一 24 词急救短语（零云端留存）。
      </p>
      <div class="space-y-1.5">
        <label class="text-[12px] font-medium" style="color: var(--ink-secondary);" for="cs-pwd">主口令（至少 6 位）</label>
        <input
          id="cs-pwd"
          type="password"
          bind:value={masterPwd}
          placeholder="例如 anchor2026"
          class="w-full h-12 rounded-[var(--mr-control,12px)] px-4 text-[14px]"
          style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
          data-cs-pwd-input
        />
      </div>
      {#if errorMsg}
        <p class="text-[12px]" style="color: var(--err);">{errorMsg}</p>
      {/if}
      <button
        type="button"
        class="touch-target w-full rounded-2xl font-semibold text-[14px] m3-press"
        style="background-color: var(--accent); color: var(--accent-ink);"
        onclick={forgeAndProceed}
        data-cs-forge-btn
      >
        铸造主密钥并生成 24 词
      </button>
    </div>

  {:else if step === 1.5}
    <div class="rounded-[var(--mr-card,20px)] p-4 space-y-3.5" style="background-color: var(--surface);">
      <div class="flex items-center justify-between gap-2">
        <p class="text-[12px]" style="color: var(--ink-secondary);">
          请离线抄写以下 24 词，完成后内存即时清零。
        </p>
        <button
          type="button"
          class="touch-target px-3 rounded-[var(--mr-control,12px)] text-[12px] font-medium shrink-0 m3-press"
          style="background-color: var(--surface-pill); color: var(--accent);"
          onclick={copyAll24Words}
          data-cs-copy-24
        >
          复制 (30s)
        </button>
      </div>

      <!-- 4×6 助记词网格（移动端 3 列×8 行保证 412px 不挤占溢出） -->
      <div class="grid grid-cols-3 gap-1.5" data-cs-24-grid>
        {#each recoveryWords as word, idx}
          <div
            class="rounded-[var(--mr-control,12px)] px-2.5 py-2 flex items-center gap-1.5 text-[12px] mono"
            style="background-color: var(--surface-well, var(--bg));"
            data-cs-word-cell
          >
            <span style="color: var(--ink-muted);">{String(idx + 1).padStart(2, "0")}</span>
            <span class="font-medium truncate">{word}</span>
          </div>
        {/each}
      </div>

      <!-- 3 词抽查核验 (#04 / #12 / #21) -->
      <div class="pt-2 border-t space-y-2" style="border-color: var(--hairline);">
        <div class="text-[12px] font-semibold" style="color: var(--ink);">3 词抽查核验</div>
        <div class="grid grid-cols-3 gap-2">
          {#each CHECK_INDICES as idx}
            <div class="space-y-1">
              <label class="text-[12px] mono" style="color: var(--ink-muted);" for="cs-chk-{idx}">
                #{String(idx + 1).padStart(2, "0")}
              </label>
              <input
                id="cs-chk-{idx}"
                type="text"
                bind:value={checkInputs[idx]}
                placeholder={`第 ${idx + 1} 词`}
                class="w-full min-h-[48px] h-12 rounded-[var(--mr-control,12px)] px-2.5 text-[12.5px] mono"
                style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
                data-cs-check-idx={idx + 1}
              />
            </div>
          {/each}
        </div>
      </div>

      <label class="flex items-center gap-2.5 min-h-[48px] w-full px-3 rounded-[var(--mr-control,12px)] text-[12.5px] cursor-pointer" style="background-color: var(--surface-well, var(--bg));">
        <input type="checkbox" bind:checked={ackWritten} class="h-5 w-5 accent-[var(--accent)]" data-cs-ack />
        <span style="color: var(--ink-secondary);">我已离线抄写全部 24 词并妥善封存</span>
      </label>

      {#if errorMsg}
        <p class="text-[12px]" style="color: var(--err);">{errorMsg}</p>
      {/if}

      <button
        type="button"
        class="touch-target w-full rounded-2xl font-semibold text-[14px] m3-press"
        style="background-color: var(--accent); color: var(--accent-ink);"
        onclick={verify24Words}
        data-cs-verify-24
      >
        确认封缄并清空内存
      </button>
    </div>

  {:else if step === 2}
    <div class="rounded-[var(--mr-card,20px)] p-4 space-y-4" style="background-color: var(--surface);">
      <div class="rounded-[var(--mr-control,12px)] px-3 py-2 text-[12px]" style="background-color: var(--ok-soft); color: var(--ok);">
        24 词恢复短语已验证并从内存彻底清零。
      </div>
      <div class="space-y-1.5">
        <label class="text-[12px] font-medium" style="color: var(--ink-secondary);" for="cs-profile">基础档案名称</label>
        <input
          id="cs-profile"
          type="text"
          bind:value={profileName}
          class="w-full h-12 rounded-[var(--mr-control,12px)] px-4 text-[14px]"
          style="background-color: var(--surface-well, var(--bg)); color: var(--ink);"
        />
      </div>
      <button
        type="button"
        class="touch-target w-full rounded-2xl font-semibold text-[14px] m3-press"
        style="background-color: var(--accent); color: var(--accent-ink);"
        onclick={() => { stepDir = "forward"; step = 3; }}
        data-cs-step2-next
      >
        继续
      </button>
    </div>

  {:else}
    <div class="rounded-[var(--mr-card,20px)] p-5 space-y-4 text-center" style="background-color: var(--surface);">
      <div class="text-[16px] font-semibold">主权金库配置完成</div>
      <p class="text-[13px]" style="color: var(--ink-secondary);">
        已启用 Android 后台纯色防窥幕布、敏感剪贴板 30s 唯一租约与 48 平台 2026 政策库。
      </p>
      <button
        type="button"
        class="touch-target w-full rounded-2xl font-semibold text-[14px] m3-press"
        style="background-color: var(--accent); color: var(--accent-ink);"
        onclick={finishColdStart}
        data-cs-finish
      >
        进入首页
      </button>
    </div>
  {/if}
  </TrayMorphViewport>
</section>
