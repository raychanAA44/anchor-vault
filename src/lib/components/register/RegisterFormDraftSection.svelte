<!-- Anchor Vault · 注册中心辅助条与本会话入库/被动 OTP 坞（自 ViewRegister 拆薄） -->
<script lang="ts">
  import BrandLogo from "../shared/BrandLogo.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  export interface RecentCreatedItem {
    id: string;
    name: string;
    domain: string;
    login: string;
    isPaid?: boolean;
  }

  export interface PassiveOtpView {
    sender: string;
    hint: string;
    ttlSec: number;
  }

  let {
    zh,
    mode,
    emlImporting = false,
    recentCreated = [],
    passiveOtp = null,
    masked = false,
    otpCopied = false,
    clipboardRemainingSec = 0,
    onLoadLocalEml,
    onDismissNoMailTip,
    onOpenAccount,
    onOpenBilling,
    onCopyPassiveOtp,
  }: {
    zh: boolean;
    mode: "nomail" | "recent" | "otp";
    emlImporting?: boolean;
    recentCreated?: RecentCreatedItem[];
    passiveOtp?: PassiveOtpView | null;
    masked?: boolean;
    otpCopied?: boolean;
    clipboardRemainingSec?: number;
    onLoadLocalEml?: (ev: Event) => void;
    onDismissNoMailTip?: () => void;
    onOpenAccount?: (id: string) => void;
    onOpenBilling?: (id: string) => void;
    onCopyPassiveOtp?: () => void;
  } = $props();

  let emlInputEl = $state<HTMLInputElement | null>(null);
</script>

{#if mode === "nomail"}
  <div class="reg-nomail-lane" data-reg-no-mail-lane="true" role="status">
    <span class="reg-nomail-text">
      {zh
        ? "未配置邮箱也能直接排雷建档；收码时可随时拖入本地验证邮件"
        : "Pre-check & save works without email; drop a local verification email anytime"}
    </span>
    <input
      bind:this={emlInputEl}
      type="file"
      accept=".eml,message/rfc822"
      class="reg-nomail-file"
      onchange={(ev) => onLoadLocalEml?.(ev)}
    />
    <div class="reg-nomail-acts">
      <button
        type="button"
        class="btn btn-xs btn-gold"
        disabled={emlImporting}
        onclick={() => emlInputEl?.click()}
      >
        {emlImporting ? (zh ? "解析中" : "Loading") : (zh ? "导入邮件" : "Load Mail")}
      </button>
      <button
        type="button"
        class="btn btn-xs"
        onclick={() => onDismissNoMailTip?.()}
      >
        {zh ? "稍后绑定" : "Later"}
      </button>
    </div>
  </div>
{:else if mode === "recent" && recentCreated.length > 0}
  <aside class="reg-recent" aria-label={zh ? "本会话新入库" : "Recently Committed"}>
    <div class="rr-head">{zh ? "本会话新入库" : "Just Committed"}</div>
    <div class="rr-list">
      {#each recentCreated as item (item.id)}
        <div class="rr-item-wrap">
          <button
            type="button"
            class="rr-row"
            onclick={() => onOpenAccount?.(item.id)}
          >
            <BrandLogo domain={item.domain} name={item.name} size="xs" />
            <span class="rr-name">{item.name}</span>
            <span class="rr-login f-mono">{item.login}</span>
          </button>
          {#if item.isPaid}
            <button
              type="button"
              class="btn btn-xs rr-bill-btn"
              title={zh ? "前往订阅账本记录费用" : "Record billing in ledger"}
              onclick={() => onOpenBilling?.(item.id)}
            >
              {zh ? "记账" : "Billing"}
            </button>
          {/if}
        </div>
      {/each}
    </div>
  </aside>
{:else if mode === "otp"}
  <div class="reg-otp-dock" role="status" data-reg-passive-otp data-otp-active={passiveOtp ? "true" : "false"}>
    {#if passiveOtp}
      <div class="otp-dock-left">
        <span class="otp-dot" aria-hidden="true"></span>
        <span class="otp-dock-tag">{zh ? "被动 OTP 捕获" : "Passive OTP"}</span>
        <BrandLogo domain={passiveOtp.sender} name={passiveOtp.sender} size="xs" />
        <span class="otp-sender f-mono">{passiveOtp.sender}</span>
        <span class="otp-hint f-mono">{masked ? "••••••" : passiveOtp.hint}</span>
        <span class="otp-ttl f-mono">{passiveOtp.ttlSec}s</span>
      </div>
      <button
        type="button"
        class="otp-copy-btn"
        class:copied={otpCopied}
        onclick={() => onCopyPassiveOtp?.()}
        data-reg-otp-copy
      >
      {#if otpCopied}
        <span class="f-mono"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardRemainingSec}s</span>
      {:else}
        <VaultIcon name="copy" size={12} />
        <span>{zh ? "隐私复制" : "Copy OTP"}</span>
      {/if}
      </button>
    {:else}
      <div class="otp-dock-left">
        <span class="otp-dock-tag" style="color:var(--t-3);">{zh ? "被动 OTP 槽位就绪 · 等待收件箱验证码" : "Passive OTP dock ready · awaiting inbox code"}</span>
      </div>
    {/if}
  </div>
{/if}

<style>
  .reg-recent {
    padding: 12px 16px;
    border-radius: 10px;
    border: none;
    background: var(--bg-1);
    box-shadow: var(--dark-ridge);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  :global([data-theme="light"]) .reg-recent {
    box-shadow: 0 1px 2px rgba(26, 25, 23, 0.04);
  }
  .rr-head { font-size: 11px; font-weight: 600; color: var(--t-3); }
  .rr-list { display: flex; flex-wrap: wrap; gap: 6px; }
  .rr-row {
    display: inline-flex;
    align-items: center;
    gap: 7px;
    padding: 5px 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 11.5px;
    cursor: pointer;
    transition: background-color 140ms ease, border-color 140ms ease;
  }
  .rr-row:hover { background: var(--hov); border-color: var(--l-1); }
  .rr-login { font-size: 10.5px; color: var(--t-3); }
  .reg-otp-dock {
    flex-shrink: 0;
    height: 36px;
    padding: 0 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    background: var(--bg-0);
    border-top: 1px solid var(--l-1);
  }
  .otp-dock-left { display: inline-flex; align-items: center; gap: 8px; min-width: 0; }
  .otp-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--ok); flex-shrink: 0; }
  .otp-dock-tag { font-size: 11px; font-weight: 600; color: var(--gold); white-space: nowrap; }
  .otp-sender { font-size: 11.5px; color: var(--t-2); }
  .otp-hint { font-size: 12px; color: var(--t-1); letter-spacing: 0.06em; }
  .otp-ttl { font-size: 11px; color: var(--t-3); font-variant-numeric: tabular-nums; }
  .otp-copy-btn {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    height: 24px;
    padding: 0 10px;
    border-radius: 7px;
    border: 1px solid transparent;
    background: var(--act);
    color: var(--gold);
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
  }
  .otp-copy-btn.copied { color: var(--ok); background: color-mix(in srgb, var(--ok) 12%, transparent); }
  .reg-nomail-lane {
    margin-bottom: 14px;
    padding: 12px 14px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-2);
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .reg-nomail-text { font-size: 12px; line-height: 1.45; color: var(--t-2); flex: 1 1 240px; }
  .reg-nomail-acts { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .reg-nomail-file { display: none; }
  .rr-item-wrap { display: inline-flex; align-items: center; gap: 6px; }
  .rr-bill-btn {
    border: 1px solid var(--l-g);
    background: var(--act);
    color: var(--gold);
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    font-weight: 500;
    cursor: pointer;
    white-space: nowrap;
  }
  .rr-bill-btn:hover { background: color-mix(in srgb, var(--gold) 16%, transparent); }
</style>
