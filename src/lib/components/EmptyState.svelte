<!-- Anchor Vault v0.6 · 居中仪式感空状态与 3 步横向引导台（P2-01） -->
<script lang="ts">
  import { appState, openQuickAdd, skipEmptyStage, type Page } from "../stores/appState.svelte";
  import { openImportWizard, requestVaultCreate } from "../stores/navigationStore.svelte";

  let { view }: { view: Page } = $props();

  const zh = $derived(appState.lang === "zh");

  function openVaultCreate(): void {
    skipEmptyStage();
    requestVaultCreate();
  }

  function openMailHub(): void {
    skipEmptyStage();
    appState.page = "mail";
  }

  function openImport(): void {
    skipEmptyStage();
    openImportWizard();
  }

  function openRegister(): void {
    skipEmptyStage();
    appState.page = "register";
  }

  function handleQuickAdd(): void {
    skipEmptyStage();
    openQuickAdd();
  }

  function handleSkipToHome(): void {
    skipEmptyStage();
    appState.page = "overview";
  }
</script>

<div class="empty-stage av-stagger-enter">
  <div class="es-center">
    <!-- 1px 暗金 SVG 描边徽标（450ms 勾勒动效） -->
    <div class="es-emblem" aria-hidden="true">
      <svg width="56" height="56" viewBox="0 0 56 56" fill="none">
        <rect class="av-emblem-path" x="7" y="7" width="42" height="42" rx="3" stroke="var(--gold)" stroke-width="1"/>
        <polygon class="av-emblem-path" points="28,14 42,28 28,42 14,28" stroke="var(--l-g)" stroke-width="1"/>
        <circle class="av-emblem-path" cx="28" cy="28" r="4" stroke="var(--gold)" stroke-width="1.2"/>
      </svg>
    </div>

    <h1 class="es-title">
      {#if view === "mail"}
        {zh ? "邮箱中枢尚未接入通道" : "No mail channels connected"}
      {:else if view === "graph"}
        {zh ? "关联图谱尚未展开" : "Relation graph ready"}
      {:else if view === "register"}
        {zh ? "开始你的第一笔注册档案" : "Start your first registration"}
      {:else}
        {zh ? "欢迎进入离线加密金库" : "Welcome to your offline vault"}
      {/if}
    </h1>

    <p class="es-desc">
      {zh
        ? "所有身份、卡片与凭据仅在本机加密落盘。按以下三步，快速建立第一套隔离资产体系。"
        : "Every identity, card, and credential stays encrypted locally. Follow three steps to set up your first isolated profile."}
    </p>

    <div class="es-quick-bar">
      <button
        type="button"
        class="btn btn-xs btn-gold"
        data-empty-quick-add="true"
        title={zh ? "极速录入首条凭据" : "Quickly add your first credential"}
        onclick={handleQuickAdd}
      >{zh ? "速录凭据" : "Quick Add"}</button>
      <button
        type="button"
        class="btn btn-xs"
        data-empty-skip="true"
        title={zh ? "跳过引导，直接进入工作台" : "Skip onboarding and enter workspace"}
        onclick={handleSkipToHome}
      >{zh ? "跳过浏览" : "Skip"}</button>
    </div>

    <!-- 3 步横向引导卡，每步均可直接点击 -->
    <div class="es-steps" role="list">
      <button class="es-step-card" onclick={openVaultCreate}>
        <div class="es-step-top">
          <span class="es-step-num f-mono">01</span>
          <span class="es-step-arrow f-mono">→</span>
        </div>
        <strong class="es-step-title">{zh ? "录入首套身份与卡片" : "Add first identity & card"}</strong>
        <span class="es-step-sub">{zh ? "打开结构化录入抽屉，建立邮箱、身份与银行卡底座" : "Open structured drawer to add identity, email & card"}</span>
      </button>

      <div class="es-step-card es-step-split">
        <div class="es-step-top">
          <span class="es-step-num f-mono">02</span>
          <span class="es-step-arrow f-mono">→</span>
        </div>
        <strong class="es-step-title">{zh ? "接入收件邮箱或批量导入" : "Connect mail or import vault"}</strong>
        <span class="es-step-sub">{zh ? "接入只读收件通道收验证码，或从 1Password / Bitwarden 迁入" : "Connect read-only mail or migrate from 1Password / CSV"}</span>
        <div class="es-step-mini-actions">
          <button class="btn btn-xs" onclick={openMailHub}>{zh ? "接入邮箱" : "Mail Hub"}</button>
          <button class="btn btn-xs btn-gold" onclick={openImport}>{zh ? "批量导入" : "Import"}</button>
        </div>
      </div>

      <button class="es-step-card" onclick={openRegister}>
        <div class="es-step-top">
          <span class="es-step-num f-mono">03</span>
          <span class="es-step-arrow f-mono">→</span>
        </div>
        <strong class="es-step-title">{zh ? "进入注册台完成首单" : "Complete first registration"}</strong>
        <span class="es-step-sub">{zh ? "自动拼装六大槽位与习惯口令，一键成单并生成关联图谱" : "Assemble six slots with habit password and commit cleanly"}</span>
      </button>
    </div>
  </div>
</div>

<style>
  .empty-stage {
    flex: 1;
    min-height: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 2.15rem 2.46rem;
    background: var(--bg-0);
    overflow-y: auto;
  }

  .es-center {
    width: min(880px, 100%);
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 1.08rem;
  }

  .es-emblem {
    width: 56px;
    height: 56px;
    display: flex;
    align-items: center;
    justify-content: center;
    margin-bottom: 4px;
  }

  .es-title {
    font-family: var(--font-serif);
    font-size: 1.54rem;
    font-weight: 600;
    color: var(--t-1);
    letter-spacing: 0.04em;
  }

  .es-desc {
    max-width: 540px;
    font-size: 0.96rem;
    color: var(--t-3);
    line-height: 1.65;
  }

  .es-quick-bar {
    display: flex;
    align-items: center;
    justify-content: center;
    flex-wrap: wrap;
    gap: 0.62rem;
    margin-top: 0.15rem;
  }

  .es-steps {
    width: 100%;
    margin-top: 1.08rem;
    display: grid;
    grid-template-columns: repeat(3, minmax(0, 1fr));
    gap: 1.08rem;
  }

  .es-step-card {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    text-align: left;
    gap: 0.62rem;
    padding: 1.23rem 1.38rem;
    background: var(--bg-1);
    border: 1px solid var(--l-1);
    border-radius: 10px;
    cursor: pointer;
    transition: border-color 180ms var(--ease-vault), transform 180ms var(--ease-vault), background-color 180ms var(--ease-vault);
  }

  .es-step-card:hover {
    border-color: var(--l-g);
    background: var(--bg-2);
    transform: translateY(-2px);
  }

  .es-step-split {
    cursor: default;
  }

  .es-step-top {
    width: 100%;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }

  .es-step-num {
    font-size: 0.925rem;
    color: var(--gold);
    letter-spacing: 0.08em;
  }

  .es-step-arrow {
    font-size: 0.925rem;
    color: var(--t-4);
    transition: transform 160ms var(--ease-vault), color 160ms var(--ease-vault);
  }

  .es-step-card:hover .es-step-arrow {
    color: var(--gold);
    transform: translateX(3px);
  }

  .es-step-title {
    font-family: var(--font-serif);
    font-size: 1.08rem;
    font-weight: 600;
    color: var(--t-1);
  }

  .es-step-sub {
    font-size: 0.925rem;
    color: var(--t-3);
    line-height: 1.55;
  }

  .es-step-mini-actions {
    margin-top: auto;
    padding-top: 0.46rem;
    display: flex;
    align-items: center;
    gap: 0.62rem;
  }

  @media (max-width: 820px) {
    .es-steps {
      grid-template-columns: 1fr;
    }
  }
</style>
