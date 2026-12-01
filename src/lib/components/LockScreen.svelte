<!-- Anchor Vault v4.4 · 手动锁定覆盖层（S6）
     规格书 CH-14 的视觉入口；Phase 1 不接真实密码校验，解锁由 Rust 密钥模块接管。
-->
<script lang="ts">
  import { tick } from "svelte";
  import { appState, showToast } from "../stores/appState.svelte";
  import { t } from "../i18n";

  let password = $state("");
  let inputEl = $state<HTMLInputElement | null>(null);

  $effect(() => {
    if (appState.locked) {
      tick().then(() => inputEl?.focus());
    }
  });

  function unlock() {
    if (!password.trim()) {
      inputEl?.focus();
      return;
    }
    appState.locked = false;
    password = "";
    showToast(t("lock_unlocked_toast"));
  }
</script>

{#if appState.locked}
  <div class="lock-screen" role="dialog" aria-modal="true" aria-label={t("lock_title")}>
    <div class="lock-plate">
      <div class="lock-brand">
        <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
          <path d="M4 3H17L20 6V21H4V3Z" stroke="var(--gold)" stroke-width="1.5"/>
          <circle cx="12" cy="12" r="2.6" stroke="var(--t-1)" stroke-width="1.3"/>
        </svg>
        <span>Anchor Vault</span>
      </div>

      <div class="lock-icon" aria-hidden="true">
        <svg width="30" height="34" viewBox="0 0 30 34" fill="none">
          <rect x="3" y="14" width="24" height="17" rx="1.5" stroke="var(--gold)" stroke-width="1.4"/>
          <path d="M8 14V10a7 7 0 0 1 14 0v4" stroke="var(--gold)" stroke-width="1.4"/>
          <circle cx="15" cy="22" r="2" stroke="var(--t-2)" stroke-width="1.2"/>
          <path d="M15 24v3" stroke="var(--t-2)" stroke-width="1.2"/>
        </svg>
      </div>

      <h1>{t("lock_title")}</h1>
      <p class="lock-desc f-mono">{t("lock_desc")}</p>

      <div class="lock-input-wrap">
        <input
          bind:this={inputEl}
          class="lock-input f-mono"
          type="password"
          bind:value={password}
          placeholder={t("lock_placeholder")}
          onkeydown={(e) => { if (e.key === "Enter") unlock(); }}
        />
        <button class="lock-btn" onclick={unlock}>{t("lock_unlock")}</button>
      </div>

      <div class="lock-note f-mono">{t("lock_note")}</div>
    </div>
  </div>
{/if}

<style>
  .lock-screen {
    position: fixed; inset: 0; z-index: 240;
    display: flex; align-items: center; justify-content: center;
    background: var(--bg-0);
  }
  .lock-plate {
    width: 380px; display: flex; flex-direction: column; align-items: center;
    padding: 34px 30px 28px;
    border: 1px solid var(--l-g); background: var(--bg-1);
  }
  .lock-brand {
    align-self: flex-start; display: flex; align-items: center; gap: 7px;
    font-size: 12px; font-weight: 600; color: var(--t-2); letter-spacing: 0.06em;
    margin-bottom: 26px;
  }
  .lock-icon { margin-bottom: 12px; }
  .lock-plate h1 { font-size: 20px; font-weight: 600; color: var(--t-1); letter-spacing: 0.04em; }
  .lock-desc { font-size: 9px; color: var(--t-4); text-align: center; line-height: 1.6; margin-top: 5px; }
  .lock-input-wrap { display: flex; width: 100%; margin-top: 24px; border: 1px solid var(--l-2); background: var(--bg-in); }
  .lock-input-wrap:focus-within { border-color: var(--gold); }
  .lock-input {
    flex: 1; border: none; background: transparent; color: var(--t-1);
    font-size: 12px; padding: 8px 10px; outline: none;
  }
  .lock-input::placeholder { color: var(--t-4); }
  .lock-btn {
    border: none; border-left: 1px solid var(--l-g); background: var(--act);
    color: var(--gold); font-family: var(--font-serif); font-size: 11.5px;
    padding: 0 14px; cursor: pointer;
  }
  .lock-btn:hover { background: var(--hov); }
  .lock-note { font-size: 8.5px; color: var(--t-4); text-align: center; line-height: 1.5; margin-top: 12px; }
</style>
