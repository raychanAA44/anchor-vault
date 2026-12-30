<!-- Anchor Vault · 首页日用凭据轻量新建浮层（Wi-Fi / 门禁 PIN / 路由器 / 设备口令）
     红线：纯 Svelte 5 Runes、零 raw-HTML 注入、零 localStorage、零 backdrop-blur、零 Emoji、零 transition: all -->
<script lang="ts">
  import { appState, showToast } from "../../stores/appState.svelte";
  import { upsertEssentialAsync } from "../../stores/vault/v6SeedsAndCrud.svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import type { EssentialCredential, EssentialCredentialKind, WifiSecurityType } from "../../types";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";

  let {
    open = false,
    profileId = "prof_main",
    onClose,
    onCreated,
  }: {
    open?: boolean;
    profileId?: string;
    onClose: () => void;
    onCreated?: (cred: EssentialCredential) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  let kind = $state<EssentialCredentialKind>("wifi");
  let label = $state("");
  let ssid = $state("");
  let wifiSecurity = $state<WifiSecurityType>("WPA");
  let secretValue = $state("");
  let location = $state("");
  let showSecret = $state(false);
  let submitting = $state(false);
  let errorMsg = $state("");

  const revealActive = $derived(!fullMaskBlocked && showSecret);
  const secretInputType = $derived(revealActive ? "text" : "password");
  const needsSecret = $derived(kind !== "wifi" || wifiSecurity !== "nopass");

  function clearDraft(): void {
    kind = "wifi";
    label = "";
    ssid = "";
    wifiSecurity = "WPA";
    secretValue = "";
    location = "";
    showSecret = false;
    errorMsg = "";
  }

  $effect(() => {
    if (open) {
      submitting = false;
      clearDraft();
    } else {
      secretValue = "";
      showSecret = false;
      errorMsg = "";
    }
  });

  $effect(() => {
    if (fullMaskBlocked && showSecret) {
      showSecret = false;
    }
  });

  $effect(() => {
    if (!open) return;
    const zhLabel = zh ? "新建日用凭据" : "Add Essential";
    const unregister = registerDirtyGuard(
      "essential-create-popover",
      zhLabel,
      () => Boolean(label.trim() || ssid.trim() || secretValue || location.trim()),
    );
    return () => unregister();
  });

  function closeClean(): void {
    clearDraft();
    onClose();
  }

  function handleBackdropClick(event: MouseEvent): void {
    if (event.target === event.currentTarget) closeClean();
  }

  function handleWindowKeydown(event: KeyboardEvent): void {
    if (!open) return;
    if (event.key === "Escape") {
      event.preventDefault();
      closeClean();
    }
  }

  async function handleSubmit(event: SubmitEvent): Promise<void> {
    event.preventDefault();
    if (submitting) return;
    errorMsg = "";

    const trimmedLabel = label.trim();
    if (!trimmedLabel) {
      errorMsg = zh ? "请填写名称" : "Name is required";
      return;
    }
    if (kind === "wifi" && !ssid.trim()) {
      errorMsg = zh ? "Wi-Fi 必须填写 SSID" : "SSID is required for Wi-Fi";
      return;
    }
    if (needsSecret && !secretValue.trim()) {
      errorMsg = zh ? "请填写凭据 / 密码" : "Secret is required";
      return;
    }

    submitting = true;
    const id = `ess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
    const locationValue = location.trim();
    const cred: EssentialCredential = {
      id,
      profile_id: profileId || "prof_main",
      kind,
      label: trimmedLabel,
      secret_value: secretValue,
      pinned_home: false,
      updated_at: new Date().toISOString(),
      ...(kind === "wifi" ? { ssid: ssid.trim(), wifi_security: wifiSecurity } : {}),
      ...(locationValue ? { ext_fields: { location: locationValue } } : {}),
    };

    try {
      const saved = await upsertEssentialAsync(cred);
      if (!saved) {
        errorMsg = zh ? "保存失败，未写入安全库" : "Save failed; not persisted";
        return;
      }
      showToast(
        zh ? `已新建日用凭据 · ${saved.label}` : `Essential created · ${saved.label}`,
      );
      clearDraft();
      onCreated?.(saved);
      onClose();
    } finally {
      submitting = false;
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if open}
  <!-- svelte-ignore a11y_click_events_have_key_events -->
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div
    class="ecp-overlay"
    role="dialog"
    tabindex="-1"
    aria-modal="true"
    aria-label={zh ? "新建日用凭据" : "Add Essential"}
    data-testid="essential-create-overlay"
    onclick={handleBackdropClick}
  >
    <form
      class="ecp-card"
      data-testid="essential-create-form"
      onsubmit={handleSubmit}
    >
      <header class="ecp-head">
        <div class="ecp-title">{zh ? "新建日用凭据" : "Add Essential"}</div>
        <button
          type="button"
          class="ecp-close"
          aria-label={zh ? "取消并关闭" : "Cancel and close"}
          data-testid="essential-create-cancel-x"
          onclick={closeClean}
        >
          ×
        </button>
      </header>

      <div class="ecp-body">
        <div class="ecp-field">
          <span class="ecp-label">{zh ? "类型" : "Type"}</span>
          <div class="ecp-seg" role="radiogroup" aria-label={zh ? "凭据类型" : "Credential type"}>
            {#each [
              { value: "wifi", zh: "Wi-Fi", en: "Wi-Fi" },
              { value: "pin", zh: "门禁 / PIN", en: "Door PIN" },
              { value: "router", zh: "路由器", en: "Router" },
              { value: "device", zh: "设备口令", en: "Device" },
            ] as option (option.value)}
              <button
                type="button"
                role="radio"
                aria-checked={kind === option.value}
                class="ecp-seg-btn"
                class:on={kind === option.value}
                data-testid={`essential-kind-${option.value}`}
                onclick={() => { kind = option.value as EssentialCredentialKind; }}
              >
                {zh ? option.zh : option.en}
              </button>
            {/each}
          </div>
        </div>

        <label class="ecp-field">
          <span class="ecp-label">{zh ? "名称" : "Name"} <span class="ecp-req">*</span></span>
          <input
            class="ecp-input"
            type="text"
            maxlength="128"
            autocomplete="off"
            spellcheck="false"
            data-testid="essential-input-label"
            placeholder={kind === "wifi"
              ? (zh ? "例如：家中主 Wi-Fi" : "e.g. Home Wi-Fi")
              : (zh ? "例如：工作室门禁" : "e.g. Studio door")}
            bind:value={label}
          />
        </label>

        {#if kind === "wifi"}
          <label class="ecp-field">
            <span class="ecp-label">SSID <span class="ecp-req">*</span></span>
            <input
              class="ecp-input f-mono"
              type="text"
              maxlength="128"
              autocomplete="off"
              spellcheck="false"
              data-testid="essential-input-ssid"
              bind:value={ssid}
            />
          </label>
          <div class="ecp-field">
            <span class="ecp-label">{zh ? "加密协议" : "Security"}</span>
            <AnchoredSelect
              class="ecp-input"
              size="sm"
              data-testid="essential-select-security"
              options={[
                { value: "WPA", label: "WPA / WPA2 / WPA3" },
                { value: "WEP", label: "WEP" },
                { value: "nopass", label: zh ? "无密码" : "Open (nopass)" },
              ]}
              value={wifiSecurity}
              ariaLabel={zh ? "加密协议" : "Security"}
              onchange={(v) => { wifiSecurity = v as WifiSecurityType; }}
            />
          </div>
        {/if}

        {#if needsSecret}
          <label class="ecp-field">
            <span class="ecp-label">
              {kind === "wifi" ? (zh ? "Wi-Fi 密码" : "Wi-Fi Password") : (zh ? "凭据 / 密码" : "Secret / Password")}
              <span class="ecp-req">*</span>
            </span>
            <span class="ecp-secret-row">
              <input
                class="ecp-input f-mono"
                type={secretInputType}
                autocomplete="new-password"
                spellcheck="false"
                data-testid="essential-input-secret"
                bind:value={secretValue}
              />
              <button
                type="button"
                class="ecp-eye"
                disabled={fullMaskBlocked}
                aria-label={revealActive ? (zh ? "隐藏明文" : "Hide secret") : (zh ? "显示明文" : "Show secret")}
                data-testid="essential-toggle-secret"
                onclick={() => { if (!fullMaskBlocked) showSecret = !showSecret; }}
              >
                {revealActive ? (zh ? "隐藏" : "Hide") : (zh ? "显示" : "Show")}
              </button>
            </span>
            {#if fullMaskBlocked}
              <span class="ecp-hint">{zh ? "公共防窥模式已锁定明文输入" : "Plaintext locked by privacy mask"}</span>
            {/if}
          </label>
        {/if}

        <label class="ecp-field">
          <span class="ecp-label">{zh ? "位置 / 备注" : "Location / Note"}</span>
          <input
            class="ecp-input"
            type="text"
            maxlength="160"
            autocomplete="off"
            spellcheck="false"
            data-testid="essential-input-location"
            placeholder={zh ? "可选，例如：二楼客厅" : "Optional, e.g. Living room"}
            bind:value={location}
          />
        </label>

        {#if errorMsg}
          <div class="ecp-error" role="alert" data-testid="essential-create-error">{errorMsg}</div>
        {/if}
      </div>

      <footer class="ecp-foot">
        <button
          type="button"
          class="ecp-btn"
          data-testid="essential-create-cancel"
          onclick={closeClean}
        >
          {zh ? "取消" : "Cancel"}
        </button>
        <button
          type="submit"
          class="ecp-btn ecp-btn-primary"
          disabled={submitting}
          data-testid="essential-create-submit"
        >
          {submitting ? (zh ? "保存中…" : "Saving…") : (zh ? "保存" : "Save")}
        </button>
      </footer>
    </form>
  </div>
{/if}

<style>
  .ecp-overlay {
    position: fixed;
    inset: 0;
    z-index: 60;
    display: flex;
    align-items: center;
    justify-content: center;
    padding: 24px;
    background: color-mix(in srgb, var(--bg-0) 82%, transparent);
  }

  .ecp-card {
    width: min(420px, 100%);
    max-height: 88vh;
    overflow: auto;
    border: 1px solid var(--l-g);
    border-radius: var(--r-surface, 10px);
    background: var(--bg-2);
    color: var(--t-1);
    box-shadow: 0 12px 32px color-mix(in srgb, var(--bg-0) 60%, transparent);
    display: flex;
    flex-direction: column;
  }

  .ecp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    height: 44px;
    padding: 0 14px;
    border-bottom: 1px solid var(--l-2);
    flex-shrink: 0;
  }

  .ecp-title {
    font-size: 13px;
    font-weight: 600;
    color: var(--t-1);
  }

  .ecp-close {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 26px;
    height: 26px;
    border: 1px solid transparent;
    border-radius: var(--r-control, 7px);
    background: transparent;
    color: var(--t-3);
    font-size: 16px;
    line-height: 1;
    cursor: pointer;
  }
  .ecp-close:hover {
    color: var(--t-1);
    background: var(--hov);
  }
  .ecp-close:focus-visible {
    outline: 2px solid var(--gold);
    outline-offset: 1px;
  }

  .ecp-body {
    display: flex;
    flex-direction: column;
    gap: 10px;
    padding: 14px;
  }

  .ecp-field {
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }

  .ecp-label {
    font-size: 11.5px;
    color: var(--t-2);
  }

  .ecp-req {
    color: var(--err);
  }

  .ecp-input {
    width: 100%;
    height: 32px;
    padding: 0 9px;
    border: 1px solid var(--l-2);
    border-radius: var(--r-control, 7px);
    background: var(--bg-in);
    color: var(--t-1);
    font-size: 12.5px;
    font-family: var(--font-sans);
    transition: border-color 120ms ease, background-color 120ms ease;
  }
  .ecp-input:hover {
    border-color: var(--l-g);
  }
  .ecp-input:focus-visible {
    outline: none;
    border-color: var(--gold);
  }
  .ecp-input:disabled {
    opacity: 0.6;
    cursor: not-allowed;
  }

  .ecp-seg {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 4px;
  }
  .ecp-seg-btn {
    height: 30px;
    padding: 0 4px;
    border: 1px solid var(--l-2);
    border-radius: var(--r-control, 7px);
    background: var(--bg-3);
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    transition: border-color 120ms ease, background-color 120ms ease, color 120ms ease;
  }
  .ecp-seg-btn:hover {
    border-color: var(--l-g);
    color: var(--t-1);
  }
  .ecp-seg-btn.on {
    border-color: var(--gold);
    color: var(--gold);
    background: var(--act);
    font-weight: 600;
  }
  .ecp-seg-btn:focus-visible {
    outline: 2px solid var(--gold);
    outline-offset: 1px;
  }

  .ecp-secret-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }

  .ecp-eye {
    height: 32px;
    padding: 0 10px;
    flex-shrink: 0;
    border: 1px solid var(--l-2);
    border-radius: var(--r-control, 7px);
    background: var(--bg-3);
    color: var(--t-2);
    font-size: 11.5px;
    cursor: pointer;
    transition: border-color 120ms ease, color 120ms ease, background-color 120ms ease;
  }
  .ecp-eye:hover:not(:disabled) {
    border-color: var(--l-g);
    color: var(--gold);
    background: var(--act);
  }
  .ecp-eye:disabled {
    opacity: 0.5;
    cursor: not-allowed;
  }
  .ecp-eye:focus-visible {
    outline: 2px solid var(--gold);
    outline-offset: 1px;
  }

  .ecp-hint {
    font-size: 11px;
    color: var(--t-3);
  }

  .ecp-error {
    padding: 7px 9px;
    border: 1px solid var(--err);
    border-radius: var(--r-control, 7px);
    background: var(--bg-3);
    color: var(--err);
    font-size: 11.5px;
  }

  .ecp-foot {
    display: flex;
    justify-content: flex-end;
    gap: 8px;
    padding: 10px 14px 12px;
    border-top: 1px solid var(--l-2);
    flex-shrink: 0;
  }

  .ecp-btn {
    height: 30px;
    padding: 0 14px;
    border: 1px solid var(--l-2);
    border-radius: var(--r-control, 7px);
    background: var(--bg-3);
    color: var(--t-1);
    font-size: 12px;
    cursor: pointer;
    transition: border-color 120ms ease, color 120ms ease, background-color 120ms ease;
  }
  .ecp-btn:hover:not(:disabled) {
    border-color: var(--l-g);
  }
  .ecp-btn:disabled {
    opacity: 0.55;
    cursor: not-allowed;
  }
  .ecp-btn:focus-visible {
    outline: 2px solid var(--gold);
    outline-offset: 1px;
  }

  .ecp-btn-primary {
    border-color: var(--gold);
    background: var(--gold);
    color: var(--gold-ink);
    font-weight: 600;
  }
  .ecp-btn-primary:hover:not(:disabled) {
    border-color: var(--gold);
    filter: brightness(1.06);
  }
</style>
