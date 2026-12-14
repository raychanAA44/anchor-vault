<!-- Anchor Vault v0.8 · R6.3b 轻量化原地编辑与历史版本回溯 (VaultInlineEditor)
     - 核心字段（账号名、登录标识、主密码、原始登录名、备注）支持点击编辑微图标或双击原地编辑
     - Enter / 失焦即保存并自动写入 vaultStore.quickFieldHistory
     - 内置紧凑历史时间轴微面板（由顶栏「历史」钮开关），支持一键复制旧值
-->
<script lang="ts">
  import { onMount } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import { clipboardLease, claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import {
    vaultStore,
    updateEntityField,
    getAccountFieldHistory,
    type EditableAccountField,
  } from "../../stores/vaultStore.svelte";
  import { formatMaskedValue } from "../../vault/masking";
  import VaultIcon from "../VaultIcon.svelte";
  import type { QuickAddAccountRecord } from "../../types";

  let {
    account,
    historyOpen = $bindable(false),
    onSaved,
  }: {
    account: QuickAddAccountRecord;
    historyOpen?: boolean;
    onSaved?: (fieldLabel: string) => void;
  } = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  let editingField = $state<EditableAccountField | null>(null);
  let draftValue = $state("");
  let savedFlash = $state<string | null>(null);

  const noteValue = $derived(vaultStore.recoveryNotes[account.id] ?? "");
  const historyRows = $derived(getAccountFieldHistory(account.id));

  $effect(() => {
    // 切换账号时退出编辑态
    void account.id;
    editingField = null;
  });

  $effect(() => {
    if (fullMaskBlocked && editingField === "password_value") {
      cancelEdit();
    }
  });

  onMount(() =>
    registerDirtyGuard(
      "inline-editor",
      zh ? "原地编辑" : "Inline edit",
      () => editingField !== null,
    ),
  );

  function startEdit(field: EditableAccountField, currentVal: string) {
    if (fullMaskBlocked && field === "password_value") {
      showToast(
        zh
          ? "全防窥态已阻断编辑明文密码（PRIVACY_MASK_BLOCKED）"
          : "Blocked in full privacy mask (PRIVACY_MASK_BLOCKED)",
      );
      return;
    }
    editingField = field;
    draftValue = currentVal;
  }

  function cancelEdit() {
    editingField = null;
  }

  function commitEdit(field: EditableAccountField, label: string) {
    if (editingField !== field) return;
    const trimmed = draftValue.trim();
    const changed = updateEntityField(account.id, field, trimmed);
    editingField = null;
    if (changed) {
      savedFlash = field;
      onSaved?.(label);
      setTimeout(() => {
        if (savedFlash === field) savedFlash = null;
      }, 1600);
    }
  }

  function onInputKeydown(e: KeyboardEvent, field: EditableAccountField, label: string) {
    if (e.key === "Enter") {
      e.preventDefault();
      commitEdit(field, label);
    } else if (e.key === "Escape") {
      e.preventDefault();
      cancelEdit();
    }
  }

  function copyVal(leaseKey: string, val: string, label: string) {
    if (fullMaskBlocked) {
      showToast(
        zh
          ? "全防窥态已阻断明文复制（PRIVACY_MASK_BLOCKED）"
          : "Blocked in full privacy mask (PRIVACY_MASK_BLOCKED)",
      );
      return;
    }
    if (!val) return;
    try { navigator.clipboard?.writeText(val); } catch {}
    claimClipboardLease(leaseKey, 30_000, label);
  }
</script>

<div class="vie-root" data-inline-editor="true">
  <!-- 账号名称 -->
  <div class="vie-row" data-field-row="display_name">
    <span class="vie-k">{zh ? "账号称呼" : "Account"}</span>
    <div class="vie-v-wrap">
      {#if editingField === "display_name"}
        <input
          type="text"
          class="vie-input"
          data-inline-input="display_name"
          bind:value={draftValue}
          onblur={() => commitEdit("display_name", zh ? "账号称呼" : "Account")}
          onkeydown={(e) => onInputKeydown(e, "display_name", zh ? "账号称呼" : "Account")}
        />
      {:else}
        <span
          class="vie-v"
          role="button"
          tabindex="0"
          ondblclick={() => startEdit("display_name", account.display_name)}
          onkeydown={(e) => e.key === "Enter" && startEdit("display_name", account.display_name)}
        >
          {account.display_name}
        </span>
        {#if savedFlash === "display_name"}
          <span class="vie-saved">{zh ? "已保存" : "Saved"}</span>
        {/if}
        <button
          type="button"
          class="vie-icon-btn"
          data-inline-edit-field="display_name"
          aria-label={zh ? "编辑账号称呼" : "Edit account name"}
          onclick={() => startEdit("display_name", account.display_name)}
        >
          <VaultIcon name="edit" size={12} />
        </button>
      {/if}
    </div>
  </div>

  <!-- 登录标识 -->
  <div class="vie-row" data-field-row="login_identifier">
    <span class="vie-k">{zh ? "登录标识" : "Login"}</span>
    <div class="vie-v-wrap">
      {#if editingField === "login_identifier"}
        <input
          type="text"
          class="vie-input f-mono"
          data-inline-input="login_identifier"
          bind:value={draftValue}
          onblur={() => commitEdit("login_identifier", zh ? "登录标识" : "Login")}
          onkeydown={(e) => onInputKeydown(e, "login_identifier", zh ? "登录标识" : "Login")}
        />
      {:else}
        <span
          class="vie-v f-mono"
          role="button"
          tabindex="0"
          ondblclick={() => startEdit("login_identifier", account.login_identifier ?? "")}
          onkeydown={(e) => e.key === "Enter" && startEdit("login_identifier", account.login_identifier ?? "")}
        >
          {account.login_identifier
            ? formatMaskedValue(
                account.login_identifier,
                account.login_identifier.includes("@") ? "email" : "phone",
                appState.maskingMode,
              )
            : "—"}
        </span>
        {#if savedFlash === "login_identifier"}
          <span class="vie-saved">{zh ? "已保存" : "Saved"}</span>
        {/if}
        {#if account.login_identifier}
          <button
            type="button"
            class="vie-icon-btn"
            class:copied={clipboardLease.activeId === `vie:login:${account.id}`}
            aria-label={zh ? "复制登录标识" : "Copy login"}
            disabled={fullMaskBlocked}
            onclick={() => copyVal(`vie:login:${account.id}`, account.login_identifier!, zh ? "登录标识" : "Login")}
          >
            {#if clipboardLease.activeId === `vie:login:${account.id}`}
              <span class="f-mono vie-sec">{clipboardLease.remainingSec}s</span>
            {:else}
              <VaultIcon name="copy" size={12} />
            {/if}
          </button>
        {/if}
        <button
          type="button"
          class="vie-icon-btn"
          data-inline-edit-field="login_identifier"
          aria-label={zh ? "编辑登录标识" : "Edit login"}
          onclick={() => startEdit("login_identifier", account.login_identifier ?? "")}
        >
          <VaultIcon name="edit" size={12} />
        </button>
      {/if}
    </div>
  </div>

  <!-- 主密码 -->
  {#if account.auth_method !== "sso"}
    <div class="vie-row" data-field-row="password_value">
      <span class="vie-k">{account.auth_method === "passkey" ? (zh ? "备用密码" : "Backup Password") : (zh ? "主密码" : "Password")}</span>
      <div class="vie-v-wrap">
        {#if editingField === "password_value"}
          <input
            type="text"
            class="vie-input f-mono"
            data-inline-input="password_value"
            bind:value={draftValue}
            onblur={() => commitEdit("password_value", account.auth_method === "passkey" ? (zh ? "备用密码" : "Backup Password") : (zh ? "主密码" : "Password"))}
            onkeydown={(e) => onInputKeydown(e, "password_value", account.auth_method === "passkey" ? (zh ? "备用密码" : "Backup Password") : (zh ? "主密码" : "Password"))}
          />
        {:else}
          <span
            class="vie-v f-mono"
            role="button"
            tabindex="0"
            ondblclick={() => startEdit("password_value", account.password_value ?? "")}
            onkeydown={(e) => e.key === "Enter" && startEdit("password_value", account.password_value ?? "")}
          >
            {account.password_value
              ? formatMaskedValue(account.password_value, "password", appState.maskingMode)
              : "••••••••"}
          </span>
          {#if savedFlash === "password_value"}
            <span class="vie-saved">{zh ? "已保存" : "Saved"}</span>
          {/if}
          {#if account.password_value}
            <button
              type="button"
              class="vie-icon-btn"
              class:copied={clipboardLease.activeId === `vie:pwd:${account.id}`}
              aria-label={zh ? "复制主密码" : "Copy password"}
              disabled={fullMaskBlocked}
              onclick={() => copyVal(`vie:pwd:${account.id}`, account.password_value!, zh ? "主密码" : "Password")}
            >
              {#if clipboardLease.activeId === `vie:pwd:${account.id}`}
                <span class="f-mono vie-sec">{clipboardLease.remainingSec}s</span>
              {:else}
                <VaultIcon name="key" size={12} />
              {/if}
            </button>
          {/if}
          <button
            type="button"
            class="vie-icon-btn"
            data-inline-edit-field="password_value"
            aria-label={zh ? "编辑主密码" : "Edit password"}
            disabled={fullMaskBlocked}
            onclick={() => startEdit("password_value", account.password_value ?? "")}
          >
            <VaultIcon name="edit" size={12} />
          </button>
        {/if}
      </div>
    </div>
  {/if}

  <!-- 原始登录名 -->
  <div class="vie-row" data-field-row="original_login_id">
    <span class="vie-k">{zh ? "原始登录名" : "Original ID"}</span>
    <div class="vie-v-wrap">
      {#if editingField === "original_login_id"}
        <input
          type="text"
          class="vie-input f-mono"
          data-inline-input="original_login_id"
          bind:value={draftValue}
          onblur={() => commitEdit("original_login_id", zh ? "原始登录名" : "Original ID")}
          onkeydown={(e) => onInputKeydown(e, "original_login_id", zh ? "原始登录名" : "Original ID")}
        />
      {:else}
        <span
          class="vie-v f-mono"
          role="button"
          tabindex="0"
          ondblclick={() => startEdit("original_login_id", account.original_login_id ?? "")}
          onkeydown={(e) => e.key === "Enter" && startEdit("original_login_id", account.original_login_id ?? "")}
        >
          {account.original_login_id || "—"}
        </span>
        {#if savedFlash === "original_login_id"}
          <span class="vie-saved">{zh ? "已保存" : "Saved"}</span>
        {/if}
        <button
          type="button"
          class="vie-icon-btn"
          data-inline-edit-field="original_login_id"
          aria-label={zh ? "编辑原始登录名" : "Edit original login"}
          onclick={() => startEdit("original_login_id", account.original_login_id ?? "")}
        >
          <VaultIcon name="edit" size={12} />
        </button>
      {/if}
    </div>
  </div>

  <!-- 备注 -->
  <div class="vie-row" data-field-row="note">
    <span class="vie-k">{zh ? "备注" : "Note"}</span>
    <div class="vie-v-wrap">
      {#if editingField === "note"}
        <input
          type="text"
          class="vie-input"
          data-inline-input="note"
          bind:value={draftValue}
          placeholder={zh ? "添加备注，Enter 保存" : "Add note, Enter to save"}
          onblur={() => commitEdit("note", zh ? "备注" : "Note")}
          onkeydown={(e) => onInputKeydown(e, "note", zh ? "备注" : "Note")}
        />
      {:else}
        <span
          class="vie-v note"
          role="button"
          tabindex="0"
          ondblclick={() => startEdit("note", noteValue)}
          onkeydown={(e) => e.key === "Enter" && startEdit("note", noteValue)}
        >
          {noteValue || (zh ? "点击补充备注" : "Click to add note")}
        </span>
        {#if savedFlash === "note"}
          <span class="vie-saved">{zh ? "已保存" : "Saved"}</span>
        {/if}
        <button
          type="button"
          class="vie-icon-btn"
          data-inline-edit-field="note"
          aria-label={zh ? "编辑备注" : "Edit note"}
          onclick={() => startEdit("note", noteValue)}
        >
          <VaultIcon name="edit" size={12} />
        </button>
      {/if}
    </div>
  </div>

  <!-- 紧凑历史版本回溯面板 -->
  {#if historyOpen}
    <div class="vie-history" data-history-panel="true">
      <div class="vie-hist-head">
        <span>{zh ? `字段变更历史 (${historyRows.length})` : `Field History (${historyRows.length})`}</span>
        <button type="button" class="vie-hist-close" onclick={() => { historyOpen = false; }}>
          {zh ? "收起" : "Close"}
        </button>
      </div>
      {#if historyRows.length === 0}
        <div class="vie-hist-empty">{zh ? "暂无字段变更记录" : "No changes recorded yet"}</div>
      {:else}
        <div class="vie-hist-list">
          {#each historyRows.slice(0, 8) as row (row.id)}
            <div class="vie-hist-row" data-history-entry={row.id}>
              <div class="vie-hist-meta">
                <span class="vie-hist-field">{row.field_label}</span>
                <span class="vie-hist-date f-mono">{row.changed_at.slice(0, 10)}</span>
              </div>
              <div class="vie-hist-vals">
                <span class="vie-hist-old f-mono">
                  {row.kind === "password"
                    ? formatMaskedValue(row.old_value, "password", appState.maskingMode)
                    : row.old_value || "—"}
                </span>
                <span class="vie-hist-arr">→</span>
                <span class="vie-hist-new f-mono">
                  {row.kind === "password"
                    ? formatMaskedValue(row.new_value, "password", appState.maskingMode)
                    : row.new_value || "—"}
                </span>
                {#if row.old_value}
                  <button
                    type="button"
                    class="vie-icon-btn"
                    title={zh ? "复制旧值" : "Copy old value"}
                    onclick={() => copyVal(`vie:hist:${row.id}`, row.old_value, row.field_label)}
                  >
                    <VaultIcon name="copy" size={11} />
                  </button>
                {/if}
              </div>
            </div>
          {/each}
        </div>
      {/if}
    </div>
  {/if}
</div>

<style>
  .vie-root {
    border-radius: 0;
    background: transparent;
    border: none;
  }

  .vie-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    min-height: 42px;
    padding: 9px 8px;
    margin: 0 -8px;
    border-radius: var(--r-control, 7px);
    border-bottom: 1px solid var(--l-1);
    transition: background-color 140ms ease;
  }
  .vie-row:hover {
    background: var(--hov);
  }
  .vie-row:last-child { border-bottom: none; }

  .vie-k {
    font-size: 12px;
    color: var(--muted);
    flex-shrink: 0;
  }
  .vie-v-wrap {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 6px;
    min-width: 0;
    flex: 1;
  }
  .vie-v {
    font-size: 12.5px;
    color: var(--t-1);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    cursor: text;
    max-width: 340px;
  }
  .vie-v.note {
    color: var(--t-2);
    font-size: 12px;
  }

  .vie-input {
    width: 100%;
    max-width: 340px;
    padding: 4px 9px;
    border-radius: 6px;
    border: 1px solid var(--gold);
    background: var(--bg-2);
    color: var(--t-1);
    font-size: 12.5px;
    outline: none;
  }
  :global([data-theme="light"]) .vie-input {
    background: #FFFFFF;
  }

  .vie-saved {
    font-size: 10.5px;
    color: var(--ok);
    flex-shrink: 0;
  }

  .vie-icon-btn {
    width: 24px;
    height: 24px;
    border-radius: var(--r-micro, 5px);
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    display: inline-flex;
    align-items: center;
    justify-content: center;
    cursor: pointer;
    flex-shrink: 0;
    opacity: 0.28;
    transition: opacity 140ms ease, color 140ms ease, background-color 140ms ease, border-color 140ms ease;
  }
  .vie-row:hover .vie-icon-btn,
  .vie-row:focus-within .vie-icon-btn,
  .vie-hist-row:hover .vie-icon-btn,
  .vie-icon-btn.copied {
    opacity: 1;
  }
  .vie-icon-btn:hover {
    color: var(--t-1);
    background: rgba(255, 255, 255, 0.06);
    border-color: var(--l-2);
  }
  :global([data-theme="light"]) .vie-icon-btn:hover {
    background: rgba(26, 25, 23, 0.06);
  }
  .vie-icon-btn.copied {
    width: auto;
    padding: 0 6px;
    color: var(--ok);
    border-color: rgba(34, 197, 94, 0.3);
    background: rgba(34, 197, 94, 0.08);
  }
  .vie-sec { font-size: 10px; }

  /* Compact history drawer */
  .vie-history {
    margin-top: 8px;
    border-radius: var(--r-surface, 10px);
    border: 1px solid var(--l-1);
    background: var(--bg-2);
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  :global([data-theme="light"]) .vie-history {
    background: #F3EEE2;
  }
  .vie-hist-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-2);
  }
  .vie-hist-close {
    border: none;
    background: transparent;
    color: var(--gold);
    font-size: 11px;
    cursor: pointer;
  }
  .vie-hist-empty {
    font-size: 11.5px;
    color: var(--muted);
  }
  .vie-hist-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .vie-hist-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    font-size: 11px;
    padding: 5px 8px;
    border-radius: 6px;
    background: var(--bg-1);
  }
  .vie-hist-meta {
    display: flex;
    align-items: center;
    gap: 7px;
  }
  .vie-hist-field { color: var(--t-1); font-weight: 500; }
  .vie-hist-date { color: var(--muted); font-size: 10.5px; }
  .vie-hist-vals {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .vie-hist-old { color: var(--muted); text-decoration: line-through; max-width: 110px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .vie-hist-arr { color: var(--gold); }
  .vie-hist-new { color: var(--t-1); max-width: 110px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
</style>
