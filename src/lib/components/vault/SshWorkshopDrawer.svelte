<!-- Anchor Vault v0.9 Slice R2-3 · 无盘 SSH 工坊独立抽屉（零落盘生成 / SSHSIG 离线签名 / 锁屏清零 / 全防窥阻断） -->
<script lang="ts">
  import {
    appState,
    closeSshWorkshop,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import {
    vaultStore,
    generateSshKey,
    privateCopy,
    sshSign,
  } from "../../stores/vaultStore.svelte";
  import {
    clipboardLease,
    claimClipboardLease,
  } from "../../stores/clipboardLease.svelte";
  import {
    extractCompanionIpcError,
    getSshAgentStatus,
    setSshAgentEnabled,
  } from "../../ipc/companionBridge";
  import type {
    GenerateSshKeyResponse,
    SshAgentStatusDto,
    SshAlgorithm,
    SshSignResponse,
  } from "../../types";
  import VaultIcon from "../VaultIcon.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";

  const zh = $derived(appState.lang === "zh");
  const open = $derived(appState.sshWorkshopOpen);
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  let drawerEl = $state<HTMLElement | null>(null);

  $effect(() => {
    if (open && !appState.locked && !appState.privacyCurtainActive) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "ssh-workshop-drawer",
        containerEl: drawerEl,
        triggersStageRetreat: false,
        onRequestClose: () => { closeSshWorkshop(); },
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("ssh-workshop-drawer", tok);
      };
    }
  });

  let activeTab = $state<"generate" | "sign">("generate");

  // ---- 无盘生成态 ----
  let algorithm = $state<SshAlgorithm>("ed25519");
  let displayName = $state("");
  let comment = $state("");
  let generating = $state(false);
  let generatedResult = $state<GenerateSshKeyResponse | null>(null);

  // ---- SSHSIG 签名态 ----
  let selectedKeyId = $state("");
  let namespace = $state("anchor-vault");
  let signMessage = $state("");
  let signing = $state(false);
  let signResult = $state<SshSignResponse | null>(null);

  let errorText = $state<string | null>(null);

  // ---- 本地 OS SSH Agent 传输服务态（默认关闭，锁屏自动复位） ----
  let agentStatus = $state<SshAgentStatusDto | null>(null);
  let agentBusy = $state(false);

  async function refreshAgentStatus(): Promise<void> {
    try {
      agentStatus = await getSshAgentStatus(appState.locked);
    } catch {
      agentStatus = null;
    }
  }

  async function toggleSshAgent(): Promise<void> {
    if (agentBusy) return;
    errorText = null;
    const nextEnabled = !(agentStatus?.enabled ?? false);
    if (nextEnabled && appState.locked) {
      errorText = zh ? "金库已锁定，禁止启用本地 OS SSH Agent" : "Unlock vault before enabling OS SSH Agent";
      return;
    }
    agentBusy = true;
    try {
      agentStatus = await setSshAgentEnabled({ enabled: nextEnabled }, appState.locked);
      showToast(
        agentStatus.enabled
          ? (zh ? "本地 OS SSH Agent 已启用（仅本机管道/Socket）" : "Local OS SSH Agent enabled")
          : (zh ? "本地 OS SSH Agent 已停止" : "Local OS SSH Agent stopped"),
      );
    } catch (err) {
      errorText = extractCompanionIpcError(
        err,
        zh ? "切换本地 SSH Agent 状态失败" : "Failed to toggle OS SSH Agent",
      );
    } finally {
      agentBusy = false;
    }
  }

  $effect(() => {
    if (open && !appState.locked) {
      void refreshAgentStatus();
    } else if (appState.locked && agentStatus?.enabled) {
      agentStatus = { ...agentStatus, enabled: false, vault_locked: true, active_connections: 0 };
    }
  });

  const sshEntities = $derived(
    vaultStore.entities.filter((e) => e.entity_type === "ssh_key"),
  );

  // 选默认密钥
  $effect(() => {
    if (!selectedKeyId && sshEntities.length > 0) {
      selectedKeyId = sshEntities[0].id;
    }
  });

  // 锁屏 / 切后台防窥幕布 / 抽屉关闭时自动清零全部内存临时展示态
  $effect(() => {
    if (appState.locked || appState.privacyCurtainActive) {
      resetTransientState();
      if (appState.sshWorkshopOpen) {
        closeSshWorkshop();
      }
      return;
    }
    if (!open) {
      resetTransientState();
    }
  });

  function resetTransientState(): void {
    generatedResult = null;
    signResult = null;
    signMessage = "";
    errorText = null;
    generating = false;
    signing = false;
  }

  function encodeUtf8Base64(text: string): string {
    const bytes = new TextEncoder().encode(text);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }

  async function copyWithLease(leaseId: string, value: string, label: string): Promise<void> {
    if (fullMaskBlocked) {
      errorText = zh
        ? "全防窥模式已开启：高敏复制已阻断，请先切换为标准掩码"
        : "Full privacy mask active: copy blocked";
      showPrivacyMaskBlockedToast("复制明文", "Copy plaintext");
      return;
    }
    try {
      const prefTtl = vaultStore.securityPrefs?.clipboard_ttl_secs;
      const ttlSecs = prefTtl && prefTtl > 0 ? prefTtl : (appState.copyPulseTtlSecs > 0 ? appState.copyPulseTtlSecs : 30);
      const res = await privateCopy({
        text: value,
        target_field: "ssh_workshop",
        action: "private_copy",
        context: "vault",
        ttl_secs: ttlSecs,
      });
      if (!res) {
        showToast(zh ? "剪贴板写入失败，未签发租约" : "Clipboard write failed");
        return;
      }
      claimClipboardLease(leaseId, ttlSecs * 1000);
      showToast(zh ? `已复制 ${label}（${ttlSecs}s 单租约）` : `Copied ${label} (${ttlSecs}s lease)`);
    } catch {
      showToast(zh ? "剪贴板写入失败" : "Clipboard write failed");
    }
  }

  async function handleGenerate(): Promise<void> {
    errorText = null;
    if (fullMaskBlocked) {
      errorText = zh
        ? "全防窥模式已开启：请先退出全防窥再执行无盘密钥生成"
        : "Exit full privacy mask before generating SSH keys";
      showPrivacyMaskBlockedToast("生成密钥", "Generate SSH key");
      return;
    }
    const name = displayName.trim();
    if (!name) {
      errorText = zh ? "请填写密钥名称（例如 prod-hk-bastion）" : "Key display name is required";
      return;
    }
    generating = true;
    try {
      const res = await generateSshKey({
        algorithm,
        display_name: name,
        comment: comment.trim() || undefined,
        create_entity: true,
      });
      if (!res) {
        errorText = zh ? "无盘生成失败，请确认金库处于已解锁状态" : "Key generation failed";
        return;
      }
      generatedResult = res;
      if (res.entity?.id) {
        selectedKeyId = res.entity.id;
      }
      displayName = "";
      comment = "";
      showToast(zh ? "SSH 密钥已无盘生成并加密入库" : "SSH key generated and encrypted in vault");
    } finally {
      generating = false;
    }
  }

  async function handleSign(): Promise<void> {
    errorText = null;
    if (fullMaskBlocked) {
      errorText = zh
        ? "全防窥模式已开启：离线签名已阻断"
        : "Full privacy mask active: signing blocked";
      showPrivacyMaskBlockedToast("离线签名", "Offline signing");
      return;
    }
    if (!selectedKeyId) {
      errorText = zh ? "请先选择一个已托管的 SSH 密钥实体" : "Select a managed SSH key entity";
      return;
    }
    const ns = namespace.trim();
    if (!ns) {
      errorText = zh ? "SSHSIG 命名空间不得为空" : "SSHSIG namespace is required";
      return;
    }
    if (!signMessage) {
      errorText = zh ? "请输入待签消息内容" : "Payload text is required";
      return;
    }
    signing = true;
    try {
      const res = await sshSign({
        ssh_key_entity_id: selectedKeyId,
        namespace: ns,
        payload_base64: encodeUtf8Base64(signMessage),
      });
      if (!res) {
        errorText = zh ? "SSHSIG 签名失败，请确认金库已解锁且所选密钥有效" : "SSHSIG signing failed";
        return;
      }
      signResult = res;
      showToast(zh ? "已完成内存态 SSHSIG 离线签名" : "In-memory SSHSIG signature created");
    } finally {
      signing = false;
    }
  }
</script>

{#if open && !appState.locked && !appState.privacyCurtainActive}
  <div class="ssh-backdrop" role="presentation" onclick={closeSshWorkshop}></div>
  <div
    bind:this={drawerEl}
    class="ssh-drawer"
    role="dialog"
    aria-modal="true"
    tabindex="-1"
    aria-label={zh ? "无盘 SSH 工坊" : "Diskless SSH Workshop"}
    data-ssh-workshop-drawer
  >
    <header class="ssh-head">
      <div class="ssh-head-l">
        <span class="ssh-kicker f-mono">{zh ? "内存直封 · 零盘落地" : "IN-MEMORY · ZERO-DISK"}</span>
        <h2>{zh ? "无盘 SSH 工坊" : "Diskless SSH Workshop"}</h2>
      </div>
      <button
        type="button"
        class="ssh-close"
        onclick={closeSshWorkshop}
        aria-label={zh ? "关闭" : "Close"}
      >
        <VaultIcon name="close" size={14} />
      </button>
    </header>

    <div class="ssh-guard-note">
      {zh
        ? "私钥全程在受保护内存中生成与签名并直接加密入库，硬盘零明文落地。"
        : "Private keys stay in protected memory and encrypted vault storage only; zero disk plaintext."}
    </div>

    <div class="ssh-agent-bar" data-ssh-agent-panel>
      <div class="ssh-agent-meta">
        <div class="ssh-agent-head">
          <span class="ssh-agent-title">{zh ? "本地 OS SSH Agent（默认关闭）" : "Local OS SSH Agent (Off by default)"}</span>
          <span class="ssh-agent-state f-mono" class:on={agentStatus?.enabled === true}>
            {agentStatus?.enabled ? (zh ? "监听中" : "ACTIVE") : (zh ? "已停止" : "STOPPED")}
          </span>
        </div>
        <div class="ssh-agent-ep f-mono">
          {agentStatus?.endpoint ?? "\\\\.\\pipe\\anchor-vault-ssh-agent"}
          · {zh ? "锁屏自动断开" : "auto-stops on lock"}
        </div>
      </div>
      <button
        type="button"
        class="btn btn-xs"
        class:btn-gold={agentStatus?.enabled !== true}
        onclick={() => void toggleSshAgent()}
        disabled={agentBusy || appState.locked}
        aria-pressed={agentStatus?.enabled === true}
      >
        {agentBusy
          ? (zh ? "切换中" : "Updating")
          : agentStatus?.enabled
            ? (zh ? "停止服务" : "Stop")
            : (zh ? "启用服务" : "Enable")}
      </button>
    </div>

    {#if fullMaskBlocked}
      <div class="ssh-warn" role="alert" data-ssh-fullmask-warn data-error-code="PRIVACY_MASK_BLOCKED">
        <VaultIcon name="warn" size={13} />
        <span style="flex:1">
          {zh
            ? "当前处于全防窥模式：高敏复制、密钥生成与离线签名已阻断。"
            : "Full privacy mask active: copy, generation, and signing are blocked."}
        </span>
        <button
          type="button"
          class="btn btn-xs"
          onclick={() => setMaskingMode("head_tail")}
        >
          {zh ? "解除防窥" : "Unmask"}
        </button>
      </div>
    {/if}

    <div class="ssh-tabs" role="tablist">
      <button
        type="button"
        role="tab"
        aria-selected={activeTab === "generate"}
        class="ssh-tab"
        class:active={activeTab === "generate"}
        onclick={() => { activeTab = "generate"; errorText = null; }}
      >
        {zh ? "生成密钥" : "Generate Key"}
      </button>
      <button
        type="button"
        role="tab"
        aria-selected={activeTab === "sign"}
        class="ssh-tab"
        class:active={activeTab === "sign"}
        onclick={() => { activeTab = "sign"; errorText = null; }}
      >
        {zh ? "离线签名" : "SSHSIG Sign"}
      </button>
    </div>

    <div class="ssh-body">
      {#if errorText}
        <div class="ssh-err" role="alert">{errorText}</div>
      {/if}

      {#if activeTab === "generate"}
        <div class="ssh-field">
          <label for="ssh-alg">{zh ? "密钥算法" : "Algorithm"}</label>
          <div class="ssh-alg-row" id="ssh-alg">
            <button
              type="button"
              class="ssh-alg-btn f-mono"
              class:active={algorithm === "ed25519"}
              onclick={() => { algorithm = "ed25519"; }}
            >
              Ed25519
            </button>
            <button
              type="button"
              class="ssh-alg-btn f-mono"
              class:active={algorithm === "rsa4096"}
              onclick={() => { algorithm = "rsa4096"; }}
            >
              RSA-4096
            </button>
          </div>
        </div>

        <div class="ssh-field">
          <label for="ssh-name">{zh ? "实体名称" : "Display Name"}</label>
          <input
            id="ssh-name"
            type="text"
            bind:value={displayName}
            placeholder={zh ? "例如 prod-hk-bastion" : "e.g. prod-hk-bastion"}
          />
        </div>

        <div class="ssh-field">
          <label for="ssh-comment">{zh ? "公钥注释（可选）" : "Public Key Comment (optional)"}</label>
          <input
            id="ssh-comment"
            type="text"
            bind:value={comment}
            placeholder="ops@anchor-vault"
          />
        </div>

        <button
          type="button"
          class="ssh-primary"
          disabled={generating || fullMaskBlocked}
          title={zh ? "在受保护内存中无盘生成 SSH 密钥并加密入库" : "Generate SSH key in protected memory and encrypt into vault"}
          onclick={handleGenerate}
          data-ssh-generate-btn
        >
          {generating
            ? (zh ? "生成中…" : "Generating…")
            : (zh ? "生成密钥" : "Generate Key")}
        </button>

        {#if generatedResult}
          {@const fpLease = clipboardLease.activeId === "ssh:gen:fp"}
          {@const pubLease = clipboardLease.activeId === "ssh:gen:pub"}
          <section class="ssh-result" data-ssh-gen-result>
            <div class="ssh-res-row">
              <span class="ssh-res-k f-mono">SHA256</span>
              <code class="ssh-res-v f-mono">{generatedResult.fingerprint}</code>
              <button
                type="button"
                class="ssh-copy-btn"
                disabled={fullMaskBlocked}
                onclick={() => copyWithLease("ssh:gen:fp", generatedResult!.fingerprint, zh ? "指纹" : "fingerprint")}
              >
                <VaultIcon name={fpLease ? "check" : "copy"} size={12} />
                <span>{fpLease ? `${clipboardLease.remainingSec}s` : (zh ? "复制" : "Copy")}</span>
              </button>
            </div>
            <div class="ssh-res-block">
              <div class="ssh-res-head">
                <span class="ssh-res-k f-mono">{zh ? "OpenSSH 公钥" : "OpenSSH Public Key"}</span>
                <button
                  type="button"
                  class="ssh-copy-btn"
                  disabled={fullMaskBlocked}
                  onclick={() => copyWithLease("ssh:gen:pub", generatedResult!.public_key, zh ? "公钥" : "public key")}
                >
                  <VaultIcon name={pubLease ? "check" : "copy"} size={12} />
                  <span>{pubLease ? `${clipboardLease.remainingSec}s` : (zh ? "复制公钥" : "Copy Key")}</span>
                </button>
              </div>
              <pre class="ssh-code f-mono">{generatedResult.public_key}</pre>
            </div>
          </section>
        {/if}
      {:else}
        <div class="ssh-field">
          <label for="ssh-key-select">{zh ? "已托管 SSH 密钥" : "Managed SSH Key"}</label>
          {#if sshEntities.length === 0}
            <div class="ssh-empty">
              {zh ? "暂无已托管 SSH 密钥，请先切换至「无盘生成密钥」。" : "No managed SSH keys yet. Generate one first."}
            </div>
          {:else}
            <AnchoredSelect
              id="ssh-key-select"
              size="sm"
              options={sshEntities.map((ent) => ({ value: ent.id, label: ent.display_name }))}
              bind:value={selectedKeyId}
              ariaLabel={appState.lang === "zh" ? "选择 SSH 密钥" : "Select SSH key"}
            />
          {/if}
        </div>

        <div class="ssh-field">
          <label for="ssh-ns">{zh ? "SSHSIG 命名空间" : "SSHSIG Namespace"}</label>
          <input id="ssh-ns" type="text" class="f-mono" bind:value={namespace} placeholder="git / anchor-vault" />
        </div>

        <div class="ssh-field">
          <label for="ssh-msg">{zh ? "待签消息内容" : "Message Payload"}</label>
          <textarea
            id="ssh-msg"
            rows="4"
            bind:value={signMessage}
            placeholder={zh ? "粘贴待签名的 commit / release 校验文本..." : "Paste payload to sign..."}
          ></textarea>
        </div>

        <button
          type="button"
          class="ssh-primary"
          disabled={signing || fullMaskBlocked || sshEntities.length === 0}
          title={zh ? "在受保护内存中执行 SSHSIG 离线签名" : "Sign payload offline with SSHSIG in protected memory"}
          onclick={handleSign}
          data-ssh-sign-btn
        >
          {signing
            ? (zh ? "签名中…" : "Signing…")
            : (zh ? "离线签名" : "Sign Payload")}
        </button>

        {#if signResult}
          {@const sigLease = clipboardLease.activeId === "ssh:sign:out"}
          <section class="ssh-result" data-ssh-sign-result>
            <div class="ssh-res-head">
              <span class="ssh-res-k f-mono">SSHSIG · {signResult.fingerprint}</span>
              <button
                type="button"
                class="ssh-copy-btn"
                disabled={fullMaskBlocked}
                onclick={() => copyWithLease("ssh:sign:out", signResult!.signature_armored, "SSHSIG")}
              >
                <VaultIcon name={sigLease ? "check" : "copy"} size={12} />
                <span>{sigLease ? `${clipboardLease.remainingSec}s` : (zh ? "复制签名" : "Copy Sig")}</span>
              </button>
            </div>
            <pre class="ssh-code f-mono">{signResult.signature_armored}</pre>
          </section>
        {/if}
      {/if}
    </div>
  </div>
{/if}

<style>
  .ssh-backdrop {
    position: fixed;
    inset: 0;
    z-index: 192;
    background: rgba(8, 10, 14, 0.56);
  }
  .ssh-drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    width: min(460px, 92vw);
    z-index: 192;
    display: flex;
    flex-direction: column;
    background: var(--bg-1);
    border-left: 1px solid var(--l-g);
    color: var(--t-1);
  }
  .ssh-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 14px 16px 10px;
    border-bottom: 1px solid var(--l-1);
  }
  .ssh-head-l {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .ssh-kicker {
    font-size: 10.5px;
    letter-spacing: 0.08em;
    color: var(--gold);
  }
  .ssh-head h2 {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
  }
  .ssh-close {
    width: 28px;
    height: 28px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
  }
  .ssh-close:hover {
    border-color: var(--l-g);
    color: var(--t-1);
  }
  .ssh-guard-note {
    padding: 8px 16px;
    font-size: 11.5px;
    color: var(--t-3);
    background: var(--bg-0);
    border-bottom: 1px solid var(--l-1);
  }
  .ssh-warn {
    display: flex;
    align-items: center;
    gap: 7px;
    padding: 8px 16px;
    font-size: 12px;
    color: var(--warn);
    background: var(--bg-0);
    border-bottom: 1px solid var(--warn);
  }
  .ssh-tabs {
    display: flex;
    border-bottom: 1px solid var(--l-1);
    padding: 0 16px;
    gap: 12px;
  }
  .ssh-tab {
    border: none;
    border-bottom: 2px solid transparent;
    background: transparent;
    color: var(--t-3);
    padding: 9px 2px;
    font-size: 12.5px;
    cursor: pointer;
  }
  .ssh-tab.active {
    color: var(--gold);
    border-bottom-color: var(--gold);
  }
  .ssh-body {
    flex: 1;
    overflow-y: auto;
    padding: 14px 16px 20px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .ssh-err {
    padding: 8px 10px;
    border: 1px solid var(--err);
    color: var(--err);
    font-size: 12px;
    background: var(--bg-0);
  }
  .ssh-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .ssh-field label {
    font-size: 12px;
    color: var(--t-3);
  }
  .ssh-field input,
  .ssh-field textarea {
    border: 1px solid var(--l-1);
    background: var(--bg-in);
    color: var(--t-1);
    padding: 7px 9px;
    font-size: 12.5px;
    outline: none;
  }
  .ssh-field input:focus,
  .ssh-field textarea:focus {
    border-color: var(--gold);
  }
  .ssh-alg-row {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  .ssh-alg-btn {
    padding: 7px 10px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    color: var(--t-3);
    font-size: 12px;
    cursor: pointer;
  }
  .ssh-alg-btn.active {
    border-color: var(--gold);
    background: var(--act);
    color: var(--gold);
  }
  .ssh-primary {
    padding: 8px 12px;
    border: 1px solid var(--gold);
    background: var(--act);
    color: var(--gold);
    font-size: 12.5px;
    font-weight: 500;
    cursor: pointer;
  }
  .ssh-primary:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .ssh-empty {
    padding: 10px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-0);
    font-size: 12px;
    color: var(--t-4);
  }
  .ssh-result {
    border: 1px solid var(--l-g);
    background: var(--bg-0);
    padding: 10px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .ssh-res-row,
  .ssh-res-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .ssh-res-k {
    font-size: 11px;
    color: var(--gold);
    white-space: nowrap;
  }
  .ssh-res-v {
    font-size: 11px;
    color: var(--t-2);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    flex: 1;
  }
  .ssh-copy-btn {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 7px;
    border: 1px solid var(--l-1);
    background: transparent;
    color: var(--t-2);
    font-size: 11px;
    cursor: pointer;
    flex-shrink: 0;
  }
  .ssh-copy-btn:hover:not(:disabled) {
    border-color: var(--gold);
    color: var(--gold);
  }
  .ssh-copy-btn:disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }
  .ssh-res-block {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .ssh-code {
    margin: 0;
    padding: 7px 8px;
    background: var(--bg-in);
    border: 1px solid var(--l-1);
    font-size: 11px;
    line-height: 1.45;
    color: var(--t-2);
    white-space: pre-wrap;
    word-break: break-all;
    max-height: 150px;
    overflow-y: auto;
  }
  .ssh-agent-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    border-bottom: 1px solid var(--l-1);
    background: var(--bg-in);
  }
  .ssh-agent-meta {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .ssh-agent-head {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .ssh-agent-title {
    font-size: 12px;
    color: var(--t-1);
  }
  .ssh-agent-state {
    font-size: 10.5px;
    color: var(--t-4);
  }
  .ssh-agent-state.on {
    color: var(--gold);
  }
  .ssh-agent-ep {
    font-size: 11px;
    color: var(--t-4);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
</style>
