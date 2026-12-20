<!-- Anchor Vault Wave R5-4 · 三步零停机轮换剧本抽屉
     - 可从金库 NHI 详情 / 安全体检第 7 维 / 编码护盾 DLP 风险无缝拉起
     - Step 1：剧本与受影响服务/宿主评估 -> Step 2：新密钥落位与最小权限收紧 -> Step 3：原子入库、审计留痕与实时刷新
     - 全程防窥拦截、锁屏自动清空草稿、零明文回显、Dark/Light 双主题语义变量一致
-->
<script lang="ts">
  import { onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import { registerEscHandler } from "../../stores/navigationStore.svelte";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import {
    extractNhiErrorMessage,
    getNhiRotationPlaybook,
    isNhiPrivacyBlocked,
    rotateNhiSecret,
    type NhiRotationPlaybookDto,
    type RotateNhiSecretRequest,
    type RotateNhiSecretResultDto,
  } from "../../ipc/r5NhiBridge";
  import {
    closeNhiRotationModal,
    nhiState,
    notifyNhiRotated,
  } from "../../stores/nhiState.svelte";
  import VaultIcon from "../VaultIcon.svelte";

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  let drawerEl = $state<HTMLElement | null>(null);
  let step = $state<1 | 2 | 3>(1);
  let loadingPlaybook = $state(false);
  let playbook = $state<NhiRotationPlaybookDto | null>(null);
  let loadError = $state<string | null>(null);

  let newSecret = $state("");
  let revealSecret = $state(false);
  let scopesInput = $state("");
  let expiryDaysInput = $state("90");
  let reasonInput = $state("");
  let confirmedPrepared = $state(false);
  let reauthPassphrase = $state("");
  let showReauthField = $state(false);

  let submitting = $state(false);
  let submitError = $state<string | null>(null);
  let result = $state<RotateNhiSecretResultDto | null>(null);

  function resetDraft(): void {
    step = 1;
    playbook = null;
    loadError = null;
    newSecret = "";
    revealSecret = false;
    scopesInput = "";
    expiryDaysInput = "90";
    reasonInput = "";
    confirmedPrepared = false;
    reauthPassphrase = "";
    showReauthField = false;
    submitting = false;
    submitError = null;
    result = null;
  }

  function handleClose(): void {
    resetDraft();
    closeNhiRotationModal();
  }

  async function loadPlaybookFor(identityId: string): Promise<void> {
    loadingPlaybook = true;
    loadError = null;
    try {
      const pb = await getNhiRotationPlaybook(identityId);
      playbook = pb;
      scopesInput = pb.recommended_scopes.join(", ");
    } catch (err) {
      loadError = extractNhiErrorMessage(
        err,
        zh ? "读取零停机轮换剧本失败" : "Failed to load rotation playbook",
        zh,
      );
    } finally {
      loadingPlaybook = false;
    }
  }

  $effect(() => {
    if (appState.locked) {
      resetDraft();
      return;
    }
    if (nhiState.rotationDrawerOpen && nhiState.rotationIdentityId) {
      const targetId = nhiState.rotationIdentityId;
      resetDraft();
      void loadPlaybookFor(targetId);
    }
  });

  $effect(() => {
    if (nhiState.rotationDrawerOpen) {
      const tok = sharedOverlayCoordinator.pushOverlay({
        id: "nhi-rotation-drawer",
        containerEl: drawerEl,
        triggersStageRetreat: true,
        onRequestClose: handleClose,
      });
      return () => {
        sharedOverlayCoordinator.popOverlay("nhi-rotation-drawer", tok);
      };
    }
  });

  function parseScopes(raw: string): string[] | undefined {
    const items = raw
      .split(/[,;\n]/)
      .map((s) => s.trim())
      .filter(Boolean);
    return items.length > 0 ? items : undefined;
  }

  function computeExpiryMs(daysRaw: string): number | undefined {
    const n = Number(daysRaw.trim());
    if (!Number.isFinite(n) || n <= 0) return undefined;
    return Date.now() + Math.round(n) * 86_400_000;
  }

  function proceedToStep3(): void {
    submitError = null;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("执行轮换", "Rotate secret");
      return;
    }
    if (newSecret.trim().length < 6) {
      submitError = zh
        ? "请输入有效的新密钥（至少 6 个字符）"
        : "Enter a valid new secret (at least 6 characters)";
      return;
    }
    if (!confirmedPrepared) {
      submitError = zh
        ? "请先确认新密钥已在目标服务签发就绪"
        : "Confirm the new secret has been issued on the upstream service";
      return;
    }
    step = 3;
  }

  async function executeAtomicRotation(): Promise<void> {
    if (submitting || appState.locked || !nhiState.rotationIdentityId) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("原子入库轮换", "Commit secret rotation");
      return;
    }
    const secretVal = newSecret.trim();
    if (secretVal.length < 6) {
      submitError = zh ? "新密钥不能为空" : "New secret cannot be empty";
      return;
    }
    submitting = true;
    submitError = null;
    try {
      const req: RotateNhiSecretRequest = {
        identity_id: nhiState.rotationIdentityId,
        new_secret: secretVal,
      };
      const parsedScopes = parseScopes(scopesInput);
      if (parsedScopes) req.new_declared_scopes = parsedScopes;
      const expMs = computeExpiryMs(expiryDaysInput);
      if (expMs) req.new_expires_at_ms = expMs;
      if (reasonInput.trim()) req.reason = reasonInput.trim();
      if (reauthPassphrase.trim()) {
        req.reauth = {
          method: "passphrase",
          passphrase: reauthPassphrase,
        };
      }
      const res = await rotateNhiSecret(req);
      // 立即清零输入草稿中的明文密钥与口令
      newSecret = "";
      reauthPassphrase = "";
      revealSecret = false;
      result = res;
      await notifyNhiRotated();
      showToast(
        zh
          ? `零停机轮换已完成（审计序号 #${res.audit_seq}）`
          : `Zero-downtime rotation completed (audit #${res.audit_seq})`,
      );
    } catch (err) {
      if (isNhiPrivacyBlocked(err)) {
        showPrivacyMaskBlockedToast("原子入库轮换", "Commit secret rotation");
      } else {
        const msg = extractNhiErrorMessage(
          err,
          zh ? "零停机轮换提交失败" : "Failed to complete secret rotation",
          zh,
        );
        submitError = msg;
        if (/reauth|复验|口令|passphrase/i.test(msg)) {
          showReauthField = true;
        }
      }
    } finally {
      submitting = false;
    }
  }

  const hasUnsavedDraft = $derived(
    !appState.locked &&
      nhiState.rotationDrawerOpen &&
      !result &&
      (step > 1 ||
        Boolean(newSecret.trim()) ||
        Boolean(reasonInput.trim()) ||
        Boolean(reauthPassphrase.trim()) ||
        confirmedPrepared),
  );

  onMount(() => {
    const unregisterEsc = registerEscHandler("nhi-rotation-drawer", () => {
      if (!nhiState.rotationDrawerOpen) return false;
      handleClose();
      return true;
    });
    const unregisterDirty = registerDirtyGuard(
      "nhi-rotation-drawer",
      zh ? "机器凭据零停机轮换" : "NHI secret rotation",
      () => hasUnsavedDraft,
    );
    return () => {
      unregisterEsc();
      unregisterDirty();
    };
  });
</script>

{#if nhiState.rotationDrawerOpen && !appState.locked}
  <div
    class="nr-backdrop"
    role="presentation"
    onclick={(e) => { if (e.target === e.currentTarget) handleClose(); }}
  >
    <div
      bind:this={drawerEl}
      class="nr-drawer"
      data-nhi-rotation-drawer="true"
      role="dialog"
      aria-modal="true"
      tabindex="-1"
      aria-label={zh ? "三步零停机轮换剧本" : "3-Step Zero-Downtime Rotation Playbook"}
    >
      <header class="nr-head">
        <div class="nr-head-l">
          <VaultIcon name="key" size={16} />
          <div>
            <h3>{zh ? "三步零停机轮换剧本" : "Zero-Downtime Secret Rotation"}</h3>
            <div class="nr-sub f-mono">
              {playbook
                ? `${fullMaskBlocked ? "••••••" : playbook.display_name} · ${playbook.issuer}`
                : (zh ? "正在准备轮换方案..." : "Preparing playbook...")}
            </div>
          </div>
        </div>
        <button
          type="button"
          class="nr-close"
          onclick={handleClose}
          aria-label={zh ? "关闭轮换剧本" : "Close rotation drawer"}
        >
          <VaultIcon name="close" size={14} />
        </button>
      </header>

      <!-- 三步进度条 -->
      <div class="nr-stepper f-mono" aria-label={zh ? "轮换步骤" : "Rotation steps"}>
        <span class="nr-step-pill" class:on={step === 1} class:done={step > 1 || Boolean(result)}>
          {zh ? "1. 影响评估" : "1. Impact"}
        </span>
        <span class="nr-step-sep">›</span>
        <span class="nr-step-pill" class:on={step === 2} class:done={step > 2 || Boolean(result)}>
          {zh ? "2. 新密钥切换" : "2. New Secret"}
        </span>
        <span class="nr-step-sep">›</span>
        <span class="nr-step-pill" class:on={step === 3 && !result} class:done={Boolean(result)}>
          {zh ? "3. 原子入库" : "3. Commit"}
        </span>
      </div>

      <div class="nr-body">
        {#if fullMaskBlocked}
          <div class="nr-mask-warn" role="alert">
            <span>
              {zh
                ? "隐私防窥模式已暂停密钥轮换与引用查看，请先解除防窥。"
                : "Privacy mask pauses secret rotation. Unmask first to continue."}
            </span>
            <button type="button" class="btn btn-xs" onclick={() => setMaskingMode("head_tail")}>
              {zh ? "解除防窥" : "Unmask"}
            </button>
          </div>
        {/if}

        {#if loadingPlaybook}
          <div class="nr-empty f-mono">{zh ? "正在分析关联项目与轮换影响..." : "Analyzing affected services and steps..."}</div>
        {:else if loadError}
          <div class="nr-err" role="alert">{loadError}</div>
        {:else if result}
          <!-- 完成回执 -->
          <section class="nr-card nr-ok-card" data-nhi-rotation-done="true">
            <div class="nr-ok-head">
              <VaultIcon name="check" size={16} />
              <strong>{zh ? "零停机轮换已完成并留痕" : "Zero-Downtime Rotation Completed"}</strong>
            </div>
            <p class="nr-desc">
              {zh
                ? "新密钥已原子写入加密金库，所有使用安全引用的本地工具将在下次调用自动生效。请在确认业务正常后，回到服务商控制台吊销旧密钥。"
                : "New secret is committed to the encrypted vault. Tools using safe references will pick it up automatically. Once verified, revoke the old key at the provider."}
            </p>
            <div class="nr-kv-list f-mono">
              <div class="nr-kv">
                <span>{zh ? "安全引用" : "Safe Reference"}</span>
                <span>{fullMaskBlocked ? "av://••••••" : result.av_pointer}</span>
              </div>
              <div class="nr-kv">
                <span>{zh ? "新密钥指纹前缀" : "New Fingerprint"}</span>
                <span>#{result.new_fingerprint_prefix}</span>
              </div>
              <div class="nr-kv">
                <span>{zh ? "零改配置受益项" : "Zero-Config Projects"}</span>
                <span>{result.zero_config_change_count}</span>
              </div>
              <div class="nr-kv">
                <span>{zh ? "审计链序号" : "Audit Seq"}</span>
                <span>#{result.audit_seq}</span>
              </div>
            </div>
            {#if result.resolved_risk_flags.length > 0}
              <div class="nr-desc">
                {zh
                  ? `已自动消除风险标记：${result.resolved_risk_flags.join("、")}`
                  : `Resolved risk flags: ${result.resolved_risk_flags.join(", ")}`}
              </div>
            {/if}
            <div class="nr-foot-acts">
              <button type="button" class="btn btn-xs btn-gold" onclick={handleClose}>
                {zh ? "完成并返回" : "Done"}
              </button>
            </div>
          </section>
        {:else if playbook}
          {#if step === 1}
            <section class="nr-card">
              <div class="nr-card-title">{zh ? "当前凭据与安全引用" : "Current Credential & Reference"}</div>
              <div class="nr-kv-list f-mono">
                <div class="nr-kv">
                  <span>{zh ? "安全引用" : "Reference"}</span>
                  <span>{fullMaskBlocked ? "av://••••••" : (playbook.av_pointer ?? "—")}</span>
                </div>
                <div class="nr-kv">
                  <span>{zh ? "当前指纹前缀" : "Current Fingerprint"}</span>
                  <span>{playbook.current_fingerprint_prefix ? `#${playbook.current_fingerprint_prefix}` : "—"}</span>
                </div>
              </div>
            </section>

            <section class="nr-card">
              <div class="nr-card-title">
                {zh
                  ? `受影响服务与宿主清单（${playbook.affected_projects.length} 项）`
                  : `Affected Services & Hosts (${playbook.affected_projects.length})`}
              </div>
              {#if playbook.affected_projects.length === 0}
                <p class="nr-desc">
                  {zh
                    ? "未检测到需要手动改写的外部配置文件；更新金库后即可直接生效。"
                    : "No external config files require manual edits; updating the vault takes effect immediately."}
                </p>
              {:else}
                <div class="nr-list">
                  {#each playbook.affected_projects as proj, idx (idx)}
                    <div class="nr-proj-row">
                      <div class="nr-proj-meta">
                        <strong>{proj.label}</strong>
                        {#if proj.config_path}
                          <span class="f-mono nr-path">{fullMaskBlocked ? "••••••" : proj.config_path}</span>
                        {/if}
                      </div>
                      <span class="nr-tag" class:ok={!proj.requires_config_change}>
                        {proj.requires_config_change
                          ? (zh ? "需核对配置" : "Verify Config")
                          : (zh ? "零改配置自动生效" : "Auto via Reference")}
                      </span>
                    </div>
                  {/each}
                </div>
              {/if}
            </section>

            <section class="nr-card">
              <div class="nr-card-title">{zh ? "标准操作剧本" : "Rotation Playbook Steps"}</div>
              <ol class="nr-steps-ol">
                {#each playbook.steps as s (s.step_no)}
                  <li>
                    <strong>{s.title}</strong>
                    <p>{s.description}</p>
                  </li>
                {/each}
              </ol>
            </section>

            <div class="nr-foot-acts">
              <button type="button" class="btn btn-xs" onclick={handleClose}>{zh ? "取消" : "Cancel"}</button>
              <button
                type="button"
                class="btn btn-xs btn-gold"
                disabled={fullMaskBlocked}
                onclick={() => { step = 2; }}
              >
                {zh ? "下一步：填入新密钥" : "Next: Prepare New Secret"}
              </button>
            </div>
          {:else if step === 2}
            <section class="nr-card">
              <div class="nr-card-title">{zh ? "平滑切换指引（旧密钥垫底保护）" : "Smooth Cutover (Old Key Retained as Fallback)"}</div>
              <p class="nr-desc">
                {zh
                  ? "请先在对应服务商后台签发新密钥并粘贴至下方；此时切勿立刻删除旧密钥，待完成第 3 步入库并验证调用正常后再吊销旧凭据。"
                  : "Issue a new key at the upstream provider and paste it below. Keep the old key active until Step 3 completes and traffic is verified."}
              </p>

              <label class="nr-field">
                <span>{zh ? "新密钥内容（仅加密入库，绝不落明文日志）" : "New Secret (encrypted at rest, never logged)"}</span>
                <div class="nr-secret-row">
                  <input
                    type={revealSecret && !fullMaskBlocked ? "text" : "password"}
                    class="nr-input f-mono"
                    bind:value={newSecret}
                    disabled={fullMaskBlocked}
                    autocomplete="off"
                    placeholder={zh ? "粘贴新签发的 API Key / Token" : "Paste newly issued API key / token"}
                  />
                  <button
                    type="button"
                    class="btn btn-xs"
                    disabled={fullMaskBlocked}
                    onclick={() => { revealSecret = !revealSecret; }}
                  >
                    {revealSecret ? (zh ? "隐藏" : "Hide") : (zh ? "查看" : "Show")}
                  </button>
                </div>
              </label>

              <label class="nr-field">
                <span>{zh ? "最小权限范围（逗号分隔，可收紧漂移权限）" : "Minimal Declared Scopes (comma-separated)"}</span>
                <input
                  type="text"
                  class="nr-input f-mono"
                  bind:value={scopesInput}
                  disabled={fullMaskBlocked}
                  placeholder={zh ? "例如：read:repo, coding_shield:inject_env" : "e.g. read:repo, coding_shield:inject_env"}
                />
              </label>

              <div class="nr-row-2">
                <label class="nr-field">
                  <span>{zh ? "建议有效期（天，留空不设）" : "Expiry Window (days, optional)"}</span>
                  <input
                    type="number"
                    min="1"
                    max="3650"
                    class="nr-input f-mono"
                    bind:value={expiryDaysInput}
                    disabled={fullMaskBlocked}
                  />
                </label>
                <label class="nr-field">
                  <span>{zh ? "轮换说明（写入审计摘要）" : "Rotation Note (for audit log)"}</span>
                  <input
                    type="text"
                    class="nr-input"
                    bind:value={reasonInput}
                    disabled={fullMaskBlocked}
                    placeholder={zh ? "例行轮换 / 消除权限漂移" : "Scheduled rotation / tighten scope"}
                  />
                </label>
              </div>

              <label class="nr-confirm">
                <input type="checkbox" bind:checked={confirmedPrepared} disabled={fullMaskBlocked} />
                <span>
                  {zh
                    ? "我已在服务商后台生成新密钥，并确认旧密钥暂作回退垫底"
                    : "I have generated the new key upstream and kept the old key as fallback"}
                </span>
              </label>

              {#if submitError}
                <div class="nr-err" role="alert">{submitError}</div>
              {/if}
            </section>

            <div class="nr-foot-acts">
              <button type="button" class="btn btn-xs" onclick={() => { step = 1; submitError = null; }}>
                {zh ? "上一步" : "Back"}
              </button>
              <button
                type="button"
                class="btn btn-xs btn-gold"
                disabled={fullMaskBlocked}
                onclick={proceedToStep3}
              >
                {zh ? "下一步：确认原子入库" : "Next: Review & Commit"}
              </button>
            </div>
          {:else}
            <section class="nr-card">
              <div class="nr-card-title">{zh ? "最终确认与原子入库" : "Final Verification & Atomic Commit"}</div>
              <p class="nr-desc">
                {zh
                  ? "点击确认后，金库将原子替换该机器凭据密文、写入不可篡改审计链，并立即刷新安全体检第 7 维与台账状态。"
                  : "Confirming will atomically store the new encrypted secret, append to the tamper-evident audit chain, and refresh Security Audit Dim 7."}
              </p>

              <div class="nr-kv-list f-mono">
                <div class="nr-kv">
                  <span>{zh ? "目标凭据" : "Target"}</span>
                  <span>{fullMaskBlocked ? "••••••" : playbook.display_name}</span>
                </div>
                <div class="nr-kv">
                  <span>{zh ? "新密钥长度" : "New Secret Length"}</span>
                  <span>{newSecret.trim().length} {zh ? "字符（已掩码保护）" : "chars (masked)"}</span>
                </div>
                <div class="nr-kv">
                  <span>{zh ? "权限收敛" : "Declared Scopes"}</span>
                  <span>{scopesInput.trim() || (zh ? "保持原有" : "Keep existing")}</span>
                </div>
                <div class="nr-kv">
                  <span>{zh ? "新有效期" : "New Expiry"}</span>
                  <span>{expiryDaysInput.trim() ? `${expiryDaysInput.trim()} ${zh ? "天" : "days"}` : (zh ? "未设" : "None")}</span>
                </div>
              </div>

              <details class="nr-reauth-box" open={showReauthField}>
                <summary class="nr-reauth-sum">
                  {zh ? "可选：附带主口令二次身份复验" : "Optional: Master passphrase re-verification"}
                </summary>
                <input
                  type="password"
                  class="nr-input f-mono"
                  bind:value={reauthPassphrase}
                  disabled={submitting || fullMaskBlocked}
                  autocomplete="off"
                  placeholder={zh ? "如需高敏复验，输入当前主口令" : "Enter master passphrase if required"}
                />
              </details>

              {#if submitError}
                <div class="nr-err" role="alert">{submitError}</div>
              {/if}
            </section>

            <div class="nr-foot-acts">
              <button type="button" class="btn btn-xs" disabled={submitting} onclick={() => { step = 2; submitError = null; }}>
                {zh ? "上一步" : "Back"}
              </button>
              <button
                type="button"
                class="btn btn-xs btn-gold"
                disabled={submitting || fullMaskBlocked}
                data-nhi-commit-rotate="true"
                onclick={() => { void executeAtomicRotation(); }}
              >
                {submitting
                  ? (zh ? "正在原子入库..." : "Committing...")
                  : (zh ? "确认生效并原子入库" : "Confirm & Commit Rotation")}
              </button>
            </div>
          {/if}
        {/if}
      </div>
    </div>
  </div>
{/if}

<style>
  .nr-backdrop {
    position: fixed;
    top: 44px;
    left: 0;
    right: 0;
    bottom: 28px;
    z-index: 170;
    background: color-mix(in srgb, var(--bg-0) 68%, transparent);
    display: flex;
    justify-content: flex-end;
  }
  .nr-drawer {
    width: 468px;
    max-width: 94vw;
    height: 100%;
    background: var(--bg-1);
    border-left: 1px solid var(--l-1);
    display: flex;
    flex-direction: column;
    color: var(--t-1);
    overflow: hidden;
  }
  .nr-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    padding: 13px 18px;
    border-bottom: 1px solid var(--l-1);
    flex-shrink: 0;
  }
  .nr-head-l {
    display: flex;
    align-items: center;
    gap: 10px;
    color: var(--gold);
    min-width: 0;
  }
  .nr-head h3 {
    margin: 0;
    font-size: 0.94rem;
    font-weight: 700;
    color: var(--t-1);
  }
  .nr-sub {
    font-size: 11px;
    color: var(--t-3);
    margin-top: 2px;
  }
  .nr-close {
    width: 28px;
    height: 28px;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    border: none;
    background: transparent;
    color: var(--t-3);
    border-radius: 7px;
    cursor: pointer;
  }
  .nr-close:hover {
    background: var(--hov);
    color: var(--t-1);
  }
  .nr-stepper {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 9px 18px;
    border-bottom: 1px solid var(--l-1);
    font-size: 11px;
    color: var(--t-4);
    flex-shrink: 0;
  }
  .nr-step-pill {
    padding: 2px 8px;
    border-radius: 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    color: var(--t-3);
  }
  .nr-step-pill.on {
    border-color: var(--l-g);
    background: var(--act);
    color: var(--gold);
    font-weight: 600;
  }
  .nr-step-pill.done {
    border-color: var(--ok);
    color: var(--ok);
  }
  .nr-step-sep {
    color: var(--t-4);
  }
  .nr-body {
    flex: 1;
    overflow-y: auto;
    padding: 14px 18px 22px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .nr-mask-warn {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 8px 10px;
    border: 1px solid var(--warn);
    border-radius: 8px;
    background: var(--bg-0);
    color: var(--warn);
    font-size: 11.5px;
  }
  .nr-err {
    padding: 8px 10px;
    border: 1px solid var(--err);
    border-radius: 8px;
    background: var(--bg-0);
    color: var(--err);
    font-size: 11.5px;
    line-height: 1.45;
  }
  .nr-empty {
    font-size: 12px;
    color: var(--t-3);
    padding: 12px 0;
  }
  .nr-card {
    padding: 12px 13px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-0);
    display: flex;
    flex-direction: column;
    gap: 9px;
  }
  .nr-ok-card {
    border-color: var(--ok);
  }
  .nr-ok-head {
    display: flex;
    align-items: center;
    gap: 7px;
    color: var(--ok);
    font-size: 13px;
  }
  .nr-card-title {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .nr-desc {
    margin: 0;
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--t-3);
  }
  .nr-kv-list {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: 11px;
  }
  .nr-kv {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 5px 8px;
    border-radius: 6px;
    background: var(--bg-1);
    color: var(--t-2);
  }
  .nr-kv span:first-child {
    color: var(--t-3);
    flex-shrink: 0;
  }
  .nr-kv span:last-child {
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nr-list {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .nr-proj-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 7px 9px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-1);
  }
  .nr-proj-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .nr-proj-meta strong {
    font-size: 12px;
    color: var(--t-1);
  }
  .nr-path {
    font-size: 10.5px;
    color: var(--t-4);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nr-tag {
    font-size: 10.5px;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid var(--warn);
    color: var(--warn);
    flex-shrink: 0;
  }
  .nr-tag.ok {
    border-color: var(--ok);
    color: var(--ok);
  }
  .nr-steps-ol {
    margin: 0;
    padding-left: 18px;
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .nr-steps-ol li strong {
    display: block;
    font-size: 12px;
    color: var(--t-1);
  }
  .nr-steps-ol li p {
    margin: 2px 0 0;
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--t-3);
  }
  .nr-field {
    display: flex;
    flex-direction: column;
    gap: 5px;
    font-size: 11.5px;
    color: var(--t-2);
  }
  .nr-secret-row {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .nr-row-2 {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 8px;
  }
  .nr-input {
    width: 100%;
    min-width: 0;
    padding: 6px 9px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 12px;
  }
  .nr-input:focus {
    outline: 1px solid var(--gold);
    outline-offset: -1px;
  }
  .nr-confirm {
    display: flex;
    align-items: flex-start;
    gap: 7px;
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--t-2);
    cursor: pointer;
  }
  .nr-confirm input {
    margin-top: 2px;
    accent-color: var(--gold);
  }
  .nr-reauth-box {
    padding: 7px 9px;
    border: 1px solid var(--l-1);
    border-radius: 7px;
    background: var(--bg-1);
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .nr-reauth-sum {
    cursor: pointer;
    font-size: 11.5px;
    color: var(--t-3);
    user-select: none;
  }
  .nr-foot-acts {
    display: flex;
    align-items: center;
    justify-content: flex-end;
    gap: 8px;
    padding-top: 4px;
  }
</style>
