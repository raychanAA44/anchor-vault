<!-- Anchor Vault Wave R4-8 · 统一 AI Provider 引擎与脱敏审计面板 -->
<script lang="ts">
  import { onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import { entityTypeLabel } from "../../i18n";
  import { registerDirtyGuard } from "../../lifecycle/lifecycleGuard";
  import { listEntities } from "../../stores/vaultStore.svelte";
  import type { EntitySummary } from "../../types";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import {
    deleteAiProvider,
    isLoopbackAiProvider,
    listAiProviders,
    listAiSessions,
    listAiTraces,
    testAiProvider,
    upsertAiProvider,
    type AiProviderDto,
    type AiProviderProtocol,
    type AiProviderSyncScope,
    type AiProxyMode,
    type AiSessionDto,
    type AiTraceDto,
    type TestAiProviderResponse,
  } from "../../ipc/aiProviderBridge";

  interface Props {
    onDefaultChange?: (provider: AiProviderDto | null) => void;
  }

  let { onDefaultChange }: Props = $props();

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const locked = $derived(appState.locked);

  let providers = $state<AiProviderDto[]>([]);
  let entities = $state<EntitySummary[]>([]);
  let sessions = $state<AiSessionDto[]>([]);
  let traces = $state<AiTraceDto[]>([]);
  let showForm = $state(false);
  let showAudit = $state(false);
  let panelError = $state<string | null>(null);
  let busySave = $state(false);
  let busyTestId = $state<string | null>(null);
  let busyDeleteId = $state<string | null>(null);
  let confirmDeleteId = $state<string | null>(null);
  let lastTest = $state<TestAiProviderResponse | null>(null);

  // 表单字段（绝不接受明文 API Key，仅绑定金库凭据实体指针 credential_entity_id）
  let editingId = $state<string | null>(null);
  let formName = $state("");
  let formProtocol = $state<AiProviderProtocol>("ollama_native");
  let formBaseUrl = $state("http://127.0.0.1:11434");
  let formModelId = $state("qwen2.5:7b");
  let formFastModelId = $state("");
  let formCredentialEntityId = $state("");
  let formProxyMode = $state<AiProxyMode>("direct");
  let formProxyUrl = $state("");
  let formDailyTokenLimit = $state("50000");
  let formIsDefault = $state(true);
  let formEnabled = $state(true);
  let formSyncScope = $state<AiProviderSyncScope>("local_only");

  function isOllamaCloudModelId(modelId: string): boolean {
    const normalized = modelId.trim().toLowerCase();
    if (!normalized) return false;
    return (
      normalized.endsWith(":cloud") ||
      normalized.includes("-cloud") ||
      normalized.includes(":cloud/")
    );
  }

  function isProviderOllamaCloudBlocked(
    protocol: AiProviderProtocol,
    modelId: string,
    fastModelId?: string | null,
  ): boolean {
    if (protocol !== "ollama_native") return false;
    return isOllamaCloudModelId(modelId) || isOllamaCloudModelId(fastModelId ?? "");
  }

  const formIsL2 = $derived(!isLoopbackAiProvider(formProtocol, formBaseUrl));
  const formBlockedByMask = $derived(fullMaskBlocked && formIsL2);
  const formBlockedByOllamaCloud = $derived(
    isProviderOllamaCloudBlocked(formProtocol, formModelId, formFastModelId),
  );

  function extractErrMsg(err: unknown, fallback: string): string {
    if (typeof err === "string" && err.trim()) return err.trim();
    if (err && typeof err === "object") {
      const rec = err as { message?: unknown };
      if (typeof rec.message === "string" && rec.message.trim()) return rec.message.trim();
    }
    return fallback;
  }

  function routeTierLabel(tier: string): string {
    if (tier === "L1_LOOPBACK") return zh ? "本地回环" : "Local Loopback";
    if (tier === "L2_BYOK") return zh ? "外部模型" : "External Model";
    return tier;
  }

  function outcomeLabel(outcome: string): string {
    if (outcome === "ok") return zh ? "成功" : "OK";
    if (outcome === "blocked") return zh ? "已阻断" : "Blocked";
    if (outcome === "budget_exceeded") return zh ? "超日预算" : "Budget Cap";
    if (outcome === "error") return zh ? "失败" : "Error";
    return zh ? "异常" : "Failed";
  }

  function emitDefault(list: AiProviderDto[]): void {
    const active = list.find((p) => p.is_default && p.enabled) ?? null;
    onDefaultChange?.(active);
  }

  function applyProtocolDefaults(protocol: AiProviderProtocol): void {
    formProtocol = protocol;
    if (editingId) return;
    if (protocol === "ollama_native") {
      formBaseUrl = "http://127.0.0.1:11434";
      formModelId = "qwen2.5:7b";
      formCredentialEntityId = "";
    } else if (protocol === "openai_compat") {
      formBaseUrl = "https://api.openai.com/v1";
      formModelId = "gpt-4o-mini";
    } else if (protocol === "anthropic") {
      formBaseUrl = "https://api.anthropic.com";
      formModelId = "claude-3-5-sonnet-latest";
    } else if (protocol === "gemini") {
      formBaseUrl = "https://generativelanguage.googleapis.com";
      formModelId = "gemini-2.0-flash";
    }
  }

  function isStep5ModelId(modelId: string): boolean {
    const tail = modelId.trim().toLowerCase().split("/").pop() ?? "";
    return tail === "step-5" || tail === "step5" || tail.startsWith("step-5-") || tail.startsWith("step-5.");
  }

  function applyStep5Preset(): void {
    editingId = null;
    formName = "Step-5 (StepFun)";
    formProtocol = "openai_compat";
    formBaseUrl = "https://api.stepfun.ai/v1";
    formModelId = "step-5";
    formFastModelId = "";
    formCredentialEntityId = "";
    formProxyMode = "direct";
    formProxyUrl = "";
    formDailyTokenLimit = "2000";
    formIsDefault = true;
    formEnabled = true;
    formSyncScope = "local_only";
    showForm = true;
  }

  function resetForm(): void {
    editingId = null;
    formName = "";
    formProtocol = "ollama_native";
    formBaseUrl = "http://127.0.0.1:11434";
    formModelId = "qwen2.5:7b";
    formFastModelId = "";
    formCredentialEntityId = "";
    formProxyMode = "direct";
    formProxyUrl = "";
    formDailyTokenLimit = "50000";
    formIsDefault = providers.length === 0;
    formEnabled = true;
    formSyncScope = "local_only";
  }

  function startEdit(p: AiProviderDto): void {
    editingId = p.id;
    formName = p.name;
    formProtocol = p.protocol;
    formBaseUrl = p.base_url;
    formModelId = p.model_id;
    formFastModelId = p.fast_model_id ?? "";
    formCredentialEntityId = p.credential_entity_id ?? "";
    formProxyMode = p.proxy_mode;
    formProxyUrl = p.proxy_url ?? "";
    formDailyTokenLimit = String(p.daily_token_limit ?? 0);
    formIsDefault = p.is_default;
    formEnabled = p.enabled;
    formSyncScope = p.sync_scope;
    showForm = true;
  }

  async function refreshAll(): Promise<void> {
    if (appState.locked) return;
    panelError = null;
    try {
      const [list, entsPage, sess, trc] = await Promise.all([
        listAiProviders(),
        listEntities().catch(() => ({ items: [] as EntitySummary[], total: 0, has_more: false })),
        listAiSessions({ limit: 8 }).catch(() => [] as AiSessionDto[]),
        listAiTraces({ limit: 12 }).catch(() => [] as AiTraceDto[]),
      ]);
      providers = list;
      entities = entsPage.items;
      sessions = sess;
      traces = trc;
      emitDefault(list);
    } catch (err) {
      panelError = extractErrMsg(
        err,
        zh ? "读取 AI Provider 配置失败" : "Failed to load AI providers",
      );
    }
  }

  async function handleSave(): Promise<void> {
    if (busySave || locked || formBlockedByMask) return;
    if (formBlockedByOllamaCloud) {
      panelError = zh
        ? "OLLAMA_CLOUD_MODEL_BLOCKED · 本地 Ollama 禁止使用 :cloud / -cloud 云端路由模型，请设置 OLLAMA_NO_CLOUD=1 并改用纯本地量化模型（推荐 Q4_K_M 及以上）"
        : "OLLAMA_CLOUD_MODEL_BLOCKED · Local Ollama forbids :cloud / -cloud remote routing models; set OLLAMA_NO_CLOUD=1 and use a pure local quantized model (Q4_K_M or higher).";
      return;
    }
    const name = formName.trim();
    const baseUrl = formBaseUrl.trim();
    const modelId = formModelId.trim();
    if (!name || !baseUrl || !modelId) {
      panelError = zh ? "请填写名称、端点 URL 与模型 ID" : "Name, base URL, and model ID are required";
      return;
    }
    busySave = true;
    panelError = null;
    try {
      const limitNum = Math.max(0, Number.parseInt(formDailyTokenLimit.trim() || "0", 10) || 0);
      await upsertAiProvider({
        id: editingId,
        name,
        protocol: formProtocol,
        base_url: baseUrl,
        model_id: modelId,
        fast_model_id: formFastModelId.trim() || null,
        credential_entity_id: formCredentialEntityId.trim() || null,
        proxy_mode: formProxyMode,
        proxy_url: formProxyMode === "http_connect" ? formProxyUrl.trim() || null : null,
        max_tokens: isStep5ModelId(modelId) ? 256 : undefined,
        daily_token_limit: limitNum,
        is_default: formIsDefault,
        enabled: formEnabled,
        sync_scope: formSyncScope,
      });
      showToast(zh ? "AI Provider 已加密落库" : "AI provider saved");
      showForm = false;
      resetForm();
      await refreshAll();
    } catch (err) {
      panelError = extractErrMsg(
        err,
        zh ? "保存 AI Provider 失败" : "Failed to save AI provider",
      );
    } finally {
      busySave = false;
    }
  }

  async function handleTest(p: AiProviderDto): Promise<void> {
    if (busyTestId || locked) return;
    if (isProviderOllamaCloudBlocked(p.protocol, p.model_id, p.fast_model_id)) {
      panelError = zh
        ? "OLLAMA_CLOUD_MODEL_BLOCKED · 本地 Ollama 禁止测试 :cloud / -cloud 云端路由模型，请编辑改为纯本地量化模型"
        : "OLLAMA_CLOUD_MODEL_BLOCKED · Testing :cloud / -cloud models on local Ollama is blocked; switch to a local quantized model.";
      return;
    }
    if (fullMaskBlocked && !isLoopbackAiProvider(p.protocol, p.base_url)) {
      panelError = zh
        ? "防窥模式已暂停外部模型配置与测试，仅允许本机服务"
        : "External models paused in privacy mask; local services only";
      showPrivacyMaskBlockedToast("测试外部模型", "Test external model");
      return;
    }
    busyTestId = p.id;
    panelError = null;
    try {
      const res = await testAiProvider({ id: p.id });
      lastTest = res;
      showToast(
        res.ok
          ? zh
            ? `连通成功 · ${res.latency_ms}ms`
            : `Connected · ${res.latency_ms}ms`
          : zh
            ? `连通失败 · ${res.detail}`
            : `Connection failed · ${res.detail}`,
      );
      await refreshAll();
    } catch (err) {
      panelError = extractErrMsg(
        err,
        zh ? "AI Provider 连通性测试失败" : "AI provider connection test failed",
      );
    } finally {
      busyTestId = null;
    }
  }

  async function handleDelete(p: AiProviderDto): Promise<void> {
    if (busyDeleteId || locked) return;
    if (fullMaskBlocked && !isLoopbackAiProvider(p.protocol, p.base_url)) {
      confirmDeleteId = null;
      panelError = zh
        ? "防窥模式已暂停删除外部模型，仅允许本机服务"
        : "External model deletion paused in privacy mask";
      showPrivacyMaskBlockedToast("删除外部模型", "Delete external model");
      return;
    }
    confirmDeleteId = null;
    busyDeleteId = p.id;
    panelError = null;
    try {
      await deleteAiProvider({ id: p.id });
      if (editingId === p.id) {
        resetForm();
        showForm = false;
      }
      showToast(zh ? "已删除 AI Provider" : "AI provider removed");
      await refreshAll();
    } catch (err) {
      panelError = extractErrMsg(
        err,
        zh ? "删除 AI Provider 失败" : "Failed to delete AI provider",
      );
    } finally {
      busyDeleteId = null;
    }
  }

  async function handleSetDefault(p: AiProviderDto): Promise<void> {
    if (locked || p.is_default) return;
    if (fullMaskBlocked && !isLoopbackAiProvider(p.protocol, p.base_url)) {
      panelError = zh
        ? "防窥模式已暂停切换外部模型，仅允许本机服务"
        : "Cannot switch external model under privacy mask";
      showPrivacyMaskBlockedToast("切换默认模型", "Switch default model");
      return;
    }
    panelError = null;
    try {
      await upsertAiProvider({
        id: p.id,
        name: p.name,
        protocol: p.protocol,
        base_url: p.base_url,
        model_id: p.model_id,
        fast_model_id: p.fast_model_id ?? null,
        credential_entity_id: p.credential_entity_id ?? null,
        proxy_mode: p.proxy_mode,
        proxy_url: p.proxy_url ?? null,
        timeout_ms: p.timeout_ms,
        max_tokens: p.max_tokens,
        daily_token_limit: p.daily_token_limit,
        is_default: true,
        enabled: true,
        sync_scope: p.sync_scope,
      });
      await refreshAll();
    } catch (err) {
      panelError = extractErrMsg(err, zh ? "切换默认 Provider 失败" : "Failed to set default provider");
    }
  }

  function protocolLabel(p: AiProviderProtocol): string {
    switch (p) {
      case "ollama_native":
        return "L1 Ollama";
      case "openai_compat":
        return "L2 OpenAI";
      case "anthropic":
        return "L2 Anthropic";
      case "gemini":
        return "L2 Gemini";
    }
  }

  $effect(() => {
    if (appState.locked) {
      providers = [];
      entities = [];
      sessions = [];
      traces = [];
      lastTest = null;
      panelError = null;
      showForm = false;
      showAudit = false;
      confirmDeleteId = null;
      resetForm();
      emitDefault([]);
    }
  });

  onMount(() => {
    void refreshAll();
    return registerDirtyGuard(
      "ai-provider-form",
      zh ? "AI 模型配置" : "AI Provider Config",
      () => showForm,
    );
  });
</script>

<section class="aip-card" aria-label={zh ? "统一 AI Provider 引擎" : "Unified AI Provider Engine"}>
  <header class="aip-head">
    <div class="aip-title-row">
      <span class="aip-title">{zh ? "AI Provider 引擎" : "AI Provider Engine"}</span>
      <span class="aip-sub f-mono">{zh ? "本地优先 · 脱敏外联" : "Local-first · Sanitized"}</span>
    </div>
    <div class="aip-head-actions">
      <button
        class="btn btn-xs"
        onclick={() => {
          showAudit = !showAudit;
        }}
        disabled={locked}
      >
        {showAudit
          ? zh
            ? "隐藏审计"
            : "Hide Audit"
          : zh
            ? `审计 (${traces.length})`
            : `Audit (${traces.length})`}
      </button>
      <button
        class="btn btn-xs btn-gold"
        onclick={() => {
          if (showForm) {
            showForm = false;
            resetForm();
          } else {
            resetForm();
            showForm = true;
          }
        }}
        disabled={locked}
      >
        {showForm ? (zh ? "取消" : "Cancel") : zh ? "新增模型" : "Add Provider"}
      </button>
      {#if !showForm}
        <button
          type="button"
          class="btn btn-xs"
          disabled={fullMaskBlocked}
          onclick={applyStep5Preset}
        >
          Step-5
        </button>
      {/if}
    </div>
  </header>

  {#if fullMaskBlocked}
    <div class="aip-banner warn" data-error-code="PRIVACY_MASK_BLOCKED" style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
      <span>
        {zh
          ? "防窥模式已暂停外部模型配置与测试，仅允许本机服务"
          : "External models paused in privacy mask; local services only"}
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

  {#if panelError}
    <div class="aip-banner bad" role="alert">{panelError}</div>
  {/if}

  {#if lastTest}
    <div class="aip-test-res f-mono" class:ok={lastTest.ok} class:bad={!lastTest.ok}>
      <span>{lastTest.ok ? "OK" : "FAIL"}</span>
      <span>{fullMaskBlocked ? "••••••" : lastTest.model_id}</span>
      <span>{lastTest.latency_ms}ms</span>
      <span>{zh ? `Token ${lastTest.total_tokens}` : `Tokens ${lastTest.total_tokens}`}</span>
      {#if lastTest.cred_sha256_prefix}
        <span>{zh ? `指纹 ${fullMaskBlocked ? "••••••" : lastTest.cred_sha256_prefix}` : `FP ${fullMaskBlocked ? "••••••" : lastTest.cred_sha256_prefix}`}</span>
      {/if}
    </div>
  {/if}

  {#if showForm}
    <div class="aip-form">
      <div class="aip-grid">
        <label class="aip-field">
          <span>{zh ? "名称" : "Name"}</span>
          <input
            class="aip-input"
            type="text"
            bind:value={formName}
            placeholder={zh ? "例如 DeepSeek / Local Qwen" : "e.g. DeepSeek / Local Qwen"}
          />
        </label>
        <div class="aip-field">
          <span>{zh ? "协议" : "Protocol"}</span>
          <AnchoredSelect
            class="aip-input"
            size="sm"
            options={[
              { value: "ollama_native", label: zh ? "本地 Ollama" : "Local Ollama" },
              { value: "openai_compat", label: zh ? "OpenAI 兼容" : "OpenAI Compatible" },
              { value: "anthropic", label: "Anthropic" },
              { value: "gemini", label: "Gemini" },
            ]}
            value={formProtocol}
            ariaLabel={zh ? "协议" : "Protocol"}
            onchange={(v) => applyProtocolDefaults(v as AiProviderProtocol)}
          />
        </div>
      </div>

      <label class="aip-field">
        <span>{zh ? "端点 Base URL（外部模型强制 HTTPS）" : "Base URL (HTTPS required for external)"}</span>
        <input class="aip-input f-mono" type="text" bind:value={formBaseUrl} />
      </label>

      <div class="aip-grid">
        <label class="aip-field">
          <span>{zh ? "主模型 ID" : "Model ID"}</span>
          <input class="aip-input f-mono" type="text" bind:value={formModelId} />
        </label>
        <label class="aip-field">
          <span>{zh ? "每日 Token 上限 (0=不限)" : "Daily Token Limit (0=off)"}</span>
          <input class="aip-input f-mono" type="number" min="0" bind:value={formDailyTokenLimit} />
        </label>
      </div>

      {#if formProtocol === "ollama_native"}
        <p class="aip-hint">
          {zh
            ? "本地量化建议：推荐选用 Q4_K_M 及以上量化版本（如 qwen2.5:7b-instruct-q4_K_M / gemma4:27b-q4_k_m），避免低于 Q4 量化导致结构化工具调用 JSON 畸形。"
            : "Local quantization tip: use Q4_K_M or higher quantization to avoid malformed structured tool calls seen below Q4."}
        </p>
      {/if}

      {#if formBlockedByOllamaCloud}
        <div class="aip-banner warn" role="alert" data-error-code="OLLAMA_CLOUD_MODEL_BLOCKED">
          {zh
            ? "已拦截 Ollama :cloud 远程路由模型：为防止本地推理静默出境，请在宿主设置 OLLAMA_NO_CLOUD=1 并切换至纯本地模型。"
            : "Blocked Ollama :cloud remote-routed model: set OLLAMA_NO_CLOUD=1 and switch to a pure local quantized model."}
        </div>
      {/if}

      <div class="aip-field">
        <span>{zh ? "绑定金库凭据（零明文输入）" : "Bound Vault Credential"}</span>
        <AnchoredSelect
          class="aip-input"
          size="sm"
          options={[
            { value: "", label: zh ? "无凭据（仅本地回环）" : "None (local loopback only)" },
            ...entities.map((ent) => ({ value: ent.id, label: `${ent.display_name} · ${entityTypeLabel(ent.entity_type)}` })),
          ]}
        bind:value={formCredentialEntityId}
        ariaLabel={zh ? "绑定金库凭据" : "Bound Vault Credential"}
      />
    </div>

    {#if formProtocol !== "ollama_native"}
      <p class="aip-hint" data-hint="credential-entity-required">
        {zh
          ? "外部模型必须绑定金库凭据实体 credential_entity_id。Step-5：请先创建存放 StepFun API Key 的凭据实体，再在上方选择绑定（不自动填充；未绑定将报 PROVIDER_CREDENTIAL_MISSING）。"
          : "External providers must bind a vault credential entity via credential_entity_id. Step-5: create a credential entity holding the StepFun API Key, then select it above (never auto-filled; unbound calls fail with PROVIDER_CREDENTIAL_MISSING)."}
      </p>
    {/if}

    <div class="aip-grid">
        <div class="aip-field">
          <span>{zh ? "出网代理" : "Proxy Mode"}</span>
          <AnchoredSelect
            class="aip-input"
            size="sm"
            options={[
              { value: "direct", label: zh ? "直连" : "Direct" },
              { value: "http_connect", label: zh ? "HTTP 代理" : "HTTP Proxy" },
            ]}
            value={formProxyMode}
            onchange={(v) => { if (v === "direct" || v === "http_connect") formProxyMode = v; }}
            ariaLabel={zh ? "出网代理" : "Proxy Mode"}
          />
        </div>
        <div class="aip-field">
          <span>{zh ? "同步范围" : "Sync Scope"}</span>
          <AnchoredSelect
            class="aip-input"
            size="sm"
            options={[
              { value: "local_only", label: zh ? "仅本机" : "Local only" },
              { value: "vault_synced", label: zh ? "随库同步" : "Vault synced" },
            ]}
            value={formSyncScope}
            onchange={(v) => { if (v === "local_only" || v === "vault_synced") formSyncScope = v; }}
            ariaLabel={zh ? "同步范围" : "Sync Scope"}
          />
        </div>
      </div>

      {#if formProxyMode === "http_connect"}
        <label class="aip-field">
          <span>{zh ? "代理地址 (http://127.0.0.1:7890)" : "Proxy URL (http://127.0.0.1:7890)"}</span>
          <input class="aip-input f-mono" type="text" bind:value={formProxyUrl} />
        </label>
      {/if}

      <div class="aip-checks">
        <label class="aip-check">
          <input type="checkbox" bind:checked={formIsDefault} />
          <span>{zh ? "设为默认路由" : "Set as default"}</span>
        </label>
        <label class="aip-check">
          <input type="checkbox" bind:checked={formEnabled} />
          <span>{zh ? "启用" : "Enabled"}</span>
        </label>
      </div>

      <div class="aip-form-actions">
        <button
          class="btn btn-xs btn-gold"
          onclick={() => {
            void handleSave();
          }}
          disabled={busySave || locked || formBlockedByMask || formBlockedByOllamaCloud}
        >
          {busySave
            ? zh
              ? "保存中..."
              : "Saving..."
            : editingId
              ? zh
                ? "更新配置"
                : "Update"
              : zh
                ? "加密保存"
                : "Save"}
        </button>
      </div>
    </div>
  {/if}

  {#if providers.length === 0}
    <p class="aip-empty">
      {zh
        ? "尚未配置自定义 AI Provider，自然语言控制台将自动探测本机 127.0.0.1 Ollama 回环。"
        : "No custom AI provider configured; console falls back to local 127.0.0.1 Ollama loopback."}
    </p>
  {:else}
    <ul class="aip-list">
      {#each providers as p (p.id)}
        {@const isL2 = !isLoopbackAiProvider(p.protocol, p.base_url)}
        {@const isCloudBlocked = isProviderOllamaCloudBlocked(p.protocol, p.model_id, p.fast_model_id)}
        <li class="aip-item" class:default-item={p.is_default}>
          <div class="aip-item-main">
            <div class="aip-item-top">
              <span class="aip-name">{p.name}</span>
              <span class="aip-tag f-mono">{protocolLabel(p.protocol)}</span>
              {#if p.is_default}
                <span class="aip-tag gold f-mono">{zh ? "默认" : "DEFAULT"}</span>
              {/if}
            </div>
            <div class="aip-meta f-mono">
              <span>{fullMaskBlocked && isL2 ? "••••••" : p.model_id}</span>
              {#if p.daily_token_limit > 0}
                <span>{zh ? `上限 ${p.daily_token_limit}` : `Cap ${p.daily_token_limit}`}</span>
              {/if}
              {#if p.proxy_mode === "http_connect"}
                <span>{zh ? "代理" : "Proxy"}</span>
              {/if}
              {#if p.credential_entity_id}
                <span>{zh ? "已绑凭据" : "Cred-bound"}</span>
              {/if}
            </div>
          </div>
          <div class="aip-item-ops">
            {#if !p.is_default}
              <button
                class="btn btn-xs"
                onclick={() => {
                  void handleSetDefault(p);
                }}
                disabled={locked || (fullMaskBlocked && isL2)}
              >
                {zh ? "默认" : "Default"}
              </button>
            {/if}
            <button
              class="btn btn-xs"
              onclick={() => {
                void handleTest(p);
              }}
              disabled={locked || busyTestId === p.id || (fullMaskBlocked && isL2) || isCloudBlocked}
              title={isCloudBlocked ? (zh ? "已拦截 Ollama :cloud 远程路由模型" : "Blocked Ollama :cloud model") : undefined}
            >
              {busyTestId === p.id ? "..." : zh ? "测试" : "Test"}
            </button>
            <button
              class="btn btn-xs"
              onclick={() => startEdit(p)}
              disabled={locked || (fullMaskBlocked && isL2)}
            >
              {zh ? "编辑" : "Edit"}
            </button>
            {#if confirmDeleteId === p.id}
              <button
                class="btn btn-xs aip-danger-btn"
                onclick={() => {
                  void handleDelete(p);
                }}
                disabled={locked || busyDeleteId === p.id || (fullMaskBlocked && isL2)}
              >
                {zh ? "确认删除" : "Confirm"}
              </button>
              <button
                class="btn btn-xs"
                onclick={() => {
                  confirmDeleteId = null;
                }}
                disabled={locked || busyDeleteId === p.id}
              >
                {zh ? "取消" : "Cancel"}
              </button>
            {:else}
              <button
                class="btn btn-xs"
                onclick={() => {
                  confirmDeleteId = p.id;
                }}
                disabled={locked || busyDeleteId === p.id || (fullMaskBlocked && isL2)}
              >
                {zh ? "删除" : "Delete"}
              </button>
            {/if}
          </div>
        </li>
      {/each}
    </ul>
  {/if}

  {#if showAudit}
    <div class="aip-audit">
      <div class="aip-audit-head f-mono">
        <span>{zh ? `脱敏会话 ${sessions.length}` : `Sessions ${sessions.length}`}</span>
        <span>{zh ? `调用审计 ${traces.length}` : `Traces ${traces.length}`}</span>
      </div>
      {#if traces.length === 0}
        <p class="aip-empty">{zh ? "暂无 AI 调用审计记录" : "No AI traces yet"}</p>
      {:else}
        <ul class="aip-trace-list f-mono">
          {#each traces as tr (tr.id)}
            <li class="aip-trace-row">
              <span class="aip-trace-status" class:ok={tr.outcome === "ok"} class:bad={tr.outcome !== "ok"}>
                {outcomeLabel(tr.outcome)}
              </span>
              <span class="aip-trace-model">{fullMaskBlocked ? "••••••" : tr.model_id}</span>
              <span>{routeTierLabel(tr.route_tier)}</span>
              <span>{zh ? `Token ${tr.total_tokens}` : `Tokens ${tr.total_tokens}`}</span>
              <span>{tr.latency_ms}ms</span>
              <span>{zh ? `脱敏 ${tr.airlock_redacted_count}` : `Redacted ${tr.airlock_redacted_count}`}</span>
            </li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}
</section>

<style>
  .aip-card {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-in);
  }
  .aip-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .aip-title-row {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 6px;
  }
  .aip-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .aip-sub {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .aip-head-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .aip-banner {
    font-size: 11px;
    line-height: 1.4;
    padding: 6px 8px;
    border-radius: 7px;
    border: 1px solid var(--l-1);
  }
  .aip-banner.warn {
    color: var(--warn);
    border-color: var(--warn);
    background: var(--bg-2);
  }
  .aip-banner.bad {
    color: var(--err);
    border-color: var(--err);
    background: var(--bg-2);
  }
  .aip-test-res {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 11px;
    font-variant-numeric: tabular-nums;
    padding: 5px 8px;
    border-radius: 7px;
    background: var(--bg-2);
    border: 1px solid var(--l-1);
  }
  .aip-test-res.ok {
    color: var(--ok);
  }
  .aip-test-res.bad {
    color: var(--err);
  }
  .aip-form {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px;
    border-radius: 7px;
    background: var(--bg-2);
    border: 1px solid var(--l-1);
  }
  .aip-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 6px;
  }
  .aip-field {
    display: flex;
    flex-direction: column;
    gap: 3px;
    font-size: 10.5px;
    color: var(--t-2);
  }
  .aip-input {
    width: 100%;
    padding: 4px 6px;
    font-size: 11.5px;
    color: var(--t-1);
    background: var(--bg-1);
    border: 1px solid var(--l-1);
    border-radius: 7px;
  }
  .aip-checks {
    display: flex;
    align-items: center;
    gap: 12px;
    font-size: 11px;
    color: var(--t-2);
  }
  .aip-check {
    display: inline-flex;
    align-items: center;
    gap: 4px;
  }
  .aip-form-actions {
    display: flex;
    justify-content: flex-end;
  }
  .aip-empty {
    margin: 0;
    font-size: 11px;
    color: var(--t-3);
  }
  .aip-hint {
    margin: 0;
    font-size: 10.5px;
    line-height: 1.4;
    color: var(--t-3);
  }
  .aip-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .aip-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 6px 8px;
    border-radius: 7px;
    background: var(--bg-2);
    border: 1px solid var(--l-1);
  }
  .aip-item.default-item {
    border-color: var(--gold);
  }
  .aip-item-main {
    display: flex;
    flex-direction: column;
    gap: 3px;
    min-width: 0;
  }
  .aip-item-top {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .aip-name {
    font-size: 12px;
    font-weight: 600;
    color: var(--t-1);
  }
  .aip-tag {
    font-size: 10px;
    padding: 1px 5px;
    border-radius: 5px;
    background: var(--bg-1);
    border: 1px solid var(--l-1);
    color: var(--t-2);
  }
  .aip-tag.gold {
    color: var(--gold);
    border-color: var(--gold);
  }
  .aip-meta {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 10.5px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .aip-item-ops {
    display: flex;
    align-items: center;
    gap: 4px;
    flex-shrink: 0;
  }
  .aip-danger-btn {
    color: var(--err);
    border-color: var(--err);
  }
  .aip-audit {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 6px;
    border-top: 1px solid var(--l-1);
  }
  .aip-audit-head {
    display: flex;
    justify-content: space-between;
    font-size: 10.5px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .aip-trace-list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .aip-trace-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    font-size: 10.5px;
    color: var(--t-2);
    font-variant-numeric: tabular-nums;
    padding: 4px 6px;
    border-radius: 5px;
    background: var(--bg-2);
  }
  .aip-trace-status.ok {
    color: var(--ok);
  }
  .aip-trace-status.bad {
    color: var(--err);
  }
  .aip-trace-model {
    color: var(--t-1);
    font-weight: 600;
  }
</style>
