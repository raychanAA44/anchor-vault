<!-- Anchor Vault Wave R4-4 · 受控联网沙盒面板（独立 IP 健康探测 + 内向受控 Search MCP） -->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import {
    deleteHttpAclRule,
    getInwardSearchStatus,
    getNetProbeStatus,
    listHttpAclRules,
    queryInwardSearch,
    runNetProbe,
    setInwardSearchEnabled,
    setNetProbeEnabled,
    upsertHttpAclRule,
    type HttpAclRuleDto,
    type InwardSearchQueryResponse,
    type InwardSearchStatusDto,
    type NetProbeRunResponse,
    type NetProbeStatusDto,
  } from "../../ipc/r4NetBridge";
  import RuleToggleList, { type RuleToggleItem } from "../policy/RuleToggleList.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const locked = $derived(appState.locked);

  let probeStatus = $state<NetProbeStatusDto | null>(null);
  let probeUrl = $state("https://1.1.1.1/cdn-cgi/trace");
  let probeResult = $state<NetProbeRunResponse | null>(null);
  let probeError = $state<string | null>(null);
  let busyProbeToggle = $state(false);
  let busyProbeRun = $state(false);

  let searchStatus = $state<InwardSearchStatusDto | null>(null);
  let searchEndpoint = $state("https://api.duckduckgo.com/");
  let searchQuery = $state("");
  let searchResult = $state<InwardSearchQueryResponse | null>(null);
  let searchError = $state<string | null>(null);
  let busySearchToggle = $state(false);
  let busySearchRun = $state(false);

  // WO-UX-W2-01 · HTTP ACL 三维规则（方法 / 路径前缀 / 审批档位）
  let aclRules = $state<HttpAclRuleDto[]>([]);
  let aclError = $state<string | null>(null);
  let aclBusy = $state(false);
  let aclClientId = $state("");
  let aclMethodsText = $state("GET, HEAD");
  let aclPathsText = $state("/v1/*");
  let aclApproval = $state("session");
  let aclNewId = $state<string | null>(null);
  let aclNewTimer = 0;

  function extractErrMsg(err: unknown, fallback: string): string {
    if (typeof err === "string" && err.trim()) return err.trim();
    if (err && typeof err === "object") {
      const rec = err as { message?: unknown };
      if (typeof rec.message === "string" && rec.message.trim()) return rec.message.trim();
    }
    return fallback;
  }

  function clearProbeTransient(): void {
    probeResult = null;
    probeError = null;
  }

  function clearSearchTransient(): void {
    searchQuery = "";
    searchResult = null;
    searchError = null;
  }

  $effect(() => {
    if (locked) {
      clearProbeTransient();
      clearSearchTransient();
      probeStatus = null;
      searchStatus = null;
      aclRules = [];
      aclError = null;
      aclNewId = null;
      aclClientId = "";
    }
  });

  const sandboxSwitchItems = $derived.by<RuleToggleItem[]>(() => [
    {
      id: "net-probe",
      title: zh ? "IP 健康探测" : "IP Health Probe",
      subtitle: zh ? "独立公网 HTTPS 健康探测" : "Standalone public HTTPS health probe",
      enabled: probeStatus?.enabled ?? false,
      disabled: busyProbeToggle || locked,
      conditions: [zh ? "默认关闭" : "Default off", zh ? "仅公网" : "Public only", zh ? "禁跳转" : "No redirect"],
    },
    {
      id: "inward-search",
      title: zh ? "内向 Search MCP" : "Inward Search MCP",
      subtitle: zh ? "站内受控只读搜索" : "Inward controlled read-only search",
      enabled: searchStatus?.enabled ?? false,
      disabled: busySearchToggle || locked,
      conditions: [zh ? "默认关闭" : "Default off", zh ? "自动脱敏" : "Auto-redacted"],
    },
  ]);

  function approvalLabel(mode: string): string {
    if (mode === "each") return zh ? "每请求审批" : "Approve each";
    if (mode === "session") return zh ? "会话审批" : "Session approval";
    if (mode === "auto_readonly") return zh ? "只读自动" : "Auto readonly";
    return mode;
  }

  const aclItems = $derived.by<RuleToggleItem[]>(() =>
    aclRules.map((rule) => ({
      id: rule.id,
      title: rule.client_id,
      subtitle: rule.entity_id ? `${zh ? "实体" : "Entity"} ${rule.entity_id}` : undefined,
      enabled: true,
      isNew: aclNewId === rule.id,
      conditions: [
        ...rule.allowed_methods,
        ...rule.allowed_path_prefixes,
        approvalLabel(rule.approval_mode),
      ],
    })),
  );

  function splitCsv(text: string): string[] {
    return text
      .split(/[\n,，]/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  async function loadAclRules(): Promise<void> {
    if (locked) return;
    try {
      aclRules = await listHttpAclRules();
    } catch (err) {
      aclError = extractErrMsg(
        err,
        zh ? "读取 HTTP ACL 规则失败" : "Failed to load HTTP ACL rules",
      );
    }
  }

  async function handleAclAdd(): Promise<void> {
    if (aclBusy || locked) return;
    if (fullMaskBlocked) {
      aclError = zh
        ? "全防窥遮蔽模式已阻断新增 HTTP ACL 规则"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("新增 HTTP ACL", "Add HTTP ACL rule");
      return;
    }
    const clientId = aclClientId.trim();
    const methods = splitCsv(aclMethodsText).map((m) => m.toUpperCase());
    const paths = splitCsv(aclPathsText);
    if (!clientId || methods.length === 0 || paths.length === 0) {
      aclError = zh
        ? "请填写客户端标识、允许方法与路径前缀"
        : "Enter client id, allowed methods and path prefixes";
      return;
    }
    aclBusy = true;
    aclError = null;
    try {
      const saved = await upsertHttpAclRule({
        client_id: clientId,
        allowed_methods: methods,
        allowed_path_prefixes: paths,
        approval_mode: aclApproval,
      });
      aclRules = [saved, ...aclRules.filter((r) => r.id !== saved.id)];
      aclNewId = saved.id;
      window.clearTimeout(aclNewTimer);
      aclNewTimer = window.setTimeout(() => {
        aclNewId = null;
      }, 360);
      showToast(
        zh
          ? `HTTP ACL 规则已保存 · ${saved.client_id}`
          : `HTTP ACL rule saved · ${saved.client_id}`,
      );
    } catch (err) {
      aclError = extractErrMsg(
        err,
        zh ? "保存 HTTP ACL 规则失败" : "Failed to save HTTP ACL rule",
      );
    } finally {
      aclBusy = false;
    }
  }

  async function handleAclDeleteById(ruleId: string): Promise<void> {
    if (aclBusy || locked) return;
    if (fullMaskBlocked) {
      aclError = zh
        ? "全防窥遮蔽模式已阻断删除 HTTP ACL 规则"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("删除 HTTP ACL", "Delete HTTP ACL rule");
      return;
    }
    aclBusy = true;
    aclError = null;
    try {
      const resp = await deleteHttpAclRule({ id: ruleId });
      aclRules = aclRules.filter((r) => r.id !== ruleId);
      showToast(
        zh
          ? `HTTP ACL 规则已删除 · audit ${resp.audit_seq}`
          : `HTTP ACL rule deleted · audit ${resp.audit_seq}`,
      );
    } catch (err) {
      aclError = extractErrMsg(
        err,
        zh ? "删除 HTTP ACL 规则失败" : "Failed to delete HTTP ACL rule",
      );
    } finally {
      aclBusy = false;
    }
  }

  // ACL 规则无独立 enabled 列：开关语义为“规则在册即放行”，关即删除该规则（与删除按钮同效）。
  function handleAclToggle(item: RuleToggleItem, nextEnabled: boolean): void {
    if (nextEnabled === item.enabled) return;
    if (!nextEnabled) void handleAclDeleteById(item.id);
  }

  function handleSandboxToggle(item: RuleToggleItem, nextEnabled: boolean): void {
    if (item.id === "net-probe") {
      void handleToggleProbe(nextEnabled);
    } else if (item.id === "inward-search") {
      void handleToggleSearch(nextEnabled);
    }
  }

  onDestroy(() => {
    window.clearTimeout(aclNewTimer);
  });

  async function refreshStatuses(): Promise<void> {
    if (locked) return;
    try {
      const [ps, ss] = await Promise.all([getNetProbeStatus(), getInwardSearchStatus()]);
      probeStatus = ps;
      searchStatus = ss;
      if (ss.endpoint_url) {
        searchEndpoint = ss.endpoint_url;
      }
    } catch (err) {
      probeError = extractErrMsg(
        err,
        zh ? "读取受控联网状态失败" : "Failed to load network sandbox state",
      );
    }
  }

  onMount(() => {
    void refreshStatuses();
    void loadAclRules();
  });

  async function handleToggleProbe(explicitNext?: boolean): Promise<void> {
    if (busyProbeToggle || locked) return;
    const nextEnabled = explicitNext ?? !(probeStatus?.enabled ?? false);
    if (nextEnabled && fullMaskBlocked) {
      probeError = zh
        ? "全防窥遮蔽模式已阻断开启探测"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("开启探测", "Enable probe");
      return;
    }
    busyProbeToggle = true;
    probeError = null;
    try {
      probeStatus = await setNetProbeEnabled({ enabled: nextEnabled });
      if (!probeStatus.enabled) {
        clearProbeTransient();
      }
      showToast(
        probeStatus.enabled
          ? (zh ? "IP 健康探测已开启" : "IP probe enabled")
          : (zh ? "IP 健康探测已关闭" : "IP probe disabled"),
      );
    } catch (err) {
      probeError = extractErrMsg(
        err,
        zh ? "切换 IP 探测开关失败" : "Failed to toggle IP probe",
      );
    } finally {
      busyProbeToggle = false;
    }
  }

  async function handleRunProbe(): Promise<void> {
    if (busyProbeRun || locked || !probeStatus?.enabled) return;
    if (fullMaskBlocked) {
      probeError = zh
        ? "全防窥遮蔽模式已阻断执行探测"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("执行探测", "Run probe");
      return;
    }
    const target = probeUrl.trim();
    if (!target) {
      probeError = zh ? "请输入公网 HTTPS 目标 URL" : "Enter a public HTTPS URL";
      return;
    }
    busyProbeRun = true;
    probeError = null;
    try {
      probeResult = await runNetProbe({ url: target });
      probeStatus = await getNetProbeStatus();
    } catch (err) {
      probeResult = null;
      probeError = extractErrMsg(err, zh ? "IP 探测执行失败" : "IP probe failed");
    } finally {
      busyProbeRun = false;
    }
  }

  async function handleToggleSearch(explicitNext?: boolean): Promise<void> {
    if (busySearchToggle || locked) return;
    const nextEnabled = explicitNext ?? !(searchStatus?.enabled ?? false);
    if (nextEnabled && fullMaskBlocked) {
      searchError = zh
        ? "全防窥遮蔽模式已阻断开启检索"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("开启检索", "Enable search");
      return;
    }
    busySearchToggle = true;
    searchError = null;
    try {
      const ep = searchEndpoint.trim() || undefined;
      searchStatus = await setInwardSearchEnabled({
        enabled: nextEnabled,
        endpoint_url: ep,
      });
      if (searchStatus.endpoint_url) {
        searchEndpoint = searchStatus.endpoint_url;
      }
      if (!searchStatus.enabled) {
        clearSearchTransient();
      }
      showToast(
        searchStatus.enabled
          ? (zh ? "内向 Search MCP 已开启" : "Inward Search MCP enabled")
          : (zh ? "内向 Search MCP 已关闭" : "Inward Search MCP disabled"),
      );
    } catch (err) {
      searchError = extractErrMsg(
        err,
        zh ? "切换 Search MCP 开关失败" : "Failed to toggle Search MCP",
      );
    } finally {
      busySearchToggle = false;
    }
  }

  async function handleRunSearch(): Promise<void> {
    if (busySearchRun || locked || !searchStatus?.enabled) return;
    if (fullMaskBlocked) {
      searchError = zh
        ? "全防窥遮蔽模式已阻断安全检索"
        : "Blocked in full privacy mask mode";
      showPrivacyMaskBlockedToast("安全检索", "Run search");
      return;
    }
    const q = searchQuery.trim();
    if (!q) {
      searchError = zh ? "请输入只读检索词" : "Enter a read-only search query";
      return;
    }
    busySearchRun = true;
    searchError = null;
    try {
      const ep = searchEndpoint.trim() || undefined;
      searchResult = await queryInwardSearch({
        query: q,
        limit: 5,
        endpoint_url: ep,
      });
      searchStatus = await getInwardSearchStatus();
    } catch (err) {
      searchResult = null;
      searchError = extractErrMsg(err, zh ? "安全检索失败" : "Inward search failed");
    } finally {
      busySearchRun = false;
    }
  }
</script>

<section class="nsp" aria-label={zh ? "受控联网沙盒" : "Controlled Network Sandbox"}>
  <header class="nsp-head">
    <div class="nsp-title-row">
      <span class="nsp-title">{zh ? "受控联网沙盒" : "Network Sandbox"}</span>
      <span class="nsp-sub f-mono">
        {zh ? "默认关闭 · 禁跳转 · 仅公网" : "Default off · No redirect · Public only"}
      </span>
    </div>
  </header>

  {#if fullMaskBlocked}
    <div class="nsp-warn" role="status" data-error-code="PRIVACY_MASK_BLOCKED" style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
      <span>
        {zh
          ? "全防窥态已阻断探测与检索，敏感输出已遮罩。"
          : "Probes and searches blocked in full mask mode."}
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

  <!-- 核心开关：沙盒两项能力统一由规则开关清单承载（保留下方表单与结果区） -->
  <div class="nsp-sec">
    <div class="nsp-sec-head">
      <span class="nsp-sec-title">{zh ? "沙盒核心开关" : "Sandbox core switches"}</span>
    </div>
    <RuleToggleList
      items={sandboxSwitchItems}
      disabled={locked}
      listLabel={zh ? "受控联网沙盒核心开关" : "Controlled network sandbox switches"}
      onToggle={handleSandboxToggle}
    />
    {#if fullMaskBlocked}
      <div class="nsp-empty f-mono">
        {zh ? "全防窥态已阻断开启探测 / 检索（关闭仍可用）" : "Full mask blocks enabling probe / search (disabling allowed)"}
      </div>
    {/if}
  </div>

  <!-- 1. 独立 IP 健康探测沙盒 -->
  <div class="nsp-sec">
    <div class="nsp-sec-head">
      <div class="nsp-status">
        <span class="nsp-dot" class:on={Boolean(probeStatus?.enabled)}></span>
        <span class="nsp-sec-title">{zh ? "IP 健康探测" : "IP Health Probe"}</span>
        <span class="nsp-state f-mono">
          {probeStatus?.enabled ? (zh ? "已开启" : "ON") : (zh ? "已关闭" : "OFF")}
        </span>
      </div>
    </div>

    {#if probeStatus?.enabled && !locked}
      <div class="nsp-form-row">
        <input
          class="nsp-input f-mono"
          type={fullMaskBlocked ? "password" : "url"}
          bind:value={probeUrl}
          placeholder="https://1.1.1.1/cdn-cgi/trace"
          aria-label={zh ? "公网 HTTPS 目标 URL" : "Public HTTPS target URL"}
          disabled={busyProbeRun || locked || fullMaskBlocked}
        />
        <button
          type="button"
          class="btn btn-xs btn-gold"
          disabled={busyProbeRun || locked || fullMaskBlocked}
          onclick={() => { void handleRunProbe(); }}
        >
          {busyProbeRun ? (zh ? "探测中" : "Probing") : (zh ? "执行探测" : "Run Probe")}
        </button>
      </div>
    {/if}

    {#if probeError}
      <div class="nsp-err" role="alert">{probeError}</div>
    {/if}

    {#if probeResult}
      <div class="nsp-metrics f-mono">
        <span class="nsp-kv">
          <span class="nsp-k">IP</span>
          <span class="nsp-v">{fullMaskBlocked ? "••••••••" : probeResult.resolved_ip}</span>
        </span>
        <span class="nsp-kv">
          <span class="nsp-k">HTTP</span>
          <span class="nsp-v">{probeResult.status_code}</span>
        </span>
        <span class="nsp-kv">
          <span class="nsp-k">{zh ? "耗时" : "RTT"}</span>
          <span class="nsp-v">{probeResult.latency_ms}ms</span>
        </span>
        <span class="nsp-kv">
          <span class="nsp-k">{zh ? "字节" : "Bytes"}</span>
          <span class="nsp-v">{probeResult.bytes_read}</span>
        </span>
        <span class="nsp-kv">
          <span class="nsp-k">TLS</span>
          <span class="nsp-v">{probeResult.tls_protocol}</span>
        </span>
      </div>
    {/if}
  </div>

  <!-- 2. 内向受控 Search MCP -->
  <div class="nsp-sec">
    <div class="nsp-sec-head">
      <div class="nsp-status">
        <span class="nsp-dot" class:on={Boolean(searchStatus?.enabled)}></span>
        <span class="nsp-sec-title">{zh ? "内向 Search MCP" : "Inward Search MCP"}</span>
        <span class="nsp-state f-mono">
          {searchStatus?.enabled ? (zh ? "已开启" : "ON") : (zh ? "已关闭" : "OFF")}
        </span>
      </div>
    </div>

    {#if searchStatus?.enabled && !locked}
      <div class="nsp-col">
        <input
          class="nsp-input f-mono"
          type={fullMaskBlocked ? "password" : "url"}
          bind:value={searchEndpoint}
          placeholder="https://api.duckduckgo.com/"
          aria-label={zh ? "只读 HTTPS Search 端点" : "Read-only HTTPS Search endpoint"}
          disabled={busySearchToggle || busySearchRun || locked || fullMaskBlocked}
        />
        <div class="nsp-form-row">
          <input
            class="nsp-input"
            type={fullMaskBlocked ? "password" : "text"}
            bind:value={searchQuery}
            placeholder={zh ? "输入只读检索词（自动脱敏）" : "Read-only query (auto-redacted)"}
            aria-label={zh ? "只读检索词" : "Read-only search query"}
            disabled={busySearchRun || locked || fullMaskBlocked}
          />
          <button
            type="button"
            class="btn btn-xs btn-gold"
            disabled={busySearchRun || locked || fullMaskBlocked}
            onclick={() => { void handleRunSearch(); }}
          >
            {busySearchRun ? (zh ? "检索中" : "Searching") : (zh ? "安全检索" : "Safe Search")}
          </button>
        </div>
      </div>
    {/if}

    {#if searchError}
      <div class="nsp-err" role="alert">{searchError}</div>
    {/if}

    {#if searchResult}
      <div class="nsp-airlock">
        <div class="nsp-airlock-row f-mono">
          <span class="nsp-k">{zh ? "脱敏查询" : "Sanitized"}</span>
          <span class="nsp-v">
            {fullMaskBlocked ? "••••••••" : searchResult.sanitized_query}
          </span>
        </div>
        {#if searchResult.redacted_count > 0}
          <div class="nsp-warn f-mono">
            {zh
              ? `已自动脱敏 ${searchResult.redacted_count} 处`
              : `Auto-redacted ${searchResult.redacted_count} item(s)`}
          </div>
        {/if}
      </div>

      {#if searchResult.hits.length === 0}
        <div class="nsp-empty">
          {zh ? "无命中结果" : "No hits returned"}
        </div>
      {:else}
        <div class="nsp-hits">
          {#each searchResult.hits as hit, idx (`${idx}-${hit.url}`)}
            <article class="nsp-hit">
              <div class="nsp-hit-title">
                {fullMaskBlocked ? "••••••••" : hit.title}
              </div>
              <div class="nsp-hit-url f-mono">
                {fullMaskBlocked ? "••••••••" : hit.url}
              </div>
              {#if hit.snippet}
                <div class="nsp-hit-snippet">
                  {fullMaskBlocked ? "••••••••" : hit.snippet}
                </div>
              {/if}
            </article>
          {/each}
        </div>
      {/if}
    {/if}
  </div>

  <!-- 3. HTTP 代理方法/路径白名单（HTTP ACL） -->
  <div class="nsp-sec">
    <div class="nsp-sec-head">
      <span class="nsp-sec-title">{zh ? "HTTP 代理方法/路径白名单（HTTP ACL）" : "HTTP proxy method/path allowlist (HTTP ACL)"}</span>
    </div>
    <RuleToggleList
      items={aclItems}
      disabled={aclBusy || locked || fullMaskBlocked}
      emptyText={zh ? "暂无 HTTP ACL 规则" : "No HTTP ACL rules"}
      listLabel={zh ? "HTTP ACL 规则" : "HTTP ACL rules"}
      onToggle={handleAclToggle}
      onDelete={(item) => { void handleAclDeleteById(item.id); }}
    />
    <div class="nsp-col">
      <input
        class="nsp-input f-mono"
        type={fullMaskBlocked ? "password" : "text"}
        bind:value={aclClientId}
        placeholder={zh ? "客户端标识（如 mcp-client）" : "Client id (e.g. mcp-client)"}
        aria-label={zh ? "HTTP ACL 客户端标识" : "HTTP ACL client id"}
        autocomplete="off"
        spellcheck={false}
        disabled={aclBusy || locked || fullMaskBlocked}
      />
      <div class="nsp-form-row">
        <input
          class="nsp-input f-mono"
          type={fullMaskBlocked ? "password" : "text"}
          bind:value={aclMethodsText}
          placeholder={zh ? "允许方法（逗号分隔，如 GET, HEAD）" : "Allowed methods (comma separated)"}
          aria-label={zh ? "允许的 HTTP 方法" : "Allowed HTTP methods"}
          autocomplete="off"
          spellcheck={false}
          disabled={aclBusy || locked || fullMaskBlocked}
        />
        <input
          class="nsp-input f-mono"
          type={fullMaskBlocked ? "password" : "text"}
          bind:value={aclPathsText}
          placeholder={zh ? "路径前缀（逗号分隔，如 /v1/*）" : "Path prefixes (comma separated)"}
          aria-label={zh ? "允许的路径前缀" : "Allowed path prefixes"}
          autocomplete="off"
          spellcheck={false}
          disabled={aclBusy || locked || fullMaskBlocked}
        />
      </div>
      <div class="nsp-form-row">
        <AnchoredSelect
          class="nsp-input f-mono"
          size="sm"
          options={[
            { value: "each", label: zh ? "每请求审批" : "Approve each" },
            { value: "session", label: zh ? "会话审批" : "Session approval" },
            { value: "auto_readonly", label: zh ? "只读自动放行" : "Auto readonly" },
          ]}
          bind:value={aclApproval}
          ariaLabel={zh ? "审批档位" : "Approval tier"}
          disabled={aclBusy || locked || fullMaskBlocked}
        />
        <button
          type="button"
          class="btn btn-xs btn-gold"
          disabled={aclBusy || locked || fullMaskBlocked || !aclClientId.trim()}
          onclick={() => { void handleAclAdd(); }}
        >
          {aclBusy ? (zh ? "保存中" : "Saving") : (zh ? "新增规则" : "Add rule")}
        </button>
      </div>
    </div>
    {#if aclError}
      <div class="nsp-err" role="alert">{aclError}</div>
    {/if}
  </div>
</section>

<style>
  .nsp {
    display: flex;
    flex-direction: column;
    gap: 8px;
    padding: 10px 12px;
    border: 1px solid var(--l-1);
    background: var(--bg-in);
    border-radius: 10px;
  }
  .nsp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .nsp-title-row {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    gap: 6px;
  }
  .nsp-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .nsp-sub {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .nsp-sec {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding-top: 6px;
    border-top: 1px solid var(--l-1);
  }
  .nsp-sec-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .nsp-status {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .nsp-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--warn);
    flex-shrink: 0;
  }
  .nsp-dot.on {
    background: var(--ok);
  }
  .nsp-sec-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-2);
    white-space: nowrap;
  }
  .nsp-state {
    font-size: 10.5px;
    color: var(--t-3);
    white-space: nowrap;
  }
  .nsp-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .nsp-form-row {
    display: grid;
    grid-template-columns: minmax(0, 1fr) auto;
    gap: 6px;
  }
  .nsp-input {
    min-width: 0;
    padding: 4px 7px;
    border: 1px solid var(--l-2);
    background: var(--bg-0);
    color: var(--t-1);
    font-size: 11.5px;
    border-radius: 7px;
  }
  .nsp-warn {
    padding: 5px 8px;
    border: 1px solid var(--warn);
    background: var(--bg-1);
    color: var(--warn);
    font-size: 11px;
    line-height: 1.4;
    border-radius: 7px;
  }
  .nsp-err {
    padding: 5px 8px;
    border: 1px solid var(--err);
    background: var(--bg-1);
    color: var(--err);
    font-size: 11px;
    line-height: 1.4;
    border-radius: 7px;
  }
  .nsp-metrics {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
    font-variant-numeric: tabular-nums;
  }
  .nsp-kv {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-size: 10.5px;
    white-space: nowrap;
  }
  .nsp-k {
    color: var(--t-3);
  }
  .nsp-v {
    color: var(--t-1);
    font-variant-numeric: tabular-nums;
  }
  .nsp-airlock {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .nsp-airlock-row {
    display: flex;
    align-items: baseline;
    gap: 6px;
    padding: 4px 7px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
    font-size: 10.5px;
    min-width: 0;
  }
  .nsp-airlock-row .nsp-v {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nsp-empty {
    font-size: 11px;
    color: var(--t-3);
    padding: 2px 0;
  }
  .nsp-hits {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .nsp-hit {
    display: flex;
    flex-direction: column;
    gap: 2px;
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
  }
  .nsp-hit-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nsp-hit-url {
    font-size: 10px;
    color: var(--gold);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nsp-hit-snippet {
    font-size: 10.5px;
    color: var(--t-2);
    line-height: 1.4;
  }
</style>
