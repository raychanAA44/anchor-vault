<!-- Anchor Vault Wave R4-4 · 受控联网沙盒面板（独立 IP 健康探测 + 内向受控 Search MCP） -->
<script lang="ts">
  import { onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import {
    getInwardSearchStatus,
    getNetProbeStatus,
    queryInwardSearch,
    runNetProbe,
    setInwardSearchEnabled,
    setNetProbeEnabled,
    type InwardSearchQueryResponse,
    type InwardSearchStatusDto,
    type NetProbeRunResponse,
    type NetProbeStatusDto,
  } from "../../ipc/r4NetBridge";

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
    }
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
  });

  async function handleToggleProbe(): Promise<void> {
    if (busyProbeToggle || locked) return;
    const nextEnabled = !(probeStatus?.enabled ?? false);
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

  async function handleToggleSearch(): Promise<void> {
    if (busySearchToggle || locked) return;
    const nextEnabled = !(searchStatus?.enabled ?? false);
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
      <button
        type="button"
        class="btn btn-xs"
        class:btn-gold={!probeStatus?.enabled}
        disabled={busyProbeToggle || locked || (!probeStatus?.enabled && fullMaskBlocked)}
        onclick={() => { void handleToggleProbe(); }}
      >
        {probeStatus?.enabled ? (zh ? "关闭" : "Disable") : (zh ? "开启" : "Enable")}
      </button>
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
      <button
        type="button"
        class="btn btn-xs"
        class:btn-gold={!searchStatus?.enabled}
        disabled={busySearchToggle || locked || (!searchStatus?.enabled && fullMaskBlocked)}
        onclick={() => { void handleToggleSearch(); }}
      >
        {searchStatus?.enabled ? (zh ? "关闭" : "Disable") : (zh ? "开启" : "Enable")}
      </button>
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
