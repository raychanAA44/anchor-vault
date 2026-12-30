<!-- Anchor Vault Wave R5-4 · 金库内 NHI（非人类身份）一等台账与 30 天真实调用观测
     - 严格挂载在既有「金库」目录视角内（严守 4 主导航不膨胀）
     - 清晰区分机器凭据（API 密钥 / Bot 令牌 / OAuth 应用 / 部署私钥 / AI 客户端）与普通人类账号
     - 100% 消费后端真实 30 天观测与权限漂移数据，零假指标，空态诚实透明
     - 全量语义 CSS 变量（Dark/Light 双主题一致）、中英双语、防窥保护与一键直达三步零停机轮换
-->
<script lang="ts">
  import { onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import { openTarget } from "../../stores/navigationStore.svelte";
  import { hasTauriRuntime, privateCopy } from "../../stores/vaultStore.svelte";
  import { claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import { requestCodingShieldSection } from "../../stores/codingShieldState.svelte";
  import {
    getNhiDetail,
    type NhiIdentityDetailDto,
    type NhiRiskKind,
  } from "../../ipc/r5NhiBridge";
  import {
    nhiState,
    openNhiRotationModal,
    refreshNhiAudit,
    refreshNhiLedger,
  } from "../../stores/nhiState.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import AgentIdentityCard from "../nhi/AgentIdentityCard.svelte";

  type FilterKind = "all" | "risk" | "active_30d" | "managed";

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");
  const desktopRuntime = $derived(hasTauriRuntime());

  let searchQuery = $state("");
  let activeFilter = $state<FilterKind>("all");
  let detailOverride = $state<NhiIdentityDetailDto | null>(null);
  let loadingDetail = $state(false);

  const filteredItems = $derived.by(() => {
    const q = searchQuery.trim().toLowerCase();
    return nhiState.items.filter((item) => {
      if (activeFilter === "risk" && item.risk_flags.length === 0) return false;
      if (activeFilter === "active_30d" && item.usage_30d.total_calls_30d === 0) return false;
      if (activeFilter === "managed" && !item.av_pointer) return false;
      if (!q) return true;
      return (
        item.display_name.toLowerCase().includes(q) ||
        item.issuer.toLowerCase().includes(q) ||
        item.credential_kind.toLowerCase().includes(q) ||
        (item.owner_display_name?.toLowerCase().includes(q) ?? false) ||
        (item.av_pointer?.toLowerCase().includes(q) ?? false)
      );
    });
  });

  const selectedItem = $derived.by<NhiIdentityDetailDto | null>(() => {
    const id = nhiState.selectedIdentityId;
    if (detailOverride && detailOverride.id === id) {
      const fromList = nhiState.items.find((x) => x.id === id);
      return fromList && fromList.updated_at_ms >= detailOverride.updated_at_ms
        ? fromList
        : detailOverride;
    }
    return (
      nhiState.items.find((x) => x.id === id) ??
      filteredItems[0] ??
      nhiState.items[0] ??
      null
    );
  });

  const riskItemsCount = $derived(
    nhiState.items.filter((x) => x.risk_flags.length > 0).length,
  );

  async function selectIdentity(item: NhiIdentityDetailDto): Promise<void> {
    nhiState.selectedIdentityId = item.id;
    if (!desktopRuntime || appState.locked) return;
    loadingDetail = true;
    try {
      detailOverride = await getNhiDetail(item.id);
    } catch {
      detailOverride = null;
    } finally {
      loadingDetail = false;
    }
  }

  function credentialKindLabel(kind: string): string {
    const map: Record<string, { zh: string; en: string }> = {
      api_key: { zh: "API 密钥", en: "API Key" },
      bot_token: { zh: "机器人令牌", en: "Bot Token" },
      oauth_app: { zh: "OAuth 密钥", en: "OAuth Secret" },
      ssh_deploy_key: { zh: "部署私钥", en: "Deploy Key" },
      mcp_client: { zh: "AI 客户端身份", en: "AI Client Identity" },
      service_account: { zh: "服务账号", en: "Service Account" },
    };
    const hit = map[kind];
    if (hit) return zh ? hit.zh : hit.en;
    return zh ? "机器凭据" : "Machine Secret";
  }

  function sourceLabel(src: string): string {
    const map: Record<string, { zh: string; en: string }> = {
      coding_shield_takeover: { zh: "编码护盾托管", en: "Coding Shield Takeover" },
      mcp_client: { zh: "MCP 客户端治理", en: "MCP Client Governance" },
      manual: { zh: "金库手动纳管", en: "Manual Vault Entry" },
      import: { zh: "批量导入", en: "Imported" },
    };
    const hit = map[src];
    if (hit) return zh ? hit.zh : hit.en;
    return src || (zh ? "金库纳管" : "Vault Managed");
  }

  function channelLabel(ch: string): string {
    const map: Record<string, { zh: string; en: string }> = {
      mcp_blind_exec: { zh: "受控盲执行", en: "Controlled Blind Exec" },
      mcp_http_proxy: { zh: "受控域名代理", en: "Domain-Locked Proxy" },
      coding_shield_inject: { zh: "内存无明文注入", en: "Memory Env Injection" },
      quick_access: { zh: "全局快取条", en: "Quick Access" },
      browser_autofill: { zh: "AI 代登填充", en: "Agentic Autofill" },
    };
    const hit = map[ch];
    if (hit) return zh ? hit.zh : hit.en;
    return ch;
  }

  function riskLabel(risk: NhiRiskKind): { title: string; detail: string; tone: "err" | "warn" } {
    switch (risk) {
      case "expired":
        return {
          title: zh ? "凭据已过期" : "Expired",
          detail: zh
            ? "该机器凭据已超过预设有效期，建议立即执行三步零停机轮换。"
            : "This machine credential has passed its expiry date. Rotate immediately.",
          tone: "err",
        };
      case "expiring_soon":
        return {
          title: zh ? "14 天内即将到期" : "Expiring Soon",
          detail: zh
            ? "凭据即将到期，建议提前完成新旧平滑切换以避免业务中断。"
            : "Expiring within 14 days. Rotate early to avoid service disruption.",
          tone: "warn",
        };
      case "scope_drift":
        return {
          title: zh ? "授权范围存在冗余漂移" : "Scope Drift Detected",
          detail: zh
            ? "已声明权限大于近 30 天实际观测使用的范围，建议在轮换时收紧至最小权限。"
            : "Declared scopes exceed 30-day observed usage. Tighten scopes during rotation.",
          tone: "warn",
        };
      case "zombie_60d":
        return {
          title: zh ? "超 60 天未观测到调用" : "60d Dormant Key",
          detail: zh
            ? "长期休眠的机器凭据存在遗忘泄露风险，建议核实是否停用或轮换。"
            : "No observed activity in over 60 days. Confirm necessity, revoke, or rotate.",
          tone: "warn",
        };
      case "orphan_no_owner":
        return {
          title: zh ? "缺少归属主体关联" : "No Owner Linked",
          detail: zh
            ? "未关联到金库主账号条目，建议补全归属关系以便统一追踪与轮换。"
            : "Not linked to a primary vault account. Bind an owner for full traceability.",
          tone: "warn",
        };
    }
  }

  function urgencyInfo(item: NhiIdentityDetailDto): { label: string; tone: "ok" | "warn" | "err" } {
    if (item.risk_flags.includes("expired")) {
      return { label: zh ? "需立即轮换" : "Rotate Now", tone: "err" };
    }
    if (
      item.risk_flags.includes("expiring_soon") ||
      item.risk_flags.includes("scope_drift") ||
      item.risk_flags.includes("zombie_60d")
    ) {
      return { label: zh ? "建议尽快轮换" : "Rotation Advised", tone: "warn" };
    }
    return { label: zh ? "状态健康" : "Healthy", tone: "ok" };
  }

  function formatTimestamp(ms: number | null | undefined): string {
    if (!ms) return zh ? "暂无记录" : "None yet";
    return new Date(ms).toLocaleString(zh ? "zh-CN" : "en-US", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  }

  function formatDateOnly(ms: number | null | undefined): string {
    if (!ms) return zh ? "未设到期日" : "No expiry set";
    return new Date(ms).toLocaleDateString(zh ? "zh-CN" : "en-US", {
      year: "numeric",
      month: "2-digit",
      day: "2-digit",
    });
  }

  async function copyPointer(item: NhiIdentityDetailDto): Promise<void> {
    if (!item.av_pointer || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("复制安全引用", "Copy safe reference");
      return;
    }
    try {
      const res = await privateCopy({
        text: item.av_pointer,
        target_field: "av_pointer",
        action: "private_copy",
        context: "vault",
        ttl_secs: 30,
      });
      if (!res) {
        if (hasTauriRuntime()) {
          showToast(zh ? "剪贴板写入失败" : "Clipboard write failed");
          return;
        }
        // CLIPBOARD_NON_SENSITIVE_OK: preview fallback for zero-plaintext av_pointer reference
        await navigator.clipboard.writeText(item.av_pointer);
      } else if (!res.copied) {
        showToast(zh ? "剪贴板写入失败" : "Clipboard write failed");
        return;
      }
      claimClipboardLease(`nhi:ptr:${item.id}`, 30_000, zh ? "机器凭据引用" : "NHI reference");
      showToast(zh ? "已复制安全引用标识（不含明文密钥）" : "Copied safe reference (zero plaintext)");
    } catch {
      showToast(zh ? "剪贴板写入失败" : "Clipboard write failed");
    }
  }

  function openCodingShieldTakeover(): void {
    appState.consoleTab = "mcp";
    appState.consoleOpen = true;
    requestCodingShieldSection("takeover");
  }

  async function handleRefresh(): Promise<void> {
    await Promise.allSettled([refreshNhiLedger(), refreshNhiAudit()]);
  }

  onMount(() => {
    if (!appState.locked) {
      void refreshNhiLedger();
    }
  });
</script>

<div class="nhi-workspace" data-nhi-workspace="true">
  <!-- 中栏：机器凭据一等列表与风险筛选 -->
  <section class="nhi-mid" aria-label={zh ? "机器凭据台账" : "Machine identities ledger"}>
    <div class="nhi-mid-head">
      <div class="nhi-search">
        <VaultIcon name="search" size={12} />
        <input
          type="text"
          bind:value={searchQuery}
          placeholder={zh ? "检索密钥名、发行方、归属..." : "Filter key name, issuer, owner..."}
          aria-label={zh ? "检索机器凭据" : "Search machine identities"}
        />
        {#if searchQuery}
          <button type="button" class="nhi-clear" onclick={() => { searchQuery = ""; }}>×</button>
        {/if}
      </div>
      <button
        type="button"
        class="btn btn-xs"
        disabled={nhiState.loadingLedger || appState.locked}
        onclick={() => { void handleRefresh(); }}
      >
        {nhiState.loadingLedger ? (zh ? "刷新中" : "Loading") : (zh ? "刷新" : "Refresh")}
      </button>
    </div>

    <div class="nhi-pills" role="tablist" aria-label={zh ? "机器凭据筛选" : "NHI filters"}>
      <button type="button" role="tab" class="nhi-pill" class:on={activeFilter === "all"} aria-selected={activeFilter === "all"} onclick={() => { activeFilter = "all"; }}>
        {zh ? "全部" : "All"} <span class="f-mono">{nhiState.items.length}</span>
      </button>
      <button type="button" role="tab" class="nhi-pill" class:on={activeFilter === "risk"} aria-selected={activeFilter === "risk"} onclick={() => { activeFilter = "risk"; }}>
        {zh ? "需关注" : "At Risk"} <span class="f-mono">{riskItemsCount}</span>
      </button>
      <button type="button" role="tab" class="nhi-pill" class:on={activeFilter === "active_30d"} aria-selected={activeFilter === "active_30d"} onclick={() => { activeFilter = "active_30d"; }}>
        {zh ? "30天活跃" : "Active 30d"}
      </button>
      <button type="button" role="tab" class="nhi-pill" class:on={activeFilter === "managed"} aria-selected={activeFilter === "managed"} onclick={() => { activeFilter = "managed"; }}>
        {zh ? "零明文托管" : "Managed"}
      </button>
    </div>

    {#if nhiState.ledgerError}
      <div class="nhi-err" role="alert">{nhiState.ledgerError}</div>
    {/if}

    <div class="nhi-list">
      {#if nhiState.loadingLedger && nhiState.items.length === 0}
        <div class="nhi-empty f-mono">{zh ? "正在读取机器凭据台账..." : "Loading machine identities..."}</div>
      {:else if filteredItems.length === 0}
        <div class="nhi-empty-card">
          <div class="nhi-empty-title">
            {nhiState.items.length === 0
              ? (zh ? "暂无纳管的机器凭据" : "No machine identities yet")
              : (zh ? "当前筛选条件下无匹配项" : "No matching machine identities")}
          </div>
          <p class="nhi-empty-desc">
            {zh
              ? "通过「AI 编码护盾」托管第三方明文密钥或纳管 API Key / Bot Token 后，系统将自动在此建立一等台账并统计 30 天真实调用。"
              : "Take over plaintext secrets via AI Coding Shield or manage API keys / bot tokens to track real 30-day usage here."}
          </p>
          <button
            type="button"
            class="btn btn-xs btn-gold"
            onclick={openCodingShieldTakeover}
          >
            {zh ? "前往编码护盾托管明文" : "Open Coding Shield Takeover"}
          </button>
        </div>
      {:else}
        {#each filteredItems as item (item.id)}
          {@const urg = urgencyInfo(item)}
          <button
            type="button"
            class="nhi-row"
            class:selected={selectedItem?.id === item.id}
            data-nhi-row={item.id}
            onclick={() => { void selectIdentity(item); }}
          >
            <div class="nhi-row-top">
              <span class="nhi-row-name">{fullMaskBlocked ? "••••••" : item.display_name}</span>
              <span class="nhi-dot" data-tone={urg.tone} aria-hidden="true"></span>
            </div>
            <div class="nhi-row-meta f-mono">
              <span>{item.issuer}</span>
              <span>·</span>
              <span>{credentialKindLabel(item.credential_kind)}</span>
            </div>
            <div class="nhi-row-foot f-mono">
              <span>
                {zh
                  ? `30天调用 ${item.usage_30d.total_calls_30d} 次`
                  : `${item.usage_30d.total_calls_30d} calls / 30d`}
              </span>
              {#if item.risk_flags.length > 0}
                <span class="nhi-risk-mini" data-tone={urg.tone}>
                  {zh ? `${item.risk_flags.length} 项风险` : `${item.risk_flags.length} risk(s)`}
                </span>
              {:else}
                <span class="nhi-ok-mini">{zh ? "合规" : "Healthy"}</span>
              {/if}
            </div>
          </button>
        {/each}
      {/if}
    </div>
  </section>

  <!-- 右栏：NHI 30 天真实调用观测 + 权限边界 + 三步零停机轮换入口 -->
  <main class="nhi-detail" aria-label={zh ? "机器凭据治理详情" : "Machine identity governance detail"}>
    {#if fullMaskBlocked}
      <div class="nhi-mask-bar" role="alert">
        <span>
          {zh
            ? "隐私防窥已开启：已隐藏敏感标识与安全引用，轮换操作已暂停。"
            : "Privacy mask is active: sensitive labels and references are hidden; rotation is paused."}
        </span>
        <button type="button" class="btn btn-xs" onclick={() => setMaskingMode("head_tail")}>
          {zh ? "解除防窥" : "Unmask"}
        </button>
      </div>
    {/if}

    {#if !desktopRuntime}
      <div class="nhi-preview-note">
        {zh
          ? "当前为纯浏览器预览态，不编造模拟调用次数；桌面端将直接展示本机 30 天真实调用记录与轮换剧本。"
          : "Browser preview never fabricates 30-day usage metrics. Desktop mode shows live local usage and rotation playbooks."}
      </div>
    {/if}

    {#if !selectedItem}
      <div class="nhi-detail-empty">
        <VaultIcon name="key" size={22} />
        <h4>{zh ? "非人类身份（NHI）治理台账" : "Non-Human Identity (NHI) Governance"}</h4>
        <p>
          {zh
            ? "这里专门管理 API Key、Bot Token、OAuth 密钥与 AI 客户端凭据，与普通人类登录账号清晰隔离。选中左侧任一条目即可查看近 30 天真实调用、权限漂移并发起三步零停机轮换。"
            : "Manage API keys, bot tokens, OAuth secrets, and AI client credentials separately from human logins. Select an item to inspect 30-day real usage, scope drift, and zero-downtime rotation."}
        </p>
      </div>
    {:else}
      {@const urg = urgencyInfo(selectedItem)}
      <div class="nhi-detail-inner" data-nhi-detail={selectedItem.id}>
        <header class="nhi-d-head">
          <div class="nhi-d-title-col">
            <div class="nhi-d-title-row">
              <h3>{fullMaskBlocked ? "••••••" : selectedItem.display_name}</h3>
              <span class="nhi-kind-pill">{credentialKindLabel(selectedItem.credential_kind)}</span>
              <span class="nhi-urg-pill" data-tone={urg.tone}>{urg.label}</span>
            </div>
            <div class="nhi-d-sub f-mono">
              <span>{zh ? "发行方" : "Issuer"}: {selectedItem.issuer}</span>
              <span>·</span>
              <span>{zh ? "来源" : "Source"}: {sourceLabel(selectedItem.source)}</span>
              {#if selectedItem.owner_display_name}
                <span>·</span>
                <span>{zh ? "归属" : "Owner"}: {fullMaskBlocked ? "••••" : selectedItem.owner_display_name}</span>
              {/if}
              {#if loadingDetail}
                <span>·</span>
                <span>{zh ? "同步中..." : "Syncing..."}</span>
              {/if}
            </div>
          </div>

          <div class="nhi-d-acts">
            {#if selectedItem.owner_entity_id}
              <button
                type="button"
                class="btn btn-xs"
                onclick={() => openTarget({ view: "vault", entityId: selectedItem.owner_entity_id! })}
              >
                {zh ? "查看关联账号" : "Owner Account"}
              </button>
            {/if}
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={appState.locked || fullMaskBlocked}
              data-nhi-start-rotate={selectedItem.id}
              onclick={() => openNhiRotationModal(selectedItem.id, "vault")}
            >
              {zh ? "三步零停机轮换" : "3-Step Zero-Downtime Rotate"}
            </button>
          </div>
        </header>

        <AgentIdentityCard
          density="full"
          title={selectedItem.display_name}
          issuer={selectedItem.issuer}
          kindLabel={credentialKindLabel(selectedItem.credential_kind)}
          statusTone={urg.tone}
          statusLabel={urg.label}
          scopes={selectedItem.declared_scopes}
          boundaryLabel={selectedItem.owner_display_name
            ? `${zh ? "归属" : "Owner"}: ${selectedItem.owner_display_name}`
            : sourceLabel(selectedItem.source)}
          riskLabel={selectedItem.risk_flags.length > 0
            ? riskLabel(selectedItem.risk_flags[0]!).title
            : (zh ? "未检出风险" : "No risks detected")}
          secretRef={selectedItem.av_pointer ?? null}
          expiresAtMs={selectedItem.expires_at_ms ?? null}
          auditAtMs={selectedItem.usage_30d.last_call_at_ms ?? selectedItem.updated_at_ms}
          actionLabel={zh ? "三步零停机轮换" : "3-Step Rotate"}
          onAction={() => openNhiRotationModal(selectedItem.id, "vault")}
        />

        {#if selectedItem.av_pointer}
          <div class="nhi-ptr-bar f-mono">
            <span class="nhi-ptr-lbl">{zh ? "安全引用标识" : "Safe Reference"}</span>
            <code class="nhi-ptr-val">{fullMaskBlocked ? "av://••••••/••••" : selectedItem.av_pointer}</code>
            <button
              type="button"
              class="btn btn-xs"
              disabled={appState.locked || fullMaskBlocked}
              onclick={() => { void copyPointer(selectedItem); }}
            >
              {zh ? "复制引用" : "Copy Ref"}
            </button>
          </div>
        {/if}

        <!-- 30 天真实调用观测 -->
        <section class="nhi-card" aria-label={zh ? "30 天真实调用观测" : "30-day real usage observation"}>
          <div class="nhi-card-head">
            <span class="nhi-card-title">{zh ? "近 30 天真实调用观测" : "30-Day Real Usage Observation"}</span>
            <span class="nhi-card-tag f-mono">{zh ? "源自本地审计实录" : "From local audit telemetry"}</span>
          </div>

          <div class="nhi-metrics">
            <div class="nhi-metric">
              <span class="nhi-m-lbl">{zh ? "30 天调用频次" : "30d Calls"}</span>
              <strong class="nhi-m-val f-mono">{selectedItem.usage_30d.total_calls_30d}</strong>
            </div>
            <div class="nhi-metric">
              <span class="nhi-m-lbl">{zh ? "最近使用时间" : "Last Used"}</span>
              <strong class="nhi-m-val-sm f-mono">{formatTimestamp(selectedItem.usage_30d.last_call_at_ms)}</strong>
            </div>
            <div class="nhi-metric">
              <span class="nhi-m-lbl">{zh ? "最近调用方 / 客户端" : "Last Caller"}</span>
              <strong class="nhi-m-val-sm f-mono">
                {selectedItem.usage_30d.last_actor
                  ? (fullMaskBlocked ? "••••••" : selectedItem.usage_30d.last_actor)
                  : (zh ? "暂无" : "None")}
              </strong>
            </div>
            <div class="nhi-metric">
              <span class="nhi-m-lbl">{zh ? "有效期截止" : "Expires At"}</span>
              <strong class="nhi-m-val-sm f-mono">{formatDateOnly(selectedItem.expires_at_ms)}</strong>
            </div>
          </div>

          {#if selectedItem.usage_30d.recent_channels.length > 0}
            <div class="nhi-ch-row">
              <span class="nhi-m-lbl">{zh ? "近期调用通道：" : "Observed Channels: "}</span>
              {#each selectedItem.usage_30d.recent_channels as ch (ch)}
                <span class="nhi-chip">{channelLabel(ch)}</span>
              {/each}
            </div>
          {:else}
            <div class="nhi-honest-empty">
              {zh
                ? "近 30 天暂无真实调用记录。系统严格依据本地授权与运行记录统计，不生成估算或模拟数据。"
                : "No real invocations recorded in the past 30 days. Metrics come strictly from local telemetry—never estimated."}
            </div>
          {/if}
        </section>

        <!-- 权限范围与漂移对照 -->
        <section class="nhi-card" aria-label={zh ? "授权范围与漂移分析" : "Scope boundary and drift"}>
          <div class="nhi-card-head">
            <span class="nhi-card-title">{zh ? "授权范围与最小权限对照" : "Declared vs. Observed Scopes"}</span>
            {#if selectedItem.unused_declared_scopes.length > 0}
              <span class="nhi-urg-pill" data-tone="warn">
                {zh
                  ? `存在 ${selectedItem.unused_declared_scopes.length} 项冗余权限`
                  : `${selectedItem.unused_declared_scopes.length} unused scope(s)`}
              </span>
            {:else}
              <span class="nhi-urg-pill" data-tone="ok">{zh ? "未发现权限漂移" : "No scope drift"}</span>
            {/if}
          </div>

          <div class="nhi-scope-grid">
            <div class="nhi-scope-col">
              <span class="nhi-m-lbl">{zh ? "已声明权限" : "Declared Scopes"}</span>
              {#if selectedItem.declared_scopes.length === 0}
                <span class="nhi-none">{zh ? "未声明具体范围" : "None declared"}</span>
              {:else}
                <div class="nhi-chip-wrap">
                  {#each selectedItem.declared_scopes as sc (sc)}
                    <span
                      class="nhi-chip f-mono"
                      class:warn={selectedItem.unused_declared_scopes.includes(sc)}
                    >{sc}</span>
                  {/each}
                </div>
              {/if}
            </div>
            <div class="nhi-scope-col">
              <span class="nhi-m-lbl">{zh ? "30 天实际观测权限" : "Observed Scopes (30d)"}</span>
              {#if selectedItem.observed_scopes.length === 0}
                <span class="nhi-none">{zh ? "暂无观测记录" : "None observed"}</span>
              {:else}
                <div class="nhi-chip-wrap">
                  {#each selectedItem.observed_scopes as sc (sc)}
                    <span class="nhi-chip ok f-mono">{sc}</span>
                  {/each}
                </div>
              {/if}
            </div>
          </div>
        </section>

        <!-- 风险诊断与快速处置 -->
        <section class="nhi-card" aria-label={zh ? "合规风险与处置" : "Compliance risks and actions"}>
          <div class="nhi-card-head">
            <span class="nhi-card-title">{zh ? "合规状态与风险提示" : "Compliance & Risk Posture"}</span>
            <span class="nhi-card-tag f-mono">
              {zh ? `最后更新 ${formatTimestamp(selectedItem.updated_at_ms)}` : `Updated ${formatTimestamp(selectedItem.updated_at_ms)}`}
            </span>
          </div>

          {#if selectedItem.risk_flags.length === 0}
            <div class="nhi-ok-box">
              <VaultIcon name="check" size={14} />
              <span>
                {zh
                  ? "未检出过期、60 天休眠、孤儿无归属或权限漂移风险。你仍可随时按计划发起三步零停机轮换。"
                  : "No expiry, 60-day dormancy, orphan, or scope-drift risks detected. You can still run a planned zero-downtime rotation anytime."}
              </span>
            </div>
          {:else}
            <div class="nhi-risk-list">
              {#each selectedItem.risk_flags as rf (rf)}
                {@const info = riskLabel(rf)}
                <div class="nhi-risk-item" data-tone={info.tone}>
                  <div class="nhi-risk-text">
                    <strong>{info.title}</strong>
                    <p>{info.detail}</p>
                  </div>
                  <button
                    type="button"
                    class="btn btn-xs btn-gold"
                    disabled={appState.locked || fullMaskBlocked}
                    onclick={() => openNhiRotationModal(selectedItem.id, "vault")}
                  >
                    {zh ? "立即轮换" : "Rotate"}
                  </button>
                </div>
              {/each}
            </div>
          {/if}
        </section>
      </div>
    {/if}
  </main>
</div>

<style>
  .nhi-workspace {
    grid-column: 2 / -1;
    display: grid;
    grid-template-columns: 312px minmax(0, 1fr);
    min-height: 0;
    overflow: hidden;
  }
  .nhi-mid {
    display: flex;
    flex-direction: column;
    border-right: 1px solid var(--l-1);
    padding: 12px;
    gap: 10px;
    min-height: 0;
    overflow: hidden;
  }
  .nhi-mid-head {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .nhi-search {
    flex: 1;
    min-width: 0;
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 0 8px;
    height: 30px;
    border: 1px solid var(--l-2);
    border-radius: 7px;
    background: var(--bg-1);
    color: var(--t-3);
  }
  .nhi-search input {
    flex: 1;
    min-width: 0;
    border: 0;
    background: transparent;
    color: var(--t-1);
    font-size: 12px;
    outline: none;
  }
  .nhi-clear {
    border: 0;
    background: transparent;
    color: var(--t-3);
    cursor: pointer;
    font-size: 13px;
    padding: 0 2px;
  }
  .nhi-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .nhi-pill {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    padding: 3px 8px;
    border-radius: 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    color: var(--t-3);
    font-size: 11px;
    cursor: pointer;
  }
  .nhi-pill:hover {
    color: var(--t-1);
    background: var(--hov);
  }
  .nhi-pill.on {
    border-color: var(--l-g);
    background: var(--act);
    color: var(--gold);
    font-weight: 600;
  }
  .nhi-err {
    padding: 7px 9px;
    border: 1px solid var(--err);
    border-radius: 7px;
    background: var(--bg-1);
    color: var(--err);
    font-size: 11.5px;
  }
  .nhi-list {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .nhi-row {
    width: 100%;
    text-align: left;
    padding: 9px 10px;
    border-radius: 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    color: var(--t-2);
    cursor: pointer;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .nhi-row:hover {
    background: var(--hov);
  }
  .nhi-row.selected {
    border-color: var(--l-g);
    background: var(--act);
  }
  .nhi-row-top {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .nhi-row-name {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .nhi-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    flex-shrink: 0;
    background: var(--ok);
  }
  .nhi-dot[data-tone="warn"] { background: var(--warn); }
  .nhi-dot[data-tone="err"] { background: var(--err); }
  .nhi-row-meta {
    display: flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    color: var(--t-3);
  }
  .nhi-row-foot {
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 10.5px;
    color: var(--t-4);
    font-variant-numeric: tabular-nums;
  }
  .nhi-risk-mini[data-tone="warn"] { color: var(--warn); }
  .nhi-risk-mini[data-tone="err"] { color: var(--err); }
  .nhi-ok-mini { color: var(--ok); }
  .nhi-empty {
    padding: 12px 4px;
    font-size: 11.5px;
    color: var(--t-4);
  }
  .nhi-empty-card {
    padding: 14px 12px;
    border: 1px solid var(--l-1);
    border-radius: 9px;
    background: var(--bg-1);
    display: flex;
    flex-direction: column;
    gap: 8px;
    align-items: flex-start;
  }
  .nhi-empty-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .nhi-empty-desc {
    margin: 0;
    font-size: 11.5px;
    line-height: 1.5;
    color: var(--t-3);
  }
  .nhi-detail {
    padding: 16px 24px 28px;
    overflow-y: auto;
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .nhi-detail-inner {
    max-width: 920px;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .nhi-mask-bar {
    max-width: 920px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 8px 12px;
    border: 1px solid var(--warn);
    border-radius: 8px;
    background: var(--bg-1);
    color: var(--warn);
    font-size: 12px;
  }
  .nhi-preview-note {
    max-width: 920px;
    padding: 8px 12px;
    border: 1px solid var(--l-2);
    border-radius: 8px;
    background: var(--bg-1);
    color: var(--t-3);
    font-size: 11.5px;
    line-height: 1.5;
  }
  .nhi-detail-empty {
    max-width: 560px;
    margin-top: 28px;
    padding: 20px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-1);
    color: var(--t-3);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .nhi-detail-empty h4 {
    margin: 0;
    font-size: 14px;
    color: var(--t-1);
  }
  .nhi-detail-empty p {
    margin: 0;
    font-size: 12px;
    line-height: 1.55;
  }
  .nhi-d-head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
    flex-wrap: wrap;
    padding-bottom: 10px;
    border-bottom: 1px solid var(--l-1);
  }
  .nhi-d-title-col {
    display: flex;
    flex-direction: column;
    gap: 5px;
    min-width: 0;
  }
  .nhi-d-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
  }
  .nhi-d-title-row h3 {
    margin: 0;
    font-size: 16px;
    font-weight: 700;
    color: var(--t-1);
  }
  .nhi-d-sub {
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
    font-size: 11.5px;
    color: var(--t-3);
  }
  .nhi-d-acts {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-shrink: 0;
  }
  .nhi-kind-pill {
    font-size: 10.5px;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: var(--bg-1);
    color: var(--t-2);
  }
  .nhi-urg-pill {
    font-size: 10.5px;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid var(--ok);
    color: var(--ok);
    background: var(--bg-1);
  }
  .nhi-urg-pill[data-tone="warn"] {
    border-color: var(--warn);
    color: var(--warn);
  }
  .nhi-urg-pill[data-tone="err"] {
    border-color: var(--err);
    color: var(--err);
  }
  .nhi-ptr-bar {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 7px 10px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-1);
    font-size: 11.5px;
  }
  .nhi-ptr-lbl {
    color: var(--t-3);
    flex-shrink: 0;
  }
  .nhi-ptr-val {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--t-1);
  }
  .nhi-card {
    padding: 12px 14px;
    border: 1px solid var(--l-1);
    border-radius: 10px;
    background: var(--bg-1);
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .nhi-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .nhi-card-title {
    font-size: 12.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .nhi-card-tag {
    font-size: 10.5px;
    color: var(--t-4);
  }
  .nhi-metrics {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
  }
  .nhi-metric {
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-0);
    display: flex;
    flex-direction: column;
    gap: 4px;
    min-width: 0;
  }
  .nhi-m-lbl {
    font-size: 10.5px;
    color: var(--t-3);
  }
  .nhi-m-val {
    font-size: 18px;
    color: var(--gold);
    font-variant-numeric: tabular-nums;
  }
  .nhi-m-val-sm {
    font-size: 12px;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .nhi-ch-row {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
  }
  .nhi-honest-empty {
    padding: 8px 10px;
    border-radius: 7px;
    border: 1px solid var(--l-2);
    background: var(--bg-2);
    color: var(--t-3);
    font-size: 11.5px;
    line-height: 1.5;
  }
  .nhi-scope-grid {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 10px;
  }
  .nhi-scope-col {
    display: flex;
    flex-direction: column;
    gap: 6px;
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-0);
  }
  .nhi-chip-wrap {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }
  .nhi-chip {
    font-size: 11px;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: var(--bg-1);
    color: var(--t-2);
  }
  .nhi-chip.ok {
    border-color: var(--ok);
    color: var(--ok);
  }
  .nhi-chip.warn {
    border-color: var(--warn);
    color: var(--warn);
  }
  .nhi-none {
    font-size: 11.5px;
    color: var(--t-4);
  }
  .nhi-ok-box {
    display: flex;
    align-items: center;
    gap: 8px;
    padding: 9px 11px;
    border-radius: 8px;
    border: 1px solid var(--ok);
    background: var(--bg-0);
    color: var(--ok);
    font-size: 12px;
    line-height: 1.48;
  }
  .nhi-risk-list {
    display: flex;
    flex-direction: column;
    gap: 7px;
  }
  .nhi-risk-item {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 9px 11px;
    border-radius: 8px;
    border: 1px solid var(--l-1);
    border-left: 3px solid var(--warn);
    background: var(--bg-0);
  }
  .nhi-risk-item[data-tone="err"] {
    border-left-color: var(--err);
  }
  .nhi-risk-text {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .nhi-risk-text strong {
    font-size: 12px;
    color: var(--t-1);
  }
  .nhi-risk-text p {
    margin: 0;
    font-size: 11.5px;
    line-height: 1.45;
    color: var(--t-3);
  }
  @media (max-width: 960px) {
    .nhi-metrics {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .nhi-scope-grid {
      grid-template-columns: 1fr;
    }
  }
</style>
