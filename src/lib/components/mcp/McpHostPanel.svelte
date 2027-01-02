<!-- Anchor Vault Wave R4-3 · 外向 MCP Server 宿主控制与 60s 盲句柄审批面板 -->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import {
    appState,
    setMaskingMode,
    showPrivacyMaskBlockedToast,
    showToast,
  } from "../../stores/appState.svelte";
  import { claimClipboardLease, clearClipboardLease, clipboardLease } from "../../stores/clipboardLease.svelte";
  import { privateCopy, vaultStore } from "../../stores/vaultStore.svelte";
  import {
    bindMcpClientBoundary,
    extractR5TrustErrorMessage,
    type McpSessionBoundary,
  } from "../../ipc/r5TrustBridge";
  import {
    diagnoseMcpHost,
    extractMcpErrorMessage,
    getMcpStatus,
    isPrivacyMaskBlockedError,
    listMcpLeases,
    listMcpPendingAuth,
    manageMcpWhitelist,
    resolveMcpAuth,
    revokeAllMcpLeases,
    revokeMcpLease,
    setMcpEnabled,
    subscribeMcpEvents,
    type McpClientProfile,
    type McpClientWhitelistItemDto,
    type McpDiagnosticDto,
    type McpHostStatusDto,
    type McpLeaseDto,
    type McpPendingAuthDto,
  } from "../../ipc/mcpBridge";
  import AgentIdentityCard from "../nhi/AgentIdentityCard.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";

  const zh = $derived(appState.lang === "zh");
  const fullMaskBlocked = $derived(appState.mask || appState.maskingMode === "full");

  let hostStatus = $state<McpHostStatusDto | null>(null);
  let diagnostic = $state<McpDiagnosticDto | null>(null);
  let clients = $state<McpClientWhitelistItemDto[]>([]);
  let pendingAuths = $state<McpPendingAuthDto[]>([]);
  let leases = $state<McpLeaseDto[]>([]);
  let nowMs = $state(Date.now());
  const activePendingAuths = $derived(pendingAuths.filter((r) => r.expires_at_ms > nowMs));
  const activeLeases = $derived(leases.filter((l) => l.expires_at_ms > nowMs));

  let newClientId = $state("");
  let newClientName = $state("");
  let newClientProfile = $state<McpClientProfile>("readonly_audit");
  let issuedHandshakeToken = $state<string | null>(null);
  let busyToggle = $state(false);
  let busyWhitelist = $state(false);
  let clientBoundaries = $state<Record<string, McpSessionBoundary>>({});
  let scopeEditClientId = $state<string | null>(null);
  let scopeProfileId = $state("");
  let scopeProject = $state("");
  let busyScope = $state(false);

  function resolveClientBoundary(c: McpClientWhitelistItemDto): McpSessionBoundary | null {
    if (clientBoundaries[c.client_id]) {
      return clientBoundaries[c.client_id];
    }
    const raw = c as McpClientWhitelistItemDto & McpSessionBoundary;
    if (raw.bound_profile_id || raw.bound_project_scope) {
      return {
        bound_profile_id: raw.bound_profile_id ?? null,
        bound_project_scope: raw.bound_project_scope ?? null,
      };
    }
    return null;
  }

  function formatBoundaryLabel(b: McpSessionBoundary | null): string {
    if (b?.bound_profile_id || b?.bound_project_scope) {
      const pName = b.bound_profile_id
        ? (vaultStore.profiles.find((p) => p.id === b.bound_profile_id)?.name ??
          b.bound_profile_id)
        : null;
      if (pName && b.bound_project_scope) {
        return zh ? `仅限 ${pName} · ${b.bound_project_scope}` : `Only ${pName} · ${b.bound_project_scope}`;
      }
      if (pName) {
        return zh ? `仅限 ${pName}` : `Only ${pName}`;
      }
      return zh ? `仅限项目 · ${b.bound_project_scope}` : `Project only · ${b.bound_project_scope}`;
    }
    return zh ? "当前档案范围 · 邮件已隔离" : "Active profile · mail isolated";
  }

  const scopedClientsCount = $derived(
    clients.filter((c) => resolveClientBoundary(c) !== null).length,
  );

  const governanceStatus = $derived.by<{
    pill: string;
    gateBadge: string;
    tone: "ok" | "warn" | "err" | "neutral";
  }>(() => {
    if (appState.locked || hostStatus?.vault_locked) {
      return {
        pill: zh ? "已锁屏暂停" : "Paused (Locked)",
        gateBadge: zh ? "禁透传：解锁后生效" : "Token passthrough: On unlock",
        tone: "warn",
      };
    }
    if (
      panelError ||
      (diagnostic &&
        (diagnostic.state === "sidecar_missing" ||
          diagnostic.state === "sidecar_dacl_blocked"))
    ) {
      return {
        pill: zh ? "连接异常" : "Bridge Issue",
        gateBadge: zh ? "禁透传：桥接未就绪" : "Token passthrough: Bridge unavailable",
        tone: "err",
      };
    }
    if (hostStatus?.enabled) {
      return {
        pill: zh ? "监听强制生效" : "Active & Enforced",
        gateBadge: zh ? "禁透传：硬门禁生效中" : "Token passthrough: Enforced",
        tone: "ok",
      };
    }
    return {
      pill: zh ? "宿主未开启" : "Standby (Host Off)",
      gateBadge: zh ? "禁透传：开启宿主后生效" : "Token passthrough: Ready on enable",
      tone: "neutral",
    };
  });

  function openScopeEditor(c: McpClientWhitelistItemDto): void {
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("设置会话范围", "Set session scope");
      return;
    }
    if (scopeEditClientId === c.client_id) {
      scopeEditClientId = null;
      return;
    }
    const existing = resolveClientBoundary(c);
    scopeEditClientId = c.client_id;
    scopeProfileId = existing?.bound_profile_id ?? "";
    scopeProject = existing?.bound_project_scope ?? "";
  }

  async function saveClientScope(clientId: string): Promise<void> {
    if (busyScope || appState.locked) return;
    if (fullMaskBlocked) {
      showPrivacyMaskBlockedToast("设置会话范围", "Set session scope");
      return;
    }
    busyScope = true;
    try {
      const res = await bindMcpClientBoundary({
        client_id: clientId,
        bound_profile_id: scopeProfileId.trim() || null,
        bound_project_scope: scopeProject.trim() || null,
      });
      clientBoundaries = { ...clientBoundaries, [clientId]: res };
      scopeEditClientId = null;
      showToast(zh ? "已锁死该助手访问范围" : "Locked assistant access scope");
    } catch (err) {
      showToast(
        extractR5TrustErrorMessage(
          err,
          zh ? "保存会话边界失败" : "Failed to bind session scope",
        ),
      );
    } finally {
      busyScope = false;
    }
  }
  let busyRevoke = $state(false);
  let busyRevokeLeaseId = $state<string | null>(null);
  let busyResolveId = $state<string | null>(null);
  let busyHealthCheck = $state(false);
  let panelError = $state<string | null>(null);

  type QuickPairTool = "claude-code" | "cursor" | "codex";
  const QUICK_PAIR_PRESETS: Record<QuickPairTool, { id: string; name: string }> = {
    "claude-code": { id: "claude-code", name: "Claude Code" },
    cursor: { id: "cursor", name: "Cursor" },
    codex: { id: "codex", name: "Codex" },
  };
  let quickPairTool = $state<QuickPairTool>("claude-code");
  let quickPairExpanded = $state<boolean | null>(null);

  const healthVaultUnlocked = $derived(
    diagnostic ? !diagnostic.vault_locked : (!appState.locked && !(hostStatus?.vault_locked ?? false)),
  );
  const healthHostListening = $derived(
    diagnostic ? diagnostic.host_enabled : Boolean(hostStatus?.enabled),
  );
  const bridgeSidecarStatus = $derived(
    diagnostic?.sidecar_status ?? (hostStatus?.bridge_executable_path?.trim() ? "sidecar_ready" : "sidecar_missing"),
  );
  const healthBridgePath = $derived(bridgeSidecarStatus === "sidecar_ready");
  const healthHasClient = $derived((diagnostic?.whitelisted_clients ?? clients.length) > 0);
  const allHealthGreen = $derived(
    healthVaultUnlocked &&
      healthHostListening &&
      healthBridgePath &&
      healthHasClient &&
      (!diagnostic || diagnostic.state === "ready"),
  );
  const diagnosticGuidance = $derived.by(() => {
    if (!diagnostic || diagnostic.state === "ready") return "";
    if (zh && diagnostic.hint.trim()) return diagnostic.hint;
    if (diagnostic.state === "sidecar_missing") {
      return zh
        ? "未检测到本地桥接组件，可能被安全软件误删，请恢复安装目录组件后重试。"
        : "Local bridge component missing (possibly quarantined by antivirus). Restore app files to continue.";
    }
    if (diagnostic.state === "sidecar_dacl_blocked") {
      return zh
        ? "安装目录权限受限，建议将应用安装在 Program Files 或当前用户目录。"
        : "Install folder permissions block the local bridge. Move app to Program Files or your user folder.";
    }
    if (diagnostic.state === "vault_locked") {
      return zh
        ? "金库处于锁定状态，请先解锁后再开启宿主。"
        : "Vault is locked. Unlock Anchor Vault before enabling the host.";
    }
    return zh
      ? "本地宿主尚未开启，点击右上角「开启宿主」即可开始配对。"
      : "Local host is off. Click Enable above to start pairing.";
  });
  const isQuickPairOpen = $derived(
    quickPairExpanded !== null ? quickPairExpanded : !allHealthGreen,
  );

  function selectQuickPairTool(tool: QuickPairTool): void {
    quickPairTool = tool;
    const preset = QUICK_PAIR_PRESETS[tool];
    const presetIds = new Set(Object.values(QUICK_PAIR_PRESETS).map((p) => p.id));
    const presetNames = new Set(Object.values(QUICK_PAIR_PRESETS).map((p) => p.name));
    if (!newClientId.trim() || presetIds.has(newClientId.trim())) {
      newClientId = preset.id;
    }
    if (!newClientName.trim() || presetNames.has(newClientName.trim())) {
      newClientName = preset.name;
    }
  }

  async function runQuickPairHealthCheck(): Promise<void> {
    if (busyHealthCheck || appState.locked) return;
    busyHealthCheck = true;
    try {
      await refreshAll();
    } finally {
      busyHealthCheck = false;
    }
  }

  let lastClearSeq = -1;
  let lastResolveSeq = -1;
  let unsubEvents: (() => void) | null = null;
  let tickTimer: ReturnType<typeof setInterval> | null = null;

  function wipeTransientSecrets(): void {
    issuedHandshakeToken = null;
    panelError = null;
  }

  $effect(() => {
    if (appState.locked) {
      wipeTransientSecrets();
      newClientId = "";
      newClientName = "";
      pendingAuths = [];
      leases = [];
      clients = [];
      hostStatus = null;
      diagnostic = null;
      clientBoundaries = {};
      scopeEditClientId = null;
      scopeProfileId = "";
      scopeProject = "";
    }
  });

  async function refreshAll(): Promise<void> {
    if (appState.locked) return;
    panelError = null;
    try {
      const [status, wl, pending, activeLeaseList, diag] = await Promise.all([
        getMcpStatus(),
        manageMcpWhitelist({ action: "list" }),
        listMcpPendingAuth(),
        listMcpLeases(),
        diagnoseMcpHost().catch(() => null),
      ]);
      hostStatus = status;
      diagnostic = diag;
      clients = wl.clients;
      pendingAuths = pending;
      leases = activeLeaseList;
      nowMs = Date.now();
    } catch (err) {
      panelError = extractMcpErrorMessage(
        err,
        zh ? "读取外向 MCP 宿主状态失败" : "Failed to load outward MCP host state",
      );
    }
  }

  function formatLeaseCountdown(expiresAtMs: number): string {
    const secs = Math.max(0, Math.ceil((expiresAtMs - nowMs) / 1000));
    const mins = Math.floor(secs / 60);
    const rem = secs % 60;
    return mins > 0 ? `${mins}m ${rem}s` : `${rem}s`;
  }

  async function handleRevokeSingleLease(leaseId: string): Promise<void> {
    if (busyRevokeLeaseId || appState.locked) return;
    busyRevokeLeaseId = leaseId;
    panelError = null;
    try {
      hostStatus = await revokeMcpLease(leaseId);
      leases = leases.filter((l) => l.lease_id !== leaseId);
      showToast(zh ? "已单条吊销活跃租约" : "Revoked active lease");
    } catch (err) {
      panelError = extractMcpErrorMessage(
        err,
        zh ? "吊销单条租约失败" : "Failed to revoke lease",
      );
    } finally {
      busyRevokeLeaseId = null;
    }
  }

  async function toggleHost(): Promise<void> {
    if (busyToggle || appState.locked) return;
    const nextEnabled = !(hostStatus?.enabled ?? false);
    if (nextEnabled && fullMaskBlocked) {
      panelError = zh
        ? "防窥模式已暂停开启外向 MCP 宿主"
        : "Privacy mask pauses enabling outward MCP host";
      showPrivacyMaskBlockedToast("开启宿主", "Enable host");
      return;
    }
    busyToggle = true;
    panelError = null;
    try {
      hostStatus = await setMcpEnabled({ enabled: nextEnabled });
      diagnostic = await diagnoseMcpHost().catch(() => diagnostic);
      showToast(
        nextEnabled
          ? (zh ? "外向 MCP 宿主已开启" : "Outward MCP host enabled")
          : (zh ? "外向 MCP 宿主已关闭" : "Outward MCP host stopped"),
      );
    } catch (err) {
      if (isPrivacyMaskBlockedError(err)) {
        panelError = zh ? "防窥模式已阻断此操作" : "Blocked by privacy mask";
        showPrivacyMaskBlockedToast("开启宿主", "Enable host");
      } else {
        panelError = extractMcpErrorMessage(err, zh ? "切换外向 MCP 宿主失败" : "Failed to toggle MCP host");
      }
    } finally {
      busyToggle = false;
    }
  }

  async function handleAddClient(): Promise<void> {
    if (busyWhitelist || appState.locked) return;
    if (fullMaskBlocked) {
      panelError = zh
        ? "防窥模式已暂停新增白名单"
        : "Privacy mask pauses adding clients";
      showPrivacyMaskBlockedToast("新增客户端", "Add client");
      return;
    }
    const cid = newClientId.trim();
    const cname = newClientName.trim();
    if (!cid || !cname) {
      panelError = zh
        ? "请填写客户端 ID 与显示名称"
        : "Enter both client ID and display name";
      return;
    }
    busyWhitelist = true;
    panelError = null;
    try {
      const resp = await manageMcpWhitelist({
        action: "add",
        client_id: cid,
        client_name: cname,
        profile: newClientProfile,
      });
      clients = resp.clients;
      issuedHandshakeToken = resp.issued_handshake_token ?? null;
      newClientId = "";
      newClientName = "";
      newClientProfile = "readonly_audit";
      hostStatus = await getMcpStatus();
      diagnostic = await diagnoseMcpHost().catch(() => diagnostic);
      showToast(zh ? `已加入 MCP 白名单：${cname}` : `Added MCP client: ${cname}`);
    } catch (err) {
      if (isPrivacyMaskBlockedError(err)) {
        panelError = zh ? "防窥模式已阻断此操作" : "Blocked by privacy mask";
        showPrivacyMaskBlockedToast("新增客户端", "Add client");
      } else {
        panelError = extractMcpErrorMessage(err, zh ? "新增白名单失败" : "Failed to add client");
      }
    } finally {
      busyWhitelist = false;
    }
  }

  async function handleRemoveClient(clientId: string): Promise<void> {
    if (busyWhitelist || appState.locked) return;
    if (fullMaskBlocked) {
      panelError = zh
        ? "防窥模式已暂停移除白名单"
        : "Privacy mask pauses removing clients";
      showPrivacyMaskBlockedToast("移除客户端", "Remove client");
      return;
    }
    busyWhitelist = true;
    panelError = null;
    try {
      const resp = await manageMcpWhitelist({
        action: "remove",
        client_id: clientId,
      });
      clients = resp.clients;
      hostStatus = await getMcpStatus();
      diagnostic = await diagnoseMcpHost().catch(() => diagnostic);
      showToast(zh ? `已移除白名单：${clientId}` : `Removed client: ${clientId}`);
    } catch (err) {
      panelError = extractMcpErrorMessage(err, zh ? "移除白名单失败" : "Failed to remove client");
    } finally {
      busyWhitelist = false;
    }
  }

  function resolveLocalEndpoint(): string {
    if (typeof navigator !== "undefined") {
      const ua = `${navigator.userAgent ?? ""} ${navigator.platform ?? ""}`;
      if (/Win/i.test(ua)) return "\\\\.\\pipe\\anchor-vault-mcp";
      return "~/.anchor-vault/mcp.sock";
    }
    return "\\\\.\\pipe\\anchor-vault-mcp";
  }

  const MCP_LOCAL_ENDPOINT = resolveLocalEndpoint();

  function buildMcpClientConfigSnippet(clientId?: string): string {
    const command =
      diagnostic?.bridge_executable_path?.trim() ||
      hostStatus?.bridge_executable_path?.trim() ||
      "anchor-mcp-bridge";
    return JSON.stringify(
      {
        mcpServers: {
          "anchor-vault": {
            command,
            args: ["--stdio"],
            env: {
              ANCHOR_MCP_CLIENT_ID: clientId ?? "<YOUR_CLIENT_ID>",
              ANCHOR_MCP_HANDSHAKE_TOKEN: "<PASTE_ONE_TIME_TOKEN>",
            },
          },
        },
      },
      null,
      2,
    );
  }

  async function copyMcpConfigSnippet(clientId?: string): Promise<void> {
    if (appState.locked) return;
    if (fullMaskBlocked) {
      panelError = zh
        ? "防窥模式已暂停复制客户端配置"
        : "Privacy mask pauses copying client config";
      showPrivacyMaskBlockedToast("复制配置", "Copy config");
      return;
    }
    try {
      // CLIPBOARD_NON_SENSITIVE_OK: zero-plaintext mcp.json client config template
      await navigator.clipboard.writeText(buildMcpClientConfigSnippet(clientId));
      clearClipboardLease();
      showToast(
        clientId
          ? (zh
              ? `已复制 ${clientId} 的 mcp.json（不含明文令牌，请填入一次性握手令牌）`
              : `Copied mcp.json for ${clientId} (zero plaintext token)`)
          : (zh
              ? "已复制 mcp.json 客户端配置片段（不含任何明文令牌）"
              : "Copied mcp.json client config (zero secrets)"),
      );
    } catch {
      showToast(zh ? "剪贴板写入失败" : "Clipboard write failed");
    }
  }

  async function copyHandshakeToken(): Promise<void> {
    if (!issuedHandshakeToken || appState.locked) return;
    if (fullMaskBlocked) {
      panelError = zh
        ? "防窥模式已暂停复制握手令牌"
        : "Privacy mask pauses copying handshake token";
      showPrivacyMaskBlockedToast("复制令牌", "Copy token");
      return;
    }
    try {
      const res = await privateCopy({
        text: issuedHandshakeToken,
        target_field: "mcp_handshake_token",
        action: "private_copy",
        context: "console",
        ttl_secs: 30,
      });
      if (!res) {
        showToast(zh ? "握手令牌复制失败，未写入剪贴板" : "Failed to copy handshake token");
        return;
      }
      claimClipboardLease("mcp:handshake-token", 30_000, zh ? "MCP 握手令牌" : "MCP handshake token");
      showToast(
        zh
          ? "已复制一次性握手令牌（30s 后自动清空剪贴板）"
          : "Copied one-time handshake token (30s clipboard lease)",
      );
    } catch {
      showToast(zh ? "剪贴板写入失败" : "Clipboard write failed");
    }
  }

  async function handleResolve(requestId: string, approve: boolean): Promise<void> {
    if (busyResolveId || appState.locked) return;
    if (approve && fullMaskBlocked) {
      panelError = zh
        ? "防窥模式已暂停批准盲句柄"
        : "Privacy mask pauses approving blind handle";
      showPrivacyMaskBlockedToast("批准授权", "Approve authorization");
      return;
    }
    busyResolveId = requestId;
    panelError = null;
    try {
      await resolveMcpAuth({
        request_id: requestId,
        approve,
        ttl_secs: approve ? 60 : undefined,
      });
      pendingAuths = pendingAuths.filter((x) => x.request_id !== requestId);
      hostStatus = await getMcpStatus();
      showToast(
        approve
          ? (zh ? "已签发 60s 一次性盲句柄" : "Issued 60s single-use blind handle")
          : (zh ? "已拒绝 MCP 授权请求" : "Rejected MCP auth request"),
      );
    } catch (err) {
      if (isPrivacyMaskBlockedError(err)) {
        panelError = zh ? "防窥模式已阻断此操作" : "Blocked by privacy mask";
        showPrivacyMaskBlockedToast("批准授权", "Approve authorization");
      } else {
        panelError = extractMcpErrorMessage(err, zh ? "处理授权请求失败" : "Failed to resolve request");
      }
    } finally {
      busyResolveId = null;
    }
  }

  async function handleRevokeAllLeases(): Promise<void> {
    if (busyRevoke || appState.locked) return;
    busyRevoke = true;
    panelError = null;
    try {
      const res = await revokeAllMcpLeases();
      pendingAuths = [];
      leases = [];
      hostStatus = await getMcpStatus();
      showToast(
        zh
          ? `已吊销租约 ${res.revoked_leases_count}、注册会话 ${res.revoked_register_sessions_count}，终止子进程 ${res.killed_children_count}`
          : `Revoked ${res.revoked_leases_count} leases, ${res.revoked_register_sessions_count} sessions, killed ${res.killed_children_count} children`,
      );
    } catch (err) {
      if (isPrivacyMaskBlockedError(err)) {
        panelError = zh ? "防窥模式已阻断此操作" : "Blocked by privacy mask";
        showPrivacyMaskBlockedToast("吊销租约", "Revoke leases");
      } else {
        panelError = extractMcpErrorMessage(err, zh ? "吊销全部租约失败" : "Failed to revoke all leases");
      }
    } finally {
      busyRevoke = false;
    }
  }

  function remainingSecs(expiresAtMs: number): number {
    return Math.max(0, Math.ceil((expiresAtMs - nowMs) / 1000));
  }

  onMount(() => {
    void refreshAll();
    unsubEvents = subscribeMcpEvents((snap) => {
      if (lastClearSeq !== -1 && snap.clearSeq !== lastClearSeq) {
        wipeTransientSecrets();
        pendingAuths = [];
        leases = [];
        hostStatus = null;
        diagnostic = null;
      }
      lastClearSeq = snap.clearSeq;
      const prevEnabled = hostStatus?.enabled ?? null;
      const prevLocked = hostStatus?.vault_locked ?? null;
      if (snap.status) {
        hostStatus = snap.status;
        if (snap.status.enabled !== prevEnabled || snap.status.vault_locked !== prevLocked) {
          void diagnoseMcpHost()
            .then((diag) => {
              diagnostic = diag;
            })
            .catch(() => {});
        }
      }
      const resolveChanged = lastResolveSeq !== -1 && snap.resolveSeq !== lastResolveSeq;
      lastResolveSeq = snap.resolveSeq;
      if (snap.status && (snap.status.vault_locked || !snap.status.enabled)) {
        pendingAuths = [];
        leases = [];
      } else if (snap.authRequests.length > 0) {
        const activeIds = new Set(snap.authRequests.map((r) => r.request_id));
        pendingAuths = pendingAuths.filter((r) => activeIds.has(r.request_id));
      }
      const pendingCountChanged =
        snap.status !== null && snap.status.pending_auth_count !== pendingAuths.length;
      const leasesCountChanged =
        snap.status !== null && (snap.status.active_leases_count ?? 0) !== activeLeases.length;
      if (
        !appState.locked &&
        (snap.authRequests.length > 0 || resolveChanged || pendingCountChanged)
      ) {
        void listMcpPendingAuth().then((items) => {
          pendingAuths = items;
          nowMs = Date.now();
        }).catch(() => {});
        if (resolveChanged) {
          void getMcpStatus().then((st) => {
            hostStatus = st;
          }).catch(() => {});
        }
      }
      if (!appState.locked && (resolveChanged || leasesCountChanged)) {
        void listMcpLeases().then((items) => {
          leases = items;
          nowMs = Date.now();
        }).catch(() => {});
      }
    });
    tickTimer = setInterval(() => {
      nowMs = Date.now();
    }, 1000);
  });

  onDestroy(() => {
    unsubEvents?.();
    unsubEvents = null;
    if (tickTimer) {
      clearInterval(tickTimer);
      tickTimer = null;
    }
    wipeTransientSecrets();
  });
</script>

<div class="mcp-host-panel">
  <div class="mhp-head">
    <span class="mhp-title f-mono">
      {zh ? "外向 MCP 宿主" : "Outward MCP Host"}
    </span>
    <div class="mhp-head-actions">
      <button
        type="button"
        class="btn btn-xs"
        disabled={busyRevoke || appState.locked}
        title={zh ? "吊销全部活跃租约、注册会话并终止子进程" : "Revoke all active leases, register sessions, and child processes"}
        aria-label={zh ? "吊销全部活跃租约、注册会话并终止子进程" : "Revoke all active leases, register sessions, and child processes"}
        onclick={() => { void handleRevokeAllLeases(); }}
      >
        {zh ? "全部吊销" : "Revoke All"}
      </button>
      <button
        type="button"
        class="btn btn-xs"
        onclick={() => { void refreshAll(); }}
      >
        {zh ? "刷新" : "Refresh"}
      </button>
      <button
        type="button"
        class="btn btn-xs"
        class:btn-gold={hostStatus?.enabled}
        disabled={busyToggle || (!hostStatus?.enabled && fullMaskBlocked)}
        onclick={() => { void toggleHost(); }}
      >
        {hostStatus?.enabled ? (zh ? "停止宿主" : "Stop") : (zh ? "开启宿主" : "Enable")}
      </button>
    </div>
  </div>

  <div class="mhp-status-bar f-mono">
    <span class="mhp-dot" class:on={hostStatus?.enabled}></span>
    <span>
      {hostStatus?.enabled
        ? (zh ? "监听中" : "Active")
        : (zh ? "已隔离关闭" : "Stopped")}
    </span>
    <span>·</span>
    <span>{zh ? `白名单 ${hostStatus?.whitelisted_clients_count ?? clients.length}` : `clients ${hostStatus?.whitelisted_clients_count ?? clients.length}`}</span>
    <span>·</span>
    <span>{zh ? `待审 ${activePendingAuths.length}` : `pending ${activePendingAuths.length}`}</span>
    <span>·</span>
    <span>{zh ? `活跃句柄 ${hostStatus?.active_blind_handles_count ?? 0}` : `handles ${hostStatus?.active_blind_handles_count ?? 0}`}</span>
    <span>·</span>
    <span>{zh ? `租约 ${hostStatus?.active_leases_count ?? 0}` : `leases ${hostStatus?.active_leases_count ?? 0}`}</span>
    <span>·</span>
    <span>{zh ? `注册会话 ${hostStatus?.active_register_sessions_count ?? 0}` : `reg ${hostStatus?.active_register_sessions_count ?? 0}`}</span>
  </div>

  <!-- 首日 30 秒快速配对与连接体检卡片 -->
  <section class="mhp-qp" data-mcp-quick-pair="true" aria-label={zh ? "快速配对与连接体检" : "Quick Pair & Health Check"}>
    <div class="mhp-qp-head">
      <div class="mhp-qp-title-row">
        <span class="mhp-qp-title">{zh ? "快速配对与连接体检" : "Quick Pair & Check"}</span>
        <span class="mhp-qp-state f-mono" class:ok={allHealthGreen}>
          {allHealthGreen ? (zh ? "4/4 就绪" : "4/4 Ready") : (zh ? "待完成" : "Setup")}
        </span>
      </div>
      <div class="mhp-qp-head-acts">
        <button
          type="button"
          class="btn btn-xs"
          disabled={busyHealthCheck || appState.locked}
          onclick={() => { void runQuickPairHealthCheck(); }}
        >
          {zh ? "连接体检" : "Check"}
        </button>
        <button
          type="button"
          class="btn btn-xs"
          onclick={() => { quickPairExpanded = !isQuickPairOpen; }}
        >
          {isQuickPairOpen ? (zh ? "收起" : "Hide") : (zh ? "展开" : "Show")}
        </button>
      </div>
    </div>

    {#if isQuickPairOpen}
      <div class="mhp-qp-body">
        <div class="mhp-qp-step">
          <span class="mhp-qp-step-label">{zh ? "1. 选择工具" : "1. Tool"}</span>
          <div class="mhp-qp-pills" role="group" aria-label={zh ? "编码工具预设" : "Coding tool presets"}>
            {#each (["claude-code", "cursor", "codex"] as const) as toolKey}
              <button
                type="button"
                class="mhp-qp-pill"
                class:active={quickPairTool === toolKey}
                onclick={() => selectQuickPairTool(toolKey)}
              >
                {QUICK_PAIR_PRESETS[toolKey].name}
              </button>
            {/each}
          </div>
          <div class="mhp-qp-copy-acts">
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={appState.locked}
              onclick={() => { void copyMcpConfigSnippet(quickPairTool); }}
            >
              {zh ? "复制配置" : "Copy Config"}
            </button>
            {#if issuedHandshakeToken}
              <button
                type="button"
                class="btn btn-xs"
                disabled={appState.locked}
                onclick={() => { void copyHandshakeToken(); }}
              >
                {zh ? "复制令牌" : "Copy Token"}
              </button>
            {/if}
          </div>
        </div>

        <div class="mhp-qp-checks">
          <div class="mhp-qp-check">
            <span class="mhp-qp-light" class:ok={healthVaultUnlocked}></span>
            <span class="mhp-qp-check-name">{zh ? "金库状态" : "Vault"}</span>
            <span class="mhp-qp-check-val f-mono">
              {healthVaultUnlocked ? (zh ? "已解锁" : "Unlocked") : (zh ? "已锁定" : "Locked")}
            </span>
          </div>
          <div class="mhp-qp-check">
            <span class="mhp-qp-light" class:ok={healthHostListening}></span>
            <span class="mhp-qp-check-name">{zh ? "宿主监听" : "Host"}</span>
            <span class="mhp-qp-check-val f-mono">
              {healthHostListening ? (zh ? "监听中" : "Listening") : (zh ? "未开启" : "Stopped")}
            </span>
          </div>
          <div class="mhp-qp-check">
            <span class="mhp-qp-light" class:ok={healthBridgePath}></span>
            <span class="mhp-qp-check-name">{zh ? "本地桥接组件" : "Local Bridge"}</span>
            <span class="mhp-qp-check-val f-mono">
              {#if bridgeSidecarStatus === "sidecar_ready"}
                {zh ? "已就绪" : "Ready"}
              {:else if bridgeSidecarStatus === "sidecar_dacl_blocked"}
                {zh ? "目录权限受限" : "Permission blocked"}
              {:else}
                {zh ? "组件缺失（查杀毒软件）" : "Missing (check antivirus)"}
              {/if}
            </span>
          </div>
          <div class="mhp-qp-check">
            <span class="mhp-qp-light" class:ok={healthHasClient}></span>
            <span class="mhp-qp-check-name">{zh ? "信任客户端" : "Trusted Client"}</span>
            <span class="mhp-qp-check-val f-mono">
              {healthHasClient ? (zh ? `${clients.length} 个` : `${clients.length}`) : (zh ? "未配对" : "None")}
            </span>
          </div>
        </div>

        {#if diagnosticGuidance}
          <div class="mhp-qp-diag" role="status">
            {diagnosticGuidance}
          </div>
        {:else if allHealthGreen}
          <div class="mhp-qp-ready">
            {zh
              ? "连接就绪：在编码工具中让助手查询或执行凭据，顶部将弹出授权条供您一键放行。"
              : "Ready: ask your coding tool to run a credential check, then approve on the top banner."}
          </div>
        {/if}
      </div>
    {/if}
  </section>

  <div class="mhp-endpoint-bar f-mono">
    <span class="mhp-endpoint-label">{zh ? "本地端点" : "Endpoint"}</span>
    <code class="mhp-endpoint-val">{MCP_LOCAL_ENDPOINT}</code>
    <button
      type="button"
      class="btn btn-xs"
      disabled={fullMaskBlocked || appState.locked}
      onclick={() => { void copyMcpConfigSnippet(); }}
    >
      {zh ? "复制配置" : "Copy Config"}
    </button>
  </div>

  {#if fullMaskBlocked}
    <div class="mhp-mask-warn f-mono" role="alert" data-error-code="PRIVACY_MASK_BLOCKED" style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
      <span>
        {zh
          ? "防窥模式已暂停开启宿主、白名单变更与授权批准（仍允许停止或吊销）"
          : "Privacy mask pauses host enable, whitelist edits, and approvals (stop/revoke still allowed)"}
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
    <div class="mhp-err f-mono" role="alert">{panelError}</div>
  {/if}

  <!-- MCP 2026-07-28 禁透传治理与最小权限边界卡片 -->
  <section
    class="mhp-gov"
    data-mcp-governance="2026-07-28"
    data-mcp-governance-state={governanceStatus.tone}
    aria-label={zh ? "MCP 2026-07-28 安全治理" : "MCP 2026-07-28 Security Governance"}
  >
    <div class="mhp-gov-head">
      <span class="mhp-gov-title">{zh ? "MCP 2026-07-28 禁透传治理" : "MCP 2026-07-28 Governance"}</span>
      <span class="mhp-gov-pill f-mono" data-tone={governanceStatus.tone}>{governanceStatus.pill}</span>
    </div>
    <p class="mhp-gov-desc">
      {zh
        ? "禁止外部助手透传上游访问令牌或 Bearer 凭据；所有调用均按单客户端会话隔离，仅通过受控盲句柄或安全引用执行。"
        : "Blocks upstream token passthrough and raw Bearer forwarding. Every client runs in an isolated session using controlled blind handles or safe references."}
    </p>
    <div class="mhp-badges f-mono">
      <span
        class="mhp-badge"
        class:ok={governanceStatus.tone === "ok"}
        class:wall={governanceStatus.tone === "err"}
        class:warn={governanceStatus.tone === "warn"}
      >{governanceStatus.gateBadge}</span>
      <span class="mhp-badge">{zh ? `已定范围客户端 ${scopedClientsCount}/${clients.length}` : `Scoped clients ${scopedClientsCount}/${clients.length}`}</span>
      <span class="mhp-badge wall" data-wall="mail_messages" title="mail_messages">
        {zh ? "邮件数据：零权限隔离" : "Mail data: Zero-permission wall"}
      </span>
    </div>
  </section>

  <!-- 正交工具能力域与邮件数据零权限隔离 -->
  <details class="mhp-details">
    <summary class="mhp-summary f-mono">
      {zh
        ? "外向能力契约（5 大能力域 · MCP 2026-07-28 双纪元 · 兼容 2025-11-25 / 2024-11-05）"
        : "Outward Tool Scope (5 domains · MCP 2026-07-28 dual-era · 2025-11-25 / 2024-11-05 compatible)"}
    </summary>
    <div class="mhp-badges f-mono">
      <span class="mhp-badge" title="vault.query · vault.scan · vault.probe · vault.compile">
        {zh ? "感知查询" : "Query & Scan"}
      </span>
      <span class="mhp-badge" title="vault.stage · vault.propose_change">
        {zh ? "幂等变更" : "Idempotent Stage"}
      </span>
      <span class="mhp-badge" title="exec.cli · exec.http · auth.ephemeral · vault.request_blind_handle">
        {zh ? "受控执行" : "Controlled Exec"}
      </span>
      <span class="mhp-badge" title="session.register">
        {zh ? "注册补档" : "Register & Backfill"}
      </span>
      <span class="mhp-badge" title="control.provider · control.lease · control.capabilities">
        {zh ? "控制治理" : "Control & Governance"}
      </span>
    </div>
  </details>

  <!-- 信任客户端管理 -->
  <div class="mhp-sec">
    <div class="mhp-sec-title f-mono">
      {zh ? "信任客户端" : "Trusted Clients"}
    </div>
    <div class="mhp-add-row">
      <input
        class="mhp-input f-mono"
        type="text"
        placeholder={zh ? "客户端 ID（如 claude-desktop）" : "Client ID (e.g. claude-desktop)"}
        bind:value={newClientId}
        disabled={busyWhitelist || fullMaskBlocked}
      />
      <input
        class="mhp-input"
        type="text"
        placeholder={zh ? "显示名称" : "Display name"}
        bind:value={newClientName}
        disabled={busyWhitelist || fullMaskBlocked}
      />
      <AnchoredSelect
        class="mhp-select f-mono"
        size="sm"
        value={newClientProfile}
        onchange={(v) => { newClientProfile = v as McpClientProfile; }}
        options={[
          { value: "readonly_audit", label: zh ? "只读审计" : "Readonly Audit" },
          { value: "dev_blind_exec", label: zh ? "开发盲执行" : "Dev Blind Exec" },
          { value: "admin_curator", label: zh ? "策展管理" : "Admin Curator" },
        ]}
        ariaLabel={zh ? "客户端权限 Profile" : "Client privilege profile"}
        disabled={busyWhitelist || fullMaskBlocked}
      />
      <button
        type="button"
        class="btn btn-xs btn-gold"
        disabled={busyWhitelist || fullMaskBlocked}
        onclick={() => { void handleAddClient(); }}
      >
        {zh ? "新增" : "Add"}
      </button>
    </div>

    {#if issuedHandshakeToken}
      <div class="mhp-token-box f-mono" role="status">
        <div class="mhp-token-head">
          <span>
            {zh
              ? "一次性握手令牌（仅展示一次）"
              : "One-time handshake token (shown once)"}
          </span>
          <div class="mhp-token-acts">
            <button
              type="button"
              class="btn btn-xs btn-gold"
              disabled={fullMaskBlocked}
              onclick={() => { void copyHandshakeToken(); }}
            >
              {#if clipboardLease.activeId === "mcp:handshake-token" && clipboardLease.remainingSec > 0}
                <span class="f-mono" style="font-variant-numeric: tabular-nums;"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
              {:else}
                {zh ? "复制" : "Copy"}
              {/if}
            </button>
            <button type="button" class="btn btn-xs" onclick={() => { issuedHandshakeToken = null; }}>
              {zh ? "收起" : "Hide"}
            </button>
          </div>
        </div>
        <code class="mhp-token-val">{fullMaskBlocked ? "••••••••••••••••••••" : issuedHandshakeToken}</code>
      </div>
    {/if}

    {#if clients.length === 0}
      <div class="mhp-empty f-mono">
        {zh ? "暂无信任 MCP 客户端" : "No whitelisted MCP clients"}
      </div>
    {:else}
      <div class="mhp-list">
        {#each clients as c (c.client_id)}
          {@const isElevated = c.profile === "dev_blind_exec" || c.profile === "admin_curator"}
          {@const boundary = resolveClientBoundary(c)}
          {@const clientLease = activeLeases.find((l) => l.client_id === c.client_id) ?? null}
          {@const clientProfileLabel = c.profile === "admin_curator"
            ? (zh ? "策展管理" : "Admin Curator")
            : c.profile === "dev_blind_exec"
              ? (zh ? "开发盲执行" : "Dev Blind Exec")
              : (zh ? "只读审计" : "Readonly Audit")}
          <div class="mhp-row">
            <div class="mhp-row-meta">
              <div class="mhp-row-name-line">
                <span class="mhp-row-name">{c.client_name}</span>
                <span class="mhp-profile-badge f-mono" class:elevated={isElevated}>
                  {#if c.profile === "admin_curator"}
                    {zh ? "策展管理" : "Admin Curator"}
                  {:else if c.profile === "dev_blind_exec"}
                    {zh ? "开发盲执行" : "Dev Blind Exec"}
                  {:else}
                    {zh ? "只读审计" : "Readonly Audit"}
                  {/if}
                </span>
                <span class="mhp-scope-badge" data-mcp-client-scope={c.client_id}>
                  {formatBoundaryLabel(boundary)}
                </span>
              </div>
              <span class="mhp-row-sub f-mono">
                {fullMaskBlocked ? "•••••• · ••••••" : `${c.client_id} · ${c.token_fingerprint.slice(0, 12)}`}
              </span>
              {#if scopeEditClientId === c.client_id}
                <div class="mhp-scope-edit">
                  <AnchoredSelect
                    class="mhp-scope-select"
                    size="sm"
                    value={scopeProfileId}
                    onchange={(v) => { scopeProfileId = v; }}
                    options={[
                      { value: "", label: zh ? "当前档案（默认）" : "Active profile" },
                      ...vaultStore.profiles.map((prof) => ({ value: prof.id, label: prof.name })),
                    ]}
                    ariaLabel={zh ? "项目范围档案" : "Scope profile"}
                  />
                  <input
                    type="text"
                    class="mhp-scope-input f-mono"
                    bind:value={scopeProject}
                    placeholder={zh ? "可选项目范围" : "Optional project"}
                  />
                  <button
                    type="button"
                    class="btn btn-xs btn-gold"
                    disabled={busyScope}
                    onclick={() => void saveClientScope(c.client_id)}
                  >
                    {zh ? "保存" : "Save"}
                  </button>
                </div>
              {/if}
              <AgentIdentityCard
                density="compact"
                title={c.client_name}
                kindLabel={clientProfileLabel}
                statusTone={hostStatus?.enabled ? "ok" : "neutral"}
                statusLabel={hostStatus?.enabled ? (zh ? "监听中" : "Active") : (zh ? "宿主未开" : "Standby")}
                scopes={boundary?.bound_profile_id || boundary?.bound_project_scope ? [formatBoundaryLabel(boundary)] : []}
                secretRef={c.token_fingerprint}
                countdownSec={clientLease ? remainingSecs(clientLease.expires_at_ms) : null}
                countdownPeriodSec={60}
                auditAtMs={c.added_at_ms}
                actionLabel={zh ? "定范围" : "Scope"}
                onAction={() => openScopeEditor(c)}
              />
            </div>
            <div class="mhp-row-acts">
              <button
                type="button"
                class="btn btn-xs"
                disabled={appState.locked}
                onclick={() => openScopeEditor(c)}
              >
                {zh ? "定范围" : "Scope"}
              </button>
              <button
                type="button"
                class="btn btn-xs"
                disabled={fullMaskBlocked || appState.locked}
                title={zh ? "复制该客户端的 mcp.json 配置（不含明文令牌）" : "Copy mcp.json config for this client (zero plaintext token)"}
                onclick={() => { void copyMcpConfigSnippet(c.client_id); }}
              >
                {zh ? "复制配置" : "Copy Config"}
              </button>
              <button
                type="button"
                class="btn btn-xs"
                disabled={busyWhitelist || fullMaskBlocked}
                onclick={() => { void handleRemoveClient(c.client_id); }}
              >
                {zh ? "移除" : "Remove"}
              </button>
            </div>
          </div>
        {/each}
      </div>
    {/if}
  </div>

  <!-- 待审 60s 盲句柄队列 -->
  <div class="mhp-sec">
    <div class="mhp-sec-title f-mono">
      {zh ? "待审授权（60s）" : "Pending Approvals (60s)"}
    </div>
    {#if activePendingAuths.length === 0}
      <div class="mhp-empty f-mono">
        {zh ? "当前无待审外向盲句柄请求" : "No pending blind-handle requests"}
      </div>
    {:else}
      <div class="mhp-list">
        {#each activePendingAuths as req (req.request_id)}
          {@const secs = remainingSecs(req.expires_at_ms)}
          {#if secs > 0}
            <div class="mhp-row mhp-auth-row">
              <div class="mhp-row-meta">
                <span class="mhp-row-name">
                  {req.client_name} · {fullMaskBlocked ? "••••••" : req.target_entity_label}
                </span>
                <span class="mhp-row-sub f-mono" data-error-code={fullMaskBlocked ? "PRIVACY_MASK_BLOCKED" : undefined}>
                  {#if fullMaskBlocked}
                    •••••• · {secs}s · {zh ? "防窥已阻断" : "Mask blocked"}
                  {:else}
                    {req.action_summary} · {req.allowed_program} · {secs}s
                  {/if}
                </span>
              </div>
              <div class="mhp-auth-acts">
                <button
                  type="button"
                  class="btn btn-xs btn-gold"
                  disabled={busyResolveId === req.request_id || fullMaskBlocked}
                  onclick={() => { void handleResolve(req.request_id, true); }}
                >
                  {zh ? "批准" : "Approve"}
                </button>
                <button
                  type="button"
                  class="btn btn-xs"
                  disabled={busyResolveId === req.request_id}
                  onclick={() => { void handleResolve(req.request_id, false); }}
                >
                  {zh ? "拒绝" : "Reject"}
                </button>
              </div>
            </div>
          {/if}
        {/each}
      </div>
    {/if}
  </div>

  <!-- 活跃租约明细与单条吊销 -->
  <div class="mhp-sec">
    <div class="mhp-sec-title f-mono">
      {zh ? `活跃租约（${activeLeases.length}）` : `Active Leases (${activeLeases.length})`}
    </div>
    {#if activeLeases.length === 0}
      <div class="mhp-empty f-mono">
        {zh ? "当前无活跃作用域租约" : "No active scoped leases"}
      </div>
    {:else}
      <div class="mhp-list">
        {#each activeLeases as lease (lease.lease_id)}
          <div class="mhp-row">
            <div class="mhp-row-meta">
              <div class="mhp-row-name-line">
                <span class="mhp-row-name f-mono">{fullMaskBlocked ? "••••••" : lease.client_id}</span>
                <span class="mhp-profile-badge f-mono">{lease.delivery_level}</span>
              </div>
              <span class="mhp-row-sub f-mono">
                {fullMaskBlocked
                  ? `•••••• · ${formatLeaseCountdown(lease.expires_at_ms)}`
                  : `${lease.scope} · ${formatLeaseCountdown(lease.expires_at_ms)}`}
              </span>
            </div>
            <button
              type="button"
              class="btn btn-xs"
              disabled={busyRevokeLeaseId === lease.lease_id || appState.locked}
              onclick={() => { void handleRevokeSingleLease(lease.lease_id); }}
            >
              {zh ? "吊销" : "Revoke"}
            </button>
          </div>
        {/each}
      </div>
    {/if}
  </div>
</div>

<style>
  .mcp-host-panel {
    display: flex;
    flex-direction: column;
    gap: 8px;
    color: var(--t-2);
  }
  .mhp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    flex-wrap: wrap;
  }
  .mhp-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--gold);
    letter-spacing: 0.06em;
  }
  .mhp-head-actions {
    display: flex;
    align-items: center;
    gap: 6px;
  }
  .mhp-status-bar {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 6px;
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
    font-size: 11px;
    color: var(--t-3);
    font-variant-numeric: tabular-nums;
  }
  .mhp-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--warn);
    flex-shrink: 0;
  }
  .mhp-dot.on {
    background: var(--ok);
  }
  .mhp-endpoint-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
    font-size: 11px;
    color: var(--t-3);
  }
  .mhp-endpoint-label {
    flex-shrink: 0;
    color: var(--t-3);
  }
  .mhp-endpoint-val {
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    color: var(--t-1);
    user-select: all;
  }
  .mhp-mask-warn {
    padding: 5px 8px;
    border: 1px solid var(--warn);
    background: var(--bg-1);
    color: var(--warn);
    border-radius: 7px;
    font-size: 11px;
    line-height: 1.4;
  }
  .mhp-err {
    padding: 5px 8px;
    border: 1px solid var(--err);
    background: var(--bg-1);
    color: var(--err);
    border-radius: 7px;
    font-size: 11px;
    line-height: 1.4;
  }
  .mhp-details {
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
  }
  .mhp-summary {
    cursor: pointer;
    font-size: 11px;
    color: var(--t-3);
    letter-spacing: 0.04em;
    user-select: none;
  }
  .mhp-summary:hover {
    color: var(--t-1);
  }
  .mhp-details .mhp-badges {
    margin-top: 6px;
  }
  .mhp-sec {
    display: flex;
    flex-direction: column;
    gap: 5px;
    padding-top: 4px;
    border-top: 1px solid var(--l-1);
  }
  .mhp-sec-title {
    font-size: 11px;
    color: var(--t-3);
    letter-spacing: 0.04em;
  }
  .mhp-badges {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
  }
  .mhp-badge {
    font-size: 10.5px;
    padding: 1px 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    color: var(--t-3);
    border-radius: 5px;
  }
  .mhp-badge.wall {
    border-color: var(--err);
    color: var(--err);
  }
  .mhp-badge.ok {
    border-color: var(--ok);
    color: var(--ok);
  }
  .mhp-badge.warn {
    border-color: var(--warn);
    color: var(--warn);
  }
  .mhp-gov {
    padding: 7px 9px;
    border: 1px solid var(--l-g);
    border-radius: 8px;
    background: var(--bg-1);
    display: flex;
    flex-direction: column;
    gap: 5px;
  }
  .mhp-gov-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .mhp-gov-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .mhp-gov-pill {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    color: var(--t-3);
    background: var(--bg-0);
  }
  .mhp-gov-pill[data-tone="ok"] {
    border-color: var(--ok);
    color: var(--ok);
  }
  .mhp-gov-pill[data-tone="warn"] {
    border-color: var(--warn);
    color: var(--warn);
  }
  .mhp-gov-pill[data-tone="err"] {
    border-color: var(--err);
    color: var(--err);
  }
  .mhp-gov-desc {
    margin: 0;
    font-size: 11px;
    line-height: 1.45;
    color: var(--t-3);
  }
  .mhp-add-row {
    display: grid;
    grid-template-columns: 1fr 1fr auto auto;
    gap: 6px;
  }
  .mhp-add-row :global(.as-root) {
    width: auto;
  }
  .mhp-add-row :global(.as-trigger) {
    height: 26px;
  }
  .mhp-input {
    min-width: 0;
    padding: 4px 7px;
    border: 1px solid var(--l-2);
    background: var(--bg-0);
    color: var(--t-1);
    font-size: 11.5px;
    border-radius: 7px;
  }
  .mhp-row-name-line {
    display: flex;
    align-items: center;
    gap: 6px;
    min-width: 0;
  }
  .mhp-profile-badge {
    flex-shrink: 0;
    font-size: 10px;
    padding: 1px 6px;
    border: 1px solid var(--l-1);
    background: var(--bg-1);
    color: var(--t-3);
    border-radius: 5px;
  }
  .mhp-profile-badge.elevated {
    border-color: var(--warn);
    color: var(--warn);
  }
  .mhp-token-box {
    padding: 6px 8px;
    border: 1px solid var(--l-g);
    background: var(--bg-0);
    border-radius: 7px;
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .mhp-token-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
    font-size: 10.5px;
    color: var(--gold);
  }
  .mhp-token-acts {
    display: flex;
    gap: 4px;
    flex-shrink: 0;
  }
  .mhp-token-val {
    font-size: 11px;
    color: var(--t-1);
    word-break: break-all;
    user-select: all;
  }
  .mhp-empty {
    font-size: 11px;
    color: var(--t-4);
    padding: 3px 0;
  }
  .mhp-list {
    display: flex;
    flex-direction: column;
    gap: 4px;
  }
  .mhp-row {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    padding: 5px 8px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    border-radius: 7px;
  }
  .mhp-auth-row {
    border-color: var(--l-g);
  }
  .mhp-row-meta {
    display: flex;
    flex-direction: column;
    min-width: 0;
    gap: 1px;
  }
  .mhp-row-name {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .mhp-row-sub {
    font-size: 10.5px;
    color: var(--t-3);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    font-variant-numeric: tabular-nums;
  }
  .mhp-auth-acts,
  .mhp-row-acts {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }
  .mhp-qp {
    padding: 8px 10px;
    border: 1px solid var(--l-1);
    border-radius: 8px;
    background: var(--bg-1);
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .mhp-qp-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .mhp-qp-title-row {
    display: flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .mhp-qp-title {
    font-size: 11.5px;
    font-weight: 600;
    color: var(--t-1);
  }
  .mhp-qp-state {
    font-size: 10px;
    padding: 1px 6px;
    border-radius: 5px;
    border: 1px solid var(--l-1);
    background: var(--bg-0);
    color: var(--t-3);
  }
  .mhp-qp-state.ok {
    border-color: var(--ok);
    color: var(--ok);
  }
  .mhp-qp-head-acts {
    display: flex;
    align-items: center;
    gap: 5px;
    flex-shrink: 0;
  }
  .mhp-qp-body {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .mhp-qp-step {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .mhp-qp-step-label {
    font-size: 11px;
    color: var(--t-3);
  }
  .mhp-qp-pills {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    flex-wrap: wrap;
  }
  .mhp-qp-pill {
    padding: 2px 8px;
    font-size: 11px;
    border-radius: 6px;
    border: 1px solid var(--l-2);
    background: var(--bg-0);
    color: var(--t-3);
    cursor: pointer;
  }
  .mhp-qp-pill.active {
    border-color: var(--l-g);
    background: var(--act);
    color: var(--gold);
  }
  .mhp-qp-copy-acts {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }
  .mhp-qp-checks {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 5px;
  }
  .mhp-qp-check {
    display: flex;
    align-items: center;
    gap: 6px;
    padding: 4px 7px;
    border: 1px solid var(--l-1);
    border-radius: 6px;
    background: var(--bg-0);
    font-size: 11px;
  }
  .mhp-qp-light {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--warn);
    flex-shrink: 0;
  }
  .mhp-qp-light.ok {
    background: var(--ok);
  }
  .mhp-qp-check-name {
    color: var(--t-3);
    flex: 1;
    min-width: 0;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .mhp-qp-check-val {
    color: var(--t-1);
    font-size: 10.5px;
    flex-shrink: 0;
  }
  .mhp-qp-ready {
    padding: 6px 8px;
    border-radius: 6px;
    border: 1px solid color-mix(in srgb, var(--ok) 45%, transparent);
    background: color-mix(in srgb, var(--ok) 10%, transparent);
    color: var(--t-1);
    font-size: 11px;
    line-height: 1.45;
  }
  .mhp-qp-diag {
    padding: 6px 8px;
    border-radius: 6px;
    border: 1px solid color-mix(in srgb, var(--warn) 45%, transparent);
    background: color-mix(in srgb, var(--warn) 10%, transparent);
    color: var(--t-1);
    font-size: 11px;
    line-height: 1.45;
  }
  .mhp-scope-badge {
    font-size: 10.5px;
    padding: 1px 6px;
    border-radius: 4px;
    border: 1px solid var(--l-2);
    color: var(--t-2);
    background: var(--bg-1);
  }
  .mhp-scope-edit {
    margin-top: 6px;
    display: flex;
    align-items: center;
    gap: 6px;
    flex-wrap: wrap;
  }
  .mhp-scope-edit :global(.as-root) {
    width: auto;
  }
  .mhp-scope-edit :global(.as-trigger) {
    height: 26px;
  }
  .mhp-scope-input {
    height: 26px;
    padding: 0 7px;
    border-radius: 5px;
    border: 1px solid var(--l-2);
    background: var(--bg-1);
    color: var(--t-1);
    font-size: 11px;
  }
</style>
