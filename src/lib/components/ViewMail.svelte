<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { appState, showToast } from "../stores/appState.svelte";
  import { getSidecarHealthV6, type SidecarHealthEntryDto } from "../ipc/v6Bridge";
  import VaultIcon from "./VaultIcon.svelte";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import MailAssetBridge from "./mail/MailAssetBridge.svelte";
  import { StaticNumericTransition } from "../shared-ux/shared-ui";
  import { resolvePlatformByDomainOrName } from "../registry/platformRegistry";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import AnchoredPopover from "./shared/AnchoredPopover.svelte";
  import { clipboardLease, claimClipboardLease, clearClipboardLease } from "../stores/clipboardLease.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listEntities,
    listMailChannels,
    searchMailMessages,
    getMailSanitizedBody,
    markMailRead,
    softDeleteMail,
    upsertMailChannel,
    deleteMailChannel,
    syncMailChannel,
    importEml,
    createAppealFromMail,
    getUnmanagedMailSummary,
    discoverUnmanagedAccounts,
    getActiveMailOtp,
    listMailboxAccounts,
    setActiveMailOtp,
    privateCopy,
    mailOAuthStart,
    mailOAuthLoopbackStatus,
    mailOAuthComplete,
    mailOAuthRefresh,
    fetchMailRemoteImages,
    listProxyNodeDetails,
  } from "../stores/vaultStore.svelte";
  import { t, entityStatusLabel } from "../i18n";
  import {
    navigationStore,
    openDrawer,
    closeDrawer,
    registerEscHandler,
    setMailChannelDraft,
    openTarget,
    returnToOrigin,
  } from "../stores/navigationStore.svelte";
  import type {
    Entity,
    FetchMailRemoteImagesResponse,
    MailChannelProtocol,
    MailChannelView,
    MailEventClass,
    MailMessageListItem,
    MailOtpBannerDto,
    UpsertMailChannelRequest,
  } from "../types";

  type BoxKey = "all" | "pending" | "otp24" | string;
  type EventFilter = "all" | MailEventClass;

  let selectedBox = $state<BoxKey>("all");
  let eventFilter = $state<EventFilter>("all");
  let searchText = $state("");
  let selectedMessageId = $state<string | null>(null);
  let marketingOpen = $state(false);
  let rulesOpen = $state(false);
  // 通道抽屉统一接入 navigationStore 互斥槽（严禁存密）
  const drawerOpen = $derived(navigationStore.activeDrawer === "mail_channel");
  let drawerProto = $state<MailChannelProtocol>("imap_readonly");
  let drawerMailbox = $state("");
  let drawerHost = $state("");
  let drawerPort = $state("");
  let drawerUser = $state("");
  let drawerSecret = $state("");
  let drawerProxy = $state("");
  let drawerFolder = $state("INBOX");
  let drawerClientId = $state("");
  let drawerClientSecret = $state("");
  let drawerRedirectUri = $state("");
  let drawerCacheDays = $state<0 | 30 | 90>(30);
  let drawerWorkerUrl = $state("");
  let drawerWorkerToken = $state("");
  let drawerUseLoopback = $state(false);
  let drawerEditChannelId = $state<string | null>(null);
  let oauthState = $state("");
  let oauthAuthorizeUrl = $state("");
  let oauthCallbackUrl = $state("");
  let oauthExpiresAt = $state(0);
  let oauthLoopbackListening = $state(false);
  let oauthBusy = $state(false);
  let oauthError = $state<string | null>(null);
  let oauthNotice = $state<string | null>(null);
  let oauthPollTimer: ReturnType<typeof setInterval> | null = null;
  let proxyDetails = $state<Entity[]>([]);
  let remoteImages = $state<FetchMailRemoteImagesResponse | null>(null);
  let remoteLoading = $state(false);
  let remoteError = $state<string | null>(null);
  let remoteImageGen = $state(0);
  let remoteProxyPick = $state("");
  let remoteTargetMsg = $state<string | null>(null);
  let remoteConfirmOpen = $state(false);
  let rawPreviewOpen = $state(false);
  let rawPreviewUnlocked = $state(false);

  const eventTabItems = $derived([
    { key: "all", label: t("mail_filter_all") },
    { key: "verification_code", label: t("mail_filter_otp") },
    { key: "account_notice", label: t("mail_filter_receipt") },
    { key: "billing_receipt", label: t("mail_filter_bill") },
    { key: "appeal_update", label: t("mail_filter_ban") },
  ]);

  function isLeaseActive(id: string): boolean {
    return clipboardLease.activeId === id && clipboardLease.remainingSec > 0;
  }
  let remoteSeq = 0;
  let drawerBusy = $state(false);
  let scanBusy = $state(false);
  let syncBusyId = $state<string | null>(null);
  let searchSeq = 0;
  let nowMs = $state(Date.now());
  let emlInput = $state<HTMLInputElement | null>(null);
  let unlistenOtp: UnlistenFn | null = null;

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const channels: MailChannelView[] = $derived(vaultStore.mailChannels ?? []);
  const messages: MailMessageListItem[] = $derived(vaultStore.mailMessages ?? []);
  const candidates = $derived(vaultStore.unmanagedMailCandidates ?? []);
  const activeOtp: MailOtpBannerDto | null = $derived(vaultStore.activeMailOtp ?? null);
  const body = $derived(vaultStore.mailSelectedBody);
  const boundAccounts = $derived.by(() => {
    const base = [...(vaultStore.mailboxAccounts ?? [])];
    if (!selectedItem) return base;
    const seen = new Set(base.map((b) => b.entity_id));
    const fromObj = selectedItem.message.from;
    const fromAddr =
      fromObj && typeof fromObj === "object" && "address" in fromObj
        ? String((fromObj as { address?: unknown }).address ?? "").toLowerCase()
        : "";
    const at = fromAddr.lastIndexOf("@");
    const host = at >= 0 ? fromAddr.slice(at + 1).replace(/>.*$/, "").trim() : "";
    const parts = host.split(".");
    const senderDom = parts.length >= 2 ? parts.slice(-2).join(".") : host;
    const matchedSpec = resolvePlatformByDomainOrName(senderDom) ?? resolvePlatformByDomainOrName(selectedItem.message.subject || "");
    const targetPid = matchedSpec?.id?.toLowerCase() ?? "";
    const targetDom = (matchedSpec?.domains[0] ?? senderDom).toLowerCase();

    for (const acc of vaultStore.quickAccounts) {
      if (acc.lifecycle_status === "deleted_upstream") continue;
      if (seen.has(acc.id)) continue;
      const pid = (acc.platform_id || "").toLowerCase();
      const dom = (acc.domain || "").toLowerCase();
      if ((targetPid && pid === targetPid) || (targetDom && dom === targetDom)) {
        seen.add(acc.id);
        base.push({
          entity_id: acc.id,
          display_name: acc.display_name,
          status: acc.lifecycle_status === "archived" ? "archived" : "normal",
          entity_type: "platform_account",
          group_ids: [],
          risk_weight_max: 0,
          updated_at: Date.now(),
          relation_kind: "billing_sync",
        });
      }
    }
    return base;
  });
  const emailEntities = $derived((vaultStore.entities ?? []).filter((e) => e.entity_type === "email"));
  const proxyEntities = $derived((vaultStore.entities ?? []).filter((e) => e.entity_type === "proxy_node"));
  const proxyEgressById: Record<string, boolean> = $derived(
    (() => {
      const m: Record<string, boolean> = {};
      for (const e of proxyDetails) {
        const a = (e.attributes ?? {}) as unknown as Record<string, unknown>;
        if (typeof a.egress_private_ip_blocked === "boolean") m[e.id] = a.egress_private_ip_blocked;
      }
      return m;
    })(),
  );
  function proxyDisplayName(id: string): string {
    const fromStore = proxyEntities.find((p) => p.id === id);
    if (fromStore) return fromStore.display_name;
    const full = proxyDetails.find((p) => p.id === id);
    return full ? full.display_name : id.slice(0, 8);
  }
  function proxyHostPort(id: string): string {
    const full = proxyDetails.find((p) => p.id === id);
    const a = (full?.attributes ?? {}) as unknown as Record<string, unknown>;
    const h = typeof a.host === "string" ? a.host : "";
    const pt = typeof a.port === "number" ? String(a.port) : "";
    if (h && pt) return h + ":" + pt;
    return h || pt || "";
  }
  function egressBlockedForProxy(proxyId: string | undefined | null): boolean | undefined {
    if (!proxyId) return undefined;
    if (proxyId in proxyEgressById) return proxyEgressById[proxyId];
    const ch = channels.find((v) => v.channel.proxy_node_id === proxyId);
    if (ch && typeof ch.proxy_egress_private_ip_blocked === "boolean") return ch.proxy_egress_private_ip_blocked;
    return undefined;
  }
  const trustedProxyOptions = $derived(
    proxyDetails.filter((p) => {
      const a = (p.attributes ?? {}) as unknown as Record<string, unknown>;
      return a.egress_private_ip_blocked === true;
    }),
  );

  const otp24Count = $derived(messages.filter((m) => m.otp_active).length);
  const unmanagedSummary = $derived(getUnmanagedMailSummary());
  const unmanagedIdSet = $derived(new Set(unmanagedSummary.items.map((m) => m.id)));
  const selectedMailId = $derived(selectedMessageId);
  const marketingItems = $derived(messages.filter((m) => m.message.event_class === "marketing"));
  const visibleItems = $derived.by(() => {
    const base = marketingOpen ? messages : messages.filter((m) => m.message.event_class !== "marketing");
    if (selectedBox === "pending") {
      return base.filter((m) => unmanagedIdSet.has(m.message.id));
    }
    return base;
  });
  const selectedItem: MailMessageListItem | null = $derived(
    messages.find((m) => m.message.id === selectedMessageId) ?? null,
  );
  const blockedCount = $derived(body?.blocked_resource_count ?? selectedItem?.blocked_resource_count ?? 0);
  const blockedItems = $derived(body?.blocked_items ?? []);
  const signals = $derived(body?.extracted_signals);
  const selectedChannelView: MailChannelView | null = $derived(
    (() => {
      if (!selectedItem) return null;
      const cid = selectedItem.channel_id;
      if (cid) {
        const hit = channels.find((v) => v.channel.id === cid);
        if (hit) return hit;
      }
      const mb = selectedItem.message.mailbox_entity_id;
      const fell = channels.filter((v) => v.channel.mailbox_entity_id === mb);
      return fell[0] ?? null;
    })(),
  );
  const selectedBoundProxyId: string | null = $derived(selectedChannelView?.channel.proxy_node_id ?? null);
  const selectedProxyEgress: boolean | undefined = $derived(
    selectedChannelView && typeof selectedChannelView.proxy_egress_private_ip_blocked === "boolean"
      ? selectedChannelView.proxy_egress_private_ip_blocked
      : egressBlockedForProxy(selectedBoundProxyId),
  );

  function senderDomainOf(addr: string): string {
    const raw = (addr || "").trim().toLowerCase();
    const at = raw.lastIndexOf("@");
    if (at < 0) return "";
    const host = raw.slice(at + 1).replace(/>.*$/, "").trim();
    const parts = host.split(".");
    return parts.length >= 2 ? parts.slice(-2).join(".") : host;
  }
  const selectedFromAddr = $derived.by(() => {
    const m = selectedItem?.message;
    return m?.from && typeof m.from === "object" ? String((m.from as { address?: unknown }).address ?? "") : "";
  });
  const selectedMailboxAddr = $derived(selectedChannelView?.mailbox_address ?? "ops@us-core.io");

  function maskedAddr(addr: string): string {
    if (!appState.mask) return addr || "—";
    return "••••••";
  }

  function statusColor(sync: string): string {
    if (sync === "ok") return "var(--ok)";
    if (sync === "error") return "var(--err)";
    return "var(--warn)";
  }

  function eventLabel(ev: MailEventClass): string {
    if (ev === "verification_code") return t("mail_filter_otp");
    if (ev === "account_notice") return t("mail_filter_receipt");
    if (ev === "billing_receipt") return t("mail_filter_bill");
    if (ev === "appeal_update") return t("mail_filter_ban");
    if (ev === "security_alert") return appState.lang === "zh" ? "安全提醒" : "Security";
    if (ev === "marketing") return appState.lang === "zh" ? "营销" : "Marketing";
    return appState.lang === "zh" ? "其他" : "Other";
  }

  function fmtTime(ts: number): string {
    if (!ts) return "—";
    const diffSec = Math.max(1, Math.floor((nowMs - ts) / 1000));
    if (diffSec < 60) return `${diffSec}s`;
    if (diffSec < 3600) return `${Math.floor(diffSec / 60)}m`;
    if (diffSec < 86400) return `${Math.floor(diffSec / 3600)}h`;
    const d = new Date(ts);
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
  }

  function ttlOf(expiresAt?: number): number {
    if (!expiresAt) return 0;
    return Math.max(0, Math.ceil((expiresAt - nowMs) / 1000));
  }

  function buildSafeSrcdoc(sanitizedHtml: string, theme: string): string {
    const vars =
      theme === "light"
        ? "--bg-0:#F4F0E7;--t-1:#1C1A16;--t-2:#3A352D;--l-1:rgba(28,24,18,0.11);--gold:#735112;"
        : "--bg-0:#0A0908;--t-1:#F0ECE3;--t-2:#CFC9BD;--l-1:rgba(240,235,226,0.10);--gold:#CAA862;";
    const csp =
      "default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; " +
      "script-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'";
    const css =
      `body{background:var(--bg-0);color:var(--t-1);font-family:Georgia,'Songti SC',serif;` +
      `font-size:13px;line-height:1.65;margin:0;padding:14px 16px;}` +
      `a{color:inherit;text-decoration:underline dotted;}` +
      `p{margin:0 0 10px;}table{border-collapse:collapse;}td,th{border:1px solid var(--l-1);padding:4px 8px;}`;
    return (
      `<meta http-equiv="Content-Security-Policy" content="${csp}">` +
      `<style>:root{${vars}}${css}
</style>` +
      (sanitizedHtml || "")
    );
  }

  const DATA_URI_RE = /^data:image\/(png|jpeg|gif|webp);base64,[A-Za-z0-9+/=]+$/;
  function isOAuthProto(p: MailChannelProtocol): boolean {
    return p === "gmail_oauth2" || p === "outlook_oauth2";
  }

  function mailProtoLabel(p: string): string {
    const zh = appState.lang === "zh";
    if (p === "proton_bridge" || p === "proton_bridge_local") return zh ? "本地 Proton Bridge" : "Proton Bridge";
    if (p === "imap_readonly") return zh ? "只读 IMAP" : "Read-only IMAP";
    if (p === "gmail_oauth2") return "Gmail OAuth";
    if (p === "outlook_oauth2") return "Outlook OAuth";
    if (p === "cloudflare_worker") return zh ? "Cloudflare 代收" : "Cloudflare Relay";
    if (p === "eml_import") return zh ? "离线 .eml" : "Offline .eml";
    return p;
  }
  function buildSafeSrcdocWithImages(
    sanitizedHtml: string,
    theme: string,
    imageMap: Map<number, string>,
  ): string {
    const vars =
      theme === "light"
        ? "--bg-0:#F4F0E7;--t-1:#1C1A16;--t-2:#3A352D;--l-1:rgba(28,24,18,0.11);--gold:#735112;"
        : "--bg-0:#0A0908;--t-1:#F0ECE3;--t-2:#CFC9BD;--l-1:rgba(240,235,226,0.10);--gold:#CAA862;";
    const csp =
      "default-src 'none'; style-src 'unsafe-inline'; img-src data:; " +
      "script-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'";
    const css =
      `body{background:var(--bg-0);color:var(--t-1);font-family:Georgia,'Songti SC',serif;` +
      `font-size:13px;line-height:1.65;margin:0;padding:14px 16px;}` +
      `a{color:inherit;text-decoration:underline dotted;}` +
      `p{margin:0 0 10px;}table{border-collapse:collapse;}td,th{border:1px solid var(--l-1);padding:4px 8px;}` +
      `img{max-width:100%;height:auto;border:1px solid var(--l-1);}`;
    let html = sanitizedHtml || "";
    if (imageMap.size > 0) {
      html = html.replace(/data-av-img-slot="(\d+)"/g, (_m, g1: string) => {
        const idx = Number(g1);
        const uri = imageMap.get(idx);
        if (typeof uri === "string" && DATA_URI_RE.test(uri)) return `src="${uri}" data-av-img-slot="${idx}"`;
        return `data-av-img-slot="${idx}"`;
      });
      const hasSlot = /data-av-img-slot="/.test(sanitizedHtml || "");
      if (!hasSlot) {
        let gallery = `<hr><div data-av-remote-gallery="1">`;
        const keys = Array.from(imageMap.keys()).sort((a, b) => a - b);
        for (const k of keys) {
          const uri = imageMap.get(k);
          if (typeof uri === "string" && DATA_URI_RE.test(uri)) {
            gallery += `<p><img src="${uri}" alt="remote ${k}"></p>`;
          }
        }
        gallery += `</div>`;
        html += gallery;
      }
    }
    return (
      `<meta http-equiv="Content-Security-Policy" content="${csp}">` +
      `<style>:root{${vars}}${css}</style>` +
      html
    );
  }
  function imageMapFromResponse(
    res: FetchMailRemoteImagesResponse | null,
  ): Map<number, string> {
    const m = new Map<number, string>();
    if (!res) return m;
    for (const img of res.images ?? []) {
      if (typeof img.slot_index !== "number") continue;
      if (typeof img.data_uri !== "string") continue;
      if (!DATA_URI_RE.test(img.data_uri)) continue;
      m.set(img.slot_index, img.data_uri);
    }
    return m;
  }
  const remoteImageMap: Map<number, string> = $derived(imageMapFromResponse(remoteImages));
  const hasRemoteImages: boolean = $derived(
    ((body?.remote_image_count ?? 0) > 0) ||
      blockedItems.some((b) => b.kind === "remote_image" && b.count > 0),
  );

  function clearOAuthPollTimer(): void {
    if (oauthPollTimer) {
      clearInterval(oauthPollTimer);
      oauthPollTimer = null;
    }
  }
  function clearOAuthEphemeral(): void {
    clearOAuthPollTimer();
    oauthState = "";
    oauthAuthorizeUrl = "";
    oauthCallbackUrl = "";
    oauthExpiresAt = 0;
    oauthLoopbackListening = false;
    oauthError = null;
    oauthNotice = null;
    drawerClientSecret = "";
  }
  function clearRemoteImages(): void {
    remoteSeq += 1;
    remoteImages = null;
    remoteError = null;
    remoteLoading = false;
    remoteTargetMsg = null;
    remoteImageGen += 1;
  }
  function snapshotMailDraft(): Record<string, unknown> {
    const portNum = drawerPort.trim() ? Number(drawerPort.trim()) : undefined;
    return {
      mailboxEntityId: drawerMailbox,
      channelId: drawerEditChannelId ?? undefined,
      protocol: drawerProto,
      host: drawerHost.trim() || undefined,
      port: Number.isFinite(portNum) ? portNum : undefined,
      tlsMode: drawerProto === "proton_bridge" ? "none" : "implicit_tls",
      username: drawerUser.trim() || undefined,
      proxyNodeId: drawerProxy.trim() || undefined,
      folder: drawerFolder.trim() || "INBOX",
      clientId: drawerClientId.trim() || undefined,
      redirectUri: drawerRedirectUri.trim() || undefined,
      cacheDays: drawerCacheDays,
      workerUrl: drawerWorkerUrl.trim() || undefined,
      dirty: true,
    };
  }
  function persistMailDraft(): void {
    if (!drawerOpen) return;
    setMailChannelDraft(snapshotMailDraft());
  }
  function restoreMailDraft(): void {
    const d = navigationStore.mailChannelDraft;
    if (!d) return;
    if (d.mailboxEntityId) drawerMailbox = d.mailboxEntityId;
    if (d.channelId !== undefined) drawerEditChannelId = d.channelId ?? null;
    if (d.protocol) drawerProto = d.protocol;
    if (d.host !== undefined) drawerHost = d.host ?? "";
    if (d.port !== undefined && d.port !== null) drawerPort = String(d.port);
    if (d.username !== undefined) drawerUser = d.username ?? "";
    if (d.proxyNodeId !== undefined) drawerProxy = d.proxyNodeId ?? "";
    if (d.folder !== undefined) drawerFolder = d.folder ?? "INBOX";
    if (d.clientId !== undefined) drawerClientId = d.clientId ?? "";
    if (d.redirectUri !== undefined) drawerRedirectUri = d.redirectUri ?? "";
    if (d.cacheDays === 0 || d.cacheDays === 30 || d.cacheDays === 90) drawerCacheDays = d.cacheDays;
    if (d.workerUrl !== undefined) drawerWorkerUrl = d.workerUrl ?? "";
  }
  function openMailDrawer(): void {
    restoreMailDraft();
    openDrawer("mail_channel");
    void refreshProxyDetails();
  }
  function closeDrawerReset(): void {
    clearOAuthPollTimer();
    oauthError = null;
    oauthNotice = null;
    oauthAuthorizeUrl = "";
    oauthCallbackUrl = "";
    oauthState = "";
    oauthExpiresAt = 0;
    oauthLoopbackListening = false;
    drawerClientSecret = "";
    drawerSecret = "";
    drawerWorkerToken = "";
    drawerEditChannelId = null;
    // 锁屏/关闭重置清零密文输入，非密草案保留供重试
    closeDrawer(true);
  }
  function goConfigureProxy(proxyId: string): void {
    persistMailDraft();
    const returnDrawer = navigationStore.activeDrawer === "mail_channel" ? "mail_channel" as const : "none" as const;
    openTarget({
      drawer: "settings",
      settingsFocusProxyId: proxyId || null,
      settingsFocusSection: "05",
      returnTo: { view: "mail", drawer: returnDrawer, entityId: selectedMailId },
    });
  }
  async function refreshProxyDetails(): Promise<void> {
    if (!hasTauriRuntime()) return;
    try {
      const list = await listProxyNodeDetails();
      untrack(() => {
        proxyDetails = list ?? [];
      });
      if (!remoteProxyPick && list.length === 1) {
        const a = (list[0].attributes ?? {}) as unknown as Record<string, unknown>;
        if (a.egress_private_ip_blocked === true) remoteProxyPick = list[0].id;
      }
    } catch { /* keep previous proxy details */ }
  }

  async function reloadChannels(): Promise<void> {
    try {
      await listMailChannels();
    } catch { /* 保持空态 */ }
  }

  async function reloadMessages(): Promise<void> {
    const seq = ++searchSeq;
    const qMailbox =
      selectedBox === "all" || selectedBox === "pending" || selectedBox === "otp24" ? undefined : selectedBox;
    try {
      await searchMailMessages({
        mailbox_entity_id: qMailbox,
        event_class: eventFilter === "all" ? undefined : eventFilter,
        search_text: searchText.trim() || undefined,
        otp_within_hours: selectedBox === "otp24" ? 24 : undefined,
        include_marketing: true,
        include_deleted: false,
        page: { limit: 100 },
      });
      if (seq !== searchSeq) return;
      if (!selectedMessageId || !messages.some((m) => m.message.id === selectedMessageId)) {
        const first = visibleItems[0];
        if (first) void selectMessage(first.message.id);
      }
    } catch { /* 保持空态 */ }
  }

  async function selectMessage(id: string): Promise<void> {
    clearRemoteImages();
    selectedMessageId = id;
    try {
      await getMailSanitizedBody(id);
    } catch { /* 正文保持空态 */ }
    const item = messages.find((m) => m.message.id === id);
    if (item) {
      try {
        await markMailRead({ message_id: id, is_read: true });
      } catch { /* 已读标记失败不阻断阅读 */ }
      try {
        await listMailboxAccounts(item.message.mailbox_entity_id);
      } catch { /* 反查保持空态 */ }
    }
  }

  async function copyRowOtp(item: MailMessageListItem): Promise<void> {
    if (appState.mask) {
      showToast(t("mask_blocked"));
      return;
    }
    const ref = item.message.verification_code_ref;
    if (!ref) return;
    await privateCopy(
      {
        cold_blob_id: ref.cold_blob_id,
        target_entity_id: item.message.mailbox_entity_id,
        target_field: "verification_code",
        action: "totp_copy",
        kind: "otp_copy",
        context: "mail_hub",
      },
      t("copied"),
    );
  }

  async function copySignalOtp(): Promise<void> {
    if (appState.mask) {
      showToast(t("mask_blocked"));
      return;
    }
    const blob = signals?.otp_blob_id;
    if (!blob || !selectedItem) return;
    await privateCopy(
      {
        cold_blob_id: blob,
        target_entity_id: selectedItem.message.mailbox_entity_id,
        target_field: "verification_code",
        action: "totp_copy",
        kind: "otp_copy",
        context: "mail_hub",
      },
      t("copied"),
    );
  }

  async function copyText(text: string, label: string): Promise<void> {
    if (!text) return;
    if (appState.mask && label !== "link") {
      showToast(t("mask_blocked"));
      return;
    }
    await privateCopy(
      {
        text,
        target_entity_id: selectedItem?.message.mailbox_entity_id,
        target_field: label === "link" ? "confirm_link" : "ticket_no",
        action: "field_restore",
        kind: "field_restore",
        context: "mail_hub",
      },
      t("copied"),
    );
  }

  function mailboxAddressFor(item: MailMessageListItem | null): string {
    if (!item) return "";
    const hit = channels.find(
      (v) => v.channel.mailbox_entity_id === item.message.mailbox_entity_id || v.channel.id === item.channel_id,
    );
    if (hit?.mailbox_address) return hit.mailbox_address;
    const em = emailEntities.find((e) => e.id === item.message.mailbox_entity_id);
    return em?.display_name ?? "";
  }
  function continueInRegisterFor(item: MailMessageListItem | null): void {
    const email = mailboxAddressFor(item);
    const at = email.indexOf("@");
    const domain = at >= 0 ? email.slice(at + 1) : (signals?.detected_domain ?? "");
    const target = signals?.detected_domain ?? (domain || undefined) ?? (email || undefined);
    openTarget({
      view: "register",
      registerHandoff: {
        email: email || undefined,
        domain: domain || undefined,
        targetPlatformName: target || undefined,
        source: "mail_otp",
        seq: Date.now(),
      },
    });
  }

  async function appealFromMail(ticket?: string, code?: string): Promise<void> {
    if (!selectedItem || !hasTauriRuntime()) return;
    try {
      await createAppealFromMail({
        message_id: selectedItem.message.id,
        ticket_no: ticket || undefined,
        error_code: code || undefined,
      });
      showToast(t("pending"));
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || t("err_retry"));
    }
  }

  async function scanLeaks(): Promise<void> {
    if (scanBusy) return;
    scanBusy = true;
    try {
      await discoverUnmanagedAccounts({ create_proposals: true });
      showToast(t("pending"));
    } catch { /* 保持空态 */ }
    finally {
      scanBusy = false;
    }
  }

  async function saveChannel(): Promise<void> {
    if (!hasTauriRuntime() || drawerBusy) return;
    if (isOAuthProto(drawerProto)) {
      showToast(appState.lang === "zh" ? "请先完成 OAuth 授权步骤" : "Complete OAuth steps first");
      return;
    }
    if ((drawerProto === "imap_readonly" || drawerProto === "cloudflare_worker") && !drawerProxy.trim()) {
      showToast(t("mail_proxy_required"));
      return;
    }
    if (!drawerMailbox) {
      showToast(t("mail_add_title"));
      return;
    }
    if (drawerProto === "cloudflare_worker") {
      const url = drawerWorkerUrl.trim();
      if (!url.startsWith("https://")) {
        showToast(appState.lang === "zh" ? "工作端点须为 https:// 开头" : "Worker endpoint must start with https://");
        return;
      }
      const eg = egressBlockedForProxy(drawerProxy.trim());
      if (eg !== true) {
        showToast(appState.lang === "zh" ? "所选代理未开启受信出口拦截私网，保存被拒绝" : "Selected proxy egress not enforced; save rejected");
        return;
      }
      if (drawerEditChannelId) {
        showToast(appState.lang === "zh" ? "Cloudflare 通道不支持原地编辑，请新建后删除旧通道" : "Cloudflare channels cannot be edited in place");
        return;
      }
    }
    drawerBusy = true;
    try {
      const isCloudflare = drawerProto === "cloudflare_worker";
      const req: UpsertMailChannelRequest = {
        mailbox_entity_id: drawerMailbox,
        protocol: drawerProto,
        tls_mode: drawerProto === "proton_bridge" ? "none" : "implicit_tls",
        host: isCloudflare ? undefined : (drawerHost.trim() || undefined),
        port: isCloudflare ? undefined : (drawerPort.trim() ? Number(drawerPort.trim()) : undefined),
        username: isCloudflare ? undefined : (drawerUser.trim() || undefined),
        secret_plaintext: isCloudflare ? (drawerWorkerToken || undefined) : (drawerSecret || undefined),
        proxy_node_id: drawerProxy.trim() || undefined,
        folder: isCloudflare ? (drawerFolder.trim() || "INBOX") : (drawerFolder.trim() || "INBOX"),
        cache_days: drawerCacheDays,
        worker_endpoint_url: isCloudflare ? drawerWorkerUrl.trim() : undefined,
      };
      await upsertMailChannel(req);
      drawerSecret = "";
      drawerWorkerToken = "";
      clearOAuthEphemeral();
      drawerEditChannelId = null;
      closeDrawer(true);
      await reloadChannels();
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || t("err_retry"));
    } finally {
      drawerBusy = false;
    }
  }

  function openReauthDrawer(view: MailChannelView): void {
    const ch = view.channel;
    const draft = navigationStore.mailChannelDraft;
    drawerMailbox = ch.mailbox_entity_id || draft?.mailboxEntityId || "";
    if (ch.protocol === "gmail_oauth2" || ch.protocol === "outlook_oauth2" || ch.protocol === "cloudflare_worker") {
      drawerProto = ch.protocol;
    } else if (draft?.protocol) {
      drawerProto = draft.protocol;
    } else {
      drawerProto = "imap_readonly";
    }
    drawerProxy = ch.proxy_node_id ?? draft?.proxyNodeId ?? "";
    drawerFolder = ch.folder || draft?.folder || "INBOX";
    drawerCacheDays = ch.cache_days === 0 || ch.cache_days === 30 || ch.cache_days === 90 ? ch.cache_days : 30;
    if (draft && !ch.proxy_node_id && draft.proxyNodeId) drawerProxy = draft.proxyNodeId;
    drawerClientSecret = "";
    drawerSecret = "";
    drawerWorkerToken = "";
    drawerEditChannelId = ch.id;
    clearOAuthPollTimer();
    oauthState = "";
    oauthAuthorizeUrl = "";
    oauthCallbackUrl = "";
    oauthError = null;
    oauthNotice = null;
    openDrawer("mail_channel");
    void refreshProxyDetails();
  }

  async function startOAuth(): Promise<void> {
    if (!hasTauriRuntime() || oauthBusy) return;
    oauthError = null;
    oauthNotice = null;
    if (!drawerMailbox) {
      oauthError = appState.lang === "zh" ? "请先选择邮箱档案" : "Select a mailbox first";
      return;
    }
    if (!drawerProxy.trim()) {
      oauthError = appState.lang === "zh" ? "OAuth 通道必须绑定受信出口代理" : "OAuth channels require a proxy";
      return;
    }
    if (!drawerClientId.trim()) {
      oauthError = appState.lang === "zh" ? "请填写 Client ID" : "Client ID is required";
      return;
    }
    if (!isOAuthProto(drawerProto)) return;
    oauthBusy = true;
    try {
      const res = await mailOAuthStart({
        mailbox_entity_id: drawerMailbox,
        channel_id: drawerEditChannelId ?? undefined,
        protocol: drawerProto,
        client_id: drawerClientId.trim(),
        client_secret: drawerClientSecret || undefined,
        proxy_node_id: drawerProxy.trim() || undefined,
        redirect_uri: drawerRedirectUri.trim() || undefined,
        use_loopback_listener: drawerUseLoopback,
        folder: drawerFolder.trim() || "INBOX",
        cache_days: drawerCacheDays,
      });
      if (!res) {
        oauthError = appState.lang === "zh" ? "授权启动失败" : "Authorization start failed";
        return;
      }
      oauthState = res.state;
      oauthAuthorizeUrl = res.authorize_url;
      oauthExpiresAt = res.expires_at;
      oauthLoopbackListening = res.loopback_listening === true;
      try {
        const copyRes = await privateCopy({
          text: res.authorize_url,
          target_field: "oauth_authorize_url",
          action: "private_copy",
          context: "mail_hub",
          ttl_secs: 30,
        });
        if (copyRes) {
          claimClipboardLease("mail:oauth-url", (copyRes.ttl_secs > 0 ? copyRes.ttl_secs : 30) * 1000, appState.lang === "zh" ? "邮箱 OAuth 授权 URL" : "Mail OAuth authorize URL");
          oauthNotice = appState.lang === "zh" ? "授权 URL 已复制（30s 自动清空），请在隔离浏览器中打开" : "Authorize URL copied (30s auto-clear); open in an isolated browser";
        } else {
          oauthNotice = appState.lang === "zh" ? "请手动复制下方授权 URL" : "Copy the authorize URL below manually";
        }
      } catch {
        oauthNotice = appState.lang === "zh" ? "请手动复制下方授权 URL" : "Copy the authorize URL below manually";
      }
      clearOAuthPollTimer();
      if (oauthLoopbackListening && oauthState) {
        const cur = oauthState;
        oauthPollTimer = setInterval(() => {
          void (async () => {
            if (!hasTauriRuntime()) return;
            try {
              const st = await mailOAuthLoopbackStatus({ state: cur });
              if (!st) return;
              if (st.state !== oauthState) return;
              if (st.error) {
                oauthError = st.error;
                return;
              }
              if (st.received && st.callback_url) {
                oauthCallbackUrl = st.callback_url;
                oauthNotice = appState.lang === "zh" ? "已收到本地回调，可直接完成授权" : "Loopback callback received; complete authorization";
                clearOAuthPollTimer();
              }
            } catch { /* poll keeps going */ }
          })();
        }, 1000);
      }
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      oauthError = msg || (appState.lang === "zh" ? "授权启动失败" : "Authorization start failed");
    } finally {
      oauthBusy = false;
    }
  }

  async function completeOAuth(): Promise<void> {
    if (!hasTauriRuntime() || oauthBusy) return;
    oauthError = null;
    if (!oauthState) {
      oauthError = appState.lang === "zh" ? "请先生成授权 URL" : "Generate the authorize URL first";
      return;
    }
    if (!oauthCallbackUrl.trim()) {
      oauthError = appState.lang === "zh" ? "请粘贴回调 URL" : "Paste the callback URL";
      return;
    }
    oauthBusy = true;
    try {
      const res = await mailOAuthComplete({
        state: oauthState,
        callback_url: oauthCallbackUrl.trim(),
        channel_id: drawerEditChannelId ?? undefined,
        mailbox_entity_id: drawerMailbox || undefined,
        proxy_node_id: drawerProxy.trim() || undefined,
        client_id: drawerClientId.trim() || undefined,
        client_secret: drawerClientSecret || undefined,
        folder: drawerFolder.trim() || "INBOX",
        cache_days: drawerCacheDays,
      });
      if (!res) {
        oauthError = appState.lang === "zh" ? "授权完成失败" : "Authorization completion failed";
        return;
      }
      clearOAuthEphemeral();
      drawerSecret = "";
      drawerWorkerToken = "";
      drawerEditChannelId = null;
      closeDrawer(true);
      await reloadChannels();
      showToast(appState.lang === "zh" ? "授权已保存" : "Authorization saved");
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      oauthError = msg || (appState.lang === "zh" ? "授权完成失败" : "Authorization completion failed");
    } finally {
      oauthBusy = false;
    }
  }

  async function refreshChannelToken(channelId: string): Promise<void> {
    if (!hasTauriRuntime() || syncBusyId) return;
    syncBusyId = channelId;
    try {
      const res = await mailOAuthRefresh({ channel_id: channelId });
      if (!res) {
        showToast(t("err_retry"));
        return;
      }
      if (res.reauth_required) {
        showToast(appState.lang === "zh" ? "刷新未恢复，需重新授权" : "Refresh did not recover; re-authorize");
      } else {
        showToast(appState.lang === "zh" ? "令牌已刷新" : "Token refreshed");
      }
      await reloadChannels();
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || t("err_retry"));
    } finally {
      syncBusyId = null;
    }
  }

  async function loadRemoteImages(): Promise<void> {
    if (!hasTauriRuntime() || remoteLoading) return;
    const targetMsg = selectedMessageId;
    const targetHash = body?.sanitized_html_sha256;
    if (!targetMsg || !targetHash) {
      remoteError = appState.lang === "zh" ? "正文指纹缺失，无法拉取" : "Body hash missing";
      return;
    }
    if (appState.locked) return;
    const boundProxy = selectedChannelView?.channel.proxy_node_id ?? null;
    let proxyToSend: string | undefined = undefined;
    if (boundProxy) {
      const eg = selectedProxyEgress;
      if (eg !== true) {
        remoteError = appState.lang === "zh"
          ? "代理未开启受信出口拦截私网，拒绝拉取远图"
          : "Proxy egress not enforced; remote images blocked";
        return;
      }
      proxyToSend = undefined;
    } else {
      const pick = remoteProxyPick.trim();
      if (!pick) {
        remoteError = appState.lang === "zh" ? "请选择受信出口代理" : "Select a trusted-egress proxy";
        return;
      }
      if (egressBlockedForProxy(pick) !== true) {
        remoteError = appState.lang === "zh" ? "所选代理未开启受信出口，拒绝拉取" : "Selected proxy egress not enforced";
        return;
      }
      proxyToSend = pick;
    }
    remoteLoading = true;
    remoteError = null;
    const seq = ++remoteSeq;
    remoteTargetMsg = targetMsg;
    try {
      const res = await fetchMailRemoteImages({
        message_id: targetMsg,
        proxy_node_id: proxyToSend,
        expected_sanitized_html_sha256: targetHash,
      });
      if (seq !== remoteSeq) return;
      if (appState.locked) return;
      if (!res) return;
      if (selectedMessageId !== res.message_id) return;
      if ((body?.sanitized_html_sha256 ?? "") !== res.sanitized_html_sha256) return;
      if (selectedMessageId !== remoteTargetMsg) return;
      const valid = new Map<number, string>();
      for (const img of res.images ?? []) {
        if (typeof img.data_uri === "string" && DATA_URI_RE.test(img.data_uri)) {
          valid.set(img.slot_index, img.data_uri);
        }
      }
      remoteImages = res;
      remoteImageGen += 1;
      if (res.failed_slots.length > 0) {
        remoteError = appState.lang === "zh"
          ? "部分远图拉取失败：" + res.failed_slots.map((f) => String(f.slot_index)).join(", ")
          : "Some images failed: " + res.failed_slots.map((f) => String(f.slot_index)).join(", ");
      }
      void valid;
    } catch (raw) {
      if (seq !== remoteSeq) return;
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      remoteError = msg || (appState.lang === "zh" ? "远图拉取失败" : "Remote image fetch failed");
    } finally {
      if (seq === remoteSeq) remoteLoading = false;
    }
  }

  async function removeChannel(channelId: string): Promise<void> {
    if (!hasTauriRuntime()) return;
    try {
      await deleteMailChannel({ channel_id: channelId });
      await reloadChannels();
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || t("err_retry"));
    }
  }

  async function syncChannel(channelId: string): Promise<void> {
    if (!hasTauriRuntime() || syncBusyId) return;
    clearRemoteImages();
    syncBusyId = channelId;
    try {
      await syncMailChannel({ channel_id: channelId, max_messages: 50 });
      await reloadMessages();
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || t("err_retry"));
    } finally {
      syncBusyId = null;
    }
  }

  async function importEmlFiles(files: FileList | null): Promise<void> {
    if (!files || files.length === 0 || !hasTauriRuntime()) return;
    if (!drawerMailbox && !selectedItem && channels.length === 0) {
      showToast(t("mail_add_title"));
      return;
    }
    const targetMailbox =
      drawerMailbox || selectedItem?.message.mailbox_entity_id || channels[0]?.channel.mailbox_entity_id || "";
    if (!targetMailbox) {
      showToast(t("mail_add_title"));
      return;
    }
    for (const f of Array.from(files)) {
      try {
        const buf = await f.arrayBuffer();
        const bytes = new Uint8Array(buf);
        let binary = "";
        for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
        const b64 = btoa(binary);
        await importEml({ mailbox_entity_id: targetMailbox, filename: f.name, raw_eml_base64: b64 });
      } catch (raw) {
        const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
        showToast(msg || f.name);
      }
    }
    await reloadMessages();
  }

  async function deleteMessage(id: string): Promise<void> {
    if (!hasTauriRuntime()) return;
    try {
      await softDeleteMail({ message_id: id, deleted: true });
      if (selectedMessageId === id) selectedMessageId = null;
      await reloadMessages();
    } catch { /* 保持列表 */ }
  }

  function jumpVault(entityId: string): void {
    appState.focusVaultId = entityId;
    appState.page = "vault";
  }

  let searchTimer: ReturnType<typeof setTimeout> | null = null;
  function onSearchInput(): void {
    if (searchTimer) clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      void reloadMessages();
    }, 300);
  }

  onMount(() => {
    const unregister = registerEscHandler("mail-channel-drawer", () => {
      if (!drawerOpen || drawerBusy || oauthBusy) return false;
      closeDrawerReset();
      return true;
    });
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key !== "Escape" || appState.locked) return;
      if (!drawerOpen || drawerBusy || oauthBusy) return;
      closeDrawerReset();
    };
    window.addEventListener("keydown", onKey, true);
    return () => {
      unregister();
      window.removeEventListener("keydown", onKey, true);
    };
  });

  let mailSidecarEntry = $state<SidecarHealthEntryDto | null>(null);
  let mailSidecarChecking = $state(false);
  const mailSidecarAbnormal = $derived(
    mailSidecarEntry !== null &&
      (mailSidecarEntry.status === "sidecar_missing" ||
        mailSidecarEntry.status === "sidecar_dacl_blocked"),
  );

  async function refreshMailSidecarHealth(): Promise<void> {
    if (!hasTauriRuntime() || appState.locked || mailSidecarChecking) return;
    mailSidecarChecking = true;
    try {
      const res = await getSidecarHealthV6();
      mailSidecarEntry = res.mail_bridge;
    } catch {
      /* 静默降级 */
    } finally {
      mailSidecarChecking = false;
    }
  }

  onMount(() => {
    void listEntities({}).catch(() => {});
    void refreshProxyDetails();
    void reloadChannels();
    void reloadMessages();
    void getActiveMailOtp().catch(() => {});
    void refreshMailSidecarHealth();
    if (hasTauriRuntime()) void listen<MailOtpBannerDto>("vault://mail-otp", (event) => {
      const otp = event.payload;
      if (!otp || typeof otp.session_epoch !== "number") return;
      if (appState.locked) return;
      if (typeof otp.expires_at === "number" && otp.expires_at <= Date.now()) return;
      setActiveMailOtp(otp);
    })
      .then((fn) => {
        unlistenOtp = fn;
      })
      .catch(() => {});
    const clock = setInterval(() => {
      nowMs = Date.now();
      const cur = vaultStore.activeMailOtp;
      if (cur && typeof cur.expires_at === "number" && cur.expires_at <= nowMs) {
        setActiveMailOtp(null);
      }
    }, 1000);
    return () => {
      clearInterval(clock);
      unlistenOtp?.();
      unlistenOtp = null;
      if (searchTimer) clearTimeout(searchTimer);
      clearOAuthPollTimer();
      clearRemoteImages();
    };
  });

  $effect(() => {
    const locked = appState.locked;
    if (locked) {
      untrack(() => {
        clearOAuthPollTimer();
        drawerClientSecret = "";
        oauthCallbackUrl = "";
        oauthState = "";
        mailSidecarEntry = null;
        clearRemoteImages();
      });
    }
  });

  $effect(() => {
    if (drawerOpen) {
      untrack(() => {
        restoreMailDraft();
        void refreshProxyDetails();
      });
    } else {
      untrack(() => {
        clearOAuthPollTimer();
      });
    }
  });

  // 非密表单双向同步至 mailChannelDraft（绝不写入密文）
  $effect(() => {
    void drawerMailbox;
    void drawerProto;
    void drawerHost;
    void drawerPort;
    void drawerUser;
    void drawerProxy;
    void drawerFolder;
    void drawerClientId;
    void drawerRedirectUri;
    void drawerCacheDays;
    void drawerWorkerUrl;
    void drawerEditChannelId;
    untrack(() => {
      persistMailDraft();
    });
  });

  $effect(() => {
    void selectedBox;
    void eventFilter;
    void reloadMessages();
  });

  onDestroy(() => {
    if (searchTimer) clearTimeout(searchTimer);
    clearOAuthPollTimer();
    clearRemoteImages();
  });
</script>

<div class="mail-hub" class:has-sidecar-warn={mailSidecarAbnormal} aria-label={t("nav_ma")}>
  {#if mailSidecarAbnormal && mailSidecarEntry}
    <div
      class="mh-sidecar-warn"
      role="alert"
      data-mail-sidecar-health={mailSidecarEntry.status}
    >
      <span class="mh-sidecar-text">
        {mailSidecarEntry.status === "sidecar_dacl_blocked"
          ? (appState.lang === "zh"
              ? "安装目录权限受限，无法启动本地邮件组件，建议安装在 Program Files 或当前用户目录。"
              : "Install folder permissions block the local mail component. Move app to Program Files or your user folder.")
          : (appState.lang === "zh"
              ? "未检测到本地邮件收发组件，可能被安全软件误删，请恢复安装目录组件后重试（仍可导入离线 .eml 邮件）。"
              : "Local mail component missing (possibly quarantined by antivirus). Restore app files to sync, or import offline .eml files.")}
      </span>
      <button
        type="button"
        class="btn btn-xs"
        disabled={mailSidecarChecking}
        onclick={() => void refreshMailSidecarHealth()}
      >
        {appState.lang === "zh" ? "重试检测" : "Recheck"}
      </button>
    </div>
  {/if}
  <section class="mh-left" aria-label={t("mail_channels")}>
    <div class="mh-head">
      <span class="mh-title">{t("mail_channels")}</span>
      <span class="mono mh-count">{channels.length}</span>
    </div>
    <div class="mh-scroll">
      <div class="mb-sec">{appState.lang === "zh" ? "聚合视图" : "Views"}</div>
      <button class="agg" class:on={selectedBox === "all"} onclick={() => { selectedBox = "all"; }}>
        <span>{t("mail_all")}</span><span class="mono">{vaultStore.mailTotal || messages.length}</span>
      </button>
      <button class="agg" class:on={selectedBox === "pending"} data-mail-pending-btn="true" onclick={() => { selectedBox = "pending"; }}>
        <span>{t("mail_pending_leak")}</span><span class="mono" data-mail-unmanaged-count><StaticNumericTransition value={unmanagedSummary.count} /></span>
      </button>
      <button class="agg" class:on={selectedBox === "otp24"} onclick={() => { selectedBox = "otp24"; }}>
        <span>{t("mail_otp24")}</span><span class="mono">{otp24Count}</span>
      </button>

      {#if selectedBox === "pending"}
        <div class="mb-sec">{t("mail_unmanaged_found")} · <span class="mono">{candidates.length}</span></div>
        {#if candidates.length === 0}
          <div class="mh-empty">{appState.lang === "zh" ? "暂无漏录候选" : "No candidates"}</div>
        {:else}
          {#each candidates.slice(0, 20) as c (c.message_id + c.detected_domain)}
            <div class="cand-row">
              <span class="cand-dom f-mono">{c.detected_domain}</span>
              <button
                class="cp"
                onclick={() => {
                  if (!hasTauriRuntime()) return;
                  void discoverUnmanagedAccounts({ create_proposals: true });
                }}
              >{t("mail_to_staging")}</button>
            </div>
          {/each}
        {/if}
      {/if}

      <div class="mb-sec">{appState.lang === "zh" ? "已纳管邮箱" : "Mailboxes"}</div>
      {#if channels.length === 0}
        <div class="mh-empty">{isPreview ? (appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent") : t("mail_empty_desc")}</div>
      {:else}
        {#each channels as view (view.channel.id)}
          {@const ch = view.channel}
          {@const warnProxy = view.proxy_missing_warning || (ch.protocol === "imap_readonly" && !ch.proxy_node_id)}
          <button
            class="mb-row"
            class:on={selectedBox === ch.mailbox_entity_id}
            onclick={() => { selectedBox = ch.mailbox_entity_id; drawerMailbox = ch.mailbox_entity_id; }}
            title={view.mailbox_address}
          >
            <span class="dot" style={`background:${statusColor(ch.sync_status)}`} aria-hidden="true"></span>
            <span class="mb-addr f-mono" data-mail-mb-addr>{maskedAddr(view.mailbox_address)}</span>
            <span class="tag">{t("mail_bound")} {view.bound_account_count}</span>
          </button>
          <div class="mb-sub" data-mail-mb-sub>
            {#if warnProxy}<span class="sub-warn-dot" title={t("mail_proxy_missing")} aria-hidden="true"></span>{/if}
            <span class="mb-sub-text">{mailProtoLabel(ch.protocol)}{ch.proxy_node_id && view.proxy_name ? ` · ${view.proxy_name}` : warnProxy ? (appState.lang === "zh" ? " · 无代理" : " · No proxy") : ""}</span>
            {#if ch.reauth_required}<span class="warn-t">{appState.lang === "zh" ? "重授权" : "Re-auth"}</span>{/if}
          </div>
          {#if ch.reauth_required}
            <div class="reauth-strip" role="note">
              <span class="warn-t">{appState.lang === "zh" ? "需要重新授权" : "Re-auth required"}</span>
              <span class="reauth-btns">
                <button class="cp gold" disabled={syncBusyId === ch.id} onclick={(e) => { e.stopPropagation(); void refreshChannelToken(ch.id); }}>
                  {appState.lang === "zh" ? "立即刷新令牌" : "Refresh token"}
                </button>
                <button class="cp" onclick={(e) => { e.stopPropagation(); openReauthDrawer(view); }}>
                  {appState.lang === "zh" ? "重新 OAuth 授权" : "Re-authorize"}
                </button>
              </span>
            </div>
          {/if}
        {/each}
      {/if}
    </div>
    <div class="mh-foot">
      <button class="btn btn-xs btn-gold" onclick={() => { drawerEditChannelId = null; openMailDrawer(); }}>{t("mail_add_channel")}</button>
    </div>
  </section>
  <section class="mh-mid" aria-label={t("mail_all")}>
    <div class="sub-bar">
      <VernierTabs
        items={eventTabItems}
        activeKey={eventFilter}
        onSelect={(k) => { eventFilter = k as typeof eventFilter; }}
        ariaLabel={appState.lang === "zh" ? "邮件类型筛选" : "Event filter"}
        size="compact"
      />
      <input
        class="mail-search"
        type="search"
        placeholder={t("mail_search_ph")}
        bind:value={searchText}
        oninput={onSearchInput}
        aria-label={t("mail_search_ph")}
      />
      <button
        class="btn btn-xs btn-ico-txt"
        disabled={scanBusy}
        onclick={() => void scanLeaks()}
        title={appState.lang === "zh" ? "扫描邮箱中未纳管的漏录账号" : "Scan for unmanaged accounts"}
        aria-label={t("mail_scan_leaks")}
      >
        <VaultIcon name="radar" size={12} />
        <span>{scanBusy ? (appState.lang === "zh" ? "扫描中" : "Scanning") : t("mail_scan_leaks")}</span>
      </button>
    </div>
    <div class="msg-list" role="list">
      {#if visibleItems.length === 0}
        <div class="mh-empty pad">{isPreview ? (appState.lang === "zh" ? "预览模式 · 非持久化" : "Preview · non-persistent") : (appState.lang === "zh" ? "暂无邮件" : "No mail")}</div>
      {:else}
        {#each visibleItems as item (item.message.id)}
          {@const m = item.message}
          {@const fromAddr = m.from && typeof m.from === "object" ? String((m.from as { address?: unknown }).address ?? "") : ""}
          <div
            class="msg-row"
            class:on={selectedMessageId === m.id}
            role="listitem"
          >
            <button
              class="row-main"
              onclick={() => void selectMessage(m.id)}
              aria-label={m.subject}
              data-mail-row={m.id}
            >
              <span class="row-brand-wrap">
                <BrandLogo domain={senderDomainOf(fromAddr)} name={resolvePlatformByDomainOrName(senderDomainOf(fromAddr))?.display_name ?? senderDomainOf(fromAddr)} size="xs" />
                <span class="row-text-col">
                  <span class="row-subj">{m.subject || "(no subject)"}</span>
                  <span class="row-meta f-mono">{maskedAddr(fromAddr)} · {fmtTime(m.received_at)} · {eventLabel(m.event_class)}</span>
                </span>
              </span>
            </button>
            {#if item.otp_active && m.verification_code_ref}
              {@const rowOtpCopied = isLeaseActive(`mail:row:${m.id}`)}
              <span class="otp-inline">
                <span class="f-mono otp-mask">••••••</span>
                <button
                  class="cp gold cp-ico cp-lease"
                  class:is-copied={rowOtpCopied}
                  onclick={() => void copyRowOtp(item)}
                  title={appState.lang === "zh" ? "隐私复制验证码（30s 自动清空）" : "Copy OTP"}
                  aria-label={appState.lang === "zh" ? "隐私复制验证码" : "Copy OTP"}
                >
                  {#if rowOtpCopied}
                    <span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>
                    {#key clipboardLease.seq}<span class="ov-copy-bar" aria-hidden="true"></span>{/key}
                  {:else}
                    <VaultIcon name="copy" size={12} />
                  {/if}
                </button>
                <button
                  class="cp btn-ico-txt"
                  onclick={() => continueInRegisterFor(item)}
                  title={appState.lang === "zh" ? "携带邮箱与域名在注册台继续" : "Continue in Register"}
                  aria-label={appState.lang === "zh" ? "在注册台继续" : "Continue in Register"}
                >
                  <VaultIcon name="external_link" size={11} />
                  <span>{appState.lang === "zh" ? "注册台" : "Register"}</span>
                </button>
              </span>
            {/if}
            <span class="row-tools">
              {#if !m.is_read}<span class="tag-g2"></span>{/if}
              <button class="lnk" title={t("mail_delete_msg")} onclick={() => void deleteMessage(m.id)} aria-label={t("mail_delete_msg")}>
                <VaultIcon name="trash" size={12} />
              </button>
            </span>
          </div>
        {/each}
      {/if}
      {#if marketingItems.length > 0}
        <button class="fold-bar" onclick={() => { marketingOpen = !marketingOpen; }} aria-expanded={marketingOpen}>
          <VaultIcon name="chevron_down" size={12} />
          <span>{appState.lang === "zh" ? "营销" : "Promo"} · <span class="mono">{marketingItems.length}</span></span>
          <span class="fold-state">{marketingOpen ? (appState.lang === "zh" ? "收起" : "Hide") : (appState.lang === "zh" ? "展开" : "Show")}</span>
        </button>
      {/if}
    </div>
  </section>
  <section class="mh-right" aria-label={t("mail_rules_title")}>
    <div class="reader">
      {#if !selectedItem}
        <div class="mh-empty pad">{appState.lang === "zh" ? "选择左侧邮件" : "Select a message"}</div>
      {:else}
        {#if selectedChannelView && selectedChannelView.channel.reauth_required}
          <div class="reauth-strip" role="alert">
            <span class="warn-t">{appState.lang === "zh" ? "需重新授权" : "Re-auth"}</span>
            <span class="reauth-btns">
              <button class="cp gold" disabled={syncBusyId === selectedChannelView.channel.id} onclick={() => void refreshChannelToken(selectedChannelView.channel.id)}>
                {appState.lang === "zh" ? "刷新令牌" : "Refresh"}
              </button>
              <button class="cp" onclick={() => openReauthDrawer(selectedChannelView)}>
                {appState.lang === "zh" ? "重授权" : "Re-auth"}
              </button>
            </span>
          </div>
        {/if}
        <div class="sec-bar" role="note" title={appState.lang === "zh" ? "追踪像素与远程资源默认硬拦截" : "Tracking pixels & remote resources blocked by default"}>
          <span class="sec-chip">
            <VaultIcon name="shield" size={13} />
            <span>{appState.lang === "zh" ? "拦" : "Blk"} <b class="mono">{blockedCount}</b> {appState.lang === "zh" ? "追踪" : "trk"}</span>
          </span>
          {#if selectedBoundProxyId}
            <span class="sec-sep">·</span>
            <span class="sec-chip f-mono" title={appState.lang === "zh" ? "绑定受信出口代理" : "Bound trusted proxy"}>
              <VaultIcon name="proxy_node" size={12} />
              <span>{proxyDisplayName(selectedBoundProxyId)}</span>
            </span>
          {/if}
          {#if hasRemoteImages && selectedBoundProxyId && selectedProxyEgress === true}
            <span style="flex:1;"></span>
            <AnchoredPopover
              open={remoteConfirmOpen}
              onClose={() => { remoteConfirmOpen = false; }}
              placement="bottom-end"
              width="248px"
              ariaLabel={appState.lang === "zh" ? "确认加载远图" : "Confirm remote images"}
            >
              {#snippet trigger()}
                <button
                  class="cp gold btn-ico-txt"
                  disabled={remoteLoading}
                  onclick={() => { remoteConfirmOpen = !remoteConfirmOpen; }}
                  title={appState.lang === "zh" ? "经受信代理单次加载外部图片" : "Load external images via proxy"}
                >
                  <VaultIcon name="image" size={12} />
                  <span>{remoteLoading ? (appState.lang === "zh" ? "加载中" : "Loading") : (appState.lang === "zh" ? "加载远图" : "Images")}</span>
                </button>
              {/snippet}
              {#snippet content()}
                <div class="sec-confirm-pop">
                  <div class="scp-desc">{appState.lang === "zh" ? `经 ${proxyDisplayName(selectedBoundProxyId)} 代理拉取，不直连本机` : `Via ${proxyDisplayName(selectedBoundProxyId)} proxy only`}</div>
                  <div class="scp-acts">
                    <button class="cp" onclick={() => { remoteConfirmOpen = false; }}>{appState.lang === "zh" ? "取消" : "Cancel"}</button>
                    <button class="cp gold" disabled={remoteLoading} onclick={() => { remoteConfirmOpen = false; void loadRemoteImages(); }}>
                      {appState.lang === "zh" ? "确认加载" : "Load"}
                    </button>
                  </div>
                </div>
              {/snippet}
            </AnchoredPopover>
          {/if}
        </div>
        {#if signals?.detected_domain}
          <div class="unmanaged-bar" role="status">
            <span class="sig-lbl">{appState.lang === "zh" ? "未纳管" : "Unmanaged"} · <span class="f-mono">{signals.detected_domain}</span></span>
            <span class="unmanaged-acts">
              <button class="cp gold" onclick={() => continueInRegisterFor(selectedItem)}>{appState.lang === "zh" ? "转注册" : "Register"}</button>
              <button
                class="cp"
                onclick={() => {
                  if (!hasTauriRuntime()) return;
                  void discoverUnmanagedAccounts({ create_proposals: true });
                }}
              >{t("mail_to_staging")}</button>
            </span>
          </div>
        {/if}
        <div class="reader-brand-head">
          <BrandLogo
            domain={senderDomainOf(selectedFromAddr)}
            name={resolvePlatformByDomainOrName(senderDomainOf(selectedFromAddr))?.display_name ?? senderDomainOf(selectedFromAddr)}
            size="sm"
          />
          <div class="rbh-text">
            <div class="rbh-subj">{selectedItem.message.subject || "(no subject)"}</div>
            <div class="rbh-from f-mono">{maskedAddr(selectedFromAddr)}</div>
          </div>
        </div>
        <MailAssetBridge
          mailId={selectedItem.message.id}
          senderAddress={selectedFromAddr}
          recipientEmail={selectedMailboxAddr}
          subject={selectedItem.message.subject || ""}
        />
        {#if blockedCount > 0}
        <div class="rules-card" data-mail-rules-card="true">
          <button class="rules-head" onclick={() => { rulesOpen = !rulesOpen; }} aria-expanded={rulesOpen}>
            <span>{t("mail_rules_title")} · <span class="mono">{blockedCount}</span></span>
            <span class="fold-state">{rulesOpen ? (appState.lang === "zh" ? "收起" : "Hide") : (appState.lang === "zh" ? "展开" : "Show")}</span>
          </button>
          {#if rulesOpen}
          {#if signals?.otp_present && signals?.otp_blob_id}
            {@const ttl = ttlOf(signals?.otp_expires_at)}
            {@const sigOtpCopied = isLeaseActive(`mail:sig:${selectedItem.message.id}`)}
            <div class="otp-line">
              <span class="f-mono otp-mask">••••••</span>
              {#if signals?.otp_masked_hint}<span class="hint">{signals?.otp_masked_hint}</span>{/if}
              <span class="mono ttl">{ttl}s</span>
              <button class="cp gold cp-ico cp-lease" class:is-copied={sigOtpCopied} onclick={() => void copySignalOtp()} title={appState.lang === "zh" ? "隐私复制验证码" : "Copy OTP"} aria-label={appState.lang === "zh" ? "隐私复制验证码" : "Copy OTP"}>
                {#if sigOtpCopied}
                  <span class="f-mono lease-tick">✓ {clipboardLease.remainingSec}s</span>
                  {#key clipboardLease.seq}<span class="ov-copy-bar" aria-hidden="true"></span>{/key}
                {:else}
                  <VaultIcon name="copy" size={12} />
                {/if}
              </button>
              <button class="cp btn-ico-txt" onclick={() => continueInRegisterFor(selectedItem)} title={appState.lang === "zh" ? "在注册台继续" : "Continue in Register"}>
                <VaultIcon name="external_link" size={11} />
                <span>{appState.lang === "zh" ? "注册台" : "Register"}</span>
              </button>
            </div>
          {:else if selectedItem.otp_active && selectedItem.message.verification_code_ref}
            <div class="otp-line">
              <span class="f-mono otp-mask">••••••</span>
              {#if selectedItem.otp_masked_hint}<span class="hint">{selectedItem.otp_masked_hint}</span>{/if}
              <button class="cp gold cp-ico" onclick={() => void copyRowOtp(selectedItem)} title={appState.lang === "zh" ? "隐私复制验证码" : "Copy OTP"} aria-label={appState.lang === "zh" ? "隐私复制验证码" : "Copy OTP"}>
                <VaultIcon name="copy" size={12} />
              </button>
              <button class="cp btn-ico-txt" onclick={() => continueInRegisterFor(selectedItem)}>
                <VaultIcon name="external_link" size={11} />
                <span>{appState.lang === "zh" ? "注册台" : "Register"}</span>
              </button>
            </div>
          {/if}
          {#if signals?.confirm_links_redacted?.length}
            <div class="sig-sec">
              <div class="sig-lbl">{t("mail_confirm_links")}</div>
              {#each signals.confirm_links_redacted as link (link)}
                <div class="link-row">
                  <span class="f-mono link-t">{link}</span>
                  <button class="cp cp-ico" onclick={() => void copyText(link, "link")} title={appState.lang === "zh" ? "仅复制比对，不直接打开" : "Copy link to compare"} aria-label={appState.lang === "zh" ? "复制链接" : "Copy link"}>
                    <VaultIcon name="copy" size={12} />
                  </button>
                </div>
              {/each}
            </div>
          {/if}
          {#if signals?.ticket_numbers?.length}
            <div class="sig-sec">
              <div class="sig-lbl">{t("mail_ticket_found")}</div>
              {#each signals.ticket_numbers as tk (tk)}
                <div class="link-row">
                  <span class="f-mono">{tk}</span>
                  <button class="cp" onclick={() => void appealFromMail(tk)}>{appState.lang === "zh" ? "入申诉" : "Appeal"}</button>
                </div>
              {/each}
            </div>
          {/if}
          {/if}
        </div>
        {/if}
        <div class="sandbox-wrap">
          {#if hasRemoteImages && (!selectedBoundProxyId || selectedProxyEgress !== true)}
            <div class="remote-bar" role="note">
              {#if selectedBoundProxyId}
                <span class="warn-t">{appState.lang === "zh" ? "代理未设受信出口" : "Proxy egress off"}</span>
                <button class="cp" onclick={() => goConfigureProxy(selectedBoundProxyId ?? "")}>{appState.lang === "zh" ? "配置代理" : "Config"}</button>
              {:else if trustedProxyOptions.length === 0}
                <span class="warn-t">{appState.lang === "zh" ? "无受信出口代理" : "No trusted proxy"}</span>
                <button class="cp" onclick={() => goConfigureProxy(remoteProxyPick || proxyEntities[0]?.id || "")}>{appState.lang === "zh" ? "配置代理" : "Config"}</button>
              {:else}
                <select class="f-in" bind:value={remoteProxyPick} aria-label="proxy">
                  <option value="">—</option>
                  {#each trustedProxyOptions as p (p.id)}
                    <option value={p.id}>{p.display_name}</option>
                  {/each}
                </select>
                <button class="cp gold btn-ico-txt" disabled={remoteLoading || !remoteProxyPick} onclick={() => void loadRemoteImages()}>
                  <VaultIcon name="image" size={12} />
                  <span>{appState.lang === "zh" ? "加载远图" : "Images"}</span>
                </button>
              {/if}
            </div>
          {/if}
          {#if remoteError}
            <div class="remote-bar warn-t" role="alert">
              <span>{remoteError}</span>
              {#if selectedBoundProxyId || remoteProxyPick}
                <button class="cp" onclick={() => goConfigureProxy(selectedBoundProxyId ?? remoteProxyPick)}>{appState.lang === "zh" ? "配置代理" : "Config"}</button>
              {/if}
            </div>
          {/if}
          {#key remoteImageGen}
            {#if body}
              {#if remoteImages}
                <iframe
                  title="mail-body"
                  sandbox=""
                  srcdoc={buildSafeSrcdocWithImages(body.sanitized_html, appState.theme, remoteImageMap)}
                ></iframe>
              {:else}
                <iframe
                  title="mail-body"
                  sandbox=""
                  srcdoc={buildSafeSrcdoc(body.sanitized_html, appState.theme)}
                ></iframe>
              {/if}
              <div class="raw-foot">
                <div class="raw-foot-row">
                  <AnchoredPopover
                    open={rawPreviewOpen}
                    onClose={() => { rawPreviewOpen = false; }}
                    placement="top-start"
                    width="244px"
                    ariaLabel={appState.lang === "zh" ? "查看邮件源码" : "View raw mail"}
                  >
                    {#snippet trigger()}
                      <button
                        type="button"
                        class="cp btn-ico-txt"
                        onclick={() => {
                          if (rawPreviewUnlocked) rawPreviewUnlocked = false;
                          else rawPreviewOpen = !rawPreviewOpen;
                        }}
                        title={appState.lang === "zh" ? "查看脱敏纯文本源码" : "View sanitized raw text"}
                      >
                        <VaultIcon name="code" size={12} />
                        <span>{rawPreviewUnlocked ? (appState.lang === "zh" ? "收起" : "Hide") : (appState.lang === "zh" ? "源码" : "Raw")}</span>
                      </button>
                    {/snippet}
                    {#snippet content()}
                      <div class="sec-confirm-pop">
                        <div class="scp-desc">{appState.lang === "zh" ? "仅本地只读纯文本，不执行脚本" : "Local read-only text; no scripts"}</div>
                        <div class="scp-acts">
                          <button class="cp" onclick={() => { rawPreviewOpen = false; }}>{appState.lang === "zh" ? "取消" : "Cancel"}</button>
                          <button class="cp gold" onclick={() => { rawPreviewOpen = false; rawPreviewUnlocked = true; }}>{appState.lang === "zh" ? "确认展开" : "Expand"}</button>
                        </div>
                      </div>
                    {/snippet}
                  </AnchoredPopover>
                  <span class="sandbox-tag" title={appState.lang === "zh" ? "零脚本隔离沙箱" : "Zero-script sandbox"}>
                    <VaultIcon name="shield" size={11} />
                    <span>{appState.lang === "zh" ? "沙箱只读" : "Sandbox"}</span>
                  </span>
                </div>
                {#if rawPreviewUnlocked}
                  <div class="plain-prev f-mono">{body.plain_preview?.slice(0, 360) ?? ""}</div>
                {/if}
              </div>
            {:else}
              <div class="mh-empty pad">{appState.lang === "zh" ? "加载中…" : "Loading…"}</div>
            {/if}
          {/key}
        </div>
      {/if}
    </div>
    <div class="lookup">
      <div class="lookup-head">
        <span>{t("mail_asset_lookup")}{#if selectedItem} · <span class="mono" data-mail-bound-count><StaticNumericTransition value={boundAccounts.length} /></span>{/if}</span>
      </div>
      <div class="lookup-list">
        {#if !selectedItem}
          <div class="mh-empty">{appState.lang === "zh" ? "未选邮件" : "No selection"}</div>
        {:else if boundAccounts.length === 0}
          <div class="mh-empty">{appState.lang === "zh" ? "无关联资产" : "No linked assets"}</div>
        {:else}
          {#each boundAccounts as acc (acc.entity_id)}
            <div class="acc-row">
              <span class="acc-name">{acc.display_name}</span>
              <span class="tag">{entityStatusLabel(acc.status)}</span>
              <span style="flex:1;"></span>
              <button class="cp cp-ico" onclick={() => jumpVault(acc.entity_id)} title={appState.lang === "zh" ? "直达资产库" : "Open in Vault"} aria-label={appState.lang === "zh" ? `直达 ${acc.display_name}` : `Open ${acc.display_name}`}>
                <VaultIcon name="external_link" size={12} />
              </button>
            </div>
          {/each}
        {/if}
      </div>
    </div>
  </section>
  {#if drawerOpen}
    <div class="drawer-bg" role="presentation" onclick={() => { if (!drawerBusy && !oauthBusy) closeDrawerReset(); }}>
      <div
        class="drawer"
        role="dialog"
        aria-label={t("mail_add_title")}
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => { if (e.key === "Escape" && !drawerBusy && !oauthBusy) closeDrawerReset(); }}
        tabindex={-1}
      >
        <div class="drawer-head">
          <strong>{t("mail_add_title")}</strong>
          <button class="lnk" onclick={() => { if (!drawerBusy && !oauthBusy) closeDrawerReset(); }} aria-label="close">Esc</button>
        </div>
        <div class="drawer-body">
          <div class="f-lbl">{appState.lang === "zh" ? "邮箱档案" : "Mailbox"}</div>
          <select class="f-in" bind:value={drawerMailbox} aria-label="mailbox">
            <option value="">—</option>
            {#each emailEntities as em (em.id)}
              <option value={em.id}>{em.display_name}</option>
            {/each}
            {#each channels as c (c.channel.id)}
              <option value={c.channel.mailbox_entity_id}>{c.mailbox_address}</option>
            {/each}
          </select>
          <div class="f-lbl">{appState.lang === "zh" ? "通道协议" : "Protocol"}</div>
          <div class="proto-grid-3x2">
            <button class="proto-card" class:on={drawerProto === "imap_readonly"} onclick={() => { drawerProto = "imap_readonly"; }}>
              <VaultIcon name="mail_imap" size={16} />
              <strong>{appState.lang === "zh" ? "只读 IMAP" : "IMAP"}</strong>
            </button>
            <button class="proto-card" class:on={drawerProto === "proton_bridge"} onclick={() => { drawerProto = "proton_bridge"; }}>
              <VaultIcon name="mail_bridge" size={16} />
              <strong>Proton Bridge</strong>
            </button>
            <button class="proto-card" class:on={drawerProto === "eml_import"} onclick={() => { drawerProto = "eml_import"; }}>
              <VaultIcon name="mail_eml" size={16} />
              <strong>{appState.lang === "zh" ? "导入 .eml" : "Import .eml"}</strong>
            </button>
            <button class="proto-card" class:on={drawerProto === "gmail_oauth2"} onclick={() => { drawerProto = "gmail_oauth2"; }}>
              <VaultIcon name="mail_oauth" size={16} />
              <strong>Gmail</strong>
            </button>
            <button class="proto-card" class:on={drawerProto === "outlook_oauth2"} onclick={() => { drawerProto = "outlook_oauth2"; }}>
              <VaultIcon name="mail_oauth" size={16} />
              <strong>Outlook</strong>
            </button>
            <button class="proto-card" class:on={drawerProto === "cloudflare_worker"} onclick={() => { drawerProto = "cloudflare_worker"; }}>
              <VaultIcon name="mail_worker" size={16} />
              <strong>Cloudflare</strong>
            </button>
          </div>
          {#if drawerProto === "gmail_oauth2" || drawerProto === "outlook_oauth2"}
            {@const drawerProxyEgress = egressBlockedForProxy(drawerProxy.trim() || undefined)}
            <div class="f-lbl">{t("mail_proxy")} · {drawerProxy.trim() ? (appState.lang === "zh" ? "受信出口" : "Trusted egress") : (appState.lang === "zh" ? "未设受信出口" : "No trusted egress")}</div>
            <select class="f-in" bind:value={drawerProxy} aria-label="proxy">
              <option value="">— {t("mail_proxy_missing")} —</option>
              {#each proxyEntities as p (p.id)}
                <option value={p.id}>{p.display_name}</option>
              {/each}
            </select>
            {#if !drawerProxy.trim()}
              <div class="warn-t">{t("mail_proxy_required")}</div>
            {/if}
            <div class="f-row">
              <div><div class="f-lbl">{appState.lang === "zh" ? "目录" : "Folder"}</div><input class="f-in" bind:value={drawerFolder} placeholder="INBOX" /></div>
              <div><div class="f-lbl">{appState.lang === "zh" ? "缓存窗口" : "Cache"}</div>
                <select class="f-in" bind:value={drawerCacheDays}>
                  <option value={30}>{appState.lang === "zh" ? "30 天" : "30d"}</option>
                  <option value={90}>{appState.lang === "zh" ? "90 天" : "90d"}</option>
                  <option value={0}>{appState.lang === "zh" ? "仅元数据" : "Meta"}</option>
                </select>
              </div>
            </div>
            <details class="oauth-adv">
              <summary class="oauth-adv-sum">{appState.lang === "zh" ? "高级配置（开发者 OAuth 参数）" : "Advanced (OAuth developer parameters)"}</summary>
              <div class="f-lbl">Client ID</div>
              <input class="f-in" bind:value={drawerClientId} autocomplete="off" placeholder="client-id" />
              <div class="f-lbl">{appState.lang === "zh" ? "Client Secret（可选，仅本次使用）" : "Client secret (optional, single use)"}</div>
              <input class="f-in" type="password" bind:value={drawerClientSecret} autocomplete="new-password" placeholder="—" />
              <div class="f-lbl">Redirect URI（{appState.lang === "zh" ? "可选" : "optional"}）</div>
              <input class="f-in" bind:value={drawerRedirectUri} autocomplete="off" placeholder="http://localhost/callback" />
              <div class="st-row">
                <span class="st-label">{appState.lang === "zh" ? "启用本机回调监听" : "Enable local callback listener"}</span>
                <button class="st-toggle" class:on={drawerUseLoopback} onclick={() => { drawerUseLoopback = !drawerUseLoopback; }} aria-pressed={drawerUseLoopback}>
                  {drawerUseLoopback ? "ON" : "OFF"}
                </button>
              </div>
            </details>
            {#if drawerEditChannelId}
              {@const editView = channels.find((c) => c.channel.id === drawerEditChannelId)}
              {#if editView && editView.channel.reauth_required}
                <div class="reauth-strip" role="note">
                  <span class="warn-t">{appState.lang === "zh" ? "需要重新授权" : "Re-auth required"}</span>
                  <span class="reauth-btns">
                    <button class="cp gold" disabled={syncBusyId === editView.channel.id} onclick={() => void refreshChannelToken(editView.channel.id)}>
                      {appState.lang === "zh" ? "立即刷新令牌" : "Refresh token"}
                    </button>
                  </span>
                </div>
              {/if}
            {/if}
            <div class="drawer-actions">
              <button class="btn btn-xs btn-gold" disabled={oauthBusy || !drawerMailbox || !drawerProxy.trim() || !drawerClientId.trim()} onclick={() => void startOAuth()}>
                {appState.lang === "zh" ? "生成并复制授权 URL" : "Generate and copy authorize URL"}
              </button>
            </div>
            {#if oauthAuthorizeUrl}
              <div class="f-lbl">{appState.lang === "zh" ? "授权 URL（只读预览）" : "Authorize URL (read-only)"}</div>
              <div class="auth-preview f-mono">{oauthAuthorizeUrl}</div>
              <div class="st-hint f-mono">{appState.lang === "zh" ? "在与代理一致的隔离浏览器中打开，登录后复制完整回调 URL" : "Open in an isolated browser matching the proxy, then paste the full callback URL"}{oauthLoopbackListening ? (appState.lang === "zh" ? " · 本地监听中，收到后自动填充" : " · loopback listening") : ""}</div>
              <div class="f-lbl">{appState.lang === "zh" ? "回调 URL" : "Callback URL"}</div>
              <input class="f-in" bind:value={oauthCallbackUrl} autocomplete="off" placeholder="https://..." />
            {:else}
              <div class="f-lbl">{appState.lang === "zh" ? "回调 URL" : "Callback URL"}</div>
              <input class="f-in" bind:value={oauthCallbackUrl} autocomplete="off" placeholder="https://..." />
            {/if}
            {#if oauthError}
              <div class="warn-t" role="alert">{oauthError}</div>
            {/if}
            {#if oauthNotice}
              <div class="st-hint f-mono">{oauthNotice}</div>
            {/if}
            <div class="drawer-actions">
              <button class="btn btn-xs btn-gold" disabled={oauthBusy || !oauthState || !oauthCallbackUrl.trim()} onclick={() => void completeOAuth()}>
                {oauthBusy ? t("mail_syncing") : (appState.lang === "zh" ? "完成 OAuth 授权" : "Complete OAuth")}
              </button>
            </div>
          {:else if drawerProto === "cloudflare_worker"}
            {@const cfEgress = egressBlockedForProxy(drawerProxy.trim() || undefined)}
            <div class="f-lbl">{t("mail_proxy")} · {drawerProxy.trim() ? (appState.lang === "zh" ? "受信出口" : "Trusted egress") : (appState.lang === "zh" ? "未设受信出口" : "No trusted egress")}</div>
            <select class="f-in" bind:value={drawerProxy} aria-label="proxy">
              <option value="">— {t("mail_proxy_missing")} —</option>
              {#each proxyEntities as p (p.id)}
                <option value={p.id}>{p.display_name}</option>
              {/each}
            </select>
            {#if !drawerProxy.trim()}
              <div class="warn-t">{t("mail_proxy_required")}</div>
            {:else if cfEgress !== true}
              {@const cfProxyId = drawerProxy.trim()}
              <div class="warn-t" role="alert">
                <span>{appState.lang === "zh" ? "所选代理未启用受信出口拦截私网，保存将被拒绝，请先到设置检查并开启" : "Selected proxy egress not enforced; save will be rejected"}</span>
                <button class="cp" onclick={() => goConfigureProxy(cfProxyId)}>{appState.lang === "zh" ? "配置此代理" : "Configure proxy"}</button>
                {#if navigationStore.returnStack.length > 0}
                  <button class="cp gold" onclick={() => { if (returnToOrigin()) void reloadChannels(); }}>{appState.lang === "zh" ? "返回邮件重试" : "Back & retry"}</button>
                {/if}
              </div>
            {/if}
            <div class="f-lbl">Worker Endpoint URL</div>
            <input class="f-in" bind:value={drawerWorkerUrl} autocomplete="off" placeholder="https://..." />
            <div class="f-lbl">Bearer Token（{appState.lang === "zh" ? "仅在更新时填写新 Token" : "new token only on update"}）</div>
            <input class="f-in" type="password" bind:value={drawerWorkerToken} autocomplete="new-password" placeholder="—" />
            <div class="f-row">
              <div><div class="f-lbl">{appState.lang === "zh" ? "目录" : "Folder"}</div><input class="f-in" bind:value={drawerFolder} placeholder="INBOX" /></div>
              <div><div class="f-lbl">{appState.lang === "zh" ? "缓存窗口" : "Cache"}</div>
                <select class="f-in" bind:value={drawerCacheDays}>
                  <option value={30}>{appState.lang === "zh" ? "30 天" : "30d"}</option>
                  <option value={90}>{appState.lang === "zh" ? "90 天" : "90d"}</option>
                  <option value={0}>{appState.lang === "zh" ? "仅元数据" : "Meta"}</option>
                </select>
              </div>
            </div>
          {:else if drawerProto !== "eml_import"}
            <div class="f-row">
              <div><div class="f-lbl">{t("mail_host")}</div><input class="f-in" bind:value={drawerHost} placeholder="imap.example.com" /></div>
              <div><div class="f-lbl">{t("mail_port")}</div><input class="f-in" bind:value={drawerPort} placeholder="993" inputmode="numeric" /></div>
            </div>
            <div class="f-lbl">{t("mail_user")}</div>
            <input class="f-in" bind:value={drawerUser} autocomplete="off" />
            <div class="f-lbl">{appState.lang === "zh" ? "应用专用密码（本地加密保存）" : "App password (encrypted locally)"}</div>
            <input class="f-in" type="password" bind:value={drawerSecret} autocomplete="new-password" />
            <div class="f-lbl">{t("mail_proxy")}</div>
            <select class="f-in" bind:value={drawerProxy}>
              <option value="">— {t("mail_proxy_missing")} —</option>
              {#each proxyEntities as p (p.id)}
                <option value={p.id}>{p.display_name}</option>
              {/each}
            </select>
            {#if drawerProto === "imap_readonly" && !drawerProxy.trim()}
              <div class="warn-t">{t("mail_proxy_required")}</div>
            {/if}
          {:else}
            <div class="f-lbl">{t("mail_eml_hint")}</div>
            <input
              class="f-in"
              type="file"
              accept=".eml,message/rfc822"
              multiple
              bind:this={emlInput}
              onchange={() => void importEmlFiles(emlInput?.files ?? null)}
            />
          {/if}
          <div class="drawer-actions">
            {#if drawerProto !== "gmail_oauth2" && drawerProto !== "outlook_oauth2"}
              <button class="btn btn-xs btn-gold" disabled={drawerBusy} onclick={() => void saveChannel()}>
                {drawerBusy ? t("mail_syncing") : t("mail_save_channel")}
              </button>
            {/if}
            {#if channels.length > 0 && drawerMailbox}
              {#each channels.filter((c) => c.channel.mailbox_entity_id === drawerMailbox) as c (c.channel.id)}
                <button class="btn btn-xs" disabled={syncBusyId === c.channel.id} onclick={() => void syncChannel(c.channel.id)}>
                  {syncBusyId === c.channel.id ? t("mail_syncing") : t("mail_sync_now")}
                </button>
                <button class="btn btn-xs" onclick={() => void removeChannel(c.channel.id)}>{t("mail_delete")}</button>
              {/each}
            {/if}
          </div>
        </div>
      </div>
    </div>
  {/if}
</div>

<style>
  .mail-hub {
    display: grid; grid-template-columns: 212px minmax(340px, 1fr) minmax(420px, 1.15fr);
    height: 100%; min-height: 0; overflow: hidden;
    background: var(--bg-0); color: var(--t-1);
  }
  .mh-left { display: flex; flex-direction: column; min-height: 0; min-width: 0; overflow: hidden; border-right: 1px solid var(--l-1); background: var(--bg-0); }
  .mh-mid { display: flex; flex-direction: column; min-height: 0; min-width: 0; overflow: hidden; border-right: 1px solid var(--l-1); background: var(--bg-0); }
  .mh-right { display: flex; flex-direction: column; min-height: 0; min-width: 0; overflow: hidden; background: var(--bg-1); }
  .mh-head {
    height: 40px; flex-shrink: 0; padding: 0 14px; border-bottom: 1px solid var(--l-1);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
  }
  .mh-title { font-size: 12.5px; font-weight: 600; color: var(--t-1); font-family: var(--font-serif); }
  .mh-count { font-size: 12px; color: var(--t-3); font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .mh-scroll { flex: 1; overflow-y: auto; padding: 8px 10px; min-height: 0; }
  .mb-sec { font-size: 11px; font-weight: 600; color: var(--t-4); letter-spacing: 0.06em; padding: 10px 8px 4px; text-transform: uppercase; }
  .agg {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    width: 100%; min-height: 32px; padding: 5px 9px; margin-bottom: 2px;
    border-radius: 7px; background: transparent; border: none;
    color: var(--t-2); font-size: 12.5px; cursor: pointer;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .agg:hover { background: var(--hov); color: var(--t-1); }
  .agg.on { background: var(--act); color: var(--gold); font-weight: 600; box-shadow: inset 2px 0 0 var(--gold); }
  .agg .mono { font-size: 11.5px; color: var(--t-3); }
  .agg.on .mono { color: var(--gold); }
  .mb-row {
    display: flex; align-items: center; gap: 6px; width: 100%;
    min-height: 30px; padding: 5px 8px; border-radius: 7px; background: transparent;
    border: none; cursor: pointer; color: var(--t-2); font-size: 11.5px; text-align: left;
    transition: background-color 140ms ease, color 140ms ease;
  }
  .mb-row:hover { background: var(--hov); color: var(--t-1); }
  .mb-row.on { background: var(--act); box-shadow: inset 2px 0 0 var(--gold); color: var(--t-1); }
  .mb-row .tag {
    flex-shrink: 0; font-size: 11px; padding: 0; border: none; background: transparent;
    color: var(--t-3); white-space: nowrap; font-variant-numeric: tabular-nums;
  }
  .dot { width: 6px; height: 6px; border-radius: 50%; flex-shrink: 0; }
  .mb-addr { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11.5px; font-family: var(--font-mono); }
  .mb-sub { display: flex; align-items: center; gap: 5px; padding: 0 8px 7px 20px; font-size: 11px; line-height: 1.3; color: var(--t-3); white-space: nowrap; overflow: hidden; }
  .mb-sub-text { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .sub-warn-dot { width: 6px; height: 6px; border-radius: 50%; background: var(--warn); flex-shrink: 0; }
  .warn-t { color: var(--warn); font-size: 11.5px; }
  .cand-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 5px 8px; min-height: 32px; border-bottom: 1px solid var(--l-1); }
  .cand-dom { font-size: 12px; color: var(--t-2); overflow: hidden; text-overflow: ellipsis; }
  .mh-empty { padding: 10px 8px; font-size: 12px; color: var(--t-3); line-height: 1.5; }
  .mh-empty.pad { padding: 22px 14px; }
  .mh-foot { flex-shrink: 0; padding: 10px 10px; border-top: 1px solid var(--l-1); }
  .mh-foot .btn { width: 100%; height: 28px; border-radius: 7px; }
  .sub-bar {
    height: 40px; flex-shrink: 0; display: flex; align-items: center; gap: 8px;
    padding: 0 12px; border-bottom: 1px solid var(--l-1); background: var(--bg-0);
  }
  .mail-search {
    flex: 1; height: 26px; min-width: 120px;
    background: var(--bg-in); border: 1px solid transparent; color: var(--t-1);
    border-radius: 7px; padding: 2px 10px; font-size: 12px; outline: none;
    transition: border-color 140ms ease;
  }
  .mail-search:focus { border-color: var(--gold); }
  .sub-bar .btn {
    height: 26px; padding: 0 9px; border-radius: 7px;
    border: 1px solid transparent; background: transparent; color: var(--t-2);
  }
  .sub-bar .btn:hover { background: var(--hov); color: var(--t-1); }
  .msg-list { flex: 1; overflow-y: auto; min-height: 0; padding: 6px 8px 14px; }
  .msg-row {
    display: flex; align-items: center; gap: 8px; min-height: 44px;
    padding: 6px 10px; border-radius: 8px; margin-bottom: 2px;
    border-bottom: 1px solid var(--l-1);
    transition: background-color 140ms ease;
  }
  .msg-row.on { background: var(--act); border-bottom-color: transparent; box-shadow: inset 2px 0 0 var(--gold); }
  .msg-row:hover { background: var(--hov); }
  .msg-row.on:hover { background: var(--act); }
  .row-main { flex: 1; min-width: 0; background: none; border: none; text-align: left; cursor: pointer; padding: 0; }
  .row-brand-wrap { display: flex; align-items: center; gap: 9px; min-width: 0; }
  .row-text-col { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
  .row-subj { display: block; font-size: 12.5px; font-weight: 500; color: var(--t-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .row-meta { display: block; font-size: 11px; font-family: var(--font-mono); color: var(--t-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .otp-inline { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .otp-mask { letter-spacing: 0.14em; font-size: 12.5px; font-family: var(--font-mono); color: var(--t-1); }
  .otp-inline .cp { height: 24px; border-radius: 6px; }
  .row-tools { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }
  .tag-g2 { width: 6px; height: 6px; border-radius: 50%; background: var(--gold); flex-shrink: 0; }
  .fold-bar {
    display: flex; align-items: center; gap: 8px; width: 100%;
    min-height: 32px; padding: 5px 10px; margin-top: 6px; border-radius: 7px;
    background: transparent; border: none; border-top: 1px solid var(--l-1);
    color: var(--t-3); font-size: 12px; cursor: pointer;
  }
  .fold-bar:hover { color: var(--gold); background: var(--hov); }
  .fold-state { margin-left: auto; font-size: 11.5px; color: var(--t-4); }
  .reader { flex: 1; min-height: 0; overflow-y: auto; padding: 14px 18px; border-bottom: 1px solid var(--l-1); }
  .reader-brand-head { display: flex; align-items: center; gap: 10px; margin-bottom: 10px; }
  .rbh-text { display: flex; flex-direction: column; gap: 2px; min-width: 0; flex: 1; }
  .rbh-subj { font-size: 14px; font-weight: 600; color: var(--t-1); line-height: 1.35; }
  .rbh-from { font-size: 11px; color: var(--t-3); }
  .rules-card { border-bottom: 1px solid var(--l-1); background: transparent; padding: 8px 0; margin-bottom: 10px; }
  .rules-head {
    display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%;
    background: transparent; border: none; cursor: pointer; padding: 0;
    font-size: 12px; font-weight: 600; color: var(--t-2); margin-bottom: 4px; line-height: 1.45;
  }
  .otp-line { display: flex; align-items: center; gap: 8px; min-height: 32px; padding: 4px 0; flex-wrap: wrap; }
  .otp-line .hint { font-size: 12px; color: var(--t-3); }
  .otp-line .ttl { font-size: 12px; color: var(--t-2); font-family: var(--font-mono); }
  .sig-sec { margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--l-1); }
  .sig-lbl { font-size: 12px; color: var(--t-2); margin-bottom: 4px; }
  .link-row { display: flex; align-items: center; gap: 6px; min-height: 32px; padding: 2px 0; }
  .link-t { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 12px; color: var(--t-3); }
  .sandbox-wrap {
    border: none; border-radius: 10px; overflow: hidden; background: var(--bg-0);
    box-shadow: var(--dark-ridge);
  }
  :global([data-theme="light"]) .sandbox-wrap {
    box-shadow: 0 0 0 1px var(--l-1);
  }
  .sandbox-wrap iframe { display: block; width: 100%; height: 320px; border: none; background: var(--bg-0); }
  .plain-prev { padding: 8px 10px; font-size: 12px; color: var(--t-3); border-top: 1px solid var(--l-1); white-space: pre-wrap; word-break: break-word; }
  .lookup { height: 186px; flex-shrink: 0; display: flex; flex-direction: column; min-height: 0; background: var(--bg-1); }
  .lookup-head {
    height: 34px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between;
    padding: 0 16px; font-size: 11.5px; font-weight: 600; color: var(--t-3); border-bottom: 1px solid var(--l-1);
  }
  .lookup-list { flex: 1; overflow-y: auto; padding: 4px 12px; min-height: 0; }
  .acc-row { display: flex; align-items: center; gap: 8px; min-height: 32px; padding: 4px 4px; border-bottom: 1px solid var(--l-1); font-size: 12px; }
  .acc-row .tag { border: none; background: transparent; color: var(--t-3); padding: 0; font-size: 11px; }
  .acc-name { color: var(--t-1); font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 170px; }
  .drawer-bg { position: fixed; top: 44px; left: 0; right: 0; bottom: 28px; z-index: 160; background: rgba(10, 9, 8, 0.52); display: flex; justify-content: flex-end; }
  .drawer {
    width: 380px; max-width: 92vw; height: 100%; background: var(--bg-1);
    border-left: 1px solid var(--l-1); display: flex; flex-direction: column; min-height: 0;
    position: relative; z-index: 161;
  }
  .drawer-head {
    height: 40px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between;
    padding: 0 16px; border-bottom: 1px solid var(--l-1); font-size: 13px; color: var(--t-1);
  }
  .drawer-body { flex: 1; overflow-y: auto; padding: 12px 16px 18px; min-height: 0; }
  .proto-grid-3x2 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 6px; margin-bottom: 8px; }
  .proto-card {
    display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 4px;
    padding: 8px 6px; border-radius: 8px; border: 1px solid transparent; background: var(--bg-in);
    color: var(--t-2); font-size: 11px; cursor: pointer;
  }
  .proto-card.on { border-color: var(--l-g); background: var(--act); color: var(--gold); }
  .f-lbl { font-size: 11.5px; color: var(--t-3); margin: 10px 0 4px; }
  .f-in {
    width: 100%; height: 30px; background: var(--bg-in); border: 1px solid transparent;
    color: var(--t-1); border-radius: 7px; padding: 2px 9px; font-size: 12px; outline: none;
  }
  select.f-in { height: 30px; }
  input[type="file"].f-in { height: auto; padding: 5px; }
  .f-in:focus { border-color: var(--gold); }
  .f-row { display: grid; grid-template-columns: 1fr 90px; gap: 8px; }
  .drawer-actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
  .drawer-actions .btn { height: 28px; border-radius: 7px; }
  .reauth-strip { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 32px; padding: 5px 8px; border-bottom: 1px solid var(--l-1); }
  .reauth-btns { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
  .remote-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-height: 32px; padding: 6px 10px; border-bottom: 1px solid var(--l-1); }
  .remote-bar .f-in { height: 26px; min-width: 140px; }
  .auth-preview { font-size: 12px; color: var(--t-2); word-break: break-all; border-bottom: 1px solid var(--l-1); padding: 4px 0; line-height: 1.45; }
  .st-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 32px; }
  .st-label { font-size: 12px; color: var(--t-2); }
  .st-toggle { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-3); font-size: 11.5px; padding: 2px 9px; min-height: 24px; cursor: pointer; }
  .st-toggle.on { color: var(--gold); background: var(--act); font-weight: 600; }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }
  .btn-ico-txt { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
  .cp-ico { min-width: 26px; padding: 0 6px; justify-content: center; color: var(--t-2); border-radius: 6px; }
  .cp-ico:hover { color: var(--t-1); }
  .sec-bar {
    display: flex; align-items: center; gap: 6px; flex-wrap: nowrap;
    min-height: 28px; padding: 0 0 8px; margin-bottom: 10px;
    border: none; border-bottom: 1px solid var(--l-1); background: transparent;
    font-size: 11.5px; color: var(--t-3); overflow: hidden;
  }
  .sec-chip { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
  .sec-sep { color: var(--t-4); }
  .unmanaged-bar {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    padding: 7px 11px; margin-bottom: 10px;
    border: none; border-radius: 10px; background: var(--act);
  }
  .unmanaged-acts { display: flex; align-items: center; gap: 5px; flex-shrink: 0; }
  .raw-foot-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; }
  .sandbox-tag { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; color: var(--t-3); white-space: nowrap; }
  .sec-confirm-pop { display: flex; flex-direction: column; gap: 7px; }
  .scp-desc { font-size: 11.5px; line-height: 1.45; color: var(--t-3); }
  .scp-acts { display: flex; justify-content: flex-end; gap: 6px; }
  .raw-foot { display: flex; flex-direction: column; gap: 6px; padding: 7px 10px; border-top: 1px solid var(--l-1); }
  .cp-lease { position: relative; overflow: hidden; min-width: 60px; justify-content: center; }
  .cp-lease.is-copied { border-color: var(--ok); color: var(--ok); }
  .lease-tick { color: var(--ok); font-weight: 600; font-variant-numeric: tabular-nums; }
  .ov-copy-bar {
    position: absolute; left: 0; right: 0; bottom: 0; height: 1.5px;
    background: var(--ok); transform-origin: left center; pointer-events: none;
    animation: mail-drain 30s linear forwards;
  }
  @keyframes mail-drain {
    from { transform: scaleX(1); }
    to   { transform: scaleX(0); }
  }
  @media (prefers-reduced-motion: reduce) {
    .ov-copy-bar { animation: none !important; }
  }

  /* UX-2026-FP-CLOSURE #8: 正文沙箱与内部按钮统一 10px / 7px 无重描边柔和面块 */
  .sandbox-wrap {
    border: none;
    border-radius: 10px;
    background: var(--bg-in);
    box-shadow: inset 0 1px 0 var(--specular-lip, rgba(255, 255, 255, 0.05));
  }
  :global([data-theme="light"]) .sandbox-wrap {
    background: var(--bg-0);
    box-shadow: none;
  }
  .sandbox-wrap .remote-bar,
  .sandbox-wrap .raw-foot {
    border: none;
    background: var(--bg-1);
    padding: 8px 12px;
  }
  .sandbox-wrap .remote-bar {
    border-bottom: 1px solid var(--l-1);
  }
  .sandbox-wrap .raw-foot {
    border-top: 1px solid var(--l-1);
  }
  .sandbox-wrap .cp,
  .sandbox-wrap :global(.cp) {
    border: none !important;
    border-radius: 7px !important;
    background: var(--bg-2);
    color: var(--t-1);
    padding: 0 10px;
    min-height: 26px;
  }
  .sandbox-wrap .cp:hover,
  .sandbox-wrap :global(.cp:hover) {
    background: var(--act);
    color: var(--gold);
  }
  .sandbox-wrap .warn-t {
    color: var(--warn);
    font-size: 11.5px;
    font-weight: 500;
  }
  .mail-hub.has-sidecar-warn {
    grid-template-rows: auto minmax(0, 1fr);
  }
  .mh-sidecar-warn {
    grid-column: 1 / -1;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    padding: 7px 14px;
    border-bottom: 1px solid color-mix(in srgb, var(--warn) 45%, transparent);
    background: color-mix(in srgb, var(--warn) 10%, var(--bg-1));
    color: var(--t-1);
    font-size: 12px;
    line-height: 1.45;
  }
  .mh-sidecar-text {
    flex: 1;
    min-width: 0;
  }

</style>
