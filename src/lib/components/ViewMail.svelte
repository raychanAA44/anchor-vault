<script lang="ts">
  import { onDestroy, onMount, untrack } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { appState, showToast } from "../stores/appState.svelte";
  import { getSidecarHealthV6, type SidecarHealthEntryDto } from "../ipc/v6Bridge";
  import VaultIcon from "./VaultIcon.svelte";
  import BrandLogo from "./shared/BrandLogo.svelte";
  import { StaticNumericTransition } from "../shared-ux/shared-ui";
  import { resolvePlatformByDomainOrName } from "../registry/platformRegistry";
  import VernierTabs from "./shared/VernierTabs.svelte";
  import { clipboardLease } from "../stores/clipboardLease.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listEntities,
    listMailChannels,
    searchMailMessages,
    getMailSanitizedBody,
    markMailRead,
    softDeleteMail,
    getUnmanagedMailSummary,
    discoverUnmanagedAccounts,
    getActiveMailOtp,
    listMailboxAccounts,
    setActiveMailOtp,
    mailOAuthRefresh,
    listProxyNodeDetails,
  } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";
  import { navigationStore, openTarget } from "../stores/navigationStore.svelte";
  import type {
    Entity,
    MailChannelView,
    MailEventClass,
    MailMessageListItem,
    MailOtpBannerDto,
  } from "../types";
  import MailMessagePreview from "./mail/MailMessagePreview.svelte";
  import MailChannelDrawer from "./mail/MailChannelDrawer.svelte";

  type BoxKey = "all" | "pending" | "otp24" | string;
  type EventFilter = "all" | MailEventClass;

  let selectedBox = $state<BoxKey>("all");
  let eventFilter = $state<EventFilter>("all");
  let searchText = $state("");
  let selectedMessageId = $state<string | null>(null);
  let marketingOpen = $state(false);
  let proxyDetails = $state<Entity[]>([]);
  let syncBusyId = $state<string | null>(null);
  let nowMs = $state(Date.now());
  let unlistenOtp: UnlistenFn | null = null;
  let previewRef = $state<{ clearRemoteImages: () => void } | null>(null);
  let drawerRef = $state<{
    openAdd: () => void;
    openReauth: (view: MailChannelView) => void;
    persistDraft: () => void;
    setMailbox: (mailboxId: string) => void;
  } | null>(null);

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
  let scanBusy = $state(false);
  let searchSeq = 0;

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const channels: MailChannelView[] = $derived(vaultStore.mailChannels ?? []);
  const messages: MailMessageListItem[] = $derived(vaultStore.mailMessages ?? []);
  const candidates = $derived(vaultStore.unmanagedMailCandidates ?? []);
  const activeOtp: MailOtpBannerDto | null = $derived(vaultStore.activeMailOtp ?? null);
  const signals = $derived(vaultStore.mailSelectedBody?.extracted_signals);
  const emailEntities = $derived((vaultStore.entities ?? []).filter((e) => e.entity_type === "email"));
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

  function senderDomainOf(addr: string): string {
    const raw = (addr || "").trim().toLowerCase();
    const at = raw.lastIndexOf("@");
    if (at < 0) return "";
    const host = raw.slice(at + 1).replace(/>.*$/, "").trim();
    const parts = host.split(".");
    return parts.length >= 2 ? parts.slice(-2).join(".") : host;
  }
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

  function goConfigureProxy(proxyId: string): void {
    drawerRef?.persistDraft();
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
    previewRef?.clearRemoteImages();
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
    try {
      const res = await vaultStore.privateCopy(
        {
          cold_blob_id: ref.cold_blob_id,
          target_entity_id: item.message.mailbox_entity_id,
          target_field: "verification_code",
          action: "totp_copy",
          kind: "otp_copy",
          context: "mail_hub",
        },
        t("copied"),
        { id: `mail:row:${item.message.id}`, durationMs: 30_000, label: "otp" },
      );
      if (res?.copied !== true) {
        showToast(appState.lang === "zh" ? "复制失败" : "Copy failed");
      }
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err?.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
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

  async function deleteMessage(id: string): Promise<void> {
    if (!hasTauriRuntime()) return;
    try {
      await softDeleteMail({ message_id: id, deleted: true });
      if (selectedMessageId === id) selectedMessageId = null;
      await reloadMessages();
    } catch { /* 保持列表 */ }
  }

  let searchTimer: ReturnType<typeof setTimeout> | null = null;
  function onSearchInput(): void {
    if (searchTimer) clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      void reloadMessages();
    }, 300);
  }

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
    };
  });

  $effect(() => {
    const locked = appState.locked;
    if (locked) {
      untrack(() => {
        mailSidecarEntry = null;
      });
    }
  });

  $effect(() => {
    void selectedBox;
    void eventFilter;
    void reloadMessages();
  });

  onDestroy(() => {
    if (searchTimer) clearTimeout(searchTimer);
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
            onclick={() => { selectedBox = ch.mailbox_entity_id; drawerRef?.setMailbox(ch.mailbox_entity_id); }}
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
                <button class="cp" onclick={(e) => { e.stopPropagation(); drawerRef?.openReauth(view); }}>
                  {appState.lang === "zh" ? "重新 OAuth 授权" : "Re-authorize"}
                </button>
              </span>
            </div>
          {/if}
        {/each}
      {/if}
    </div>
    <div class="mh-foot">
      <button class="btn btn-xs btn-gold" onclick={() => { drawerRef?.openAdd(); }}>{t("mail_add_channel")}</button>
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
                    <span class="f-mono lease-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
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
  <MailMessagePreview
    bind:this={previewRef}
    {selectedItem}
    {proxyDetails}
    {syncBusyId}
    {nowMs}
    {refreshChannelToken}
    openReauthDrawer={(view) => drawerRef?.openReauth(view)}
    {continueInRegisterFor}
    {copyRowOtp}
    {goConfigureProxy}
  />
  <MailChannelDrawer
    bind:this={drawerRef}
    bind:syncBusyId
    {selectedItem}
    {proxyDetails}
    {refreshChannelToken}
    {reloadMessages}
    {refreshProxyDetails}
    {goConfigureProxy}
    clearRemoteImages={() => previewRef?.clearRemoteImages()}
  />
</div>

<style>
  .mail-hub {
    display: grid; grid-template-columns: 212px minmax(340px, 1fr) minmax(420px, 1.15fr);
    height: 100%; min-height: 0; overflow: hidden;
    background: var(--bg-0); color: var(--t-1);
  }
  .mh-left { display: flex; flex-direction: column; min-height: 0; min-width: 0; overflow: hidden; border-right: 1px solid var(--l-1); background: var(--bg-0); }
  .mh-mid { display: flex; flex-direction: column; min-height: 0; min-width: 0; overflow: hidden; border-right: 1px solid var(--l-1); background: var(--bg-0); }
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
  .reauth-strip { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 32px; padding: 5px 8px; border-bottom: 1px solid var(--l-1); }
  .reauth-btns { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
  .btn-ico-txt { display: inline-flex; align-items: center; gap: 4px; white-space: nowrap; }
  .cp-ico { min-width: 26px; padding: 0 6px; justify-content: center; color: var(--t-2); border-radius: 6px; }
  .cp-ico:hover { color: var(--t-1); }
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
