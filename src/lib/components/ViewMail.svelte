<!-- Anchor Vault v4.4 · 邮箱中枢三栏（P2A-FE-MAIL）
     左 236px / 中 1fr / 右 386px · 次级栏 40px · 行 32px · 行内控件 24px
     零脚本阅读器 sandbox="" + 零明文 OTP 行内直拷（privateCopy cold_blob）
-->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import { appState, showToast } from "../stores/appState.svelte";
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
    discoverUnmanagedAccounts,
    getActiveMailOtp,
    listMailboxAccounts,
    setActiveMailOtp,
    privateCopy,
  } from "../stores/vaultStore.svelte";
  import { t } from "../i18n";
  import type {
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
  let drawerOpen = $state(false);
  let drawerProto = $state<MailChannelProtocol>("imap_readonly");
  let drawerMailbox = $state("");
  let drawerHost = $state("");
  let drawerPort = $state("");
  let drawerUser = $state("");
  let drawerSecret = $state("");
  let drawerProxy = $state("");
  let drawerFolder = $state("INBOX");
  let drawerBusy = $state(false);
  let scanBusy = $state(false);
  let syncBusyId = $state<string | null>(null);
  let searchSeq = $state(0);
  let nowMs = $state(Date.now());
  let emlInput = $state<HTMLInputElement | null>(null);
  let unlistenOtp: UnlistenFn | null = null;

  const isPreview = $derived(appState.isPreviewMode || !hasTauriRuntime());
  const channels: MailChannelView[] = $derived(vaultStore.mailChannels ?? []);
  const messages: MailMessageListItem[] = $derived(vaultStore.mailMessages ?? []);
  const candidates = $derived(vaultStore.unmanagedMailCandidates ?? []);
  const activeOtp: MailOtpBannerDto | null = $derived(vaultStore.activeMailOtp ?? null);
  const body = $derived(vaultStore.mailSelectedBody);
  const boundAccounts = $derived(vaultStore.mailboxAccounts ?? []);
  const emailEntities = $derived((vaultStore.entities ?? []).filter((e) => e.entity_type === "email"));
  const proxyEntities = $derived((vaultStore.entities ?? []).filter((e) => e.entity_type === "proxy_node"));

  const otp24Count = $derived(messages.filter((m) => m.otp_active).length);
  const marketingItems = $derived(messages.filter((m) => m.message.event_class === "marketing"));
  const visibleItems = $derived(
    marketingOpen ? messages : messages.filter((m) => m.message.event_class !== "marketing"),
  );
  const selectedItem: MailMessageListItem | null = $derived(
    messages.find((m) => m.message.id === selectedMessageId) ?? null,
  );
  const blockedCount = $derived(body?.blocked_resource_count ?? selectedItem?.blocked_resource_count ?? 0);
  const blockedItems = $derived(body?.blocked_items ?? []);
  const signals = $derived(body?.extracted_signals);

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
    const d = new Date(ts);
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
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
      `<style>:root{${vars}}${css}</style>` +
      (sanitizedHtml || "")
    );
  }

  async function reloadChannels(): Promise<void> {
    if (!hasTauriRuntime()) return;
    try {
      await listMailChannels();
    } catch { /* 保持空态 */ }
  }

  async function reloadMessages(): Promise<void> {
    if (!hasTauriRuntime()) return;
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
    selectedMessageId = id;
    if (!hasTauriRuntime()) return;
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
    if (!hasTauriRuntime() || scanBusy) return;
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
    if (drawerProto === "imap_readonly" && !drawerProxy.trim()) {
      showToast(t("mail_proxy_required"));
      return;
    }
    if (!drawerMailbox) {
      showToast(t("mail_add_title"));
      return;
    }
    drawerBusy = true;
    try {
      const req: UpsertMailChannelRequest = {
        mailbox_entity_id: drawerMailbox,
        protocol: drawerProto,
        tls_mode: drawerProto === "proton_bridge" ? "none" : "implicit_tls",
        host: drawerHost.trim() || undefined,
        port: drawerPort.trim() ? Number(drawerPort.trim()) : undefined,
        username: drawerUser.trim() || undefined,
        secret_plaintext: drawerSecret || undefined,
        proxy_node_id: drawerProxy.trim() || undefined,
        folder: drawerFolder.trim() || "INBOX",
        cache_days: 30,
      };
      await upsertMailChannel(req);
      drawerSecret = "";
      drawerOpen = false;
      await reloadChannels();
    } catch (raw) {
      const msg = raw && typeof raw === "object" && "message" in raw ? String((raw as { message: unknown }).message) : "";
      showToast(msg || t("err_retry"));
    } finally {
      drawerBusy = false;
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
    if (!hasTauriRuntime()) return;
    void listEntities({}).catch(() => {});
    void reloadChannels();
    void reloadMessages();
    void getActiveMailOtp().catch(() => {});
    void listen<MailOtpBannerDto>("vault://mail-otp", (event) => {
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
    void selectedBox;
    void eventFilter;
    void reloadMessages();
  });

  onDestroy(() => {
    if (searchTimer) clearTimeout(searchTimer);
  });
</script>

<div class="mail-hub" aria-label={t("nav_ma")}>
  <!-- 左栏 236px -->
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
      <button class="agg" class:on={selectedBox === "pending"} onclick={() => { selectedBox = "pending"; }}>
        <span>{t("mail_pending_leak")}</span><span class="mono">{candidates.length}</span>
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
            <span class="mb-addr f-mono">{maskedAddr(view.mailbox_address)}</span>
            {#if warnProxy}
              <span class="stat-ico" title={t("mail_proxy_missing")} aria-label={t("mail_proxy_missing")}>
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path d="M12 3 22 20H2L12 3Z" stroke={ch.sync_status === "error" ? "var(--err)" : "var(--warn)"} stroke-width="1.25" stroke-linejoin="round" />
                  <path d="M12 9v5" stroke={ch.sync_status === "error" ? "var(--err)" : "var(--warn)"} stroke-width="1.25" stroke-linecap="round" />
                  <circle cx="12" cy="17" r="0.9" fill={ch.sync_status === "error" ? "var(--err)" : "var(--warn)"} />
                </svg>
              </span>
            {/if}
            <span class="tag">{t("mail_bound")} {view.bound_account_count}</span>
          </button>
          <div class="mb-sub">
            <span class="f-mono">{ch.protocol}{view.proxy_name ? ` · ${view.proxy_name}` : ""}</span>
            {#if warnProxy}<span class="warn-t">{t("mail_proxy_missing")}</span>{/if}
          </div>
        {/each}
      {/if}
    </div>
    <div class="mh-foot">
      <button class="btn btn-xs btn-gold" onclick={() => { drawerOpen = true; }}>{t("mail_add_channel")}</button>
    </div>
  </section>

  <!-- 中栏 1fr -->
  <section class="mh-mid" aria-label={t("mail_all")}>
    <div class="sub-bar">
      <div class="pills" role="group" aria-label="event filter">
        <button class="cp" class:gold={eventFilter === "all"} onclick={() => { eventFilter = "all"; }}>{t("mail_filter_all")}</button>
        <button class="cp" class:gold={eventFilter === "verification_code"} onclick={() => { eventFilter = "verification_code"; }}>{t("mail_filter_otp")}</button>
        <button class="cp" class:gold={eventFilter === "account_notice"} onclick={() => { eventFilter = "account_notice"; }}>{t("mail_filter_receipt")}</button>
        <button class="cp" class:gold={eventFilter === "billing_receipt"} onclick={() => { eventFilter = "billing_receipt"; }}>{t("mail_filter_bill")}</button>
        <button class="cp" class:gold={eventFilter === "appeal_update"} onclick={() => { eventFilter = "appeal_update"; }}>{t("mail_filter_ban")}</button>
      </div>
      <input
        class="mail-search"
        type="search"
        placeholder={t("mail_search_ph")}
        bind:value={searchText}
        oninput={onSearchInput}
        aria-label={t("mail_search_ph")}
      />
      <button class="btn btn-xs" disabled={scanBusy} onclick={() => void scanLeaks()}>
        {scanBusy ? t("mail_syncing") : t("mail_scan_leaks")}
      </button>
    </div>

    <div class="msg-list" role="list">
      {#if visibleItems.length === 0}
        <div class="mh-empty pad">{isPreview ? (appState.lang === "zh" ? "预览模式·非持久化" : "Preview · non-persistent") : t("mail_no_body_hint")}</div>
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
            >
              <span class="row-subj">{m.subject || "(no subject)"}</span>
              <span class="row-meta f-mono">{maskedAddr(fromAddr)} · {fmtTime(m.received_at)} · {eventLabel(m.event_class)}</span>
            </button>
            {#if item.otp_active && m.verification_code_ref}
              <span class="otp-inline">
                <span class="f-mono otp-mask">••••••</span>
                <button class="cp gold" onclick={() => void copyRowOtp(item)}>{t("mail_otp_copy")}</button>
              </span>
            {/if}
            <span class="row-tools">
              {#if !m.is_read}<span class="tag-g2"></span>{/if}
              <button class="lnk" title={t("mail_delete_msg")} onclick={() => void deleteMessage(m.id)} aria-label={t("mail_delete_msg")}>
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" />
                </svg>
              </button>
            </span>
          </div>
        {/each}
      {/if}
      {#if marketingItems.length > 0}
        <button class="fold-bar" onclick={() => { marketingOpen = !marketingOpen; }} aria-expanded={marketingOpen}>
          <svg width="12" height="12" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M6 9l6 6 6-6" stroke="currentColor" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          <span>{t("mail_marketing_fold")} · <span class="mono">{marketingItems.length}</span></span>
          <span class="fold-state">{marketingOpen ? (appState.lang === "zh" ? "收起" : "Fold") : (appState.lang === "zh" ? "展开" : "Expand")}</span>
        </button>
      {/if}
    </div>
  </section>

  <!-- 右栏 386px -->
  <section class="mh-right" aria-label={t("mail_rules_title")}>
    <div class="reader">
      {#if !selectedItem}
        <div class="mh-empty pad">{t("mail_no_body")} · {t("mail_no_body_hint")}</div>
      {:else}
        <div class="block-bar" role="note">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" aria-hidden="true">
            <path d="M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7l8-4Z" stroke="var(--warn)" stroke-width="1.25" stroke-linejoin="round" />
            <path d="M9 12l2 2 4-4" stroke="var(--warn)" stroke-width="1.25" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
          <span><strong>{t("mail_tracking_title")}</strong> · <span class="mono">{blockedCount}</span></span>
        </div>
        <div class="block-sub">
          {#if blockedItems.length === 0}
            <span>{t("mail_tracking_blocked")}</span>
          {:else}
            {#each blockedItems as b (b.kind)}
              <span class="tag">{b.kind} · <span class="mono">{b.count}</span></span>
            {/each}
            <span>{t("mail_tracking_blocked")}</span>
          {/if}
        </div>

        <div class="rules-card">
          <div class="rules-head">{t("mail_rules_title")}</div>
          {#if signals?.otp_present && signals?.otp_blob_id}
            {@const ttl = ttlOf(signals?.otp_expires_at)}
            <div class="otp-line">
              <span class="f-mono otp-mask">••••••</span>
              {#if signals?.otp_masked_hint}<span class="hint">{signals?.otp_masked_hint}</span>{/if}
              <span class="mono ttl">{ttl}s</span>
              <button class="cp gold" onclick={() => void copySignalOtp()}>{t("mail_otp_copy")}</button>
            </div>
          {:else if selectedItem.otp_active && selectedItem.message.verification_code_ref}
            <div class="otp-line">
              <span class="f-mono otp-mask">••••••</span>
              {#if selectedItem.otp_masked_hint}<span class="hint">{selectedItem.otp_masked_hint}</span>{/if}
              <button class="cp gold" onclick={() => void copyRowOtp(selectedItem)}>{t("mail_otp_copy")}</button>
            </div>
          {/if}
          {#if signals?.confirm_links_redacted?.length}
            <div class="sig-sec">
              <div class="sig-lbl">{t("mail_confirm_links")}</div>
              {#each signals.confirm_links_redacted as link (link)}
                <div class="link-row">
                  <span class="f-mono link-t">{link}</span>
                  <button class="cp" onclick={() => void copyText(link, "link")}>{t("copied")}</button>
                </div>
              {/each}
              <div class="warn-t">{t("mail_confirm_copy_warn")} · {t("mail_never_open")}</div>
            </div>
          {/if}
          {#if signals?.ticket_numbers?.length}
            <div class="sig-sec">
              <div class="sig-lbl">{t("mail_ticket_found")}</div>
              {#each signals.ticket_numbers as tk (tk)}
                <div class="link-row">
                  <span class="f-mono">{tk}</span>
                  <button class="cp" onclick={() => void appealFromMail(tk)}>{t("mail_to_appeal")}</button>
                </div>
              {/each}
            </div>
          {/if}
          {#if signals?.detected_domain}
            <div class="sig-sec">
              <div class="sig-lbl">{t("mail_unmanaged_found")} · <span class="f-mono">{signals.detected_domain}</span></div>
              <button
                class="cp"
                onclick={() => {
                  if (!hasTauriRuntime()) return;
                  void discoverUnmanagedAccounts({ create_proposals: true });
                }}
              >{t("mail_to_staging")}</button>
            </div>
          {/if}
        </div>

        <div class="sandbox-wrap">
          {#if body}
            <iframe
              title="mail-body"
              sandbox=""
              srcdoc={buildSafeSrcdoc(body.sanitized_html, appState.theme)}
            ></iframe>
            <div class="plain-prev">{body.plain_preview?.slice(0, 280) ?? ""}</div>
          {:else}
            <div class="mh-empty pad">{appState.lang === "zh" ? "正文脱敏加载中" : "Loading sanitized body"}</div>
          {/if}
        </div>
      {/if}
    </div>

    <div class="lookup">
      <div class="lookup-head">
        <span>{t("mail_asset_lookup")}</span>
        {#if selectedItem}<span class="mono">{boundAccounts.length}</span>{/if}
      </div>
      <div class="lookup-list">
        {#if !selectedItem}
          <div class="mh-empty">{t("mail_no_body_hint")}</div>
        {:else if boundAccounts.length === 0}
          <div class="mh-empty">{appState.lang === "zh" ? "该邮箱暂未绑定资产" : "No bound accounts"}</div>
        {:else}
          {#each boundAccounts as acc (acc.entity_id)}
            <div class="acc-row">
              <span class="acc-name">{acc.display_name}</span>
              <span class="tag">{acc.status}</span>
              <span style="flex:1;"></span>
              <button class="cp" onclick={() => jumpVault(acc.entity_id)}>{t("mail_jump_vault")}</button>
            </div>
          {/each}
        {/if}
      </div>
    </div>
  </section>

  {#if drawerOpen}
    <div class="drawer-bg" role="presentation" onclick={() => { if (!drawerBusy) drawerOpen = false; }}>
      <div
        class="drawer"
        role="dialog"
        aria-label={t("mail_add_title")}
        onclick={(e) => e.stopPropagation()}
        onkeydown={(e) => { if (e.key === "Escape" && !drawerBusy) drawerOpen = false; }}
        tabindex={-1}
      >
        <div class="drawer-head">
          <strong>{t("mail_add_title")}</strong>
          <button class="lnk" onclick={() => { if (!drawerBusy) drawerOpen = false; }} aria-label="close">Esc</button>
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
          <div class="proto-grid">
            <button
              class="proto"
              class:on={drawerProto === "imap_readonly"}
              onclick={() => { drawerProto = "imap_readonly"; }}
            >
              <strong>{t("mail_proto_imap")}</strong>
              <span class="hint">{t("mail_proxy_required")}</span>
            </button>
            <button
              class="proto"
              class:on={drawerProto === "proton_bridge"}
              onclick={() => { drawerProto = "proton_bridge"; }}
            >
              <strong>{t("mail_proto_bridge")}</strong>
              <span class="hint">127.0.0.1</span>
            </button>
            <button
              class="proto"
              class:on={drawerProto === "eml_import"}
              onclick={() => { drawerProto = "eml_import"; }}
            >
              <strong>{t("mail_proto_eml")}</strong>
              <span class="hint">{t("mail_eml_hint")}</span>
            </button>
            <div class="proto locked" aria-disabled="true">
              <strong>Gmail OAuth 2.0</strong><span class="tag-w2">{t("mail_proto_locked")}</span>
            </div>
            <div class="proto locked" aria-disabled="true">
              <strong>Outlook Modern Auth</strong><span class="tag-w2">{t("mail_proto_locked")}</span>
            </div>
            <div class="proto locked" aria-disabled="true">
              <strong>Cloudflare {appState.lang === "zh" ? "域名代收" : "catch-all"}</strong><span class="tag-w2">{t("mail_proto_locked")}</span>
            </div>
          </div>

          {#if drawerProto !== "eml_import"}
            <div class="f-row">
              <div><div class="f-lbl">{t("mail_host")}</div><input class="f-in" bind:value={drawerHost} placeholder="imap.example.com" /></div>
              <div><div class="f-lbl">{t("mail_port")}</div><input class="f-in" bind:value={drawerPort} placeholder="993" inputmode="numeric" /></div>
            </div>
            <div class="f-lbl">{t("mail_user")}</div>
            <input class="f-in" bind:value={drawerUser} autocomplete="off" />
            <div class="f-lbl">{appState.lang === "zh" ? "应用专用密码（仅写入加密冷块）" : "App password (sealed)"}</div>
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
            <button class="btn btn-xs btn-gold" disabled={drawerBusy} onclick={() => void saveChannel()}>
              {drawerBusy ? t("mail_syncing") : t("mail_save_channel")}
            </button>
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
    display: grid; grid-template-columns: 236px 1fr 386px;
    height: 100%; min-height: 0; overflow: hidden;
    background: var(--bg-0); color: var(--t-1);
  }
  .mh-left { display: flex; flex-direction: column; min-height: 0; border-right: 1px solid var(--l-1); background: var(--bg-1); }
  .mh-mid { display: flex; flex-direction: column; min-height: 0; border-right: 1px solid var(--l-1); }
  .mh-right { display: flex; flex-direction: column; min-height: 0; background: var(--bg-1); }
  .mh-head {
    height: 40px; flex-shrink: 0; padding: 0 14px; border-bottom: 1px solid var(--l-1);
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
  }
  .mh-title { font-size: 12.5px; font-weight: 600; color: var(--t-1); }
  .mh-count { font-size: 11.5px; color: var(--t-2); }
  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .mh-scroll { flex: 1; overflow-y: auto; padding: 8px 10px; min-height: 0; }
  .mb-sec { font-size: 10px; font-family: var(--font-mono); color: var(--t-4); letter-spacing: 0.08em; padding: 8px 8px 4px; text-transform: uppercase; }
  .agg {
    display: flex; align-items: center; justify-content: space-between; gap: 8px;
    width: 100%; min-height: 32px; padding: 4px 8px; margin-bottom: 2px;
    background: transparent; border: none; border-left: 2px solid transparent;
    color: var(--t-2); font-size: 12.5px; cursor: pointer;
  }
  .agg:hover { background: var(--hov); color: var(--t-1); }
  .agg.on { background: var(--act); color: var(--gold); border-left-color: var(--gold); box-shadow: inset 2px 0 0 var(--gold); }
  .agg .mono { font-size: 11.5px; color: var(--t-2); }
  .mb-row {
    display: flex; align-items: center; gap: 6px; width: 100%;
    min-height: 32px; padding: 4px 8px; background: transparent;
    border: none; border-left: 2px solid transparent; cursor: pointer;
    color: var(--t-2); font-size: 12px; text-align: left;
  }
  .mb-row:hover { background: var(--hov); }
  .mb-row.on { background: var(--act); border-left-color: var(--gold); box-shadow: inset 2px 0 0 var(--gold); color: var(--t-1); }
  .dot { width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
  .mb-addr { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11.5px; }
  .mb-sub { display: flex; align-items: center; gap: 6px; padding: 0 8px 6px 21px; font-size: 11px; color: var(--t-3); }
  .mb-sub .f-mono { font-size: 10.5px; }
  .warn-t { color: var(--warn); font-size: 11px; }
  .cand-row { display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 4px 8px; min-height: 32px; border-bottom: 1px solid var(--l-1); }
  .cand-dom { font-size: 11px; color: var(--t-2); overflow: hidden; text-overflow: ellipsis; }
  .mh-empty { padding: 10px 8px; font-size: 11.5px; color: var(--t-3); line-height: 1.5; }
  .mh-empty.pad { padding: 22px 14px; }
  .mh-foot { flex-shrink: 0; padding: 8px 10px; border-top: 1px solid var(--l-1); }
  .mh-foot .btn { width: 100%; height: 24px; }

  .sub-bar {
    height: 40px; flex-shrink: 0; display: flex; align-items: center; gap: 8px;
    padding: 0 12px; border-bottom: 1px solid var(--l-1); background: var(--bg-0);
  }
  .pills { display: flex; align-items: center; gap: 4px; }
  .pills .cp { height: 24px; font-size: 11px; }
  .pills .cp.gold { border-color: var(--l-g); color: var(--gold); background: var(--act); }
  .mail-search {
    flex: 1; height: 24px; min-width: 120px;
    background: var(--bg-in); border: 1px solid var(--l-2); color: var(--t-1);
    border-radius: 2px; padding: 2px 8px; font-size: 12px; outline: none;
  }
  .mail-search:focus { border-color: var(--gold); }
  .msg-list { flex: 1; overflow-y: auto; min-height: 0; padding: 4px 0 12px; }
  .msg-row {
    display: flex; align-items: center; gap: 6px; min-height: 32px;
    padding: 3px 8px 3px 12px; border-bottom: 1px solid var(--l-1); border-left: 2px solid transparent;
  }
  .msg-row.on { background: var(--act); border-left-color: var(--gold); box-shadow: inset 2px 0 0 var(--gold); }
  .msg-row:hover { background: var(--hov); }
  .row-main { flex: 1; min-width: 0; background: none; border: none; text-align: left; cursor: pointer; padding: 0; }
  .row-subj { display: block; font-size: 12.5px; color: var(--t-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .row-meta { display: block; font-size: 11px; color: var(--t-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .otp-inline { display: flex; align-items: center; gap: 6px; flex-shrink: 0; }
  .otp-mask { letter-spacing: 0.14em; font-size: 13px; color: var(--t-1); }
  .otp-inline .cp { height: 24px; }
  .row-tools { display: flex; align-items: center; gap: 4px; flex-shrink: 0; }
  .tag-g2 { width: 6px; height: 6px; border-radius: 50%; background: var(--gold); flex-shrink: 0; }
  .fold-bar {
    display: flex; align-items: center; gap: 8px; width: 100%;
    min-height: 32px; padding: 4px 12px; margin-top: 4px;
    background: var(--bg-1); border: none; border-top: 1px solid var(--l-1); border-bottom: 1px solid var(--l-1);
    color: var(--t-3); font-size: 11.5px; cursor: pointer;
  }
  .fold-bar:hover { color: var(--gold); }
  .fold-state { margin-left: auto; font-size: 11px; color: var(--t-4); }

  .reader { flex: 1; min-height: 0; overflow-y: auto; padding: 10px 12px; border-bottom: 1px solid var(--l-1); }
  .block-bar {
    display: flex; align-items: center; gap: 8px; min-height: 32px;
    padding: 6px 10px; border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-0);
    font-size: 11.5px; color: var(--t-2);
  }
  .block-sub { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 6px 0 10px; font-size: 11px; color: var(--t-3); }
  .rules-card { border: 1px solid var(--l-2); border-radius: 2px; background: var(--bg-0); padding: 8px 10px; margin-bottom: 10px; }
  .rules-head { font-size: 11px; font-weight: 600; color: var(--gold); margin-bottom: 6px; line-height: 1.45; }
  .otp-line { display: flex; align-items: center; gap: 8px; min-height: 32px; padding: 4px 0; }
  .otp-line .hint { font-size: 11px; color: var(--t-3); }
  .otp-line .ttl { font-size: 11px; color: var(--t-2); }
  .sig-sec { margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--l-1); }
  .sig-lbl { font-size: 11px; color: var(--t-2); margin-bottom: 4px; }
  .link-row { display: flex; align-items: center; gap: 6px; min-height: 32px; padding: 2px 0; }
  .link-t { flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-size: 11px; color: var(--t-3); }
  .sandbox-wrap { border: 1px solid var(--l-1); border-radius: 2px; overflow: hidden; background: var(--bg-0); }
  .sandbox-wrap iframe { display: block; width: 100%; height: 320px; border: none; background: var(--bg-0); }
  .plain-prev { padding: 8px 10px; font-size: 11.5px; color: var(--t-3); border-top: 1px solid var(--l-1); white-space: pre-wrap; word-break: break-word; }
  .lookup { height: 190px; flex-shrink: 0; display: flex; flex-direction: column; min-height: 0; }
  .lookup-head {
    height: 32px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between;
    padding: 0 12px; font-size: 11.5px; font-weight: 600; color: var(--t-2); border-bottom: 1px solid var(--l-1);
  }
  .lookup-list { flex: 1; overflow-y: auto; padding: 4px 8px; min-height: 0; }
  .acc-row { display: flex; align-items: center; gap: 8px; min-height: 32px; padding: 3px 4px; border-bottom: 1px solid var(--l-1); font-size: 12px; }
  .acc-name { color: var(--t-1); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; max-width: 150px; }

  .drawer-bg { position: fixed; inset: 0; z-index: 120; background: rgba(0, 0, 0, 0.45); display: flex; justify-content: flex-end; }
  .drawer {
    width: 360px; max-width: 92vw; height: 100%; background: var(--bg-1);
    border-left: 1px solid var(--l-2); display: flex; flex-direction: column; min-height: 0;
  }
  .drawer-head {
    height: 40px; flex-shrink: 0; display: flex; align-items: center; justify-content: space-between;
    padding: 0 14px; border-bottom: 1px solid var(--l-1); font-size: 13px; color: var(--t-1);
  }
  .drawer-body { flex: 1; overflow-y: auto; padding: 10px 14px 16px; min-height: 0; }
  .f-lbl { font-size: 11px; color: var(--t-2); margin: 10px 0 4px; }
  .f-in {
    width: 100%; height: 24px; background: var(--bg-in); border: 1px solid var(--l-2);
    color: var(--t-1); border-radius: 2px; padding: 2px 8px; font-size: 12px; outline: none;
  }
  select.f-in { height: 24px; }
  input[type="file"].f-in { height: auto; padding: 4px; }
  .f-in:focus { border-color: var(--gold); }
  .f-row { display: grid; grid-template-columns: 1fr 90px; gap: 8px; }
  .proto-grid { display: grid; gap: 6px; }
  .proto {
    display: flex; flex-direction: column; align-items: flex-start; gap: 2px;
    padding: 8px 10px; border: 1px solid var(--l-1); border-radius: 2px; background: var(--bg-0);
    cursor: pointer; text-align: left;
  }
  .proto:hover { border-color: var(--l-g); }
  .proto.on { border-color: var(--gold); background: var(--act); box-shadow: inset 2px 0 0 var(--gold); }
  .proto strong { font-size: 12px; color: var(--t-1); font-weight: 600; }
  .proto .hint { font-size: 11px; color: var(--t-3); }
  .proto.locked { cursor: not-allowed; }
  .tag-w2 { font-size: 10.5px; font-family: var(--font-mono); color: var(--warn); border: 1px solid var(--l-1); border-radius: 2px; padding: 0 5px; }
  .drawer-actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
  .drawer-actions .btn { height: 24px; }
</style>
