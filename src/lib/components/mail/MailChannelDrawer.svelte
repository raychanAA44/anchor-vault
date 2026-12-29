<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import { sharedOverlayCoordinator } from "../../shared-ux/shared-ui";
  import VaultIcon from "../VaultIcon.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import { claimClipboardLease } from "../../stores/clipboardLease.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    listMailChannels,
    upsertMailChannel,
    deleteMailChannel,
    syncMailChannel,
    importEml,
    privateCopy,
    mailOAuthStart,
    mailOAuthLoopbackStatus,
    mailOAuthComplete,
  } from "../../stores/vaultStore.svelte";
  import { t } from "../../i18n";
  import {
    navigationStore,
    openDrawer,
    closeDrawer,
    setMailChannelDraft,
    returnToOrigin,
  } from "../../stores/navigationStore.svelte";
  import type {
    Entity,
    MailChannelProtocol,
    MailChannelView,
    MailMessageListItem,
    UpsertMailChannelRequest,
  } from "../../types";

  interface Props {
    selectedItem: MailMessageListItem | null;
    proxyDetails: Entity[];
    syncBusyId: string | null;
    refreshChannelToken: (channelId: string) => Promise<void>;
    reloadMessages: () => Promise<void>;
    refreshProxyDetails: () => Promise<void>;
    goConfigureProxy: (proxyId: string) => void;
    clearRemoteImages: () => void;
  }

  let {
    selectedItem,
    proxyDetails,
    syncBusyId = $bindable(null),
    refreshChannelToken,
    reloadMessages,
    refreshProxyDetails,
    goConfigureProxy,
    clearRemoteImages,
  }: Props = $props();

  // 通道抽屉统一接入 navigationStore 互斥槽（严禁存密）
  const drawerOpen = $derived(navigationStore.activeDrawer === "mail_channel");
  let drawerEl = $state<HTMLElement | null>(null);
  const channels: MailChannelView[] = $derived(vaultStore.mailChannels ?? []);
  const emailEntities = $derived((vaultStore.entities ?? []).filter((e) => e.entity_type === "email"));
  const proxyEntities = $derived((vaultStore.entities ?? []).filter((e) => e.entity_type === "proxy_node"));
  const mailboxSelectOptions = $derived([
    { value: "", label: "—" },
    ...emailEntities.map((em) => ({ value: em.id, label: em.display_name })),
    ...channels.map((c) => ({ value: c.channel.mailbox_entity_id, label: c.mailbox_address })),
  ]);
  const proxySelectOptions = $derived([
    { value: "", label: `— ${t("mail_proxy_missing")} —` },
    ...proxyEntities.map((p) => ({ value: p.id, label: p.display_name })),
  ]);
  const cacheDaysOptions = $derived([
    { value: "30", label: appState.lang === "zh" ? "30 天" : "30d" },
    { value: "90", label: appState.lang === "zh" ? "90 天" : "90d" },
    { value: "0", label: appState.lang === "zh" ? "仅元数据" : "Meta" },
  ]);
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
  function egressBlockedForProxy(proxyId: string | undefined | null): boolean | undefined {
    if (!proxyId) return undefined;
    if (proxyId in proxyEgressById) return proxyEgressById[proxyId];
    const ch = channels.find((v) => v.channel.proxy_node_id === proxyId);
    if (ch && typeof ch.proxy_egress_private_ip_blocked === "boolean") return ch.proxy_egress_private_ip_blocked;
    return undefined;
  }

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
  let drawerBusy = $state(false);
  let emlInput = $state<HTMLInputElement | null>(null);

  function isOAuthProto(p: MailChannelProtocol): boolean {
    return p === "gmail_oauth2" || p === "outlook_oauth2";
  }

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

  async function reloadChannels(): Promise<void> {
    try {
      await listMailChannels();
    } catch { /* 保持空态 */ }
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
      await syncMailChannel({ channel_id: channelId });
      await reloadChannels();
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

  export function openAdd(): void {
    drawerEditChannelId = null;
    openMailDrawer();
  }
  export function openReauth(view: MailChannelView): void {
    openReauthDrawer(view);
  }
  export function persistDraft(): void {
    persistMailDraft();
  }
  export function setMailbox(mailboxId: string): void {
    drawerMailbox = mailboxId;
  }

  // 顶层 Esc / Focus Trap / 嵌套下拉次序统一由 OverlayCoordinator LIFO 栈管理。
  $effect(() => {
    if (!drawerOpen || appState.locked || !drawerEl) return;
    const tok = sharedOverlayCoordinator.pushOverlay({
      id: "mail-channel-drawer",
      containerEl: drawerEl,
      triggersStageRetreat: true,
      onRequestClose: () => {
        if (!drawerBusy && !oauthBusy) closeDrawerReset();
      },
    });
    return () => {
      sharedOverlayCoordinator.popOverlay("mail-channel-drawer", tok);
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

  onDestroy(() => {
    clearOAuthPollTimer();
  });
</script>

  {#if drawerOpen}
    <!-- svelte-ignore a11y_click_events_have_key_events -->
    <div class="drawer-bg" role="presentation" onclick={() => { if (!drawerBusy && !oauthBusy) closeDrawerReset(); }}>
      <div
        bind:this={drawerEl}
        class="drawer"
        role="dialog"
        aria-label={t("mail_add_title")}
        onclick={(e) => e.stopPropagation()}
        tabindex={-1}
      >
        <div class="drawer-head">
          <strong>{t("mail_add_title")}</strong>
          <button class="lnk" onclick={() => { if (!drawerBusy && !oauthBusy) closeDrawerReset(); }} aria-label="close">Esc</button>
        </div>
        <div class="drawer-body">
          <div class="f-lbl">{appState.lang === "zh" ? "邮箱档案" : "Mailbox"}</div>
          <AnchoredSelect
            class="f-in"
            value={drawerMailbox}
            onchange={(v) => { drawerMailbox = v; }}
            options={mailboxSelectOptions}
            ariaLabel="mailbox"
          />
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
            <AnchoredSelect
              class="f-in"
              value={drawerProxy}
              onchange={(v) => { drawerProxy = v; }}
              options={proxySelectOptions}
              ariaLabel="proxy"
            />
            {#if !drawerProxy.trim()}
              <div class="warn-t">{t("mail_proxy_required")}</div>
            {/if}
            <div class="f-row">
              <div><div class="f-lbl">{appState.lang === "zh" ? "目录" : "Folder"}</div><input class="f-in" bind:value={drawerFolder} placeholder="INBOX" /></div>
              <div><div class="f-lbl">{appState.lang === "zh" ? "缓存窗口" : "Cache"}</div>
                <AnchoredSelect
                  class="f-in"
                  value={String(drawerCacheDays)}
                  onchange={(v) => { drawerCacheDays = Number(v) as 0 | 30 | 90; }}
                  options={cacheDaysOptions}
                  ariaLabel={appState.lang === "zh" ? "缓存窗口" : "Cache"}
                />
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
            <AnchoredSelect
              class="f-in"
              value={drawerProxy}
              onchange={(v) => { drawerProxy = v; }}
              options={proxySelectOptions}
              ariaLabel="proxy"
            />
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
                <AnchoredSelect
                  class="f-in"
                  value={String(drawerCacheDays)}
                  onchange={(v) => { drawerCacheDays = Number(v) as 0 | 30 | 90; }}
                  options={cacheDaysOptions}
                  ariaLabel={appState.lang === "zh" ? "缓存窗口" : "Cache"}
                />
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
            <AnchoredSelect
              class="f-in"
              value={drawerProxy}
              onchange={(v) => { drawerProxy = v; }}
              options={proxySelectOptions}
              ariaLabel="proxy"
            />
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

<style>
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
  input[type="file"].f-in { height: auto; padding: 5px; }
  .f-in:focus { border-color: var(--gold); }
  .f-row { display: grid; grid-template-columns: 1fr 90px; gap: 8px; }
  .drawer-actions { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 12px; }
  .drawer-actions .btn { height: 28px; border-radius: 7px; }
  .reauth-strip { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 32px; padding: 5px 8px; border-bottom: 1px solid var(--l-1); }
  .reauth-btns { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
  .warn-t { color: var(--warn); font-size: 11.5px; }
  .auth-preview { font-size: 12px; color: var(--t-2); word-break: break-all; border-bottom: 1px solid var(--l-1); padding: 4px 0; line-height: 1.45; }
  .st-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 32px; }
  .st-label { font-size: 12px; color: var(--t-2); }
  .st-toggle { border: 1px solid transparent; border-radius: 7px; background: var(--bg-in); color: var(--t-3); font-size: 11.5px; padding: 2px 9px; min-height: 24px; cursor: pointer; }
  .st-toggle.on { color: var(--gold); background: var(--act); font-weight: 600; }
  .st-hint { font-size: 11.5px; color: var(--t-4); line-height: 1.45; }
</style>
