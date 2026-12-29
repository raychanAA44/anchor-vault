<script lang="ts">
  import { onDestroy, untrack } from "svelte";
  import { appState, showToast } from "../../stores/appState.svelte";
  import VaultIcon from "../VaultIcon.svelte";
  import BrandLogo from "../shared/BrandLogo.svelte";
  import AnchoredPopover from "../shared/AnchoredPopover.svelte";
  import AnchoredSelect from "../shared/AnchoredSelect.svelte";
  import MailAssetBridge from "./MailAssetBridge.svelte";
  import { StaticNumericTransition } from "../../shared-ux/shared-ui";
  import { resolvePlatformByDomainOrName } from "../../registry/platformRegistry";
  import { clipboardLease } from "../../stores/clipboardLease.svelte";
  import {
    hasTauriRuntime,
    vaultStore,
    createAppealFromMail,
    discoverUnmanagedAccounts,
    fetchMailRemoteImages,
  } from "../../stores/vaultStore.svelte";
  import { t, entityStatusLabel } from "../../i18n";
  import type {
    Entity,
    FetchMailRemoteImagesResponse,
    MailChannelView,
    MailMessageListItem,
    MailSanitizedBodyResponse,
  } from "../../types";

  interface Props {
    selectedItem: MailMessageListItem | null;
    proxyDetails: Entity[];
    syncBusyId: string | null;
    nowMs: number;
    refreshChannelToken: (channelId: string) => Promise<void>;
    openReauthDrawer: (view: MailChannelView) => void;
    continueInRegisterFor: (item: MailMessageListItem | null) => void;
    copyRowOtp: (item: MailMessageListItem) => Promise<void>;
    goConfigureProxy: (proxyId: string) => void;
  }

  let {
    selectedItem,
    proxyDetails,
    syncBusyId,
    nowMs,
    refreshChannelToken,
    openReauthDrawer,
    continueInRegisterFor,
    copyRowOtp,
    goConfigureProxy,
  }: Props = $props();

  let rulesOpen = $state(false);
  let remoteImages = $state<FetchMailRemoteImagesResponse | null>(null);
  let remoteLoading = $state(false);
  let remoteError = $state<string | null>(null);
  let remoteImageGen = $state(0);
  let remoteProxyPick = $state("");
  let remoteTargetMsg = $state<string | null>(null);
  let remoteConfirmOpen = $state(false);
  let rawPreviewOpen = $state(false);
  let rawPreviewUnlocked = $state(false);
  let remoteSeq = 0;

  const body: MailSanitizedBodyResponse | null = $derived(vaultStore.mailSelectedBody);
  const channels: MailChannelView[] = $derived(vaultStore.mailChannels ?? []);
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
  function isLeaseActive(id: string): boolean {
    return clipboardLease.activeId === id && clipboardLease.remainingSec > 0;
  }
  const selectedMsgId = $derived(selectedItem?.message.id ?? null);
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
  const blockedCount = $derived(body?.blocked_resource_count ?? selectedItem?.blocked_resource_count ?? 0);
  const blockedItems = $derived(body?.blocked_items ?? []);
  const signals = $derived(body?.extracted_signals);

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

  function ttlOf(expiresAt?: number): number {
    if (!expiresAt) return 0;
    return Math.max(0, Math.ceil((expiresAt - nowMs) / 1000));
  }
  export function clearRemoteImages(): void {
    remoteSeq += 1;
    remoteImages = null;
    remoteError = null;
    remoteLoading = false;
    remoteTargetMsg = null;
    remoteImageGen += 1;
  }

  async function copySignalOtp(): Promise<void> {
    if (appState.mask) {
      showToast(t("mask_blocked"));
      return;
    }
    const blob = signals?.otp_blob_id;
    if (!blob || !selectedItem) return;
    try {
      const res = await vaultStore.privateCopy(
        {
          cold_blob_id: blob,
          target_entity_id: selectedItem.message.mailbox_entity_id,
          target_field: "verification_code",
          action: "totp_copy",
          kind: "otp_copy",
          context: "mail_hub",
        },
        t("copied"),
        { id: `mail:sig:${selectedItem.message.id}`, durationMs: 30_000, label: "otp" },
      );
      if (res?.copied !== true) {
        showToast(appState.lang === "zh" ? "复制失败" : "Copy failed");
      }
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err?.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
  }

  async function copyText(text: string, label: string): Promise<void> {
    if (!text) return;
    if (appState.mask && label !== "link") {
      showToast(t("mask_blocked"));
      return;
    }
    try {
      const res = await vaultStore.privateCopy(
        {
          text,
          target_entity_id: selectedItem?.message.mailbox_entity_id,
          target_field: label === "link" ? "confirm_link" : "ticket_no",
          action: "field_restore",
          kind: "field_restore",
          context: "mail_hub",
        },
        t("copied"),
        { id: `mail:field:${selectedItem?.message.id ?? "none"}:${label}`, durationMs: 30_000, label },
      );
      if (res?.copied !== true) {
        showToast(appState.lang === "zh" ? "复制失败" : "Copy failed");
      }
    } catch (raw) {
      const err = raw as { message?: string };
      showToast(err?.message ?? (appState.lang === "zh" ? "复制失败" : "Copy failed"));
    }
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

  function jumpVault(entityId: string): void {
    appState.focusVaultId = entityId;
    appState.page = "vault";
  }

  async function loadRemoteImages(): Promise<void> {
    if (!hasTauriRuntime() || remoteLoading) return;
    const targetMsg = selectedMsgId;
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
      if (selectedMsgId !== res.message_id) return;
      if ((body?.sanitized_html_sha256 ?? "") !== res.sanitized_html_sha256) return;
      if (selectedMsgId !== remoteTargetMsg) return;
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

  $effect(() => {
    void selectedMsgId;
    void appState.locked;
    untrack(() => clearRemoteImages());
  });

  $effect(() => {
    if (proxyDetails.length !== 1) return;
    if (untrack(() => remoteProxyPick)) return;
    const a = (proxyDetails[0].attributes ?? {}) as unknown as Record<string, unknown>;
    if (a.egress_private_ip_blocked === true) remoteProxyPick = proxyDetails[0].id;
  });

  onDestroy(() => {
    remoteSeq += 1;
  });
</script>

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
                  <span class="f-mono lease-tick"><svg width="12" height="12" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" shape-rendering="geometricPrecision" aria-hidden="true"><path d="M3.5 8.5 6.5 11.5 12.5 4.5" /></svg> {clipboardLease.remainingSec}s</span>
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
                <AnchoredSelect
                  class="f-in"
                  size="sm"
                  value={remoteProxyPick}
                  onchange={(v) => { remoteProxyPick = v; }}
                  options={[
                    { value: "", label: "—" },
                    ...trustedProxyOptions.map((p) => ({ value: p.id, label: p.display_name })),
                  ]}
                  ariaLabel="proxy"
                />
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

<style>
  .mh-right { display: flex; flex-direction: column; min-height: 0; min-width: 0; overflow: hidden; background: var(--bg-1); }
  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .mh-empty { padding: 10px 8px; font-size: 12px; color: var(--t-3); line-height: 1.5; }
  .mh-empty.pad { padding: 22px 14px; }
  .warn-t { color: var(--warn); font-size: 11.5px; }
  .fold-state { margin-left: auto; font-size: 11.5px; color: var(--t-4); }
  .reauth-strip { display: flex; align-items: center; justify-content: space-between; gap: 8px; min-height: 32px; padding: 5px 8px; border-bottom: 1px solid var(--l-1); }
  .reauth-btns { display: flex; gap: 6px; align-items: center; flex-wrap: wrap; }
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
  .otp-mask { letter-spacing: 0.14em; font-size: 12.5px; font-family: var(--font-mono); color: var(--t-1); }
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
  .remote-bar { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-height: 32px; padding: 6px 10px; border-bottom: 1px solid var(--l-1); }
  .remote-bar :global(.as-root) { width: auto; min-width: 140px; }
  .remote-bar :global(.as-trigger) { height: 26px; }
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
</style>
