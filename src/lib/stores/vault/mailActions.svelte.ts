/** Anchor Vault · 邮件通道/同步/搜索/正文清洗/OAuth/OTP 与预览种子。 */
import { hasTauriRuntime, emptyPage, sessionEpoch, acceptBackendMailEpoch, extractMutationReceipt, applyMutationReceipt, vaultStore, invokeCommand, withLoading, notePreviewEmpty, listStagingProposals } from "./coreState.svelte";
import type { AppealLog, CreateAppealFromMailRequest, DeleteMailChannelRequest, DeleteMailChannelResponse, DiscoverUnmanagedMailRequest, DiscoverUnmanagedMailResponse, GetActiveMailOtpRequest, GetMailSanitizedBodyRequest, ImportEmlRequest, ImportEmlResponse, ListMailboxAccountsRequest, MailChannelView, MailHubSnapshot, MailMessage, MailMessageListItem, MailMessageQuery, MailOtpBannerDto, MailSanitizedBodyResponse, MailSearchQuery, MailboxBoundAccountSummary, MarkMailReadRequest, SoftDeleteMailRequest, SoftDeleteMailResponse, SyncMailChannelRequest, SyncMailChannelResponse, UpsertMailChannelRequest, Page, FetchMailRemoteImagesRequest, FetchMailRemoteImagesResponse, MailOAuthStartRequest, MailOAuthStartResponse, MailOAuthCompleteRequest, MailOAuthCompleteResponse, MailOAuthLoopbackStatusRequest, MailOAuthLoopbackStatusResponse, MailOAuthRefreshRequest, MailOAuthRefreshResponse } from "../../types";
export async function listMailMessages(
  query: MailMessageQuery = {},
): Promise<Page<MailMessage>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return emptyPage<MailMessage>();
  }
  return withLoading(async () =>
    invokeCommand<Page<MailMessage>>("vault_list_mail_messages", { query }),
  );
}
export async function listMailChannels(): Promise<MailChannelView[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    const seeds = createPreviewMailChannels();
    vaultStore.mailChannels = seeds;
    return seeds;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const channels = await invokeCommand<MailChannelView[]>("vault_list_mail_channels");
    if (epoch !== sessionEpoch) return [];
    vaultStore.mailChannels = channels ?? [];
    return vaultStore.mailChannels;
  });
}
export async function upsertMailChannel(request: UpsertMailChannelRequest): Promise<MailChannelView | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const saved = await invokeCommand<MailChannelView>("vault_upsert_mail_channel", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(saved), ["mail"]).catch(() => undefined);
    return saved;
  });
}
export async function deleteMailChannel(request: DeleteMailChannelRequest): Promise<DeleteMailChannelResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<DeleteMailChannelResponse>("vault_delete_mail_channel", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}
export async function syncMailChannel(request: SyncMailChannelRequest): Promise<SyncMailChannelResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<SyncMailChannelResponse>("vault_sync_mail_channel", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}
export async function importEml(request: ImportEmlRequest): Promise<ImportEmlResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<ImportEmlResponse>("vault_import_eml", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}
export async function searchMailMessages(query: MailSearchQuery): Promise<Page<MailMessageListItem>> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    const all = createPreviewMailMessages();
    const filtered = all.filter((item) => {
      if (query.mailbox_entity_id && item.message.mailbox_entity_id !== query.mailbox_entity_id) return false;
      if (query.event_class && item.message.event_class !== query.event_class) return false;
      if (query.search_text && query.search_text.trim()) {
        const kw = query.search_text.trim().toLowerCase();
        const hay = `${item.message.subject} ${item.message.from?.address ?? ""} ${item.message.from?.name ?? ""}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });
    vaultStore.mailMessages = filtered;
    vaultStore.mailTotal = filtered.length;
    return { items: filtered, total: filtered.length, next_cursor: undefined };
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const page = await invokeCommand<Page<MailMessageListItem>>("vault_search_mail_messages", { query });
    if (epoch !== sessionEpoch) return emptyPage<MailMessageListItem>();
    vaultStore.mailMessages = page.items ?? [];
    vaultStore.mailTotal = page.total ?? vaultStore.mailMessages.length;
    return page;
  });
}
export async function getMailSanitizedBody(message_id: string): Promise<MailSanitizedBodyResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    const body = getPreviewMailBody(message_id);
    vaultStore.mailSelectedBody = body;
    return body;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const body = await invokeCommand<MailSanitizedBodyResponse>("vault_get_mail_sanitized_body", { request: { message_id } satisfies GetMailSanitizedBodyRequest });
    if (epoch !== sessionEpoch) return null;
    vaultStore.mailSelectedBody = body;
    return body;
  });
}
export async function markMailRead(request: MarkMailReadRequest): Promise<MailMessage | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const updated = await invokeCommand<MailMessage>("vault_mark_mail_read", { request });
    if (epoch !== sessionEpoch) return null;
    const idx = vaultStore.mailMessages.findIndex((item) => item.message.id === updated.id);
    if (idx >= 0) {
      vaultStore.mailMessages[idx] = { ...vaultStore.mailMessages[idx], message: updated };
    }
    await applyMutationReceipt(extractMutationReceipt(updated), ["mail"]).catch(() => undefined);
    return updated;
  });
}
export async function softDeleteMail(request: SoftDeleteMailRequest): Promise<SoftDeleteMailResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<SoftDeleteMailResponse>("vault_soft_delete_mail", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}
export async function createAppealFromMail(request: CreateAppealFromMailRequest): Promise<AppealLog | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<AppealLog>("vault_create_appeal_from_mail", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}
export async function discoverUnmanagedAccounts(request: DiscoverUnmanagedMailRequest): Promise<DiscoverUnmanagedMailResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.unmanagedMailCandidates = [];
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<DiscoverUnmanagedMailResponse>("vault_discover_unmanaged_accounts", { request });
    if (epoch !== sessionEpoch) return null;
    vaultStore.unmanagedMailCandidates = res.candidates ?? [];
    if (request.create_proposals) {
      try {
        await listStagingProposals({ status: "pending", page: { limit: 50 } }).catch(() => {});
      } catch { /* 待审计数刷新失败不吞没主结果 */ }
    }
    return res;
  });
}
export async function getActiveMailOtp(mailbox_entity_id?: string): Promise<MailOtpBannerDto | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  const epoch = sessionEpoch;
  const req: GetActiveMailOtpRequest = mailbox_entity_id ? { mailbox_entity_id } : {};
  const otp = await invokeCommand<MailOtpBannerDto | null>("vault_get_active_mail_otp", { request: req });
  if (epoch !== sessionEpoch) return null;
  if (!otp || !acceptBackendMailEpoch(otp.session_epoch)) return null;
  vaultStore.activeMailOtp = otp;
  return otp;
}
export async function listMailboxAccounts(mailbox_entity_id?: string): Promise<MailboxBoundAccountSummary[]> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    vaultStore.mailboxAccounts = [];
    return [];
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const req: ListMailboxAccountsRequest = mailbox_entity_id ? { mailbox_entity_id } : {};
    const accounts = await invokeCommand<MailboxBoundAccountSummary[]>("vault_list_mailbox_accounts", { request: req });
    if (epoch !== sessionEpoch) return [];
    vaultStore.mailboxAccounts = accounts ?? [];
    return vaultStore.mailboxAccounts;
  });
}
export function setActiveMailOtp(otp: MailOtpBannerDto | null): boolean {
  if (!otp) {
    vaultStore.activeMailOtp = null;
    return false;
  }
  if (!acceptBackendMailEpoch(otp.session_epoch)) return false;
  vaultStore.activeMailOtp = otp;
  return true;
}
export async function mailOAuthStart(
  request: MailOAuthStartRequest,
): Promise<MailOAuthStartResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthStartResponse>("vault_mail_oauth_start", { request });
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    return res;
  });
}
export async function mailOAuthLoopbackStatus(
  request: MailOAuthLoopbackStatusRequest,
): Promise<MailOAuthLoopbackStatusResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthLoopbackStatusResponse>("vault_mail_oauth_loopback_status", {
      request,
    });
    if (epoch !== sessionEpoch) return null;
    return res;
  });
}
export async function mailOAuthComplete(
  request: MailOAuthCompleteRequest,
): Promise<MailOAuthCompleteResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthCompleteResponse>("vault_mail_oauth_complete", { request });
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}
export async function mailOAuthRefresh(
  request: MailOAuthRefreshRequest,
): Promise<MailOAuthRefreshResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<MailOAuthRefreshResponse>("vault_mail_oauth_refresh", { request });
    if (epoch !== sessionEpoch) return null;
    await applyMutationReceipt(extractMutationReceipt(res), ["mail"]).catch(() => undefined);
    return res;
  });
}
export async function fetchMailRemoteImages(
  request: FetchMailRemoteImagesRequest,
): Promise<FetchMailRemoteImagesResponse | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () => {
    const epoch = sessionEpoch;
    const res = await invokeCommand<FetchMailRemoteImagesResponse>("vault_mail_fetch_remote_images", {
      request,
    });
    if (epoch !== sessionEpoch) return null;
    if (!res || res.session_epoch !== sessionEpoch) return null;
    return res;
  });
}
export async function getMailHubSnapshot(): Promise<MailHubSnapshot | null> {
  if (!hasTauriRuntime()) {
    notePreviewEmpty();
    return null;
  }
  return withLoading(async () =>
    invokeCommand<MailHubSnapshot>("vault_get_mail_hub_snapshot"),
  );
}
export function createPreviewMailChannels(): MailChannelView[] {
  const now = Date.now();
  return [
    {
      channel: {
        id: "ch_ops",
        mailbox_entity_id: "mb_ops",
        protocol: "imap_readonly",
        host: "imap.us-core.io",
        port: 993,
        tls_mode: "implicit_tls",
        username: "ops@us-core.io",
        folder: "INBOX",
        last_uid: 412,
        sync_status: "idle",
        last_sync_at: now - 120_000,
        cache_days: 90,
        channel_version: 1,
        cred_format_version: 1,
        cred_version: 1,
        reauth_required: false,
        created_at: now - 86_400_000,
        updated_at: now - 60_000,
      },
      mailbox_address: "ops@us-core.io",
      mailbox_group_ids: ["prof_biz"],
      proxy_name: "LA-01 Direct",
      proxy_missing_warning: false,
      proxy_egress_private_ip_blocked: false,
      bound_account_count: 6,
    },
    {
      channel: {
        id: "ch_personal",
        mailbox_entity_id: "mb_personal",
        protocol: "gmail_oauth2",
        tls_mode: "implicit_tls",
        username: "alex@personal.dev",
        folder: "INBOX",
        last_uid: 188,
        sync_status: "idle",
        last_sync_at: now - 300_000,
        cache_days: 90,
        channel_version: 1,
        cred_format_version: 1,
        cred_version: 1,
        reauth_required: false,
        created_at: now - 86_400_000,
        updated_at: now - 60_000,
      },
      mailbox_address: "alex@personal.dev",
      mailbox_group_ids: ["prof_main"],
      proxy_missing_warning: false,
      proxy_egress_private_ip_blocked: false,
      bound_account_count: 3,
    },
  ];
}
export function createPreviewMailMessages(): MailMessageListItem[] {
  const now = Date.now();
  return [
    {
      message: {
        id: "mail_figma_otp",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u412",
        folder: "INBOX",
        from: { name: "Figma", address: "no-reply@figma.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "Verify your Figma workspace · Code 649218",
        received_at: now - 180_000,
        event_class: "verification_code",
        extracted_summary: { summary_text: "OTP 649 218" },
        verification_expires_at: now + 600_000,
        link_status: "unmatched",
        is_read: false,
        created_at: now - 180_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 0,
      otp_active: true,
      otp_masked_hint: "649 218",
    },
    {
      message: {
        id: "mail_spotify_bill",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u411",
        folder: "INBOX",
        from: { name: "Spotify Billing", address: "billing@spotify.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "Your Spotify Premium receipt · $11.99 / mo",
        received_at: now - 3_600_000,
        event_class: "billing_receipt",
        link_status: "unmatched",
        is_read: false,
        created_at: now - 3_600_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 1,
      otp_active: false,
    },
    {
      message: {
        id: "mail_gh_otp",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u410",
        folder: "INBOX",
        from: { name: "GitHub", address: "noreply@github.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "[GitHub] Sudo verification code 482910",
        received_at: now - 7_200_000,
        event_class: "verification_code",
        extracted_summary: { summary_text: "OTP 482 910" },
        link_status: "linked",
        linked_platform_ids: ["acc_gh"],
        is_read: true,
        created_at: now - 7_200_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 0,
      otp_active: true,
      otp_masked_hint: "482 910",
    },
    {
      message: {
        id: "mail_cf_appeal",
        mailbox_entity_id: "mb_ops",
        remote_uid: "u409",
        folder: "INBOX",
        from: { name: "Cloudflare Trust & Safety", address: "support@cloudflare.com" },
        to_addresses: ["ops@us-core.io"],
        subject: "Ticket #CF-99214: Edge zone ownership verification update",
        received_at: now - 28_800_000,
        event_class: "appeal_update",
        link_status: "linked",
        linked_platform_ids: ["acc_cf"],
        is_read: true,
        created_at: now - 28_800_000,
      },
      channel_id: "ch_ops",
      blocked_resource_count: 0,
      otp_active: false,
    },
    {
      message: {
        id: "mail_oai_notice",
        mailbox_entity_id: "mb_personal",
        remote_uid: "u188",
        folder: "INBOX",
        from: { name: "OpenAI", address: "noreply@openai.com" },
        to_addresses: ["alex@personal.dev"],
        subject: "New API key created in your OpenAI organization",
        received_at: now - 43_200_000,
        event_class: "account_notice",
        link_status: "linked",
        linked_platform_ids: ["acc_openai"],
        is_read: true,
        created_at: now - 43_200_000,
      },
      channel_id: "ch_personal",
      blocked_resource_count: 0,
      otp_active: false,
    },
  ];
}
function getPreviewMailBody(messageId: string): MailSanitizedBodyResponse {
  const bodies: Record<string, { html: string; plain: string }> = {
    mail_figma_otp: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>Hi there,</p><p>Use the verification code below to finish setting up your <b>Figma</b> workspace for <code>ops@us-core.io</code>:</p><p style="font-size:22px;font-weight:700;letter-spacing:4px">649 218</p><p>This code expires in 10 minutes.</p></div>`,
      plain: "Use verification code 649 218 to finish setting up your Figma workspace for ops@us-core.io.",
    },
    mail_spotify_bill: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p><b>Spotify Premium Individual</b></p><p>Amount paid: <b>$11.99 USD</b> (Monthly recurring)</p><p>Payment method: Mercury Visa •••• 4821</p><p>Next renewal date: <b>2027-01-09</b></p></div>`,
      plain: "Spotify Premium Individual receipt: $11.99 / mo on Mercury Visa 4821, next renewal 2027-01-09.",
    },
    mail_gh_otp: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>Your GitHub Enterprise sudo verification code is <b>482 910</b>.</p></div>`,
      plain: "Your GitHub Enterprise sudo verification code is 482 910.",
    },
    mail_cf_appeal: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>Your Cloudflare Enterprise zone verification ticket #CF-99214 has been received and assigned to Trust &amp; Safety.</p></div>`,
      plain: "Cloudflare ticket #CF-99214 received.",
    },
    mail_oai_notice: {
      html: `<div style="font-family:sans-serif;line-height:1.6"><p>A new scoped API key was created in your OpenAI organization.</p></div>`,
      plain: "A new scoped API key was created in your OpenAI organization.",
    },
  };
  const hit = bodies[messageId] ?? { html: "<p>Message preview</p>", plain: "Message preview" };
  return {
    message_id: messageId,
    sanitized_html: hit.html,
    plain_preview: hit.plain,
    blocked_resource_count: messageId === "mail_spotify_bill" ? 1 : 0,
    blocked_items: messageId === "mail_spotify_bill" ? [{ kind: "remote_image", count: 1 }] : [],
    extracted_signals: { otp_present: messageId.includes("otp"), confirm_links_redacted: [], ticket_numbers: [], error_codes: [] },
    sanitized_html_sha256: "preview_sha256",
    remote_image_count: messageId === "mail_spotify_bill" ? 1 : 0,
  };
}
