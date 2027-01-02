// Anchor Vault CH-02 冻结契约类型（前端真源镜像，1:1 对齐 Rust 后端）。
// 真源：src-tauri/src/core/entities.rs + src-tauri/src/ipc.rs + schemas/ch02/*.schema.json。
// 本文件由 P1A-FE-STORE 工单生成/手写核对：禁止手写漂移，字段变更先改 schemas/ 与 Rust DTO。
// Zero-Outbound：本文件仅为类型声明，绝不发起网络与持久化调用。

export const CONTRACT_VERSION = "ch02.1" as const;
export type ContractVersion = typeof CONTRACT_VERSION;

export type EntityId = string;
export type GroupId = string;
export type BlobId = string;
export type TimestampMs = number;

export type Actor =
  "human" |
  "agent" |
  "import" |
  "migration" |
  "system";

export type SourceTag =
  "manual" |
  "rule" |
  "assistant" |
  "import" |
  "migration" |
  "system";

export type RiskStatus =
  "normal" |
  "expiring" |
  "appealing" |
  "banned" |
  "risk_hold" |
  "archived";

export type RiskSourceStatus =
  "banned" |
  "risk_hold";

export type SecretKind =
  "password" |
  "totp_secret" |
  "backup_codes" |
  "api_key" |
  "oauth_token" |
  "private_key" |
  "session_state" |
  "pan" |
  "cvv" |
  "security_answer" |
  "verification_code" |
  "password_pattern";

export interface SecretRef {
  kind: SecretKind;
  cold_blob_id: string;
  hint?: string;
}

export interface ColdBlobRef {
  blob_id: string;
  byte_len: number;
  mime?: string;
  created_at: number;
}

export interface RiskPropagation {
  source_entity_id: string;
  source_status: RiskSourceStatus;
  weight: number;
  propagated_at: number;
  reason?: string;
}

export type ServiceType =
  "cloud_servers" |
  "ai_compute" |
  "finance_payments" |
  "dev_ops" |
  "subscriptions" |
  "network_proxies" |
  "social_custom";

export type SubscriptionCycle =
  "monthly" |
  "quarterly" |
  "yearly" |
  "one_time" |
  "unknown";

export interface Subscription {
  plan?: string;
  amount_minor?: number;
  currency?: string;
  cycle?: SubscriptionCycle;
  store_region_lock?: string;
  renew_at?: number;
  note?: string;
}

export type FingerprintAlgo =
  "latin_v1" |
  "cjk_zh_v1" |
  "cjk_ja_v1" |
  "fallback_sha256_v1";

export type SubjectType =
  "natural_person" |
  "company";

export type DocumentType =
  "passport" |
  "drivers_license" |
  "residence_card" |
  "brp" |
  "ein" |
  "national_id" |
  "other";

export interface DocumentRef {
  document_type: DocumentType;
  last4: string;
  issuing_region?: string;
  expires_on?: string;
  scan_ref?: ColdBlobRef;
}

export interface AddressSnapshot {
  address_id?: string;
  country_code: string;
  region_code?: string;
  admin_area?: string;
  city?: string;
  line1?: string;
  line2?: string;
  postal_code: string;
  fingerprint: string;
  fingerprint_algo?: FingerprintAlgo;
  captured_at: number;
}

export interface SecurityQuestion {
  question: string;
  answer_ref: SecretRef;
}

export type MailProtocol =
  "imap" |
  "pop3" |
  "jmap" |
  "microsoft_graph" |
  "google_gmail" |
  "cloudflare_worker" |
  "none";

export type MailOnlineStatus =
  "unknown" |
  "online" |
  "offline" |
  "auth_failed" |
  "disabled";

export interface MailChannel {
  protocol: MailProtocol;
  proxy_node_id?: string;
  credential_ref?: SecretRef;
  last_sync_at?: number;
  online_status?: MailOnlineStatus;
}

export interface ServerEntry {
  host: string;
  ssh_user: string;
  port?: number;
  os?: string;
  region_code?: string;
  ssh_key_id?: string;
}

export interface IdentityAttributes {
  chinese_name?: string;
  first_name?: string;
  last_name?: string;
  subject_type: SubjectType;
  date_of_birth?: string;
  incorporation_date?: string;
  nationality?: string;
  primary_address_id?: string;
  documents?: DocumentRef[];
  notes?: string;
}

export interface AddressAttributes {
  label?: string;
  country_code: string;
  region_code?: string;
  admin_area?: string;
  city?: string;
  line1?: string;
  line2?: string;
  postal_code: string;
  fingerprint?: string;
  fingerprint_algo?: FingerprintAlgo;
  is_default_billing?: boolean;
  notes?: string;
}

export type CardBrand =
  "visa" |
  "mastercard" |
  "amex" |
  "unionpay" |
  "jcb" |
  "discover" |
  "other";

export type CardStatus =
  "active" |
  "expiring" |
  "frozen" |
  "cancelled" |
  "archived";

export interface CardAttributes {
  label?: string;
  holder_identity_id?: string;
  brand: CardBrand;
  last4: string;
  pan_ref?: SecretRef;
  expiry_month?: number;
  expiry_year?: number;
  cvv_ref?: SecretRef;
  billing_address_id: string;
  bin_country?: string;
  currency?: string;
  status?: CardStatus;
  notes?: string;
}

export type PhoneLineType = "physical_sim" | "esim" | "voip";

export type LineType =
  "physical_sim" |
  "esim" |
  "voip" |
  "unknown";

export interface Money {
  amount_minor: number;
  currency: string;
}

export interface PhoneAttributes {
  country_code: string;
  number_digits: string;
  number_formatted?: string;
  carrier?: string;
  line_type?: LineType;
  phone_line_type?: PhoneLineType;
  monthly_fee?: Money;
  owner_identity_id?: string;
  notes?: string;
}

export type EmailLoginMethod =
  "password" |
  "passkey" |
  "yubikey" |
  "oauth_google" |
  "oauth_github" |
  "oauth_apple" |
  "unknown";

export interface EmailAttributes {
  address: string;
  provider?: string;
  login_method?: EmailLoginMethod;
  recovery_email?: string;
  recovery_phone?: string;
  totp_secret_ref?: SecretRef;
  backup_codes_ref?: SecretRef;
  session_state_ref?: SecretRef;
  owner_identity_id?: string;
  mail_channel?: MailChannel;
  notes?: string;
}

export type ProxyProtocol =
  "socks5" |
  "http" |
  "wireguard" |
  "other";

export type ProxyStatus =
  "active" |
  "degraded" |
  "offline" |
  "retired";

export interface ProxyNodeAttributes {
  name: string;
  host?: string;
  port?: number;
  protocol: ProxyProtocol;
  username_ref?: SecretRef;
  password_ref?: SecretRef;
  full_uri_ref?: SecretRef;
  asn?: number;
  asn_org?: string;
  region_code?: string;
  target_postal_code?: string;
  group_id?: string;
  status?: ProxyStatus;
  egress_private_ip_blocked?: boolean;
  notes?: string;
}

export type ContainerKind =
  "chrome_profile" |
  "firefox_profile" |
  "safari_container" |
  "adspower" |
  "other";

export type ContainerStatus =
  "active" |
  "burned" |
  "retired";

export interface EntityCookieTtlSummary {
  domain_count: number;
  cookie_count: number;
  expired_count: number;
  expiring_soon_count: number;
  session_only_count: number;
  earliest_expires_at?: TimestampMs;
}

export interface BrowserContainerAttributes {
  label: string;
  container_kind?: ContainerKind;
  profile_hint?: string;
  fingerprint_hash?: string;
  group_id?: string;
  status?: ContainerStatus;
  session_state_ref?: SecretRef;
  cookie_ttl_summary?: EntityCookieTtlSummary;
  notes?: string;
}

export type PlatformLoginMethod =
  "password" |
  "google" |
  "github" |
  "apple" |
  "passkey" |
  "sso" |
  "unknown";

export type PlatformAccountStatus =
  "active" |
  "expiring" |
  "appealing" |
  "banned" |
  "risk_hold" |
  "archived";

export interface PlatformAccountAttributes {
  platform_name: string;
  service_type: ServiceType;
  login_url?: string;
  login_method?: PlatformLoginMethod;
  primary_email_id?: string;
  handle?: string;
  password_ref?: SecretRef;
  password_hint?: string;
  totp_secret_ref?: SecretRef;
  backup_codes_ref?: SecretRef;
  security_questions?: SecurityQuestion[];
  registration_identity_id?: string;
  registration_address_snapshot?: AddressSnapshot;
  registration_postal_code?: string;
  registration_ip_snapshot_id?: string;
  registered_at?: number;
  container_id?: string;
  status?: PlatformAccountStatus;
  subscription?: Subscription;
  session_state_ref?: SecretRef;
  cookie_ttl_summary?: EntityCookieTtlSummary;
  notes?: string;
}

export type CloudApiExportFormat =
  "json" |
  "env" |
  "mcp" |
  "raw";

export interface CloudAccountAttributes {
  console_url: string;
  account_id?: string;
  tenancy_id?: string;
  root_credential_ref?: SecretRef;
  iam_credential_refs?: SecretRef[];
  mfa_recovery_refs?: SecretRef[];
  api_export_format?: CloudApiExportFormat;
  api_export_ref?: ColdBlobRef;
  servers?: ServerEntry[];
  notes?: string;
}

export type SshAlgorithm =
  "ed25519" |
  "rsa4096" |
  "rsa2048" |
  "ecdsa_p256";

export interface SshKeyAttributes {
  algorithm: SshAlgorithm;
  public_key: string;
  fingerprint: string;
  private_key_ref?: SecretRef;
  comment?: string;
  created_at?: number;
}

export type EntityType =
  "identity" |
  "address" |
  "card" |
  "phone" |
  "email" |
  "proxy_node" |
  "browser_container" |
  "platform_account" |
  "cloud_account" |
  "ssh_key";

export type EntityAttributes =
  (IdentityAttributes & { kind: "identity" }) |
  (AddressAttributes & { kind: "address" }) |
  (CardAttributes & { kind: "card" }) |
  (PhoneAttributes & { kind: "phone" }) |
  (EmailAttributes & { kind: "email" }) |
  (ProxyNodeAttributes & { kind: "proxy_node" }) |
  (BrowserContainerAttributes & { kind: "browser_container" }) |
  (PlatformAccountAttributes & { kind: "platform_account" }) |
  (CloudAccountAttributes & { kind: "cloud_account" }) |
  (SshKeyAttributes & { kind: "ssh_key" });

export interface Group {
  id: string;
  name: string;
  cross_group_isolation: boolean;
  sort_order?: number;
  created_at: number;
  updated_at?: number;
}

export interface Entity {
  id: string;
  entity_type: EntityType;
  display_name: string;
  region_code?: string;
  group_ids?: string[];
  status: RiskStatus;
  risk_propagation?: RiskPropagation[];
  tags?: string[];
  attributes: EntityAttributes;
  created_at: number;
  updated_at: number;
  archived_at?: number;
}

export type EdgeRelation =
  "owns" |
  "uses" |
  "registered_with" |
  "billed_to" |
  "recovery_of" |
  "bound_to" |
  "same_address" |
  "same_ip_cidr" |
  "same_container" |
  "ssh_fingerprint_match" |
  "member_of_group" |
  "subscription_of" |
  "appeal_of" |
  "derived_from" |
  "custom";

export interface EdgeMetadata {
  registration_at?: number;
  note?: string;
  weight?: number;
  source?: SourceTag;
}

export interface Edge {
  id: string;
  from_entity_id: string;
  to_entity_id: string;
  relation: EdgeRelation;
  group_id?: string;
  first_seen_at?: number;
  last_seen_at?: number;
  metadata?: EdgeMetadata;
  risk_propagation?: RiskPropagation[];
  created_at: number;
}

export interface EntitiesMeta {
  vault_id?: string;
  generated_at?: number;
  address_fingerprint_algo?: FingerprintAlgo;
}

export interface EntitiesDocument {
  schema_version?: string;
  meta?: EntitiesMeta;
  groups?: Group[];
  entities?: Entity[];
  edges?: Edge[];
}

export type MailEventClass =
  "verification_code" |
  "security_alert" |
  "billing_receipt" |
  "appeal_update" |
  "account_notice" |
  "marketing" |
  "other";

export type MailLinkStatus =
  "linked" |
  "pending" |
  "ignored" |
  "unmatched";

export type MailRiskFlag =
  "tracking_pixel" |
  "remote_image" |
  "suspicious_link" |
  "spoofed_sender";

export interface MailFrom {
  address: string;
  name?: string;
}

export interface ExtractedSummary {
  summary_text?: string;
  merchant?: string;
  amount_minor?: number;
  currency?: string;
  event_at?: number;
}

export interface MailAttachment {
  filename: string;
  mime?: string;
  byte_len: number;
  cold_blob_id: string;
}

export interface MailMessage {
  id: string;
  mailbox_entity_id: string;
  remote_uid: string;
  folder?: string;
  from?: MailFrom;
  to_addresses?: string[];
  subject: string;
  received_at: number;
  event_class: MailEventClass;
  extracted_summary?: ExtractedSummary;
  verification_code_ref?: SecretRef;
  verification_expires_at?: number;
  raw_eml_ref?: ColdBlobRef;
  body_text_ref?: ColdBlobRef;
  attachments?: MailAttachment[];
  linked_platform_ids?: string[];
  link_status: MailLinkStatus;
  risk_flags?: MailRiskFlag[];
  is_read: boolean;
  labels?: string[];
  created_at: number;
}

export type NetworkType =
  "residential_isp" |
  "business_isp" |
  "datacenter" |
  "proxy" |
  "mobile" |
  "unknown";

export type IpSource =
  "registration" |
  "appeal" |
  "login" |
  "health_check" |
  "manual" |
  "import";

export interface IpSnapshot {
  id: string;
  exact_ip: string;
  cidr: string;
  asn?: number;
  asn_org?: string;
  network_type: NetworkType;
  risk_score: number;
  country_code: string;
  region_code?: string;
  city?: string;
  postal_code?: string;
  captured_at: number;
  source: IpSource;
  proxy_node_id?: string;
  bound_platform_ids?: string[];
  bound_registration_draft_ids?: string[];
  created_at: number;
}

export type UsageAction =
  "private_copy" |
  "reveal" |
  "ssh_sign" |
  "totp_copy" |
  "password_copy" |
  "card_pan_copy" |
  "cvv_copy" |
  "address_copy" |
  "phone_copy" |
  "email_copy" |
  "field_restore" |
  "export";

export type UsageKind =
  "usage" |
  "copy" |
  "private_copy" |
  "reveal" |
  "ssh_sign" |
  "totp_copy" |
  "otp_copy" |
  "field_restore" |
  "export" |
  "audit" |
  "system";

export type UsageContext =
  "overview" |
  "vault" |
  "registration" |
  "mail_hub" |
  "graph" |
  "console" |
  "system";

export interface UsageEvent {
  id: string;
  action: UsageAction;
  kind?: UsageKind;
  target_entity_id: string;
  target_field?: string;
  platform_id?: string;
  group_id?: string;
  context: UsageContext;
  occurred_at: number;
  session_id?: string;
  detail?: string;
}

export type ChangeSource =
  "manual_edit" |
  "bulk_import" |
  "graph_rebind" |
  "migration" |
  "ai_proposal" |
  "field_restore";

export interface FieldHistoryEntry {
  id: string;
  entity_id: string;
  field_path: string;
  old_value_masked?: string;
  new_value_masked?: string;
  old_value_ref?: ColdBlobRef;
  new_value_ref?: ColdBlobRef;
  change_source: ChangeSource;
  actor: Actor;
  changed_at: number;
  batch_id?: string;
  restored_from_id?: string;
  note?: string;
}

export type AppealLogType =
  "appeal" |
  "local_audit";

export type AppealStatus =
  "open" |
  "awaiting_reply" |
  "resolved" |
  "rejected" |
  "closed";

export type AuditChannel =
  "email" |
  "web_form" |
  "chat" |
  "phone" |
  "internal" |
  "mcp";

export type AppealLang =
  "en" |
  "zh-CN";

export type AppealTone =
  "calm" |
  "firm" |
  "urgent";

export interface AppealTimelineEntry {
  at: number;
  actor: Actor;
  channel: AuditChannel;
  summary: string;
  attachment_ref?: ColdBlobRef;
}

export interface AppealTemplate {
  lang?: AppealLang;
  tone?: AppealTone;
}

export interface AppealLog {
  id: string;
  log_type: AppealLogType;
  platform_entity_id?: string;
  error_code?: string;
  ticket_no?: string;
  status: AppealStatus;
  opened_at: number;
  closed_at?: number;
  timeline: AppealTimelineEntry[];
  template?: AppealTemplate;
  sensitive_audit: boolean;
  related_usage_event_ids?: string[];
  summary?: string;
  notes?: string;
  created_at: number;
}

export type DraftStatus =
  "draft" |
  "ready" |
  "submitted" |
  "promoted" |
  "discarded";

export type FormMode =
  "basic" |
  "full";

export type AssetType =
  "email" |
  "phone" |
  "ip_container" |
  "identity" |
  "card" |
  "billing_address";

export type RiskTier =
  "low" |
  "medium" |
  "high";

export type PasswordMode =
  "pattern" |
  "random" |
  "manual";

export interface ChecklistSlot {
  checked: boolean;
  asset_id?: string;
  is_temporary?: boolean;
  source?: SourceTag;
}

export interface Checklist {
  email: ChecklistSlot;
  phone: ChecklistSlot;
  ip_container: ChecklistSlot;
  identity: ChecklistSlot;
  card: ChecklistSlot;
  billing_address: ChecklistSlot;
}

export interface DraftField {
  key: string;
  value_masked?: string;
  value_ref?: SecretRef;
  source: SourceTag;
  locked?: boolean;
}

export interface TempAsset {
  temp_id: string;
  asset_type: AssetType;
  label: string;
  payload_masked?: string;
  payload_ref?: ColdBlobRef;
  created_at: number;
  promoted_entity_id?: string;
}

export interface Receipt {
  confirmation_no?: string;
  submitted_at?: number;
  notes?: string;
  screenshot_ref?: ColdBlobRef;
}

export interface PasswordPolicy {
  mode?: PasswordMode;
  pattern_note?: string;
}

export interface RegistrationDraft {
  id: string;
  title: string;
  target_platform_name: string;
  platform_entity_id?: string;
  status: DraftStatus;
  checklist: Checklist;
  form_mode: FormMode;
  fields?: DraftField[];
  password_policy?: PasswordPolicy;
  temp_assets?: TempAsset[];
  receipt?: Receipt;
  risk_tier?: RiskTier;
  promoted_entity_id?: string;
  created_at: number;
  updated_at: number;
}

export interface TableDocument<T> {
  schema_version?: string;
  items?: T[];
}

export interface PageRequest {
  cursor?: string;
  limit?: number;
}

export interface Page<T> {
  items: T[];
  next_cursor?: string;
  total: number;
}

export interface EntityQuery {
  entity_type?: EntityType;
  group_id?: string;
  region_code?: string;
  status?: RiskStatus;
  text?: string;
  include_archived?: boolean;
  only_archived?: boolean;
  page?: PageRequest;
}

export interface EdgeQuery {
  entity_id: string;
  depth?: number;
  relations?: EdgeRelation[];
  page?: PageRequest;
}

export interface MailMessageQuery {
  mailbox_entity_id?: string;
  link_status?: MailLinkStatus;
  event_class?: MailEventClass;
  page?: PageRequest;
}

export interface IpSnapshotQuery {
  platform_entity_id?: string;
  cidr?: string;
  page?: PageRequest;
}

export interface UsageEventQuery {
  target_entity_id?: string;
  action?: UsageAction;
  kind?: UsageKind;
  context?: UsageContext;
  from?: number;
  to?: number;
  page?: PageRequest;
}

export interface FieldHistoryQuery {
  entity_id?: string;
  field_path?: string;
  page?: PageRequest;
}

export interface AppealLogQuery {
  platform_entity_id?: string;
  status?: AppealStatus;
  log_type?: AppealLogType;
  page?: PageRequest;
}

export interface RegistrationDraftQuery {
  status?: DraftStatus;
  page?: PageRequest;
}

export interface EntitySummary {
  id: string;
  entity_type: EntityType;
  display_name: string;
  region_code?: string;
  status: RiskStatus;
  group_ids?: string[];
  risk_weight_max: number;
  updated_at: number;
}

export interface RiskSummary {
  max_weight: number;
  sources?: RiskPropagation[];
}

export interface EntityDetail {
  entity: Entity;
  edges?: Edge[];
  risk: RiskSummary;
}

export interface EdgeNeighborhood {
  center_id: string;
  depth: number;
  entities?: EntitySummary[];
  edges?: Edge[];
}

export interface RiskBuckets {
  normal?: number;
  expiring?: number;
  appealing?: number;
  banned?: number;
  risk_hold?: number;
  archived?: number;
}

export type MutationDomain =
  "entities" |
  "graph" |
  "risk" |
  "staging" |
  "shred_receipts" |
  "mail" |
  "cookie_ttl" |
  "overview";

export interface MutationReceipt {
  revision: number;
  domains: MutationDomain[];
  affected_entity_ids: string[];
  primary_entity_id?: string;
  summary?: string;
}

export interface OverviewConflictItem {
  id: string;
  category: string;
  label: string;
  severity: string;
  source_entity_ids: string[];
  affected_entity_ids: string[];
}

export interface CookieTtlAlertItem {
  entity_id: string;
  entity_type: EntityType;
  display_name: string;
  expired_count: number;
  expiring_soon_count: number;
  session_only_count: number;
  earliest_expires_at?: number;
}

export interface OverviewSnapshot {
  entity_counts?: Record<string, number>;
  risk_buckets?: RiskBuckets;
  usage_pulse_60d?: number[];
  recent_usage?: UsageEvent[];
  cross_group_conflicts?: number;
  conflict_items?: OverviewConflictItem[];
  cookie_ttl_alerts?: CookieTtlAlertItem[];
}

export interface MailHubSnapshot {
  mailbox_count?: number;
  unread_count?: number;
  pending_link_count?: number;
  last_sync_at?: number;
}

export interface VaultSecurityStatus {
  contract_version: string;
  schema_version?: number;
  sqlcipher_version?: string;
  sqlite_version: string;
  cipher_integrity?: boolean;
  hot_store: string;
  cold_store: string;
  locked: boolean;
  dev_mode: boolean;
  sqlcipher_wal: boolean;
  envelope_version?: number;
  argon2_params?: Argon2Params;
  outbound_connections: number;
  envelope_status: EnvelopeStatus;
  csp_connect_src: string;
  network_policy: string;
}

export interface DatabaseInitResult {
  schema_version: number;
  sqlcipher_version: string;
}

export interface AddressFingerprintRequest {
  country_code: string;
  address: string;
}

export interface AddressFingerprintResponse {
  algo: string;
  normalized: string;
  fingerprint: string;
}

export interface UpsertEntityRequest {
  id?: string;
  display_name: string;
  region_code?: string;
  group_ids?: string[];
  status?: RiskStatus;
  tags?: string[];
  attributes: EntityAttributes;
  change_source?: ChangeSource;
  note?: string;
}

export interface DeleteEntityRequest {
  entity_id: string;
  reason?: string;
  hard_delete?: boolean;
}

export interface DeleteEntityResponse {
  entity_id: string;
  archived_at?: number;
  purged: boolean;
  affected_edge_count: number;
  receipt?: MutationReceipt;
}

export interface RestoreEntityRequest {
  entity_id: string;
  restore_status?: RiskStatus;
}

export interface UpsertEdgeRequest {
  id?: string;
  from_entity_id: string;
  to_entity_id: string;
  relation: EdgeRelation;
  group_id?: string;
  metadata?: EdgeMetadata;
}

export interface DeleteEdgeRequest {
  edge_id: string;
  reason?: string;
}

export interface DeleteEdgeResponse {
  edge_id: string;
  deleted: boolean;
  receipt?: MutationReceipt;
}

export interface RebindEdgeRequest {
  edge_id: string;
  new_from_entity_id?: string;
  new_to_entity_id?: string;
  new_relation?: EdgeRelation;
  group_id?: string;
  note?: string;
}

export interface RebindEdgeResponse {
  edge: Edge;
  history_entry: FieldHistoryEntry;
  receipt?: MutationReceipt;
}

export interface RollbackFieldRequest {
  history_id: string;
  note?: string;
}

export interface RollbackFieldResponse {
  entity: Entity;
  history_entry: FieldHistoryEntry;
  receipt?: MutationReceipt;
}

export interface SaveRegistrationDraftRequest {
  id?: string;
  title: string;
  target_platform_name: string;
  platform_entity_id?: string;
  status?: DraftStatus;
  checklist: Checklist;
  form_mode: FormMode;
  fields?: DraftField[];
  password_policy?: PasswordPolicy;
  temp_assets?: TempAsset[];
  receipt?: Receipt;
  risk_tier?: RiskTier;
}

export interface RegistrationWaiverToken {
  kind: string;
  hold_ms: number;
  confirmed_at?: number;
}

export interface CommitRegistrationRequest {
  draft_id: string;
  promote_temp_asset_ids?: string[];
  archive_remaining_temp_assets: boolean;
  group_id?: string;
  ip_snapshot?: IpSnapshot;
  note?: string;
  waiver_tokens?: RegistrationWaiverToken[];
}

export interface CommitRegistrationResponse {
  draft: RegistrationDraft;
  platform_entity: Entity;
  created_edges?: Edge[];
  archived_temp_entity_ids?: string[];
  receipt?: MutationReceipt;
}

export type StagingSource =
  "parser" |
  "imap" |
  "mcp" |
  "ide" |
  "import" |
  "sync_conflict" |
  "coding_shield";

export type StagingAction =
  "create" |
  "update" |
  "merge" |
  "archive";

export type StagingStatus =
  "pending" |
  "approved" |
  "rejected";

export type ColdBlobPointerField =
  "pan_ref" |
  "cvv_ref" |
  "password_ref" |
  "totp_secret_ref" |
  "backup_codes_ref" |
  "session_state_ref" |
  "private_key_ref" |
  "root_credential_ref" |
  "iam_credential_ref" |
  "mfa_recovery_ref" |
  "api_export_ref" |
  "mail_credential_ref" |
  "proxy_username_ref" |
  "proxy_password_ref" |
  "proxy_full_uri_ref" |
  "identity_scan_ref" |
  "security_answer_ref" |
  "verification_code_ref" |
  "raw_eml_ref" |
  "body_text_ref" |
  "attachment_content_ref";

export type AllowedMetadataFieldPath =
  "display_name" |
  "region_code" |
  "status" |
  "tags" |
  "group_ids" |
  "attributes.label" |
  "attributes.notes" |
  "attributes.chinese_name" |
  "attributes.first_name" |
  "attributes.last_name" |
  "attributes.subject_type" |
  "attributes.date_of_birth" |
  "attributes.incorporation_date" |
  "attributes.nationality" |
  "attributes.primary_address_id" |
  "attributes.country_code" |
  "attributes.region_code" |
  "attributes.admin_area" |
  "attributes.city" |
  "attributes.line1" |
  "attributes.line2" |
  "attributes.postal_code" |
  "attributes.is_default_billing" |
  "attributes.holder_identity_id" |
  "attributes.brand" |
  "attributes.last4" |
  "attributes.expiry_month" |
  "attributes.expiry_year" |
  "attributes.billing_address_id" |
  "attributes.bin_country" |
  "attributes.currency" |
  "attributes.status" |
  "attributes.number_digits" |
  "attributes.number_formatted" |
  "attributes.carrier" |
  "attributes.line_type" |
  "attributes.owner_identity_id" |
  "attributes.address" |
  "attributes.provider" |
  "attributes.login_method" |
  "attributes.recovery_email" |
  "attributes.recovery_phone" |
  "attributes.mail_channel.protocol" |
  "attributes.mail_channel.proxy_node_id" |
  "attributes.mail_channel.online_status" |
  "attributes.name" |
  "attributes.host" |
  "attributes.port" |
  "attributes.protocol" |
  "attributes.asn" |
  "attributes.asn_org" |
  "attributes.target_postal_code" |
  "attributes.group_id" |
  "attributes.container_kind" |
  "attributes.profile_hint" |
  "attributes.fingerprint_hash" |
  "attributes.platform_name" |
  "attributes.service_type" |
  "attributes.login_url" |
  "attributes.primary_email_id" |
  "attributes.handle" |
  "attributes.password_hint" |
  "attributes.registration_identity_id" |
  "attributes.registration_postal_code" |
  "attributes.registration_ip_snapshot_id" |
  "attributes.registered_at" |
  "attributes.container_id" |
  "attributes.console_url" |
  "attributes.account_id" |
  "attributes.tenancy_id" |
  "attributes.api_export_format" |
  "attributes.algorithm" |
  "attributes.public_key" |
  "attributes.fingerprint" |
  "attributes.comment";

export type StagingFieldPatchOp =
  "set" |
  "clear";

export type MetadataPatchValue = boolean | number | string;

export interface StagingFieldPatch {
  field_path: AllowedMetadataFieldPath;
  op: StagingFieldPatchOp;
  value?: MetadataPatchValue;
}

export interface StagingColdBlobSlot {
  pointer_field: ColdBlobPointerField;
  secret_ref?: SecretRef;
  cold_blob_ref?: ColdBlobRef;
}

export interface StagingEntityItem {
  item_id: string;
  action: StagingAction;
  target_entity_id?: string;
  expected_target_revision?: string;
  entity_type: EntityType;
  display_name?: string;
  region_code?: string;
  group_ids?: string[];
  status?: RiskStatus;
  tags?: string[];
  attributes?: EntityAttributes;
  field_patches?: StagingFieldPatch[];
  cold_blob_refs?: StagingColdBlobSlot[];
}

export interface StagingEdgeItem {
  item_id: string;
  action: StagingAction;
  target_edge_id?: string;
  expected_target_revision?: string;
  from_entity_id: string;
  to_entity_id: string;
  relation: EdgeRelation;
  group_id?: string;
  metadata?: EdgeMetadata;
}

export interface StagingPayload {
  entity_items?: StagingEntityItem[];
  edge_items?: StagingEdgeItem[];
  note?: string;
}

export interface StagingDiffSummary {
  total_items: number;
  entity_creates?: number;
  entity_updates?: number;
  entity_merges?: number;
  entity_archives?: number;
  edge_changes?: number;
  changed_fields?: string[];
  cold_blob_pointer_count?: number;
  summary_text?: string;
  warnings?: string[];
  sync_conflict?: SyncConflictDetail;
}

export interface StagingProposal {
  id: string;
  source: StagingSource;
  actor: Actor;
  target_entity_id?: string;
  expected_target_revision?: string;
  action: StagingAction;
  payload: StagingPayload;
  diff_summary: StagingDiffSummary;
  status: StagingStatus;
  created_at: number;
  resolved_at?: number;
  resolved_by?: string;
}

export interface ListStagingQuery {
  status?: StagingStatus;
  source?: StagingSource;
  target_entity_id?: string;
  page?: PageRequest;
}

export interface StagingSelection {
  entity_item_ids?: string[];
  edge_item_ids?: string[];
}

export type ResolveStagingAction =
  "approve" |
  "reject";

export interface ResolveStagingRequest {
  proposal_id: string;
  action: ResolveStagingAction;
  selection?: StagingSelection;
  expected_target_revision?: string;
  resolved_by?: string;
  note?: string;
  conflict_resolutions?: SyncConflictFieldChoice[];
}

export interface ResolveStagingResponse {
  proposal: StagingProposal;
  applied_entity_ids?: string[];
  applied_edge_ids?: string[];
  remaining_items: number;
  receipt?: MutationReceipt;
}

export type RiskSeverityTier =
  "ok" |
  "warn" |
  "err";

export interface RiskPropagationReport {
  target_entity_id: string;
  max_weight: number;
  tier: RiskSeverityTier;
  cross_group_conflict: boolean;
  implicit_link_count: number;
  sources?: RiskPropagation[];
  affected_entity_ids?: string[];
  reasons?: string[];
}

export interface PreflightScoreRequest {
  target_platform_name: string;
  group_id?: string;
  candidate_entity_ids?: string[];
  cidr?: string;
  address_fingerprint?: string;
}

export interface PreflightCandidateScore {
  entity_id: string;
  entity_type: EntityType;
  tier: RiskSeverityTier;
  score: number;
  linked_count: number;
  cross_group_conflict: boolean;
  reasons?: string[];
}

export interface PreflightScoreResponse {
  overall_tier: RiskSeverityTier;
  overall_score: number;
  candidates?: PreflightCandidateScore[];
  blocked_reasons?: string[];
  warnings?: string[];
}

export type GraphNodeRiskState =
  "ok" |
  "taint" |
  "shadow" |
  "conflict";

export interface GraphProjectionNode {
  id: string;
  label: string;
  entity_type: EntityType;
  status: RiskStatus;
  risk_state: GraphNodeRiskState;
  risk_weight: number;
  group_ids?: string[];
  region_code?: string;
  degree: number;
  sensitive: boolean;
  detail: string;
}

export interface GraphProjectionEdge {
  id: string;
  source: string;
  target: string;
  relation: EdgeRelation;
  risk_state: GraphNodeRiskState;
  group_id?: string;
  cross_group_conflict: boolean;
  implicit_link: boolean;
}

export interface GraphProjectionGroup {
  id: string;
  name: string;
  cross_group_isolation: boolean;
  member_count: number;
}

export interface GraphProjectionResponse {
  nodes?: GraphProjectionNode[];
  edges?: GraphProjectionEdge[];
  groups?: GraphProjectionGroup[];
  tainted_node_count: number;
  shadow_edge_count: number;
  conflict_edge_count: number;
}

export type EnvelopeStatus =
  "uninitialized" |
  "dev_migration_needed" |
  "locked" |
  "unlocked" |
  "integrity_unchecked";

export interface Argon2Params {
  memory_kib: number;
  iterations: number;
  parallelism: number;
}

export type PassphraseStrengthLevel =
  "weak" |
  "medium" |
  "strong" |
  "very_strong";

export interface PassphraseStrengthReport {
  level: PassphraseStrengthLevel;
  score: number;
  length: number;
  char_classes: number;
  meets_minimum: boolean;
  warnings: string[];
}

export interface RecoverySlot {
  slot_id: string;
  kind: string;
  enabled: boolean;
  wrapped_root_key_b64?: string;
}

export interface CheckPassphraseStrengthRequest {
  passphrase: string;
}

export interface CheckPassphraseStrengthResponse {
  report: PassphraseStrengthReport;
  requires_weak_ack: boolean;
  min_length_met: boolean;
}

export interface ForgeMasterKeyRequest {
  passphrase: string;
  confirm_weak_ack: boolean;
  strength_check?: PassphraseStrengthReport;
  migrate_dev_vault: boolean;
  recovery_slot?: RecoverySlot;
  argon2_params?: Argon2Params;
}

export interface ForgeMasterKeyResponse {
  forged: boolean;
  envelope_version: number;
  envelope_status: EnvelopeStatus;
  argon2_params: Argon2Params;
  migrated_from_dev: boolean;
  recovery_phrase_words?: string[];
  recovery_slots?: RecoverySlot[];
}

export interface UnlockVaultRequest {
  passphrase: string;
}

export interface VaultEnvelopeProbeResponse {
  envelope_status: EnvelopeStatus;
  locked: boolean;
  dev_mode: boolean;
  db_exists: boolean;
  envelope_exists: boolean;
  envelope_version?: number;
  argon2_params?: Argon2Params;
  recovery_slot_kinds?: string[];
  failed_attempts: number;
  retry_after_secs: number;
  cipher_integrity_checked: boolean;
  integrity_detail?: string;
}

export interface UnlockVaultResult {
  unlocked: boolean;
  envelope_status: EnvelopeStatus;
  failed_attempts: number;
  retry_after_secs: number;
  message?: string;
}

export interface LockVaultResult {
  locked: boolean;
  envelope_status: EnvelopeStatus;
  zeroized: boolean;
}

export type IpcErrorCode =
  "not_implemented" |
  "invalid_argument" |
  "not_found" |
  "conflict" |
  "crypto_locked" |
  "rate_limited" |
  "validation_failed" |
  "storage" |
  "forbidden" |
  "internal";

export interface IpcError {
  code: IpcErrorCode;
  message: string;
  detail?: string;
}

export type MailMessagesDocument = TableDocument<MailMessage>;
export type IpSnapshotsDocument = TableDocument<IpSnapshot>;
export type UsageEventsDocument = TableDocument<UsageEvent>;
export type FieldHistoryDocument = TableDocument<FieldHistoryEntry>;
export type AppealLogsDocument = TableDocument<AppealLog>;
export type RegistrationDraftsDocument = TableDocument<RegistrationDraft>;

// ---- P1A 批 1 增量补漏 DTO（与后端 P1A-BE-CORE 严格同步；Rust ipc.rs 落地后以其为准） ----
export interface RecordUsageEventRequest {
  action?: UsageAction;
  kind?: UsageKind;
  target_entity_id: string;
  target_field?: string;
  platform_id?: string;
  group_id?: string;
  context: UsageContext;
  occurred_at?: TimestampMs;
  session_id?: string;
  detail?: string;
}

export interface SealSecretRequest {
  kind: SecretKind;
  plaintext: string;
  hint?: string;
}

export interface RevealSecretRequest {
  cold_blob_id: BlobId;
  target_entity_id?: string;
  target_field?: string;
}

export interface RevealSecretResponse {
  cold_blob_id: BlobId;
  plaintext: string;
}

export interface UpsertGroupRequest {
  id?: string;
  name: string;
  cross_group_isolation: boolean;
  sort_order?: number;
}

export interface CreateStagingProposalRequest {
  source: StagingSource;
  actor: Actor;
  target_entity_id?: string;
  expected_target_revision?: string;
  action: StagingAction;
  payload: StagingPayload;
  diff_summary?: StagingDiffSummary;
}

// ---- P1B 信封锁屏 / 口令轮换 / 隐私剪贴板 / 安全偏好（1:1 对齐 src-tauri/src/ipc.rs） ----

export interface RotatePassphraseRequest {
  current_passphrase: string;
  new_passphrase: string;
  confirm_weak_ack: boolean;
  strength_check?: PassphraseStrengthReport;
}

export interface RotatePassphraseResponse {
  rotated: boolean;
  envelope_version: number;
  envelope_status: EnvelopeStatus;
  failed_attempts: number;
  retry_after_secs: number;
}

export interface SecurityPrefs {
  idle_lock_minutes: number;
  clipboard_ttl_secs: number;
  lock_on_suspend: boolean;
}

export interface PrivateCopyRequest {
  text?: string;
  cold_blob_id?: string;
  target_entity_id?: string;
  target_field?: string;
  action?: UsageAction;
  kind?: UsageKind;
  context?: UsageContext;
  ttl_secs?: number;
}

export interface PrivateCopyResponse {
  copied: boolean;
  sha256: string;
  ttl_secs: number;
  usage_event_id?: string;
}

export interface ActivityHeartbeatResponse {
  last_activity_ms: number;
  idle_lock_minutes: number;
  locked: boolean;
}

// ---- Phase 2A · 批 1 邮箱中枢 / 通道 / 阅读器 / 零明文 OTP（1:1 对齐 src-tauri/src/ipc.rs） ----

export type MailChannelProtocol =
  "imap_readonly" |
  "proton_bridge" |
  "eml_import" |
  "gmail_oauth2" |
  "outlook_oauth2" |
  "cloudflare_worker";

export type MailChannelTlsMode =
  "implicit_tls" |
  "starttls" |
  "none";

export type MailChannelSyncStatus =
  "idle" |
  "syncing" |
  "ok" |
  "error" |
  "disabled";

export interface MailChannelRecord {
  id: EntityId;
  mailbox_entity_id: EntityId;
  protocol: MailChannelProtocol;
  host?: string;
  port?: number;
  tls_mode: MailChannelTlsMode;
  username?: string;
  credential_ref?: SecretRef;
  proxy_node_id?: EntityId;
  folder: string;
  uidvalidity?: number;
  last_uid: number;
  sync_status: MailChannelSyncStatus;
  last_sync_at?: TimestampMs;
  last_error?: string;
  cache_days: number;
  channel_version: number;
  cred_format_version: number;
  cred_version: number;
  reauth_required: boolean;
  oauth_client_id?: string;
  oauth_redirect_uri?: string;
  worker_endpoint_url?: string;
  created_at: TimestampMs;
  updated_at: TimestampMs;
}

export type MailChannelsDocument = TableDocument<MailChannelRecord>;

export interface MailChannelView {
  channel: MailChannelRecord;
  mailbox_address: string;
  mailbox_group_ids: string[];
  proxy_name?: string;
  proxy_missing_warning: boolean;
  proxy_egress_private_ip_blocked: boolean;
  bound_account_count: number;
}

export interface UpsertMailChannelRequest {
  id?: string;
  mailbox_entity_id: string;
  protocol: MailChannelProtocol;
  host?: string;
  port?: number;
  tls_mode: MailChannelTlsMode;
  username?: string;
  secret_plaintext?: string;
  credential_ref?: SecretRef;
  proxy_node_id?: string;
  folder?: string;
  cache_days?: number;
  expected_channel_version?: number;
  oauth_client_id?: string;
  oauth_client_secret?: string;
  oauth_redirect_uri?: string;
  worker_endpoint_url?: string;
}

export interface DeleteMailChannelRequest {
  channel_id: string;
  expected_channel_version?: number;
}

export interface DeleteMailChannelResponse {
  deleted: boolean;
  channel_id: string;
  receipt?: MutationReceipt;
}

export interface SyncMailChannelRequest {
  channel_id: string;
  max_messages?: number;
}

export interface SyncMailChannelResponse {
  channel_id: string;
  channel_version: number;
  fetched_count: number;
  inserted_count: number;
  uidvalidity_reset: boolean;
  sync_status: MailChannelSyncStatus;
  last_sync_at: number;
  last_error?: string;
  receipt?: MutationReceipt;
}

export interface ImportEmlRequest {
  mailbox_entity_id: string;
  channel_id?: string;
  filename?: string;
  raw_eml_text?: string;
  raw_eml_base64?: string;
}

export interface ImportEmlResponse {
  message: MailMessage;
  blocked_resource_count: number;
  has_otp: boolean;
  duplicate: boolean;
  receipt?: MutationReceipt;
}

export interface MailSearchQuery {
  mailbox_entity_id?: string;
  channel_id?: string;
  link_status?: MailLinkStatus;
  event_class?: MailEventClass;
  search_text?: string;
  otp_within_hours?: number;
  include_marketing?: boolean;
  include_deleted?: boolean;
  page?: PageRequest;
}

export interface MailMessageListItem {
  message: MailMessage;
  channel_id?: string;
  blocked_resource_count: number;
  deleted_at?: number;
  otp_active: boolean;
  otp_masked_hint?: string;
}

export interface GetMailSanitizedBodyRequest {
  message_id: string;
}

export interface MailBlockedResource {
  kind: string;
  count: number;
}

export interface MailExtractedSignals {
  otp_present: boolean;
  otp_blob_id?: string;
  otp_expires_at?: number;
  otp_masked_hint?: string;
  confirm_links_redacted: string[];
  ticket_numbers: string[];
  error_codes: string[];
  merchant?: string;
  amount_minor?: number;
  currency?: string;
  detected_domain?: string;
}

export interface MailSanitizedBodyResponse {
  message_id: string;
  sanitized_html: string;
  plain_preview: string;
  blocked_resource_count: number;
  blocked_items: MailBlockedResource[];
  extracted_signals: MailExtractedSignals;
  sanitized_html_sha256: string;
  remote_image_count: number;
}

export interface MarkMailReadRequest {
  message_id: string;
  is_read: boolean;
}

export interface SoftDeleteMailRequest {
  message_id: string;
  deleted: boolean;
}

export interface SoftDeleteMailResponse {
  message_id: string;
  deleted_at?: number;
  receipt?: MutationReceipt;
}

export interface CreateAppealFromMailRequest {
  message_id: string;
  platform_entity_id?: string;
  ticket_no?: string;
  error_code?: string;
  summary?: string;
}

export interface DiscoverUnmanagedMailRequest {
  mailbox_entity_id?: string;
  create_proposals: boolean;
}

export interface UnmanagedMailCandidate {
  message_id: string;
  mailbox_entity_id: string;
  detected_domain: string;
  suggested_platform_name: string;
  event_class: MailEventClass;
  merchant?: string;
  amount_minor?: number;
  currency?: string;
  summary_text?: string;
  already_staged: boolean;
}

export interface DiscoverUnmanagedMailResponse {
  candidates: UnmanagedMailCandidate[];
  created_proposals: StagingProposal[];
}

export interface GetActiveMailOtpRequest {
  mailbox_entity_id?: string;
}

export interface MailOtpBannerDto {
  session_epoch: number;
  message_id: string;
  mailbox_entity_id: string;
  mailbox_address: string;
  from_address: string;
  from_name?: string;
  masked_code: string;
  cold_blob_id: string;
  received_at: number;
  expires_at: number;
}

export interface ListMailboxAccountsRequest {
  mailbox_entity_id?: string;
}

export interface MailboxBoundAccountSummary {
  entity_id: string;
  display_name: string;
  entity_type: EntityType;
  status: RiskStatus;
  group_ids: string[];
  risk_weight_max: number;
  updated_at: number;
  relation_kind: string;
}

// ---- Phase 2A · 批 2 本地工具 / Ollama 探活 / 习惯公式与抗撞库校验 ----

export type LocalToolKind =
  "audit" |
  "ip" |
  "history" |
  "risk" |
  "mail_scan";

export type LocalToolSeverity = "ok" | "warn" | "err";

export interface LocalToolRequest {
  tool: LocalToolKind;
  argument?: string;
  create_proposals?: boolean;
}

export interface LocalToolFinding {
  dimension: string;
  title: string;
  detail: string;
  severity: LocalToolSeverity;
  entity_id?: string;
  entity_type?: EntityType;
  jump_page?: string;
}

export interface LocalToolResponse {
  tool: LocalToolKind;
  latency_ms: number;
  summary: string;
  findings: LocalToolFinding[];
  created_proposal_ids: string[];
  raw_lines: string[];
}

export type OllamaProbeStatus = "online" | "offline";

export interface ProbeOllamaResponse {
  status: OllamaProbeStatus;
  endpoint: string;
  latency_ms: number;
  fallback_mode: string;
  message: string;
}

export type ConsoleDegradeTier =
  "local_rules" |
  "template_fallback" |
  "hitl_guided" |
  "refused";

export type ConsoleActionKind =
  "prefill_register" |
  "diagnose_error" |
  "preflight_guidance" |
  "security_audit" |
  "isolation_advisory" |
  "unknown";

export interface ConsoleRunRequest {
  prompt: string;
  session_id?: string;
  route_mode?: string;
  target_platform_name?: string;
  target_group_id?: string;
  current_slots?: Record<string, string>;
}

export interface ConsoleDiffItem {
  slot_key: string;
  label: string;
  old_value: string;
  new_value: string;
  new_entity_id?: string;
}

export interface ConsoleRunResponse {
  schema_version: string;
  action: ConsoleActionKind;
  degrade_tier: ConsoleDegradeTier;
  ollama_status: OllamaProbeStatus;
  redacted_count: number;
  airgap_payload_preview: string;
  trace_steps: string[];
  summary: string;
  diffs: ConsoleDiffItem[];
  can_inject: boolean;
}

export interface PasswordPatternSummary {
  id: string;
  name: string;
  template_ref: SecretRef;
  template_masked_hint: string;
  is_default: boolean;
  min_length: number;
  min_char_classes: number;
  hmac_version: string;
  backfill_completed: boolean;
  created_at: number;
  updated_at: number;
}

export interface UpsertPasswordPatternRequest {
  id?: string;
  name: string;
  template_plaintext: string;
  is_default: boolean;
  min_length?: number;
  min_char_classes?: number;
}

export interface GeneratePatternPasswordRequest {
  pattern_id?: string;
  site_name: string;
  target_entity_id?: string;
  seal_to_cold?: boolean;
}

export interface GeneratePatternPasswordResponse {
  generated_password: string;
  length: number;
  char_classes: number;
  collision_rerolls: number;
  hmac_version: string;
  sealed_ref?: SecretRef;
}

export interface CheckPasswordCollisionRequest {
  candidate_password: string;
  exclude_entity_id?: string;
}

export interface CheckPasswordCollisionResponse {
  collides: boolean;
  matched_entity_ids: string[];
  hmac_version: string;
  backfill_completed: boolean;
}

export interface BackfillPasswordHmacResponse {
  scanned_blobs: number;
  inserted_fingerprints: number;
  backfill_completed: boolean;
  hmac_version: string;
  receipt?: MutationReceipt;
}

// ---- Phase 2B · Batch 1 OAuth2 邮箱授权 / 单次受控代理远图拉取（1:1 对齐 src-tauri/src/ipc.rs） ----

export interface MailOAuthStartRequest {
  mailbox_entity_id: string;
  channel_id?: string;
  protocol: MailChannelProtocol;
  client_id: string;
  client_secret?: string;
  proxy_node_id?: string;
  redirect_uri?: string;
  use_loopback_listener?: boolean;
  folder?: string;
  cache_days?: number;
}

export interface MailOAuthStartResponse {
  session_epoch: number;
  state: string;
  authorize_url: string;
  redirect_uri: string;
  expires_at: number;
  loopback_listening: boolean;
}

export interface MailOAuthCompleteRequest {
  state: string;
  callback_url: string;
  channel_id?: string;
  mailbox_entity_id?: string;
  proxy_node_id?: string;
  client_id?: string;
  client_secret?: string;
  folder?: string;
  cache_days?: number;
}

export interface MailOAuthCompleteResponse {
  channel: MailChannelView;
  session_epoch: number;
  cred_version: number;
  receipt?: MutationReceipt;
}

export interface MailOAuthLoopbackStatusRequest {
  state: string;
}

export interface MailOAuthLoopbackStatusResponse {
  state: string;
  received: boolean;
  callback_url?: string;
  error?: string;
}

export interface MailOAuthRefreshRequest {
  channel_id: string;
}

export interface MailOAuthRefreshResponse {
  channel_id: string;
  cred_version: number;
  reauth_required: boolean;
  refreshed_at: number;
  receipt?: MutationReceipt;
}

export interface FetchMailRemoteImagesRequest {
  message_id: string;
  proxy_node_id?: string;
  expected_sanitized_html_sha256?: string;
}

export interface FetchedMailRemoteImage {
  slot_index: number;
  mime: string;
  data_uri: string;
  width: number;
  height: number;
  byte_len: number;
  total_frame_pixels: number;
}

export interface MailRemoteImageFailure {
  slot_index: number;
  reason: string;
}

export interface FetchMailRemoteImagesResponse {
  session_epoch: number;
  message_id: string;
  sanitized_html_sha256: string;
  images: FetchedMailRemoteImage[];
  failed_slots: MailRemoteImageFailure[];
  total_bytes: number;
  total_frame_pixels: number;
}

// ---- Phase 2B · Batch 2 无盘 SSH 工坊 / 白名单扫盘与防 TOCTOU 粉碎 / 全局粘贴编译 ----

export type ShredReceiptStatus =
  "ready" |
  "shredding" |
  "shredded" |
  "shred_failed";

export interface ScanWhitelistRoot {
  id: EntityId;
  canonical_path: string;
  label?: string;
  enabled: boolean;
  last_scanned_at?: TimestampMs;
  created_at: TimestampMs;
  updated_at: TimestampMs;
}

export interface ShredReceipt {
  id: EntityId;
  whitelist_root_id: EntityId;
  canonical_path: string;
  volume_serial: number;
  file_index_hi: number;
  file_index_lo: number;
  file_sha256: string;
  entity_id: EntityId;
  cold_blob_id: BlobId;
  status: ShredReceiptStatus;
  created_at: TimestampMs;
  updated_at: TimestampMs;
  shredded_at?: TimestampMs;
  error_message?: string;
  recoverable_valid?: boolean;
  invalid_reason?: string;
}

export type ShredReceiptsDocument = TableDocument<ShredReceipt>;

export interface GenerateSshKeyRequest {
  algorithm: SshAlgorithm;
  display_name: string;
  comment?: string;
  group_ids?: string[];
  region_code?: string;
  notes?: string;
  create_entity?: boolean;
}

export interface GenerateSshKeyResponse {
  session_epoch: number;
  algorithm: SshAlgorithm;
  public_key: string;
  fingerprint: string;
  private_key_ref: SecretRef;
  entity?: Entity;
  receipt?: MutationReceipt;
}

export interface SshSignRequest {
  ssh_key_entity_id: string;
  namespace: string;
  payload_base64: string;
}

export interface SshSignResponse {
  ssh_key_entity_id: string;
  algorithm: SshAlgorithm;
  fingerprint: string;
  signature_armored: string;
}

export interface AddScanWhitelistRootRequest {
  path: string;
  label?: string;
}

export interface RemoveScanWhitelistRootRequest {
  root_id: string;
}

export interface RemoveScanWhitelistRootResponse {
  root_id: string;
  removed: boolean;
  receipt?: MutationReceipt;
}

export interface ScanWhitelistRequest {
  root_ids?: string[];
}

export type ScanFindingKind =
  "ssh_private_key" |
  "env_secret" |
  "json_credential" |
  "storage_state" |
  "pem_key" |
  "other";

export interface ScanCredentialFinding {
  finding_id: string;
  whitelist_root_id: string;
  canonical_path: string;
  relative_path: string;
  file_size: number;
  file_sha256: string;
  volume_serial: number;
  file_index_hi: number;
  file_index_lo: number;
  kind: ScanFindingKind;
  suggested_entity_type: EntityType;
  suggested_display_name: string;
  masked_preview: string;
  key_names: string[];
  already_staged?: boolean;
}

export interface ScanWhitelistResponse {
  scanned_roots: number;
  scanned_files: number;
  skipped_entries: string[];
  findings: ScanCredentialFinding[];
}

export interface StageScannedFileSelection {
  whitelist_root_id: string;
  canonical_path: string;
  expected_file_sha256: string;
  group_id?: string;
  display_name?: string;
}

export interface StageScannedFilesRequest {
  selections: StageScannedFileSelection[];
}

export interface StageScannedFilesResponse {
  proposal: StagingProposal;
  staged_count: number;
  receipt?: MutationReceipt;
}

export interface ListShredReceiptsQuery {
  status?: ShredReceiptStatus;
}

export interface ExecuteShredRequest {
  receipt_id: string;
  confirm_irreversible: boolean;
}

export interface ExecuteShredResponse {
  receipt: ShredReceipt;
  disclosure: string;
  mutation_receipt?: MutationReceipt;
}

export interface CompilePasteRequest {
  raw_text: string;
  target_entity_id?: string;
  target_group_id?: string;
  now_secs?: number;
}

export type PasteFormatKind =
  "mail_onboarding" |
  "vps_ssh" |
  "env_secrets" |
  "json_credentials" |
  "playwright_storage_state" |
  "unknown";

export interface PasteExtractedField {
  key: string;
  label: string;
  masked_value: string;
  sensitive: boolean;
}

export interface CookieTtlSummary {
  total_cookies: number;
  valid_persistent_count: number;
  session_only_count: number;
  expired_count: number;
  expiring_soon_count?: number;
  soonest_expires_at_secs?: number;
  domains: string[];
}

export interface PastePrefillHint {
  platform_name?: string;
  account_identifier?: string;
  email_address?: string;
  host?: string;
  port?: number;
  username?: string;
  otp_hint?: string;
  service_type?: ServiceType;
  login_url?: string;
  domain?: string;
}

export interface CompilePasteResponse {
  session_epoch: number;
  format: PasteFormatKind;
  confidence: number;
  summary: string;
  slot_id?: string;
  slot_expires_at?: number;
  fields: PasteExtractedField[];
  cookie_ttl?: CookieTtlSummary;
  suggested_entity_type?: EntityType;
  suggested_display_name?: string;
  prefill?: PastePrefillHint;
}

export interface CommitPasteSlotRequest {
  slot_id: string;
  target_entity_id?: string;
  group_id?: string;
  display_name?: string;
  create_staging_proposal?: boolean;
}

export interface CommitPasteSlotResponse {
  proposal?: StagingProposal;
  updated_entity?: Entity;
  sealed_blob_ids: string[];
  receipt?: MutationReceipt;
}

// ---- Phase 3A · 主权密钥 / 30 步快照 / .avbackup / 冷块 GC / 防锁定导出 / <300KB 离线 HTML 胶囊 ----

export type EnvelopeFormatVersion = 1 | 2;

export type BiometricStatus =
  | "available_enrolled"
  | "available_not_enrolled"
  | "hardware_unavailable"
  | "disabled_no_dpapi";

export interface VaultEnvelopeInfo {
  format_version: EnvelopeFormatVersion;
  generation: number;
  has_recovery_slot: boolean;
  has_pending_rekey: boolean;
  biometric_status: BiometricStatus;
  pending_generation?: number;
  argon2_params?: Argon2Params;
}

export interface RecoveryPhraseWordAnswer {
  position: number;
  word: string;
}

export interface RecoveryPhraseChallenge {
  challenge_id: string;
  word_positions: number[];
  min_display_secs: number;
  expires_at_ms?: number;
  answers: RecoveryPhraseWordAnswer[];
}

export interface VaultRotateMasterKeyRequest {
  current_passphrase: string;
  new_passphrase: string;
  confirm_weak_ack: boolean;
  strength_check?: PassphraseStrengthReport;
  recovery_challenge?: RecoveryPhraseChallenge;
  create_pre_snapshot: boolean;
}

export interface VaultRotateMasterKeyResponse {
  rotated: boolean;
  envelope_info: VaultEnvelopeInfo;
  envelope_status: EnvelopeStatus;
  pre_snapshot_id?: string;
  recovery_phrase_words: string[];
}

export interface VaultUnlockWithRecoveryRequest {
  recovery_phrase: string;
  new_passphrase?: string;
  confirm_weak_ack?: boolean;
  strength_check?: PassphraseStrengthReport;
}

export type SnapshotKind =
  "manual" |
  "auto" |
  "pre_migration" |
  "pre_rekey";

export interface SnapshotRecordDto {
  id: string;
  generation: number;
  kind: SnapshotKind;
  schema_version: number;
  file_name: string;
  db_sha256: string;
  referenced_blob_count: number;
  envelope_path: string;
  size_bytes: number;
  created_at: number;
}

export interface CreateSnapshotRequest {
  kind: SnapshotKind;
  label?: string;
}

export interface CreateSnapshotResponse {
  snapshot: SnapshotRecordDto;
  pruned_snapshot_ids: string[];
  retained_count: number;
  cipher_integrity_ok: boolean;
}

export interface ListSnapshotsResponse {
  snapshots: SnapshotRecordDto[];
  max_retained: number;
}

export interface RollbackSnapshotRequest {
  snapshot_id: string;
  master_password: string;
  confirm_overwrite: boolean;
}

export interface RollbackSnapshotResponse {
  rolled_back: boolean;
  snapshot_id: string;
  restored_generation: number;
  restored_schema_version: number;
  safety_pre_snapshot_id?: string;
  cipher_integrity_ok: boolean;
}

export interface ExportAvBackupRequest {
  output_path: string;
  master_password: string;
  include_cold_blobs: boolean;
}

export interface ExportAvBackupResponse {
  output_path: string;
  generation: number;
  schema_version: number;
  db_sha256: string;
  blob_count: number;
  total_bytes: number;
  cipher_integrity_ok: boolean;
}

export interface RestoreAvBackupRequest {
  backup_path: string;
  passphrase?: string;
  recovery_phrase?: string;
  target_vault_dir?: string;
  confirm_replace: boolean;
}

export interface RestoreAvBackupResponse {
  restored: boolean;
  generation: number;
  schema_version: number;
  restored_blob_count: number;
  recast_device_id?: string;
  cipher_integrity_ok: boolean;
}

export interface RunColdGcResponse {
  scanned_blobs: number;
  kept_by_root_set: number;
  kept_by_grace_24h: number;
  deleted_blobs: number;
  aborted_reason?: string;
  reclaimed_bytes: number;
}

export type PortableArchiveFormat =
  "json_bundle" |
  "csv_table" |
  "zip_archive";

export interface ExportPortableArchiveRequest {
  output_path: string;
  format: PortableArchiveFormat;
  master_password: string;
  include_secrets: boolean;
  include_archived: boolean;
  group_ids: string[];
}

export interface ExportPortableArchiveResponse {
  output_path: string;
  format: PortableArchiveFormat;
  entity_count: number;
  edge_count: number;
  secret_fields_exported: number;
  size_bytes: number;
  sha256: string;
}

export interface CapsuleExcludedSensitiveCounts {
  mail_messages: number;
  mail_otp_codes: number;
  ssh_private_keys: number;
  session_states: number;
  totp_seeds_omitted: number;
  other_restricted_blobs: number;
}

export interface ExportOfflineCapsuleRequest {
  output_path: string;
  master_password: string;
  capsule_passphrase: string;
  include_totp_seeds: boolean;
  allowed_fields_preview: string[];
  group_ids: string[];
  preview_only: boolean;
}

export interface ExportOfflineCapsuleResponse {
  output_path: string;
  size_bytes: number;
  entity_count: number;
  totp_included: boolean;
  excluded_sensitive_counts: CapsuleExcludedSensitiveCounts;
  csp_script_sha256: string;
  allowed_fields_applied: string[];
  under_300kb_budget: boolean;
}

export interface PrepareRotationChallengeResponse {
  challenge_id: string;
  word_positions: number[];
  min_display_secs: number;
  expires_at_ms: number;
  recovery_phrase_words: string[];
}

// ---- Phase 3B · 原生系统文件/目录对话框 + 5 步导入向导 + .avdelta 增量同步与冲突 Diff ----

export type SyncConflictKind = "field_edit" | "delete_vs_edit";

export interface SyncConflictFieldDiff {
  field: string;
  local_value?: string;
  remote_value?: string;
  sensitive: boolean;
  local_secret_ref?: SecretRef;
  remote_secret_ref?: SecretRef;
  local_cold_blob_ref?: ColdBlobRef;
  remote_cold_blob_ref?: ColdBlobRef;
}

export interface SyncConflictDetail {
  entity_id: string;
  display_name: string;
  remote_device_id: string;
  remote_device_name: string;
  remote_updated_at: number;
  base_version: number;
  local_version: number;
  conflict_kind: SyncConflictKind;
  field_diffs: SyncConflictFieldDiff[];
}

export type SyncConflictChoiceMode = "keep_local" | "use_remote" | "manual_value";

export interface SyncConflictFieldChoice {
  field: string;
  choice: SyncConflictChoiceMode;
  manual_value?: string;
}

export interface FileDialogFilter {
  name: string;
  extensions: string[];
}

export interface PickFileRequest {
  title?: string;
  default_dir?: string;
  filters?: FileDialogFilter[];
}

export interface SaveFileRequest {
  title?: string;
  default_dir?: string;
  default_file_name?: string;
  default_extension?: string;
  filters?: FileDialogFilter[];
}

export interface PickFolderRequest {
  title?: string;
  default_dir?: string;
}

export interface PickPathResponse {
  path?: string;
  cancelled: boolean;
}

export interface RevealInFolderRequest {
  path: string;
}

export interface RevealInFolderResponse {
  revealed: boolean;
  canonical_path: string;
}

export type ImportSourceFormat =
  "csv" |
  "onepassword_1pux" |
  "bitwarden_json" |
  "chrome_csv" |
  "keepass_kdbx" |
  "proton_pass_json";

export type ImportTargetField =
  "ignore" |
  "entity_type" |
  "display_name" |
  "platform_name" |
  "login_url" |
  "username" |
  "email" |
  "password" |
  "totp_secret" |
  "notes" |
  "group_name" |
  "card_brand" |
  "card_number" |
  "card_last4" |
  "card_expiry" |
  "card_cvv" |
  "holder_name" |
  "address_country" |
  "address_region" |
  "address_city" |
  "address_line1" |
  "address_line2" |
  "address_postal_code" |
  "identity_name" |
  "identity_first_name" |
  "identity_last_name" |
  "identity_dob" |
  "identity_nationality" |
  "phone_number" |
  "status_hint";

export interface ImportColumnMapping {
  source_column: string;
  target_field: ImportTargetField;
}

export interface ImportSampleRow {
  row_number: number;
  cells: Record<string, string>;
}

export interface ImportProbeRequest {
  file_path: string;
  format_hint?: ImportSourceFormat;
  passphrase?: string;
  key_file_path?: string;
}

export interface ImportProbeResponse {
  detected_format: ImportSourceFormat;
  columns: string[];
  suggested_mappings: ImportColumnMapping[];
  sample_rows: ImportSampleRow[];
  total_rows: number;
  warnings: string[];
  requires_passphrase: boolean;
}

export interface ImportPreviewRequest {
  file_path: string;
  format: ImportSourceFormat;
  column_mappings: ImportColumnMapping[];
  default_group_id?: string;
  passphrase?: string;
  key_file_path?: string;
}

export interface ImportEntityBreakdown {
  accounts: number;
  cards: number;
  addresses: number;
  identities: number;
  groups_to_create: number;
}

export type ImportClusterKind =
  "exact_duplicate" |
  "same_account_diff_password" |
  "same_address_diff_person";

export type ImportConflictPolicy =
  "skip" |
  "keep_new_push_history" |
  "create_separate" |
  "overwrite" |
  "merge";

export interface ImportClusterItem {
  cluster_id: string;
  kind: ImportClusterKind;
  suggested_policy: ImportConflictPolicy;
  high_risk: boolean;
  summary: string;
  existing_entity_id?: string;
  existing_display_name?: string;
  row_numbers: number[];
}

export interface ImportClusterSummary {
  exact_duplicate_count: number;
  same_account_diff_password_count: number;
  same_address_diff_person_count: number;
  items: ImportClusterItem[];
}

export interface ImportPreviewRow {
  row_number: number;
  entity_type: EntityType;
  display_name: string;
  masked_summary: string;
  group_name?: string;
  splits_address: boolean;
  splits_card: boolean;
  splits_identity: boolean;
  cluster_id?: string;
  cluster_kind?: ImportClusterKind;
  will_create_count: number;
  will_update_count: number;
}

export type ImportErrorCode =
  "missing_required_field" |
  "invalid_card_number" |
  "invalid_expiry" |
  "invalid_email" |
  "invalid_address" |
  "unsupported_record" |
  "conflict_rejected" |
  "validation_failed" |
  "storage_error";

export interface ImportRowFailure {
  row_number: number;
  field_name: string;
  error_code: ImportErrorCode;
  message: string;
  suggestion: string;
  masked_row_preview: Record<string, string>;
}

export interface ImportPreviewResponse {
  total_rows: number;
  valid_rows: number;
  invalid_rows: number;
  entity_breakdown: ImportEntityBreakdown;
  clusters: ImportClusterSummary;
  preview_items: ImportPreviewRow[];
  validation_errors: ImportRowFailure[];
}

export interface ImportCommitRequest {
  file_path: string;
  format: ImportSourceFormat;
  column_mappings: ImportColumnMapping[];
  default_group_id?: string;
  cluster_policies: Record<string, ImportConflictPolicy>;
  row_overrides: Record<string, ImportConflictPolicy>;
  excluded_row_numbers: number[];
  passphrase?: string;
  key_file_path?: string;
}

export interface ImportCommitResponse {
  batch_id: string;
  created_count: number;
  updated_count: number;
  skipped_count: number;
  failed_count: number;
  failed_rows: ImportRowFailure[];
  undo_deadline_ms: number;
  mutation_receipt?: MutationReceipt;
}

export type ImportBatchStatus =
  "committed" |
  "rolled_back" |
  "partial_rollback";

export interface ImportBatchSummaryDto {
  id: string;
  source_format: ImportSourceFormat;
  status: ImportBatchStatus;
  created_count: number;
  updated_count: number;
  skipped_count: number;
  failed_count: number;
  created_at: number;
  rolled_back_at?: number;
  can_rollback: boolean;
}

export interface ListImportBatchesResponse {
  batches: ImportBatchSummaryDto[];
}

export interface ImportRollbackBatchRequest {
  batch_id: string;
}

export interface ImportRollbackBatchResponse {
  batch_id: string;
  status: ImportBatchStatus;
  reverted_created: number;
  reverted_updated: number;
  skipped_modified_after_import: number;
  skipped_has_dependents: number;
  already_rolled_back: boolean;
  mutation_receipt?: MutationReceipt;
}

export interface ExportFailedImportCsvRequest {
  batch_id?: string;
  failed_rows?: ImportRowFailure[];
  output_path: string;
}

export interface ExportFailedImportCsvResponse {
  output_path: string;
  row_count: number;
  size_bytes: number;
}

export interface WriteImportTemplateRequest {
  output_path: string;
}

export interface WriteImportTemplateResponse {
  output_path: string;
  size_bytes: number;
}

export interface SyncConfigDto {
  enabled: boolean;
  sync_folder_path?: string;
  device_id: string;
  device_name: string;
  device_public_key_b64: string;
  exclude_mail_messages: boolean;
  last_export_seq: number;
  last_sync_at_ms?: number;
  webdav_enabled?: boolean;
  webdav_endpoint?: string;
  webdav_username?: string;
  webdav_has_password?: boolean;
  webdav_tls_pinned_sha256?: string;
}

export interface UpdateSyncConfigRequest {
  enabled?: boolean;
  sync_folder_path?: string;
  clear_sync_folder?: boolean;
  device_name?: string;
  exclude_mail_messages?: boolean;
  webdav_enabled?: boolean;
  webdav_endpoint?: string;
  webdav_username?: string;
  webdav_password?: string;
  clear_webdav_password?: boolean;
  webdav_tls_pinned_sha256?: string;
}

export interface LanPairSessionDto {
  pair_token: string;
  device_id: string;
  device_name: string;
  public_key_b64: string;
  public_key_fingerprint: string;
  pairing_uri: string;
  created_at_ms: number;
  expires_at_ms: number;
  ttl_secs: number;
}

export interface ConfirmLanPairRequest {
  pair_token: string;
  peer_device_id: string;
  peer_device_name: string;
  peer_public_key_b64: string;
  verified_fingerprint: string;
}

export interface ExportAutofillIndexRequest {
  output_path?: string;
}

export interface ExportAutofillIndexResponse {
  output_path: string;
  vault_id: string;
  generation: number;
  entry_count: number;
  size_bytes: number;
  max_bytes: number;
  exported_at_ms: number;
}

export interface SyncPeerDto {
  device_id: string;
  device_name: string;
  public_key_b64: string;
  trusted: boolean;
  last_verified_seq: number;
  last_verified_hash?: string;
  fork_quarantined: boolean;
  pending_count: number;
  updated_at: number;
}

export interface ListSyncPeersResponse {
  peers: SyncPeerDto[];
}

export interface TrustSyncPeerRequest {
  device_id: string;
  trusted: boolean;
  clear_fork_quarantine?: boolean;
}

export interface SyncDeltaExportResponse {
  exported_seq: number;
  delta_file_name?: string;
  delta_hash?: string;
  op_count: number;
  blob_count: number;
  skipped_no_changes: boolean;
}

export interface SyncScanApplyResponse {
  applied_deltas: number;
  applied_ops: number;
  conflicts_staged: number;
  pending_out_of_order: number;
  pending_missing_blobs: number;
  fork_quarantined_peers: number;
  duplicates_ignored: number;
  untrusted_peers_discovered: number;
  mutation_receipt?: MutationReceipt;
}

export interface SyncConflictEntityIdsResponse {
  entity_ids: string[];
}


// === Anchor Vault v0.8 R6.1 (v6.0 Foundation Types) ===

export type CurrencyCode =
  | "CNY"
  | "USD"
  | "JPY"
  | "EUR"
  | "HKD"
  | "GBP"
  | "SGD"
  | "AUD"
  | "CAD"
  | "CHF"
  | "KRW"
  | "TWD";

/** 档案默认币种 5 锚定集合（严格匹配 `0007_v6_schema.sql` profiles.default_currency CHECK）。 */
export type ProfileBaseCurrencyCode = "CNY" | "USD" | "JPY" | "EUR" | "HKD";

export type ExtFieldsMap = Record<string, string | number | boolean>;

export type BaseAssetCategory = "profiles" | "payments" | "contacts" | "essentials";

export type ServiceDomain =
  | "workspace"
  | "commerce"
  | "media"
  | "finance"
  | "social"
  | "infrastructure";

export type BuiltinServiceSubcategory =
  | "ai"
  | "productivity"
  | "learning"
  | "docs"
  | "shopping"
  | "local_life"
  | "travel"
  | "ticketing"
  | "video"
  | "music"
  | "games"
  | "reading"
  | "banking"
  | "payments_app"
  | "investing"
  | "billing"
  | "messaging"
  | "social_network"
  | "community"
  | "code"
  | "cloud_host"
  | "network_domain"
  | "tools";

export type ServiceSubcategory = BuiltinServiceSubcategory | (string & {});

export interface BaseAssetCategoryMeta {
  id: BaseAssetCategory;
  label_zh: string;
  label_en: string;
  order: number;
}

export interface ServiceDomainMeta {
  id: ServiceDomain;
  label_zh: string;
  label_en: string;
  order: number;
}

export interface SubcategoryMeta {
  id: ServiceSubcategory;
  domain: ServiceDomain;
  label_zh: string;
  label_en: string;
  custom?: boolean;
}

export type RegisterFieldKey =
  | "email"
  | "phone"
  | "username"
  | "password"
  | "card"
  | "billing"
  | "proxy"
  | "address"
  | "totp"
  | "backup_email"
  | "notes";

export type PlatformAuthMethod = "password" | "phone_otp" | "email_otp" | "passkey" | "oauth";

export type PlatformIdentifierType = "email" | "phone" | "username" | "email_or_phone";

export interface PlatformPasswordPolicy {
  min_length: number;
  max_length?: number;
  require_upper: boolean;
  require_lower: boolean;
  require_digit: boolean;
  require_symbol: boolean;
  allowed_symbols?: string;
  forbid_spaces?: boolean;
}

// === Anchor Vault v0.8 R6.5a (2026 平台认证与风控政策维度) ===

export type AuthParadigm =
  | "password_first"
  | "passwordless_code"
  | "phone_sms_first"
  | "passkey_default"
  | "sso_preferred";

export type MfaPolicy = "none" | "optional" | "mandatory";

export type RecoveryArtifactType =
  | "backup_codes_16"
  | "backup_codes_8"
  | "recovery_key_28"
  | "steam_r_code"
  | "recovery_contact"
  | "kyc_appeal";

export interface VerificationConstraints {
  non_voip_phone?: boolean;
  real_name_kyc?: boolean;
  immutable_login_id?: boolean;
  region_locked?: boolean;
  biometric_id_risk?: boolean;
  separate_payment_pin?: boolean;
}

export type DomainExtraFieldKey =
  | "account_region"
  | "kyc_identity_id"
  | "platform_uid"
  | "org_workspace_id"
  | "passkey_device"
  | "payment_pin";

export interface PlatformSpec {
  id: string;
  display_name: string;
  aliases: string[];
  domain: ServiceDomain;
  subcategory: ServiceSubcategory;
  brand_color: string;
  logo_svg_path: string;
  logo_viewbox?: string;
  popularity_rank: number;
  domains: string[];
  signup_url: string;
  auth_methods: PlatformAuthMethod[];
  identifier_type: PlatformIdentifierType;
  password_policy: PlatformPasswordPolicy;
  default_fields: RegisterFieldKey[];
  optional_fields: RegisterFieldKey[];
  custom?: boolean;
  /** R6.5a 2026 平台政策属性（内置 48 平台全量必填，自定义平台自动补默认） */
  primary_auth_paradigm?: AuthParadigm;
  mfa_policy?: MfaPolicy;
  recovery_artifact?: RecoveryArtifactType;
  verification_constraints?: VerificationConstraints;
  domain_extra_fields?: DomainExtraFieldKey[];
  policy_redline?: string;
}

export interface ResolvedPlatformSpec extends PlatformSpec {
  primary_auth_paradigm: AuthParadigm;
  mfa_policy: MfaPolicy;
  recovery_artifact: RecoveryArtifactType;
  verification_constraints: VerificationConstraints;
  domain_extra_fields: DomainExtraFieldKey[];
  policy_redline: string;
}

export interface ProfileMeta {
  id: string;
  name: string;
  is_default: boolean;
  default_currency: CurrencyCode;
  accent_color: string;
  ext_fields?: ExtFieldsMap;
}

export type EssentialCredentialKind = "wifi" | "device" | "pin" | "router";

export type WifiSecurityType = "WPA" | "WEP" | "nopass";

export interface EssentialCredential {
  id: string;
  profile_id: string;
  kind: EssentialCredentialKind;
  label: string;
  secret_value: string;
  pinned_home: boolean;
  updated_at: string;
  ssid?: string;
  wifi_security?: WifiSecurityType;
  hidden?: boolean;
  ext_fields?: ExtFieldsMap;
  has_secret?: boolean;
  secret_cold_blob_id?: string;
}

export type BillingCycle = "monthly" | "quarterly" | "yearly" | "one_time";

export type SubscriptionStatus = "active" | "trial" | "paused" | "canceled";

export interface SubscriptionBilling {
  id: string;
  account_id: string;
  payment_method_id?: string;
  cycle: BillingCycle;
  amount_minor: number;
  currency: CurrencyCode;
  next_renewal_at?: string;
  auto_renew: boolean;
  status: SubscriptionStatus;
  platform_id?: string;
  service_domain?: ServiceDomain;
  service_subcategory?: ServiceSubcategory;
  label?: string;
  ext_fields?: ExtFieldsMap;
}

export interface RegistrationTemplatePresetBindings {
  email_id?: string;
  phone_id?: string;
  card_id?: string;
  address_id?: string;
  proxy_id?: string;
}

export interface RegistrationTemplate {
  id: string;
  name: string;
  profile_id?: string;
  enabled_fields: RegisterFieldKey[];
  preset_bindings: RegistrationTemplatePresetBindings;
  source_account_id?: string;
  created_at?: string;
  updated_at?: string;
}

export interface AccountDomainBridge {
  platform_id?: string;
  service_domain: ServiceDomain;
  service_subcategory: ServiceSubcategory;
}

export type SecurityAuditLevel = "healthy" | "attention" | "critical";

export type SecurityAuditSeverity = "high" | "medium" | "low";

export interface SecurityAuditSignal {
  score: number;
  level: SecurityAuditLevel;
  urgent_count: number;
  top_issue_label: string;
}

export interface SecurityAuditItem {
  id: string;
  rule_id: string;
  severity: SecurityAuditSeverity;
  title: string;
  detail: string;
  entity_id?: string;
  entity_name?: string;
  action_label?: string;
}

export interface SecurityAuditAccountInput {
  id: string;
  display_name: string;
  platform_id?: string;
  profile_id?: string;
  login_identifier?: string;
  platform_name?: string;
  password_value?: string;
  password_hmac?: string;
  linked_payment_profile_id?: string;
  linked_contact_profile_id?: string;
}

export interface SecurityAuditCardInput {
  id: string;
  display_name: string;
  profile_id?: string;
  exp_year?: number;
  exp_month?: number;
  status?: string;
}

export interface SecurityAuditContext {
  accounts: SecurityAuditAccountInput[];
  cards: SecurityAuditCardInput[];
  now?: Date;
  lang?: "zh" | "en";
}

export interface SecurityAuditRule {
  id: string;
  name: string;
  evaluate: (ctx: SecurityAuditContext) => SecurityAuditItem[];
}

export interface SecurityAuditReport {
  signal: SecurityAuditSignal;
  items: SecurityAuditItem[];
  evaluated_rules: string[];
  generated_at: string;
}

export interface SubcategorySpendSummary {
  domain: ServiceDomain;
  subcategory: ServiceSubcategory;
  label_zh: string;
  label_en: string;
  monthly_minor: number;
  yearly_minor: number;
  subscription_count: number;
  share_ratio: number;
}

export interface DomainSpendSummary {
  domain: ServiceDomain;
  label_zh: string;
  label_en: string;
  monthly_minor: number;
  yearly_minor: number;
  subscription_count: number;
  share_ratio: number;
  subcategories: SubcategorySpendSummary[];
}

export interface UpcomingRenewalItem {
  subscription_id: string;
  account_id: string;
  label: string;
  platform_id?: string;
  domain: ServiceDomain;
  subcategory: ServiceSubcategory;
  payment_method_id?: string;
  next_renewal_at: string;
  days_until: number;
  original_amount_minor: number;
  original_currency: CurrencyCode;
  converted_amount_minor: number;
  target_currency: CurrencyCode;
  auto_renew: boolean;
}

export interface CardMonthlyLoad {
  payment_method_id: string;
  subscription_count: number;
  monthly_minor: number;
  yearly_minor: number;
  currency: CurrencyCode;
  subscription_ids: string[];
}

export interface BillingLedgerReport {
  target_currency: CurrencyCode;
  monthly_total_minor: number;
  yearly_total_minor: number;
  active_count: number;
  domains: DomainSpendSummary[];
  upcoming_30d: UpcomingRenewalItem[];
  card_loads: CardMonthlyLoad[];
}


// === Anchor Vault v0.8 R6.2 (SSO, Lifecycle, Masking & QuickAdd) ===

export type MaskingMode = "head_tail" | "head_only" | "full";

export type MaskFieldKind =
  | "password"
  | "cvv"
  | "pin"
  | "email"
  | "phone"
  | "card"
  | (string & {});

export type MaskFormatter = (value: string, mode: MaskingMode) => string;

export type AccountAuthMethod =
  | "password"
  | "sso"
  | "phone_otp"
  | "email_otp"
  | "passkey";

export type AccountLifecycleStatus =
  | "active"
  | "appealing"
  | "archived"
  | "deleted_upstream";

export interface BackupRecoveryCode {
  code: string;
  used: boolean;
  used_at?: string;
}

export interface QuickAddAccountRecord {
  id: string;
  profile_id: string;
  platform_id: string;
  display_name: string;
  domain: string;
  service_domain: ServiceDomain;
  service_subcategory: ServiceSubcategory;
  auth_method: AccountAuthMethod;
  auth_provider_account_id?: string;
  login_identifier?: string;
  password_value?: string;
  password_hmac?: string;
  original_login_id?: string;
  lifecycle_status: AccountLifecycleStatus;
  appeal_cooldown_until?: string;
  backup_codes?: BackupRecoveryCode[];
  payment_method_id?: string;
  linked_payment_profile_id?: string;
  linked_contact_profile_id?: string;
  totp_code?: string;
  account_region?: string;
  kyc_identity_id?: string;
  platform_uid?: string;
  org_workspace_id?: string;
  passkey_device?: string;
  recovery_key_single?: string;
  needs_credentials?: boolean;
  last_used_at: string;
  use_count: number;
  created_at: string;
}

export interface QuickAddAccountInput {
  profile_id: string;
  platform_id: string;
  display_name: string;
  domain?: string;
  service_domain?: ServiceDomain;
  service_subcategory?: ServiceSubcategory;
  auth_method: AccountAuthMethod;
  auth_provider_account_id?: string;
  login_identifier?: string;
  password_value?: string;
  totp_seed_input?: string;
  original_login_id?: string;
  backup_codes?: BackupRecoveryCode[];
  payment_method_id?: string;
  account_region?: string;
  kyc_identity_id?: string;
  platform_uid?: string;
  org_workspace_id?: string;
  passkey_device?: string;
  recovery_key_single?: string;
  needs_credentials?: boolean;
  billing?: {
    cycle: BillingCycle;
    amount_minor: number;
    currency: CurrencyCode;
    auto_renew?: boolean;
  };
}

export interface QuickSetupPayload {
  profile_name: string;
  default_currency: CurrencyCode;
  primary_contact?: string;
  masking_mode: MaskingMode;
  selected_platform_ids: string[];
}

export interface SshAgentStatusDto {
  enabled: boolean;
  endpoint: string;
  transport: string;
  vault_locked: boolean;
  active_connections: number;
}

export interface SetSshAgentEnabledRequest {
  enabled: boolean;
}

export interface ExportDiagnosticBundleRequest {
  output_path?: string;
}

export interface ExportDiagnosticBundleResponse {
  output_path: string;
  size_bytes: number;
  redacted_items_count: number;
  zero_secret_verified: boolean;
  exported_at_ms: number;
  schema_version: number;
  entity_count: number;
}
