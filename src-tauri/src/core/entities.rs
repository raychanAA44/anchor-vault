//! CH-02 七张本地真相表与全品类字段的 Rust 权威镜像。
//!
//! 与 `schemas/ch02/*.schema.json` 逐字段对齐；`attributes` 使用内部标签枚举，
//! 序列化时自动产生 `"kind": "identity"` 等判别字段。所有可选字段使用
//! `Option` + `skip_serializing_if`，避免写入 `null` 破坏 `additionalProperties: false`。

#![allow(dead_code)] // Phase 1 契约/加密骨架：查询与轮换实现接入后逐项收敛。

use serde::{Deserialize, Serialize};

pub type EntityId = String;
pub type GroupId = String;
pub type BlobId = String;
pub type TimestampMs = i64;

pub const CONTRACT_VERSION: &str = "ch02.1";

pub fn contract_version() -> String {
    CONTRACT_VERSION.to_string()
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// 公共原子类型
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    Human,
    Agent,
    Import,
    Migration,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceTag {
    Manual,
    Rule,
    Assistant,
    Import,
    Migration,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskStatus {
    Normal,
    Expiring,
    Appealing,
    Banned,
    RiskHold,
    Archived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskSourceStatus {
    Banned,
    RiskHold,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    Password,
    TotpSecret,
    BackupCodes,
    ApiKey,
    OauthToken,
    PrivateKey,
    SessionState,
    Pan,
    Cvv,
    SecurityAnswer,
    VerificationCode,
    PasswordPattern,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub kind: SecretKind,
    pub cold_blob_id: BlobId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ColdBlobRef {
    pub blob_id: BlobId,
    pub byte_len: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    pub created_at: TimestampMs,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskPropagation {
    pub source_entity_id: EntityId,
    pub source_status: RiskSourceStatus,
    pub weight: f64,
    pub propagated_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceType {
    CloudServers,
    AiCompute,
    FinancePayments,
    DevOps,
    Subscriptions,
    NetworkProxies,
    SocialCustom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionCycle {
    Monthly,
    Quarterly,
    Yearly,
    OneTime,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cycle: Option<SubscriptionCycle>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_region_lock: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renew_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FingerprintAlgo {
    LatinV1,
    CjkZhV1,
    CjkJaV1,
    FallbackSha256V1,
}

impl FingerprintAlgo {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LatinV1 => "latin_v1",
            Self::CjkZhV1 => "cjk_zh_v1",
            Self::CjkJaV1 => "cjk_ja_v1",
            Self::FallbackSha256V1 => "fallback_sha256_v1",
        }
    }
}

// ---------------------------------------------------------------------------
// 全品类字段目录（field_catalog.schema.json）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectType {
    NaturalPerson,
    Company,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentType {
    Passport,
    DriversLicense,
    ResidenceCard,
    Brp,
    Ein,
    NationalId,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentRef {
    pub document_type: DocumentType,
    pub last4: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuing_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_ref: Option<ColdBlobRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_id: Option<EntityId>,
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line2: Option<String>,
    pub postal_code: String,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_algo: Option<FingerprintAlgo>,
    pub captured_at: TimestampMs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityQuestion {
    pub question: String,
    pub answer_ref: SecretRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailProtocol {
    Imap,
    Pop3,
    Jmap,
    MicrosoftGraph,
    GoogleGmail,
    CloudflareWorker,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailOnlineStatus {
    Unknown,
    Online,
    Offline,
    AuthFailed,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailChannel {
    pub protocol: MailProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online_status: Option<MailOnlineStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerEntry {
    pub host: String,
    pub ssh_user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_key_id: Option<EntityId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityAttributes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chinese_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    pub subject_type: SubjectType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub date_of_birth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incorporation_date: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nationality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_address_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub documents: Vec<DocumentRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressAttributes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line2: Option<String>,
    pub postal_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_algo: Option<FingerprintAlgo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_default_billing: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardBrand {
    Visa,
    Mastercard,
    Amex,
    Unionpay,
    Jcb,
    Discover,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardStatus {
    Active,
    Expiring,
    Frozen,
    Cancelled,
    Archived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CardAttributes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_identity_id: Option<EntityId>,
    pub brand: CardBrand,
    pub last4: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pan_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_month: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expiry_year: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvv_ref: Option<SecretRef>,
    pub billing_address_id: EntityId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CardStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineType {
    PhysicalSim,
    Esim,
    Voip,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Money {
    pub amount_minor: u64,
    pub currency: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PhoneAttributes {
    pub country_code: String,
    pub number_digits: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub number_formatted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub carrier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_type: Option<LineType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub monthly_fee: Option<Money>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_identity_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmailLoginMethod {
    Password,
    Passkey,
    Yubikey,
    OauthGoogle,
    OauthGithub,
    OauthApple,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailAttributes {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_method: Option<EmailLoginMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_phone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_codes_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_state_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_identity_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_channel: Option<MailChannel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyProtocol {
    Socks5,
    Http,
    Wireguard,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyStatus {
    Active,
    Degraded,
    Offline,
    Retired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyNodeAttributes {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub protocol: ProxyProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub full_uri_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_postal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<GroupId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ProxyStatus>,
    #[serde(default)]
    pub egress_private_ip_blocked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerKind {
    ChromeProfile,
    FirefoxProfile,
    SafariContainer,
    Adspower,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerStatus {
    Active,
    Burned,
    Retired,
}

/// 无密 Cookie 过期摘要元数据（Unix 毫秒时间戳，严禁落Cookie名/值/明文域名）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CookieTtlSummary {
    #[serde(default)]
    pub domain_count: u32,
    #[serde(default)]
    pub cookie_count: u32,
    #[serde(default)]
    pub expired_count: u32,
    #[serde(default)]
    pub expiring_soon_count: u32,
    #[serde(default)]
    pub session_only_count: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_expires_at: Option<TimestampMs>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserContainerAttributes {
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_kind: Option<ContainerKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<GroupId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ContainerStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_state_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_ttl_summary: Option<CookieTtlSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformLoginMethod {
    Password,
    Google,
    Github,
    Apple,
    Passkey,
    Sso,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlatformAccountStatus {
    Active,
    Expiring,
    Appealing,
    Banned,
    RiskHold,
    Archived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlatformAccountAttributes {
    pub platform_name: String,
    pub service_type: ServiceType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login_method: Option<PlatformLoginMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub primary_email_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_secret_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_codes_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_questions: Vec<SecurityQuestion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_identity_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_address_snapshot: Option<AddressSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_postal_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_ip_snapshot_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registered_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<PlatformAccountStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subscription: Option<Subscription>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_state_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_ttl_summary: Option<CookieTtlSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudApiExportFormat {
    Json,
    Env,
    Mcp,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudAccountAttributes {
    pub console_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenancy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_credential_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub iam_credential_refs: Vec<SecretRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mfa_recovery_refs: Vec<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_export_format: Option<CloudApiExportFormat>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_export_ref: Option<ColdBlobRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<ServerEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SshAlgorithm {
    Ed25519,
    Rsa4096,
    Rsa2048,
    EcdsaP256,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshKeyAttributes {
    pub algorithm: SshAlgorithm,
    pub public_key: String,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_key_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<TimestampMs>,
}

// ---------------------------------------------------------------------------
// 表 1：entities & edges
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityType {
    Identity,
    Address,
    Card,
    Phone,
    Email,
    ProxyNode,
    BrowserContainer,
    PlatformAccount,
    CloudAccount,
    SshKey,
}

/// 内部标签枚举：序列化时自动注入 `"kind"`，与 `field_catalog.schema.json` 的 const 对齐。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EntityAttributes {
    Identity(IdentityAttributes),
    Address(AddressAttributes),
    Card(CardAttributes),
    Phone(PhoneAttributes),
    Email(EmailAttributes),
    ProxyNode(ProxyNodeAttributes),
    BrowserContainer(BrowserContainerAttributes),
    PlatformAccount(PlatformAccountAttributes),
    CloudAccount(CloudAccountAttributes),
    SshKey(SshKeyAttributes),
}

impl EntityAttributes {
    pub fn entity_type(&self) -> EntityType {
        match self {
            Self::Identity(_) => EntityType::Identity,
            Self::Address(_) => EntityType::Address,
            Self::Card(_) => EntityType::Card,
            Self::Phone(_) => EntityType::Phone,
            Self::Email(_) => EntityType::Email,
            Self::ProxyNode(_) => EntityType::ProxyNode,
            Self::BrowserContainer(_) => EntityType::BrowserContainer,
            Self::PlatformAccount(_) => EntityType::PlatformAccount,
            Self::CloudAccount(_) => EntityType::CloudAccount,
            Self::SshKey(_) => EntityType::SshKey,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: GroupId,
    pub name: String,
    pub cross_group_isolation: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort_order: Option<u64>,
    pub created_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<TimestampMs>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entity {
    pub id: EntityId,
    pub entity_type: EntityType,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub group_ids: Vec<GroupId>,
    pub status: RiskStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_propagation: Vec<RiskPropagation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    pub attributes: EntityAttributes,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archived_at: Option<TimestampMs>,
}

impl Entity {
    /// 构造时强制 `entity_type` 与 `attributes.kind` 一致，杜绝双字段漂移。
    pub fn new(
        id: impl Into<EntityId>,
        display_name: impl Into<String>,
        attributes: EntityAttributes,
        created_at: TimestampMs,
    ) -> Self {
        let entity_type = attributes.entity_type();
        Self {
            id: id.into(),
            entity_type,
            display_name: display_name.into(),
            region_code: None,
            group_ids: Vec::new(),
            status: RiskStatus::Normal,
            risk_propagation: Vec::new(),
            tags: Vec::new(),
            attributes,
            created_at,
            updated_at: created_at,
            archived_at: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeRelation {
    Owns,
    Uses,
    RegisteredWith,
    BilledTo,
    RecoveryOf,
    BoundTo,
    SameAddress,
    SameIpCidr,
    SameContainer,
    SshFingerprintMatch,
    MemberOfGroup,
    SubscriptionOf,
    AppealOf,
    DerivedFrom,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceTag>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    pub id: EntityId,
    pub from_entity_id: EntityId,
    pub to_entity_id: EntityId,
    pub relation: EdgeRelation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<GroupId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<EdgeMetadata>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_propagation: Vec<RiskPropagation>,
    pub created_at: TimestampMs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitiesMeta {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_fingerprint_algo: Option<FingerprintAlgo>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntitiesDocument {
    #[serde(default = "contract_version")]
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<EntitiesMeta>,
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub entities: Vec<Entity>,
    #[serde(default)]
    pub edges: Vec<Edge>,
}

// ---------------------------------------------------------------------------
// 表 2：mail_messages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailEventClass {
    VerificationCode,
    SecurityAlert,
    BillingReceipt,
    AppealUpdate,
    AccountNotice,
    Marketing,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailLinkStatus {
    Linked,
    Pending,
    Ignored,
    Unmatched,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailRiskFlag {
    TrackingPixel,
    RemoteImage,
    SuspiciousLink,
    SpoofedSender,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailFrom {
    pub address: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtractedSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merchant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_minor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_at: Option<TimestampMs>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailAttachment {
    pub filename: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime: Option<String>,
    pub byte_len: u64,
    pub cold_blob_id: BlobId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailMessage {
    pub id: EntityId,
    pub mailbox_entity_id: EntityId,
    pub remote_uid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<MailFrom>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub to_addresses: Vec<String>,
    pub subject: String,
    pub received_at: TimestampMs,
    pub event_class: MailEventClass,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extracted_summary: Option<ExtractedSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_code_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_expires_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_eml_ref: Option<ColdBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_text_ref: Option<ColdBlobRef>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<MailAttachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub linked_platform_ids: Vec<EntityId>,
    pub link_status: MailLinkStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub risk_flags: Vec<MailRiskFlag>,
    #[serde(default)]
    pub is_read: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<String>,
    pub created_at: TimestampMs,
}

// ---------------------------------------------------------------------------
// 邮箱中枢独立通道真源（mail_channels.schema.json）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailChannelProtocol {
    ImapReadonly,
    ProtonBridge,
    EmlImport,
    GmailOauth2,
    OutlookOauth2,
    CloudflareWorker,
}

fn default_cred_version() -> u64 {
    1
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailChannelTlsMode {
    ImplicitTls,
    Starttls,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailChannelSyncStatus {
    Idle,
    Syncing,
    Ok,
    Error,
    Disabled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailChannelRecord {
    pub id: EntityId,
    pub mailbox_entity_id: EntityId,
    pub protocol: MailChannelProtocol,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub tls_mode: MailChannelTlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<SecretRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<EntityId>,
    pub folder: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uidvalidity: Option<u64>,
    pub last_uid: u64,
    pub sync_status: MailChannelSyncStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sync_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    pub cache_days: u16,
    pub channel_version: u64,
    #[serde(default)]
    pub cred_format_version: u32,
    #[serde(default = "default_cred_version")]
    pub cred_version: u64,
    #[serde(default)]
    pub reauth_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_endpoint_url: Option<String>,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
}

// ---------------------------------------------------------------------------
// Phase 2B：白名单扫盘根目录与防 TOCTOU 粉碎回执（shred_receipts.schema.json）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShredReceiptStatus {
    Ready,
    Shredding,
    Shredded,
    ShredFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanWhitelistRoot {
    pub id: EntityId,
    pub canonical_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_scanned_at: Option<TimestampMs>,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShredReceipt {
    pub id: EntityId,
    pub whitelist_root_id: EntityId,
    pub canonical_path: String,
    pub volume_serial: u64,
    pub file_index_hi: u64,
    pub file_index_lo: u64,
    pub file_sha256: String,
    pub entity_id: EntityId,
    pub cold_blob_id: BlobId,
    pub status: ShredReceiptStatus,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shredded_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    #[serde(default = "default_true")]
    pub recoverable_valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
}

// ---------------------------------------------------------------------------
// 表 3：ip_snapshots
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkType {
    ResidentialIsp,
    BusinessIsp,
    Datacenter,
    Proxy,
    Mobile,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpSource {
    Registration,
    Appeal,
    Login,
    HealthCheck,
    Manual,
    Import,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpSnapshot {
    pub id: EntityId,
    pub exact_ip: String,
    pub cidr: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asn_org: Option<String>,
    pub network_type: NetworkType,
    pub risk_score: u8,
    pub country_code: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub postal_code: Option<String>,
    pub captured_at: TimestampMs,
    pub source: IpSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_node_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_platform_ids: Vec<EntityId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bound_registration_draft_ids: Vec<EntityId>,
    pub created_at: TimestampMs,
}

// ---------------------------------------------------------------------------
// 表 4：usage_events
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageAction {
    PrivateCopy,
    Reveal,
    SshSign,
    TotpCopy,
    PasswordCopy,
    CardPanCopy,
    CvvCopy,
    AddressCopy,
    PhoneCopy,
    EmailCopy,
    FieldRestore,
    Export,
}

/// v2 语义事件分类（对齐 `0002_staging.sql` 的 `usage_events.kind` 与 `usage_event_kinds` 表）。
///
/// * `action` 保留 `0001_ch02.sql` 冻结的底层 UI 交互原语；
/// * `kind` 承载细粒度语义分类（含 `otp_copy` / `audit` / `system`）；
/// * v1 历史记录或缺省 JSON 反序列化时默认落入 `UsageKind::Usage`（`'usage'`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageKind {
    #[default]
    Usage,
    Copy,
    PrivateCopy,
    Reveal,
    SshSign,
    TotpCopy,
    OtpCopy,
    FieldRestore,
    Export,
    Audit,
    System,
}

impl UsageKind {
    /// 从 v1 `UsageAction` 推导规范的 v2 `UsageKind`。
    pub fn from_action(action: UsageAction) -> Self {
        match action {
            UsageAction::PrivateCopy
            | UsageAction::PasswordCopy
            | UsageAction::CardPanCopy
            | UsageAction::CvvCopy => Self::PrivateCopy,
            UsageAction::AddressCopy | UsageAction::PhoneCopy | UsageAction::EmailCopy => Self::Copy,
            UsageAction::Reveal => Self::Reveal,
            UsageAction::SshSign => Self::SshSign,
            UsageAction::TotpCopy => Self::TotpCopy,
            UsageAction::FieldRestore => Self::FieldRestore,
            UsageAction::Export => Self::Export,
        }
    }

    /// 当以 `UsageKind` 为主产生事件（如 `otp_copy`、`audit`、`system`）并写入冻结的 v1
    /// `usage_events.action` 列时，映射为语义最接近且满足 v1 CHECK 约束的兼容 `UsageAction`。
    pub fn compat_action(self) -> UsageAction {
        match self {
            Self::Usage | Self::Copy | Self::PrivateCopy | Self::OtpCopy => {
                UsageAction::PrivateCopy
            }
            Self::Reveal => UsageAction::Reveal,
            Self::SshSign => UsageAction::SshSign,
            Self::TotpCopy => UsageAction::TotpCopy,
            Self::FieldRestore => UsageAction::FieldRestore,
            Self::Export | Self::Audit | Self::System => UsageAction::Export,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageContext {
    Overview,
    Vault,
    Registration,
    MailHub,
    Graph,
    Console,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageEvent {
    pub id: EntityId,
    pub action: UsageAction,
    #[serde(default)]
    pub kind: UsageKind,
    pub target_entity_id: EntityId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<GroupId>,
    pub context: UsageContext,
    pub occurred_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

// ---------------------------------------------------------------------------
// 表 5：field_history
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeSource {
    ManualEdit,
    BulkImport,
    GraphRebind,
    Migration,
    AiProposal,
    FieldRestore,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldHistoryEntry {
    pub id: EntityId,
    pub entity_id: EntityId,
    pub field_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value_masked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_value_masked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub old_value_ref: Option<ColdBlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_value_ref: Option<ColdBlobRef>,
    pub change_source: ChangeSource,
    pub actor: Actor,
    pub changed_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_from_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

// ---------------------------------------------------------------------------
// 表 6：appeal_logs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppealLogType {
    Appeal,
    LocalAudit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppealStatus {
    Open,
    AwaitingReply,
    Resolved,
    Rejected,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditChannel {
    Email,
    WebForm,
    Chat,
    Phone,
    Internal,
    Mcp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppealLang {
    En,
    #[serde(rename = "zh-CN")]
    ZhCn,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppealTone {
    Calm,
    Firm,
    Urgent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealTimelineEntry {
    pub at: TimestampMs,
    pub actor: Actor,
    pub channel: AuditChannel,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment_ref: Option<ColdBlobRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealTemplate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<AppealLang>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tone: Option<AppealTone>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AppealLog {
    pub id: EntityId,
    pub log_type: AppealLogType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_entity_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_no: Option<String>,
    pub status: AppealStatus,
    pub opened_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<TimestampMs>,
    #[serde(default)]
    pub timeline: Vec<AppealTimelineEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<AppealTemplate>,
    #[serde(default)]
    pub sensitive_audit: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_usage_event_ids: Vec<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    pub created_at: TimestampMs,
}

// ---------------------------------------------------------------------------
// 表 7：registration_drafts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DraftStatus {
    Draft,
    Ready,
    Submitted,
    Promoted,
    Discarded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormMode {
    Basic,
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssetType {
    Email,
    Phone,
    IpContainer,
    Identity,
    Card,
    BillingAddress,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskTier {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordMode {
    Pattern,
    Random,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChecklistSlot {
    pub checked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<EntityId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_temporary: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceTag>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checklist {
    pub email: ChecklistSlot,
    pub phone: ChecklistSlot,
    pub ip_container: ChecklistSlot,
    pub identity: ChecklistSlot,
    pub card: ChecklistSlot,
    pub billing_address: ChecklistSlot,
}

impl Checklist {
    pub fn empty() -> Self {
        let slot = || ChecklistSlot {
            checked: false,
            asset_id: None,
            is_temporary: None,
            source: None,
        };
        Self {
            email: slot(),
            phone: slot(),
            ip_container: slot(),
            identity: slot(),
            card: slot(),
            billing_address: slot(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DraftField {
    pub key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_masked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_ref: Option<SecretRef>,
    pub source: SourceTag,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TempAsset {
    pub temp_id: String,
    pub asset_type: AssetType,
    pub label: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_masked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_ref: Option<ColdBlobRef>,
    pub created_at: TimestampMs,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_entity_id: Option<EntityId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation_no: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submitted_at: Option<TimestampMs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub screenshot_ref: Option<ColdBlobRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicy {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<PasswordMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern_note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistrationDraft {
    pub id: EntityId,
    pub title: String,
    pub target_platform_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform_entity_id: Option<EntityId>,
    pub status: DraftStatus,
    pub checklist: Checklist,
    pub form_mode: FormMode,
    #[serde(default)]
    pub fields: Vec<DraftField>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<PasswordPolicy>,
    #[serde(default)]
    pub temp_assets: Vec<TempAsset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt: Option<Receipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub risk_tier: Option<RiskTier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub promoted_entity_id: Option<EntityId>,
    pub created_at: TimestampMs,
    pub updated_at: TimestampMs,
}

// ---------------------------------------------------------------------------
// 通用表文档
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableDocument<T> {
    #[serde(default = "contract_version")]
    pub schema_version: String,
    #[serde(default = "Vec::new")]
    pub items: Vec<T>,
}

impl<T> TableDocument<T> {
    pub fn new(items: Vec<T>) -> Self {
        Self {
            schema_version: contract_version(),
            items,
        }
    }
}

pub type MailMessagesDocument = TableDocument<MailMessage>;
pub type MailChannelsDocument = TableDocument<MailChannelRecord>;
pub type IpSnapshotsDocument = TableDocument<IpSnapshot>;
pub type UsageEventsDocument = TableDocument<UsageEvent>;
pub type FieldHistoryDocument = TableDocument<FieldHistoryEntry>;
pub type AppealLogsDocument = TableDocument<AppealLog>;
pub type RegistrationDraftsDocument = TableDocument<RegistrationDraft>;
pub type ShredReceiptsDocument = TableDocument<ShredReceipt>;

/// P2A-CONTRACT 依赖锚点（批 1 `core::mail` 落地后替换）。
#[doc(hidden)]
pub fn _p2a_mail_deps_linked() -> (&'static str, &'static str) {
    (
        std::any::type_name::<mail_parser::Message<'_>>(),
        std::any::type_name::<ammonia::Builder<'_>>(),
    )
}
