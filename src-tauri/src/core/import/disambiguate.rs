//! Q2-A 三类聚类消歧：
//! 1. `exact_duplicate`：账号/卡/地址与现有库存完全一致；
//! 2. `same_account_diff_password`：同账号不同密码指纹；
//! 3. `same_address_diff_person`：同地址指纹命中不同主体（高危，绝不静默合并）。

use std::collections::{BTreeMap, BTreeSet};

use crate::core::crypto::{hmac_sha256_hex, sha256_hex, PwdHmacKey};
use crate::core::entities::{
    AddressAttributes, CardAttributes, EntityAttributes, PlatformAccountAttributes,
};
use crate::core::fingerprint;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    ImportClusterItem, ImportClusterKind, ImportClusterSummary, ImportConflictPolicy,
    ImportSourceFormat, IpcError,
};

use super::{normalize_person_name, normalize_platform_url, ParsedRecord};

/// 行级聚类结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowCluster {
    pub cluster_id: String,
    pub kind: ImportClusterKind,
    pub suggested_policy: ImportConflictPolicy,
    pub high_risk: bool,
}

#[derive(Debug, Clone)]
pub struct Disambiguation {
    pub summary: ImportClusterSummary,
    pub rows: BTreeMap<u64, RowCluster>,
}

#[derive(Debug, Clone)]
pub(crate) struct ExistingAccount {
    pub(crate) id: String,
    pub(crate) display_name: String,
    pub(crate) key: String,
    pub(crate) hmacs: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct ExistingCard {
    pub(crate) id: String,
    pub(crate) display_name: String,
    pub(crate) brand: String,
    pub(crate) last4: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ExistingAddress {
    pub(crate) id: String,
    pub(crate) display_name: String,
    pub(crate) fingerprint: String,
    pub(crate) holders: BTreeSet<String>,
}

pub(crate) struct Inventory {
    pub(crate) accounts: Vec<ExistingAccount>,
    pub(crate) cards: Vec<ExistingCard>,
    pub(crate) addresses: Vec<ExistingAddress>,
    pub(crate) identity_by_name: BTreeMap<String, String>,
}

/// 对全部有效记录执行库存比对 + 同批次内部冲突检测。
pub fn disambiguate(
    db: &SqlCipherDb,
    pwd_key: &PwdHmacKey,
    records: &[ParsedRecord],
) -> Result<Disambiguation, IpcError> {
    let inventory = load_inventory(db)?;
    let mut items = BTreeMap::<String, ImportClusterItem>::new();
    let mut rows = BTreeMap::new();
    let mut batch_accounts = BTreeMap::<String, Vec<(u64, Option<String>)>>::new();
    let mut batch_addresses = BTreeMap::<String, BTreeSet<String>>::new();
    let mut batch_cards = BTreeMap::<String, Vec<u64>>::new();

    for parsed in records {
        let record = &parsed.record;
        let row_hmac = record
            .password
            .as_deref()
            .map(|password| hmac_sha256_hex(pwd_key.as_bytes(), password.as_bytes()));
        let account_key = record.account_key();
        let person = record.person_name().map(|name| normalize_person_name(&name));
        let address_fingerprint = record
            .address_input()
            .map(|address| address.fingerprint().1)
            .filter(|fingerprint| !fingerprint.is_empty());

        let mut hit: Option<(String, ImportClusterKind, ImportConflictPolicy, bool, Option<String>, Option<String>, String)> =
            None;
        let mut extra_rows: Vec<u64> = Vec::new();

        // 3) 高危优先：同地址指纹命中不同主体。
        if let (Some(fingerprint), Some(person)) = (&address_fingerprint, person.as_deref()) {
            if let Some(existing) = inventory
                .addresses
                .iter()
                .find(|address| &address.fingerprint == fingerprint)
            {
                if !existing.holders.is_empty()
                    && !existing.holders.contains(person)
                {
                    hit = Some((
                        address_cluster_id(fingerprint, ImportClusterKind::SameAddressDiffPerson),
                        ImportClusterKind::SameAddressDiffPerson,
                        ImportConflictPolicy::CreateSeparate,
                        true,
                        Some(existing.id.clone()),
                        Some(existing.display_name.clone()),
                        format!(
                            "地址指纹 {fingerprint} 已被不同主体使用，默认创建独立地址"
                        ),
                    ));
                }
            }
            if hit.is_none() {
                if let Some(people) = batch_addresses.get(fingerprint) {
                    if people.iter().any(|other| other != person) {
                        hit = Some((
                            address_cluster_id(
                                fingerprint,
                                ImportClusterKind::SameAddressDiffPerson,
                            ),
                            ImportClusterKind::SameAddressDiffPerson,
                            ImportConflictPolicy::CreateSeparate,
                            true,
                            None,
                            None,
                            format!("同批次内地址指纹 {fingerprint} 出现不同主体"),
                        ));
                    }
                }
            }
            batch_addresses
                .entry(fingerprint.clone())
                .or_default()
                .insert(person.to_string());
        }

        // 1/2) 账号匹配（除非已经命中更高危的跨主体地址）。
        if hit.is_none() {
            if let Some(key) = &account_key {
                if let Some(existing) = inventory.accounts.iter().find(|item| &item.key == key) {
                    let same_password = match (&row_hmac, existing.hmacs.is_empty()) {
                        (Some(row_hmac), false) => {
                            existing.hmacs.iter().any(|hmac| hmac == row_hmac)
                        }
                        (Some(_), true) => false,
                        _ => true,
                    };
                    let (kind, policy, summary) = if same_password {
                        (
                            ImportClusterKind::ExactDuplicate,
                            ImportConflictPolicy::Skip,
                            format!("与现有账号 {} 完全重复", existing.display_name),
                        )
                    } else {
                        (
                            ImportClusterKind::SameAccountDiffPassword,
                            ImportConflictPolicy::KeepNewPushHistory,
                            format!("与现有账号 {} 平台/账号一致但密码指纹不同", existing.display_name),
                        )
                    };
                    hit = Some((
                        account_cluster_id(key, kind),
                        kind,
                        policy,
                        false,
                        Some(existing.id.clone()),
                        Some(existing.display_name.clone()),
                        summary,
                    ));
                } else if let Some(prior) = batch_accounts.get(key) {
                    if let Some((_, prior_hmac)) = prior.first() {
                        extra_rows = prior.iter().map(|(row, _)| *row).collect();
                        let same_password = match (&row_hmac, prior_hmac) {
                            (Some(left), Some(right)) => left == right,
                            (None, None) => true,
                            _ => false,
                        };
                        let (kind, policy, summary) = if same_password {
                            (
                                ImportClusterKind::ExactDuplicate,
                                ImportConflictPolicy::Skip,
                                "同批次内出现完全重复账号".to_string(),
                            )
                        } else {
                            (
                                ImportClusterKind::SameAccountDiffPassword,
                                ImportConflictPolicy::KeepNewPushHistory,
                                "同批次内同一账号出现不同密码".to_string(),
                            )
                        };
                        hit = Some((
                            account_cluster_id(key, kind),
                            kind,
                            policy,
                            false,
                            None,
                            None,
                            summary,
                        ));
                    }
                }
                batch_accounts
                    .entry(key.clone())
                    .or_default()
                    .push((parsed.row_number, row_hmac.clone()));
            }
        }

        // 1) 同卡末四位 + 品牌（库存 + 同批次）。
        if let (Some(card), Some(last4)) = (&record.card, record.card_last4()) {
            let brand = card
                .brand
                .as_deref()
                .map(normalize_brand)
                .unwrap_or_default();
            let card_key = format!("{brand}|{last4}");
            if hit.is_none() && account_key.is_none() {
                if let Some(existing) = inventory.cards.iter().find(|item| {
                    item.last4 == last4
                        && (brand.is_empty() || item.brand.is_empty() || item.brand == brand)
                }) {
                    hit = Some((
                        card_cluster_id(&last4, &brand),
                        ImportClusterKind::ExactDuplicate,
                        ImportConflictPolicy::Skip,
                        false,
                        Some(existing.id.clone()),
                        Some(existing.display_name.clone()),
                        format!("与现有银行卡 ****{last4} 完全重复"),
                    ));
                }
            }
            if hit.is_none() && account_key.is_none() && batch_cards.contains_key(&card_key) {
                extra_rows = batch_cards
                    .get(&card_key)
                    .map(|rows| rows.clone())
                    .unwrap_or_default();
                hit = Some((
                    card_cluster_id(&last4, &brand),
                    ImportClusterKind::ExactDuplicate,
                    ImportConflictPolicy::Skip,
                    false,
                    None,
                    None,
                    format!("同批次内出现重复银行卡 ****{last4}"),
                ));
            }
            batch_cards.entry(card_key).or_default().push(parsed.row_number);
        }

        // 1) 同标准化地址（仅在无账号主键时用于主聚类）。
        if hit.is_none() && account_key.is_none() {
            if let Some(fingerprint) = &address_fingerprint {
                if let Some(existing) = inventory
                    .addresses
                    .iter()
                    .find(|address| &address.fingerprint == fingerprint)
                {
                    hit = Some((
                        address_cluster_id(fingerprint, ImportClusterKind::ExactDuplicate),
                        ImportClusterKind::ExactDuplicate,
                        ImportConflictPolicy::Skip,
                        false,
                        Some(existing.id.clone()),
                        Some(existing.display_name.clone()),
                        format!("与现有地址 {fingerprint} 完全重复"),
                    ));
                }
            }
        }

        let Some((cluster_id, kind, suggested_policy, high_risk, existing_id, existing_name, summary)) =
            hit
        else {
            continue;
        };

        let item = items.entry(cluster_id.clone()).or_insert_with(|| ImportClusterItem {
            cluster_id: cluster_id.clone(),
            kind,
            suggested_policy,
            high_risk,
            summary,
            existing_entity_id: existing_id,
            existing_display_name: existing_name,
            row_numbers: Vec::new(),
        });
        for row in extra_rows {
            if !item.row_numbers.contains(&row) {
                item.row_numbers.push(row);
            }
        }
        if !item.row_numbers.contains(&parsed.row_number) {
            item.row_numbers.push(parsed.row_number);
        }
        rows.insert(
            parsed.row_number,
            RowCluster {
                cluster_id,
                kind,
                suggested_policy,
                high_risk,
            },
        );
    }

    let mut summary = ImportClusterSummary::default();
    for item in items.values_mut() {
        item.row_numbers.sort_unstable();
        match item.kind {
            ImportClusterKind::ExactDuplicate => summary.exact_duplicate_count += 1,
            ImportClusterKind::SameAccountDiffPassword => {
                summary.same_account_diff_password_count += 1
            }
            ImportClusterKind::SameAddressDiffPerson => {
                summary.same_address_diff_person_count += 1
            }
        }
    }
    summary.items = items.into_values().collect();
    Ok(Disambiguation { summary, rows })
}

/// 行级策略决议：excluded → Skip；row_overrides → cluster_policies → 聚类建议。
pub fn policy_for_row(
    row_number: u64,
    cluster: Option<&RowCluster>,
    cluster_policies: &BTreeMap<String, ImportConflictPolicy>,
    row_overrides: &BTreeMap<String, ImportConflictPolicy>,
    excluded_row_numbers: &BTreeSet<u64>,
) -> Option<ImportConflictPolicy> {
    if excluded_row_numbers.contains(&row_number) {
        return Some(ImportConflictPolicy::Skip);
    }
    if let Some(policy) = row_overrides.get(&row_number.to_string()) {
        return Some(*policy);
    }
    if let Some(cluster) = cluster {
        if let Some(policy) = cluster_policies.get(&cluster.cluster_id) {
            return Some(*policy);
        }
        return Some(cluster.suggested_policy);
    }
    None
}

pub fn source_format_key(format: ImportSourceFormat) -> String {
    match format {
        ImportSourceFormat::Csv => "csv".to_string(),
        ImportSourceFormat::Onepassword1pux => "onepassword_1pux".to_string(),
        ImportSourceFormat::BitwardenJson => "bitwarden_json".to_string(),
        ImportSourceFormat::ChromeCsv => "chrome_csv".to_string(),
        ImportSourceFormat::KeepassKdbx => "keepass_kdbx".to_string(),
        ImportSourceFormat::ProtonPassJson => "proton_pass_json".to_string(),
    }
}

fn account_cluster_id(key: &str, kind: ImportClusterKind) -> String {
    let suffix = match kind {
        ImportClusterKind::ExactDuplicate => "dup",
        ImportClusterKind::SameAccountDiffPassword => "pwd",
        ImportClusterKind::SameAddressDiffPerson => "addr",
    };
    format!(
        "impc_acct_{}",
        &sha256_hex(format!("{key}|{suffix}").as_bytes())[..16]
    )
}

fn card_cluster_id(last4: &str, brand: &str) -> String {
    format!(
        "impc_card_{}",
        &sha256_hex(format!("{brand}|{last4}").as_bytes())[..16]
    )
}

fn address_cluster_id(fingerprint: &str, kind: ImportClusterKind) -> String {
    let suffix = match kind {
        ImportClusterKind::ExactDuplicate => "dup",
        ImportClusterKind::SameAddressDiffPerson => "cross",
        ImportClusterKind::SameAccountDiffPassword => "pwd",
    };
    format!(
        "impc_addr_{}",
        &sha256_hex(format!("{fingerprint}|{suffix}").as_bytes())[..16]
    )
}

pub(crate) fn normalize_brand(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "visa" => "visa",
        "mastercard" | "master_card" | "master card" => "mastercard",
        "amex" | "americanexpress" | "american_express" => "amex",
        "unionpay" | "union_pay" => "unionpay",
        "jcb" => "jcb",
        "discover" => "discover",
        _ => "other",
    }
    .to_string()
}

pub(crate) fn load_inventory(db: &SqlCipherDb) -> Result<Inventory, IpcError> {
    let accounts = load_entities_by_type(db, "platform_account")?
        .into_iter()
        .filter_map(|(id, display_name, attributes)| {
            let EntityAttributes::PlatformAccount(account) = attributes else {
                return None;
            };
            let key = existing_account_key(&account)?;
            Some(ExistingAccount {
                id,
                display_name,
                key,
                hmacs: Vec::new(),
            })
        })
        .collect::<Vec<_>>();
    let mut accounts = accounts;
    let hmacs = load_password_hmacs(db)?;
    for account in &mut accounts {
        if let Some(values) = hmacs.get(&account.id) {
            account.hmacs = values.clone();
        }
    }

    let cards = load_entities_by_type(db, "card")?
        .into_iter()
        .filter_map(|(id, display_name, attributes)| {
            let EntityAttributes::Card(card) = attributes else {
                return None;
            };
            Some(ExistingCard {
                id,
                display_name,
                brand: brand_key(&card),
                last4: card.last4,
            })
        })
        .collect::<Vec<_>>();

    let identities = load_entities_by_type(db, "identity")?
        .into_iter()
        .filter_map(|(id, display_name, attributes)| {
            matches!(attributes, EntityAttributes::Identity(_)).then_some((id, display_name))
        })
        .collect::<BTreeMap<_, _>>();
    let identity_by_name = identities
        .iter()
        .map(|(id, name)| (normalize_person_name(name), id.clone()))
        .collect::<BTreeMap<_, _>>();

    let mut address_holders = BTreeMap::<String, BTreeSet<String>>::new();
    for (_, _, attributes) in load_entities_by_type(db, "card")? {
        if let EntityAttributes::Card(card) = attributes {
            if let Some(holder_id) = card.holder_identity_id {
                if let Some(name) = identities.get(&holder_id) {
                    address_holders
                        .entry(card.billing_address_id)
                        .or_default()
                        .insert(normalize_person_name(name));
                }
            }
        }
    }
    for (_id, display_name, attributes) in load_entities_by_type(db, "identity")? {
        if let EntityAttributes::Identity(identity) = attributes {
            if let Some(address_id) = identity.primary_address_id {
                address_holders
                    .entry(address_id)
                    .or_default()
                    .insert(normalize_person_name(&display_name));
            }
        }
    }

    let addresses = load_entities_by_type(db, "address")?
        .into_iter()
        .filter_map(|(id, display_name, attributes)| {
            let EntityAttributes::Address(address) = attributes else {
                return None;
            };
            let fingerprint = address_fingerprint(&address);
            Some(ExistingAddress {
                id: id.clone(),
                display_name,
                fingerprint,
                holders: address_holders.remove(&id).unwrap_or_default(),
            })
        })
        .collect::<Vec<_>>();

    Ok(Inventory {
        accounts,
        cards,
        addresses,
        identity_by_name,
    })
}

struct RawEntityRow {
    id: String,
    display_name: String,
    attributes_json: String,
}

fn load_entities_by_type(
    db: &SqlCipherDb,
    entity_type: &str,
) -> Result<Vec<(String, String, EntityAttributes)>, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, display_name, attributes_json FROM entities \
             WHERE entity_type = ?1 AND archived_at IS NULL \
             ORDER BY created_at ASC, id ASC;",
        )
        .map_err(|err| IpcError::storage(format!("准备库存查询失败: {err}")))?;
    let rows = stmt
        .query_map([entity_type], |row| {
            Ok(RawEntityRow {
                id: row.get(0)?,
                display_name: row.get(1)?,
                attributes_json: row.get(2)?,
            })
        })
        .map_err(|err| IpcError::storage(format!("查询库存实体失败: {err}")))?;
    let mut values = Vec::new();
    for row in rows {
        let row = row.map_err(|err| IpcError::storage(format!("读取库存实体失败: {err}")))?;
        let attributes: EntityAttributes = serde_json::from_str(&row.attributes_json)
            .map_err(|err| IpcError::storage(format!("库存实体属性损坏: {err}")))?;
        values.push((row.id, row.display_name, attributes));
    }
    Ok(values)
}

fn load_password_hmacs(db: &SqlCipherDb) -> Result<BTreeMap<String, Vec<String>>, IpcError> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT entity_id, hmac_hex FROM password_fingerprints \
             WHERE hmac_version = ?1 AND source_kind = 'entity_current' \
             ORDER BY created_at ASC;",
        )
        .map_err(|err| IpcError::storage(format!("准备密码指纹查询失败: {err}")))?;
    let rows = stmt
        .query_map([crate::password_pattern::HMAC_VERSION], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|err| IpcError::storage(format!("查询密码指纹失败: {err}")))?;
    let mut values = BTreeMap::<String, Vec<String>>::new();
    for row in rows {
        let (entity_id, hmac) =
            row.map_err(|err| IpcError::storage(format!("读取密码指纹失败: {err}")))?;
        values.entry(entity_id).or_default().push(hmac);
    }
    Ok(values)
}

fn existing_account_key(account: &PlatformAccountAttributes) -> Option<String> {
    let platform = account
        .login_url
        .as_deref()
        .map(normalize_platform_url)
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let name = account.platform_name.trim().to_ascii_lowercase();
            (!name.is_empty()).then_some(name)
        })?;
    let identity = account
        .handle
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
        .filter(|value| !value.is_empty())?;
    Some(format!("{platform}|{identity}"))
}

fn brand_key(card: &CardAttributes) -> String {
    normalize_brand(&format!("{:?}", card.brand))
}

fn address_fingerprint(address: &AddressAttributes) -> String {
    if let Some(fingerprint) = address.fingerprint.as_deref() {
        if !fingerprint.is_empty() {
            return fingerprint.to_string();
        }
    }
    let parts = [
        address.country_code.as_str(),
        address.region_code.as_deref().unwrap_or(""),
        address.admin_area.as_deref().unwrap_or(""),
        address.city.as_deref().unwrap_or(""),
        address.line1.as_deref().unwrap_or(""),
        address.line2.as_deref().unwrap_or(""),
        address.postal_code.as_str(),
    ];
    let composed = parts
        .iter()
        .filter(|part| !part.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    fingerprint::fingerprint_address(&address.country_code, &composed).2
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{
        AddressAttributes, CardAttributes, CardBrand, EntityAttributes, IdentityAttributes,
        PlatformAccountStatus, PlatformLoginMethod, RiskStatus, SecretKind, ServiceType,
        SubjectType,
    };
    use crate::core::import::test_support::ImportHarness;
    use crate::core::import::{
        AddressInput, CardInput, ImportRecord, ImportRecordKind, ParsedRecord,
    };
    use crate::core::storage::sqlcipher::repo;
    use crate::ipc::{SealSecretRequest, UpsertEntityRequest};

    fn platform_attrs(
        login_url: &str,
        handle: &str,
        password: Option<&str>,
        harness: &ImportHarness,
    ) -> EntityAttributes {
        let password_ref = password.map(|plaintext| {
            repo::seal_secret(
                &harness.cold,
                &SealSecretRequest {
                    kind: SecretKind::Password,
                    plaintext: plaintext.to_string(),
                    hint: None,
                },
            )
            .unwrap()
        });
        EntityAttributes::PlatformAccount(PlatformAccountAttributes {
            platform_name: "GitHub".to_string(),
            service_type: ServiceType::SocialCustom,
            login_url: Some(login_url.to_string()),
            login_method: Some(PlatformLoginMethod::Password),
            primary_email_id: None,
            handle: Some(handle.to_string()),
            password_ref,
            password_hint: None,
            totp_secret_ref: None,
            backup_codes_ref: None,
            security_questions: Vec::new(),
            registration_identity_id: None,
            registration_address_snapshot: None,
            registration_postal_code: None,
            registration_ip_snapshot_id: None,
            registered_at: None,
            container_id: None,
            status: Some(PlatformAccountStatus::Active),
            subscription: None,
            session_state_ref: None,
            cookie_ttl_summary: None,
            notes: None,
        })
    }

    fn insert_account(
        harness: &ImportHarness,
        login_url: &str,
        handle: &str,
        password: &str,
    ) -> String {
        let request = UpsertEntityRequest {
            id: None,
            display_name: "GitHub Alice".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Normal),
            tags: Vec::new(),
            attributes: platform_attrs(login_url, handle, Some(password), harness),
            change_source: None,
            note: None,
        };
        repo::upsert_entity_with_pwd_hmac(&harness.db, &harness.cold, &request, &harness.pwd)
            .unwrap()
            .id
    }

    fn insert_address(harness: &ImportHarness, line1: &str) -> (String, String) {
        let attributes = EntityAttributes::Address(AddressAttributes {
            label: Some("home".to_string()),
            country_code: "US".to_string(),
            region_code: Some("US-CA".to_string()),
            admin_area: None,
            city: Some("San Francisco".to_string()),
            line1: Some(line1.to_string()),
            line2: None,
            postal_code: "94016".to_string(),
            fingerprint: None,
            fingerprint_algo: None,
            is_default_billing: None,
            notes: None,
        });
        let request = UpsertEntityRequest {
            id: None,
            display_name: "Home".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Normal),
            tags: Vec::new(),
            attributes: attributes.clone(),
            change_source: None,
            note: None,
        };
        let id = repo::upsert_entity(&harness.db, &harness.cold, &request)
            .unwrap()
            .id;
        let EntityAttributes::Address(address) = attributes else {
            unreachable!()
        };
        let fingerprint = super::address_fingerprint(&address);
        (id, fingerprint)
    }

    fn insert_identity(harness: &ImportHarness, name: &str, address_id: &str) -> String {
        let request = UpsertEntityRequest {
            id: None,
            display_name: name.to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Normal),
            tags: Vec::new(),
            attributes: EntityAttributes::Identity(IdentityAttributes {
                chinese_name: None,
                first_name: Some("Alice".to_string()),
                last_name: Some("Doe".to_string()),
                subject_type: SubjectType::NaturalPerson,
                date_of_birth: None,
                incorporation_date: None,
                nationality: Some("US".to_string()),
                primary_address_id: Some(address_id.to_string()),
                documents: Vec::new(),
                notes: None,
            }),
            change_source: None,
            note: None,
        };
        repo::upsert_entity(&harness.db, &harness.cold, &request)
            .unwrap()
            .id
    }

    fn insert_card(
        harness: &ImportHarness,
        address_id: &str,
        identity_id: &str,
    ) -> String {
        let request = UpsertEntityRequest {
            id: None,
            display_name: "Visa".to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Normal),
            tags: Vec::new(),
            attributes: EntityAttributes::Card(CardAttributes {
                label: None,
                holder_identity_id: Some(identity_id.to_string()),
                brand: CardBrand::Visa,
                last4: "4242".to_string(),
                pan_ref: None,
                expiry_month: Some(12),
                expiry_year: Some(2029),
                cvv_ref: None,
                billing_address_id: address_id.to_string(),
                bin_country: Some("US".to_string()),
                currency: None,
                status: None,
                notes: None,
            }),
            change_source: None,
            note: None,
        };
        repo::upsert_entity(&harness.db, &harness.cold, &request)
            .unwrap()
            .id
    }

    fn account_record(password: &str) -> ImportRecord {
        let mut record = ImportRecord::new(ImportRecordKind::Account, "GitHub Alice");
        record.platform_name = Some("GitHub".to_string());
        record.login_url = Some("https://github.com/login".to_string());
        record.username = Some("alice".to_string());
        record.password = Some(password.to_string());
        record
    }

    #[test]
    fn clusters_exact_duplicate_and_diff_password() {
        let harness = ImportHarness::new("cluster-account");
        insert_account(&harness, "https://github.com/login", "alice", "oldpass");
        let records = vec![
            ParsedRecord {
                row_number: 1,
                record: account_record("oldpass"),
            },
            ParsedRecord {
                row_number: 2,
                record: account_record("newpass"),
            },
        ];
        let disambiguation = disambiguate(&harness.db, &harness.pwd, &records).unwrap();
        assert_eq!(
            disambiguation.rows.get(&1).unwrap().kind,
            ImportClusterKind::ExactDuplicate
        );
        assert_eq!(
            disambiguation.rows.get(&2).unwrap().kind,
            ImportClusterKind::SameAccountDiffPassword
        );
        assert_eq!(disambiguation.summary.exact_duplicate_count, 1);
        assert_eq!(disambiguation.summary.same_account_diff_password_count, 1);
        assert!(!disambiguation.rows.get(&1).unwrap().high_risk);
    }

    #[test]
    fn same_address_diff_person_is_high_risk() {
        let harness = ImportHarness::new("cluster-address");
        let (address_id, _fingerprint) = insert_address(&harness, "1 Infinite Loop");
        let identity_id = insert_identity(&harness, "Alice Doe", &address_id);
        insert_card(&harness, &address_id, &identity_id);

        let mut record = ImportRecord::new(ImportRecordKind::Card, "Bob Card");
        record.card = Some(CardInput {
            label: None,
            brand: Some("visa".to_string()),
            number: Some("4242424242424242".to_string()),
            last4: Some("4242".to_string()),
            cvv: None,
            expiry_month: None,
            expiry_year: None,
            holder_name: Some("Bob Other".to_string()),
            address: Some(AddressInput {
                label: None,
                country_code: "US".to_string(),
                region_code: Some("US-CA".to_string()),
                admin_area: None,
                city: Some("San Francisco".to_string()),
                line1: Some("1 Infinite Loop".to_string()),
                line2: None,
                postal_code: "94016".to_string(),
                notes: None,
            }),
        });
        let records = vec![ParsedRecord {
            row_number: 1,
            record,
        }];
        let disambiguation = disambiguate(&harness.db, &harness.pwd, &records).unwrap();
        let cluster = disambiguation.rows.get(&1).unwrap();
        assert_eq!(cluster.kind, ImportClusterKind::SameAddressDiffPerson);
        assert!(cluster.high_risk);
        assert_eq!(
            cluster.suggested_policy,
            ImportConflictPolicy::CreateSeparate
        );
        assert_eq!(disambiguation.summary.same_address_diff_person_count, 1);
    }

    #[test]
    fn policy_override_precedence_matches_contract() {
        let cluster = RowCluster {
            cluster_id: "c1".to_string(),
            kind: ImportClusterKind::ExactDuplicate,
            suggested_policy: ImportConflictPolicy::Skip,
            high_risk: false,
        };
        let mut cluster_policies = BTreeMap::new();
        cluster_policies.insert("c1".to_string(), ImportConflictPolicy::Merge);
        let mut row_overrides = BTreeMap::new();
        row_overrides.insert("9".to_string(), ImportConflictPolicy::Overwrite);
        let mut excluded = BTreeSet::new();
        excluded.insert(10);
        assert_eq!(
            policy_for_row(9, Some(&cluster), &cluster_policies, &row_overrides, &excluded),
            Some(ImportConflictPolicy::Overwrite)
        );
        assert_eq!(
            policy_for_row(1, Some(&cluster), &cluster_policies, &row_overrides, &excluded),
            Some(ImportConflictPolicy::Merge)
        );
        assert_eq!(
            policy_for_row(10, Some(&cluster), &cluster_policies, &row_overrides, &excluded),
            Some(ImportConflictPolicy::Skip)
        );
    }
}
