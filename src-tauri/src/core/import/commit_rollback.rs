//! 导入提交编排：单事务写入、60 秒即时撤销、历史批次回滚与安全失败 CSV。
//!
//! 冷块在事务前通过 `ColdStore::put_leased` 发布并持有租约到提交完成；
//! 关系库写入全部委托 `repo::import_batches::commit_import_batch` 完成。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use rusqlite::OptionalExtension;
use serde_json::json;

use crate::core::crypto::{hex_encode, random_bytes, PwdHmacKey};
use crate::core::entities::{
    AddressAttributes, CardAttributes, CardBrand, Edge, EdgeRelation, Entity, EntityAttributes,
    EntityType, IdentityAttributes, PlatformAccountAttributes, PlatformAccountStatus,
    PlatformLoginMethod, SecretKind, SecretRef, ServiceType, SubjectType,
};
use crate::core::import::disambiguate::{
    self, load_inventory, normalize_brand, Disambiguation, Inventory, RowCluster,
};
use crate::core::import::{
    normalize_person_name, only_digits, AddressInput, ImportRecord, ImportRecordKind, ParsedImport,
    SENSITIVE_MASK, UNDO_WINDOW_MS,
};
use crate::core::storage::cold::{ColdStore, InFlightColdGuard};
use crate::core::storage::sqlcipher::repo;
use crate::core::storage::sqlcipher::repo::import_batches::{
    batch_failed_rows, commit_import_batch, ImportBatchWritePlan, ImportEntityUpdate,
};
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::ipc::{
    ImportBatchStatus, ImportCommitRequest, ImportCommitResponse, ImportConflictPolicy,
    ImportEntityBreakdown, ImportPreviewRequest, ImportPreviewResponse, ImportPreviewRow,
    ImportRowFailure, ImportRollbackBatchResponse, IpcError, MutationDomain, MutationReceipt,
    WriteImportTemplateResponse,
};
use crate::password_pattern::HMAC_VERSION;

/// 预览：结合库存聚类结果计算将创建/更新的实体规模。
pub fn build_preview(
    db: &SqlCipherDb,
    parsed: &ParsedImport,
    disambiguation: &Disambiguation,
    request: &ImportPreviewRequest,
) -> Result<ImportPreviewResponse, IpcError> {
    let excluded = BTreeSet::new();
    let groups = repo::list_groups(db)?;
    let existing_group_names = groups
        .iter()
        .map(|group| group.name.to_ascii_lowercase())
        .collect::<BTreeSet<_>>();
    let existing_group_ids = groups.iter().map(|group| group.id.clone()).collect::<BTreeSet<_>>();
    let mut wanted_groups = BTreeSet::new();
    if let Some(default_group_id) = &request.default_group_id {
        if !existing_group_ids.contains(default_group_id) {
            wanted_groups.insert(default_group_id.clone());
        }
    }
    for parsed_record in &parsed.records {
        if let Some(name) = &parsed_record.record.group_name {
            let key = name.trim().to_ascii_lowercase();
            if !key.is_empty() && !existing_group_names.contains(&key) {
                wanted_groups.insert(key);
            }
        }
    }

    let mut breakdown = ImportEntityBreakdown {
        groups_to_create: wanted_groups.len() as u64,
        ..ImportEntityBreakdown::default()
    };
    let mut preview_items = Vec::new();
    for parsed_record in &parsed.records {
        let record = &parsed_record.record;
        let cluster = disambiguation.rows.get(&parsed_record.row_number);
        let policy = disambiguate::policy_for_row(
            parsed_record.row_number,
            cluster,
            &BTreeMap::new(),
            &BTreeMap::new(),
            &excluded,
        );
        let skipped = policy == Some(ImportConflictPolicy::Skip);
        if !skipped {
            if record.kind == ImportRecordKind::Account {
                breakdown.accounts += 1;
            }
            if record.card.is_some() {
                breakdown.cards += 1;
            }
            if record.address_input().is_some() {
                breakdown.addresses += 1;
            }
            if record.identity.is_some() {
                breakdown.identities += 1;
            }
        }
        let mut will_create = 0u32;
        let mut will_update = 0u32;
        if !skipped {
            let primary = match record.kind {
                ImportRecordKind::Account => 1,
                ImportRecordKind::Card if record.card.is_some() => 1,
                ImportRecordKind::Identity if record.identity.is_some() => 1,
                _ => 0,
            };
            let split_card = u32::from(record.kind != ImportRecordKind::Card && record.card.is_some());
            let split_address = u32::from(record.address_input().is_some());
            let split_identity =
                u32::from(record.kind != ImportRecordKind::Identity && record.identity.is_some());
            will_create = primary + split_card + split_address + split_identity;
            if let Some(cluster) = cluster {
                if cluster.cluster_id.starts_with("impc_acct_")
                    || cluster.cluster_id.starts_with("impc_card_")
                {
                    if policy != Some(ImportConflictPolicy::CreateSeparate) {
                        will_update = 1;
                        will_create = will_create.saturating_sub(1);
                    }
                }
            }
        }
        preview_items.push(ImportPreviewRow {
            row_number: parsed_record.row_number,
            entity_type: entity_type_for_kind(record.kind),
            display_name: record.display_name.clone(),
            masked_summary: record.masked_summary(),
            group_name: record.group_name.clone(),
            splits_address: record.address_input().is_some(),
            splits_card: record.card.is_some(),
            splits_identity: record.identity.is_some(),
            cluster_id: cluster.map(|cluster| cluster.cluster_id.clone()),
            cluster_kind: cluster.map(|cluster| cluster.kind),
            will_create_count: will_create,
            will_update_count: will_update,
        });
    }

    Ok(ImportPreviewResponse {
        total_rows: parsed.total_rows,
        valid_rows: parsed.records.len() as u64,
        invalid_rows: parsed.failures.len() as u64,
        entity_breakdown: breakdown,
        clusters: disambiguation.summary.clone(),
        preview_items,
        validation_errors: parsed.failures.clone(),
    })
}

/// 提交已解析的导入结果：单事务写入 + 批次审计。
pub fn commit_parsed_import(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_key: &PwdHmacKey,
    data_dir: &Path,
    parsed: ParsedImport,
    request: &ImportCommitRequest,
    now_ms: i64,
) -> Result<ImportCommitResponse, IpcError> {
    // 提交前再次校验路径，避免 preview 后文件被替换到金库目录。
    let _ = super::validate_import_file_path(data_dir, &request.file_path)?;
    let disambiguation = disambiguate::disambiguate(db, pwd_key, &parsed.records)?;
    let excluded = request
        .excluded_row_numbers
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();

    let inventory = load_inventory(db)?;
    let mut planner = Planner::new(
        db,
        cold,
        &inventory,
        request.default_group_id.clone(),
        now_ms,
    )?;

    let mut skipped_count = 0u64;
    let mut encountered = BTreeSet::new();
    for parsed_record in &parsed.records {
        let record = &parsed_record.record;
        let cluster = disambiguation.rows.get(&parsed_record.row_number);
        let batch_key = import_record_batch_key(record);
        let first_seen = batch_key
            .as_ref()
            .is_some_and(|key| encountered.insert(key.clone()));
        let mut policy = disambiguate::policy_for_row(
            parsed_record.row_number,
            cluster,
            &request.cluster_policies,
            &request.row_overrides,
            &excluded,
        );
        if policy == Some(ImportConflictPolicy::Skip) {
            // 同批次重复没有既有实体时，首条必须真正落库，后续重复才跳过。
            let in_batch_only = cluster.is_some_and(|cluster| {
                !cluster_has_existing(&inventory, record, cluster)
            });
            if in_batch_only && first_seen {
                policy = Some(ImportConflictPolicy::CreateSeparate);
            } else {
                skipped_count += 1;
                continue;
            }
        }
        planner.plan_record(record, cluster, policy)?;
    }

    let created_count = planner.created.len() as u64;
    let updated_count = planner.updated.len() as u64;
    let failed_rows = parsed.failures.clone();
    let failed_count = failed_rows.len() as u64;
    let affected_entity_ids = planner
        .created
        .iter()
        .map(|entity| entity.id.clone())
        .chain(planner.updated.iter().map(|update| update.new.id.clone()))
        .collect::<Vec<_>>();
    let summary_json = serde_json::to_string(&json!({
        "format": disambiguate::source_format_key(parsed.format),
        "created_count": created_count,
        "updated_count": updated_count,
        "skipped_count": skipped_count,
        "failed_count": failed_count,
        "failed_rows": failed_rows,
        "affected_entity_ids": affected_entity_ids,
    }))
    .map_err(|err| IpcError::storage(format!("序列化导入批次摘要失败: {err}")))?;

    let batch_id = new_import_id("imp")?;
    let undo_deadline_ms = now_ms.saturating_add(UNDO_WINDOW_MS);
    let plan = ImportBatchWritePlan {
        batch_id: batch_id.clone(),
        source_format: disambiguate::source_format_key(parsed.format),
        now_ms,
        undo_deadline_ms,
        summary_json,
        groups: planner.created_groups,
        created_entities: planner.created,
        updated_entities: planner.updated,
        created_edges: planner.created_edges,
    };
    let outcome = commit_import_batch(db, cold, pwd_key, &plan)?;
    // 冷块租约必须持有到事务提交完成。
    drop(planner.guards);

    let receipt = MutationReceipt {
        revision: outcome.revision,
        domains: vec![MutationDomain::Entities, MutationDomain::Graph],
        affected_entity_ids,
        primary_entity_id: None,
        summary: Some(format!("导入批次 {batch_id}")),
    };
    Ok(ImportCommitResponse {
        batch_id,
        created_count: outcome.created_count,
        updated_count: outcome.updated_count,
        skipped_count,
        failed_count,
        failed_rows,
        undo_deadline_ms: outcome.undo_deadline_ms,
        mutation_receipt: Some(receipt),
    })
}

/// 回滚导入批次（60 秒内撤销与历史回滚共用）。
pub fn rollback_import_batch(
    db: &SqlCipherDb,
    cold: &ColdStore,
    batch_id: &str,
    now_ms: i64,
) -> Result<ImportRollbackBatchResponse, IpcError> {
    let outcome = repo::import_batches::rollback_import_batch(db, cold, batch_id, now_ms)?;
    let status = status_from_db(&outcome.status);
    let receipt = (!outcome.already_rolled_back).then(|| MutationReceipt {
        revision: outcome.revision,
        domains: vec![MutationDomain::Entities, MutationDomain::Graph],
        affected_entity_ids: Vec::new(),
        primary_entity_id: None,
        summary: Some(format!(
            "回滚批次 {batch_id}: created={} updated={} skipped_modified={} skipped_dependents={}",
            outcome.reverted_created,
            outcome.reverted_updated,
            outcome.skipped_modified_after_import,
            outcome.skipped_has_dependents
        )),
    });
    Ok(ImportRollbackBatchResponse {
        batch_id: batch_id.to_string(),
        status,
        reverted_created: outcome.reverted_created,
        reverted_updated: outcome.reverted_updated,
        skipped_modified_after_import: outcome.skipped_modified_after_import,
        skipped_has_dependents: outcome.skipped_has_dependents,
        already_rolled_back: outcome.already_rolled_back,
        mutation_receipt: receipt,
    })
}

fn status_from_db(value: &str) -> ImportBatchStatus {
    match value {
        "rolled_back" => ImportBatchStatus::RolledBack,
        "partial_rollback" => ImportBatchStatus::PartialRollback,
        _ => ImportBatchStatus::Committed,
    }
}

fn entity_type_for_kind(kind: ImportRecordKind) -> EntityType {
    match kind {
        ImportRecordKind::Account => EntityType::PlatformAccount,
        ImportRecordKind::Card => EntityType::Card,
        ImportRecordKind::Identity => EntityType::Identity,
    }
}

fn new_import_id(prefix: &str) -> Result<String, IpcError> {
    let bytes = random_bytes::<16>()
        .map_err(|err| IpcError::storage(format!("安全随机数不可用: {err}")))?;
    Ok(format!("{prefix}_{}", hex_encode(&bytes)))
}

fn brand_from(value: &str) -> CardBrand {
    match normalize_brand(value).as_str() {
        "visa" => CardBrand::Visa,
        "mastercard" => CardBrand::Mastercard,
        "amex" => CardBrand::Amex,
        "unionpay" => CardBrand::Unionpay,
        "jcb" => CardBrand::Jcb,
        "discover" => CardBrand::Discover,
        _ => CardBrand::Other,
    }
}

fn service_type_for(record: &ImportRecord) -> ServiceType {
    let haystack = format!(
        "{} {}",
        record.platform_name.as_deref().unwrap_or(""),
        record.login_url.as_deref().unwrap_or("")
    )
    .to_ascii_lowercase();
    if haystack.contains("bank")
        || haystack.contains("pay")
        || haystack.contains("finance")
        || haystack.contains("stripe")
        || haystack.contains("paypal")
    {
        ServiceType::FinancePayments
    } else if haystack.contains("aws")
        || haystack.contains("azure")
        || haystack.contains("cloud")
        || haystack.contains("gcp")
    {
        ServiceType::CloudServers
    } else if haystack.contains("github")
        || haystack.contains("gitlab")
        || haystack.contains("dev")
    {
        ServiceType::DevOps
    } else if haystack.contains("netflix")
        || haystack.contains("spotify")
        || haystack.contains("subscription")
    {
        ServiceType::Subscriptions
    } else {
        ServiceType::SocialCustom
    }
}

fn safe_display(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        "Imported".to_string()
    } else {
        trimmed.chars().take(256).collect()
    }
}

struct Planner<'a> {
    db: &'a SqlCipherDb,
    cold: &'a ColdStore,
    now: i64,
    inventory: Inventory,
    default_group_id: Option<String>,
    group_by_name: BTreeMap<String, String>,
    created_groups: Vec<crate::core::entities::Group>,
    created: Vec<Entity>,
    updated: Vec<ImportEntityUpdate>,
    created_edges: Vec<Edge>,
    edge_keys: BTreeSet<String>,
    planned_addresses: BTreeMap<String, (String, Option<String>)>,
    planned_identities: BTreeMap<String, String>,
    planned_cards: BTreeMap<String, String>,
    batch_accounts: BTreeMap<String, String>,
    placeholder_address_id: Option<String>,
    guards: Vec<InFlightColdGuard>,
}

#[derive(Default)]
struct RecordRefs {
    password: Option<SecretRef>,
    totp: Option<SecretRef>,
    pan: Option<SecretRef>,
    cvv: Option<SecretRef>,
}

impl<'a> Planner<'a> {
    fn new(
        db: &'a SqlCipherDb,
        cold: &'a ColdStore,
        inventory: &Inventory,
        default_group_id: Option<String>,
        now: i64,
    ) -> Result<Self, IpcError> {
        let groups = repo::list_groups(db)?;
        let mut group_by_name = BTreeMap::new();
        for group in &groups {
            group_by_name.insert(group.name.to_ascii_lowercase(), group.id.clone());
        }
        Ok(Self {
            db,
            cold,
            now,
            inventory: Inventory {
                accounts: inventory.accounts.clone(),
                cards: inventory.cards.clone(),
                addresses: inventory.addresses.clone(),
                identity_by_name: inventory.identity_by_name.clone(),
            },
            default_group_id,
            group_by_name,
            created_groups: Vec::new(),
            created: Vec::new(),
            updated: Vec::new(),
            created_edges: Vec::new(),
            edge_keys: BTreeSet::new(),
            planned_addresses: BTreeMap::new(),
            planned_identities: BTreeMap::new(),
            planned_cards: BTreeMap::new(),
            batch_accounts: BTreeMap::new(),
            placeholder_address_id: None,
            guards: Vec::new(),
        })
    }

    fn plan_record(
        &mut self,
        record: &ImportRecord,
        cluster: Option<&RowCluster>,
        policy: Option<ImportConflictPolicy>,
    ) -> Result<(), IpcError> {
        let policy = policy.unwrap_or(ImportConflictPolicy::CreateSeparate);
        let force_separate_address = cluster.is_some_and(|cluster| {
            cluster.cluster_id.starts_with("impc_addr_")
                && policy == ImportConflictPolicy::CreateSeparate
        });
        let address_id = self.resolve_address(record, force_separate_address)?;
        let identity_id = self.resolve_identity(record, address_id.as_deref())?;
        let refs = self.seal_record_secrets(record)?;
        let group_ids = self.group_ids_for(record)?;

        match record.kind {
            ImportRecordKind::Account => {
                let account_key = record.account_key();
                let existing_id = account_key
                    .as_ref()
                    .and_then(|key| self.batch_accounts.get(key).cloned())
                    .or_else(|| {
                        account_key.as_ref().and_then(|key| {
                            self.inventory
                                .accounts
                                .iter()
                                .find(|account| &account.key == key)
                                .map(|account| account.id.clone())
                        })
                    });
                if let (Some(key), Some(id)) = (&account_key, &existing_id) {
                    self.batch_accounts.insert(key.clone(), id.clone());
                }
                let account_id = if let Some(existing_id) = existing_id {
                    if policy == ImportConflictPolicy::CreateSeparate {
                        let id = self.create_account(
                            record,
                            &refs,
                            identity_id.as_deref(),
                            group_ids.clone(),
                        )?;
                        if let Some(key) = &account_key {
                            self.batch_accounts.insert(key.clone(), id.clone());
                        }
                        id
                    } else if self.created.iter().any(|entity| entity.id == existing_id) {
                        let index = self
                            .created
                            .iter()
                            .position(|entity| entity.id == existing_id)
                            .ok_or_else(|| IpcError::storage("导入内存实体索引丢失"))?;
                        let old = self.created[index].clone();
                        let new = self.apply_account_update(
                            &old,
                            record,
                            &refs,
                            identity_id.as_deref(),
                            group_ids.clone(),
                            policy,
                        )?;
                        self.created[index] = new;
                        existing_id
                    } else {
                        self.update_account(
                            &existing_id,
                            record,
                            &refs,
                            identity_id.as_deref(),
                            group_ids.clone(),
                            policy,
                        )?
                    }
                } else {
                    let id = self.create_account(
                        record,
                        &refs,
                        identity_id.as_deref(),
                        group_ids.clone(),
                    )?;
                    if let Some(key) = &account_key {
                        self.batch_accounts.insert(key.clone(), id.clone());
                    }
                    id
                };
                if let Some(address_id) = &address_id {
                    self.link(&account_id, address_id, EdgeRelation::Uses)?;
                }
                if let Some(identity_id) = &identity_id {
                    self.link(&account_id, identity_id, EdgeRelation::RegisteredWith)?;
                }
                if record.card.is_some() {
                    if let Some(card_id) = self.resolve_card(
                        record,
                        &refs,
                        address_id.as_deref(),
                        identity_id.as_deref(),
                        policy,
                        group_ids,
                    )? {
                        self.link(&account_id, &card_id, EdgeRelation::Owns)?;
                    }
                }
            }
            ImportRecordKind::Card => {
                let existing_id = cluster
                    .filter(|cluster| cluster.cluster_id.starts_with("impc_card_"))
                    .and_then(|_| {
                        record.card_last4().and_then(|last4| {
                            let brand = record
                                .card
                                .as_ref()
                                .and_then(|card| card.brand.as_deref())
                                .map(normalize_brand)
                                .unwrap_or_default();
                            self.inventory
                                .cards
                                .iter()
                                .find(|card| {
                                    card.last4 == last4
                                        && (brand.is_empty() || card.brand == brand)
                                })
                                .map(|card| card.id.clone())
                        })
                    });
                let card_id = self.resolve_card_with_existing(
                    record,
                    &refs,
                    address_id.as_deref(),
                    identity_id.as_deref(),
                    existing_id.as_deref(),
                    policy,
                    group_ids,
                )?;
                if let Some(card_id) = card_id {
                    if let Some(address_id) = &address_id {
                        self.link(&card_id, address_id, EdgeRelation::BilledTo)?;
                    }
                    if let Some(identity_id) = &identity_id {
                        self.link(&card_id, identity_id, EdgeRelation::RegisteredWith)?;
                    }
                }
            }
            ImportRecordKind::Identity => {
                if let Some(identity_id) = &identity_id {
                    if let Some(address_id) = &address_id {
                        self.link(identity_id, address_id, EdgeRelation::Uses)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn resolve_address(
        &mut self,
        record: &ImportRecord,
        force_separate: bool,
    ) -> Result<Option<String>, IpcError> {
        let Some(input) = record.address_input() else {
            if record.kind == ImportRecordKind::Card {
                return Ok(Some(self.ensure_placeholder_address()?));
            }
            return Ok(None);
        };
        let fingerprint = input.fingerprint().1;
        let person = record.person_name().map(|name| normalize_person_name(&name));
        if !force_separate {
            if let Some((id, planned_person)) = self.planned_addresses.get(&fingerprint) {
                if planned_person.is_none() || person.is_none() || planned_person == &person {
                    return Ok(Some(id.clone()));
                }
            }
        }
        if !force_separate {
            if let Some(existing) = self
                .inventory
                .addresses
                .iter()
                .find(|address| address.fingerprint == fingerprint)
            {
                let same_person = person.is_none()
                    || existing.holders.is_empty()
                    || person
                        .as_ref()
                        .is_some_and(|person| existing.holders.contains(person));
                if same_person {
                    return Ok(Some(existing.id.clone()));
                }
                // 高危跨主体地址：任何非 Skip 策略都创建独立地址，绝不静默合并。
            }
        }
        let id = new_import_id("ent")?;
        let entity = build_address_entity(&id, input, self.now);
        self.created.push(entity);
        self.planned_addresses
            .insert(fingerprint, (id.clone(), person));
        Ok(Some(id))
    }

    fn ensure_placeholder_address(&mut self) -> Result<String, IpcError> {
        if let Some(id) = &self.placeholder_address_id {
            return Ok(id.clone());
        }
        let input = AddressInput {
            label: Some("imported billing".to_string()),
            country_code: "ZZ".to_string(),
            region_code: None,
            admin_area: None,
            city: None,
            line1: Some("Card billing address unspecified".to_string()),
            line2: None,
            postal_code: "00000".to_string(),
            notes: None,
        };
        let id = new_import_id("ent")?;
        let entity = build_address_entity(&id, &input, self.now);
        self.created.push(entity);
        self.placeholder_address_id = Some(id.clone());
        Ok(id)
    }

    fn resolve_identity(
        &mut self,
        record: &ImportRecord,
        address_id: Option<&str>,
    ) -> Result<Option<String>, IpcError> {
        let (display_name, source) = if let Some(identity) = &record.identity {
            match identity.display_name() {
                Some(name) => (name, Some(identity.clone())),
                None => return Ok(None),
            }
        } else if let Some(holder) = record
            .card
            .as_ref()
            .and_then(|card| card.holder_name.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            (holder.to_string(), None)
        } else {
            return Ok(None);
        };
        let normalized = normalize_person_name(&display_name);
        if let Some(id) = self.planned_identities.get(&normalized) {
            return Ok(Some(id.clone()));
        }
        if let Some(id) = self.inventory.identity_by_name.get(&normalized) {
            return Ok(Some(id.clone()));
        }
        let id = new_import_id("ent")?;
        let mut attributes = source.unwrap_or_else(|| {
            let mut parts = display_name.split_whitespace();
            let mut identity = super::IdentityInput::default();
            identity.first_name = parts.next().map(str::to_string);
            let rest = parts.collect::<Vec<_>>().join(" ");
            identity.last_name = (!rest.is_empty()).then_some(rest);
            identity
        });
        if attributes.chinese_name.is_none()
            && attributes.first_name.is_none()
            && attributes.last_name.is_none()
        {
            attributes.chinese_name = Some(display_name.clone());
        }
        let entity = Entity::new(
            id.clone(),
            safe_display(&display_name),
            EntityAttributes::Identity(IdentityAttributes {
                chinese_name: attributes.chinese_name.take(),
                first_name: attributes.first_name.take(),
                last_name: attributes.last_name.take(),
                subject_type: SubjectType::NaturalPerson,
                date_of_birth: attributes.date_of_birth.take(),
                incorporation_date: None,
                nationality: attributes.nationality.take(),
                primary_address_id: address_id.map(str::to_string),
                documents: Vec::new(),
                notes: attributes.notes.take(),
            }),
            self.now,
        );
        self.created.push(entity);
        self.planned_identities
            .insert(normalized.clone(), id.clone());
        Ok(Some(id))
    }

    fn seal_record_secrets(&mut self, record: &ImportRecord) -> Result<RecordRefs, IpcError> {
        let mut refs = RecordRefs::default();
        if let Some(password) = record.password.as_deref().filter(|value| !value.is_empty()) {
            refs.password = Some(self.seal(SecretKind::Password, password)?);
        }
        if let Some(totp) = record.totp_secret.as_deref().filter(|value| !value.is_empty()) {
            refs.totp = Some(self.seal(SecretKind::TotpSecret, totp)?);
        }
        if let Some(card) = &record.card {
            if let Some(number) = card.number.as_deref().map(only_digits).filter(|v| !v.is_empty()) {
                refs.pan = Some(self.seal(SecretKind::Pan, &number)?);
            }
            if let Some(cvv) = card.cvv.as_deref().filter(|value| !value.is_empty()) {
                refs.cvv = Some(self.seal(SecretKind::Cvv, cvv)?);
            }
        }
        Ok(refs)
    }

    fn seal(&mut self, kind: SecretKind, plaintext: &str) -> Result<SecretRef, IpcError> {
        let (blob, guard) = self
            .cold
            .put_leased(plaintext.as_bytes(), Some("application/octet-stream"))
            .map_err(|err| IpcError::storage(format!("写入导入冷块失败: {err}")))?;
        self.guards.push(guard);
        Ok(SecretRef {
            kind,
            cold_blob_id: blob.blob_id,
            hint: None,
        })
    }

    fn group_ids_for(&mut self, record: &ImportRecord) -> Result<Vec<String>, IpcError> {
        let mut ids = Vec::new();
        if let Some(default_group_id) = self.default_group_id.clone() {
            self.ensure_group_by_id(&default_group_id)?;
            ids.push(default_group_id);
        }
        if let Some(name) = record
            .group_name
            .as_deref()
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            ids.push(self.ensure_group_by_name(name)?);
        }
        ids.sort();
        ids.dedup();
        Ok(ids)
    }

    fn ensure_group_by_name(&mut self, name: &str) -> Result<String, IpcError> {
        let key = name.to_ascii_lowercase();
        if let Some(id) = self.group_by_name.get(&key) {
            return Ok(id.clone());
        }
        let id = new_import_id("grp")?;
        let group = crate::core::entities::Group {
            id: id.clone(),
            name: name.chars().take(64).collect(),
            cross_group_isolation: false,
            sort_order: Some(0),
            created_at: self.now,
            updated_at: Some(self.now),
        };
        self.created_groups.push(group);
        self.group_by_name.insert(key, id.clone());
        Ok(id)
    }

    fn ensure_group_by_id(&mut self, id: &str) -> Result<(), IpcError> {
        if self
            .created_groups
            .iter()
            .any(|group| group.id == id)
            || self.group_by_name.values().any(|value| value == id)
        {
            return Ok(());
        }
        let group = crate::core::entities::Group {
            id: id.to_string(),
            name: id.to_string(),
            cross_group_isolation: false,
            sort_order: Some(0),
            created_at: self.now,
            updated_at: Some(self.now),
        };
        self.created_groups.push(group);
        self.group_by_name.insert(id.to_ascii_lowercase(), id.to_string());
        Ok(())
    }

    fn create_account(
        &mut self,
        record: &ImportRecord,
        refs: &RecordRefs,
        identity_id: Option<&str>,
        group_ids: Vec<String>,
    ) -> Result<String, IpcError> {
        let id = new_import_id("ent")?;
        let mut entity = Entity::new(
            id.clone(),
            safe_display(&record.display_name),
            EntityAttributes::PlatformAccount(PlatformAccountAttributes {
                platform_name: record
                    .platform_name
                    .clone()
                    .unwrap_or_else(|| derive_platform_name(record)),
                service_type: service_type_for(record),
                login_url: record.login_url.clone(),
                login_method: Some(PlatformLoginMethod::Password),
                primary_email_id: None,
                handle: record
                    .username
                    .clone()
                    .or_else(|| record.email.clone()),
                password_ref: refs.password.clone(),
                password_hint: None,
                totp_secret_ref: refs.totp.clone(),
                backup_codes_ref: None,
                security_questions: Vec::new(),
                registration_identity_id: identity_id.map(str::to_string),
                registration_address_snapshot: None,
                registration_postal_code: None,
                registration_ip_snapshot_id: None,
                registered_at: None,
                container_id: None,
                status: Some(PlatformAccountStatus::Active),
                subscription: None,
                session_state_ref: None,
                cookie_ttl_summary: None,
                notes: account_notes(record),
            }),
            self.now,
        );
        entity.group_ids = group_ids;
        self.created.push(entity);
        Ok(id)
    }

    fn update_account(
        &mut self,
        existing_id: &str,
        record: &ImportRecord,
        refs: &RecordRefs,
        identity_id: Option<&str>,
        group_ids: Vec<String>,
        policy: ImportConflictPolicy,
    ) -> Result<String, IpcError> {
        let old = repo::get_entity(self.db, existing_id)
            .map_err(|err| IpcError::from(err))?
            .entity;
        let new = self.apply_account_update(
            &old,
            record,
            refs,
            identity_id,
            group_ids,
            policy,
        )?;
        self.push_update(old, new, existing_id)?;
        Ok(existing_id.to_string())
    }

    fn apply_account_update(
        &self,
        old: &Entity,
        record: &ImportRecord,
        refs: &RecordRefs,
        identity_id: Option<&str>,
        group_ids: Vec<String>,
        policy: ImportConflictPolicy,
    ) -> Result<Entity, IpcError> {
        let mut new = old.clone();
        let EntityAttributes::PlatformAccount(account) = &mut new.attributes else {
            return Err(IpcError::storage(
                "聚类命中实体不是平台账号，已拒绝跨类型覆写",
            ));
        };
        if policy != ImportConflictPolicy::Merge {
            new.display_name = safe_display(&record.display_name);
        }
        if policy == ImportConflictPolicy::Merge {
            if account.platform_name.trim().is_empty() {
                account.platform_name = record
                    .platform_name
                    .clone()
                    .unwrap_or_else(|| derive_platform_name(record));
            }
            if account.login_url.is_none() {
                account.login_url = record.login_url.clone();
            }
            if account.handle.is_none() {
                account.handle = record.username.clone().or_else(|| record.email.clone());
            }
            if account.notes.is_none() {
                account.notes = account_notes(record);
            }
            if account.password_ref.is_none() {
                account.password_ref = refs.password.clone();
            }
            if account.totp_secret_ref.is_none() {
                account.totp_secret_ref = refs.totp.clone();
            }
        } else {
            if let Some(platform) = &record.platform_name {
                account.platform_name = platform.clone();
            }
            if let Some(url) = &record.login_url {
                account.login_url = Some(url.clone());
            }
            if let Some(handle) = record.username.clone().or_else(|| record.email.clone()) {
                account.handle = Some(handle);
            }
            if record.notes.is_some() || record.email.is_some() {
                account.notes = account_notes(record);
            }
            if refs.password.is_some() {
                account.password_ref = refs.password.clone();
            }
            if refs.totp.is_some() {
                account.totp_secret_ref = refs.totp.clone();
            }
        }
        if let Some(identity_id) = identity_id {
            account.registration_identity_id = Some(identity_id.to_string());
        }
        new.updated_at = self.now;
        new.group_ids = union_groups(&old.group_ids, &group_ids);
        Ok(new)
    }

    fn resolve_card(
        &mut self,
        record: &ImportRecord,
        refs: &RecordRefs,
        address_id: Option<&str>,
        identity_id: Option<&str>,
        policy: ImportConflictPolicy,
        group_ids: Vec<String>,
    ) -> Result<Option<String>, IpcError> {
        self.resolve_card_with_existing(
            record,
            refs,
            address_id,
            identity_id,
            None,
            policy,
            group_ids,
        )
    }

    fn resolve_card_with_existing(
        &mut self,
        record: &ImportRecord,
        refs: &RecordRefs,
        address_id: Option<&str>,
        identity_id: Option<&str>,
        existing_id: Option<&str>,
        policy: ImportConflictPolicy,
        group_ids: Vec<String>,
    ) -> Result<Option<String>, IpcError> {
        let Some(card) = &record.card else {
            return Ok(None);
        };
        let last4 = record.card_last4().unwrap_or_default();
        if last4.is_empty() {
            return Ok(None);
        }
        if let Some(existing_id) = existing_id {
            if policy != ImportConflictPolicy::CreateSeparate
                && policy != ImportConflictPolicy::Skip
            {
                return self
                    .update_card(
                        existing_id,
                        record,
                        refs,
                        address_id,
                        identity_id,
                        policy,
                        group_ids,
                    )
                    .map(Some);
            }
        }
        let brand = card
            .brand
            .as_deref()
            .map(normalize_brand)
            .or_else(|| card.number.as_deref().map(|number| {
                normalize_brand(super::detect_card_brand(number))
            }))
            .unwrap_or_else(|| "other".to_string());
        let planned_key = format!("{brand}|{last4}");
        if let Some(id) = self.planned_cards.get(&planned_key) {
            return Ok(Some(id.clone()));
        }
        if let Some(existing) = self.inventory.cards.iter().find(|item| {
            item.last4 == last4 && (item.brand == brand || brand == "other")
        }) {
            self.planned_cards
                .insert(planned_key, existing.id.clone());
            return Ok(Some(existing.id.clone()));
        }
        let id = new_import_id("ent")?;
        let billing = match address_id {
            Some(address_id) => address_id.to_string(),
            None => self.ensure_placeholder_address()?,
        };
        let mut entity = Entity::new(
            id.clone(),
            safe_display(&record.display_name),
            EntityAttributes::Card(CardAttributes {
                label: card.label.clone(),
                holder_identity_id: identity_id.map(str::to_string),
                brand: brand_from(&brand),
                last4,
                pan_ref: refs.pan.clone(),
                expiry_month: card.expiry_month,
                expiry_year: card.expiry_year,
                cvv_ref: refs.cvv.clone(),
                billing_address_id: billing,
                bin_country: None,
                currency: None,
                status: None,
                notes: record.notes.clone(),
            }),
            self.now,
        );
        entity.group_ids = group_ids;
        self.created.push(entity);
        self.planned_cards.insert(planned_key, id.clone());
        Ok(Some(id))
    }

    fn update_card(
        &mut self,
        existing_id: &str,
        record: &ImportRecord,
        refs: &RecordRefs,
        address_id: Option<&str>,
        identity_id: Option<&str>,
        policy: ImportConflictPolicy,
        group_ids: Vec<String>,
    ) -> Result<String, IpcError> {
        let old = repo::get_entity(self.db, existing_id)
            .map_err(|err| IpcError::from(err))?
            .entity;
        let mut new = old.clone();
        let EntityAttributes::Card(card) = &mut new.attributes else {
            return self
                .resolve_card_with_existing(
                    record,
                    refs,
                    address_id,
                    identity_id,
                    None,
                    policy,
                    group_ids,
                )
                .map(|value| value.unwrap_or_default());
        };
        let Some(input) = &record.card else {
            return Ok(existing_id.to_string());
        };
        if policy != ImportConflictPolicy::Merge {
            new.display_name = safe_display(&record.display_name);
        }
        if let Some(brand) = &input.brand {
            card.brand = brand_from(brand);
        }
        if let Some(last4) = record.card_last4() {
            card.last4 = last4;
        }
        if refs.pan.is_some() {
            card.pan_ref = refs.pan.clone();
        }
        if refs.cvv.is_some() {
            card.cvv_ref = refs.cvv.clone();
        }
        if input.expiry_month.is_some() {
            card.expiry_month = input.expiry_month;
            card.expiry_year = input.expiry_year;
        }
        if let Some(address_id) = address_id {
            card.billing_address_id = address_id.to_string();
        }
        if let Some(identity_id) = identity_id {
            card.holder_identity_id = Some(identity_id.to_string());
        }
        if record.notes.is_some() {
            card.notes = record.notes.clone();
        }
        new.updated_at = self.now;
        new.group_ids = union_groups(&old.group_ids, &group_ids);
        self.push_update(old, new, existing_id)?;
        Ok(existing_id.to_string())
    }

    fn push_update(
        &mut self,
        old: Entity,
        new: Entity,
        existing_id: &str,
    ) -> Result<(), IpcError> {
        // 同一既有实体在一批内被多行命中时，只保留一个原始 pre-image，
        // 后续行合并到最终 new，避免回滚出现重复快照。
        if let Some(index) = self
            .updated
            .iter()
            .position(|update| update.new.id == existing_id)
        {
            let mut merged = new;
            merged.group_ids =
                union_groups(&self.updated[index].new.group_ids, &merged.group_ids);
            self.updated[index].new = merged;
            return Ok(());
        }
        let (old_hmac, old_blob) = old_password_fingerprint(self.db, existing_id)?;
        let old_group_ids = old.group_ids.clone();
        self.updated.push(ImportEntityUpdate {
            old,
            new,
            old_group_ids,
            old_password_hmac: old_hmac,
            old_password_blob_id: old_blob,
        });
        Ok(())
    }

    fn link(
        &mut self,
        from_entity_id: &str,
        to_entity_id: &str,
        relation: EdgeRelation,
    ) -> Result<(), IpcError> {
        if from_entity_id == to_entity_id {
            return Ok(());
        }
        let key = format!(
            "{from_entity_id}|{to_entity_id}|{}",
            serde_json::to_value(&relation)
                .ok()
                .and_then(|value| value.as_str().map(str::to_string))
                .unwrap_or_default()
        );
        if self.edge_keys.contains(&key) {
            return Ok(());
        }
        if edge_exists(self.db, from_entity_id, to_entity_id, &relation)? {
            self.edge_keys.insert(key);
            return Ok(());
        }
        let id = new_import_id("edge")?;
        self.created_edges.push(Edge {
            id,
            from_entity_id: from_entity_id.to_string(),
            to_entity_id: to_entity_id.to_string(),
            relation,
            group_id: None,
            first_seen_at: Some(self.now),
            last_seen_at: Some(self.now),
            metadata: None,
            risk_propagation: Vec::new(),
            created_at: self.now,
        });
        self.edge_keys.insert(key);
        Ok(())
    }
}

fn import_record_batch_key(record: &ImportRecord) -> Option<String> {
    if let Some(key) = record.account_key() {
        return Some(format!("acct|{key}"));
    }
    if let Some(last4) = record.card_last4() {
        let brand = record
            .card
            .as_ref()
            .and_then(|card| card.brand.as_deref())
            .map(normalize_brand)
            .unwrap_or_default();
        return Some(format!("card|{brand}|{last4}"));
    }
    record
        .address_input()
        .map(|address| format!("addr|{}", address.fingerprint().1))
}

fn cluster_has_existing(
    inventory: &Inventory,
    record: &ImportRecord,
    cluster: &RowCluster,
) -> bool {
    if cluster.cluster_id.starts_with("impc_acct_") {
        return record
            .account_key()
            .is_some_and(|key| inventory.accounts.iter().any(|account| account.key == key));
    }
    if cluster.cluster_id.starts_with("impc_card_") {
        let Some(last4) = record.card_last4() else {
            return false;
        };
        let brand = record
            .card
            .as_ref()
            .and_then(|card| card.brand.as_deref())
            .map(normalize_brand)
            .unwrap_or_default();
        return inventory.cards.iter().any(|card| {
            card.last4 == last4 && (brand.is_empty() || card.brand == brand)
        });
    }
    if cluster.cluster_id.starts_with("impc_addr_") {
        return record
            .address_input()
            .map(|address| address.fingerprint().1)
            .is_some_and(|fingerprint| {
                inventory
                    .addresses
                    .iter()
                    .any(|address| address.fingerprint == fingerprint)
            });
    }
    false
}

fn union_groups(old: &[String], new: &[String]) -> Vec<String> {
    let mut ids = old.to_vec();
    ids.extend(new.iter().cloned());
    ids.sort();
    ids.dedup();
    ids
}

fn build_address_entity(id: &str, input: &AddressInput, now: i64) -> Entity {
    let (algo, fingerprint) = input.fingerprint();
    let display = input
        .label
        .clone()
        .or_else(|| input.city.clone())
        .or_else(|| input.line1.clone())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| format!("Address {}", &fingerprint[..12]));
    Entity::new(
        id.to_string(),
        safe_display(&display),
        EntityAttributes::Address(AddressAttributes {
            label: input.label.clone(),
            country_code: input.country_code.clone(),
            region_code: input.region_code.clone(),
            admin_area: input.admin_area.clone(),
            city: input.city.clone(),
            line1: input.line1.clone(),
            line2: input.line2.clone(),
            postal_code: input.postal_code.clone(),
            fingerprint: Some(fingerprint),
            fingerprint_algo: Some(algo),
            is_default_billing: None,
            notes: input.notes.clone(),
        }),
        now,
    )
}

fn account_notes(record: &ImportRecord) -> Option<String> {
    let mut notes = record.notes.clone().unwrap_or_default();
    if record.username.is_some() {
        if let Some(email) = record.email.as_deref().filter(|email| !email.is_empty()) {
            if !notes.contains(email) {
                if !notes.is_empty() {
                    notes.push('\n');
                }
                notes.push_str("email: ");
                notes.push_str(email);
            }
        }
    }
    (!notes.is_empty()).then_some(notes)
}

fn derive_platform_name(record: &ImportRecord) -> String {
    record
        .login_url
        .as_deref()
        .and_then(|url| {
            let normalized = super::normalize_platform_url(url);
            normalized
                .split('/')
                .next()
                .filter(|value| !value.is_empty())
                .map(str::to_string)
        })
        .or_else(|| record.platform_name.clone())
        .unwrap_or_else(|| "Imported Platform".to_string())
}

fn old_password_fingerprint(
    db: &SqlCipherDb,
    entity_id: &str,
) -> Result<(Option<String>, Option<String>), IpcError> {
    db.conn()
        .query_row(
            "SELECT hmac_hex, cold_blob_id FROM password_fingerprints \
             WHERE entity_id = ?1 AND source_kind = 'entity_current' AND hmac_version = ?2 \
             ORDER BY created_at DESC LIMIT 1;",
            rusqlite::params![entity_id, HMAC_VERSION],
            |row| Ok((Some(row.get::<_, String>(0)?), Some(row.get::<_, String>(1)?))),
        )
        .optional()
        .map(|value| value.unwrap_or((None, None)))
        .map_err(|err| IpcError::storage(format!("读取旧密码指纹失败: {err}")))
}

fn edge_exists(
    db: &SqlCipherDb,
    from_entity_id: &str,
    to_entity_id: &str,
    relation: &EdgeRelation,
) -> Result<bool, IpcError> {
    let relation = serde_json::to_value(relation)
        .ok()
        .and_then(|value| value.as_str().map(str::to_string))
        .unwrap_or_default();
    let count: i64 = db
        .conn()
        .query_row(
            "SELECT COUNT(*) FROM edges WHERE from_entity_id = ?1 AND to_entity_id = ?2 \
             AND relation = ?3;",
            rusqlite::params![from_entity_id, to_entity_id, relation],
            |row| row.get(0),
        )
        .map_err(|err| IpcError::storage(format!("查询既有边失败: {err}")))?;
    Ok(count > 0)
}

// ===========================================================================
// 失败 CSV 与模板
// ===========================================================================

const FAILED_CSV_FIXED_HEADERS: &[&str] = &[
    "row_number",
    "field_name",
    "error_code",
    "message",
    "suggestion",
];

pub fn export_failed_csv(
    output: &Path,
    failures: &[ImportRowFailure],
) -> Result<(u64, u64), IpcError> {
    let mut preview_headers = BTreeSet::new();
    for failure in failures {
        for key in failure.masked_row_preview.keys() {
            if !FAILED_CSV_FIXED_HEADERS.contains(&key.as_str()) {
                preview_headers.insert(key.clone());
            }
        }
    }
    let preview_headers = preview_headers.into_iter().collect::<Vec<_>>();
    let mut writer = csv::WriterBuilder::new()
        .from_path(output)
        .map_err(|err| IpcError::storage(format!("创建失败 CSV 失败: {err}")))?;
    let mut header = FAILED_CSV_FIXED_HEADERS
        .iter()
        .map(|value| neutralize(value))
        .collect::<Vec<_>>();
    header.extend(preview_headers.iter().map(|value| neutralize(value)));
    writer
        .write_record(header.iter().map(String::as_str))
        .map_err(|err| IpcError::storage(format!("写入失败 CSV 表头失败: {err}")))?;

    for failure in failures {
        let error_code = serde_json::to_value(failure.error_code)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| "validation_failed".to_string());
        let message = scrub_failure_text(&failure.message, failure);
        let suggestion = scrub_failure_text(&failure.suggestion, failure);
        let mut row = vec![
            failure.row_number.to_string(),
            neutralize(&failure.field_name),
            neutralize(&error_code),
            neutralize(&message),
            neutralize(&suggestion),
        ];
        for key in &preview_headers {
            let value = failure
                .masked_row_preview
                .get(key)
                .map(|value| {
                    if super::sensitive_key(key) {
                        SENSITIVE_MASK.to_string()
                    } else {
                        value.clone()
                    }
                })
                .unwrap_or_default();
            row.push(neutralize(&value));
        }
        writer
            .write_record(row.iter().map(String::as_str))
            .map_err(|err| IpcError::storage(format!("写入失败 CSV 行失败: {err}")))?;
    }
    writer
        .flush()
        .map_err(|err| IpcError::storage(format!("刷新失败 CSV 失败: {err}")))?;
    drop(writer);
    let size = fs::metadata(output)
        .map_err(|err| IpcError::storage(format!("读取失败 CSV 大小失败: {err}")))?
        .len();
    Ok((failures.len() as u64, size))
}

fn scrub_failure_text(text: &str, failure: &ImportRowFailure) -> String {
    let mut scrubbed = text.to_string();
    for (key, value) in &failure.masked_row_preview {
        if super::sensitive_key(key) && !value.is_empty() && value != SENSITIVE_MASK {
            scrubbed = scrubbed.replace(value, SENSITIVE_MASK);
        }
    }
    scrubbed
}

fn neutralize(value: &str) -> String {
    super::neutralize_csv_injection(value)
}

const TEMPLATE_HEADERS: &[&str] = &[
    "title",
    "url",
    "username",
    "email",
    "password",
    "totp",
    "notes",
    "group",
    "card_number",
    "cvv",
    "expiry",
    "cardholder",
    "country",
    "region",
    "city",
    "address",
    "zip",
    "first_name",
    "last_name",
    "dob",
    "nationality",
    "phone",
];

const TEMPLATE_EXAMPLE: &[&str] = &[
    "Example Site",
    "https://example.com/login",
    "alice",
    "alice@example.com",
    "ChangeMe-123!",
    "JBSWY3DPEHPK3PXP",
    "示例备注",
    "Personal",
    "4242424242424242",
    "123",
    "12/29",
    "Alice Doe",
    "US",
    "US-CA",
    "San Francisco",
    "1 Infinite Loop",
    "94016",
    "Alice",
    "Doe",
    "1990-01-02",
    "US",
    "+1-415-555-0100",
];

pub fn write_template(output: &Path) -> Result<WriteImportTemplateResponse, IpcError> {
    let mut writer = csv::WriterBuilder::new()
        .from_path(output)
        .map_err(|err| IpcError::storage(format!("创建导入模板失败: {err}")))?;
    writer
        .write_record(TEMPLATE_HEADERS)
        .map_err(|err| IpcError::storage(format!("写入模板表头失败: {err}")))?;
    let example = TEMPLATE_EXAMPLE
        .iter()
        .map(|value| neutralize(value))
        .collect::<Vec<_>>();
    writer
        .write_record(&example)
        .map_err(|err| IpcError::storage(format!("写入模板示例失败: {err}")))?;
    writer
        .flush()
        .map_err(|err| IpcError::storage(format!("刷新导入模板失败: {err}")))?;
    drop(writer);
    let size = fs::metadata(output)
        .map_err(|err| IpcError::storage(format!("读取导入模板大小失败: {err}")))?
        .len();
    Ok(WriteImportTemplateResponse {
        output_path: output.to_string_lossy().to_string(),
        size_bytes: size,
    })
}

/// 供命令层读取批次失败行；批次不存在时返回空集。
pub fn failed_rows_for_batch(
    db: &SqlCipherDb,
    batch_id: &str,
) -> Result<Vec<ImportRowFailure>, IpcError> {
    let batch = repo::import_batches::load_import_batch(db, batch_id)?
        .ok_or_else(|| IpcError::not_found(format!("导入批次不存在: {batch_id}")))?;
    Ok(batch_failed_rows(&batch))
}

// ===========================================================================
// 单元测试
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::RiskStatus;
    use crate::core::import::test_support::{now_ms, ImportHarness};
    use crate::core::import::parsers;
    use crate::ipc::{
        ImportCommitRequest, ImportConflictPolicy, ImportErrorCode, ImportPreviewRequest,
        ImportRowFailure, ImportSourceFormat,
    };

    fn one_account_csv() -> String {
        [
            "title,url,username,email,password,totp,notes,group",
            "Example,https://example.com/login,alice,alice@example.com,S3cret!,JBSWY3DPEHPK3PXP,hello,Personal",
        ]
        .join("\n")
    }

    fn commit_one(harness: &ImportHarness, csv: &str) -> ImportCommitResponse {
        let path = harness.write_text("import.csv", csv);
        let parsed = parsers::parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Csv,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        let request = ImportCommitRequest {
            file_path: path.to_string_lossy().to_string(),
            format: ImportSourceFormat::Csv,
            column_mappings: Vec::new(),
            default_group_id: None,
            cluster_policies: BTreeMap::new(),
            row_overrides: BTreeMap::new(),
            excluded_row_numbers: Vec::new(),
            passphrase: None,
            key_file_path: None,
        };
        commit_parsed_import(
            &harness.db,
            &harness.cold,
            &harness.pwd,
            &harness.data_dir,
            parsed,
            &request,
            now_ms(),
        )
        .unwrap()
    }

    #[test]
    fn preview_masks_sensitive_fields() {
        let harness = ImportHarness::new("preview-mask");
        let path = harness.write_text("import.csv", &one_account_csv());
        let parsed = parsers::parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Csv,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        let disambiguation =
            disambiguate::disambiguate(&harness.db, &harness.pwd, &parsed.records).unwrap();
        let request = ImportPreviewRequest {
            file_path: path.to_string_lossy().to_string(),
            format: ImportSourceFormat::Csv,
            column_mappings: Vec::new(),
            default_group_id: None,
            passphrase: None,
            key_file_path: None,
        };
        let preview = build_preview(&harness.db, &parsed, &disambiguation, &request).unwrap();
        assert_eq!(preview.valid_rows, 1);
        assert_eq!(preview.preview_items.len(), 1);
        let summary = &preview.preview_items[0].masked_summary;
        assert!(!summary.contains("S3cret!"));
        assert!(summary.contains(SENSITIVE_MASK));
        for sample in &parsed.sample_rows {
            assert!(!sample.cells.values().any(|value| value == "S3cret!"));
        }
    }

    #[test]
    fn commit_then_immediate_rollback_is_idempotent() {
        let harness = ImportHarness::new("rollback-normal");
        let response = commit_one(&harness, &one_account_csv());
        assert_eq!(response.created_count, 1);
        assert!(harness.entity_count() >= 1);
        let batch_id = response.batch_id.clone();
        let rollback = rollback_import_batch(&harness.db, &harness.cold, &batch_id, now_ms())
            .unwrap();
        assert_eq!(rollback.status, ImportBatchStatus::RolledBack);
        assert_eq!(rollback.reverted_created, 1);
        assert_eq!(harness.entity_count(), 0);
        let again = rollback_import_batch(&harness.db, &harness.cold, &batch_id, now_ms())
            .unwrap();
        assert!(again.already_rolled_back);
        assert_eq!(again.reverted_created, 0);
        assert_eq!(again.reverted_updated, 0);
    }

    #[test]
    fn rollback_skips_entity_modified_after_import() {
        let harness = ImportHarness::new("rollback-modified");
        let response = commit_one(&harness, &one_account_csv());
        let account_id: String = harness
            .db
            .query_text("SELECT id FROM entities WHERE entity_type = 'platform_account';")
            .unwrap();
        harness
            .db
            .conn()
            .execute(
                "UPDATE entities SET version = version + 1 WHERE id = ?1;",
                rusqlite::params![account_id],
            )
            .unwrap();
        let rollback = rollback_import_batch(
            &harness.db,
            &harness.cold,
            &response.batch_id,
            now_ms(),
        )
        .unwrap();
        assert_eq!(rollback.status, ImportBatchStatus::PartialRollback);
        assert_eq!(rollback.skipped_modified_after_import, 1);
        assert_eq!(rollback.reverted_created, 0);
        assert_eq!(harness.entity_count(), 1);
    }

    #[test]
    fn rollback_skips_created_entity_with_external_edge() {
        let harness = ImportHarness::new("rollback-dependents");
        let response = commit_one(&harness, &one_account_csv());
        let account_id: String = harness
            .db
            .query_text("SELECT id FROM entities WHERE entity_type = 'platform_account';")
            .unwrap();
        let target = repo::upsert_entity(
            &harness.db,
            &harness.cold,
            &crate::ipc::UpsertEntityRequest {
                id: None,
                display_name: "External".to_string(),
                region_code: None,
                group_ids: Vec::new(),
                status: Some(RiskStatus::Normal),
                tags: Vec::new(),
                attributes: EntityAttributes::Identity(IdentityAttributes {
                    chinese_name: None,
                    first_name: Some("External".to_string()),
                    last_name: None,
                    subject_type: SubjectType::NaturalPerson,
                    date_of_birth: None,
                    incorporation_date: None,
                    nationality: None,
                    primary_address_id: None,
                    documents: Vec::new(),
                    notes: None,
                }),
                change_source: None,
                note: None,
            },
        )
        .unwrap();
        repo::upsert_edge(
            &harness.db,
            &crate::ipc::UpsertEdgeRequest {
                id: None,
                from_entity_id: account_id.clone(),
                to_entity_id: target.id.clone(),
                relation: EdgeRelation::Custom,
                group_id: None,
                metadata: None,
            },
        )
        .unwrap();
        let rollback = rollback_import_batch(
            &harness.db,
            &harness.cold,
            &response.batch_id,
            now_ms(),
        )
        .unwrap();
        assert_eq!(rollback.status, ImportBatchStatus::PartialRollback);
        assert_eq!(rollback.skipped_has_dependents, 1);
        let count: i64 = harness
            .db
            .query_i64("SELECT COUNT(*) FROM entities;")
            .unwrap();
        assert_eq!(count, 2);
    }

    #[test]
    fn rollback_of_updated_entity_and_gc_never_parse_null_blobs() {
        let harness = ImportHarness::new("rollback-update-gc");
        // 先导入一次形成既有账号。
        let first = commit_one(&harness, &one_account_csv());
        assert_eq!(first.failed_count, 0);
        let account_id: String = harness
            .db
            .query_text("SELECT id FROM entities WHERE entity_type = 'platform_account';")
            .unwrap();
        // 第二次同账号不同密码 → 更新并记录 pre_image。
        let second_csv = one_account_csv().replace("S3cret!", "N3wPass!");
        let path = harness.write_text("second.csv", &second_csv);
        let parsed = parsers::parse_import(
            path.to_str().unwrap(),
            ImportSourceFormat::Csv,
            &[],
            &harness.data_dir,
        )
        .unwrap();
        let disambiguation =
            disambiguate::disambiguate(&harness.db, &harness.pwd, &parsed.records).unwrap();
        let mut cluster_policies = BTreeMap::new();
        if let Some(cluster) = disambiguation.rows.get(&1) {
            cluster_policies.insert(
                cluster.cluster_id.clone(),
                ImportConflictPolicy::KeepNewPushHistory,
            );
        }
        let request = ImportCommitRequest {
            file_path: path.to_string_lossy().to_string(),
            format: ImportSourceFormat::Csv,
            column_mappings: Vec::new(),
            default_group_id: None,
            cluster_policies,
            row_overrides: BTreeMap::new(),
            excluded_row_numbers: Vec::new(),
            passphrase: None,
            key_file_path: None,
        };
        let second = commit_parsed_import(
            &harness.db,
            &harness.cold,
            &harness.pwd,
            &harness.data_dir,
            parsed,
            &request,
            now_ms(),
        )
        .unwrap();
        assert_eq!(second.updated_count, 1);
        assert!(second.created_count <= 1);
        let pre_images: String = harness
            .db
            .conn()
            .query_row(
                "SELECT pre_images_json FROM import_batches WHERE id = ?1;",
                rusqlite::params![second.batch_id],
                |row| row.get(0),
            )
            .unwrap();
        assert!(!pre_images.contains("\"blob_id\":null"));
        assert!(!pre_images.contains("\"cold_blob_id\":null"));
        assert!(pre_images.contains("old_password_hmac"));

        let rollback = rollback_import_batch(
            &harness.db,
            &harness.cold,
            &second.batch_id,
            now_ms(),
        )
        .unwrap();
        assert_eq!(rollback.status, ImportBatchStatus::RolledBack);
        let restored_hmac: String = harness
            .db
            .query_text(
                "SELECT hmac_hex FROM password_fingerprints \
                 WHERE entity_id = (SELECT id FROM entities WHERE entity_type = 'platform_account') \
                 AND source_kind = 'entity_current';",
            )
            .unwrap();
        let expected_hmac = crate::core::crypto::hmac_sha256_hex(
            harness.pwd.as_bytes(),
            b"S3cret!",
        );
        assert_eq!(restored_hmac, expected_hmac);
        let live = repo::snapshots::collect_live_cold_blob_ids(&harness.db).unwrap();
        assert!(!live.is_empty());
        let stats = harness
            .cold
            .run_orphan_gc(|| repo::snapshots::collect_live_cold_blob_ids(&harness.db), 0, now_ms());
        assert!(stats.aborted_reason.is_none(), "{:?}", stats.aborted_reason);
        let _ = account_id;
    }

    #[test]
    fn in_batch_same_account_diff_password_keeps_one_account() {
        let harness = ImportHarness::new("in-batch-password");
        let csv = [
            "title,url,username,password",
            "First,https://example.com/login,alice,FirstPass!",
            "Second,https://example.com/login,alice,SecondPass!",
        ]
        .join("\n");
        let response = commit_one(&harness, &csv);
        assert_eq!(response.created_count, 1);
        assert_eq!(response.updated_count, 0);
        assert_eq!(response.skipped_count, 0);
        let count: i64 = harness
            .db
            .query_i64(
                "SELECT COUNT(*) FROM entities WHERE entity_type = 'platform_account';",
            )
            .unwrap();
        assert_eq!(count, 1);
        let attributes: String = harness
            .db
            .query_text(
                "SELECT attributes_json FROM entities WHERE entity_type = 'platform_account';",
            )
            .unwrap();
        let value: serde_json::Value = serde_json::from_str(&attributes).unwrap();
        let blob = value["password_ref"]["cold_blob_id"]
            .as_str()
            .expect("password ref");
        let plaintext = harness.cold.get(blob).unwrap();
        assert_eq!(String::from_utf8(plaintext).unwrap(), "SecondPass!");
        let fingerprints: i64 = harness
            .db
            .query_i64("SELECT COUNT(*) FROM password_fingerprints;")
            .unwrap();
        assert_eq!(fingerprints, 1);
    }

    #[test]
    fn failed_csv_masks_secrets_and_neutralizes_formulas() {
        let harness = ImportHarness::new("failed-csv");
        let mut preview = BTreeMap::new();
        preview.insert("password".to_string(), "PlainSecret".to_string());
        preview.insert("card_number".to_string(), "4242424242424242".to_string());
        preview.insert("note".to_string(), "=1+1".to_string());
        preview.insert("tab".to_string(), "\t=2".to_string());
        preview.insert("newline".to_string(), "\r@x".to_string());
        preview.insert("full".to_string(), "＝1".to_string());
        preview.insert("plus".to_string(), "+cmd".to_string());
        preview.insert("minus".to_string(), "-2".to_string());
        preview.insert("at".to_string(), "@x".to_string());
        preview.insert("=evil".to_string(), "header".to_string());
        let failures = vec![ImportRowFailure {
            row_number: 7,
            field_name: "password".to_string(),
            error_code: ImportErrorCode::ValidationFailed,
            message: "bad password PlainSecret".to_string(),
            suggestion: "+SUM(A1)".to_string(),
            masked_row_preview: preview,
        }];
        let output = harness.output_dir.join("failed.csv");
        let (rows, size) = export_failed_csv(&output, &failures).unwrap();
        assert_eq!(rows, 1);
        assert!(size > 0);
        let text = std::fs::read_to_string(&output).unwrap();
        assert!(!text.contains("PlainSecret"));
        assert!(!text.contains("4242424242424242"));
        let mut reader = csv::ReaderBuilder::new().from_path(&output).unwrap();
        let headers = reader.headers().unwrap().clone();
        let record = reader.records().next().unwrap().unwrap();
        let value = |name: &str| {
            let index = headers.iter().position(|header| header == name).unwrap();
            record.get(index).unwrap().to_string()
        };
        assert_eq!(value("password"), SENSITIVE_MASK);
        assert_eq!(value("card_number"), SENSITIVE_MASK);
        assert_eq!(value("note"), "'=1+1");
        assert_eq!(value("tab"), "'\t=2");
        assert_eq!(value("newline"), "'\r@x");
        assert_eq!(value("full"), "'＝1");
        assert_eq!(value("plus"), "'+cmd");
        assert_eq!(value("minus"), "'-2");
        assert_eq!(value("at"), "'@x");
        assert_eq!(value("suggestion"), "'+SUM(A1)");
        assert!(headers.iter().any(|header| header == "'=evil"));
    }

    #[test]
    fn export_path_guard_rejects_vault_internal_paths() {
        let harness = ImportHarness::new("export-guard");
        let runtime = crate::runtime::VaultRuntime::new_locked(&harness.data_dir, true);
        let error = runtime
            .validate_export_output_path(
                harness
                    .data_dir
                    .join("cold/failed.csv")
                    .to_string_lossy()
                    .as_ref(),
            )
            .unwrap_err();
        assert!(error.message.contains("金库数据目录"));
    }

    #[test]
    fn write_template_contains_safe_header_and_example() {
        let harness = ImportHarness::new("template");
        let output = harness.output_dir.join("template.csv");
        let response = write_template(&output).unwrap();
        assert!(response.size_bytes > 0);
        let text = std::fs::read_to_string(&output).unwrap();
        assert!(text.starts_with("title,url,username"));
        assert!(text.contains("Example Site"));
        assert!(!text.starts_with('='));
    }
}
