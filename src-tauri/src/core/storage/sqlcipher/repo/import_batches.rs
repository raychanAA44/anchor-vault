//! Phase 3B 导入批次仓储：单事务提交、防误抹回滚与批次查询。
//!
//! 约束：
//! * `import_batches.pre_images_json` 内所有 `blob_id` / `cold_blob_id` 必须是
//!   64 位小写 hex 字符串；可选字段使用 `skip_serializing_if`，绝不写 `null`；
//! * 回滚只恢复导入前的完整实体快照，导入后被手工修改的实体一律跳过；
//! * 新建实体被批次外实体引用时拒绝删除（`skipped_has_dependents`）。

use std::collections::{BTreeMap, BTreeSet};

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::core::entities::{ChangeSource, Entity, EntityAttributes, Group, SecretRef};
use crate::ipc::ImportRowFailure;
use crate::core::storage::cold::ColdStore;
use crate::core::storage::sqlcipher::SqlCipherDb;
use crate::password_pattern::HMAC_VERSION;

use super::entities::insert_password_fingerprint_ignore;
use super::helpers::{
    begin, commit, history_for_entity_update, insert_history_row, load_entity_by_id,
    next_mutation_revision_in_conn, replace_entity_groups, upsert_entity_row,
};
use super::{RepoError, RepoResult};

const BATCH_STATUS_COMMITTED: &str = "committed";
const BATCH_STATUS_ROLLED_BACK: &str = "rolled_back";
const BATCH_STATUS_PARTIAL: &str = "partial_rollback";

#[derive(Debug, Clone)]
pub struct ImportEntityUpdate {
    pub old: Entity,
    pub new: Entity,
    pub old_group_ids: Vec<String>,
    pub old_password_hmac: Option<String>,
    pub old_password_blob_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ImportBatchWritePlan {
    pub batch_id: String,
    pub source_format: String,
    pub now_ms: i64,
    pub undo_deadline_ms: i64,
    pub summary_json: String,
    pub groups: Vec<Group>,
    pub created_entities: Vec<Entity>,
    pub updated_entities: Vec<ImportEntityUpdate>,
    pub created_edges: Vec<crate::core::entities::Edge>,
}

#[derive(Debug, Clone)]
pub struct CommitBatchOutcome {
    pub undo_deadline_ms: i64,
    pub revision: u64,
    pub created_count: u64,
    pub updated_count: u64,
}

#[derive(Debug, Clone)]
pub struct ImportBatchRecord {
    pub id: String,
    pub source_format: String,
    pub status: String,
    pub created_at: i64,
    pub summary_json: String,
    pub pre_images_json: String,
    pub post_versions_json: String,
    pub rolled_back_at: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct RollbackBatchOutcome {
    pub status: String,
    pub reverted_created: u64,
    pub reverted_updated: u64,
    pub skipped_modified_after_import: u64,
    pub skipped_has_dependents: u64,
    pub already_rolled_back: bool,
    pub revision: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct EdgePostSnapshot {
    id: String,
    from_entity_id: String,
    to_entity_id: String,
    relation: String,
    metadata_json: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct PostVersionsV2 {
    #[serde(default)]
    entities: BTreeMap<String, i64>,
    #[serde(default)]
    edges: Vec<EdgePostSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum PostVersionsPayload {
    Legacy(BTreeMap<String, i64>),
    V2(PostVersionsV2),
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PreImages {
    #[serde(default)]
    updated: Vec<PreImageUpdate>,
    #[serde(default)]
    created_entities: Vec<PreImageCreatedEntity>,
    #[serde(default)]
    created_edges: Vec<String>,
    #[serde(default)]
    created_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    created_subscriptions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PreImageUpdate {
    entity_id: String,
    entity: Entity,
    group_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old_password_hmac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old_password_blob_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PreImageCreatedEntity {
    entity_id: String,
    entity_type: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BatchSummary {
    #[serde(default)]
    created_count: u64,
    #[serde(default)]
    updated_count: u64,
    #[serde(default)]
    skipped_count: u64,
    #[serde(default)]
    failed_count: u64,
    #[serde(default)]
    failed_rows: Vec<ImportRowFailure>,
}

pub fn commit_import_batch(
    db: &SqlCipherDb,
    cold: &ColdStore,
    pwd_key: &crate::core::crypto::PwdHmacKey,
    plan: &ImportBatchWritePlan,
) -> RepoResult<CommitBatchOutcome> {
    let tx = begin(db)?;

    for group in &plan.groups {
        tx.execute(
            "INSERT OR IGNORE INTO groups \
             (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6);",
            rusqlite::params![
                group.id,
                group.name,
                if group.cross_group_isolation { 1 } else { 0 },
                group.sort_order.unwrap_or(0).min(i64::MAX as u64) as i64,
                group.created_at,
                group.updated_at,
            ],
        )
        .map_err(|err| RepoError::Db(crate::core::storage::sqlcipher::DbError::Exec(err.to_string())))?;
    }

    // 先落新建实体（地址/身份/卡/账号），再更新既有实体：
    // 既有卡的新账单地址可能来自本批次新建地址，必须已存在才能通过 SSOT 校验。
    for entity in &plan.created_entities {
        super::helpers::validate_entity_attributes(cold, &entity.attributes)?;
        super::helpers::validate_card_billing(&tx, &entity.attributes)?;
        upsert_entity_row(&tx, entity)?;
        replace_entity_groups(&tx, &entity.id, &entity.group_ids)?;
        record_password_fingerprints(&tx, cold, entity, pwd_key)?;
    }

    for update in &plan.updated_entities {
        if load_entity_by_id(&tx, &update.new.id)?.is_none() {
            return Err(RepoError::NotFound(format!(
                "待更新实体不存在: {}",
                update.new.id
            )));
        }
        super::helpers::validate_entity_attributes(cold, &update.new.attributes)?;
        super::helpers::validate_card_billing(&tx, &update.new.attributes)?;
        let mut history = history_for_entity_update(
            &update.old,
            &update.new,
            cold,
            ChangeSource::BulkImport,
            Some("批量导入".to_string()),
            plan.now_ms,
        )?;
        for entry in &mut history {
            entry.actor = crate::core::entities::Actor::Import;
            entry.batch_id = Some(plan.batch_id.clone());
            insert_history_row(&tx, entry)?;
        }
        upsert_entity_row(&tx, &update.new)?;
        replace_entity_groups(&tx, &update.new.id, &update.new.group_ids)?;
        record_password_fingerprints(&tx, cold, &update.new, pwd_key)?;
    }

    for edge in &plan.created_edges {
        tx.execute(
            "INSERT INTO edges (id, from_entity_id, to_entity_id, relation, group_id, \
             first_seen_at, last_seen_at, metadata_json, risk_json, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10);",
            rusqlite::params![
                edge.id,
                edge.from_entity_id,
                edge.to_entity_id,
                super::helpers::enum_key(&edge.relation)?,
                edge.group_id,
                edge.first_seen_at,
                edge.last_seen_at,
                edge.metadata
                    .as_ref()
                    .map(super::helpers::to_json)
                    .transpose()?
                    .unwrap_or_else(|| "{}".to_string()),
                super::helpers::to_json(&edge.risk_propagation)?,
                edge.created_at,
            ],
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
    }

    let mut pre_images = PreImages::default();
    for update in &plan.updated_entities {
        pre_images.updated.push(PreImageUpdate {
            entity_id: update.old.id.clone(),
            entity: update.old.clone(),
            group_ids: update.old_group_ids.clone(),
            old_password_hmac: update.old_password_hmac.as_deref().map(encode_hmac),
            old_password_blob_id: update.old_password_blob_id.clone(),
        });
    }
    for entity in &plan.created_entities {
        let entity_type = serde_json::to_value(&entity.entity_type)
            .ok()
            .and_then(|value| value.as_str().map(str::to_string))
            .unwrap_or_else(|| "identity".to_string());
        pre_images.created_entities.push(PreImageCreatedEntity {
            entity_id: entity.id.clone(),
            entity_type,
        });
    }
    pre_images.created_edges = plan
        .created_edges
        .iter()
        .map(|edge| edge.id.clone())
        .collect();
    pre_images.created_groups = plan.groups.iter().map(|group| group.id.clone()).collect();

    let mut post_versions = BTreeMap::<String, i64>::new();
    for entity in plan
        .created_entities
        .iter()
        .chain(plan.updated_entities.iter().map(|update| &update.new))
    {
        let version: i64 = tx
            .query_row(
                "SELECT version FROM entities WHERE id = ?1;",
                rusqlite::params![entity.id],
                |row| row.get(0),
            )
            .map_err(|err| {
                crate::core::storage::sqlcipher::DbError::Query(err.to_string())
            })?;
        post_versions.insert(entity.id.clone(), version);
    }

    let mut edge_snapshots = Vec::with_capacity(plan.created_edges.len());
    for edge in &plan.created_edges {
        let snapshot = load_edge_post_snapshot(&tx, &edge.id)?.ok_or_else(|| {
            RepoError::Storage(format!("新建边写入后缺失: {}", edge.id))
        })?;
        edge_snapshots.push(snapshot);
    }

    let pre_images_json = serde_json::to_string(&pre_images)
        .map_err(|err| RepoError::Storage(format!("序列化导入前快照失败: {err}")))?;
    let post_versions_json = serde_json::to_string(&PostVersionsPayload::V2(PostVersionsV2 {
        entities: post_versions,
        edges: edge_snapshots,
    }))
    .map_err(|err| RepoError::Storage(format!("序列化导入后版本失败: {err}")))?;
    tx.execute(
        "INSERT INTO import_batches \
         (id, source_format, created_at, status, summary_json, pre_images_json, post_versions_json) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7);",
        rusqlite::params![
            plan.batch_id,
            plan.source_format,
            plan.now_ms,
            BATCH_STATUS_COMMITTED,
            plan.summary_json,
            pre_images_json,
            post_versions_json,
        ],
    )
    .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;

    let revision = next_mutation_revision_in_conn(&tx)?;
    commit(tx)?;
    Ok(CommitBatchOutcome {
        undo_deadline_ms: plan.undo_deadline_ms,
        revision,
        created_count: plan.created_entities.len() as u64,
        updated_count: plan.updated_entities.len() as u64,
    })
}

#[derive(Debug, Clone)]
pub struct MailBillingShellPlan {
    pub mail_message_id: String,
    pub account_name: String,
    pub platform_id: Option<String>,
    pub domain: Option<String>,
    pub service_domain: Option<String>,
    pub service_subcategory: Option<String>,
    pub cycle: String,
    pub amount_minor: i64,
    pub currency: String,
    pub next_renewal_at: Option<String>,
    pub payment_method_id: Option<String>,
    pub auto_renew: bool,
    pub profile_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct MailBillingShellOutcome {
    pub undo_handle: String,
    pub entity_id: String,
}

#[cfg(test)]
thread_local! {
    static TEST_MAIL_BILLING_FAIL_BEFORE_COMMIT: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_test_mail_billing_fail_before_commit(fail: bool) {
    TEST_MAIL_BILLING_FAIL_BEFORE_COMMIT.with(|flag| flag.set(fail));
}

#[cfg(test)]
fn take_test_mail_billing_fail_before_commit() -> bool {
    TEST_MAIL_BILLING_FAIL_BEFORE_COMMIT.with(|flag| flag.replace(false))
}

/// 单事务原子完成邮箱账单建壳（`entities.needs_credentials=1`）+ `subscriptions` + `import_batches` Undo 批次。
pub fn commit_mail_billing_shell_tx(
    db: &SqlCipherDb,
    plan: &MailBillingShellPlan,
) -> RepoResult<MailBillingShellOutcome> {
    let message_id = plan.mail_message_id.trim();
    if message_id.is_empty() || message_id.chars().count() > 256 {
        return Err(RepoError::ValidationFailed(
            "mail_message_id 不得为空且不得超过 256 字符".to_string(),
        ));
    }
    let account_name = plan.account_name.trim();
    if account_name.is_empty() || account_name.chars().count() > 256 {
        return Err(RepoError::ValidationFailed(
            "account_name 不得为空且不得超过 256 字符".to_string(),
        ));
    }
    if plan.amount_minor < 0 {
        return Err(RepoError::ValidationFailed(
            "amount_minor 必须 >= 0".to_string(),
        ));
    }
    if !matches!(
        plan.cycle.as_str(),
        "monthly" | "quarterly" | "yearly" | "one_time"
    ) {
        return Err(RepoError::ValidationFailed(format!(
            "订阅周期非法: {}",
            plan.cycle
        )));
    }
    let currency = plan.currency.trim().to_ascii_uppercase();
    if currency.is_empty() || currency.chars().count() > 8 {
        return Err(RepoError::ValidationFailed(format!(
            "币种非法: {}",
            plan.currency
        )));
    }

    let now_ms = super::helpers::now_millis();
    let entity_id = super::helpers::new_id("ent")?;
    let subscription_id = super::helpers::new_id("sub")?;
    let batch_id = super::helpers::new_id("imp")?;

    let tx = begin(db)?;

    let resolved_profile_id: Option<String> = match plan
        .profile_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
    {
        Some(pid) => Some(pid.to_string()),
        None => tx
            .query_row(
                "SELECT p.id FROM profiles p \
                 JOIN vault_settings s ON s.active_profile_id = p.id \
                 WHERE s.id = 1 AND p.deleted_at IS NULL LIMIT 1;",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| {
                RepoError::Db(crate::core::storage::sqlcipher::DbError::Query(
                    err.to_string(),
                ))
            })?,
    };

    let entity = Entity {
        id: entity_id.clone(),
        entity_type: crate::core::entities::EntityType::PlatformAccount,
        display_name: account_name.to_string(),
        region_code: None,
        group_ids: Vec::new(),
        status: crate::core::entities::RiskStatus::Normal,
        risk_propagation: Vec::new(),
        tags: Vec::new(),
        attributes: EntityAttributes::PlatformAccount(
            crate::core::entities::PlatformAccountAttributes {
                platform_name: account_name.to_string(),
                service_type: crate::core::entities::ServiceType::Subscriptions,
                login_url: None,
                login_method: None,
                primary_email_id: None,
                handle: None,
                password_ref: None,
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
                status: None,
                subscription: None,
                session_state_ref: None,
                cookie_ttl_summary: None,
                notes: None,
            },
        ),
        created_at: now_ms,
        updated_at: now_ms,
        archived_at: None,
    };

    upsert_entity_row(&tx, &entity)?;

    let ext_json = serde_json::json!({
        "platform_id": plan.platform_id,
        "domain": plan.domain,
        "source_mail_id": message_id,
        "mail_billing_shell": true,
    })
    .to_string();

    tx.execute(
        "UPDATE entities SET needs_credentials = 1, profile_id = ?2, service_domain = ?3, \
         service_subcategory = ?4, auth_method = 'password', lifecycle_status = 'active', \
         ext_fields_json = ?5 WHERE id = ?1;",
        rusqlite::params![
            entity_id,
            resolved_profile_id,
            plan.service_domain,
            plan.service_subcategory,
            ext_json,
        ],
    )
    .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;

    let entity_version: i64 = tx
        .query_row(
            "SELECT version FROM entities WHERE id = ?1;",
            rusqlite::params![entity_id],
            |row| row.get(0),
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;

    let payment_method_id = plan
        .payment_method_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    tx.execute(
        "INSERT INTO subscriptions \
         (id, account_id, payment_method_id, cycle, amount_minor, currency, \
          next_renewal_at, auto_renew, status, source_mail_id) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9);",
        rusqlite::params![
            subscription_id,
            entity_id,
            payment_method_id,
            plan.cycle,
            plan.amount_minor,
            currency,
            plan.next_renewal_at,
            i64::from(plan.auto_renew),
            message_id,
        ],
    )
    .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;

    #[cfg(test)]
    if take_test_mail_billing_fail_before_commit() {
        return Err(RepoError::Storage(
            "注入：邮件账单入库记账事务提交前失败".to_string(),
        ));
    }

    let summary_json = serde_json::json!({
        "source": "mail_billing_local_shell",
        "mail_message_id": message_id,
        "mail_source_connected": false,
        "detail": "邮件源未接入；单事务完成本地账号壳(needs_credentials=1)、订阅账单与 Undo 批次落盘",
        "created_count": 1,
        "updated_count": 0,
        "skipped_count": 0,
        "failed_count": 0,
        "created_entity_ids": [&entity_id],
        "created_subscription_ids": [&subscription_id],
        "amount_minor": plan.amount_minor,
        "currency": currency,
        "cycle": plan.cycle,
    })
    .to_string();

    let pre_images = PreImages {
        created_entities: vec![PreImageCreatedEntity {
            entity_id: entity_id.clone(),
            entity_type: "platform_account".to_string(),
        }],
        created_subscriptions: vec![subscription_id.clone()],
        ..PreImages::default()
    };
    let mut post_entities = BTreeMap::new();
    post_entities.insert(entity_id.clone(), entity_version);
    let pre_images_json = serde_json::to_string(&pre_images)
        .map_err(|err| RepoError::Storage(format!("序列化邮件账单快照失败: {err}")))?;
    let post_versions_json = serde_json::to_string(&PostVersionsPayload::V2(PostVersionsV2 {
        entities: post_entities,
        edges: Vec::new(),
    }))
    .map_err(|err| RepoError::Storage(format!("序列化邮件账单版本失败: {err}")))?;

    tx.execute(
        "INSERT INTO import_batches \
         (id, source_format, created_at, status, summary_json, pre_images_json, post_versions_json) \
         VALUES (?1, 'mail_billing_shell_offline', ?2, ?3, ?4, ?5, ?6);",
        rusqlite::params![
            batch_id,
            now_ms,
            BATCH_STATUS_COMMITTED,
            summary_json,
            pre_images_json,
            post_versions_json,
        ],
    )
    .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;

    let _revision = next_mutation_revision_in_conn(&tx)?;
    commit(tx)?;

    Ok(MailBillingShellOutcome {
        undo_handle: batch_id,
        entity_id,
    })
}

fn record_password_fingerprints(
    conn: &rusqlite::Connection,
    cold: &ColdStore,
    entity: &Entity,
    pwd_key: &crate::core::crypto::PwdHmacKey,
) -> RepoResult<()> {
    let mut refs: Vec<&SecretRef> = Vec::new();
    match &entity.attributes {
        EntityAttributes::PlatformAccount(account) => {
            if let Some(reference) = &account.password_ref {
                if reference.kind == crate::core::entities::SecretKind::Password {
                    refs.push(reference);
                }
            }
        }
        EntityAttributes::CloudAccount(cloud) => {
            if let Some(reference) = &cloud.root_credential_ref {
                if reference.kind == crate::core::entities::SecretKind::Password {
                    refs.push(reference);
                }
            }
        }
        _ => {}
    }
    for reference in refs {
        let bytes = zeroize::Zeroizing::new(
            cold.get(&reference.cold_blob_id)
                .map_err(|err| RepoError::Storage(format!("读取密码冷块失败: {err}")))?,
        );
        let hmac = crate::core::crypto::hmac_sha256_hex(pwd_key.as_bytes(), bytes.as_slice());
        insert_password_fingerprint_ignore(
            conn,
            &entity.id,
            "entity_current",
            &reference.cold_blob_id,
            &hmac,
        )?;
    }
    Ok(())
}

pub fn load_import_batch(
    db: &SqlCipherDb,
    batch_id: &str,
) -> RepoResult<Option<ImportBatchRecord>> {
    db.conn()
        .query_row(
            "SELECT id, source_format, status, created_at, summary_json, pre_images_json, \
             post_versions_json, rolled_back_at FROM import_batches WHERE id = ?1;",
            rusqlite::params![batch_id],
            map_batch,
        )
        .optional()
        .map_err(|err| RepoError::Db(crate::core::storage::sqlcipher::DbError::Query(err.to_string())))
}

pub fn list_import_batches(db: &SqlCipherDb) -> RepoResult<Vec<ImportBatchRecord>> {
    let mut stmt = db
        .conn()
        .prepare(
            "SELECT id, source_format, status, created_at, summary_json, pre_images_json, \
             post_versions_json, rolled_back_at FROM import_batches \
             ORDER BY created_at DESC, id DESC;",
        )
        .map_err(|err| RepoError::Db(crate::core::storage::sqlcipher::DbError::Query(err.to_string())))?;
    let rows = stmt
        .query_map([], map_batch)
        .map_err(|err| RepoError::Db(crate::core::storage::sqlcipher::DbError::Query(err.to_string())))?;
    let mut batches = Vec::new();
    for row in rows {
        batches.push(row.map_err(|err| {
            RepoError::Db(crate::core::storage::sqlcipher::DbError::Query(err.to_string()))
        })?);
    }
    Ok(batches)
}

fn map_batch(row: &rusqlite::Row<'_>) -> rusqlite::Result<ImportBatchRecord> {
    Ok(ImportBatchRecord {
        id: row.get(0)?,
        source_format: row.get(1)?,
        status: row.get(2)?,
        created_at: row.get(3)?,
        summary_json: row.get(4)?,
        pre_images_json: row.get(5)?,
        post_versions_json: row.get(6)?,
        rolled_back_at: row.get(7)?,
    })
}

fn batch_summary(batch: &ImportBatchRecord) -> BatchSummary {
    serde_json::from_str(&batch.summary_json).unwrap_or_default()
}

pub fn batch_failed_rows(batch: &ImportBatchRecord) -> Vec<ImportRowFailure> {
    batch_summary(batch).failed_rows
}

pub fn batch_counts(batch: &ImportBatchRecord) -> (u64, u64, u64, u64) {
    let summary = batch_summary(batch);
    (
        summary.created_count,
        summary.updated_count,
        summary.skipped_count,
        summary.failed_count,
    )
}

pub fn rollback_import_batch(
    db: &SqlCipherDb,
    cold: &ColdStore,
    batch_id: &str,
    now_ms: i64,
) -> RepoResult<RollbackBatchOutcome> {
    let batch = load_import_batch(db, batch_id)?
        .ok_or_else(|| RepoError::NotFound(format!("导入批次不存在: {batch_id}")))?;
    if batch.status == BATCH_STATUS_ROLLED_BACK {
        return Ok(RollbackBatchOutcome {
            status: BATCH_STATUS_ROLLED_BACK.to_string(),
            already_rolled_back: true,
            ..RollbackBatchOutcome::default()
        });
    }

    let pre_images: PreImages = serde_json::from_str(&batch.pre_images_json)
        .map_err(|err| RepoError::Storage(format!("导入前快照损坏: {err}")))?;
    let (post_versions, edge_snapshots): (
        BTreeMap<String, i64>,
        Option<BTreeMap<String, EdgePostSnapshot>>,
    ) = match serde_json::from_str::<PostVersionsPayload>(&batch.post_versions_json)
        .map_err(|err| RepoError::Storage(format!("导入后版本快照损坏: {err}")))?
    {
        PostVersionsPayload::Legacy(entities) => (entities, None),
        PostVersionsPayload::V2(v2) => {
            let map = v2
                .edges
                .into_iter()
                .map(|edge| (edge.id.clone(), edge))
                .collect();
            (v2.entities, Some(map))
        }
    };
    let created_edge_ids = pre_images
        .created_edges
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();

    let tx = begin(db)?;

    // 1) 仅删除仍与导入后快照完全一致的新建边；已被改绑/修改的边保留为受保护外部依赖。
    let mut reverted_edge_ids = BTreeSet::new();
    let mut preserved_modified_edges = 0u64;
    for edge_id in &created_edge_ids {
        let Some(current_edge) = load_edge_post_snapshot(&tx, edge_id)? else {
            reverted_edge_ids.insert(edge_id.clone());
            continue;
        };
        let matches_snapshot = match &edge_snapshots {
            Some(snapshots) => snapshots
                .get(edge_id)
                .is_some_and(|expected| edge_matches_snapshot(&current_edge, expected)),
            None => true,
        };
        if matches_snapshot {
            tx.execute(
                "DELETE FROM edges WHERE id = ?1;",
                rusqlite::params![edge_id],
            )
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
            reverted_edge_ids.insert(edge_id.clone());
        } else {
            preserved_modified_edges += 1;
        }
    }

    let mut outcome = RollbackBatchOutcome {
        status: BATCH_STATUS_ROLLED_BACK.to_string(),
        ..RollbackBatchOutcome::default()
    };

    // 2) 恢复被更新的实体：仅当当前版本仍等于导入提交版本。
    for update in &pre_images.updated {
        let current = load_entity_by_id(&tx, &update.entity_id)?;
        let Some(current) = current else {
            outcome.skipped_modified_after_import += 1;
            continue;
        };
        let current_version: i64 = tx
            .query_row(
                "SELECT version FROM entities WHERE id = ?1;",
                rusqlite::params![update.entity_id],
                |row| row.get(0),
            )
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
        let expected = post_versions.get(&update.entity_id).copied();
        if expected != Some(current_version) {
            outcome.skipped_modified_after_import += 1;
            continue;
        }

        let mut history = history_for_entity_update(
            &current,
            &update.entity,
            cold,
            ChangeSource::FieldRestore,
            Some("导入批次回滚".to_string()),
            now_ms,
        )?;
        for entry in &mut history {
            entry.actor = crate::core::entities::Actor::Import;
            entry.batch_id = Some(batch_id.to_string());
            insert_history_row(&tx, entry)?;
        }
        upsert_entity_row(&tx, &update.entity)?;
        replace_entity_groups(&tx, &update.entity_id, &update.group_ids)?;

        tx.execute(
            "DELETE FROM password_fingerprints WHERE entity_id = ?1 AND source_kind = 'entity_current';",
            rusqlite::params![update.entity_id],
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
        if let (Some(hmac), Some(blob_id)) =
            (decode_hmac(update.old_password_hmac.as_deref()), update.old_password_blob_id.as_deref())
        {
            insert_password_fingerprint_ignore(
                &tx,
                &update.entity_id,
                "entity_current",
                blob_id,
                &hmac,
            )?;
        }
        outcome.reverted_updated += 1;
    }

    // 2.5) 清除本批次新建订阅行（如邮箱账单原子入库记账）。
    for sub_id in &pre_images.created_subscriptions {
        tx.execute(
            "DELETE FROM subscriptions WHERE id = ?1;",
            rusqlite::params![sub_id],
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
    }

    // 3) 删除本批次新建实体：版本变动或存在批次外依赖时跳过。
    for created in &pre_images.created_entities {
        let current_version: Option<i64> = tx
            .query_row(
                "SELECT version FROM entities WHERE id = ?1;",
                rusqlite::params![created.entity_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
        let Some(current_version) = current_version else {
            // 已被用户手工删除，视为已还原。
            outcome.reverted_created += 1;
            continue;
        };
        let expected = post_versions.get(&created.entity_id).copied();
        if expected != Some(current_version) {
            outcome.skipped_modified_after_import += 1;
            continue;
        }
        if has_external_dependents(&tx, &created.entity_id, &reverted_edge_ids)? {
            outcome.skipped_has_dependents += 1;
            continue;
        }

        tx.execute(
            "DELETE FROM field_history WHERE entity_id = ?1;",
            rusqlite::params![created.entity_id],
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
        tx.execute(
            "DELETE FROM password_fingerprints WHERE entity_id = ?1;",
            rusqlite::params![created.entity_id],
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
        tx.execute(
            "DELETE FROM entity_groups WHERE entity_id = ?1;",
            rusqlite::params![created.entity_id],
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
        tx.execute(
            "DELETE FROM entities WHERE id = ?1;",
            rusqlite::params![created.entity_id],
        )
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
        outcome.reverted_created += 1;
    }

    // 4) 清理本批次新建且已无引用的分组。
    for group_id in &pre_images.created_groups {
        let entity_refs: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM entity_groups WHERE group_id = ?1;",
                rusqlite::params![group_id],
                |row| row.get(0),
            )
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
        let edge_refs: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM edges WHERE group_id = ?1;",
                rusqlite::params![group_id],
                |row| row.get(0),
            )
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
        if entity_refs == 0 && edge_refs == 0 {
            tx.execute(
                "DELETE FROM groups WHERE id = ?1;",
                rusqlite::params![group_id],
            )
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;
        }
    }

    if outcome.skipped_modified_after_import > 0
        || outcome.skipped_has_dependents > 0
        || preserved_modified_edges > 0
    {
        outcome.status = BATCH_STATUS_PARTIAL.to_string();
    }
    tx.execute(
        "UPDATE import_batches SET status = ?1, rolled_back_at = ?2 WHERE id = ?3;",
        rusqlite::params![outcome.status, now_ms, batch_id],
    )
    .map_err(|err| crate::core::storage::sqlcipher::DbError::Exec(err.to_string()))?;

    outcome.revision = next_mutation_revision_in_conn(&tx)?;
    commit(tx)?;
    Ok(outcome)
}

fn load_edge_post_snapshot(
    conn: &rusqlite::Connection,
    edge_id: &str,
) -> RepoResult<Option<EdgePostSnapshot>> {
    conn.query_row(
        "SELECT id, from_entity_id, to_entity_id, relation, metadata_json, group_id, version \
         FROM edges WHERE id = ?1;",
        rusqlite::params![edge_id],
        |row| {
            Ok(EdgePostSnapshot {
                id: row.get(0)?,
                from_entity_id: row.get(1)?,
                to_entity_id: row.get(2)?,
                relation: row.get(3)?,
                metadata_json: row.get(4)?,
                group_id: row.get(5)?,
                version: Some(row.get(6)?),
            })
        },
    )
    .optional()
    .map_err(|err| RepoError::Db(crate::core::storage::sqlcipher::DbError::Query(err.to_string())))
}

fn edge_matches_snapshot(current: &EdgePostSnapshot, expected: &EdgePostSnapshot) -> bool {
    current.id == expected.id
        && current.from_entity_id == expected.from_entity_id
        && current.to_entity_id == expected.to_entity_id
        && current.relation == expected.relation
        && current.metadata_json == expected.metadata_json
        && current.group_id == expected.group_id
        && expected
            .version
            .is_none_or(|ver| current.version == Some(ver))
}

fn has_external_dependents(
    conn: &rusqlite::Connection,
    entity_id: &str,
    reverted_edges: &BTreeSet<String>,
) -> RepoResult<bool> {
    let mut stmt = conn
        .prepare("SELECT id FROM edges WHERE from_entity_id = ?1 OR to_entity_id = ?1;")
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
    let rows = stmt
        .query_map(rusqlite::params![entity_id], |row| row.get::<_, String>(0))
        .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
    for row in rows {
        let edge_id = row.map_err(|err| {
            crate::core::storage::sqlcipher::DbError::Query(err.to_string())
        })?;
        if !reverted_edges.contains(&edge_id) {
            return Ok(true);
        }
    }
    // 邮件 / 使用审计 / 申诉 / 邮箱通道均属于不可静默丢弃的外部数据。
    for (table, column) in [
        ("mail_messages", "mailbox_entity_id"),
        ("mail_channels", "mailbox_entity_id"),
        ("usage_events", "target_entity_id"),
        ("appeal_logs", "platform_entity_id"),
    ] {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1;",
                rusqlite::params![table],
                |row| row.get(0),
            )
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
        if exists == 0 {
            continue;
        }
        let refs: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE {column} = ?1;"),
                rusqlite::params![entity_id],
                |row| row.get(0),
            )
            .map_err(|err| crate::core::storage::sqlcipher::DbError::Query(err.to_string()))?;
        if refs > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn encode_hmac(hmac: &str) -> String {
    format!("{HMAC_VERSION}:{hmac}")
}

fn decode_hmac(value: Option<&str>) -> Option<String> {
    let value = value?;
    if let Some((version, hmac)) = value.split_once(':') {
        if version == HMAC_VERSION && hmac.len() == 64 {
            return Some(hmac.to_string());
        }
    }
    (value.len() == 64).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::entities::{IdentityAttributes, RiskStatus, SubjectType};
    use crate::core::import::test_support::ImportHarness;
    use crate::ipc::UpsertEntityRequest;

    fn seed_entity(harness: &ImportHarness, display_name: &str) -> Entity {
        let request = UpsertEntityRequest {
            id: None,
            display_name: display_name.to_string(),
            region_code: None,
            group_ids: Vec::new(),
            status: Some(RiskStatus::Normal),
            tags: Vec::new(),
            attributes: EntityAttributes::Identity(IdentityAttributes {
                chinese_name: None,
                first_name: Some(display_name.to_string()),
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
        };
        crate::core::storage::sqlcipher::repo::upsert_entity(
            &harness.db,
            &harness.cold,
            &request,
        )
        .unwrap()
    }

    #[test]
    fn pre_images_never_serialize_null_blob_fields() {
        let harness = ImportHarness::new("preimage-null");
        let old = seed_entity(&harness, "Old");
        let pre = PreImageUpdate {
            entity_id: old.id.clone(),
            entity: old,
            group_ids: Vec::new(),
            old_password_hmac: None,
            old_password_blob_id: None,
        };
        let json = serde_json::to_string(&PreImages {
            updated: vec![pre],
            ..PreImages::default()
        })
        .unwrap();
        assert!(!json.contains("null"));
        let reparsed: PreImages = serde_json::from_str(&json).unwrap();
        assert_eq!(reparsed.updated.len(), 1);
    }

    #[test]
    fn post_versions_payload_accepts_legacy_and_v2_formats() {
        let legacy: PostVersionsPayload =
            serde_json::from_str(r#"{"ent_a":1,"ent_b":2}"#).unwrap();
        assert!(matches!(legacy, PostVersionsPayload::Legacy(_)));

        let empty_legacy: PostVersionsPayload = serde_json::from_str("{}").unwrap();
        assert!(matches!(empty_legacy, PostVersionsPayload::Legacy(_)));

        let v2_json = serde_json::to_string(&PostVersionsPayload::V2(PostVersionsV2 {
            entities: BTreeMap::from([("ent_a".to_string(), 1)]),
            edges: vec![EdgePostSnapshot {
                id: "edge_1".to_string(),
                from_entity_id: "ent_a".to_string(),
                to_entity_id: "ent_b".to_string(),
                relation: "uses".to_string(),
                metadata_json: "{}".to_string(),
                group_id: None,
                version: Some(1),
            }],
        }))
        .unwrap();
        assert!(!v2_json.contains("null"));
        let parsed: PostVersionsPayload = serde_json::from_str(&v2_json).unwrap();
        assert!(matches!(parsed, PostVersionsPayload::V2(_)));
    }

    fn build_identity(id: &str, name: &str, now_ms: i64) -> Entity {
        Entity::new(
            id,
            name,
            EntityAttributes::Identity(IdentityAttributes {
                chinese_name: None,
                first_name: Some(name.to_string()),
                last_name: None,
                subject_type: SubjectType::NaturalPerson,
                date_of_birth: None,
                incorporation_date: None,
                nationality: None,
                primary_address_id: None,
                documents: Vec::new(),
                notes: None,
            }),
            now_ms,
        )
    }

    #[test]
    fn rollback_preserves_rebound_edge_and_protects_dependent_endpoint() {
        let harness = ImportHarness::new("rollback-rebound-edge");
        let external = seed_entity(&harness, "ExternalAnchor");

        let from_ent = build_identity("ent_imp_from", "ImpFrom", 1_000);
        let old_to_ent = build_identity("ent_imp_to", "ImpOldTo", 1_000);
        let edge = crate::core::entities::Edge {
            id: "edge_imp_1".to_string(),
            from_entity_id: from_ent.id.clone(),
            to_entity_id: old_to_ent.id.clone(),
            relation: crate::core::entities::EdgeRelation::Uses,
            group_id: None,
            first_seen_at: Some(1_000),
            last_seen_at: Some(1_000),
            metadata: None,
            risk_propagation: Vec::new(),
            created_at: 1_000,
        };
        let plan = ImportBatchWritePlan {
            batch_id: "imp_rebind_1".to_string(),
            source_format: "csv".to_string(),
            now_ms: 1_000,
            undo_deadline_ms: 61_000,
            summary_json: r#"{"created_count":2,"updated_count":0,"skipped_count":0,"failed_count":0,"failed_rows":[]}"#.to_string(),
            groups: Vec::new(),
            created_entities: vec![from_ent.clone(), old_to_ent.clone()],
            updated_entities: Vec::new(),
            created_edges: vec![edge],
        };
        commit_import_batch(&harness.db, &harness.cold, &harness.pwd, &plan).unwrap();

        // 用户在图谱上改绑该边到外部实体 `external`，并变更关系类型。
        let rebound = crate::core::storage::sqlcipher::repo::rebind_edge(
            &harness.db,
            &crate::ipc::RebindEdgeRequest {
                edge_id: "edge_imp_1".to_string(),
                new_from_entity_id: None,
                new_to_entity_id: Some(external.id.clone()),
                new_relation: Some(crate::core::entities::EdgeRelation::BoundTo),
                group_id: None,
                note: Some("user graph rebind".to_string()),
            },
        )
        .unwrap();
        assert_eq!(rebound.edge.to_entity_id, external.id);

        let outcome =
            rollback_import_batch(&harness.db, &harness.cold, "imp_rebind_1", 2_000).unwrap();
        assert_eq!(outcome.status, BATCH_STATUS_PARTIAL);
        assert_eq!(outcome.skipped_has_dependents, 1);
        assert_eq!(outcome.reverted_created, 1);

        // 改绑后的边完整保留（未被误删）。
        let persisted_edge = load_edge_post_snapshot(harness.db.conn(), "edge_imp_1")
            .unwrap()
            .expect("改绑后的边必须完整保留");
        assert_eq!(persisted_edge.from_entity_id, from_ent.id);
        assert_eq!(persisted_edge.to_entity_id, external.id);
        assert_eq!(persisted_edge.relation, "bound_to");

        // 受改绑边依赖的端点不得被误删；未受依赖的旧端点正常回滚删除。
        assert!(
            load_entity_by_id(harness.db.conn(), &from_ent.id)
                .unwrap()
                .is_some(),
            "受改绑边依赖的端点必须保留"
        );
        assert!(
            load_entity_by_id(harness.db.conn(), &old_to_ent.id)
                .unwrap()
                .is_none(),
            "已解绑的导入新建端点应正常回滚"
        );
    }

    #[test]
    fn rollback_deletes_unmodified_created_edge_and_entities_cleanly() {
        let harness = ImportHarness::new("rollback-untouched-edge");
        let from_ent = build_identity("ent_imp_u1", "ImpU1", 1_000);
        let to_ent = build_identity("ent_imp_u2", "ImpU2", 1_000);
        let edge = crate::core::entities::Edge {
            id: "edge_imp_u1".to_string(),
            from_entity_id: from_ent.id.clone(),
            to_entity_id: to_ent.id.clone(),
            relation: crate::core::entities::EdgeRelation::Uses,
            group_id: None,
            first_seen_at: Some(1_000),
            last_seen_at: Some(1_000),
            metadata: None,
            risk_propagation: Vec::new(),
            created_at: 1_000,
        };
        let plan = ImportBatchWritePlan {
            batch_id: "imp_clean_1".to_string(),
            source_format: "csv".to_string(),
            now_ms: 1_000,
            undo_deadline_ms: 61_000,
            summary_json: r#"{"created_count":2,"updated_count":0,"skipped_count":0,"failed_count":0,"failed_rows":[]}"#.to_string(),
            groups: Vec::new(),
            created_entities: vec![from_ent.clone(), to_ent.clone()],
            updated_entities: Vec::new(),
            created_edges: vec![edge],
        };
        commit_import_batch(&harness.db, &harness.cold, &harness.pwd, &plan).unwrap();

        let outcome =
            rollback_import_batch(&harness.db, &harness.cold, "imp_clean_1", 2_000).unwrap();
        assert_eq!(outcome.status, BATCH_STATUS_ROLLED_BACK);
        assert_eq!(outcome.reverted_created, 2);
        assert_eq!(outcome.skipped_has_dependents, 0);
        assert!(load_edge_post_snapshot(harness.db.conn(), "edge_imp_u1")
            .unwrap()
            .is_none());
    }
}
