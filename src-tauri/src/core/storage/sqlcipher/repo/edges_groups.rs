use super::*;

// ---------------------------------------------------------------------------
// 邻接索引快照
// ---------------------------------------------------------------------------

pub fn adjacency_snapshot(db: &SqlCipherDb) -> RepoResult<AdjacencySnapshot> {
    let conn = db.conn();
    let mut edges = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT id, from_entity_id, to_entity_id FROM edges;")
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            edges.push(row.map_err(|err| DbError::Query(err.to_string()))?);
        }
    }
    let mut groups = Vec::new();
    {
        let mut stmt = conn
            .prepare("SELECT entity_id, group_id FROM entity_groups;")
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| DbError::Query(err.to_string()))?;
        for row in rows {
            groups.push(row.map_err(|err| DbError::Query(err.to_string()))?);
        }
    }
    Ok(AdjacencySnapshot { edges, groups })
}

pub fn query_edges(db: &SqlCipherDb, query: &EdgeQuery) -> RepoResult<EdgeNeighborhood> {
    if !(1..=4).contains(&query.depth) {
        return Err(RepoError::InvalidArgument(
            "depth 必须在 1..=4 之间".to_string(),
        ));
    }
    validate_entity_id(&query.entity_id)?;
    let conn = db.conn();
    ensure_entity_exists(&conn, &query.entity_id)?;

    let relation_keys: Vec<String> = query
        .relations
        .iter()
        .map(enum_key)
        .collect::<RepoResult<Vec<_>>>()?;

    let mut visited_edges: BTreeSet<String> = BTreeSet::new();
    let mut visited_nodes: BTreeSet<String> = BTreeSet::new();
    visited_nodes.insert(query.entity_id.clone());
    let mut frontier: Vec<String> = vec![query.entity_id.clone()];

    for _ in 0..query.depth {
        if frontier.is_empty() {
            break;
        }
        let placeholders = vec!["?"; frontier.len()].join(", ");
        let mut sql = format!(
            "SELECT {EDGE_COLUMNS} FROM edges WHERE (from_entity_id IN ({placeholders}) OR to_entity_id IN ({placeholders}))"
        );
        let mut filters: Vec<SqlValue> = frontier
            .iter()
            .map(|id| SqlValue::Text(id.clone()))
            .collect();
        filters.extend(frontier.iter().map(|id| SqlValue::Text(id.clone())));
        if !relation_keys.is_empty() {
            let rel_placeholders = vec!["?"; relation_keys.len()].join(", ");
            sql.push_str(&format!(" AND relation IN ({rel_placeholders})"));
            filters.extend(relation_keys.iter().map(|key| SqlValue::Text(key.clone())));
        }
        sql.push_str(" ORDER BY created_at ASC;");
        let mut stmt = conn
            .prepare(&sql)
            .map_err(|err| DbError::Query(err.to_string()))?;
        let rows = stmt
            .query_map(params_from_iter(filters.iter()), map_edge)
            .map_err(|err| DbError::Query(err.to_string()))?;
        let mut next_frontier = Vec::new();
        for row in rows {
            let edge = row.map_err(|err| DbError::Query(err.to_string()))?;
            if visited_edges.insert(edge.id.clone()) {
                for node in [&edge.from_entity_id, &edge.to_entity_id] {
                    if visited_nodes.insert(node.clone()) {
                        next_frontier.push(node.clone());
                    }
                }
            }
        }
        frontier = next_frontier;
    }

    let mut edges = Vec::with_capacity(visited_edges.len());
    for edge_id in &visited_edges {
        if let Some(edge) = load_edge_by_id(&conn, edge_id)? {
            edges.push(edge);
        }
    }
    edges.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });

    let limit = page_limit(&query.page);
    let offset = page_offset(&query.page)?;
    let edges = edges
        .into_iter()
        .skip(offset)
        .take(limit)
        .collect::<Vec<_>>();

    let mut entities = Vec::with_capacity(visited_nodes.len());
    for node in &visited_nodes {
        if let Some(entity) = load_entity_by_id(&conn, node)? {
            entities.push(EntitySummary {
                id: entity.id.clone(),
                entity_type: entity.entity_type,
                display_name: entity.display_name,
                region_code: entity.region_code,
                status: entity.status,
                group_ids: entity.group_ids,
                risk_weight_max: max_risk(&entity.risk_propagation),
                updated_at: entity.updated_at,
                has_totp: false,
                primary_ref: None,
            });
        }
    }

    Ok(EdgeNeighborhood {
        center_id: query.entity_id.clone(),
        depth: query.depth,
        entities,
        edges,
    })
}

// ---------------------------------------------------------------------------
// 分组与密料
// ---------------------------------------------------------------------------

pub fn list_groups(db: &SqlCipherDb) -> RepoResult<Vec<Group>> {
    let conn = db.conn();
    let mut stmt = conn
        .prepare(
            "SELECT id, name, cross_group_isolation, sort_order, created_at, updated_at \
             FROM groups ORDER BY sort_order ASC, created_at ASC, id ASC;",
        )
        .map_err(|err| DbError::Query(err.to_string()))?;
    let rows = stmt
        .query_map([], map_group)
        .map_err(|err| DbError::Query(err.to_string()))?;
    let mut groups = Vec::new();
    for row in rows {
        groups.push(row.map_err(|err| DbError::Query(err.to_string()))?);
    }
    Ok(groups)
}

pub fn upsert_group(db: &SqlCipherDb, request: &UpsertGroupRequest) -> RepoResult<Group> {
    let name = request.name.trim();
    if name.is_empty() {
        return Err(RepoError::InvalidArgument("分组名称不得为空".to_string()));
    }
    if name.chars().count() > 64 {
        return Err(RepoError::InvalidArgument(
            "分组名称不得超过 64 个字符".to_string(),
        ));
    }
    let id = match &request.id {
        Some(id) => {
            validate_group_id(id)?;
            id.clone()
        }
        None => new_id("grp")?,
    };
    let now = now_millis();
    let sort_order = request.sort_order.unwrap_or(0).min(i64::MAX as u64) as i64;
    let tx = begin(db)?;
    let existing: Option<i64> = tx
        .query_row(
            "SELECT created_at FROM groups WHERE id = ?1;",
            params![id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| DbError::Query(err.to_string()))?;
    let created_at = existing.unwrap_or(now);
    tx.execute(
        "INSERT INTO groups (id, name, cross_group_isolation, sort_order, created_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, \
             cross_group_isolation = excluded.cross_group_isolation, \
             sort_order = excluded.sort_order, updated_at = excluded.updated_at;",
        params![
            id,
            name,
            if request.cross_group_isolation { 1 } else { 0 },
            sort_order,
            created_at,
            now
        ],
    )
    .map_err(|err| DbError::Exec(err.to_string()))?;
    let group = tx
        .query_row(
            "SELECT id, name, cross_group_isolation, sort_order, created_at, updated_at \
             FROM groups WHERE id = ?1;",
            params![id],
            map_group,
        )
        .map_err(|err| DbError::Query(err.to_string()))?;
    tx.commit()
        .map_err(|err| DbError::Exec(format!("提交分组事务失败: {err}")))?;
    Ok(group)
}

// ---------------------------------------------------------------------------
// 边写命令
// ---------------------------------------------------------------------------

pub fn upsert_edge(db: &SqlCipherDb, request: &UpsertEdgeRequest) -> RepoResult<Edge> {
    validate_entity_id(&request.from_entity_id)?;
    validate_entity_id(&request.to_entity_id)?;
    if request.from_entity_id == request.to_entity_id {
        return Err(RepoError::InvalidArgument(
            "边的 from/to 不得为同一实体".to_string(),
        ));
    }
    let now = now_millis();
    let id = match &request.id {
        Some(id) => {
            validate_entity_id(id)?;
            id.clone()
        }
        None => new_id("edge")?,
    };
    let tx = begin(db)?;
    ensure_entity_exists(&tx, &request.from_entity_id)?;
    ensure_entity_exists(&tx, &request.to_entity_id)?;
    if let Some(group_id) = &request.group_id {
        ensure_group_row(&tx, group_id, now)?;
    }
    let existing = load_edge_by_id(&tx, &id)?;
    let edge = Edge {
        id: id.clone(),
        from_entity_id: request.from_entity_id.clone(),
        to_entity_id: request.to_entity_id.clone(),
        relation: request.relation.clone(),
        group_id: request.group_id.clone(),
        first_seen_at: existing.as_ref().and_then(|edge| edge.first_seen_at),
        last_seen_at: Some(now),
        metadata: request.metadata.clone(),
        risk_propagation: existing
            .as_ref()
            .map(|edge| edge.risk_propagation.clone())
            .unwrap_or_default(),
        created_at: existing.as_ref().map(|edge| edge.created_at).unwrap_or(now),
    };
    insert_edge_row(&tx, &edge)?;
    commit(tx)?;
    Ok(edge)
}

pub fn delete_edge(
    db: &SqlCipherDb,
    request: &DeleteEdgeRequest,
) -> RepoResult<DeleteEdgeResponse> {
    validate_entity_id(&request.edge_id)?;
    let tx = begin(db)?;
    let changed = tx
        .execute("DELETE FROM edges WHERE id = ?1;", params![request.edge_id])
        .map_err(|err| DbError::Exec(err.to_string()))?;
    if changed == 0 {
        return Err(RepoError::NotFound(format!(
            "边不存在: {}",
            request.edge_id
        )));
    }
    commit(tx)?;
    Ok(DeleteEdgeResponse {
        edge_id: request.edge_id.clone(),
        deleted: true,
        receipt: None,
    })
}

pub fn rebind_edge(
    db: &SqlCipherDb,
    request: &RebindEdgeRequest,
) -> RepoResult<RebindEdgeResponse> {
    validate_entity_id(&request.edge_id)?;
    let now = now_millis();
    let tx = begin(db)?;
    let existing = load_edge_by_id(&tx, &request.edge_id)?
        .ok_or_else(|| RepoError::NotFound(format!("边不存在: {}", request.edge_id)))?;
    let from = request
        .new_from_entity_id
        .clone()
        .unwrap_or_else(|| existing.from_entity_id.clone());
    let to = request
        .new_to_entity_id
        .clone()
        .unwrap_or_else(|| existing.to_entity_id.clone());
    if from == to {
        return Err(RepoError::InvalidArgument(
            "换绑后边的 from/to 不得为同一实体".to_string(),
        ));
    }
    ensure_entity_exists(&tx, &from)?;
    ensure_entity_exists(&tx, &to)?;
    if let Some(group_id) = &request.group_id {
        ensure_group_row(&tx, group_id, now)?;
    }
    let edge = Edge {
        id: request.edge_id.clone(),
        from_entity_id: from,
        to_entity_id: to,
        relation: request
            .new_relation
            .clone()
            .unwrap_or_else(|| existing.relation.clone()),
        group_id: request.group_id.clone().or(existing.group_id.clone()),
        first_seen_at: existing.first_seen_at,
        last_seen_at: Some(now),
        metadata: existing.metadata.clone(),
        risk_propagation: existing.risk_propagation.clone(),
        created_at: existing.created_at,
    };
    insert_edge_row(&tx, &edge)?;
    let summary = format!(
        "{{\"from\":\"{}\",\"to\":\"{}\",\"relation\":\"{}\"}}",
        edge.from_entity_id,
        edge.to_entity_id,
        enum_key(&edge.relation)?
    );
    let entry = FieldHistoryEntry {
        id: new_id("hist")?,
        entity_id: edge.from_entity_id.clone(),
        field_path: format!("edges.{}", edge.id),
        old_value_masked: Some(mask_text(&summary)),
        new_value_masked: Some(mask_text(&summary)),
        old_value_ref: None,
        new_value_ref: None,
        change_source: ChangeSource::GraphRebind,
        actor: Actor::Human,
        changed_at: now,
        batch_id: None,
        restored_from_id: None,
        note: request.note.clone(),
    };
    insert_history_row(&tx, &entry)?;
    commit(tx)?;
    Ok(RebindEdgeResponse {
        edge,
        history_entry: entry,
        receipt: None,
    })
}
