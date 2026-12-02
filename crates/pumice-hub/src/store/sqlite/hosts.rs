use std::collections::BTreeMap;

use rusqlite::{OptionalExtension, TransactionBehavior, params};

use crate::state::HostState;
use crate::store::{
    ArtifactKind, HostArtifact, HostHeartbeatUpdate, HostRecord, NewHostRecord, StoreError,
    StoreResult, now_unix_ms,
};

use super::{SqliteFleetStore, map_sqlite_err, to_i64};

const HOST_COLS: &str = "host_id, org_id, endpoint_url, auth_token_ref, ca_cert_pem, state, arch, labels_json, \
    mem_total_mib, mem_available_mib, mem_reserve_mib, active_sandboxes, max_sandboxes, \
    spare_pool_warm, ficlone_supported, last_heartbeat_ms, created_at_ms";

fn parse_host_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<HostRecord> {
    let state_str: String = row.get(5)?;
    let state = HostState::parse(&state_str).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            5,
            rusqlite::types::Type::Text,
            format!("unknown HostState `{state_str}`").into(),
        )
    })?;
    let labels_json: String = row.get(7)?;
    let labels: BTreeMap<String, String> = serde_json::from_str(&labels_json).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;

    Ok(HostRecord {
        host_id: row.get(0)?,
        org_id: row.get(1)?,
        endpoint_url: row.get(2)?,
        auth_token_ref: row.get(3)?,
        ca_cert_pem: row.get(4)?,
        state,
        arch: row.get(6)?,
        labels,
        mem_total_mib: u64::try_from(row.get::<_, i64>(8)?).unwrap_or(0),
        mem_available_mib: u64::try_from(row.get::<_, i64>(9)?).unwrap_or(0),
        mem_reserve_mib: u64::try_from(row.get::<_, i64>(10)?).unwrap_or(0),
        active_sandboxes: u64::try_from(row.get::<_, i64>(11)?).unwrap_or(0),
        max_sandboxes: u32::try_from(row.get::<_, i64>(12)?).unwrap_or(1),
        spare_pool_warm: u64::try_from(row.get::<_, i64>(13)?).unwrap_or(0),
        ficlone_supported: row.get::<_, i64>(14)? != 0,
        last_heartbeat_ms: row
            .get::<_, Option<i64>>(15)?
            .and_then(|v| u64::try_from(v).ok()),
        created_at_ms: u64::try_from(row.get::<_, i64>(16)?).unwrap_or(0),
    })
}

pub(super) fn enroll_host(
    store: &SqliteFleetStore,
    host: NewHostRecord,
) -> StoreResult<HostRecord> {
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let now = now_unix_ms();
    let labels_json =
        serde_json::to_string(&host.labels).map_err(|e| StoreError::InvalidInput(e.to_string()))?;

    tx.execute(
        "INSERT INTO hosts (
            host_id, org_id, endpoint_url, auth_token_ref, ca_cert_pem, state, arch, labels_json,
            mem_reserve_mib, max_sandboxes, created_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
        params![
            host.host_id,
            host.org_id,
            host.endpoint_url,
            host.auth_token_ref,
            host.ca_cert_pem,
            HostState::Enrolling.as_str(),
            host.arch,
            labels_json,
            to_i64(host.mem_reserve_mib)?,
            i64::from(host.max_sandboxes.max(1)),
            to_i64(now)?,
        ],
    )
    .map_err(map_sqlite_err)?;

    let sql = format!("SELECT {HOST_COLS} FROM hosts WHERE host_id = ?1");
    let rec = tx
        .query_row(&sql, params![host.host_id], parse_host_row)
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(rec)
}

pub(super) fn get_host(store: &SqliteFleetStore, host_id: &str) -> StoreResult<HostRecord> {
    let conn = store.lock_conn()?;
    let sql = format!("SELECT {HOST_COLS} FROM hosts WHERE host_id = ?1");
    conn.query_row(&sql, params![host_id], parse_host_row)
        .optional()
        .map_err(map_sqlite_err)?
        .ok_or_else(|| StoreError::NotFound(format!("host `{host_id}`")))
}

pub(super) fn list_hosts(
    store: &SqliteFleetStore,
    org_id: Option<&str>,
) -> StoreResult<Vec<HostRecord>> {
    let conn = store.lock_conn()?;
    let mut out = Vec::new();
    if let Some(org) = org_id {
        let sql = format!("SELECT {HOST_COLS} FROM hosts WHERE org_id = ?1 ORDER BY host_id ASC");
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt
            .query_map(params![org], parse_host_row)
            .map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    } else {
        let sql = format!("SELECT {HOST_COLS} FROM hosts ORDER BY host_id ASC");
        let mut stmt = conn.prepare(&sql).map_err(map_sqlite_err)?;
        let rows = stmt.query_map([], parse_host_row).map_err(map_sqlite_err)?;
        for row in rows {
            out.push(row.map_err(map_sqlite_err)?);
        }
    }
    Ok(out)
}

pub(super) fn delete_host(store: &SqliteFleetStore, host_id: &str) -> StoreResult<()> {
    let conn = store.lock_conn()?;
    let changed = conn
        .execute("DELETE FROM hosts WHERE host_id = ?1", params![host_id])
        .map_err(map_sqlite_err)?;
    if changed == 0 {
        return Err(StoreError::NotFound(format!("host `{host_id}`")));
    }
    Ok(())
}

pub(super) fn transition_host_state(
    store: &SqliteFleetStore,
    host_id: &str,
    expected: HostState,
    next: HostState,
) -> StoreResult<HostRecord> {
    if !expected.can_transition_to(next) {
        return Err(StoreError::InvalidTransition(format!(
            "host state transition `{expected} -> {next}` is invalid"
        )));
    }
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let changed = tx
        .execute(
            "UPDATE hosts SET state = ?1 WHERE host_id = ?2 AND state = ?3",
            params![next.as_str(), host_id, expected.as_str()],
        )
        .map_err(map_sqlite_err)?;
    if changed == 0 {
        let exists: Option<String> = tx
            .query_row(
                "SELECT state FROM hosts WHERE host_id = ?1",
                params![host_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;
        return match exists {
            None => Err(StoreError::NotFound(format!("host `{host_id}`"))),
            Some(actual) => Err(StoreError::InvalidTransition(format!(
                "expected host `{host_id}` in state `{expected}`, found `{actual}`"
            ))),
        };
    }
    let sql = format!("SELECT {HOST_COLS} FROM hosts WHERE host_id = ?1");
    let rec = tx
        .query_row(&sql, params![host_id], parse_host_row)
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(rec)
}

pub(super) fn record_heartbeat(
    store: &SqliteFleetStore,
    update: HostHeartbeatUpdate,
) -> StoreResult<HostRecord> {
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;

    let current_state_raw: Option<String> = tx
        .query_row(
            "SELECT state FROM hosts WHERE host_id = ?1",
            params![update.host_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(map_sqlite_err)?;
    let current_state = current_state_raw
        .as_deref()
        .and_then(HostState::parse)
        .ok_or_else(|| StoreError::NotFound(format!("host `{}`", update.host_id)))?;

    let next_state = match (current_state, update.ready_for_work) {
        (HostState::Enrolling | HostState::Offline, true) => HostState::Ready,
        (HostState::Ready, false) => HostState::Enrolling,
        (HostState::DrainingOffline, true | false) => HostState::Draining,
        (other, _) => other,
    };
    let labels_json = serde_json::to_string(&update.labels)
        .map_err(|e| StoreError::InvalidInput(e.to_string()))?;

    tx.execute(
        "UPDATE hosts SET
            state = ?1,
            arch = ?2,
            labels_json = ?3,
            mem_total_mib = ?4,
            mem_available_mib = ?5,
            mem_reserve_mib = ?6,
            active_sandboxes = ?7,
            max_sandboxes = ?8,
            spare_pool_warm = ?9,
            ficlone_supported = ?10,
            last_heartbeat_ms = ?11
         WHERE host_id = ?12",
        params![
            next_state.as_str(),
            update.arch,
            labels_json,
            to_i64(update.mem_total_mib)?,
            to_i64(update.mem_available_mib)?,
            to_i64(update.mem_reserve_mib)?,
            to_i64(update.active_sandboxes)?,
            i64::from(update.max_sandboxes.max(1)),
            to_i64(update.spare_pool_warm)?,
            i64::from(update.ficlone_supported),
            to_i64(update.observed_at_ms)?,
            update.host_id,
        ],
    )
    .map_err(map_sqlite_err)?;

    tx.execute(
        "DELETE FROM host_artifacts WHERE host_id = ?1",
        params![update.host_id],
    )
    .map_err(map_sqlite_err)?;
    for art in &update.artifacts {
        tx.execute(
            "INSERT INTO host_artifacts (host_id, kind, artifact_key, checkpoint_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                update.host_id,
                art.kind.as_str(),
                art.artifact_key,
                art.checkpoint_id,
                to_i64(update.observed_at_ms)?,
            ],
        )
        .map_err(map_sqlite_err)?;
    }

    let sql = format!("SELECT {HOST_COLS} FROM hosts WHERE host_id = ?1");
    let rec = tx
        .query_row(&sql, params![update.host_id], parse_host_row)
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(rec)
}

pub(super) fn mark_stale_hosts_offline(
    store: &SqliteFleetStore,
    cutoff_ms: u64,
) -> StoreResult<usize> {
    let mut conn = store.lock_conn()?;
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(map_sqlite_err)?;
    let cutoff = to_i64(cutoff_ms)?;
    let c1 = tx
        .execute(
            "UPDATE hosts SET state = 'OFFLINE'
             WHERE state IN ('ENROLLING', 'READY')
               AND COALESCE(last_heartbeat_ms, created_at_ms) < ?1",
            params![cutoff],
        )
        .map_err(map_sqlite_err)?;
    let c2 = tx
        .execute(
            "UPDATE hosts SET state = 'DRAINING_OFFLINE'
             WHERE state = 'DRAINING'
               AND COALESCE(last_heartbeat_ms, created_at_ms) < ?1",
            params![cutoff],
        )
        .map_err(map_sqlite_err)?;
    tx.commit().map_err(map_sqlite_err)?;
    Ok(c1.saturating_add(c2))
}

pub(super) fn list_host_artifacts(
    store: &SqliteFleetStore,
    host_id: &str,
) -> StoreResult<Vec<HostArtifact>> {
    let conn = store.lock_conn()?;
    let mut stmt = conn
        .prepare(
            "SELECT kind, artifact_key, checkpoint_id FROM host_artifacts
             WHERE host_id = ?1 ORDER BY kind ASC, artifact_key ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map(params![host_id], |r| {
            let kind_str: String = r.get(0)?;
            Ok((
                kind_str,
                r.get::<_, String>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut out = Vec::new();
    for row in rows {
        let (kind_str, artifact_key, checkpoint_id) = row.map_err(map_sqlite_err)?;
        if let Some(kind) = ArtifactKind::parse(&kind_str) {
            out.push(HostArtifact {
                kind,
                artifact_key,
                checkpoint_id,
            });
        }
    }
    Ok(out)
}

pub(super) fn list_all_host_artifacts(
    store: &SqliteFleetStore,
) -> StoreResult<BTreeMap<String, Vec<HostArtifact>>> {
    let conn = store.lock_conn()?;
    let mut stmt = conn
        .prepare(
            "SELECT host_id, kind, artifact_key, checkpoint_id FROM host_artifacts
             ORDER BY host_id ASC, kind ASC, artifact_key ASC",
        )
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(map_sqlite_err)?;
    let mut map: BTreeMap<String, Vec<HostArtifact>> = BTreeMap::new();
    for row in rows {
        let (host_id, kind_str, artifact_key, checkpoint_id) = row.map_err(map_sqlite_err)?;
        if let Some(kind) = ArtifactKind::parse(&kind_str) {
            map.entry(host_id).or_default().push(HostArtifact {
                kind,
                artifact_key,
                checkpoint_id,
            });
        }
    }
    Ok(map)
}
