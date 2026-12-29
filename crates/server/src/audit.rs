//! Append-only operator-readable audit log.
//!
//! Operational audit history is separate from the public Realm index.
//! The local index maintenance process appends on the same transaction as
//! its mutation; HTTP remains audit-read-only.
//!
//! A.8.5 — every row carries a SHA-256 chained digest computed over the
//! canonical row plus the previous row's digest, so a tamper of any
//! historical row breaks the subsequent chain. The PostgreSQL trigger
//! `directory_audit_append_only` makes that statically observable: the
//! database itself refuses `UPDATE`s on this table.

use arkret_canonical::Timestamp;
use arkret_wire::DidCoreId;
use diesel::prelude::*;
use diesel_async::{AsyncConnection, AsyncPgConnection};
use flagon_contracts::{
    AuditChainVerificationFailure, AuditChainVerificationVerdict, AuthenticatedCredentialId,
};
use horme::{OptionalExtension, RunQueryDsl};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};

use crate::db::Db;
use crate::schema::directory_audit;
use crate::util::lower_hex;

/// The operational audit may name a Directory resource, but only Realm is
/// a registered public resource kind in current-v1.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    serde::Serialize,
    serde::Deserialize,
    diesel::AsExpression,
    diesel::FromSqlRow,
)]
#[diesel(sql_type = crate::schema::sql_types::ResourceKind)]
#[serde(rename_all = "snake_case")]
pub enum DirectoryResourceKindDb {
    Realm,
}

crate::db_enum::impl_pg_enum!(
    DirectoryResourceKindDb,
    crate::schema::sql_types::ResourceKind,
    { DirectoryResourceKindDb::Realm => "realm" }
);

impl From<flagon_contracts::DirectoryResourceKind> for DirectoryResourceKindDb {
    fn from(value: flagon_contracts::DirectoryResourceKind) -> Self {
        match value {
            flagon_contracts::DirectoryResourceKind::Realm => Self::Realm,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, diesel::AsExpression, diesel::FromSqlRow)]
#[diesel(sql_type = crate::schema::sql_types::AuditEventKind)]
pub enum AuditEventKind {
    AdminResourceUpserted,
    AdminResourceDeleted,
    ExpiryPurged,
}

crate::db_enum::impl_pg_enum!(AuditEventKind, crate::schema::sql_types::AuditEventKind, {
    AuditEventKind::AdminResourceUpserted => "admin_resource_upserted",
    AuditEventKind::AdminResourceDeleted => "admin_resource_deleted",
    AuditEventKind::ExpiryPurged => "expiry_purged",
});

#[derive(Debug, Insertable)]
#[diesel(table_name = directory_audit)]
struct NewAuditRow<'a> {
    occurred_at: Timestamp,
    kind: AuditEventKind,
    resource_kind: Option<DirectoryResourceKindDb>,
    resource_id: Option<&'a str>,
    /// DID that initiated the audited operation — the resource's
    /// `station_id`, the directory's own `service_id`, or an
    /// operator DID depending on the path. This is NOT a spec Realm `Actor`
    /// object; it is the initiating principal. For credential-vs-claim
    /// Credential and unverified byline metadata live in their dedicated fields.
    actor_id: Option<&'a str>,
    detail: JsonValue,
    authentication_method: Option<&'a str>,
    authenticated_credential_id: Option<&'a str>,
    asserted_operator_localpart: Option<&'a str>,
    prev_digest: Option<Vec<u8>>,
    audit_digest: Vec<u8>,
}

#[derive(Debug, Queryable)]
struct AuditChainRow {
    audit_id: i64,
    occurred_at: Timestamp,
    kind: AuditEventKind,
    resource_kind: Option<DirectoryResourceKindDb>,
    resource_id: Option<String>,
    actor_id: Option<String>,
    detail: JsonValue,
    authentication_method: Option<String>,
    authenticated_credential_id: Option<String>,
    asserted_operator_localpart: Option<String>,
    prev_digest: Option<Vec<u8>>,
    audit_digest: Vec<u8>,
}

/// Principal / local credential / asserted localpart split for chained audit.
#[derive(Debug, Clone, Default)]
pub struct ActorIdentity<'a> {
    pub authentication_method: Option<&'a str>,
    pub authenticated_credential_id: Option<&'a str>,
    pub asserted_operator_localpart: Option<&'a str>,
}

/// A shared lock order for local index mutations and their chained audit.
pub(crate) async fn lock_chain(conn: &mut AsyncPgConnection) -> anyhow::Result<()> {
    diesel::sql_query("SELECT pg_advisory_xact_lock(1952805748, 1635018092)")
        .execute(conn)
        .await?;
    Ok(())
}

/// Append within the caller's transaction so index state and audit cannot diverge.
pub async fn record_on_connection(
    conn: &mut AsyncPgConnection,
    kind: AuditEventKind,
    resource_kind: Option<DirectoryResourceKindDb>,
    resource_id: Option<&str>,
    actor_id: Option<&str>,
    detail: JsonValue,
    identity: ActorIdentity<'_>,
) -> anyhow::Result<()> {
    let actor_id = actor_id.map(DidCoreId::new).transpose()?;
    lock_chain(conn).await?;
    let prev_digest: Option<Vec<u8>> = directory_audit::table
        .order(directory_audit::audit_id.desc())
        .select(directory_audit::audit_digest)
        .first::<Vec<u8>>(&mut *conn)
        .await
        .optional()?;

    let now = arkret_canonical::Timestamp::now();
    let occurred_at = arkret_canonical::Timestamp::from_microsecond(now.as_microsecond())
        .ok()
        .ok_or_else(|| anyhow::anyhow!("current audit timestamp is out of range"))?;
    let row_digest = compute_row_digest(
        occurred_at,
        kind,
        resource_kind,
        resource_id,
        actor_id.as_ref().map(DidCoreId::as_str),
        &detail,
        &identity,
        prev_digest.as_deref(),
    )?;

    diesel::insert_into(directory_audit::table)
        .values(NewAuditRow {
            occurred_at,
            kind,
            resource_kind,
            resource_id,
            actor_id: actor_id.as_ref().map(DidCoreId::as_str),
            detail,
            authentication_method: identity.authentication_method,
            authenticated_credential_id: identity.authenticated_credential_id,
            asserted_operator_localpart: identity.asserted_operator_localpart,
            prev_digest,
            audit_digest: row_digest,
        })
        .execute(&mut *conn)
        .await?;
    Ok(())
}

pub async fn verify_chain(db: &Db) -> anyhow::Result<AuditChainVerificationVerdict> {
    verify_with_budget(db, std::time::Duration::from_secs(30)).await
}

async fn verify_with_budget(
    db: &Db,
    budget: std::time::Duration,
) -> anyhow::Result<AuditChainVerificationVerdict> {
    let deadline = tokio::time::Instant::now() + budget;
    let mut conn = tokio::time::timeout_at(deadline, db.get()).await??;
    let result = tokio::time::timeout_at(
        deadline,
        conn.transaction::<_, anyhow::Error, _>(async |conn| {
            diesel::sql_query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
                .execute(&mut *conn)
                .await?;
            verify_snapshot(conn, deadline).await
        }),
    )
    .await;
    if result.is_err() {
        // Never recycle an interrupted transaction.
        drop(crate::db::PgPooledConnection::take(conn));
    }
    result.map_err(|_| anyhow::anyhow!("audit verification deadline exceeded"))?
}

async fn verify_snapshot(
    conn: &mut AsyncPgConnection,
    deadline: tokio::time::Instant,
) -> anyhow::Result<AuditChainVerificationVerdict> {
    use directory_audit::audit_id;
    let (checked_rows, end): (i64, Option<i64>) = directory_audit::table
        .select((diesel::dsl::count_star(), diesel::dsl::max(audit_id)))
        .first(&mut *conn)
        .await?;
    let mut chain_rows = 0_i64;
    let mut first_audit_id = None;
    let mut last_audit_id = None;
    let mut head_digest: Option<Vec<u8>> = None;
    while let Some(last) = end {
        let mut query = directory_audit::table
            .filter(audit_id.le(last))
            .into_boxed();
        if let Some(prev) = last_audit_id {
            query = query.filter(audit_id.gt(prev));
        }
        let rows: Vec<AuditChainRow> = query
            .order(directory_audit::audit_id.asc())
            .select((
                directory_audit::audit_id,
                directory_audit::occurred_at,
                directory_audit::kind,
                directory_audit::resource_kind,
                directory_audit::resource_id,
                directory_audit::actor_id,
                directory_audit::detail,
                directory_audit::authentication_method,
                directory_audit::authenticated_credential_id,
                directory_audit::asserted_operator_localpart,
                directory_audit::prev_digest,
                directory_audit::audit_digest,
            ))
            .limit(128)
            .load(&mut *conn)
            .await?;

        anyhow::ensure!(!rows.is_empty(), "audit snapshot ended prematurely");
        for row in rows {
            // CPU work inside a ready batch does not yield to timeout_at.
            anyhow::ensure!(
                tokio::time::Instant::now() < deadline,
                "audit verification deadline exceeded"
            );
            let actual_digest = &row.audit_digest;
            if first_audit_id.is_none() {
                if row.prev_digest.is_some() {
                    return Ok(chain_failure(
                        checked_rows,
                        chain_rows,
                        first_audit_id,
                        last_audit_id,
                        head_digest.as_deref(),
                        row.audit_id,
                        "first chained row has non-null prev_digest",
                        None,
                        row.prev_digest.as_deref(),
                    ));
                }
                first_audit_id = Some(row.audit_id);
            } else if row.prev_digest.as_deref() != head_digest.as_deref() {
                return Ok(chain_failure(
                    checked_rows,
                    chain_rows,
                    first_audit_id,
                    last_audit_id,
                    head_digest.as_deref(),
                    row.audit_id,
                    "prev_digest does not match previous audit_digest",
                    head_digest.as_deref(),
                    row.prev_digest.as_deref(),
                ));
            }

            let actor_id = row.actor_id.map(DidCoreId::new).transpose()?;
            let authenticated_credential_id = row
                .authenticated_credential_id
                .map(AuthenticatedCredentialId::new)
                .transpose()
                .map_err(anyhow::Error::msg)?;
            let identity = ActorIdentity {
                authentication_method: row.authentication_method.as_deref(),
                authenticated_credential_id: authenticated_credential_id
                    .as_ref()
                    .map(AuthenticatedCredentialId::as_str),
                asserted_operator_localpart: row.asserted_operator_localpart.as_deref(),
            };
            let expected_digest = compute_row_digest(
                row.occurred_at,
                row.kind,
                row.resource_kind,
                row.resource_id.as_deref(),
                actor_id.as_ref().map(DidCoreId::as_str),
                &row.detail,
                &identity,
                row.prev_digest.as_deref(),
            )?;
            if expected_digest.as_slice() != actual_digest.as_slice() {
                return Ok(chain_failure(
                    checked_rows,
                    chain_rows,
                    first_audit_id,
                    last_audit_id,
                    head_digest.as_deref(),
                    row.audit_id,
                    "audit_digest does not match recomputed digest",
                    Some(expected_digest.as_slice()),
                    Some(actual_digest.as_slice()),
                ));
            }

            chain_rows += 1;
            last_audit_id = Some(row.audit_id);
            head_digest = Some(row.audit_digest);
        }

        if last_audit_id == end {
            break;
        }
    }
    anyhow::ensure!(chain_rows == checked_rows, "incomplete audit snapshot");
    anyhow::ensure!(
        tokio::time::Instant::now() < deadline,
        "audit verification deadline exceeded"
    );
    Ok(AuditChainVerificationVerdict {
        ok: true,
        checked_rows,
        chain_rows,
        first_audit_id,
        last_audit_id,
        head_digest: head_digest.as_deref().map(lower_hex),
        failure: None,
    })
}

/// Canonical digest input. Includes every operator-meaningful field so
/// any tamper (e.g. swapping `detail.reason`, blanking `actor_id`) breaks
/// the chain.
#[allow(clippy::too_many_arguments)]
fn compute_row_digest(
    occurred_at: Timestamp,
    kind: AuditEventKind,
    resource_kind: Option<DirectoryResourceKindDb>,
    resource_id: Option<&str>,
    actor_id: Option<&str>,
    detail: &JsonValue,
    identity: &ActorIdentity<'_>,
    prev_digest: Option<&[u8]>,
) -> anyhow::Result<Vec<u8>> {
    let canonical = json!({
        "occurred_at": occurred_at.format_rfc3339(false),
        "kind": kind.as_pg(),
        "resource_kind": resource_kind.map(DirectoryResourceKindDb::as_pg),
        "resource_id": resource_id,
        "actor_id": actor_id,
        "detail": detail,
        "authentication_method": identity.authentication_method,
        "authenticated_credential_id": identity.authenticated_credential_id,
        "asserted_operator_localpart": identity.asserted_operator_localpart,
    });
    // Use the shared SDK canonical serializer so "canonical row digest" is
    // accurate and matches the rest of the stack. Serialization failure is
    // fatal (fail-loud): a silent empty-bytes fallback would let differing
    // rows collide and break the tamper-evident chain.
    let canonical_bytes = arkret_canonical::canonical::canonical_json_bytes(&canonical)?;
    let mut hasher = Sha256::new();
    hasher.update(&canonical_bytes);
    if let Some(prev) = prev_digest {
        hasher.update(prev);
    }
    Ok(hasher.finalize().to_vec())
}

#[allow(clippy::too_many_arguments)]
fn chain_failure(
    checked_rows: i64,
    chain_rows: i64,
    first_audit_id: Option<i64>,
    last_audit_id: Option<i64>,
    head_digest: Option<&[u8]>,
    audit_id: i64,
    reason: &str,
    expected: Option<&[u8]>,
    actual: Option<&[u8]>,
) -> AuditChainVerificationVerdict {
    AuditChainVerificationVerdict {
        ok: false,
        checked_rows,
        chain_rows,
        first_audit_id,
        last_audit_id,
        head_digest: head_digest.map(lower_hex),
        failure: Some(AuditChainVerificationFailure {
            audit_id,
            reason: reason.to_owned(),
            expected: expected.map(lower_hex),
            actual: actual.map(lower_hex),
        }),
    }
}

#[cfg(test)]
#[tokio::test]
async fn audit_deadline_includes_checkout_and_releases_capacity() -> anyhow::Result<()> {
    let url = std::env::var("FLAGON_TEST_DATABASE_URL")?;
    let db = Db::connect_with(
        &url,
        &crate::config::DbPoolConfig {
            max_size: 1,
            ..Default::default()
        },
    )?;
    let held = db.get().await?;
    let error = verify_with_budget(&db, std::time::Duration::from_millis(10))
        .await
        .unwrap_err();
    assert!(error.is::<tokio::time::error::Elapsed>());
    drop(held);
    assert!(db.get().await.is_ok());
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn audit_deadline_discards_an_interrupted_transaction() -> anyhow::Result<()> {
    let url = std::env::var("FLAGON_TEST_DATABASE_URL")?;
    let db = Db::connect_with(
        &url,
        &crate::config::DbPoolConfig {
            max_size: 1,
            ..Default::default()
        },
    )?;
    // Shadow the audit relation in this session only. The first aggregate
    // must still be waiting when the whole-scan budget expires.
    diesel::sql_query(
        "CREATE TEMP VIEW directory_audit AS SELECT 1::bigint AS audit_id FROM pg_sleep(5)",
    )
    .execute(&mut *db.get().await?)
    .await?;
    let error = verify_with_budget(&db, std::time::Duration::from_millis(250))
        .await
        .unwrap_err();
    assert!(
        error
            .to_string()
            .contains("audit verification deadline exceeded"),
        "{error}"
    );
    diesel::sql_query(
        "DO $$ BEGIN
        IF to_regclass('pg_temp.directory_audit') IS NOT NULL THEN
            RAISE EXCEPTION 'interrupted connection returned to pool';
        END IF;
    END $$",
    )
    .execute(&mut *db.get().await?)
    .await?;
    Ok(())
}
