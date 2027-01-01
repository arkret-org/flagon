//! Cross-replica public query state. The protocol codec and binding checks stay in the SDK.
use std::time::{Duration, Instant};

use arkret_server::cursor_authority::CursorMintError;
use arkret_server::{
    CursorAuthority, CursorAuthorityError, CursorBindingContext, CursorBindingRecord,
};
use diesel::sql_query;
use diesel::sql_types::{Array, BigInt, Jsonb, Text};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};
use salvo::prelude::Response;
use serde_json::Value;

use crate::Db;

#[allow(
    clippy::redundant_field_names,
    reason = "Diesel QueryableByName generates redundant initializers in this row mapping."
)]
mod rows {
    use super::*;
    #[derive(diesel::QueryableByName)]
    pub(super) struct Binding {
        #[diesel(sql_type = Jsonb)]
        pub(super) binding: Value,
    }

    #[derive(diesel::QueryableByName)]
    pub(super) struct Counter {
        #[diesel(sql_type = BigInt)]
        pub(super) n: i64,
    }
}
use rows::{Binding, Counter};

pub(super) async fn resolve(
    db: &Db,
    token: &str,
    context: &CursorBindingContext,
) -> anyhow::Result<Result<(Value, i64), CursorAuthorityError>> {
    let cursor = match CursorAuthority::decode_stream(token) {
        Ok(cursor) => cursor,
        Err(error) => return Ok(Err(error)),
    };
    // Capacity and GC use the indexed columns. A binding that disagrees with
    // either column must never remain usable outside those limits.
    let row = sql_query(
        "SELECT binding FROM directory_cursors WHERE handle = $1 AND expires_ms = $2 AND reader = $3",
    )
        .bind::<Text, _>(&cursor.h)
        .bind::<BigInt, _>(cursor.expires_at.as_millisecond())
        .bind::<Text, _>(&context.binding_subject)
        .get_result::<Binding>(&mut *db.get().await?)
        .await
        .optional()?;
    let record: Option<CursorBindingRecord> = row
        .map(|row| serde_json::from_value(row.binding))
        .transpose()?;
    Ok(
        CursorAuthority::resolve_stream(&cursor, context, record.as_ref())
            .map(|value| (value, cursor.expires_at.as_millisecond())),
    )
}

pub(crate) const CAPACITY: i64 = 16_384;
const PER_READER: i64 = 2_048;

pub(crate) async fn active_cursors(db: &Db) -> anyhow::Result<i64> {
    Ok(
        sql_query("SELECT count(*) AS n FROM directory_cursors WHERE expires_ms > $1")
            .bind::<BigInt, _>(arkret_canonical::Timestamp::now().as_millisecond())
            .get_result::<Counter>(&mut *db.get().await?)
            .await?
            .n,
    )
}

pub(super) enum Admission {
    Issued(String),
    Changed,
    Refused(CursorMintError),
}

pub(super) async fn mint(
    db: &Db,
    context: CursorBindingContext,
    position: &super::realm::SearchCursor,
    expires_ms: i64,
    entries: &[arkret_models_discovery::PublicRealmDirectoryEntry],
) -> anyhow::Result<Admission> {
    let mut conn = db.get().await?;
    let (admission, commit_started) = conn
        .transaction::<_, anyhow::Error, _>(async move |conn| {
            let result = mint_in_transaction(conn, context, position, expires_ms, entries).await?;
            Ok((result, Instant::now()))
        })
        .await?;
    tracing::debug!(
        commit_us = commit_started.elapsed().as_micros() as u64,
        "cursor transaction committed"
    );
    Ok(admission)
}

async fn mint_in_transaction(
    conn: &mut diesel_async::AsyncPgConnection,
    context: CursorBindingContext,
    position: &super::realm::SearchCursor,
    expires_ms: i64,
    entries: &[arkret_models_discovery::PublicRealmDirectoryEntry],
) -> anyhow::Result<Admission> {
    let waiting = Instant::now();
    sql_query(
        "SELECT pg_advisory_xact_lock(hashtextextended(current_schema()::text || '.directory_cursors', 0))",
    ).execute(conn).await?;
    tracing::debug!(
        wait_us = waiting.elapsed().as_micros() as u64,
        "cursor issuer lock acquired"
    );
    let now = arkret_canonical::Timestamp::now().as_millisecond();
    if now >= expires_ms {
        return Ok(Admission::Refused(CursorMintError::Invalid(
            CursorAuthorityError::Expired,
        )));
    }
    // Use a fresh post-lock snapshot. The deletion and both quota checks
    // share the same cutoff and touch disjoint expired/live sets. COALESCE
    // skips the global scan when the reader already reached its own limit.
    let checking = Instant::now();
    let next = sql_query(
        "WITH cleanup AS (
            DELETE FROM directory_cursors WHERE handle IN
            (SELECT handle FROM directory_cursors WHERE expires_ms <= $2 ORDER BY expires_ms LIMIT 128)
         )
         SELECT coalesce(
            (SELECT min(expires_ms) FROM directory_cursors
                WHERE reader = $1 AND expires_ms > $2 HAVING count(*) >= $3),
            (SELECT min(expires_ms) FROM directory_cursors
                WHERE expires_ms > $2 HAVING count(*) >= $4),
            0
         ) AS n",
    )
    .bind::<Text, _>(&context.binding_subject)
    .bind::<BigInt, _>(now)
    .bind::<BigInt, _>(PER_READER)
    .bind::<BigInt, _>(CAPACITY)
    .get_result::<Counter>(conn)
    .await?.n;
    tracing::debug!(
        cleanup_and_quota_us = checking.elapsed().as_micros() as u64,
        "cursor capacity checked"
    );
    if next > now {
        return Ok(Admission::Refused(CursorMintError::CapacityExhausted {
            retry_after_ms: (next - now) as u64,
        }));
    }
    let (token, record) = match CursorAuthority::mint_stream_until(
        context,
        serde_json::to_value(position)?,
        expires_ms,
    ) {
        Ok(pair) => pair,
        Err(error) => return Ok(Admission::Refused(CursorMintError::Invalid(error))),
    };
    // Include the lookahead. Losing it while waiting on the shared lock
    // can turn a non-terminal page into a terminal one.
    let ids: Vec<_> = entries
        .iter()
        .map(|entry| entry.realm_id.as_str())
        .collect();
    let inserting = Instant::now();
    let inserted = sql_query(
        "INSERT INTO directory_cursors(handle,expires_ms,reader,binding)
         SELECT $1,$2,$3,$4 WHERE cardinality($5::text[]) = (
             SELECT count(*) FROM directory_public_realm_entries
             WHERE realm_id = ANY($5) AND revision <= $6 AND removed_at IS NULL
               AND confirmed_public_at <= statement_timestamp() AND expires_at > clock_timestamp()
         )",
    )
    .bind::<Text, _>(&record.handle)
    .bind::<BigInt, _>(record.expires_at_ms)
    .bind::<Text, _>(&record.context.binding_subject)
    .bind::<Jsonb, _>(serde_json::to_value(&record)?)
    .bind::<Array<Text>, _>(ids)
    .bind::<BigInt, _>(position.revision)
    .execute(conn)
    .await?;
    tracing::debug!(
        insert_us = inserting.elapsed().as_micros() as u64,
        "cursor page rechecked"
    );
    Ok(if inserted == 1 {
        Admission::Issued(token)
    } else {
        Admission::Changed
    })
}

/// Only the first attempted bucket of a public request prunes expired rows.
/// The IP bucket runs before authentication, or the nonce runs first when
/// IP throttling is disabled. Admin requests use their own database pool.
pub(crate) enum BucketStage {
    First,
    Subsequent,
}

pub(crate) async fn admit(
    db: &Db,
    key: &str,
    max: u32,
    seconds: i64,
    stage: BucketStage,
) -> anyhow::Result<Option<Duration>> {
    let cleanup = match stage {
        BucketStage::First => "cleanup AS (
            DELETE FROM directory_query_limits WHERE bucket IN (
                SELECT bucket FROM directory_query_limits WHERE until_at <= statement_timestamp()
                AND bucket <> sha256(convert_to($1,'UTF8')) ORDER BY until_at LIMIT 32 FOR UPDATE SKIP LOCKED
            )
        ),",
        BucketStage::Subsequent => "",
    };
    let sql = format!("WITH {cleanup} hit AS (
        INSERT INTO directory_query_limits(bucket,until_at,hits)
        VALUES(sha256(convert_to($1,'UTF8')), statement_timestamp()+$3::bigint*interval '1 second',1)
        ON CONFLICT (bucket) DO UPDATE SET
            hits=CASE WHEN directory_query_limits.until_at <= statement_timestamp() THEN 1 ELSE least(directory_query_limits.hits+1,$2+1) END,
            until_at=CASE WHEN directory_query_limits.until_at <= statement_timestamp() THEN excluded.until_at ELSE directory_query_limits.until_at END
        RETURNING hits,until_at
    ) SELECT CASE WHEN hits > $2 THEN greatest(1,ceil(extract(epoch FROM until_at-statement_timestamp())))::bigint ELSE 0 END AS n FROM hit");
    let row = sql_query(sql)
        .bind::<Text, _>(key)
        .bind::<BigInt, _>(i64::from(max))
        .bind::<BigInt, _>(seconds)
        .get_result::<Counter>(&mut *db.get().await?)
        .await?;
    Ok((row.n > 0).then(|| Duration::from_secs(row.n as u64)))
}

pub(crate) fn unavailable(
    metrics: &crate::observability::Metrics,
    res: &mut Response,
    error: anyhow::Error,
) {
    metrics.increment("database");
    tracing::warn!(%error,"directory query state unavailable");
    busy(res, 1, "directory query state unavailable");
}

pub(crate) fn busy(res: &mut Response, seconds: u64, message: &'static str) {
    res.headers_mut()
        .insert(salvo::http::header::RETRY_AFTER, seconds.max(1).into());
    crate::error::render_problem(
        res,
        salvo::http::StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::Problem::from_code(arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE, message)
            .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
    );
}
