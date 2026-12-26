//! Cross-replica public query state. The protocol codec and binding checks stay in the SDK.
use std::time::Duration;

use arkret_server::{
    CursorAuthority, CursorAuthorityError, CursorBindingContext, CursorBindingRecord,
};
use diesel::sql_query;
use diesel::sql_types::{BigInt, Jsonb, Text};
use diesel_async::AsyncConnection;
use horme::{OptionalExtension, RunQueryDsl};
use salvo::prelude::Response;
use serde_json::Value;

use crate::Db;

#[derive(diesel::QueryableByName)]
struct Binding {
    #[diesel(sql_type = Jsonb)]
    binding: Value,
}
#[derive(diesel::QueryableByName)]
struct Counter {
    #[diesel(sql_type = BigInt)]
    n: i64,
}

pub(super) async fn resolve(
    db: &Db,
    token: &str,
    context: &CursorBindingContext,
) -> anyhow::Result<Result<Value, CursorAuthorityError>> {
    let cursor = match CursorAuthority::decode_stream(token) {
        Ok(cursor) => cursor,
        Err(error) => return Ok(Err(error)),
    };
    let row = sql_query("SELECT binding FROM directory_cursors WHERE handle = $1")
        .bind::<Text, _>(&cursor.h)
        .get_result::<Binding>(&mut *db.get().await?)
        .await
        .optional()?;
    let record: Option<CursorBindingRecord> = row
        .map(|row| serde_json::from_value(row.binding))
        .transpose()?;
    Ok(CursorAuthority::resolve_stream(
        &cursor,
        context,
        record.as_ref(),
    ))
}

pub(super) async fn mint(
    db: &Db,
    context: CursorBindingContext,
    position: Value,
) -> anyhow::Result<String> {
    let mut conn = db.get().await?;
    conn.transaction::<_, anyhow::Error,_>(async move |conn| {
        // Serialize admission only, so readers never wait behind the capacity check.
        sql_query("SELECT pg_advisory_xact_lock(hashtextextended(current_schema()::text || '.directory_cursors', 0))").execute(conn).await?;
        let (token, record) = CursorAuthority::mint_stream(context, position, 3_600_000)?;
        sql_query("DELETE FROM directory_cursors WHERE expires_ms <= $1").bind::<BigInt,_>(record.issued_at_ms).execute(conn).await?;
        let used = sql_query("SELECT count(*) AS n FROM directory_cursors").get_result::<Counter>(conn).await?;
        anyhow::ensure!(used.n < 16_384,"directory cursor capacity exhausted");
        sql_query("INSERT INTO directory_cursors(handle,expires_ms,binding) VALUES($1,$2,$3)")
            .bind::<Text,_>(&record.handle).bind::<BigInt,_>(record.expires_at_ms)
            .bind::<Jsonb,_>(serde_json::to_value(&record)?).execute(conn).await?;
        Ok(token)
    }).await
}

pub(super) async fn admit(
    db: &Db,
    key: &str,
    max: u32,
    seconds: i64,
) -> anyhow::Result<Option<Duration>> {
    let row = sql_query("WITH cleanup AS (
        DELETE FROM directory_query_limits WHERE bucket IN (
          SELECT bucket FROM directory_query_limits WHERE until_at <= statement_timestamp()
          AND bucket <> sha256(convert_to(lower($1),'UTF8')) ORDER BY until_at LIMIT 32 FOR UPDATE SKIP LOCKED
        )
    ), hit AS (
        INSERT INTO directory_query_limits(bucket,until_at,hits)
        VALUES(sha256(convert_to(lower($1),'UTF8')), statement_timestamp()+$3::bigint*interval '1 second',1)
        ON CONFLICT (bucket) DO UPDATE SET
            hits=CASE WHEN directory_query_limits.until_at <= statement_timestamp() THEN 1 ELSE least(directory_query_limits.hits+1,$2+1) END,
            until_at=CASE WHEN directory_query_limits.until_at <= statement_timestamp() THEN excluded.until_at ELSE directory_query_limits.until_at END
        RETURNING hits,until_at
    ) SELECT CASE WHEN hits > $2 THEN greatest(1,ceil(extract(epoch FROM until_at-statement_timestamp())))::bigint ELSE 0 END AS n FROM hit")
        .bind::<Text,_>(key).bind::<BigInt,_>(i64::from(max)).bind::<BigInt,_>(seconds).get_result::<Counter>(&mut *db.get().await?).await?;
    Ok((row.n > 0).then(|| Duration::from_secs(row.n as u64)))
}

pub(super) fn unavailable(res: &mut Response, error: anyhow::Error) {
    tracing::warn!(%error,"directory query state unavailable");
    res.headers_mut().insert(
        salvo::http::header::RETRY_AFTER,
        salvo::http::header::HeaderValue::from_static("1"),
    );
    crate::error::render_problem(
        res,
        salvo::http::StatusCode::SERVICE_UNAVAILABLE,
        arkret_wire::Problem::from_code(
            arkret_wire::ErrorCode::TEMPORARILY_UNAVAILABLE,
            "directory query state unavailable",
        )
        .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
    );
}
