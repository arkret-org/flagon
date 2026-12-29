//! Public Realm metadata reads. Directory results are discovery hints, never
//! membership, join, history, capability or current-authority evidence.

use arkret_canonical::Timestamp;
use arkret_models_discovery::{
    DirectoryRealmSearchResponseBody, DirectoryResolveRealmRequestBody,
    DirectorySearchRealmsRequestBody, PublicRealmDirectoryEntry, PublicRealmMetadata,
};
use arkret_server::CursorBindingContext;
use arkret_server::cursor_authority::CursorMintError;
use arkret_wire::RealmId;
use diesel::sql_types::{BigInt, Jsonb, Text, Timestamptz};
use horme::RunQueryDsl;
use salvo::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::error::ApiErrorCode;
use crate::query::rate_limit::{enforce_resolve_rate_limit, enforce_search_needle_rate_limit};
use crate::query::shared::Admission;
use crate::state::AppState;

#[allow(
    clippy::redundant_field_names,
    reason = "Diesel QueryableByName generates redundant initializers in this row mapping."
)]
mod public_row {
    use super::*;
    #[derive(Debug, diesel::QueryableByName)]
    pub(super) struct PublicRealmRow {
        #[diesel(sql_type = Text)]
        pub(super) realm_id: String,
        #[diesel(sql_type = Jsonb)]
        pub(super) public_metadata: JsonValue,
        #[diesel(sql_type = Timestamptz)]
        pub(super) indexed_at: Timestamp,
        #[diesel(sql_type = Timestamptz)]
        pub(super) expires_at: Timestamp,
    }
    #[derive(diesel::QueryableByName)]
    pub(super) struct SearchScope {
        #[diesel(sql_type = Text)]
        pub(super) needle: String,
        #[diesel(sql_type = BigInt)]
        pub(super) revision: i64,
        #[diesel(sql_type = Timestamptz)]
        pub(super) cut_at: Timestamp,
    }
}
use public_row::{PublicRealmRow, SearchScope};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct SearchCursor {
    last_realm_id: String,
    pub(super) revision: i64,
    cut_at: Timestamp,
}

#[derive(Clone)]
pub(crate) struct VerifiedReader {
    pub source: arkret_wire::DidCoreId,
    pub domain: arkret_wire::TrustDomainId,
}

const SNAPSHOT_TTL_MS: i64 = 300_000;

impl TryFrom<PublicRealmRow> for PublicRealmDirectoryEntry {
    type Error = String;

    fn try_from(row: PublicRealmRow) -> Result<Self, Self::Error> {
        // Never deserialize or migrate old source-ref projections:
        // they lack current-governance and public opt-in provenance.
        let entry = Self {
            realm_id: RealmId::new(row.realm_id).map_err(|error| error.to_string())?,
            public_metadata: serde_json::from_value::<PublicRealmMetadata>(row.public_metadata)
                .map_err(|error| format!("invalid closed public Realm metadata: {error}"))?,
            indexed_at: row.indexed_at,
            expires_at: row.expires_at,
        };
        entry.validate().map_err(|error| error.to_string())?;
        Ok(entry)
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = arkret_wire::ServiceOperationId::FIND_DIRECTORY_REALM_READ_SEARCH_V1,
        tags("query"),
        request_body = DirectorySearchRealmsRequestBody,
        responses(
            (status_code = 200, body = DirectoryRealmSearchResponseBody),
            (status_code = 400, description = "Malformed search request"),
            (status_code = 422, description = "Invalid search fields"),
            (status_code = 429, description = "Rate limited")
        )
    )
)]
#[cfg_attr(not(feature = "openapi"), handler)]
pub async fn search_realms(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<AppState>() {
        Ok(state) => state.clone(),
        Err(_) => {
            ApiErrorCode::InternalError.render(res, "AppState not injected");
            return;
        }
    };
    let _query_timer = state.metrics().query_timer("search-realms");
    let body: DirectorySearchRealmsRequestBody = match req.parse_json().await {
        Ok(body) => body,
        Err(salvo::http::ParseError::SerdeJson(error)) if error.is_data() => {
            ApiErrorCode::SchemaViolation.render(res, "invalid directory request fields");
            return;
        }
        Err(error) => {
            ApiErrorCode::JsonInvalid.render(res, format!("malformed search body: {error}"));
            return;
        }
    };
    let needle = match body.validated_query() {
        Ok(query) => query,
        Err(error) => {
            ApiErrorCode::SchemaViolation.render(res, error.to_string());
            return;
        }
    };
    let Ok(reader) = depot.get_typed::<VerifiedReader>() else {
        ApiErrorCode::Unauthenticated.render(res, "verified reader required");
        return;
    };
    // Use the same database collation as the indexed expression. PostgreSQL
    // cannot store NUL, so keep that literal outside its text protocol.
    let nul = needle.contains('\0');
    let scope = match diesel::sql_query(
        "SELECT directory_fold($1) AS needle, revision,
            date_trunc('milliseconds',statement_timestamp()) AS cut_at FROM directory_revision",
    )
    .bind::<Text, _>(if nul { "" } else { &needle })
    .get_result::<SearchScope>(&mut state.db().queries())
    .await
    {
        Ok(scope) => scope,
        Err(error) => {
            super::shared::unavailable(state.metrics(), res, error.into());
            return;
        }
    };
    let needle = if nul { needle } else { scope.needle };
    if !enforce_search_needle_rate_limit(res, &state, &needle).await {
        return;
    }
    let limit = i64::from(body.limit.unwrap_or(20));
    let filter_digest = match arkret_server::cursor_filter_digest(&serde_json::json!({
        "operation": arkret_wire::ServiceOperationId::FIND_DIRECTORY_REALM_READ_SEARCH_V1,
        "reader_domain":reader.domain.as_str(),
        "service_domain":state.config().trust_domain,
        "query": needle,
        "limit": limit,
    })) {
        Ok(digest) => digest,
        Err(error) => {
            ApiErrorCode::InternalError.render(res, format!("realm search cursor: {error}"));
            return;
        }
    };
    let cursor_context = CursorBindingContext::new(
        reader.source.as_str(),
        None,
        state.service_core_id().clone(),
        filter_digest,
    );
    let (cursor, expires_ms) = match body.cursor.as_deref() {
        Some(token) => match super::shared::resolve(state.db(), token, &cursor_context).await {
            Ok(result) => match result.and_then(|(value, expires)| {
                serde_json::from_value::<SearchCursor>(value)
                    .map(|pos| (pos, expires))
                    .map_err(|_| arkret_server::CursorAuthorityError::IntegrityInvalid)
            }) {
                Ok(cursor) => cursor,
                Err(error) => {
                    super::render_cursor_error(res, error);
                    return;
                }
            },
            Err(error) => {
                super::shared::unavailable(state.metrics(), res, error);
                return;
            }
        },
        None => (
            SearchCursor {
                last_realm_id: String::new(),
                revision: scope.revision,
                cut_at: scope.cut_at,
            },
            scope.cut_at.as_millisecond() + SNAPSHOT_TTL_MS,
        ),
    };
    // Re-read the same cut once if maintenance or expiry overtakes issuance.
    // Retrying must never mint a new snapshot or renew the original deadline.
    for attempt in 0..2 {
        let rows = match load_search_rows(state.db(), &cursor, &needle, limit + 1).await {
            Ok(rows) => rows,
            Err(error) => {
                super::shared::unavailable(state.metrics(), res, error);
                return;
            }
        };
        let mut entries = match rows
            .into_iter()
            .map(PublicRealmDirectoryEntry::try_from)
            .collect::<Result<Vec<_>, _>>()
        {
            Ok(entries) => entries,
            Err(error) => {
                ApiErrorCode::InternalError.render(res, error);
                return;
            }
        };
        // A statement can start before an entry expires and finish after it.
        // Non-terminal pages are checked again during admission.
        let now = Timestamp::now();
        if entries.len() <= limit as usize {
            entries.retain(|entry| entry.expires_at > now);
        }
        let has_more = entries.len() > limit as usize;
        if now.as_millisecond() >= expires_ms {
            super::render_cursor_error(res, arkret_server::CursorAuthorityError::Expired);
            return;
        }
        let next_cursor = if has_more {
            let position = SearchCursor {
                last_realm_id: entries[limit as usize - 1].realm_id.as_str().to_owned(),
                ..cursor
            };
            match super::shared::mint(
                state.db(),
                cursor_context.clone(),
                &position,
                expires_ms,
                &entries,
            )
            .await
            {
                Ok(Admission::Issued(token)) => Some(token),
                Ok(Admission::Changed) if attempt == 0 => continue,
                Ok(Admission::Changed) => {
                    state.metrics().increment("page_changed");
                    super::shared::busy(res, 1, "directory page changed during admission");
                    return;
                }
                Ok(Admission::Refused(CursorMintError::Invalid(error))) => {
                    super::render_cursor_error(res, error);
                    return;
                }
                Ok(Admission::Refused(CursorMintError::CapacityExhausted { retry_after_ms })) => {
                    state.metrics().increment("cursor_capacity");
                    super::shared::busy(
                        res,
                        retry_after_ms.div_ceil(1000),
                        "directory cursor capacity exhausted",
                    );
                    return;
                }
                Err(error) => {
                    super::shared::unavailable(state.metrics(), res, error);
                    return;
                }
            }
        } else {
            None
        };
        entries.truncate(limit as usize);
        res.render(Json(DirectoryRealmSearchResponseBody {
            realms: entries,
            has_more,
            next_cursor,
        }));
        return;
    }
}

fn search_pattern(needle: &str) -> String {
    let mut pattern = String::with_capacity(needle.len() + 2);
    pattern.push('%');
    for ch in needle.chars() {
        if matches!(ch, '!' | '%' | '_') {
            pattern.push('!');
        }
        pattern.push(ch);
    }
    pattern.push('%');
    pattern
}

async fn load_search_rows(
    db: &crate::db::Db,
    cursor: &SearchCursor,
    needle: &str,
    limit: i64,
) -> anyhow::Result<Vec<PublicRealmRow>> {
    // PostgreSQL text cannot contain NUL, so no stored name can match it.
    if needle.contains('\0') {
        return Ok(Vec::new());
    }
    let short = needle.chars().count() < 3;
    let predicate = if short {
        "directory_short_terms(search_name) @> ARRAY[$2::text]"
    } else {
        "search_name LIKE $2 ESCAPE '!'"
    };
    let pattern = if short {
        needle.to_owned()
    } else {
        search_pattern(needle)
    };
    // Only unchanged versions from the first page remain eligible. Never
    // store or serve metadata from a removed or superseded confirmation.
    let rows = diesel::sql_query(format!(
        "SELECT realm_id, public_metadata, indexed_at, expires_at
         FROM directory_public_realm_entries
         WHERE removed_at IS NULL AND confirmed_public_at IS NOT NULL
           AND confirmed_public_at <= least($5,statement_timestamp())
           AND expires_at > greatest($5,statement_timestamp())
           AND realm_id > $1 AND revision <= $4 AND {predicate}
         ORDER BY realm_id LIMIT $3"
    ))
    .bind::<Text, _>(&cursor.last_realm_id)
    .bind::<Text, _>(pattern)
    .bind::<BigInt, _>(limit)
    .bind::<BigInt, _>(cursor.revision)
    .bind::<Timestamptz, _>(cursor.cut_at)
    .load(&mut db.queries())
    .await?;
    Ok(rows)
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = arkret_wire::ServiceOperationId::FIND_DIRECTORY_REALM_READ_RESOLVE_V1,
        tags("query"),
        request_body = DirectoryResolveRealmRequestBody,
        responses(
            (status_code = 200, body = PublicRealmDirectoryEntry),
            (status_code = 400, description = "Malformed resolve request"),
            (status_code = 422, description = "Invalid resolve fields"),
            (status_code = 404, description = "Not found or intentionally blinded"),
            (status_code = 429, description = "Rate limited")
        )
    )
)]
#[cfg_attr(not(feature = "openapi"), handler)]
pub async fn resolve_realm(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<AppState>() {
        Ok(state) => state.clone(),
        Err(_) => {
            ApiErrorCode::InternalError.render(res, "AppState not injected");
            return;
        }
    };
    let _query_timer = state.metrics().query_timer("resolve-realm");
    let body: DirectoryResolveRealmRequestBody = match req.parse_json().await {
        Ok(body) => body,
        Err(salvo::http::ParseError::SerdeJson(error)) if error.is_data() => {
            ApiErrorCode::SchemaViolation.render(res, "invalid directory request fields");
            return;
        }
        Err(error) => {
            ApiErrorCode::JsonInvalid.render(res, format!("malformed resolve body: {error}"));
            return;
        }
    };
    if !enforce_resolve_rate_limit(res, &state, body.realm_id.as_str()).await {
        return;
    }
    match load_realm_row(state.db(), &body.realm_id).await {
        Ok(Some(row)) => match PublicRealmDirectoryEntry::try_from(row) {
            Ok(entry) if entry.expires_at > Timestamp::now() => res.render(Json(entry)),
            Ok(_) => ApiErrorCode::NotFound.render(res, "not found"),
            Err(error) => ApiErrorCode::InternalError.render(res, error),
        },
        Ok(None) => ApiErrorCode::NotFound.render(res, "not found"),
        Err(error) => super::shared::unavailable(state.metrics(), res, error),
    };
}

async fn load_realm_row(
    db: &crate::db::Db,
    realm_id: &RealmId,
) -> anyhow::Result<Option<PublicRealmRow>> {
    let mut conn = db.queries();
    let mut rows: Vec<PublicRealmRow> = diesel::sql_query(
        "SELECT realm_id, public_metadata, indexed_at, expires_at \
         FROM directory_public_realm_entries \
         WHERE realm_id = $1 AND removed_at IS NULL AND confirmed_public_at IS NOT NULL AND confirmed_public_at <= now() AND expires_at > now() LIMIT 1",
    )
    .bind::<Text, _>(realm_id.as_str())
    .load(&mut conn)
    .await?;
    Ok(rows.pop())
}

#[cfg(test)]
mod tests {
    use diesel::sql_types::Bool;
    use horme::RunQueryDsl;
    use serde_json::json;

    use super::*;

    #[allow(
        clippy::redundant_field_names,
        reason = "Diesel QueryableByName generates redundant initializers in this row mapping."
    )]
    mod schema_row {
        use super::*;
        #[derive(diesel::QueryableByName)]
        pub(super) struct FreshSchemaShape {
            #[diesel(sql_type = Bool)]
            pub(super) public_index_empty: bool,
            #[diesel(sql_type = Bool)]
            pub(super) only_current_tables_present: bool,
        }
    }
    use schema_row::FreshSchemaShape;

    fn row(projection: JsonValue) -> PublicRealmRow {
        let indexed_at = arkret_canonical::Timestamp::now();
        PublicRealmRow {
            realm_id: "ak:realm:AXXwKm5bWs7Plj3J5iRyqGeeNU99_oZCMnjtWom6sFeR".to_owned(),
            public_metadata: projection,
            indexed_at,
            expires_at: indexed_at + jiff::SignedDuration::from_hours(1),
        }
    }

    #[test]
    fn public_entry_contains_only_closed_metadata_and_local_times() {
        let entry = PublicRealmDirectoryEntry::try_from(row(json!({
            "display_name": "Public Realm",
            "summary": "A discovery hint",
        })))
        .unwrap();
        let value = serde_json::to_value(entry).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert_eq!(value["public_metadata"]["display_name"], "Public Realm");
    }

    #[test]
    fn search_preserves_literal_wildcards() {
        assert_eq!(search_pattern("a%_!"), "%a!%!_!!%");
        assert_eq!(search_pattern("x"), "%x%");
    }

    #[tokio::test]
    async fn fresh_schema_has_only_empty_public_realm_index() -> anyhow::Result<()> {
        // A dedicated empty database is required: this assertion audits the
        // entire public schema and must never share a runtime database.
        let database_url = std::env::var("FLAGON_TEST_DATABASE_URL").map_err(|_| {
            anyhow::anyhow!("set FLAGON_TEST_DATABASE_URL to an isolated empty PostgreSQL database")
        })?;
        let db = crate::db::Db::connect(&database_url)?;
        db.run_migrations(&database_url).await?;
        let mut conn = db.queries();
        let shape: FreshSchemaShape = diesel::sql_query(
            "SELECT NOT EXISTS (SELECT FROM public.directory_public_realm_entries) \
                    AS public_index_empty, \
                    (SELECT array_agg(table_name::text ORDER BY table_name::text COLLATE \"C\") \
                     FROM information_schema.tables \
                     WHERE table_schema = 'public' AND table_type = 'BASE TABLE' \
                       AND table_name <> '__diesel_schema_migrations') \
                    = ARRAY['admin_tokens', 'directory_audit', 'directory_cursors', \
                            'directory_public_realm_entries', 'directory_query_limits', 'directory_revision'] AS only_current_tables_present",
        )
        .get_result(&mut conn)
        .await?;
        assert!(shape.public_index_empty);
        assert!(shape.only_current_tables_present);
        let realm_id =
            RealmId::new("ak:realm:AXXwKm5bWs7Plj3J5iRyqGeeNU99_oZCMnjtWom6sFeR".to_owned())?;
        drop(conn);

        assert!(
            load_search_rows(
                &db,
                &SearchCursor {
                    last_realm_id: String::new(),
                    revision: 0,
                    cut_at: Timestamp::now()
                },
                "x",
                10
            )
            .await?
            .is_empty()
        );
        assert!(load_realm_row(&db, &realm_id).await?.is_none());

        use salvo::test::ResponseExt;

        use crate::config::{AppConfig, Settings};
        use crate::reader::{Signed, pins};
        let mut settings = Settings::default();
        settings.set("FLAGON_READER_KEYS", &pins());
        settings.set("FLAGON_PUBLIC_BASE_URL", "https://directory.test");
        for (key, value) in [
            ("FLAGON_SERVICE_DID", "did:web:directory.test"),
            ("FLAGON_SERVICE_METHOD_HISTORY_HEAD", "verified-head"),
            ("FLAGON_SERVICE_VERSION_ID", "verified-version"),
            ("DATABASE_URL", database_url.as_str()),
            ("FLAGON_TRUST_DOMAIN", "ak:trust_domain:local.test"),
            ("FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN", "0"),
            ("FLAGON_QUERY_MAX_RESOLVES_PER_RESOURCE_PER_MIN", "1"),
        ] {
            settings.set(key, value);
        }
        let state = AppState::new(AppConfig::from_settings(&settings)?, db)?;
        let service = crate::routing::service(state);
        for literal in ["", "   ", "\u{3000}\u{a0}"] {
            let mut response = Signed::new("search", json!({"query":literal}))
                .request()
                .send(&service)
                .await;
            assert_eq!(response.status_code, Some(StatusCode::UNPROCESSABLE_ENTITY));
            let problem: arkret_wire::Problem = response.take_json().await?;
            assert_eq!(problem.code(), "schema_violation");
        }
        // Exercise a single scalar without relying on earlier rate-limit rows.
        settings.set("FLAGON_QUERY_MAX_RESOLVES_PER_RESOURCE_PER_MIN", "0");
        let single = crate::routing::service(AppState::new(
            AppConfig::from_settings(&settings)?,
            crate::db::Db::connect(&database_url)?,
        )?);
        let mut response = Signed::new("search", json!({"query":"\u{754c}"}))
            .request()
            .send(&single)
            .await;
        assert_eq!(
            response.status_code.unwrap_or(StatusCode::OK),
            StatusCode::OK
        );
        assert_eq!(
            response.take_json::<serde_json::Value>().await?["realms"],
            json!([])
        );
        // Use a distinct rate-limit bucket on each coverage rerun.
        let literal = format!("e\u{301}{}", arkret_wire::new_prefixed_uuid7("ak:request:"));
        let equivalent = arkret_canonical::to_nfc(&literal);
        // Non-NFC signed JSON is rejected before the normalized query-rate bucket.
        let rejected = Signed::raw(
            "search",
            json!({"query":literal}).to_string(),
            jiff::Timestamp::now().as_second(),
        )
        .request()
        .send(&service)
        .await;
        assert_eq!(rejected.status_code, Some(StatusCode::UNAUTHORIZED));
        for (query, expected) in [
            (equivalent.clone(), StatusCode::OK),
            (format!(" {equivalent} "), StatusCode::TOO_MANY_REQUESTS),
        ] {
            let res = Signed::new("search", json!({"query":query}))
                .request()
                .send(&service)
                .await;
            assert_eq!(res.status_code.unwrap_or(StatusCode::OK), expected);
        }
        Ok(())
    }
}
