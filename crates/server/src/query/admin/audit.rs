//! Audit feed and audit-chain verification endpoints.

use arkret_canonical::Timestamp;
use diesel::prelude::*;
use flagon_contracts::{AuditEnvelope, AuditEvent};
use horme::RunQueryDsl;
use salvo::prelude::*;
use serde::Deserialize;
use serde_json::Value as JsonValue;

use super::{parse_since, require_admin};
use crate::audit::{AuditEventKind, DirectoryResourceKindDb};
use crate::error::ApiErrorCode;
use crate::state::AppState;

const DEFAULT_AUDIT_LIMIT: i64 = 100;
const MAX_AUDIT_LIMIT: i64 = 500;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuditQuery {
    before: Option<String>,
    after: Option<String>,
    #[serde(default)]
    since: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
}

enum Direction {
    History(Option<(Timestamp, i64)>),
    Newer(Timestamp, i64),
}

fn cursor(raw: &str) -> Result<(Timestamp, i64), String> {
    let invalid = || "expected audit cursor <microseconds>:<audit_id>".to_owned();
    let (time, id) = raw.split_once(':').ok_or_else(invalid)?;
    let time = time
        .parse()
        .ok()
        .and_then(|value| arkret_canonical::Timestamp::from_microsecond(value).ok())
        .ok_or_else(invalid)?;
    let id = id
        .parse()
        .ok()
        .filter(|id: &i64| *id > 0)
        .ok_or_else(invalid)?;
    Ok((time, id))
}

impl AuditQuery {
    fn direction(&self) -> Result<Direction, String> {
        match (
            self.before.as_deref(),
            self.after.as_deref(),
            self.since.as_deref(),
        ) {
            (before, None, None) => Ok(Direction::History(before.map(cursor).transpose()?)),
            (None, Some(after), None) => {
                let (at, id) = cursor(after)?;
                Ok(Direction::Newer(at, id))
            }
            (None, None, Some(since)) => Ok(Direction::Newer(parse_since(since)?, i64::MAX)),
            _ => Err("specify only one of before, after and since".into()),
        }
    }
}

#[derive(Debug, Queryable)]
struct AuditDbRow {
    audit_id: i64,
    occurred_at: Timestamp,
    kind: AuditEventKind,
    resource_kind: Option<DirectoryResourceKindDb>,
    resource_id: Option<String>,
    actor_id: Option<String>,
    authenticated_credential_id: Option<String>,
    asserted_operator_localpart: Option<String>,
    authentication_method: Option<String>,
    detail: JsonValue,
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "org.arkret.flagon.admin.audit_feed",
        tags("admin"),
        responses((status_code = 200, description = "Authenticated operator audit feed"))
    )
)]
#[cfg_attr(not(feature = "openapi"), handler)]
pub async fn audit_feed(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<AppState>() {
        Ok(s) => s.clone(),
        Err(_) => {
            ApiErrorCode::InternalError.render(res, "AppState not injected");
            return;
        }
    };

    if let Err(error) = require_admin(req, &state).await {
        error.render(res, "admin bearer token required");
        return;
    }

    let query: AuditQuery = match req.parse_queries() {
        Ok(query) => query,
        Err(error) => {
            ApiErrorCode::QueryInvalid.render(res, format!("malformed audit query: {error}"));
            return;
        }
    };

    let direction = match query.direction() {
        Ok(direction) => direction,
        Err(message) => {
            ApiErrorCode::ParamInvalid.render(res, message);
            return;
        }
    };
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIMIT)
        .clamp(1, MAX_AUDIT_LIMIT);

    match load_audit_rows(&state, &direction, limit + 1).await {
        Ok(mut rows) => {
            let has_more = rows.len() > limit as usize;
            rows.truncate(limit as usize);
            let position =
                |row: &AuditDbRow| format!("{}:{}", row.occurred_at.as_microsecond(), row.audit_id);
            let next_before = if has_more && matches!(direction, Direction::History(_)) {
                rows.last().map(position)
            } else {
                None
            };
            let next_after = match direction {
                Direction::History(None) => rows.first().map(position),
                Direction::History(Some(_)) => None,
                Direction::Newer(..) => rows.last().map(position).or(query.after),
            };
            let events: Result<Vec<_>, _> = rows.into_iter().map(AuditEvent::try_from).collect();
            let events = match events {
                Ok(events) => events,
                Err(error) => {
                    ApiErrorCode::InternalError
                        .render(res, format!("invalid audit identity: {error}"));
                    return;
                }
            };
            res.render(Json(AuditEnvelope {
                events,
                next_before,
                next_after,
                has_more,
            }));
        }
        Err(error) => ApiErrorCode::InternalError.render(res, format!("audit feed: {error}")),
    }
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "org.arkret.flagon.admin.audit_chain_verify",
        tags("admin"),
        responses((status_code = 200, description = "Authenticated audit chain verification"))
    )
)]
#[cfg_attr(not(feature = "openapi"), handler)]
pub async fn audit_chain_verify(req: &mut Request, depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<AppState>() {
        Ok(s) => s.clone(),
        Err(_) => {
            ApiErrorCode::InternalError.render(res, "AppState not injected");
            return;
        }
    };

    if let Err(error) = require_admin(req, &state).await {
        error.render(res, "admin bearer token required");
        return;
    }

    match crate::audit::verify_chain(state.db()).await {
        Ok(outcome) => res.render(Json(outcome)),
        Err(error) => {
            ApiErrorCode::InternalError.render(res, format!("audit chain verify: {error}"))
        }
    }
}

async fn load_audit_rows(
    state: &AppState,
    direction: &Direction,
    limit: i64,
) -> anyhow::Result<Vec<AuditDbRow>> {
    use crate::schema::directory_audit::dsl as a;

    let mut conn = state.db().queries();
    let mut query = a::directory_audit.into_boxed();
    match *direction {
        Direction::History(before) => {
            if let Some((at, id)) = before {
                query = query.filter(
                    a::occurred_at
                        .lt(at)
                        .or(a::occurred_at.eq(at).and(a::audit_id.lt(id))),
                );
            }
            query = query.order((a::occurred_at.desc(), a::audit_id.desc()));
        }
        Direction::Newer(at, id) => {
            query = query
                .filter(
                    a::occurred_at
                        .gt(at)
                        .or(a::occurred_at.eq(at).and(a::audit_id.gt(id))),
                )
                .order((a::occurred_at.asc(), a::audit_id.asc()));
        }
    }
    let rows = query
        .limit(limit)
        .select((
            a::audit_id,
            a::occurred_at,
            a::kind,
            a::resource_kind,
            a::resource_id,
            a::actor_id,
            a::authenticated_credential_id,
            a::asserted_operator_localpart,
            a::authentication_method,
            a::detail,
        ))
        .load(&mut conn)
        .await?;
    Ok(rows)
}

impl TryFrom<AuditDbRow> for AuditEvent {
    type Error = String;
    fn try_from(row: AuditDbRow) -> Result<Self, Self::Error> {
        Ok(Self {
            audit_id: row.audit_id,
            occurred_at: row.occurred_at.format_rfc3339(false),
            kind: row.kind.as_pg().to_owned(),
            resource_kind: row
                .resource_kind
                .map(|resource_kind| resource_kind.as_pg().to_owned()),
            resource_id: row.resource_id,
            actor_id: row
                .actor_id
                .map(arkret_wire::DidCoreId::new)
                .transpose()
                .map_err(|error| error.to_string())?,
            authenticated_credential_id: row
                .authenticated_credential_id
                .map(flagon_contracts::AuthenticatedCredentialId::new)
                .transpose()?,
            asserted_operator_localpart: row.asserted_operator_localpart,
            authentication_method: row.authentication_method,
            detail: row.detail,
        })
    }
}
