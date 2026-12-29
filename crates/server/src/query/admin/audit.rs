//! Audit feed and audit-chain verification endpoints.

use arkret_canonical::Timestamp;
use diesel::prelude::*;
use flagon_contracts::{AuditEnvelope, AuditEvent};
use horme::RunQueryDsl;
use salvo::prelude::*;
use serde::Deserialize;
use serde_json::Value as JsonValue;

use super::parse_since;
use crate::audit::{AuditEventKind, DirectoryResourceKindDb};
use crate::error::ApiErrorCode;
use crate::middleware::admin_auth::AdminCredential;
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

#[derive(Debug, PartialEq)]
enum Direction {
    History(Option<Timestamp>, Option<i64>),
    Newer(Option<Timestamp>, i64),
}

fn cursor(raw: &str) -> Result<i64, String> {
    raw.parse::<i64>()
        .ok()
        .filter(|id| *id > 0)
        .ok_or_else(|| "expected a positive audit ID".to_owned())
}

fn position(raw: &str) -> Result<(i64, Option<Timestamp>), String> {
    match raw.split_once('@') {
        Some((id, lower)) => Ok((cursor(id)?, Some(parse_since(lower)?))),
        None => Ok((cursor(raw)?, None)),
    }
}

impl AuditQuery {
    fn direction(&self) -> Result<Direction, String> {
        match (
            self.before.as_deref(),
            self.after.as_deref(),
            self.since.as_deref(),
        ) {
            (None, None, None) => Ok(Direction::History(None, None)),
            (Some(before), None, None) => {
                let (id, lower) = position(before)?;
                Ok(Direction::History(lower, Some(id)))
            }
            (None, Some(after), None) => {
                let (id, since) = position(after)?;
                Ok(Direction::Newer(since, id))
            }
            (None, None, Some(since)) => Ok(Direction::Newer(Some(parse_since(since)?), 0)),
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

    if depot.get_typed::<AdminCredential>().is_err() {
        ApiErrorCode::Unauthenticated.render(res, "admin bearer token required");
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
            let position = |row: &AuditDbRow| match direction {
                Direction::Newer(Some(lower), _) | Direction::History(Some(lower), _) => {
                    format!("{}@{}", row.audit_id, lower.format_rfc3339(true))
                }
                _ => row.audit_id.to_string(),
            };
            let next_before = if has_more && matches!(direction, Direction::History(..)) {
                rows.last().map(position)
            } else {
                None
            };
            let next_after = match direction {
                Direction::History(_, None) => rows.first().map(position),
                Direction::History(_, Some(_)) => None,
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

    if depot.get_typed::<AdminCredential>().is_err() {
        ApiErrorCode::Unauthenticated.render(res, "admin bearer token required");
        return;
    }

    if !crate::query::rate_limit::admin_limit(&state, req, res, true).await {
        return;
    }
    let Some(_guard) = state.try_verify() else {
        state.metrics().increment("audit_busy");
        crate::query::shared::busy(res, 5, "audit verification already running");
        return;
    };
    match crate::audit::verify_chain(state.admin_db()).await {
        Ok(outcome) => {
            state.metrics().verification(Some(outcome.ok));
            res.render(Json(outcome));
        }
        Err(error) => {
            state.metrics().verification(None);
            tracing::warn!(%error, "audit verification incomplete");
            crate::query::shared::busy(res, 5, "audit verification incomplete");
        }
    }
}

async fn load_audit_rows(
    state: &AppState,
    direction: &Direction,
    limit: i64,
) -> anyhow::Result<Vec<AuditDbRow>> {
    use crate::schema::directory_audit::dsl as a;

    let mut conn = state.admin_db().queries();
    let mut query = a::directory_audit.into_boxed();
    match *direction {
        Direction::History(since, before) => {
            if let Some(lower) = since {
                query = query.filter(a::occurred_at.gt(lower));
            }
            if let Some(id) = before {
                query = query.filter(a::audit_id.lt(id));
            }
            query = query.order(a::audit_id.desc());
        }
        Direction::Newer(since, id) => {
            if let Some(lower) = since {
                query = query.filter(a::occurred_at.gt(lower));
            }
            query = query.filter(a::audit_id.gt(id)).order(a::audit_id.asc());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn after_retains_lower_bound_and_disallows_timestamp_id_pairs() {
        let after = |value: &str| {
            AuditQuery {
                after: Some(value.into()),
                ..Default::default()
            }
            .direction()
        };
        assert_eq!(after("41").unwrap(), Direction::Newer(None, 41));
        let lower = parse_since("2026-01-01T00:00:00Z").unwrap();
        assert_eq!(
            after("42@2026-01-01T00:00:00Z").unwrap(),
            Direction::Newer(Some(lower), 42)
        );
        for invalid in ["1:5", "-1", "0", "42@bad"] {
            assert!(after(invalid).is_err());
        }
    }
}
