//! Development bearer or request-bound HMAC with replica-shared nonce admission.

use arkret_canonical::Timestamp;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use diesel::prelude::*;
use hmac::{Hmac, KeyInit, Mac};
use horme::{OptionalExtension, RunQueryDsl};
use salvo::http::header;
use salvo::prelude::*;
use sha2::Sha256;

use crate::error::ApiErrorCode;
use crate::state::AppState;

/// Identity established by `verify_admin_credential`. The audit writer
/// uses these fields to populate `authentication_method` and
/// `authenticated_credential_id`.
#[derive(Debug, Clone)]
pub struct AdminCredential {
    pub method: AdminAuthMethod,
    pub key_id: Option<String>,
}

#[derive(Debug, Clone, Copy)]
pub enum AdminAuthMethod {
    StaticBearer,
    RotatingHmac,
}

impl AdminAuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StaticBearer => "static_bearer",
            Self::RotatingHmac => "rotating_hmac",
        }
    }
}

impl AdminCredential {
    pub fn authentication_method(&self) -> &'static str {
        self.method.as_str()
    }

    /// Human-readable actor identifier for the audit row. Defaults to
    /// the key id for HMAC credentials and to a static literal for the
    /// development-only bearer (the static bearer is not pinned to a
    /// single operator identity).
    pub fn authenticated_credential_id(&self) -> flagon_contracts::AuthenticatedCredentialId {
        let value = match (self.method, self.key_id.as_deref()) {
            (AdminAuthMethod::RotatingHmac, Some(key_id)) => format!("admin:{key_id}"),
            (AdminAuthMethod::RotatingHmac, None) => "admin:unknown".to_owned(),
            (AdminAuthMethod::StaticBearer, _) => "admin:static-bearer".to_owned(),
        };
        flagon_contracts::AuthenticatedCredentialId::new(value)
            .expect("static credential ids are valid")
    }
}

/// Verify the `Authorization` header on an admin endpoint. Returns the
/// resolved credential metadata on success, or an `ApiErrorCode` the
/// caller renders directly (so the existing handler shape is
/// preserved).
pub async fn verify_admin_credential(
    req: &Request,
    state: &AppState,
) -> Result<AdminCredential, ApiErrorCode> {
    let raw = extract_bearer(req).ok_or(ApiErrorCode::Unauthenticated)?;

    if let Some(rest) = raw.strip_prefix("hmac:") {
        return verify_rotating_hmac(req, state, rest).await;
    }

    if !static_admin_bearer_allowed(state.config().development_mode) {
        return Err(ApiErrorCode::Unauthenticated);
    }

    let expected = state
        .config()
        .admin_token
        .as_deref()
        .ok_or(ApiErrorCode::Unauthenticated)?;
    if constant_time_eq(raw.as_bytes(), expected.as_bytes()) {
        Ok(AdminCredential {
            method: AdminAuthMethod::StaticBearer,
            key_id: None,
        })
    } else {
        Err(ApiErrorCode::Unauthenticated)
    }
}

fn static_admin_bearer_allowed(development_mode: bool) -> bool {
    development_mode
}

fn extract_bearer(req: &Request) -> Option<&str> {
    let mut values = req.headers().get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok().and_then(|value| {
        arkret_server::authorization_credential(
            value.trim(),
            arkret_server::AuthorizationScheme::Bearer,
        )
    })
}

async fn verify_rotating_hmac(
    req: &Request,
    state: &AppState,
    raw: &str,
) -> Result<AdminCredential, ApiErrorCode> {
    let mut parts = raw.splitn(4, ':');
    let key_id = parts
        .next()
        .filter(|id| flagon_contracts::admin_key_id_valid(id))
        .ok_or(ApiErrorCode::Unauthenticated)?;
    let ts = parts
        .next()
        .and_then(|v| v.parse::<i64>().ok())
        .ok_or(ApiErrorCode::Unauthenticated)?;
    let nonce = parts
        .next()
        .filter(|n| {
            n.len() == 32
                && n.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or(ApiErrorCode::Unauthenticated)?;
    let target = req
        .uri()
        .path_and_query()
        .ok_or(ApiErrorCode::Unauthenticated)?
        .as_str();
    let mac_b64 = parts
        .next()
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 256)
        .ok_or(ApiErrorCode::Unauthenticated)?;

    let window = state.config().admin_token_rotation_window.as_secs().min(60);
    if Timestamp::now().as_second().abs_diff(ts) > window {
        return Err(ApiErrorCode::Unauthenticated);
    }
    let mac_bytes = STANDARD_NO_PAD
        .decode(mac_b64)
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(mac_b64))
        .map_err(|_| ApiErrorCode::Unauthenticated)?;

    let (secret, valid_until) = lookup_admin_secret(state, key_id).await?;
    let mut mac =
        Hmac::<Sha256>::new_from_slice(&secret).map_err(|_| ApiErrorCode::InternalError)?;
    mac.update(
        flagon_contracts::admin_signing_input(key_id, ts, nonce, req.method().as_str(), target)
            .as_bytes(),
    );
    mac.verify_slice(&mac_bytes)
        .map_err(|_| ApiErrorCode::Unauthenticated)?;

    // One claim per key across every endpoint and replica. The extra
    // second covers both inclusive endpoints of the clock skew window.
    let key = format!("admin-nonce:{key_id}:{nonce}");
    if crate::query::shared::admit(
        state.admin_db(),
        &key,
        1,
        121,
        crate::query::shared::BucketStage::First,
    )
    .await
    .map_err(|_| ApiErrorCode::InternalError)?
    .is_some()
        || Timestamp::now().as_second().abs_diff(ts) > window
        || valid_until.is_some_and(|end| end <= Timestamp::now())
    {
        return Err(ApiErrorCode::Unauthenticated);
    }
    Ok(AdminCredential {
        method: AdminAuthMethod::RotatingHmac,
        key_id: Some(key_id.to_owned()),
    })
}

async fn lookup_admin_secret(
    state: &AppState,
    key_id: &str,
) -> Result<(Vec<u8>, Option<Timestamp>), ApiErrorCode> {
    use crate::schema::admin_tokens::dsl as t;

    type AdminTokenRow = (Vec<u8>, Option<Timestamp>, Option<Timestamp>);

    let mut conn = state.admin_db().queries();
    let row: Option<AdminTokenRow> = t::admin_tokens
        .filter(t::key_id.eq(key_id))
        .select((t::secret, t::expires_at, t::revoked_at))
        .first(&mut conn)
        .await
        .optional()
        .map_err(|_| ApiErrorCode::InternalError)?;
    let (secret, expires_at, revoked_at) = row.ok_or(ApiErrorCode::Unauthenticated)?;
    let valid_until = expires_at.into_iter().chain(revoked_at).min();
    if secret.len() < flagon_contracts::MIN_ADMIN_KEY_BYTES
        || valid_until.is_some_and(|end| end <= Timestamp::now())
    {
        return Err(ApiErrorCode::Unauthenticated);
    }
    Ok((secret, valid_until))
}

/// Authenticate the read-only audit routes.
pub struct AdminAuthHoop;

#[async_trait]
impl Handler for AdminAuthHoop {
    async fn handle(
        &self,
        req: &mut Request,
        depot: &mut Depot,
        res: &mut Response,
        ctrl: &mut FlowCtrl,
    ) {
        res.headers_mut().insert(
            header::CACHE_CONTROL,
            header::HeaderValue::from_static("private, no-store"),
        );
        if req.method() == salvo::http::Method::OPTIONS {
            ctrl.call_next(req, depot, res).await;
            return;
        }

        let state = match depot.get_typed::<AppState>() {
            Ok(state) => state.clone(),
            Err(_) => {
                ApiErrorCode::InternalError.render(res, "AppState not injected");
                ctrl.skip_rest();
                return;
            }
        };

        if !crate::query::rate_limit::admin_limit(&state, req, res, false).await {
            ctrl.skip_rest();
            return;
        }
        match verify_admin_credential(req, &state).await {
            Ok(credential) => {
                depot.insert_typed(credential);
            }
            Err(ApiErrorCode::InternalError) => {
                state.metrics().increment("database");
                crate::query::shared::busy(res, 1, "admin authentication unavailable");
                ctrl.skip_rest();
            }
            Err(error) => {
                state.metrics().increment("admin_auth");
                error.render(res, "admin bearer token required");
                ctrl.skip_rest();
            }
        }
    }
}

/// Constant-time byte comparison so a development static bearer cannot
/// be probed byte-by-byte against the configured token.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_admin_bearer_is_development_only() {
        assert!(static_admin_bearer_allowed(true));
        assert!(!static_admin_bearer_allowed(false));
    }
}
