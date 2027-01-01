//! Query-face rate limiting.
//!
//! Runs in front of the public Realm reads and caps per-IP queries and
//! per-Realm or search-needle probes.
//!
//! Both limits are configured via `FLAGON_QUERY_MAX_QUERIES_PER_IP_PER_MIN`
//! and `FLAGON_QUERY_MAX_RESOLVES_PER_RESOURCE_PER_MIN`. A value of `0`
//! disables that particular check, which is useful for the in-process
//! conformance harness.
//!
//! P5 — IP resolution honours `FLAGON_TRUSTED_PROXY`: when the direct
//! `remote_addr()` is in the trusted-proxy allowlist we use the first untrusted upstream
//! `X-Forwarded-For` value; otherwise we ignore the header so a
//! spoofed value cannot poison the per-IP bucket.
use std::net::IpAddr;
use std::time::Duration;

use salvo::http::header;
use salvo::prelude::*;

use super::shared::BucketStage;
use crate::error::ApiErrorCode;
use crate::state::AppState;

/// Enforce the per-IP query rate limit. Returns `true` when the
/// request is allowed to continue. On limit-exceeded, renders a
/// `rate_limited` response and returns `false`.
pub async fn enforce_query_rate_limit(req: &Request, res: &mut Response, state: &AppState) -> bool {
    let max = state.config().query_max_queries_per_ip_per_min;
    if max == 0 {
        return true;
    }
    let ip = resolve_client_ip(req, state);
    let key = format!("query-ip:{ip}");
    check(
        state,
        state.db(),
        res,
        key,
        max,
        "query_ip",
        BucketStage::First,
    )
    .await
}

/// Per-Realm resolve rate limit so one identifier cannot be probed at
/// unlimited speed even across many distinct IPs.
pub async fn enforce_resolve_rate_limit(
    res: &mut Response,
    state: &AppState,
    resource_id: &str,
) -> bool {
    let max = state.config().query_max_resolves_per_resource_per_min;
    if max == 0 || resource_id.trim().is_empty() {
        return true;
    }
    let key = format!("query-resolve:{}", resource_id.trim());
    check(
        state,
        state.db(),
        res,
        key,
        max,
        "resolve_resource",
        BucketStage::Subsequent,
    )
    .await
}

/// Per-search-needle rate limit. Caps how fast a single query string can be
/// probed across the public Realm index even when requests span IPs. Reuses the
/// per-resource-resolve cap.
pub async fn enforce_search_needle_rate_limit(
    res: &mut Response,
    state: &AppState,
    needle: &str,
) -> bool {
    let max = state.config().query_max_resolves_per_resource_per_min;
    if max == 0 {
        return true;
    }
    let key = format!(
        "query-search-needle:{}",
        arkret_canonical::canonical::sha256_hex_from_slices(&[needle.as_bytes()])
    );
    check(
        state,
        state.db(),
        res,
        key,
        max,
        "search_needle",
        BucketStage::Subsequent,
    )
    .await
}

#[derive(Clone)]
pub(crate) struct ObservedSource(pub String);

/// Walk backwards from the authenticated network peer. Only a trusted
/// proxy can vouch for the address immediately to its left.
pub(crate) fn resolve_client_ip(req: &Request, state: &AppState) -> String {
    if let Some(source) = req.extensions().get::<ObservedSource>() {
        return source.0.clone();
    }
    forwarded_source(req, state.config().trusted_proxy.as_deref().unwrap_or(&[]))
}

fn forwarded_source(req: &Request, trusted: &[IpAddr]) -> String {
    let Some(mut peer) = req.remote_addr().ip().map(|ip| ip.to_canonical()) else {
        return "unknown".to_owned();
    };
    if trusted.contains(&peer) {
        let chain: Vec<_> = req.headers().get_all("x-forwarded-for").iter().collect();
        for header in chain.into_iter().rev() {
            let Ok(value) = header.to_str() else {
                return "unknown".to_owned();
            };
            for part in value.rsplit(',') {
                let Ok(ip) = part.trim().parse::<IpAddr>() else {
                    return "unknown".to_owned();
                };
                peer = ip.to_canonical();
                if !trusted.contains(&peer) {
                    return peer.to_string();
                }
            }
        }
        return "unknown".to_owned();
    }
    peer.to_string()
}

#[cfg(test)]
#[test]
fn source_stops_at_first_untrusted_peer_and_does_not_skip_invalid_hops() {
    let mut req = Request::new();
    *req.remote_addr_mut() = "10.0.0.1:9000"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    let trusted = ["10.0.0.1".parse().unwrap()];
    req.headers_mut()
        .insert("x-forwarded-for", "203.0.113.7, 192.0.2.2".parse().unwrap());
    assert_eq!(forwarded_source(&req, &[]), "10.0.0.1");
    assert_eq!(forwarded_source(&req, &trusted), "192.0.2.2");
    req.headers_mut()
        .insert("x-forwarded-for", "203.0.113.7, invalid".parse().unwrap());
    assert_eq!(forwarded_source(&req, &trusted), "unknown");
}

pub(crate) async fn admin_limit(
    state: &AppState,
    req: &Request,
    res: &mut Response,
    verify: bool,
) -> bool {
    let (name, max) = if verify {
        ("admin_verify", 6)
    } else {
        ("admin_ip", 60)
    };
    let key = format!("{name}:{}", resolve_client_ip(req, state));
    check(
        state,
        state.admin_db(),
        res,
        key,
        max,
        name,
        BucketStage::First,
    )
    .await
}

async fn check(
    state: &AppState,
    db: &crate::Db,
    res: &mut Response,
    key: String,
    max: u32,
    reason: &'static str,
    stage: BucketStage,
) -> bool {
    match super::shared::admit(db, &key, max, 60, stage).await {
        Ok(None) => true,
        Ok(Some(retry_after)) => {
            state.metrics().increment(reason);
            reject_rate_limited(res, retry_after, "query rate limited");
            false
        }
        Err(error) => {
            super::shared::unavailable(state.metrics(), res, error);
            false
        }
    }
}

/// A separate one-hit namespace in the replica-shared atomic bucket store.
/// Include both endpoints of the integer-second acceptance window.
pub(crate) async fn claim_transport_nonce(
    state: &AppState,
    res: &mut Response,
    digest: &str,
) -> Option<bool> {
    let seconds = 2 * arkret_signatures::http_signature::HTTP_SIGNATURE_CREATED_SKEW_SECONDS + 1;
    let key = format!("directory-transport:{digest}");
    let stage = if state.config().query_max_queries_per_ip_per_min == 0 {
        BucketStage::First
    } else {
        BucketStage::Subsequent
    };
    match super::shared::admit(state.db(), &key, 1, seconds, stage).await {
        Ok(wait) => Some(wait.is_none()),
        Err(error) => {
            super::shared::unavailable(state.metrics(), res, error);
            None
        }
    }
}

/// Render a `429`-style rate-limited rejection with a `Retry-After` header.
/// Used by both public Realm reads.
pub(crate) fn reject_rate_limited(res: &mut Response, retry_after: Duration, message: &str) {
    let retry_after_seconds = retry_after.as_secs().max(1);
    if let Ok(value) = retry_after_seconds.to_string().parse() {
        res.headers_mut().insert(header::RETRY_AFTER, value);
    }
    ApiErrorCode::RateLimited.render(res, message);
}
