//! Operator-facing admin query endpoints.

mod audit;

use arkret_canonical::Timestamp;
pub use audit::{audit_chain_verify, audit_feed};
use salvo::prelude::*;

use crate::error::ApiErrorCode;
use crate::middleware::verify_admin_credential;
use crate::state::AppState;

async fn require_admin(req: &Request, state: &AppState) -> Result<(), ApiErrorCode> {
    verify_admin_credential(req, state).await.map(|_| ())
}

fn parse_since(raw: &str) -> Result<Timestamp, String> {
    raw.parse::<arkret_canonical::Timestamp>()
        .map(|dt| dt)
        .map_err(|error| format!("since must be RFC3339: {error}"))
}
