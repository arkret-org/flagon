//! Operator-facing admin query endpoints.

mod audit;

use arkret_canonical::Timestamp;
pub use audit::{audit_chain_verify, audit_feed};

fn parse_since(raw: &str) -> Result<Timestamp, String> {
    raw.parse::<arkret_canonical::Timestamp>()
        .map(|dt| dt)
        .map_err(|error| format!("since must be RFC3339: {error}"))
}
