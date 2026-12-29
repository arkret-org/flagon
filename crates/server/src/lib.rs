//! flagon — Arkret v1 Directory Service reference implementation.
//!
//! Crate-level entry: re-export the public surface so `main.rs` and tests
//! can compose the service in one line.

#![recursion_limit = "256"]

pub mod audit;
pub mod config;
pub mod db;
mod db_enum;
pub mod error;
/// Deployment-local process API; never mounted as an HTTP or Arkret operation.
pub mod index_maintenance;
pub mod middleware;
pub mod observability;
pub mod query;
#[cfg(test)]
#[path = "../tests/support/reader.rs"]
mod reader;
pub mod routing;
pub mod schema;
pub mod state;
mod util;

pub use config::AppConfig;
pub use db::Db;
pub use error::ApiErrorCode;
pub use routing::{admin_service, metrics_service, router, service};
pub use state::AppState;
