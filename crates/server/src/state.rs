//! Process-wide shared state injected via salvo affix-state.

use std::sync::Arc;

use arkret_wire::DidCoreId;

use crate::config::AppConfig;
use crate::db::Db;
use crate::observability::Metrics;

#[derive(Clone)]
pub struct AppState {
    inner: Arc<Inner>,
}

struct Inner {
    config: AppConfig,
    service_core_id: DidCoreId,
    db: Db,
    metrics: Metrics,
}

impl AppState {
    /// Build the process state.
    ///
    /// The read-only service has no outbound DID resolution or write
    /// admission at startup.
    pub fn new(config: AppConfig, db: Db) -> anyhow::Result<Self> {
        let service_core_id = config.service_id.clone();
        let metrics = Metrics::default();
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                service_core_id,
                db,
                metrics,
            }),
        })
    }

    pub fn config(&self) -> &AppConfig {
        &self.inner.config
    }

    pub fn service_core_id(&self) -> &DidCoreId {
        &self.inner.service_core_id
    }

    pub fn db(&self) -> &Db {
        &self.inner.db
    }

    pub fn metrics(&self) -> &Metrics {
        &self.inner.metrics
    }
}
