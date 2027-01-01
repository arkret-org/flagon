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
    admin_db: Db,
    verify: tokio::sync::Mutex<()>,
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
        let admin_db = Db::admin(
            &config.database_url,
            &config.db_pool,
            config.admin_db_pool_max_size,
        )?;
        Ok(Self {
            inner: Arc::new(Inner {
                config,
                service_core_id,
                db,
                admin_db,
                verify: tokio::sync::Mutex::new(()),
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

    pub fn admin_db(&self) -> &Db {
        &self.inner.admin_db
    }

    pub(crate) fn try_verify(&self) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        self.inner.verify.try_lock().ok()
    }

    pub fn metrics(&self) -> &Metrics {
        &self.inner.metrics
    }
}

#[cfg(test)]
#[tokio::test]
async fn verification_is_single_flight_across_clones() -> anyhow::Result<()> {
    let mut env = crate::config::Settings::default();
    env.set("FLAGON_SERVICE_DID", "did:web:directory.test");
    env.set("FLAGON_SERVICE_METHOD_HISTORY_HEAD", "head");
    env.set("FLAGON_SERVICE_VERSION_ID", "version");
    env.set("DATABASE_URL", "postgres://localhost/unused");
    let config = AppConfig::from_settings(&env)?;
    let db = Db::connect(&config.database_url)?;
    let state = AppState::new(config, db)?;
    let held = state.try_verify().unwrap();
    let clone = state.clone();
    assert!(clone.try_verify().is_none());
    drop(held);
    assert!(clone.try_verify().is_some());
    Ok(())
}
