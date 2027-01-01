//! Real HTTP/SQL regression coverage for the public index and operator audit.

use std::time::Duration;

use anyhow::Result;
use arkret_models_identity::ResolutionCommitment;
use arkret_wire::{Did, DidCoreId};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use diesel_async::RunQueryDsl;
use hmac::{Hmac, KeyInit, Mac};
use salvo::http::StatusCode;
use salvo::prelude::*;
use salvo::test::{ResponseExt, TestClient};
use serde_json::{Value, json};
use server::audit::{self, ActorIdentity, AuditEventKind, DirectoryResourceKindDb};
use server::{AppConfig, AppState, Db};
use sha2::Sha256;
#[path = "support/reader.rs"]
mod reader;
use reader::Signed;

fn config(database_url: &str) -> AppConfig {
    AppConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        metrics_bind: "127.0.0.1:0".parse().unwrap(),
        admin_bind: "127.0.0.1:0".parse().unwrap(),
        public_base_url: "https://directory.test".into(),
        service_id: DidCoreId::new("ak:did_core:web:directory.test").unwrap(),
        service_did: Did::new("did:web:directory.test").unwrap(),
        service_resolution: ResolutionCommitment {
            did: Did::new("did:web:directory.test").unwrap(),
            method_history_head: "verified-method-history-head".into(),
            version_id: "verified-method-version".into(),
        },
        trust_domain: "ak:trust_domain:local.test".into(),
        reader_keys: server::config::ReaderKeys::parse(&reader::pins()).unwrap(),
        database_url: database_url.into(),
        cors_allow_origins: vec!["https://admin.test".into()],
        admin_token: Some("local-test-operator".into()),
        admin_token_rotation_window: Duration::from_secs(60),
        development_mode: true,
        query_max_queries_per_ip_per_min: 0,
        query_max_resolves_per_resource_per_min: 0,
        db_pool: server::config::DbPoolConfig::default(),
        admin_db_pool_max_size: 4,
        trusted_proxy: None,
        deployment_profiles: Vec::new(),
        pq_hybrid_tls_probe: None,
    }
}

fn realm(index: u8) -> String {
    let mut bytes = [index; 33];
    bytes[0] = 1;
    format!(
        "ak:realm:{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    )
}

async fn checked_json(mut response: Response, status: StatusCode) -> Result<Value> {
    assert_eq!(response.status_code.unwrap_or(StatusCode::OK), status);
    Ok(response.take_json().await?)
}

async fn sql(db: &Db, statement: &str) -> Result<()> {
    diesel::sql_query(statement)
        .execute(&mut *db.get().await?)
        .await?;
    Ok(())
}

/// Fixture owner only. Scope the bypass to an exclusive transaction in our disposable schema.
async fn reset_audit_fixture(db: &Db, statement: &str) -> Result<()> {
    use diesel_async::AsyncConnection;
    let mut conn = db.get().await?;
    conn.transaction::<_,anyhow::Error,_>(async move |conn| {
        for query in ["DO $$ BEGIN IF current_schema() NOT LIKE 'flagon_http_%' THEN RAISE EXCEPTION 'unexpected fixture schema'; END IF; END $$",
        "ALTER TABLE directory_audit DISABLE TRIGGER directory_audit_append_only",statement,
        "ALTER TABLE directory_audit ENABLE TRIGGER directory_audit_append_only"] {
            diesel::sql_query(query).execute(conn).await?;
        }
        Ok(())
    }).await
}

async fn search(service: &Service, body: Value) -> Response {
    Signed::new("search", body).request().send(service).await
}

async fn resolve(service: &Service, realm_id: &str) -> Response {
    Signed::new("resolve", json!({"realm_id": realm_id}))
        .request()
        .send(service)
        .await
}

#[path = "business/directory.rs"]
mod directory;

#[path = "business/audit_chain.rs"]
mod audit_chain;

#[path = "business/operations.rs"]
mod operations;

async fn isolated(run: impl AsyncFnOnce(&Db, &AppState, &str, &str) -> Result<()>) -> Result<()> {
    let base = std::env::var("FLAGON_TEST_DATABASE_URL")?;
    let admin = Db::connect(&base)?;
    let schema = format!("flagon_http_{}_{}", std::process::id(), {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    });
    sql(&admin, &format!("CREATE SCHEMA {schema}")).await?;
    let mut url = url::Url::parse(&base)?;
    url.query_pairs_mut()
        .append_pair("options", &format!("-csearch_path={schema}"));
    let url = url.to_string();
    let db = Db::connect(&url)?;
    let result = async {
        db.run_migrations(&url).await?;
        let state = AppState::new(config(&url), db.clone())?;
        run(&db, &state, &url, &schema).await
    }
    .await;
    drop(db);
    sql(&admin, &format!("DROP SCHEMA {schema} CASCADE")).await?;
    result
}

#[path = "business/maintenance.rs"]
mod maintenance;
