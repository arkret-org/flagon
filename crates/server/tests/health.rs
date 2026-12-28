#[test]
fn config_rejects_missing_resolution_commitment_even_in_development() {
    let mut env = server::config::Settings::default();

    {
        env.set("FLAGON_BIND", "127.0.0.1:0");
        env.set("FLAGON_SERVICE_DID", "did:web:directory.test");
        env.set("DATABASE_URL", "postgres://localhost/__not_used__");
        env.set("FLAGON_DEVELOPMENT_MODE", "true");
    }
    let missing_head =
        server::AppConfig::from_settings(&env).expect_err("history head must be required");
    assert!(
        missing_head
            .to_string()
            .contains("FLAGON_SERVICE_METHOD_HISTORY_HEAD is required")
    );

    {
        env.set(
            "FLAGON_SERVICE_METHOD_HISTORY_HEAD",
            "did-web-document-etag-fixture",
        );
    }
    let missing_version =
        server::AppConfig::from_settings(&env).expect_err("method version must be required");
    assert!(
        missing_version
            .to_string()
            .contains("FLAGON_SERVICE_VERSION_ID is required")
    );

    {
        env.set(
            "FLAGON_SERVICE_VERSION_ID",
            "did-web-document-version-fixture",
        );
    }
    server::AppConfig::from_settings(&env).expect("complete commitment must be accepted");
}

#[test]
fn config_builds_with_minimal_state() {
    let mut env = server::config::Settings::default();

    // Set the smallest viable env footprint and exercise the router builder.
    // We don't connect to Postgres here; that needs a separate integration
    // test harness.
    {
        env.set("FLAGON_BIND", "127.0.0.1:0");
        env.set("FLAGON_SERVICE_DID", "did:web:directory.test");
        env.set(
            "FLAGON_SERVICE_METHOD_HISTORY_HEAD",
            "did-web-document-etag-fixture",
        );
        env.set(
            "FLAGON_SERVICE_VERSION_ID",
            "did-web-document-version-fixture",
        );
        env.set("DATABASE_URL", "postgres://localhost/__not_used__");
        env.set("FLAGON_DEVELOPMENT_MODE", "true");
    }

    let config = server::AppConfig::from_settings(&env).expect("config builds");
    assert_eq!(config.service_id.as_str(), "ak:did_core:web:directory.test");
    assert_eq!(config.service_did.as_str(), "did:web:directory.test");
    assert_eq!(
        config.service_resolution.method_history_head,
        "did-web-document-etag-fixture"
    );
}

#[tokio::test]
async fn cors_configuration_does_not_claim_a_csp_header() {
    use salvo::test::{ResponseExt, TestClient};

    let mut env = server::config::Settings::default();

    {
        env.set("FLAGON_BIND", "127.0.0.1:0");
        env.set("FLAGON_SERVICE_DID", "did:web:directory.test");
        env.set(
            "FLAGON_SERVICE_METHOD_HISTORY_HEAD",
            "did-web-document-etag-fixture",
        );
        env.set(
            "FLAGON_SERVICE_VERSION_ID",
            "did-web-document-version-fixture",
        );
        env.set("DATABASE_URL", "postgres://localhost/__not_used__");
        env.set("FLAGON_DEVELOPMENT_MODE", "true");
    }
    let config = server::AppConfig::from_settings(&env).expect("config builds");
    assert!(config.development_mode);
    assert!(config.admin_token.is_none());

    // Check production hardening signals.
    {
        env.set("FLAGON_DEVELOPMENT_MODE", "false");
        // Static admin bearer is development-only; production ignores it.
        env.set("FLAGON_ADMIN_TOKEN", "prod-admin-token-32bytes-or-more");
        env.set("FLAGON_CORS_ALLOW_ORIGIN", "https://app.example.com");
    }
    let prod_config = server::AppConfig::from_settings(&env).expect("prod config builds");
    assert!(!prod_config.development_mode);
    assert!(prod_config.admin_token.is_none());
    let db = server::Db::connect(&prod_config.database_url).unwrap();
    let service = server::service(server::AppState::new(prod_config, db).unwrap());
    let mut response = TestClient::get("https://directory.test/health")
        .add_header("Origin", "https://app.example.com", true)
        .send(&service)
        .await;
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        "https://app.example.com"
    );
    assert!(!response.headers().contains_key("content-security-policy"));
    let body: serde_json::Value = response.take_json().await.unwrap();
    let status = &body["hardening"];
    assert_eq!(status["csp_header_configured"], false);
    assert_eq!(status["provider_credential_rotation"], "none");
    assert!(
        status["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| warning == "csp_header_configured")
    );
}
