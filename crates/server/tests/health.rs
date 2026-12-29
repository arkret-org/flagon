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
        for bad in [
            "*",
            "https://app.example.com,",
            "https://x.test/a",
            "https://u@x.test",
            "ftp://test",
        ] {
            env.set("FLAGON_CORS_ALLOW_ORIGIN", bad);
            assert!(server::AppConfig::from_settings(&env).is_err());
        }
        env.set(
            "FLAGON_CORS_ALLOW_ORIGIN",
            "https://app.example.com, https://b.test:8080",
        );
    }
    let prod_config = server::AppConfig::from_settings(&env).expect("prod config builds");
    assert!(!prod_config.development_mode);
    assert!(prod_config.admin_token.is_none());
    let db = server::Db::connect(&prod_config.database_url).unwrap();
    let state = server::AppState::new(prod_config, db).unwrap();
    let service = server::service(state.clone());
    let admin = server::admin_service(state);
    for origin in [
        "https://app.example.com",
        "https://b.test:8080",
        "https://not-listed.test",
    ] {
        let expected = (origin != "https://not-listed.test").then_some(origin);
        let response = TestClient::get("https://directory.test/health")
            .add_header("Origin", origin, true)
            .send(&service)
            .await;
        assert_eq!(
            response
                .headers()
                .get("access-control-allow-origin")
                .map(|h| h.to_str().unwrap()),
            expected
        );
        for (host, path, method, header) in [
            (
                &service,
                "_arkret/find/directory/realms/search",
                "POST",
                "signature-input",
            ),
            (&admin, "_flagon/admin/audit", "GET", "authorization"),
        ] {
            let res = TestClient::options(format!("https://directory.test/{path}"))
                .add_header("Origin", origin, true)
                .add_header("Access-Control-Request-Method", method, true)
                .add_header("Access-Control-Request-Headers", header, true)
                .send(host)
                .await;
            assert!(
                res.status_code
                    .unwrap_or(salvo::http::StatusCode::OK)
                    .is_success()
            );
            let headers = res.headers();
            assert_eq!(
                headers
                    .get("access-control-allow-origin")
                    .map(|h| h.to_str().unwrap()),
                expected
            );
            assert!(!headers.contains_key("access-control-allow-credentials"));
            if expected.is_some() {
                let methods = headers["access-control-allow-methods"].to_str().unwrap();
                assert!(
                    methods.contains(method)
                        && !methods.contains("PUT")
                        && !methods.contains("DELETE")
                );
                assert_eq!(methods.contains("POST"), method == "POST");
                assert!(
                    headers["access-control-allow-headers"]
                        .to_str()
                        .unwrap()
                        .contains(header)
                );
            }
        }
    }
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
