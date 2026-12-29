use super::*;

fn signed_token(key: &str, secret: &[u8], timestamp: i64) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let nonce = format!(
        "{:032x}",
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    );
    mac.update(format!("{key}:{timestamp}:{nonce}:GET:/_flagon/admin/audit").as_bytes());
    format!(
        "hmac:{key}:{timestamp}:{nonce}:{}",
        STANDARD_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

async fn admin_credentials(db: &Db, state: &AppState) -> Result<()> {
    assert!(
        sql(
            db,
            "INSERT INTO admin_tokens(key_id,secret) VALUES('short',decode('01020304','hex'))"
        )
        .await
        .is_err()
    );
    sql(
        db,
        "INSERT INTO admin_tokens(key_id,secret) VALUES('key-a',decode(repeat('05',32),'hex'))",
    )
    .await?;
    let mut production = state.config().clone();
    production.development_mode = false;
    let production = AppState::new(production, db.clone())?;
    let service = server::admin_service(production.clone());
    let token = signed_token(
        "key-a",
        &[5; 32],
        arkret_canonical::Timestamp::now().as_second(),
    );
    let credential = server::middleware::verify_admin_credential(
        &TestClient::get("https://local/_flagon/admin/audit")
            .bearer_auth(&token)
            .build(),
        &production,
    )
    .await
    .unwrap();
    assert_eq!(credential.authentication_method(), "rotating_hmac");
    assert_eq!(
        credential.authenticated_credential_id().as_str(),
        "admin:key-a"
    );
    let fresh = || {
        signed_token(
            "key-a",
            &[5; 32],
            arkret_canonical::Timestamp::now().as_second(),
        )
    };
    let token = fresh();
    for suffix in ["?limit=4", "/verify"] {
        checked_json(
            TestClient::get(format!(
                "https://directory.test/_flagon/admin/audit{suffix}"
            ))
            .bearer_auth(&token)
            .send(&service)
            .await,
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }
    checked_json(
        TestClient::get("https://directory.test/_flagon/admin/audit")
            .bearer_auth(&token)
            .send(&service)
            .await,
        StatusCode::OK,
    )
    .await?;
    let replica = server::admin_service(AppState::new(production.config().clone(), db.clone())?);
    checked_json(
        TestClient::get("https://directory.test/_flagon/admin/audit")
            .bearer_auth(&token)
            .send(&replica)
            .await,
        StatusCode::UNAUTHORIZED,
    )
    .await?;
    for bad in [
        signed_token(
            "key-a",
            &[5; 32],
            arkret_canonical::Timestamp::now().as_second() - 61,
        ),
        "local-test-operator".to_owned(),
        "hmac:".into(),
        "hmac:key-a:bad:AA".into(),
        "hmac:key-a:0:AA".into(),
        format!(
            "hmac:key-a:{}:***",
            arkret_canonical::Timestamp::now().as_second()
        ),
        signed_token(
            "missing",
            &[5; 32],
            arkret_canonical::Timestamp::now().as_second(),
        ),
        signed_token(
            "key-a",
            &[9],
            arkret_canonical::Timestamp::now().as_second(),
        ),
    ] {
        checked_json(
            TestClient::get("https://directory.test/_flagon/admin/audit")
                .bearer_auth(bad)
                .send(&service)
                .await,
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }
    for column in ["revoked_at", "expires_at"] {
        sql(
            db,
            &format!(
                "UPDATE admin_tokens SET {column}=now()-interval '1 minute' WHERE key_id='key-a'"
            ),
        )
        .await?;
        checked_json(
            TestClient::get("https://directory.test/_flagon/admin/audit")
                .bearer_auth(fresh())
                .send(&service)
                .await,
            StatusCode::UNAUTHORIZED,
        )
        .await?;
        sql(
            db,
            &format!("UPDATE admin_tokens SET {column}=NULL WHERE key_id='key-a'"),
        )
        .await?;
    }
    sql(db, "ALTER TABLE admin_tokens RENAME TO unavailable_tokens").await?;
    let outage = TestClient::get("https://directory.test/_flagon/admin/audit")
        .bearer_auth(fresh())
        .send(&service)
        .await;
    assert_eq!(outage.headers()["retry-after"], "1");
    checked_json(outage, StatusCode::SERVICE_UNAVAILABLE).await?;
    assert!(
        production
            .metrics()
            .render_prometheus()
            .contains("flagon_rejections_total{reason=\"database\"} 1")
    );
    let mut duplicate = TestClient::get("https://local/")
        .bearer_auth("local-test-operator")
        .build();
    duplicate
        .headers_mut()
        .append("authorization", "Bearer conflicting".parse()?);
    assert!(
        server::middleware::verify_admin_credential(&duplicate, state)
            .await
            .is_err()
    );
    let static_credential = server::middleware::verify_admin_credential(
        &TestClient::get("https://local/")
            .bearer_auth("local-test-operator")
            .build(),
        state,
    )
    .await
    .unwrap();
    assert_eq!(static_credential.authentication_method(), "static_bearer");
    assert_eq!(
        static_credential.authenticated_credential_id().as_str(),
        "admin:static-bearer"
    );
    Ok(())
}

async fn surfaces(state: &AppState) -> Result<()> {
    let missing = Service::new(
        Router::new()
            .push(Router::with_path("search").post(server::query::realm::search_realms))
            .push(Router::with_path("resolve").post(server::query::realm::resolve_realm))
            .push(Router::with_path("describe").get(server::query::describe::describe))
            .push(Router::with_path("audit").get(server::query::admin::audit_feed))
            .push(Router::with_path("verify").get(server::query::admin::audit_chain_verify)),
    );
    for path in ["describe", "audit", "verify"] {
        checked_json(
            TestClient::get(format!("https://local/{path}"))
                .send(&missing)
                .await,
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await?;
    }
    for path in ["search", "resolve"] {
        checked_json(
            TestClient::post(format!("https://local/{path}"))
                .send(&missing)
                .await,
            StatusCode::INTERNAL_SERVER_ERROR,
        )
        .await?;
    }
    let unguarded = Service::new(
        Router::new()
            .hoop(salvo::affix_state::inject(state.clone()))
            .push(Router::with_path("audit").get(server::query::admin::audit_feed))
            .push(Router::with_path("verify").get(server::query::admin::audit_chain_verify)),
    );
    for path in ["audit", "verify"] {
        checked_json(
            TestClient::get(format!("https://local/{path}"))
                .bearer_auth("local-test-operator")
                .send(&unguarded)
                .await,
            StatusCode::UNAUTHORIZED,
        )
        .await?;
    }
    let service = server::service(state.clone());
    for path in ["health", "healthz", "readyz"] {
        assert_eq!(
            checked_json(
                TestClient::get(format!("https://directory.test/{path}"))
                    .send(&service)
                    .await,
                StatusCode::OK
            )
            .await?["ok"],
            true
        );
    }
    for path in ["_arkret/describe", "_arkret/find/directory/describe"] {
        let value = checked_json(
            TestClient::get(format!("https://directory.test/{path}"))
                .send(&service)
                .await,
            StatusCode::OK,
        )
        .await?;
        assert_eq!(value["service_kind"], "directory_service");
    }
    for extension in ["json", "yaml"] {
        let response = TestClient::get(format!(
            "https://directory.test/.well-known/arkret/openapi.{extension}"
        ))
        .send(&service)
        .await;
        #[cfg(not(feature = "openapi"))]
        {
            let body = checked_json(response, StatusCode::NOT_FOUND).await?;
            assert_eq!(body["type"], "https://arkret.org/problems/not_found");
            let problem: arkret_wire::Problem = serde_json::from_value(body)?;
            assert_eq!(problem.diagnostic_code(), "unrecognized_endpoint");
        }
        #[cfg(feature = "openapi")]
        {
            let mut response = response;
            assert!(response.status_code.unwrap_or(StatusCode::OK).is_success());
            let body: Value = if extension == "json" {
                response.take_json().await?
            } else {
                serde_norway::from_str(&response.take_string().await?)?
            };
            assert!(body["paths"]["/_arkret/find/directory/realms/search"]["post"].is_object());
        }
    }
    checked_json(
        TestClient::get("https://directory.test/unknown")
            .send(&service)
            .await,
        StatusCode::NOT_FOUND,
    )
    .await?;
    let preflight = TestClient::options("https://directory.test/unknown")
        .add_header("Origin", "https://admin.test", true)
        .add_header("Access-Control-Request-Method", "POST", true)
        .send(&service)
        .await;
    assert!(preflight.status_code.unwrap_or(StatusCode::OK).is_success());
    let metrics = server::metrics_service(state.clone());
    let mut response = TestClient::get("https://local/metrics")
        .send(&metrics)
        .await;
    assert!(
        response
            .take_string()
            .await?
            .contains("flagon_db_pool_connections")
    );
    assert_eq!(
        TestClient::get("https://local/unknown")
            .send(&metrics)
            .await
            .status_code,
        Some(StatusCode::NOT_FOUND)
    );
    Ok(())
}

async fn query_limits(db: &Db, state: &AppState) -> Result<()> {
    let mut trusted_config = state.config().clone();
    trusted_config.query_max_queries_per_ip_per_min = 1;
    trusted_config.trusted_proxy = Some(vec!["127.0.0.1".parse()?]);
    let trusted = AppState::new(trusted_config.clone(), db.clone())?;
    for forwarded in ["198.51.100.1, 10.0.0.1", "198.51.100.2"] {
        let mut request = TestClient::get("https://local/")
            .add_header("X-Forwarded-For", forwarded, true)
            .build();
        *request.remote_addr_mut() = "127.0.0.1:8000".parse::<std::net::SocketAddr>()?.into();
        assert!(
            server::query::rate_limit::enforce_query_rate_limit(
                &request,
                &mut Response::new(),
                &trusted
            )
            .await
        );
        assert!(
            !server::query::rate_limit::enforce_query_rate_limit(
                &request,
                &mut Response::new(),
                &trusted
            )
            .await
        );
    }
    let mut forwarded = TestClient::get("https://local/")
        .add_header("X-Forwarded-For", "198.51.100.3, 10.0.0.1", true)
        .build();
    *forwarded.remote_addr_mut() = "127.0.0.1:8000".parse::<std::net::SocketAddr>()?.into();
    assert!(
        !server::query::rate_limit::enforce_query_rate_limit(
            &forwarded,
            &mut Response::new(),
            &trusted
        )
        .await
    );
    let untrusted = AppState::new(trusted_config, db.clone())?;
    for (index, forwarded) in ["198.51.100.3", "198.51.100.4"].into_iter().enumerate() {
        let mut request = TestClient::get("https://local/")
            .add_header("X-Forwarded-For", forwarded, true)
            .build();
        *request.remote_addr_mut() = format!("192.0.2.1:{}", 8000 + index)
            .parse::<std::net::SocketAddr>()?
            .into();
        assert_eq!(
            server::query::rate_limit::enforce_query_rate_limit(
                &request,
                &mut Response::new(),
                &untrusted
            )
            .await,
            index == 0
        );
    }
    let mut cfg = state.config().clone();
    cfg.query_max_queries_per_ip_per_min = 1;
    let limited = AppState::new(cfg.clone(), db.clone())?;
    let service = server::service(limited);
    checked_json(
        search(&service, json!({"query":"public"})).await,
        StatusCode::OK,
    )
    .await?;
    let response = search(&service, json!({"query":"public"})).await;
    assert!(response.headers().contains_key("retry-after"));
    checked_json(response, StatusCode::TOO_MANY_REQUESTS).await?;
    cfg.query_max_queries_per_ip_per_min = 0;
    cfg.query_max_resolves_per_resource_per_min = 1;
    let limited = AppState::new(cfg, db.clone())?;
    let service = server::service(limited);
    checked_json(resolve(&service, &realm(2)).await, StatusCode::OK).await?;
    checked_json(
        resolve(&service, &realm(2)).await,
        StatusCode::TOO_MANY_REQUESTS,
    )
    .await?;
    checked_json(
        search(&service, json!({"query":"Alpha"})).await,
        StatusCode::OK,
    )
    .await?;
    checked_json(
        search(&service, json!({"query":"  aLPHA  "})).await,
        StatusCode::TOO_MANY_REQUESTS,
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn admin_credentials_in_isolation() -> Result<()> {
    isolated(async |db, state, _url, _schema| admin_credentials(db, state).await).await
}

#[tokio::test]
async fn surfaces_in_isolation() -> Result<()> {
    isolated(async |_db, state, _url, _schema| surfaces(state).await).await
}

#[tokio::test]
async fn query_limits_in_isolation() -> Result<()> {
    isolated(async |db, state, _url, _schema| {
        super::directory::seed_realms(db).await?;
        query_limits(db, state).await
    })
    .await
}

#[tokio::test]
async fn admin_limits_and_listener_separation() -> Result<()> {
    isolated(async |_, state, _, _| {
        let api = server::admin_service(state.clone());
        let verify = || {
            TestClient::get("https://local/_flagon/admin/audit/verify")
                .bearer_auth("local-test-operator")
        };
        checked_json(
            verify().send(&server::service(state.clone())).await,
            StatusCode::NOT_FOUND,
        )
        .await?;
        for _ in 0..6 {
            let response = verify().send(&api).await;
            assert_eq!(response.headers()["cache-control"], "private, no-store");
            checked_json(response, StatusCode::OK).await?;
        }
        let denied = verify().send(&api).await;
        assert!(denied.headers().contains_key("retry-after"));
        checked_json(denied, StatusCode::TOO_MANY_REQUESTS).await?;
        assert_eq!(state.admin_db().pool_stats().max_size, 4);
        for _ in 7..60 {
            let response = TestClient::get("https://local/_flagon/admin/audit")
                .send(&api)
                .await;
            assert_eq!(response.headers()["cache-control"], "private, no-store");
            checked_json(response, StatusCode::UNAUTHORIZED).await?;
        }
        checked_json(
            TestClient::get("https://local/_flagon/admin/audit")
                .send(&api)
                .await,
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await?;
        let text = state.metrics().render_prometheus();
        assert!(text.contains("flagon_audit_last_verification 1"));
        assert!(text.contains("admin_auth"));
        Ok(())
    })
    .await
}
