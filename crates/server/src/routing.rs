//! Salvo router declaration. All `/_arkret/find/directory/*` endpoints (spec §9)
//! plus `/health` and optional OpenAPI metadata.

use horme::RunQueryDsl;
use salvo::affix_state;
use salvo::cors::{Cors, CorsHandler};
use salvo::http::{Method, header};
use salvo::prelude::*;
use serde_json::json;

use crate::error::{ApiErrorCode, render_problem};
use crate::query;
use crate::state::AppState;

mod admission;
#[cfg(feature = "openapi")]
mod openapi;

#[handler]
async fn sanitize_forwarding(req: &mut Request, depot: &mut Depot) {
    if let Ok(state) = depot.get_typed::<AppState>() {
        let source = crate::query::rate_limit::resolve_client_ip(req, state);
        req.extensions_mut()
            .insert(crate::query::rate_limit::ObservedSource(source));
    }
    let names: Vec<_> = req
        .headers()
        .keys()
        .filter(|name| {
            matches!(name.as_str(), "forwarded" | "x-real-ip")
                || name.as_str().starts_with("x-forwarded-")
        })
        .cloned()
        .collect();
    for name in names {
        req.headers_mut().remove(name);
    }
}

#[handler]
async fn count_response(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    ctrl.call_next(req, depot, res).await;
    if let Ok(state) = depot.get_typed::<AppState>() {
        state
            .metrics()
            .response(res.status_code.unwrap_or(StatusCode::OK).as_u16());
    }
}

fn root_router(state: AppState, admin: bool) -> Router {
    let origins = &state.config().cors_allow_origins;
    let cors = (!origins.is_empty()).then(|| cors_handler(origins, admin));
    let mut root = Router::new()
        .hoop(affix_state::inject(state))
        .hoop(count_response)
        .hoop(sanitize_forwarding);
    if let Some(handler) = cors {
        root = root.hoop(handler);
    }
    root
}

pub fn router(state: AppState) -> Router {
    mount_routes(root_router(state, false))
}

pub fn admin_service(state: AppState) -> Service {
    let root = root_router(state, true).push(admin_router()).push(
        Router::with_path("{**rest}")
            .options(cors_preflight)
            .get(api_not_found),
    );
    Service::new(root).catcher(salvo::catcher::Catcher::new(
        salvo::catcher::ProblemGoal::new(),
    ))
}

fn mount_routes(root: Router) -> Router {
    let root = root
        .push(Router::with_path("health").get(health))
        .push(Router::with_path("healthz").get(healthz))
        .push(Router::with_path("readyz").get(readyz))
        .push(
            Router::with_path("_arkret/describe")
                .hoop(operation_binding_middleware)
                .get(query::describe::describe_role),
        )
        .push(directory_router());
    #[cfg(feature = "openapi")]
    let root = openapi::mount(root);

    root.push(
        Router::with_path("{**rest}")
            .options(cors_preflight)
            .get(api_not_found),
    )
}

pub fn service(state: AppState) -> Service {
    Service::new(router(state)).catcher(salvo::catcher::Catcher::new(
        salvo::catcher::ProblemGoal::new(),
    ))
}

pub fn metrics_router(state: AppState) -> Router {
    Router::new()
        .hoop(affix_state::inject(state))
        .push(Router::with_path("metrics").get(metrics))
        .push(Router::with_path("{**rest}").get(metrics_not_found))
}

pub fn metrics_service(state: AppState) -> Service {
    Service::new(metrics_router(state))
}

fn admin_router() -> Router {
    Router::with_path("_flagon/admin")
        .hoop(crate::middleware::AdminAuthHoop)
        .push(Router::with_path("audit").get(query::admin::audit_feed))
        .push(Router::with_path("audit/verify").get(query::admin::audit_chain_verify))
}

fn directory_router() -> Router {
    // Public metadata reads require an authenticated calling service.
    let mut mounted = arkret_server::MountedOperationRegistry::default();
    let mut route = |method: &str, suffix: &'static str| {
        mounted
            .register_http_json(method, &format!("/_arkret/find/directory/{suffix}"))
            .expect("directory route must match its canonical binding");
        Router::with_path(suffix)
    };
    let query_routes = Router::new()
        .push(route("GET", "describe").get(query::describe::describe))
        .push(route("POST", "realms/search").post(query::realm::search_realms))
        .push(route("POST", "realms/resolve").post(query::realm::resolve_realm));
    mounted
        .require_profile(arkret_wire::ProfileId::DIRECTORY_SERVICE_V1)
        .expect("directory profile must have all required handlers");
    assert!(
        query::describe::SUPPORTED_OPERATION_BUNDLES
            .iter()
            .all(|id| mounted.provides_bundle(arkret_wire::ServiceKind::DirectoryService, id)),
        "directory must bind every advertised operation"
    );

    // Directory current-v1 is permanently read-only. No protocol write route
    // or compatibility alias is mounted.
    Router::with_path("_arkret/find/directory")
        .hoop(operation_binding_middleware)
        .push(query_routes)
}

#[handler]
async fn operation_binding_middleware(
    req: &mut Request,
    depot: &mut Depot,
    res: &mut Response,
    ctrl: &mut FlowCtrl,
) {
    if req.method() == Method::OPTIONS {
        ctrl.call_next(req, depot, res).await;
        return;
    }

    let Some(operation) =
        arkret_wire::ServiceOperationId::from_http_request(req.method().as_str(), req.uri().path())
            .filter(|op| query::describe::supports_http_operation(*op))
    else {
        ApiErrorCode::UnrecognizedEndpoint
            .render(res, "no advertised operation for this method and path");
        ctrl.skip_rest();
        return;
    };
    if !admission::admit(operation, req, depot, res).await {
        ctrl.skip_rest();
        return;
    }
    ctrl.call_next(req, depot, res).await;
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "org.arkret.flagon.health",
        tags("health"),
        responses((status_code = 200, description = "Process liveness"))
    )
)]
#[cfg_attr(not(feature = "openapi"), handler)]
async fn health(depot: &mut Depot, res: &mut Response) {
    render_health(depot, res);
}

#[handler]
async fn healthz(depot: &mut Depot, res: &mut Response) {
    render_health(depot, res);
}

fn render_health(depot: &mut Depot, res: &mut Response) {
    let hardening = match depot.get_typed::<AppState>() {
        Ok(state) => flagon_hardening_status(state.config()),
        Err(_) => default_hardening_status(),
    };
    res.render(Json(json!({
        "ok": true,
        "service": "flagon",
        "hardening": hardening,
    })));
}

#[cfg_attr(
    feature = "openapi",
    salvo::oapi::endpoint(
        operation_id = "org.arkret.flagon.readyz",
        tags("health"),
        responses(
            (status_code = 200, description = "PostgreSQL ready"),
            (status_code = 503, description = "PostgreSQL unavailable")
        )
    )
)]
#[cfg_attr(not(feature = "openapi"), handler)]
async fn readyz(depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<AppState>() {
        Ok(state) => state,
        Err(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Json(json!({
                "ok": false,
                "service": "flagon",
                "database": { "ok": false, "error": "state_not_injected" },
            })));
            return;
        }
    };

    let database = database_ready(state).await;
    let pq_probe = evaluate_pq_tls_probe(state.config());
    let ok = database.is_ok() && pq_probe.is_ok();
    if !ok {
        res.status_code(StatusCode::SERVICE_UNAVAILABLE);
    }
    res.render(Json(json!({
        "ok": ok,
        "service": "flagon",
        "database": match database {
            Ok(()) => json!({ "ok": true }),
            Err(error) => json!({ "ok": false, "error": error }),
        },
        "pq_hybrid_tls_probe": match pq_probe {
            Ok(Some(status)) => json!({
                "name": crate::config::PQ_TLS_DEPLOYMENT_PROBE_ENV,
                "required": crate::config::requires_pq_tls_probe(&state.config().deployment_profiles),
                "status": status,
                "ok": true,
            }),
            Ok(None) => json!({
                "name": crate::config::PQ_TLS_DEPLOYMENT_PROBE_ENV,
                "required": false,
                "status": "not_required",
                "ok": true,
            }),
            Err(error) => json!({
                "name": crate::config::PQ_TLS_DEPLOYMENT_PROBE_ENV,
                "required": true,
                "ok": false,
                "error": error,
            }),
        },
    })));
}

fn evaluate_pq_tls_probe(cfg: &crate::config::AppConfig) -> Result<Option<String>, String> {
    let required = crate::config::requires_pq_tls_probe(&cfg.deployment_profiles);
    // AppConfig already captured and validated the deployment environment at startup.
    let configured = cfg.pq_hybrid_tls_probe.clone();
    match configured {
        Some(value) if crate::config::is_valid_pq_tls_probe_value(&value) => {
            Ok(Some(value.trim().to_owned()))
        }
        Some(_) => Err(format!(
            "{} must be one of verified, x25519mlkem768, or tls13+x25519mlkem768",
            crate::config::PQ_TLS_DEPLOYMENT_PROBE_ENV
        )),
        None if required => Err(format!(
            "{} is required for configured high-security or sovereign deployment profiles",
            crate::config::PQ_TLS_DEPLOYMENT_PROBE_ENV
        )),
        None => Ok(None),
    }
}

#[handler]
async fn metrics(depot: &mut Depot, res: &mut Response) {
    let state = match depot.get_typed::<AppState>() {
        Ok(state) => state,
        Err(_) => {
            res.status_code(StatusCode::SERVICE_UNAVAILABLE);
            res.render(Text::Plain("flagon metrics state not injected\n"));
            return;
        }
    };
    let mut body = state.metrics().render_prometheus();
    if let Ok(active) = query::shared::active_cursors(state.db()).await {
        body.push_str(&format!(
            "flagon_active_cursors {active}\nflagon_cursor_capacity {}\n",
            query::shared::CAPACITY
        ));
    }
    let pool = state.db().pool_stats();
    body.push_str(
        "# HELP flagon_db_pool_connections Total connections currently held by the public pool.\n",
    );
    body.push_str("# TYPE flagon_db_pool_connections gauge\n");
    body.push_str(&format!(
        "flagon_db_pool_connections {}\n",
        pool.connections
    ));
    body.push_str("# HELP flagon_db_pool_idle Idle connections waiting for a checkout.\n");
    body.push_str("# TYPE flagon_db_pool_idle gauge\n");
    body.push_str(&format!("flagon_db_pool_idle {}\n", pool.idle));
    body.push_str(
        "# HELP flagon_db_pool_in_use Connections currently checked out (connections - idle).\n",
    );
    body.push_str("# TYPE flagon_db_pool_in_use gauge\n");
    body.push_str(&format!("flagon_db_pool_in_use {}\n", pool.in_use));
    body.push_str(
        "# HELP flagon_db_pool_max_size Pool max_size configured at boot (FLAGON_DB_POOL_MAX_SIZE).\n",
    );
    body.push_str("# TYPE flagon_db_pool_max_size gauge\n");
    body.push_str(&format!("flagon_db_pool_max_size {}\n", pool.max_size));
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        "text/plain; version=0.0.4; charset=utf-8".parse().unwrap(),
    );
    res.render(Text::Plain(body));
}

#[handler]
async fn metrics_not_found(res: &mut Response) {
    res.status_code(StatusCode::NOT_FOUND);
    res.render(Text::Plain("not found\n"));
}

async fn database_ready(state: &AppState) -> Result<(), String> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let mut conn = state.db().queries();
        diesel::sql_query("SELECT 1")
            .execute(&mut conn)
            .await
            .map(|_| ())
            .map_err(|error| error.to_string())
    })
    .await
    .map_err(|_| "database readiness timed out".to_owned())?
}

/// T8.3 — derive a non-sensitive production hardening snapshot from
/// the live config. Every field is environment-detected (no operator
/// hand-holding); the JSON shape matches the cross-service contract
/// coland / starid / coauth / floria all use.
fn flagon_hardening_status(cfg: &crate::config::AppConfig) -> serde_json::Value {
    let development_mode = cfg.development_mode;
    // TLS is terminated outside this process; a read-only Directory cannot
    // infer the reverse proxy's posture from retired ingest configuration.
    let tls_enabled = false;
    // A CORS allowlist does not install a Content-Security-Policy header.
    let csp_header_configured = false;
    let cors_strict = !cfg
        .cors_allow_origins
        .iter()
        .any(|origin| origin.contains('*'));
    // No configured external secret-manager attestation in this process.
    let secret_manager_in_use = false;
    let log_redaction_enabled = !development_mode;
    let admin_auth_mode = if development_mode {
        if cfg.admin_token.as_deref().is_some_and(|t| !t.is_empty()) {
            "development_static_bearer".to_owned()
        } else {
            "development".to_owned()
        }
    } else {
        "rotating_hmac".to_owned()
    };
    let rate_limit_enabled = cfg.query_max_queries_per_ip_per_min > 0;
    // No read-only request path performs outbound network resolution.
    let egress_private_networks_blocked = true;
    let provider_credential_rotation = "none";

    let checks: Vec<(&str, bool)> = vec![
        ("development_mode_disabled", !development_mode),
        ("tls_enabled", tls_enabled),
        ("csp_header_configured", csp_header_configured),
        ("cors_strict", cors_strict),
        ("secret_manager_in_use", secret_manager_in_use),
        ("log_redaction_enabled", log_redaction_enabled),
        (
            "admin_auth_mode_production",
            admin_auth_mode == "rotating_hmac",
        ),
        ("rate_limit_enabled", rate_limit_enabled),
        (
            "egress_private_networks_blocked",
            egress_private_networks_blocked,
        ),
        (
            "provider_credential_rotation",
            provider_credential_rotation != "none",
        ),
    ];
    let checklist_max = checks.len() as u32;
    let mut checklist_score = 0u32;
    let mut warnings = Vec::new();
    for (label, ok) in &checks {
        if *ok {
            checklist_score += 1;
        } else {
            warnings.push((*label).to_owned());
        }
    }

    json!({
        "development_mode": development_mode,
        "tls_enabled": tls_enabled,
        "csp_header_configured": csp_header_configured,
        "cors_strict": cors_strict,
        "secret_manager_in_use": secret_manager_in_use,
        "log_redaction_enabled": log_redaction_enabled,
        "admin_auth_mode": admin_auth_mode,
        "rate_limit_enabled": rate_limit_enabled,
        "egress_private_networks_blocked": egress_private_networks_blocked,
        "provider_credential_rotation": provider_credential_rotation,
        "checklist_score": checklist_score,
        "checklist_max": checklist_max,
        "warnings": warnings,
    })
}

fn default_hardening_status() -> serde_json::Value {
    json!({
        "development_mode": true,
        "tls_enabled": false,
        "csp_header_configured": false,
        "cors_strict": true,
        "secret_manager_in_use": false,
        "log_redaction_enabled": false,
        "admin_auth_mode": "unknown",
        "rate_limit_enabled": false,
        "egress_private_networks_blocked": false,
        "provider_credential_rotation": "none",
        "checklist_score": 0,
        "checklist_max": 10,
        "warnings": ["state_not_injected"],
    })
}

#[handler]
async fn cors_preflight(res: &mut Response) {
    res.status_code(StatusCode::NO_CONTENT);
}

#[handler]
async fn api_not_found(res: &mut Response) {
    render_problem(
        res,
        StatusCode::NOT_FOUND,
        arkret_wire::Problem::from_code(
            arkret_wire::ReasonCode::UNRECOGNIZED_ENDPOINT,
            "no such directory route",
        )
        .with_instance(arkret_wire::new_prefixed_uuid7("ak:request:")),
    );
}

fn cors_handler(origins: &[String], admin: bool) -> CorsHandler {
    let (methods, headers) = if admin {
        (vec![Method::GET, Method::OPTIONS], vec!["authorization"])
    } else {
        (
            vec![Method::GET, Method::POST, Method::OPTIONS],
            vec![
                "content-type",
                "content-digest",
                "signature",
                "signature-input",
                "source-service-id",
                "destination-service-id",
                "source-trust-domain",
                "destination-trust-domain",
                "idempotency-key",
            ],
        )
    };
    Cors::new()
        .allow_origin(origins.iter().map(String::as_str).collect::<Vec<_>>())
        .allow_methods(methods)
        .allow_headers(headers)
        .expose_headers(vec!["retry-after"])
        .max_age(3600)
        .into_handler()
}

#[cfg(test)]
mod tests {
    use salvo::test::TestClient;

    use super::*;

    #[handler]
    async fn selector_test_ok(res: &mut Response) {
        res.status_code(StatusCode::NO_CONTENT);
    }

    fn selector_test_service() -> Service {
        Service::new(
            Router::with_path("_arkret/find/directory")
                .hoop(operation_binding_middleware)
                .push(Router::with_path("describe").get(selector_test_ok))
                .push(Router::with_path("resolve-agent-selector").post(selector_test_ok)),
        )
    }

    #[tokio::test]
    async fn route_binding_checks_local_advertisement() {
        let service = selector_test_service();
        let unadvertised =
            TestClient::post("http://local/_arkret/find/directory/resolve-agent-selector")
                .send(&service)
                .await;
        assert_eq!(unadvertised.status_code, Some(StatusCode::NOT_FOUND));

        let accepted = TestClient::get("http://local/_arkret/find/directory/describe")
            .send(&service)
            .await;
        assert_eq!(accepted.status_code, Some(StatusCode::NO_CONTENT));
        assert!(!accepted.headers().contains_key("arkret-operation"));
    }

    #[cfg(not(feature = "openapi"))]
    #[tokio::test]
    async fn openapi_routes_are_absent_by_default() {
        let service = Service::new(mount_routes(Router::new()));
        for extension in ["json", "yaml"] {
            let response = TestClient::get(format!(
                "http://local/.well-known/arkret/openapi.{extension}"
            ))
            .send(&service)
            .await;
            assert_eq!(response.status_code, Some(StatusCode::NOT_FOUND));
        }
    }

    #[test]
    fn pq_tls_probe_requires_evidence_when_sovereign_profile_is_configured() {
        let mut cfg = crate::config::AppConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            metrics_bind: "127.0.0.1:0".parse().unwrap(),
            admin_bind: "127.0.0.1:0".parse().unwrap(),
            public_base_url: "https://directory.test".into(),
            service_id: arkret_wire::DidCoreId::new("ak:did_core:web:directory.test").unwrap(),
            service_did: arkret_wire::Did::new("did:web:directory.test").unwrap(),
            service_resolution: arkret_models_identity::ResolutionCommitment {
                did: arkret_wire::Did::new("did:web:directory.test").unwrap(),
                method_history_head: "head".into(),
                version_id: "ver".into(),
            },
            trust_domain: "ak:trust_domain:local.test".into(),
            reader_keys: Default::default(),
            database_url: "postgres://localhost/flagon".into(),
            cors_allow_origins: vec![],
            admin_token: None,
            admin_token_rotation_window: std::time::Duration::from_secs(60),
            development_mode: true,
            query_max_queries_per_ip_per_min: 0,
            query_max_resolves_per_resource_per_min: 0,
            db_pool: crate::config::DbPoolConfig::default(),
            admin_db_pool_max_size: 4,
            trusted_proxy: None,
            deployment_profiles: vec!["ak.profile.sovereign_deployment.v1".into()],
            pq_hybrid_tls_probe: None,
        };
        assert!(evaluate_pq_tls_probe(&cfg).is_err());

        cfg.pq_hybrid_tls_probe = Some("classical-only".into());
        assert!(evaluate_pq_tls_probe(&cfg).is_err());

        cfg.pq_hybrid_tls_probe = Some("x25519mlkem768".into());
        assert_eq!(
            evaluate_pq_tls_probe(&cfg).unwrap(),
            Some("x25519mlkem768".to_owned())
        );
    }
}
