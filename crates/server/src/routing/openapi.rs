//! Optional documentation derived from the mounted Salvo handlers.

use salvo::http::header;
use salvo::oapi::OpenApi;
use salvo::prelude::*;
use serde_json::{Value, json};

#[derive(Clone)]
struct FlagonOpenApiDoc(Value);

pub(super) fn mount(router: Router) -> Router {
    let doc = OpenApi::new("flagon", env!("CARGO_PKG_VERSION"))
        .add_extension("x-arkret-service-kind", json!("directory_service"))
        .add_extension("x-arkret-artifact-first", json!(true))
        .merge_router(&router);
    let doc = FlagonOpenApiDoc(
        serde_json::to_value(doc).expect("Flagon OpenAPI document must serialize"),
    );
    router
        .push(
            Router::with_path(".well-known/arkret/openapi.json")
                .hoop(salvo::affix_state::inject(doc.clone()))
                .get(openapi_json),
        )
        .push(
            Router::with_path(".well-known/arkret/openapi.yaml")
                .hoop(salvo::affix_state::inject(doc))
                .get(openapi_yaml),
        )
}

#[handler]
async fn openapi_json(depot: &mut Depot, res: &mut Response) {
    match depot.get_typed::<FlagonOpenApiDoc>() {
        Ok(doc) => res.render(Json(doc.0.clone())),
        Err(_) => {
            crate::error::ApiErrorCode::InternalError.render(res, "OpenAPI document not injected")
        }
    }
}

#[handler]
async fn openapi_yaml(depot: &mut Depot, res: &mut Response) {
    let Ok(doc) = depot.get_typed::<FlagonOpenApiDoc>() else {
        crate::error::ApiErrorCode::InternalError.render(res, "OpenAPI document not injected");
        return;
    };
    match serde_norway::to_string(&doc.0) {
        Ok(spec) => {
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/yaml; charset=utf-8"),
            );
            let _ = res.write_body(spec);
        }
        Err(error) => {
            tracing::error!(%error, "failed to render Flagon OpenAPI YAML");
            crate::error::ApiErrorCode::InternalError
                .render(res, "OpenAPI document not serializable");
        }
    }
}

#[cfg(test)]
mod tests {
    use salvo::test::{ResponseExt, TestClient};

    use super::*;

    fn check_local_references(document: &Value, item: &Value) {
        match item {
            Value::Object(map) => {
                if let Some(reference) = map.get("$ref").and_then(Value::as_str) {
                    assert!(
                        document
                            .pointer(reference.strip_prefix('#').expect("local $ref"))
                            .is_some(),
                        "unresolved $ref {reference}"
                    );
                }
                map.values()
                    .for_each(|value| check_local_references(document, value));
            }
            Value::Array(values) => values
                .iter()
                .for_each(|value| check_local_references(document, value)),
            _ => {}
        }
    }

    #[tokio::test]
    async fn openapi_uses_the_mounted_routes_and_live_dtos() {
        let service = Service::new(super::super::mount_routes(Router::new()));
        let mut json_response = TestClient::get("http://local/.well-known/arkret/openapi.json")
            .send(&service)
            .await;
        assert!(
            json_response
                .status_code
                .unwrap_or(StatusCode::OK)
                .is_success()
        );
        let json: Value = json_response.take_json().await.unwrap();

        let mut yaml_response = TestClient::get("http://local/.well-known/arkret/openapi.yaml")
            .send(&service)
            .await;
        assert!(
            yaml_response
                .status_code
                .unwrap_or(StatusCode::OK)
                .is_success()
        );
        let yaml = yaml_response.take_string().await.unwrap();
        assert_eq!(serde_norway::from_str::<Value>(&yaml).unwrap(), json);
        assert_eq!(json["x-arkret-artifact-first"], true);

        let paths = json["paths"].as_object().unwrap();
        let described = paths
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            described,
            std::collections::BTreeSet::from([
                "/_arkret/describe",
                "/_arkret/find/directory/describe",
                "/_arkret/find/directory/resolve-realm",
                "/_arkret/find/directory/search-realms",
                "/_flagon/admin/audit",
                "/_flagon/admin/audit/verify",
                "/health",
                "/readyz",
            ])
        );
        let search = &paths["/_arkret/find/directory/search-realms"]["post"];
        assert_eq!(
            search["operationId"],
            "ak.find.directory.read.search_realms.v1"
        );
        assert!(
            search
                .pointer("/requestBody/content/application~1json/schema")
                .is_some()
        );
        assert!(
            search
                .pointer("/responses/200/content/application~1json/schema")
                .is_some()
        );
        check_local_references(&json, &json);
    }
}
