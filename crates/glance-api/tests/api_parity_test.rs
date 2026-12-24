use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use glance_api::handlers::images::apply_json_patch;
use glance_api::{AppState, build_app};
use glance_auth::{AuthIdentity, StaticTokenValidator};
use glance_config::GlanceConfig;
use glance_notify::NoopPublisher;
use glance_policy::PolicyEnforcer;
use glance_store::{MemoryStore, StoreRegistry};
use serde_json::{Value, json};
use tower::ServiceExt;

fn test_app(cfg: GlanceConfig) -> axum::Router {
    let mut validator = StaticTokenValidator::new();
    validator.insert(
        "admin-token",
        AuthIdentity {
            user_id: "admin-1".to_string(),
            project_id: "proj-admin".to_string(),
            project_name: Some("admin".to_string()),
            user_name: Some("admin".to_string()),
            roles: vec!["admin".to_string()],
            is_admin: true,
            system_scope: Some("all".to_string()),
        },
    );

    let mut stores = StoreRegistry::new();
    stores.register(Arc::new(MemoryStore::new("mem")));

    let state = AppState::new(
        Arc::new(cfg),
        None,
        Arc::new(stores),
        Arc::new(validator),
        Arc::new(PolicyEnforcer::new()),
        Arc::new(NoopPublisher),
    );
    build_app(state)
}

async fn get_json(app: &axum::Router, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut builder = Request::builder().method(Method::GET).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("X-Auth-Token", tok);
    }
    let resp = app
        .clone()
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let val = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, val)
}

#[tokio::test]
async fn discovery_lists_v2_17_current_through_v2_0() {
    let app = test_app(GlanceConfig::default());
    let (root_status, root_json) = get_json(&app, "/", None).await;
    assert_eq!(root_status, StatusCode::MULTIPLE_CHOICES);
    let versions = root_json["versions"].as_array().unwrap();
    assert_eq!(versions.first().unwrap()["id"], "v2.17");
    assert_eq!(versions.first().unwrap()["status"], "CURRENT");
    assert_eq!(versions.last().unwrap()["id"], "v2.0");

    let (ver_status, ver_json) = get_json(&app, "/versions", None).await;
    assert_eq!(ver_status, StatusCode::OK);
    assert_eq!(ver_json["versions"].as_array().unwrap().len(), 18);
}

#[tokio::test]
async fn all_16_schema_endpoints_return_200_json() {
    let app = test_app(GlanceConfig::default());
    let paths = [
        "/v2/schemas/image",
        "/v2/schemas/images",
        "/v2/schemas/member",
        "/v2/schemas/members",
        "/v2/schemas/task",
        "/v2/schemas/tasks",
        "/v2/schemas/metadefs/namespace",
        "/v2/schemas/metadefs/namespaces",
        "/v2/schemas/metadefs/resource_type",
        "/v2/schemas/metadefs/resource_types",
        "/v2/schemas/metadefs/property",
        "/v2/schemas/metadefs/properties",
        "/v2/schemas/metadefs/object",
        "/v2/schemas/metadefs/objects",
        "/v2/schemas/metadefs/tag",
        "/v2/schemas/metadefs/tags",
    ];
    for p in paths {
        let (status, body) = get_json(&app, p, None).await;
        assert_eq!(status, StatusCode::OK, "schema endpoint {p} failed");
        assert!(body.get("name").is_some(), "schema {p} missing name");
    }
}

#[tokio::test]
async fn info_endpoints_return_expected_structures() {
    let app = test_app(GlanceConfig::default());

    let (s1, b1) = get_json(&app, "/v2/info/import", Some("admin-token")).await;
    assert_eq!(s1, StatusCode::OK);
    assert!(b1["import-methods"]["value"].is_array());

    let (s2, b2) = get_json(&app, "/v2/info/stores", Some("admin-token")).await;
    assert_eq!(s2, StatusCode::OK);
    assert_eq!(b2["stores"][0]["id"], "mem");
    assert_eq!(b2["stores"][0]["default"], true);

    let (s3, b3) = get_json(&app, "/v2/info/stores/detail", Some("admin-token")).await;
    assert_eq!(s3, StatusCode::OK);
    assert_eq!(b3["stores"][0]["type"], "memory");

    let (s4, b4) = get_json(&app, "/v2/info/usage", Some("admin-token")).await;
    assert_eq!(s4, StatusCode::OK);
    assert_eq!(b4["quota"]["usage"], 0);
}

#[tokio::test]
async fn cors_is_closed_by_default() {
    let app = test_app(GlanceConfig::default());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/healthcheck")
        .header(header::ORIGIN, "https://untrusted.example")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        resp.headers()
            .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            .is_none()
    );
}

#[test]
fn json_patch_helper_supports_add_replace_remove_and_blocks_readonly() {
    let ops = vec![
        json!({ "op": "replace", "path": "/name", "value": "ubuntu-24" }),
        json!({ "op": "add", "path": "/hw_disk_bus", "value": "scsi" }),
        json!({ "op": "replace", "path": "/min_disk", "value": 20 }),
        json!({ "op": "remove", "path": "/old_prop" }),
    ];
    let patch = apply_json_patch(&ops).expect("valid patch should succeed");
    assert_eq!(patch.name.as_deref(), Some("ubuntu-24"));
    assert_eq!(patch.min_disk, Some(20));
    assert_eq!(
        patch.set_properties.get("hw_disk_bus").map(String::as_str),
        Some("scsi")
    );
    assert_eq!(patch.remove_properties, vec!["old_prop".to_string()]);

    let readonly_ops = vec![json!({ "op": "replace", "path": "/checksum", "value": "abc" })];
    let err = apply_json_patch(&readonly_ops).expect_err("readonly field must fail");
    assert_eq!(err.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn upload_and_stage_routes_allow_bodies_over_2mib() {
    let app = test_app(GlanceConfig::default());
    let payload = vec![0u8; 3 * 1024 * 1024]; // 3 MiB > Axum default 2 MiB limit

    for uri in [
        "/v2/images/test-id/file",
        "/v2/images/test-id/stage",
    ] {
        let req = Request::builder()
            .method(Method::PUT)
            .uri(uri)
            .header("X-Auth-Token", "admin-token")
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from(payload.clone()))
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_ne!(
            resp.status(),
            StatusCode::PAYLOAD_TOO_LARGE,
            "{uri} rejected a 3 MiB upload with 413 Payload Too Large"
        );
    }
}
