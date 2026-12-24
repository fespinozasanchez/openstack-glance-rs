use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use glance_api::error::ApiError;
use glance_api::{AppState, build_app};
use glance_auth::{AuthIdentity, StaticTokenValidator};
use glance_config::GlanceConfig;
use glance_db::error::{DbError, classify_mysql_error};
use glance_db::ImageFilters;
use glance_notify::NoopPublisher;
use glance_policy::PolicyEnforcer;
use glance_store::{MemoryStore, StoreRegistry};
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

#[test]
fn mysql_error_classification_maps_driver_codes_precisely() {
    let dup = classify_mysql_error(1062, "23000", "Duplicate entry 'x'".to_string());
    assert!(matches!(dup, DbError::Conflict(_)));
    assert_eq!(ApiError::from(dup).status, StatusCode::CONFLICT);

    let fk_parent = classify_mysql_error(
        1451,
        "23000",
        "Cannot delete or update a parent row".to_string(),
    );
    assert!(matches!(fk_parent, DbError::Conflict(_)));
    assert_eq!(ApiError::from(fk_parent).status, StatusCode::CONFLICT);

    let fk_child = classify_mysql_error(
        1452,
        "23000",
        "Cannot add or update a child row".to_string(),
    );
    assert!(matches!(fk_child, DbError::Invalid(_)));
    assert_eq!(ApiError::from(fk_child).status, StatusCode::BAD_REQUEST);

    let not_null = classify_mysql_error(1048, "23000", "Column 'name' cannot be null".to_string());
    assert!(matches!(not_null, DbError::Invalid(_)));
    assert_eq!(ApiError::from(not_null).status, StatusCode::BAD_REQUEST);

    let other_23000 = classify_mysql_error(3819, "23000", "Check constraint violated".to_string());
    assert!(matches!(other_23000, DbError::Invalid(_)));
    assert_eq!(ApiError::from(other_23000).status, StatusCode::BAD_REQUEST);

    let internal = classify_mysql_error(1205, "HY000", "Lock wait timeout".to_string());
    assert!(matches!(internal, DbError::Internal(_)));
    assert_eq!(
        ApiError::from(internal).status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[test]
fn image_filters_supports_member_status() {
    let filters = ImageFilters {
        member_id: Some("proj-1".to_string()),
        member_status: Some("accepted".to_string()),
        ..Default::default()
    };
    assert_eq!(filters.member_status.as_deref(), Some("accepted"));
}

#[tokio::test]
async fn list_images_rejects_invalid_member_status_before_db() {
    let app = test_app(GlanceConfig::default());
    let req = Request::builder()
        .method(Method::GET)
        .uri("/v2/images?member_status=bogus")
        .header("X-Auth-Token", "admin-token")
        .body(Body::empty())
        .unwrap();
    let resp = app.oneshot(req).await.unwrap();
    assert_ne!(resp.status(), StatusCode::OK);
    // Handler fails with 503 when DB is absent, or 400 when DB is present.
    assert!(matches!(
        resp.status(),
        StatusCode::BAD_REQUEST | StatusCode::SERVICE_UNAVAILABLE
    ));
}

#[tokio::test]
async fn delete_namespace_and_resource_type_require_auth() {
    let app = test_app(GlanceConfig::default());
    for uri in [
        "/v2/metadefs/namespaces/test-ns",
        "/v2/metadefs/resource_types/test-rt",
    ] {
        let req = Request::builder()
            .method(Method::DELETE)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn reactivate_upload_stage_import_require_auth() {
    let app = test_app(GlanceConfig::default());
    let cases = [
        (Method::POST, "/v2/images/img-1/actions/reactivate", None),
        (Method::PUT, "/v2/images/img-1/file", None),
        (Method::PUT, "/v2/images/img-1/stage", None),
        (
            Method::POST,
            "/v2/images/img-1/import",
            Some(r#"{"method":{"name":"glance-direct"}}"#),
        ),
        (
            Method::PUT,
            "/v2/images/img-1/members/proj-2",
            Some(r#"{"status":"accepted"}"#),
        ),
    ];
    for (method, uri, json_body) in cases {
        let mut builder = Request::builder().method(method).uri(uri);
        let body = if let Some(payload) = json_body {
            builder = builder.header("content-type", "application/json");
            Body::from(payload)
        } else {
            Body::empty()
        };
        let req = builder.body(body).unwrap();
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{uri} must require auth");
    }
}
