use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use glance_api::{AppState, build_app};
use glance_auth::{AuthIdentity, StaticTokenValidator};
use glance_config::GlanceConfig;
use glance_notify::NoopPublisher;
use glance_policy::PolicyEnforcer;
use glance_store::StoreRegistry;
use tower::ServiceExt;

fn test_app() -> axum::Router {
    let mut validator = StaticTokenValidator::new();
    validator.insert(
        "member-token",
        AuthIdentity {
            user_id: "user-1".to_string(),
            project_id: "proj-1".to_string(),
            project_name: Some("demo".to_string()),
            user_name: Some("demo".to_string()),
            roles: vec!["member".to_string()],
            is_admin: false,
            system_scope: None,
        },
    );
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

    let state = AppState::new(
        Arc::new(GlanceConfig::default()),
        None,
        Arc::new(StoreRegistry::new()),
        Arc::new(validator),
        Arc::new(PolicyEnforcer::new()),
        Arc::new(NoopPublisher),
    );
    build_app(state)
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> StatusCode {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("X-Auth-Token", tok);
    }
    let req_body = if let Some(b) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Body::from(b.to_string())
    } else {
        Body::empty()
    };
    let req = builder.body(req_body).unwrap();
    app.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn public_discovery_and_healthcheck_require_no_token() {
    let app = test_app();
    assert_eq!(
        send(&app, Method::GET, "/", None, None).await,
        StatusCode::MULTIPLE_CHOICES
    );
    assert_eq!(
        send(&app, Method::GET, "/versions", None, None).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, Method::GET, "/healthcheck", None, None).await,
        StatusCode::OK
    );
    assert_eq!(
        send(&app, Method::GET, "/metrics", None, None).await,
        StatusCode::OK
    );
}

#[tokio::test]
async fn protected_routes_reject_missing_and_invalid_tokens_with_401() {
    let app = test_app();
    let cases = vec![
        (Method::GET, "/v2/info/import", None),
        (Method::GET, "/v2/info/stores", None),
        (Method::GET, "/v2/info/stores/detail", None),
        (Method::GET, "/v2/info/usage", None),
        (Method::GET, "/v2/images", None),
        (Method::POST, "/v2/images", Some("{}")),
        (Method::GET, "/v2/images/img-1", None),
        (Method::PATCH, "/v2/images/img-1", Some("[]")),
        (Method::DELETE, "/v2/images/img-1", None),
        (Method::GET, "/v2/images/img-1/file", None),
        (Method::PUT, "/v2/images/img-1/file", None),
        (Method::PUT, "/v2/images/img-1/stage", None),
        (Method::GET, "/v2/images/img-1/tasks", None),
        (Method::POST, "/v2/images/img-1/import", Some("{\"method\":{\"name\":\"glance-direct\"}}")),
        (Method::DELETE, "/v2/stores/file/img-1", None),
        (Method::GET, "/v2/images/img-1/locations", None),
        (Method::POST, "/v2/images/img-1/locations", Some("{\"url\":\"file:///tmp/x\"}")),
        (Method::POST, "/v2/images/img-1/actions/deactivate", None),
        (Method::POST, "/v2/images/img-1/actions/reactivate", None),
        (Method::PUT, "/v2/images/img-1/tags/t1", None),
        (Method::DELETE, "/v2/images/img-1/tags/t1", None),
        (Method::GET, "/v2/images/img-1/members", None),
        (Method::POST, "/v2/images/img-1/members", Some("{\"member\":\"p2\"}")),
        (Method::GET, "/v2/images/img-1/members/p2", None),
        (Method::PUT, "/v2/images/img-1/members/p2", Some("{\"status\":\"accepted\"}")),
        (Method::DELETE, "/v2/images/img-1/members/p2", None),
        (Method::GET, "/v2/tasks", None),
        (Method::POST, "/v2/tasks", Some("{\"type\":\"import\"}")),
        (Method::GET, "/v2/tasks/t1", None),
        (Method::DELETE, "/v2/tasks/t1", None),
        (Method::GET, "/v2/cache", None),
        (Method::DELETE, "/v2/cache", None),
        (Method::PUT, "/v2/cache/img-1", None),
        (Method::DELETE, "/v2/cache/img-1", None),
        (Method::GET, "/v2/cache/nodes/img-1", None),
        (Method::POST, "/v2/cache/clean", None),
        (Method::POST, "/v2/cache/prune", None),
        (Method::GET, "/v2/metadefs/resource_types", None),
        (Method::POST, "/v2/metadefs/resource_types", Some("{\"name\":\"OS::Glance::Image\"}")),
        (Method::DELETE, "/v2/metadefs/resource_types/rt1", None),
        (Method::GET, "/v2/metadefs/namespaces", None),
        (Method::POST, "/v2/metadefs/namespaces", Some("{\"namespace\":\"OS::Test\"}")),
        (Method::GET, "/v2/metadefs/namespaces/ns1", None),
        (Method::PUT, "/v2/metadefs/namespaces/ns1", Some("{}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1", None),
        (Method::GET, "/v2/metadefs/namespaces/ns1/properties", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/properties", Some("{\"name\":\"p\"}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/properties", None),
        (Method::GET, "/v2/metadefs/namespaces/ns1/objects", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/objects", Some("{\"name\":\"o\"}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/objects", None),
        (Method::GET, "/v2/metadefs/namespaces/ns1/tags", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/tags", Some("{\"tags\":[{\"name\":\"t\"}]}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/tags", None),
    ];

    for (method, uri, body) in cases {
        assert_eq!(
            send(&app, method.clone(), uri, None, body).await,
            StatusCode::UNAUTHORIZED,
            "expected 401 for missing token on {method} {uri}"
        );
        assert_eq!(
            send(&app, method.clone(), uri, Some("bad-token"), body).await,
            StatusCode::UNAUTHORIZED,
            "expected 401 for invalid token on {method} {uri}"
        );
    }
}

#[tokio::test]
async fn non_admin_is_denied_403_on_admin_cache_tasks_and_metadef_writes() {
    let app = test_app();
    let admin_only = vec![
        (Method::GET, "/v2/info/stores/detail", None),
        (Method::GET, "/v2/tasks", None),
        (Method::POST, "/v2/tasks", Some("{\"type\":\"import\"}")),
        (Method::GET, "/v2/tasks/t1", None),
        (Method::DELETE, "/v2/tasks/t1", None),
        (Method::GET, "/v2/cache", None),
        (Method::DELETE, "/v2/cache", None),
        (Method::PUT, "/v2/cache/img-1", None),
        (Method::DELETE, "/v2/cache/img-1", None),
        (Method::GET, "/v2/cache/nodes/img-1", None),
        (Method::POST, "/v2/cache/clean", None),
        (Method::POST, "/v2/cache/prune", None),
        (Method::POST, "/v2/metadefs/resource_types", Some("{\"name\":\"OS::Test\"}")),
        (Method::DELETE, "/v2/metadefs/resource_types/rt1", None),
        (Method::POST, "/v2/metadefs/namespaces", Some("{\"namespace\":\"OS::Test\"}")),
        (Method::PUT, "/v2/metadefs/namespaces/ns1", Some("{}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/resource_types", Some("{\"name\":\"rt1\"}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/resource_types/rt1", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/properties", Some("{\"name\":\"p1\"}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/properties", None),
        (Method::PUT, "/v2/metadefs/namespaces/ns1/properties/p1", Some("{}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/properties/p1", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/objects", Some("{\"name\":\"o1\"}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/objects", None),
        (Method::PUT, "/v2/metadefs/namespaces/ns1/objects/o1", Some("{}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/objects/o1", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/tags", Some("{\"tags\":[{\"name\":\"t1\"}]}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/tags", None),
        (Method::POST, "/v2/metadefs/namespaces/ns1/tags/t1", None),
        (Method::PUT, "/v2/metadefs/namespaces/ns1/tags/t1", Some("{\"name\":\"t2\"}")),
        (Method::DELETE, "/v2/metadefs/namespaces/ns1/tags/t1", None),
    ];

    for (method, uri, body) in admin_only {
        if method == Method::DELETE && uri == "/v2/tasks/t1" {
            continue;
        }
        assert_eq!(
            send(&app, method.clone(), uri, Some("member-token"), body).await,
            StatusCode::FORBIDDEN,
            "expected 403 for non-admin member on {method} {uri}"
        );
    }
    // Upstream glance/api/v2/tasks.py:157-165 returns 405 Method Not Allowed on DELETE /v2/tasks/{id}.
    assert_eq!(
        send(&app, Method::DELETE, "/v2/tasks/t1", Some("member-token"), None).await,
        StatusCode::METHOD_NOT_ALLOWED
    );
}
