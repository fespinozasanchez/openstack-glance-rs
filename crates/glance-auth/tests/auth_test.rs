use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use glance_auth::{AuthError, AuthIdentity, KeystoneHttpValidator, StaticTokenValidator, TokenValidator};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn sample_identity() -> AuthIdentity {
    AuthIdentity {
        user_id: "user-1".to_string(),
        project_id: "proj-1".to_string(),
        project_name: Some("demo".to_string()),
        user_name: Some("alice".to_string()),
        roles: vec!["member".to_string()],
        is_admin: false,
        system_scope: None,
    }
}

#[tokio::test]
async fn static_validator_accepts_known_and_rejects_unknown_tokens() {
    let mut validator = StaticTokenValidator::new();
    validator.insert("tok-valid", sample_identity());

    let id = validator.validate("tok-valid").await.expect("valid token");
    assert_eq!(id.user_id, "user-1");
    assert_eq!(id.project_id, "proj-1");

    assert!(matches!(
        validator.validate("tok-missing").await,
        Err(AuthError::Unauthorized(_))
    ));
    assert!(matches!(
        validator.validate("").await,
        Err(AuthError::Unauthorized(_))
    ));

    let mut map = std::collections::HashMap::new();
    map.insert("tok-map".to_string(), sample_identity());
    let from_map = StaticTokenValidator::from_map(map);
    let mapped = from_map
        .validate("tok-map")
        .await
        .expect("token inserted via from_map must validate");
    assert_eq!(mapped.user_id, "user-1");
    assert!(matches!(
        from_map.validate("tok-unknown").await,
        Err(AuthError::Unauthorized(_))
    ));
}

#[tokio::test]
async fn keystone_http_validator_parses_token_and_caches_result() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock keystone");
    let addr = listener.local_addr().expect("local addr");
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);

    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            hits_clone.fetch_add(1, Ordering::SeqCst);

            let (status, body) = if req.contains("good-token") {
                (
                    "200 OK",
                    r#"{
                        "token": {
                            "user": { "id": "u-99", "name": "ops" },
                            "project": { "id": "p-99", "name": "admin-proj" },
                            "roles": [ { "name": "admin" }, { "name": "member" } ],
                            "system": { "all": true }
                        }
                    }"#,
                )
            } else if req.contains("service-token") {
                (
                    "200 OK",
                    r#"{
                        "token": {
                            "user": { "id": "u-svc", "name": "nova" },
                            "project": { "id": "p-svc", "name": "service" },
                            "roles": [ { "name": "service" } ]
                        }
                    }"#,
                )
            } else {
                ("401 Unauthorized", r#"{"error":{"message":"invalid"}}"#)
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });

    let validator = KeystoneHttpValidator::new(format!("http://{addr}"), None, 60)
        .expect("build keystone validator");

    let first = validator
        .validate("good-token")
        .await
        .expect("first validation");
    assert_eq!(first.user_id, "u-99");
    assert_eq!(first.project_id, "p-99");
    assert!(first.is_admin);
    assert_eq!(first.system_scope.as_deref(), Some("all"));

    let second = validator
        .validate("good-token")
        .await
        .expect("cached validation");
    assert_eq!(second, first);
    assert_eq!(hits.load(Ordering::SeqCst), 1, "second call must hit cache");

    let svc = validator
        .validate("service-token")
        .await
        .expect("service token validation");
    assert_eq!(svc.user_id, "u-svc");
    assert!(
        !svc.is_admin,
        "role:service must NOT grant is_admin (use service_api rule per glance/policies/base.py)"
    );

    let err = validator
        .validate("bad-token")
        .await
        .expect_err("bad token should fail");
    assert!(matches!(err, AuthError::Unauthorized(_)));

    server.abort();
}

#[test]
fn extract_catalog_endpoint_matches_type_region_and_interface() {
    use glance_auth::{CatalogEndpoint, CatalogService, extract_catalog_endpoint};

    let catalog = vec![
        CatalogService {
            service_type: "compute".to_string(),
            name: Some("nova".to_string()),
            endpoints: vec![CatalogEndpoint {
                interface: "public".to_string(),
                url: "https://compute.example.invalid/v2.1/".to_string(),
                region_id: Some("RegionOne".to_string()),
                region: None,
            }],
        },
        CatalogService {
            service_type: "image".to_string(),
            name: Some("glance".to_string()),
            endpoints: vec![
                CatalogEndpoint {
                    interface: "public".to_string(),
                    url: "https://glance-r1.example.invalid:9292/".to_string(),
                    region_id: Some("RegionOne".to_string()),
                    region: None,
                },
                CatalogEndpoint {
                    interface: "internal".to_string(),
                    url: "https://glance-r2-int.example.invalid:9292/".to_string(),
                    region_id: None,
                    region: Some("RegionTwo".to_string()),
                },
                CatalogEndpoint {
                    interface: "admin".to_string(),
                    url: "   ".to_string(),
                    region_id: Some("RegionTwo".to_string()),
                    region: None,
                },
            ],
        },
    ];

    assert_eq!(
        extract_catalog_endpoint(&catalog, "image", "regionone", "PUBLIC").as_deref(),
        Some("https://glance-r1.example.invalid:9292")
    );
    // Legacy `region` fallback
    assert_eq!(
        extract_catalog_endpoint(&catalog, "IMAGE", "RegionTwo", "internal").as_deref(),
        Some("https://glance-r2-int.example.invalid:9292")
    );
    // Empty URL skipped
    assert_eq!(
        extract_catalog_endpoint(&catalog, "image", "RegionTwo", "admin"),
        None
    );
    // Wrong region / interface / type
    assert_eq!(
        extract_catalog_endpoint(&catalog, "image", "RegionThree", "public"),
        None
    );
    assert_eq!(
        extract_catalog_endpoint(&catalog, "image", "RegionOne", "admin"),
        None
    );
    assert_eq!(
        extract_catalog_endpoint(&catalog, "volumev3", "RegionOne", "public"),
        None
    );
    // Empty inputs fail closed
    assert_eq!(extract_catalog_endpoint(&catalog, "", "RegionOne", "public"), None);
    assert_eq!(extract_catalog_endpoint(&catalog, "image", "", "public"), None);
    assert_eq!(extract_catalog_endpoint(&catalog, "image", "RegionOne", ""), None);
}

#[tokio::test]
async fn keystone_http_validator_looks_up_catalog_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock keystone");
    let addr = listener.local_addr().expect("local addr");

    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut buf = [0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);

            let (status, body) = if req.contains("cat-token") {
                (
                    "200 OK",
                    r#"{
                        "token": {
                            "user": { "id": "u-1" },
                            "roles": [ { "name": "member" } ],
                            "catalog": [
                                {
                                    "type": "image",
                                    "name": "glance",
                                    "endpoints": [
                                        {
                                            "interface": "public",
                                            "region_id": "RegionTwo",
                                            "url": "https://glance-r2.example.invalid:9292/"
                                        }
                                    ]
                                }
                            ]
                        }
                    }"#,
                )
            } else {
                ("401 Unauthorized", r#"{"error":{"message":"bad"}}"#)
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        }
    });

    let validator = KeystoneHttpValidator::new(format!("http://{addr}"), None, 60)
        .expect("build keystone validator");

    let found = validator
        .lookup_catalog_endpoint("cat-token", "image", "RegionTwo", "public")
        .await
        .expect("catalog lookup ok");
    assert_eq!(
        found.as_deref(),
        Some("https://glance-r2.example.invalid:9292")
    );

    let missing = validator
        .lookup_catalog_endpoint("cat-token", "image", "RegionMissing", "public")
        .await
        .expect("missing region returns Ok(None)");
    assert_eq!(missing, None);

    let unauth = validator
        .lookup_catalog_endpoint("bad-token", "image", "RegionTwo", "public")
        .await
        .expect_err("bad token rejected");
    assert!(matches!(unauth, AuthError::Unauthorized(_)));

    let empty = validator
        .lookup_catalog_endpoint("   ", "image", "RegionTwo", "public")
        .await
        .expect_err("empty token rejected");
    assert!(matches!(empty, AuthError::Unauthorized(_)));

    // StaticTokenValidator returns Err(Backend) by default
    let static_val = StaticTokenValidator::new();
    assert!(matches!(
        static_val
            .lookup_catalog_endpoint("tok", "image", "RegionOne", "public")
            .await,
        Err(AuthError::Backend(_))
    ));

    server.abort();
}
