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
    assert!(svc.is_admin, "role:service must align with glance-policy is_admin");

    let err = validator
        .validate("bad-token")
        .await
        .expect_err("bad token should fail");
    assert!(matches!(err, AuthError::Unauthorized(_)));

    server.abort();
}
