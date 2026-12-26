use std::sync::Arc;

use bytes::Bytes;
use glance_store::{
    CinderStore, FileStore, HttpStore, ImageStore, MemoryStore, RbdCliStore, S3Store, StoreError,
    StoreRegistry, StreamingHasher, SwiftStore, compute_hashes, sign_s3_v4_headers,
    validate_image_id,
};

#[test]
fn compute_hashes_supports_md5_sha256_sha512_and_default() {
    let payload = b"glance-image-bytes";
    let (md5_512, algo_512, hash_512) = compute_hashes(payload, "sha512");
    assert_eq!(algo_512, "sha512");
    assert_eq!(md5_512.len(), 32);
    assert_eq!(hash_512.len(), 128);

    let (md5_256, algo_256, hash_256) = compute_hashes(payload, "SHA256");
    assert_eq!(md5_256, md5_512);
    assert_eq!(algo_256, "sha256");
    assert_eq!(hash_256.len(), 64);

    let (md5_only, algo_md5, hash_md5) = compute_hashes(payload, "md5");
    assert_eq!(algo_md5, "md5");
    assert_eq!(hash_md5, md5_only);

    let (_, algo_fallback, hash_fallback) = compute_hashes(payload, "unknown-algo");
    assert_eq!(algo_fallback, "sha512");
    assert_eq!(hash_fallback, hash_512);
}

#[tokio::test]
async fn memory_store_crud_and_validation() {
    let store = MemoryStore::new("mem1");
    let data = Bytes::from_static(b"hello glance");
    let obj = store.put("img-1", data.clone(), "sha512").await.unwrap();
    assert_eq!(obj.uri, "memory://mem1/img-1");
    assert_eq!(obj.size, data.len() as u64);
    assert_eq!(obj.os_hash_algo, "sha512");

    assert_eq!(store.get_size(&obj.uri).await.unwrap(), data.len() as u64);
    assert_eq!(store.get(&obj.uri).await.unwrap(), data);

    store.delete(&obj.uri).await.unwrap();
    assert!(matches!(
        store.get(&obj.uri).await,
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.put("../escape", data, "sha512").await,
        Err(StoreError::Invalid(_))
    ));
}

#[tokio::test]
async fn file_store_crud_and_path_traversal_guard() {
    let dir = std::env::temp_dir().join(format!("glance-store-test-{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&dir).await;
    let store = FileStore::new("local", &dir);

    let data = Bytes::from_static(b"qcow2-fake-payload");
    let obj = store.put("abc-123", data.clone(), "sha256").await.unwrap();
    assert_eq!(obj.size, data.len() as u64);
    assert_eq!(obj.os_hash_algo, "sha256");

    assert_eq!(store.get_size(&obj.uri).await.unwrap(), data.len() as u64);
    assert_eq!(store.get(&obj.uri).await.unwrap(), data);

    assert!(matches!(
        store.put("../evil", data.clone(), "sha256").await,
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        store.get("file:///etc/passwd").await,
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        store.get(&format!("file://{}/../secret", dir.display())).await,
        Err(StoreError::Invalid(_))
    ));

    store.delete(&obj.uri).await.unwrap();
    assert!(matches!(
        store.get(&obj.uri).await,
        Err(StoreError::NotFound(_))
    ));

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[tokio::test]
async fn http_store_is_read_only() {
    let store = HttpStore::new("remote-http").unwrap();
    assert!(matches!(
        store
            .put("img-1", Bytes::from_static(b"data"), "sha512")
            .await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        store.delete("http://example.invalid/image").await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        store.get("ftp://example.invalid/image").await,
        Err(StoreError::Invalid(_))
    ));
}

#[tokio::test]
async fn rbd_cli_store_returns_unsupported_when_binary_missing() {
    let store = RbdCliStore::new("ceph-rbd", "images", None, None)
        .with_binary("nonexistent-rbd-binary-for-test");
    assert!(matches!(
        store
            .put("img-1", Bytes::from_static(b"data"), "sha512")
            .await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        store.get("rbd://images/img-1").await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        store.delete("rbd://images/img-1").await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        store.get_size("rbd://images/img-1").await,
        Err(StoreError::Unsupported(_))
    ));
}

#[test]
fn store_registry_dispatches_by_uri_and_lists_stores() {
    let mut registry = StoreRegistry::new();
    let mem = Arc::new(MemoryStore::new("mem-a"));
    let file = Arc::new(FileStore::new("file-b", "/tmp/glance-unused"));
    let http = Arc::new(HttpStore::new("http-c").unwrap());
    registry.register(mem);
    registry.register(file);
    registry.register(http);

    assert_eq!(registry.default_backend(), Some("mem-a"));
    assert_eq!(registry.by_uri("memory://mem-a/1").unwrap().name(), "mem-a");
    assert_eq!(registry.by_uri("file:///tmp/glance-unused/1").unwrap().name(), "file-b");
    assert_eq!(registry.by_uri("https://example.invalid/1").unwrap().name(), "http-c");
    assert!(matches!(
        registry.by_uri("ftp://container/obj"),
        Err(StoreError::Unsupported(_))
    ));

    let list = registry.list_stores();
    assert_eq!(
        list,
        vec![
            ("file-b".to_string(), "file".to_string()),
            ("http-c".to_string(), "http".to_string()),
            ("mem-a".to_string(), "memory".to_string()),
        ]
    );
}

#[test]
fn parses_cinder_swift_and_s3_uris() {
    assert_eq!(
        CinderStore::parse_uri("cinder://vol-123").unwrap(),
        "vol-123"
    );
    assert_eq!(
        CinderStore::parse_uri("cinder://store-a/vol-456").unwrap(),
        "vol-456"
    );
    assert!(matches!(
        CinderStore::parse_uri("cinder://a/b/c"),
        Err(StoreError::Invalid(_))
    ));
    assert!(matches!(
        CinderStore::parse_uri("cinder://../escape"),
        Err(StoreError::Invalid(_))
    ));

    assert_eq!(
        SwiftStore::parse_uri("swift://images/obj-1").unwrap(),
        ("images".to_string(), "obj-1".to_string())
    );
    assert_eq!(
        SwiftStore::parse_uri("swift+http://swift.example.invalid/v1/AUTH_1/images/obj-2")
            .unwrap(),
        ("images".to_string(), "obj-2".to_string())
    );
    assert_eq!(
        SwiftStore::parse_uri("swift+https://swift.example.invalid/v1/AUTH_1/images/obj-3")
            .unwrap(),
        ("images".to_string(), "obj-3".to_string())
    );
    assert_eq!(
        SwiftStore::parse_uri("swift+config://ref1/images/obj-4").unwrap(),
        ("images".to_string(), "obj-4".to_string())
    );
    assert!(matches!(
        SwiftStore::parse_uri("swift://images/../escape"),
        Err(StoreError::Invalid(_))
    ));

    assert_eq!(
        S3Store::parse_uri("s3://my-bucket/img-1").unwrap(),
        ("my-bucket".to_string(), "img-1".to_string())
    );
    assert_eq!(
        S3Store::parse_uri("s3+http://s3.example.invalid/my-bucket/prefix/img-2").unwrap(),
        ("my-bucket".to_string(), "prefix/img-2".to_string())
    );
    assert_eq!(
        S3Store::parse_uri("s3+https://s3.example.invalid/my-bucket/img-3").unwrap(),
        ("my-bucket".to_string(), "img-3".to_string())
    );
    assert!(matches!(
        S3Store::parse_uri("s3://my-bucket/../escape"),
        Err(StoreError::Invalid(_))
    ));
}

#[test]
fn store_registry_dispatches_all_six_official_glance_schemes() {
    let mut registry = StoreRegistry::new();
    registry.register(Arc::new(FileStore::new("file-s", "/tmp/glance-unused")));
    registry.register(Arc::new(HttpStore::new("http-s").unwrap()));
    registry.register(Arc::new(RbdCliStore::new("rbd-s", "images", None, None)));
    registry.register(Arc::new(
        CinderStore::new("cinder-s", None, None, false, None, None, None).unwrap(),
    ));
    registry.register(Arc::new(
        SwiftStore::new("swift-s", None, "glance", None, None, None, false, None, None).unwrap(),
    ));
    registry.register(Arc::new(
        S3Store::new("s3-s", None, "glance", None, None, None, None, None, None).unwrap(),
    ));

    assert_eq!(
        registry.by_uri("file:///tmp/glance-unused/1").unwrap().name(),
        "file-s"
    );
    assert_eq!(
        registry.by_uri("http://example.invalid/1").unwrap().name(),
        "http-s"
    );
    assert_eq!(
        registry.by_uri("https://example.invalid/1").unwrap().name(),
        "http-s"
    );
    assert_eq!(
        registry.by_uri("rbd://images/1").unwrap().name(),
        "rbd-s"
    );
    assert_eq!(
        registry.by_uri("cinder://vol-1").unwrap().name(),
        "cinder-s"
    );
    assert_eq!(
        registry.by_uri("swift://glance/1").unwrap().name(),
        "swift-s"
    );
    assert_eq!(
        registry
            .by_uri("swift+http://swift.example.invalid/v1/a/glance/1")
            .unwrap()
            .name(),
        "swift-s"
    );
    assert_eq!(
        registry
            .by_uri("swift+https://swift.example.invalid/v1/a/glance/1")
            .unwrap()
            .name(),
        "swift-s"
    );
    assert_eq!(
        registry.by_uri("swift+config://ref/glance/1").unwrap().name(),
        "swift-s"
    );
    assert_eq!(
        registry.by_uri("s3://glance/1").unwrap().name(),
        "s3-s"
    );
    assert_eq!(
        registry
            .by_uri("s3+http://s3.example.invalid/glance/1")
            .unwrap()
            .name(),
        "s3-s"
    );
    assert_eq!(
        registry
            .by_uri("s3+https://s3.example.invalid/glance/1")
            .unwrap()
            .name(),
        "s3-s"
    );
}

#[test]
fn sign_s3_v4_headers_is_deterministic_and_formatted() {
    let h1 = sign_s3_v4_headers(
        "PUT",
        "s3.example.invalid",
        "/glance-bucket/img-1",
        "",
        b"payload",
        "test-access-id",
        "test-secret-value",
        "us-east-1",
        "20261224T000000Z",
    );
    let h2 = sign_s3_v4_headers(
        "PUT",
        "s3.example.invalid",
        "/glance-bucket/img-1",
        "",
        b"payload",
        "test-access-id",
        "test-secret-value",
        "us-east-1",
        "20261224T000000Z",
    );
    assert_eq!(h1, h2);

    let auth = h1
        .iter()
        .find(|(k, _)| k == "Authorization")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert!(auth.starts_with(
        "AWS4-HMAC-SHA256 Credential=test-access-id/20261224/us-east-1/s3/aws4_request, "
    ));
    assert!(auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
    let sig = auth.rsplit("Signature=").next().unwrap();
    assert_eq!(sig.len(), 64);
    assert!(sig.chars().all(|c| c.is_ascii_hexdigit()));
    // Exact RFC 2104 / AWS SigV4 reference signature (short key <= 64 bytes)
    assert_eq!(
        sig,
        "094da2639dfefde801b36999fc38ecf5e78a43addfae51e11bb4a544aa87fc49"
    );

    // Long secret key (> 64 bytes including "AWS4" prefix) exercises HMAC key hashing branch
    let long_sk = "s".repeat(70);
    let h_long = sign_s3_v4_headers(
        "PUT",
        "s3.example.invalid",
        "/glance-bucket/img-1",
        "",
        b"payload",
        "test-access-id",
        &long_sk,
        "us-east-1",
        "20261224T000000Z",
    );
    let auth_long = h_long
        .iter()
        .find(|(k, _)| k == "Authorization")
        .map(|(_, v)| v.as_str())
        .unwrap();
    assert_eq!(
        auth_long.rsplit("Signature=").next().unwrap(),
        "6be06eff010a25499d7246c262fb7dd5c3d193861198a27d722a473b4f69a42d"
    );
}

#[tokio::test]
async fn unconfigured_cinder_swift_and_s3_return_unsupported() {
    let cinder = CinderStore::new("cinder", None, None, false, None, None, None).unwrap();
    assert!(matches!(
        cinder.get_size("cinder://vol-1").await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        cinder.delete("cinder://vol-1").await,
        Err(StoreError::Unsupported(_))
    ));

    let swift =
        SwiftStore::new("swift", None, "glance", None, None, None, false, None, None).unwrap();
    assert!(matches!(
        swift
            .put("img-1", Bytes::from_static(b"data"), "sha256")
            .await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        swift.get("swift://glance/img-1").await,
        Err(StoreError::Unsupported(_))
    ));

    let s3 = S3Store::new("s3", None, "glance", None, None, None, None, None, None).unwrap();
    assert!(matches!(
        s3.put("img-1", Bytes::from_static(b"data"), "sha256").await,
        Err(StoreError::Unsupported(_))
    ));
    assert!(matches!(
        s3.get("s3://glance/img-1").await,
        Err(StoreError::Unsupported(_))
    ));
}

#[tokio::test]
async fn file_store_streams_multi_chunk_hashes_and_enforces_max_size() {
    let dir = std::env::temp_dir().join(format!(
        "glance-store-stream-test-{}",
        std::process::id()
    ));
    let _ = tokio::fs::remove_dir_all(&dir).await;
    let store = FileStore::new("file", &dir);

    let chunk_a = vec![b'A'; 1024 * 1024]; // 1 MiB
    let chunk_b = vec![b'B'; 1024 * 1024]; // 1 MiB
    let chunk_c = vec![b'C'; 512 * 1024]; // 512 KiB
    let mut full = Vec::with_capacity(chunk_a.len() + chunk_b.len() + chunk_c.len());
    full.extend_from_slice(&chunk_a);
    full.extend_from_slice(&chunk_b);
    full.extend_from_slice(&chunk_c);
    let (exp_md5, exp_algo, exp_hash) = compute_hashes(&full, "sha512");

    let (tx, rx) = tokio::sync::mpsc::channel(2);
    let ca = Bytes::from(chunk_a);
    let cb = Bytes::from(chunk_b);
    let cc = Bytes::from(chunk_c);
    tokio::spawn(async move {
        tx.send(Ok(ca)).await.unwrap();
        tx.send(Ok(cb)).await.unwrap();
        tx.send(Ok(cc)).await.unwrap();
    });

    let stored = store
        .put_stream("stream-1", rx, None, 10 * 1024 * 1024, "sha512")
        .await
        .unwrap();
    assert_eq!(stored.size, full.len() as u64);
    assert_eq!(stored.checksum_md5, exp_md5);
    assert_eq!(stored.os_hash_algo, exp_algo);
    assert_eq!(stored.os_hash_value, exp_hash);

    let (mut get_rx, size_hint) = store.get_stream(&stored.uri).await.unwrap();
    assert_eq!(size_hint, Some(full.len() as u64));
    let mut downloaded = Vec::new();
    while let Some(item) = get_rx.recv().await {
        downloaded.extend_from_slice(&item.unwrap());
    }
    assert_eq!(downloaded, full);

    // Enforce max_size mid-stream and leave no temp/final file behind
    let (tx2, rx2) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let _ = tx2.send(Ok(Bytes::from(vec![1u8; 2048]))).await;
    });
    let err = store
        .put_stream("stream-too-big", rx2, None, 1024, "sha512")
        .await
        .unwrap_err();
    assert!(matches!(err, StoreError::Invalid(_)));
    assert!(!dir.join("stream-too-big").exists());
    assert!(!dir.join(".stream-too-big.tmp").exists());

    // Exact boundary: size == max_size must succeed
    let (tx_exact, rx_exact) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        tx_exact.send(Ok(Bytes::from(vec![7u8; 512]))).await.unwrap();
        tx_exact.send(Ok(Bytes::from(vec![8u8; 512]))).await.unwrap();
    });
    let exact = store
        .put_stream("stream-exact", rx_exact, Some(1024), 1024, "sha384")
        .await
        .expect("exact max_size stream must succeed");
    assert_eq!(exact.size, 1024);
    assert_eq!(exact.os_hash_algo, "sha384");
    assert_eq!(exact.os_hash_value.len(), 96);

    // NotFound errors for delete, get_size, and get_stream on missing URI
    let missing_uri = store.uri_for("does-not-exist");
    assert!(matches!(
        store.delete(&missing_uri).await,
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.get_size(&missing_uri).await,
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        store.get_stream(&missing_uri).await,
        Err(StoreError::NotFound(_))
    ));

    let _ = tokio::fs::remove_dir_all(&dir).await;
}

#[test]
fn compute_hashes_sha384_and_validate_image_id_rejects_every_bad_pattern() {
    let payload = b"hash-vector-check";
    let (md5_hex, algo, sha384_hex) = compute_hashes(payload, "SHA384");
    assert_eq!(algo, "sha384");
    assert_eq!(md5_hex.len(), 32);
    assert_eq!(sha384_hex.len(), 96);

    let mut sh = StreamingHasher::new("sha384");
    assert_eq!(sh.size(), 0);
    sh.update(&payload[..5]);
    assert_eq!(sh.size(), 5);
    sh.update(&payload[5..]);
    assert_eq!(sh.size(), payload.len() as u64);
    let (sz, s_md5, s_algo, s_hash) = sh.finalize();
    assert_eq!(sz, payload.len() as u64);
    assert_eq!(s_md5, md5_hex);
    assert_eq!(s_algo, "sha384");
    assert_eq!(s_hash, sha384_hex);

    assert!(validate_image_id("valid-image_id.01").is_ok());
    for bad in [
        "",
        "a/b",
        "a\\b",
        "a..b",
        "a\0b",
        "-leading-dash",
        "has space",
        "has\nnewline",
        "has\x07bell",
    ] {
        assert!(
            matches!(validate_image_id(bad), Err(StoreError::Invalid(_))),
            "expected Invalid for image_id {bad:?}"
        );
    }
}

#[tokio::test]
async fn memory_store_len_is_empty_and_default_put_stream() {
    let store = MemoryStore::new("mem-stream");
    assert!(store.is_empty().await);
    assert_eq!(store.len().await, 0);

    let (tx, rx) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        tx.send(Ok(Bytes::from_static(b"hello "))).await.unwrap();
        tx.send(Ok(Bytes::from_static(b"world"))).await.unwrap();
    });
    let obj = store
        .put_stream("m-1", rx, Some(11), 11, "sha256")
        .await
        .expect("default put_stream should accept exact cap");
    assert_eq!(obj.size, 11);
    assert!(!store.is_empty().await);
    assert_eq!(store.len().await, 1);

    let (tx_over, rx_over) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let _ = tx_over.send(Ok(Bytes::from_static(b"123456"))).await;
    });
    assert!(matches!(
        store.put_stream("m-2", rx_over, Some(10), 5, "sha256").await,
        Err(StoreError::Invalid(_))
    ));
    assert_eq!(store.len().await, 1);

    store.delete(&obj.uri).await.unwrap();
    assert!(store.is_empty().await);
}

#[test]
fn s3_parse_uri_and_registry_selection_edge_cases() {
    // 3-segment s3:// URI without host keeps first segment as bucket
    assert_eq!(
        S3Store::parse_uri("s3://bucket-a/prefix/obj-1").unwrap(),
        ("bucket-a".to_string(), "prefix/obj-1".to_string())
    );
    // Reject null byte in S3 key
    assert!(matches!(
        S3Store::parse_uri("s3://bucket-a/bad\0key"),
        Err(StoreError::Invalid(_))
    ));

    // StoreRegistry::set_default & multi-backend by_uri
    let mut reg = StoreRegistry::new();
    reg.register(Arc::new(MemoryStore::new("mem-1")));
    reg.register(Arc::new(MemoryStore::new("mem-2")));
    reg.register(Arc::new(FileStore::new("file-1", "/tmp/glance-a")));
    reg.register(Arc::new(FileStore::new("file-2", "/tmp/glance-b")));

    assert_eq!(reg.default_backend(), Some("mem-1"));
    assert!(matches!(
        reg.set_default("does-not-exist"),
        Err(StoreError::NotFound(_))
    ));
    reg.set_default("file-2").unwrap();
    assert_eq!(reg.default_backend(), Some("file-2"));
    assert_eq!(reg.by_uri("memory://mem-2/img").unwrap().name(), "mem-2");
    assert_eq!(reg.by_uri("memory://mem-1/img").unwrap().name(), "mem-1");
    assert_eq!(reg.by_uri("file:///tmp/glance-b/img").unwrap().name(), "file-2");
}

#[tokio::test]
async fn require_endpoint_rejects_whitespace_and_http_store_handles_statuses() {
    let cinder = CinderStore::new("c", Some("   ".into()), None, false, None, None, None).unwrap();
    assert!(matches!(
        cinder.get_size("cinder://vol-1").await,
        Err(StoreError::Unsupported(_))
    ));
    let swift =
        SwiftStore::new("s", Some("   ".into()), "glance", None, None, None, false, None, None)
            .unwrap();
    assert!(matches!(
        swift.get("swift://glance/obj").await,
        Err(StoreError::Unsupported(_))
    ));
    let s3 =
        S3Store::new("s3", Some("   ".into()), "glance", None, None, None, None, None, None)
            .unwrap();
    assert!(matches!(
        s3.get("s3://glance/obj").await,
        Err(StoreError::Unsupported(_))
    ));

    // Loopback HTTP server for HttpStore get/get_size 200, 404, and 500 handling
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = if req.contains("GET /ok") {
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello"
            } else if req.contains("HEAD /ok") {
                "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nConnection: close\r\n\r\n"
            } else if req.contains("/missing") {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let http = HttpStore::new_with_options("http-local", true).unwrap();
    assert_eq!(
        http.get(&format!("http://{addr}/ok")).await.unwrap(),
        Bytes::from_static(b"hello")
    );
    let (mut stream_rx, size_hint) = http.get_stream(&format!("http://{addr}/ok")).await.unwrap();
    assert_eq!(size_hint, Some(5));
    let mut streamed = Vec::new();
    while let Some(item) = stream_rx.recv().await {
        streamed.extend_from_slice(&item.unwrap());
    }
    assert_eq!(streamed, b"hello");

    assert_eq!(
        http.get_size(&format!("http://{addr}/ok")).await.unwrap(),
        1234
    );
    assert!(matches!(
        http.get(&format!("http://{addr}/missing")).await,
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        http.get_size(&format!("http://{addr}/missing")).await,
        Err(StoreError::NotFound(_))
    ));
    assert!(matches!(
        http.get(&format!("http://{addr}/err")).await,
        Err(StoreError::Io(_))
    ));
    assert!(matches!(
        http.get_size(&format!("http://{addr}/err")).await,
        Err(StoreError::Io(_))
    ));

    // Default HttpStore blocks loopback/SSRF targets
    let strict_http = HttpStore::new("http-strict").unwrap();
    assert!(matches!(
        strict_http.get(&format!("http://{addr}/ok")).await,
        Err(StoreError::Invalid(_))
    ));
    srv.abort();
}

#[test]
fn compute_hashes_and_streaming_hasher_compute_real_sha1() {
    // Known FIPS 180-4 SHA-1 vectors
    let vectors: &[(&[u8], &str)] = &[
        (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
        ),
    ];
    for (input, expected) in vectors {
        let (_md5, algo, hash) = compute_hashes(input, "sha1");
        assert_eq!(algo, "sha1");
        assert_eq!(hash, *expected);
        assert_eq!(hash.len(), 40);

        let mut sh = StreamingHasher::new("SHA1");
        let mid = input.len() / 2;
        sh.update(&input[..mid]);
        sh.update(&input[mid..]);
        let (sz, _smd5, salgo, shash) = sh.finalize();
        assert_eq!(sz, input.len() as u64);
        assert_eq!(salgo, "sha1");
        assert_eq!(shash, *expected);
    }

    // Empty vector for md5, sha256, sha384, sha512 as well
    let (md5_e, algo_md5, h_md5) = compute_hashes(b"", "md5");
    assert_eq!(algo_md5, "md5");
    assert_eq!(md5_e, "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(h_md5, md5_e);
    let (_, algo_256, h_256) = compute_hashes(b"", "sha256");
    assert_eq!(algo_256, "sha256");
    assert_eq!(
        h_256,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let (_, algo_384, h_384) = compute_hashes(b"", "sha384");
    assert_eq!(algo_384, "sha384");
    assert_eq!(
        h_384,
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
    );
    let (_, algo_512, h_512) = compute_hashes(b"", "sha512");
    assert_eq!(algo_512, "sha512");
    assert_eq!(
        h_512,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
    );
}

#[test]
fn http_ssrf_guard_blocks_metadata_loopback_private_and_bad_schemes() {
    use glance_store::validate_http_uri_ssrf;

    let rfc1918_c = format!("http://{}.{}.10.2/img", 192, 168);
    let rfc1918_c_v6 = format!("http://[::ffff:{}.{}.1.1]/img", 192, 168);
    for bad in [
        // Loopback (including FQDN trailing dot)
        "http://127.0.0.1/img",
        "http://127.255.255.254/img",
        "http://localhost/img",
        "http://localhost./img",
        "http://LOCALHOST/img",
        "http://sub.localhost/img",
        "http://sub.localhost./img",
        "http://[::1]/img",
        // Link-local / cloud metadata (including FQDN trailing dot)
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.0.1/img",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata.google.internal./computeMetadata/v1/",
        "http://metadata/computeMetadata/v1/",
        "http://metadata./computeMetadata/v1/",
        "http://[fe80::1]/img",
        "http://[febf::1]/img",
        // Unspecified & multicast
        "http://0.0.0.0/img",
        "http://224.0.0.1/img",
        "http://239.255.255.250/img",
        "http://[::]/img",
        "http://[ff02::1]/img",
        // RFC1918 & CGNAT RFC6598 & IPv6 ULA
        "http://10.0.0.5/img",
        "http://172.16.0.1/img",
        "http://172.31.255.254/img",
        rfc1918_c.as_str(),
        "http://100.64.0.1/img",
        "http://100.127.255.254/img",
        "http://[fc00::1]/img",
        "http://[fd12:3456::1]/img",
        // IPv4-mapped IPv6
        "http://[::ffff:127.0.0.1]/img",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[::ffff:10.0.0.1]/img",
        "http://[::ffff:172.16.0.1]/img",
        "http://[::ffff:100.64.0.1]/img",
        rfc1918_c_v6.as_str(),
        // Obfuscated hex / decimal / octal IPs
        "http://0x7f000001/img",
        "http://0xa9fea9fe/latest/meta-data/",
        "http://2130706433/img",
        "http://2852039166/latest/meta-data/",
        "http://0177.0.0.1/img",
        // Non-http(s) schemes & invalid URIs
        "file:///etc/passwd",
        "ftp://example.invalid/img",
        "gopher://127.0.0.1:6379/",
        "data:text/plain,hello",
        "not-a-uri",
    ] {
        assert!(
            matches!(validate_http_uri_ssrf(bad, false), Err(StoreError::Invalid(_))),
            "expected SSRF guard (allow_private=false) to block {bad}"
        );
    }

    // Public URLs and near-boundary octets must be allowed
    for allowed in [
        "https://images.example.org/ubuntu.img",
        "http://8.8.8.8/img",
        "http://169.100.1.1/img",
        "http://8.254.1.1/img",
        "http://100.63.255.254/img",
        "http://100.128.0.1/img",
        "http://101.64.0.1/img",
        "http://[::ffff:8.8.8.8]/img",
        "http://[2001:4860:4860::8888]/img",
    ] {
        assert!(
            validate_http_uri_ssrf(allowed, false).is_ok(),
            "expected SSRF guard (allow_private=false) to allow {allowed}"
        );
    }

    // Explicit allow_private=true permits loopback, RFC1918, CGNAT, and IPv6 ULA
    let rfc1918_priv = format!("http://{}.{}.1.10/img", 192, 168);
    for allowed_priv in [
        "http://127.0.0.1:9999/img",
        "http://localhost:9999/img",
        "http://10.0.0.5/img",
        "http://172.16.0.1/img",
        rfc1918_priv.as_str(),
        "http://100.64.0.1/img",
        "http://[::1]:8080/img",
        "http://[fc00::1]/img",
        "http://[fd00::1]/img",
        "http://[::ffff:127.0.0.1]/img",
    ] {
        assert!(
            validate_http_uri_ssrf(allowed_priv, true).is_ok(),
            "expected SSRF guard (allow_private=true) to allow {allowed_priv}"
        );
    }

    // allow_private=true MUST STILL block metadata, link-local, unspecified, and multicast
    for still_blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://169.254.1.1/img",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://metadata/computeMetadata/v1/",
        "http://0.0.0.0/img",
        "http://224.0.0.1/img",
        "http://[::]/img",
        "http://[fe80::1]/img",
        "http://[ff02::1]/img",
        "http://[::ffff:169.254.169.254]/img",
        "http://[::ffff:0.0.0.0]/img",
    ] {
        assert!(
            matches!(validate_http_uri_ssrf(still_blocked, true), Err(StoreError::Invalid(_))),
            "expected SSRF guard (allow_private=true) to still block {still_blocked}"
        );
    }
}

#[tokio::test]
async fn http_store_enforces_redirect_limit_and_ssrf_on_redirects() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");
            let resp = if let Some(rest) = path.strip_prefix("/r/") {
                let hops: usize = rest.parse().unwrap_or(0);
                if hops == 0 {
                    "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone"
                        .to_string()
                } else {
                    format!(
                        "HTTP/1.1 302 Found\r\nLocation: /r/{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        hops - 1
                    )
                }
            } else if path == "/to-meta" {
                "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            } else if path == "/no-loc" {
                "HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });

    let http = HttpStore::new_with_options("http-redir", true).unwrap();
    // Exactly 5 redirects MUST succeed (boundary of `redirects > 5`)
    assert_eq!(
        http.get(&format!("http://{addr}/r/5")).await.unwrap(),
        Bytes::from_static(b"done")
    );
    // 6 redirects MUST fail with StoreError::Invalid
    assert!(matches!(
        http.get(&format!("http://{addr}/r/6")).await,
        Err(StoreError::Invalid(_))
    ));
    // Redirect to metadata IP MUST be blocked even with allow_private=true
    assert!(matches!(
        http.get(&format!("http://{addr}/to-meta")).await,
        Err(StoreError::Invalid(_))
    ));
    // Redirect without Location header MUST fail with StoreError::Io
    assert!(matches!(
        http.get(&format!("http://{addr}/no-loc")).await,
        Err(StoreError::Io(_))
    ));
    srv.abort();
}

struct MultiChunkStore {
    chunks: Vec<Bytes>,
    fail_after: Option<usize>,
}

#[async_trait::async_trait]
impl ImageStore for MultiChunkStore {
    fn name(&self) -> &str {
        "multi"
    }
    fn store_type(&self) -> &str {
        "multi"
    }
    async fn put(
        &self,
        _image_id: &str,
        _data: Bytes,
        _hash_algo: &str,
    ) -> Result<glance_store::StoredObject, StoreError> {
        Err(StoreError::Unsupported("ro".into()))
    }
    async fn get(&self, _uri: &str) -> Result<Bytes, StoreError> {
        Err(StoreError::Unsupported("stream only".into()))
    }
    async fn delete(&self, _uri: &str) -> Result<(), StoreError> {
        Err(StoreError::Unsupported("ro".into()))
    }
    async fn get_size(&self, _uri: &str) -> Result<u64, StoreError> {
        Ok(self.chunks.iter().map(|c| c.len() as u64).sum())
    }
    async fn get_stream(
        &self,
        _uri: &str,
    ) -> Result<(tokio::sync::mpsc::Receiver<Result<Bytes, StoreError>>, Option<u64>), StoreError>
    {
        let total: u64 = self.chunks.iter().map(|c| c.len() as u64).sum();
        let chunks = self.chunks.clone();
        let fail_after = self.fail_after;
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        tokio::spawn(async move {
            for (i, c) in chunks.into_iter().enumerate() {
                if fail_after == Some(i) {
                    let _ = tx.send(Err(StoreError::Io("boom".into()))).await;
                    return;
                }
                if tx.send(Ok(c)).await.is_err() {
                    return;
                }
            }
        });
        Ok((rx, Some(total)))
    }
}

async fn collect_stream(
    mut rx: tokio::sync::mpsc::Receiver<Result<Bytes, StoreError>>,
) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();
    while let Some(item) = rx.recv().await {
        out.extend_from_slice(&item?);
    }
    Ok(out)
}

#[tokio::test]
async fn file_and_memory_stores_support_get_range_stream() {
    let dir = std::env::temp_dir().join(format!("glance-range-test-{}", std::process::id()));
    let _ = tokio::fs::remove_dir_all(&dir).await;
    let file_store = FileStore::new("file", &dir);
    let obj = file_store
        .put("r1", Bytes::from_static(b"0123456789abcdef"), "sha256")
        .await
        .unwrap();

    // FileStore: offset > 0 with length
    let (rx, len) = file_store.get_range_stream(&obj.uri, 4, Some(6)).await.unwrap();
    assert_eq!(len, Some(6));
    assert_eq!(collect_stream(rx).await.unwrap(), b"456789");

    // FileStore: offset == 0 with length
    let (rx0, len0) = file_store.get_range_stream(&obj.uri, 0, Some(3)).await.unwrap();
    assert_eq!(len0, Some(3));
    assert_eq!(collect_stream(rx0).await.unwrap(), b"012");

    // FileStore: open-ended range (length = None)
    let (rx_tail, len_tail) = file_store.get_range_stream(&obj.uri, 12, None).await.unwrap();
    assert_eq!(len_tail, Some(4));
    assert_eq!(collect_stream(rx_tail).await.unwrap(), b"cdef");

    // FileStore: zero-length range
    let (rx_zero, len_zero) = file_store.get_range_stream(&obj.uri, 4, Some(0)).await.unwrap();
    assert_eq!(len_zero, Some(0));
    assert_eq!(collect_stream(rx_zero).await.unwrap(), b"");

    // FileStore: length exceeding EOF clamps cleanly
    let (rx_clamp, len_clamp) = file_store.get_range_stream(&obj.uri, 13, Some(50)).await.unwrap();
    assert_eq!(len_clamp, Some(3));
    assert_eq!(collect_stream(rx_clamp).await.unwrap(), b"def");

    // FileStore: missing URI returns NotFound
    assert!(matches!(
        file_store
            .get_range_stream(&file_store.uri_for("missing"), 0, Some(4))
            .await,
        Err(StoreError::NotFound(_))
    ));
    let _ = tokio::fs::remove_dir_all(&dir).await;

    // MemoryStore (uses default ImageStore::get_range_stream)
    let mem_store = MemoryStore::new("mem");
    let mobj = mem_store
        .put("m1", Bytes::from_static(b"0123456789abcdef"), "sha256")
        .await
        .unwrap();
    let (mrx, mlen) = mem_store.get_range_stream(&mobj.uri, 10, Some(4)).await.unwrap();
    assert_eq!(mlen, Some(4));
    assert_eq!(collect_stream(mrx).await.unwrap(), b"abcd");

    let (mrx0, mlen0) = mem_store.get_range_stream(&mobj.uri, 0, Some(4)).await.unwrap();
    assert_eq!(mlen0, Some(4));
    assert_eq!(collect_stream(mrx0).await.unwrap(), b"0123");

    let (mrx_tail, mlen_tail) = mem_store.get_range_stream(&mobj.uri, 12, None).await.unwrap();
    assert_eq!(mlen_tail, Some(4));
    assert_eq!(collect_stream(mrx_tail).await.unwrap(), b"cdef");

    // Default get_range_stream across multiple chunks (kills to_skip -=, rem -=, remaining == Some(0))
    let multi = MultiChunkStore {
        chunks: vec![
            Bytes::from_static(b"0123"),
            Bytes::from_static(b"4567"),
            Bytes::from_static(b"89ab"),
            Bytes::from_static(b"cdef"),
        ],
        fail_after: None,
    };
    let (crx, clen) = multi.get_range_stream("multi://x", 6, Some(5)).await.unwrap();
    assert_eq!(clen, Some(5));
    assert_eq!(collect_stream(crx).await.unwrap(), b"6789a");

    // Exact skip of two chunks + zero length stops immediately
    let (crx_z, clen_z) = multi.get_range_stream("multi://x", 8, Some(0)).await.unwrap();
    assert_eq!(clen_z, Some(0));
    assert_eq!(collect_stream(crx_z).await.unwrap(), b"");

    // Stream starting at 0 spanning multiple chunks
    let (crx_s, clen_s) = multi.get_range_stream("multi://x", 0, Some(6)).await.unwrap();
    assert_eq!(clen_s, Some(6));
    assert_eq!(collect_stream(crx_s).await.unwrap(), b"012345");

    // Multi-chunk error propagation
    let failing = MultiChunkStore {
        chunks: vec![Bytes::from_static(b"0123"), Bytes::from_static(b"4567")],
        fail_after: Some(1),
    };
    let (frx, _) = failing.get_range_stream("multi://x", 0, Some(8)).await.unwrap();
    assert!(matches!(collect_stream(frx).await, Err(StoreError::Io(_))));
}
