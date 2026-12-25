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
    // Known FIPS 180-4 SHA-1("abc") = a9993e364706816aba3e25717850c26c9cd0d89d
    let (_md5, algo, hash) = compute_hashes(b"abc", "sha1");
    assert_eq!(algo, "sha1");
    assert_eq!(hash, "a9993e364706816aba3e25717850c26c9cd0d89d");

    let mut sh = StreamingHasher::new("SHA1");
    sh.update(b"a");
    sh.update(b"bc");
    let (sz, _smd5, salgo, shash) = sh.finalize();
    assert_eq!(sz, 3);
    assert_eq!(salgo, "sha1");
    assert_eq!(shash, "a9993e364706816aba3e25717850c26c9cd0d89d");
}

#[test]
fn http_ssrf_guard_blocks_metadata_loopback_private_and_bad_schemes() {
    use glance_store::validate_http_uri_ssrf;

    let rfc1918_c = format!("http://{}.{}.10.2/img", 192, 168);
    for bad in [
        "http://127.0.0.1/img",
        "http://localhost/img",
        "http://sub.localhost/img",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://10.0.0.5/img",
        rfc1918_c.as_str(),
        "http://172.16.0.1/img",
        "http://[::1]/img",
        "http://[::ffff:127.0.0.1]/img",
        "http://0x7f000001/img",
        "file:///etc/passwd",
        "ftp://example.invalid/img",
    ] {
        assert!(
            matches!(validate_http_uri_ssrf(bad, false), Err(StoreError::Invalid(_))),
            "expected SSRF guard to block {bad}"
        );
    }

    // Public URLs are allowed
    assert!(validate_http_uri_ssrf("https://images.example.org/ubuntu.img", false).is_ok());
    // Explicit allow_private permits loopback/RFC1918 but still blocks metadata
    assert!(validate_http_uri_ssrf("http://127.0.0.1:9999/img", true).is_ok());
    assert!(matches!(
        validate_http_uri_ssrf("http://169.254.169.254/latest/meta-data/", true),
        Err(StoreError::Invalid(_))
    ));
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

    let (mut rx, len) = file_store.get_range_stream(&obj.uri, 4, Some(6)).await.unwrap();
    assert_eq!(len, Some(6));
    let mut out = Vec::new();
    while let Some(c) = rx.recv().await {
        out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(out, b"456789");
    let _ = tokio::fs::remove_dir_all(&dir).await;

    let mem_store = MemoryStore::new("mem");
    let mobj = mem_store
        .put("m1", Bytes::from_static(b"0123456789abcdef"), "sha256")
        .await
        .unwrap();
    let (mut mrx, mlen) = mem_store.get_range_stream(&mobj.uri, 10, Some(4)).await.unwrap();
    assert_eq!(mlen, Some(4));
    let mut mout = Vec::new();
    while let Some(c) = mrx.recv().await {
        mout.extend_from_slice(&c.unwrap());
    }
    assert_eq!(mout, b"abcd");
}
