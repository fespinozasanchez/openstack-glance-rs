use std::sync::Arc;

use bytes::Bytes;
use glance_store::{
    CinderStore, FileStore, HttpStore, ImageStore, MemoryStore, RbdCliStore, S3Store, StoreError,
    StoreRegistry, SwiftStore, compute_hashes, sign_s3_v4_headers,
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

    let _ = tokio::fs::remove_dir_all(&dir).await;
}
