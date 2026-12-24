use std::sync::Arc;

use bytes::Bytes;
use glance_store::{
    FileStore, HttpStore, ImageStore, MemoryStore, RbdCliStore, StoreError, StoreRegistry,
    compute_hashes,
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
        registry.by_uri("swift://container/obj"),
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
