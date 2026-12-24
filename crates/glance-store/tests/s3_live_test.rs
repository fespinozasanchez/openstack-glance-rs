use bytes::Bytes;
use glance_store::{ImageStore, S3Store, compute_hashes};

#[tokio::test]
async fn live_s3_put_head_get_delete_when_configured() {
    let (Ok(endpoint), Ok(bucket), Ok(ak), Ok(sk)) = (
        std::env::var("S3_TEST_ENDPOINT"),
        std::env::var("S3_TEST_BUCKET"),
        std::env::var("S3_TEST_ACCESS_KEY"),
        std::env::var("S3_TEST_SECRET_KEY"),
    ) else {
        // Skipped cleanly when no live S3 endpoint env vars are provided.
        return;
    };

    let region = std::env::var("S3_TEST_REGION").ok();
    let store = S3Store::new(
        "s3-live",
        Some(endpoint),
        bucket,
        Some(ak),
        Some(sk),
        region,
        None,
        None,
        None,
    )
    .expect("build S3Store");

    let payload = Bytes::from_static(b"glance-rs live S3 SigV4 verification payload 2026.2!");
    let (want_md5, want_algo, want_sha) = compute_hashes(&payload, "sha512");
    let img_id = format!("e2e-{}", chrono::Utc::now().timestamp_millis());

    let stored = store
        .put(&img_id, payload.clone(), "sha512")
        .await
        .expect("S3 PUT");
    assert_eq!(stored.size, payload.len() as u64);
    assert_eq!(stored.checksum_md5, want_md5);
    assert_eq!(stored.os_hash_algo, want_algo);
    assert_eq!(stored.os_hash_value, want_sha);

    let size = store.get_size(&stored.uri).await.expect("S3 HEAD get_size");
    assert_eq!(size, payload.len() as u64);

    let got = store.get(&stored.uri).await.expect("S3 GET");
    assert_eq!(got, payload);

    store.delete(&stored.uri).await.expect("S3 DELETE");

    let after = store.get(&stored.uri).await;
    assert!(after.is_err(), "expected error after DELETE, got {after:?}");
}
