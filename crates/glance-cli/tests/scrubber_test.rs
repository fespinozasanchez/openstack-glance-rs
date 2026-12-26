use std::sync::Arc;

use bytes::Bytes;
use chrono::Utc;
use glance_cli::{build_store_registry, location_store_name, scrub_image_locations};
use glance_config::GlanceConfig;
use glance_db::LocationView;
use glance_store::{HttpStore, ImageStore, MemoryStore, StoreRegistry};

fn mk_loc(id: i32, image_id: &str, value: &str, store: Option<&str>) -> LocationView {
    let now = Utc::now().naive_utc();
    LocationView {
        id,
        image_id: image_id.to_string(),
        value: value.to_string(),
        created_at: now,
        updated_at: Some(now),
        deleted_at: None,
        deleted: false,
        meta_data: store.map(|s| format!(r#"{{"store":"{s}"}}"#)),
        status: "pending_delete".to_string(),
    }
}

#[test]
fn parses_location_store_name_from_metadata() {
    assert_eq!(
        location_store_name(Some(r#"{"store":"ceph-fast"}"#)).as_deref(),
        Some("ceph-fast")
    );
    assert_eq!(location_store_name(Some(r#"{"store":""}"#)), None);
    assert_eq!(location_store_name(Some(r#"{"other":"x"}"#)), None);
    assert_eq!(location_store_name(Some("not-json")), None);
    assert_eq!(location_store_name(None), None);
}

#[tokio::test]
async fn scrubber_deletes_objects_handles_not_found_and_preserves_failures() {
    let mem = Arc::new(MemoryStore::new("mem1"));
    let stored = mem
        .put("img-1", Bytes::from_static(b"purge-me"), "sha256")
        .await
        .expect("seed mem object");

    let mut registry = StoreRegistry::new();
    registry.register(mem.clone());
    registry.register(Arc::new(HttpStore::new("http-ro").unwrap()));

    // Dry-run must NOT delete stored object
    let locs_ok = vec![
        mk_loc(1, "img-1", &stored.uri, Some("mem1")),
        mk_loc(2, "img-1", "memory://mem1/already-gone", Some("mem1")),
    ];
    let dry = scrub_image_locations(&registry, "img-1", &locs_ok, true).await;
    assert!(dry.finalized);
    assert_eq!(mem.len().await, 1);

    // Real scrub deletes existing object AND treats missing object as finalized
    let report = scrub_image_locations(&registry, "img-1", &locs_ok, false).await;
    assert!(report.finalized);
    assert_eq!(report.locations_deleted, vec![1]);
    assert_eq!(report.locations_missing, vec![2]);
    assert!(report.locations_failed.is_empty());
    assert_eq!(mem.len().await, 0);

    // Read-only store error (Unsupported) MUST leave image unfinalized
    let locs_fail = vec![mk_loc(3, "img-2", "http://example.invalid/img", Some("http-ro"))];
    let fail_report = scrub_image_locations(&registry, "img-2", &locs_fail, false).await;
    assert!(!fail_report.finalized);
    assert_eq!(fail_report.locations_failed.len(), 1);
}

#[test]
fn build_store_registry_wires_configured_backends() {
    let ini = r#"
[DEFAULT]
enabled_backends = fs1:file, s3_b:s3, sw1:swift, ci1:cinder, rbd1:rbd, h1:http

[glance_store]
default_backend = fs1

[fs1]
filesystem_store_datadir = /tmp/glance-cli-test-fs

[s3_b]
s3_store_host = https://s3.example.invalid
s3_store_bucket = glance-bucket

[sw1]
swift_store_endpoint = https://swift.example.invalid/v1/a
swift_store_container = glance
swift_store_large_object_size = 1048576
swift_store_large_object_chunk_size = 524288

[ci1]
cinder_endpoint = https://cinder.example.invalid/v3

[rbd1]
rbd_store_pool = images
"#;
    let cfg = GlanceConfig::from_str_ini(ini).expect("parse ini");
    let reg = build_store_registry(&cfg);
    assert_eq!(reg.default_backend(), Some("fs1"));
    assert_eq!(reg.list_stores().len(), 6);
}

#[test]
fn validate_scrubber_flags_rejects_daemon_with_restore() {
    use glance_cli::validate_scrubber_flags;

    assert!(validate_scrubber_flags(false, false).is_ok());
    assert!(validate_scrubber_flags(true, false).is_ok());
    assert!(validate_scrubber_flags(false, true).is_ok());
    assert!(validate_scrubber_flags(true, true).is_err());
}

#[tokio::test]
async fn scrubber_daemon_runs_multiple_passes_and_stops_promptly_on_shutdown() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use glance_cli::run_scrubber_daemon;
    use tokio::sync::Notify;

    let count = Arc::new(AtomicUsize::new(0));
    let shutdown = Arc::new(Notify::new());
    let shutdown_wait = shutdown.clone();
    let count_cb = count.clone();

    let start = Instant::now();
    let passes = run_scrubber_daemon(
        Duration::from_millis(25),
        async move {
            shutdown_wait.notified().await;
        },
        move || {
            let count_inner = count_cb.clone();
            let shutdown_trigger = shutdown.clone();
            async move {
                let n = count_inner.fetch_add(1, Ordering::SeqCst) + 1;
                if n >= 3 {
                    shutdown_trigger.notify_one();
                }
            }
        },
    )
    .await;

    assert_eq!(passes, 3);
    assert_eq!(count.load(Ordering::SeqCst), 3);
    assert!(start.elapsed() < Duration::from_secs(2));

    // Verify shutdown interrupts a long wakeup_time immediately
    let long_start = Instant::now();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let _ = tx.send(());
    });
    let one_pass = run_scrubber_daemon(
        Duration::from_secs(60),
        async move {
            let _ = rx.await;
        },
        || async {},
    )
    .await;
    assert_eq!(one_pass, 1);
    assert!(long_start.elapsed() < Duration::from_secs(2));
}

#[test]
fn cli_scrubber_rejects_daemon_and_restore_together() {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_glance-rs-manage"))
        .args(["scrubber", "-D", "--wakeup-time", "5", "--restore", "img-1"])
        .output()
        .expect("run glance-rs-manage scrubber -D --restore");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("cannot be used together"));
}
