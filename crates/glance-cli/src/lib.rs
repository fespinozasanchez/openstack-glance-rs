//! Shared helpers for `glance-rs-manage` (`scrubber` and store registry construction).

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use glance_config::GlanceConfig;
use glance_db::images::{list_pending_delete_images, mark_image_scrubbed, mark_location_scrubbed};
use glance_db::{GlanceStore, LocationView};
use glance_store::{
    CinderStore, FileStore, HttpStore, RbdCliStore, S3Store, StoreError, StoreRegistry, SwiftStore,
};
use serde::Serialize;

/// Outcome of scrubbing a single `pending_delete` image across its locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScrubImageReport {
    pub image_id: String,
    pub locations_deleted: Vec<i32>,
    pub locations_missing: Vec<i32>,
    pub locations_failed: Vec<(i32, String)>,
    pub finalized: bool,
}

/// Summary report emitted by a scrubber run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ScrubReport {
    pub dry_run: bool,
    pub scanned_images: usize,
    pub finalized_images: usize,
    pub failed_images: usize,
    pub images: Vec<ScrubImageReport>,
}

/// Build a [`StoreRegistry`] from [`GlanceConfig`] matching `glance-rs` backend wiring.
pub fn build_store_registry(cfg: &GlanceConfig) -> StoreRegistry {
    let mut registry = StoreRegistry::new();

    if cfg.enabled_backends.is_empty() {
        registry.register(Arc::new(FileStore::new(
            &cfg.default_backend,
            &cfg.filesystem_store_datadir,
        )));
        return registry;
    }

    for (name, kind) in &cfg.enabled_backends {
        let section = cfg.backend_configs.get(&name.to_ascii_lowercase());
        let opt = |key: &str| -> Option<String> {
            section
                .and_then(|m| m.get(key))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        let opt_bool = |key: &str| -> bool {
            opt(key)
                .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes" | "on"))
                .unwrap_or(false)
        };
        let opt_u64 = |key: &str| -> Option<u64> { opt(key).and_then(|v| v.parse::<u64>().ok()) };

        match kind.as_str() {
            "file" => {
                let datadir = opt("filesystem_store_datadir")
                    .unwrap_or_else(|| cfg.filesystem_store_datadir.clone());
                registry.register(Arc::new(FileStore::new(name, datadir)));
            }
            "http" => {
                if let Ok(http) = HttpStore::new_with_options(name, opt_bool("http_allow_private_ips"))
                {
                    registry.register(Arc::new(http));
                }
            }
            "rbd" => {
                let pool = opt("rbd_store_pool").unwrap_or_else(|| cfg.rbd_store_pool.clone());
                let user = opt("rbd_store_user").or_else(|| cfg.rbd_store_user.clone());
                let conf_str = opt("rbd_store_ceph_conf")
                    .unwrap_or_else(|| cfg.rbd_store_ceph_conf.clone());
                let conf_path = if conf_str.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(conf_str))
                };
                registry.register(Arc::new(RbdCliStore::new(name, pool, user, conf_path)));
            }
            "cinder" => {
                if let Ok(store) = CinderStore::new(
                    name,
                    opt("cinder_endpoint"),
                    opt("cinder_volume_type"),
                    opt_bool("cinder_use_multipath"),
                    opt("cinder_catalog_info"),
                    opt("cinder_ca_certificates_file").or_else(|| opt("ca_file")),
                    opt("cinder_auth_token"),
                ) {
                    registry.register(Arc::new(store));
                }
            }
            "swift" => {
                let container =
                    opt("swift_store_container").unwrap_or_else(|| "glance".to_string());
                if let Ok(mut store) = SwiftStore::new(
                    name,
                    opt("swift_store_endpoint").or_else(|| opt("endpoint")),
                    container,
                    opt("swift_store_auth_address"),
                    opt("swift_store_user"),
                    opt("swift_store_key"),
                    opt_bool("swift_store_multi_tenant"),
                    opt("swift_store_cacert").or_else(|| opt("ca_file")),
                    opt("swift_store_auth_token"),
                ) {
                    if let (Some(sz), Some(cs)) = (
                        opt_u64("swift_store_large_object_size"),
                        opt_u64("swift_store_large_object_chunk_size"),
                    ) {
                        store = store.with_large_object_config(sz, cs);
                    }
                    store = store.with_keystone_scope(
                        opt("swift_store_project_name"),
                        opt("swift_store_project_domain_name"),
                        opt("swift_store_user_domain_name"),
                    );
                    registry.register(Arc::new(store));
                }
            }
            "s3" => {
                let bucket = opt("s3_store_bucket").unwrap_or_else(|| "glance".to_string());
                if let Ok(store) = S3Store::new(
                    name,
                    opt("s3_store_host").or_else(|| opt("endpoint")),
                    bucket,
                    opt("s3_store_access_key"),
                    opt("s3_store_secret_key"),
                    opt("s3_store_region").or_else(|| opt("s3_store_region_name")),
                    opt_u64("s3_store_large_object_size"),
                    opt_u64("s3_store_large_object_chunk_size"),
                    opt("s3_store_cacert").or_else(|| opt("ca_file")),
                ) {
                    registry.register(Arc::new(store));
                }
            }
            _ => {}
        }
    }

    let _ = registry.set_default(&cfg.default_backend);
    registry
}

/// Extract optional store backend name from a location's JSON `meta_data`.
pub fn location_store_name(meta_data: Option<&str>) -> Option<String> {
    let raw = meta_data?;
    let val: serde_json::Value = serde_json::from_str(raw).ok()?;
    val.get("store")
        .and_then(serde_json::Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Purge all `pending_delete` locations of a single image through `stores`.
///
/// Matches upstream `glance/scrubber.py` semantics:
/// - `StoreError::NotFound` is treated as already purged (marks DB location deleted).
/// - Any other store error leaves the image in `pending_delete` so a later run retries.
/// - When `dry_run` is `true`, no store deletes are executed.
pub async fn scrub_image_locations(
    stores: &StoreRegistry,
    image_id: &str,
    locations: &[LocationView],
    dry_run: bool,
) -> ScrubImageReport {
    let mut report = ScrubImageReport {
        image_id: image_id.to_string(),
        locations_deleted: Vec::new(),
        locations_missing: Vec::new(),
        locations_failed: Vec::new(),
        finalized: false,
    };

    for loc in locations {
        if dry_run {
            report.locations_deleted.push(loc.id);
            continue;
        }
        let store_res = match location_store_name(loc.meta_data.as_deref()) {
            Some(name) => stores.get(&name).or_else(|_| stores.by_uri(&loc.value)),
            None => stores.by_uri(&loc.value),
        };
        let store = match store_res {
            Ok(s) => s,
            Err(e) => {
                report.locations_failed.push((loc.id, e.to_string()));
                continue;
            }
        };
        match store.delete(&loc.value).await {
            Ok(()) => report.locations_deleted.push(loc.id),
            Err(StoreError::NotFound(_)) => report.locations_missing.push(loc.id),
            Err(e) => report.locations_failed.push((loc.id, e.to_string())),
        }
    }

    report.finalized = report.locations_failed.is_empty();
    report
}

/// Execute a single scrubber pass against `db` and `stores`.
pub async fn run_scrubber_pass(
    db: &GlanceStore,
    stores: &StoreRegistry,
    scrub_time: u64,
    limit: i64,
    dry_run: bool,
) -> Result<ScrubReport, String> {
    let pending = list_pending_delete_images(db.pool(), scrub_time, limit)
        .await
        .map_err(|e| format!("failed to list pending_delete images: {e}"))?;

    let mut report = ScrubReport {
        dry_run,
        scanned_images: pending.len(),
        ..Default::default()
    };

    for (img, locs) in &pending {
        let img_report = scrub_image_locations(stores, &img.id, locs, dry_run).await;
        if !dry_run {
            for loc_id in img_report
                .locations_deleted
                .iter()
                .chain(img_report.locations_missing.iter())
            {
                if let Err(e) = mark_location_scrubbed(db.pool(), &img.id, *loc_id).await {
                    eprintln!(
                        "failed marking location {loc_id} scrubbed for '{}': {e}",
                        img.id
                    );
                }
            }
            if img_report.finalized
                && let Err(e) = mark_image_scrubbed(db.pool(), &img.id).await
            {
                eprintln!("failed marking image '{}' scrubbed: {e}", img.id);
            }
        }
        if img_report.finalized {
            report.finalized_images += 1;
        } else {
            report.failed_images += 1;
        }
        report.images.push(img_report);
    }

    Ok(report)
}

/// Validate mutual-exclusion rules for scrubber CLI flags (matching upstream).
pub fn validate_scrubber_flags(daemon: bool, has_restore: bool) -> Result<(), &'static str> {
    if daemon && has_restore {
        return Err("the --restore and --daemon options cannot be used together");
    }
    Ok(())
}

/// Run the scrubber daemon loop until `shutdown` resolves.
///
/// Executes one pass immediately, then sleeps `wakeup_time` between subsequent
/// passes while waking promptly when `shutdown` completes. Returns total passes run.
pub async fn run_scrubber_daemon<F, Fut, S>(
    wakeup_time: Duration,
    shutdown: S,
    mut on_pass: F,
) -> usize
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
    S: Future<Output = ()>,
{
    let mut passes = 0usize;
    tokio::pin!(shutdown);

    loop {
        passes += 1;
        on_pass().await;

        tokio::select! {
            biased;
            _ = &mut shutdown => {
                break;
            }
            _ = tokio::time::sleep(wakeup_time) => {}
        }
    }

    passes
}
