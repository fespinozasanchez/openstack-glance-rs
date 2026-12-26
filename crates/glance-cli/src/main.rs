//! `glance-rs-manage` operational CLI for configuration, diagnostics, and DB checks.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use glance_cli::{ScrubReport, build_store_registry, scrub_image_locations};
use glance_config::GlanceConfig;
use glance_db::GlanceStore;
use glance_db::images::{
    check_schema_tables, list_pending_delete_images, mark_image_scrubbed, mark_location_scrubbed,
    restore_pending_delete_image,
};
use serde::Serialize;

#[derive(Debug, Parser)]
#[command(
    name = "glance-rs-manage",
    version,
    about = "Operational management CLI for glance-rs"
)]
struct Cli {
    /// Path to an OpenStack glance-api.conf INI file.
    #[arg(long, short, global = true, env = "GLANCE_CONFIG")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print version metadata as JSON.
    Version,
    /// Inspect configuration paths, store settings, and TLS setup.
    Doctor,
    /// Connect to MariaDB/Galera and run `SELECT 1`.
    DbCheck,
    /// Verify all 15 upstream Glance schema tables and report Alembic version.
    DbSync,
    /// Purge expired `pending_delete` images from configured stores (or restore one).
    Scrubber {
        /// Report actions without deleting backend objects or updating DB rows.
        #[arg(long)]
        dry_run: bool,
        /// Override `[DEFAULT] scrub_time` (seconds).
        #[arg(long)]
        scrub_time: Option<u64>,
        /// Maximum number of images to inspect per run.
        #[arg(long, default_value_t = 1000)]
        limit: i64,
        /// Restore a `pending_delete` image back to `active` instead of scrubbing.
        #[arg(long)]
        restore: Option<String>,
    },
}

#[derive(Serialize)]
struct VersionOutput<'a> {
    name: &'a str,
    version: &'a str,
    edition: &'a str,
}

#[derive(Serialize)]
struct DoctorCheck {
    name: String,
    ok: bool,
    detail: String,
}

fn load_config(path: Option<&Path>) -> Result<GlanceConfig, String> {
    let mut cfg = match path {
        Some(p) => GlanceConfig::from_file(p).map_err(|e| e.to_string())?,
        None => GlanceConfig::default(),
    };
    cfg.apply_env_overrides().map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn run_doctor(cfg: &GlanceConfig) -> (bool, Vec<DoctorCheck>) {
    let mut checks = Vec::new();
    let mut all_ok = true;

    match cfg.validate() {
        Ok(()) => checks.push(DoctorCheck {
            name: "config_validation".to_string(),
            ok: true,
            detail: "configuration is valid".to_string(),
        }),
        Err(e) => {
            all_ok = false;
            checks.push(DoctorCheck {
                name: "config_validation".to_string(),
                ok: false,
                detail: e.to_string(),
            });
        }
    }

    let datadir_exists = Path::new(&cfg.filesystem_store_datadir).exists();
    checks.push(DoctorCheck {
        name: "filesystem_store_datadir".to_string(),
        ok: datadir_exists,
        detail: format!(
            "{} ({})",
            cfg.filesystem_store_datadir,
            if datadir_exists { "exists" } else { "missing" }
        ),
    });

    let staging_exists = Path::new(&cfg.staging_dir).exists();
    checks.push(DoctorCheck {
        name: "staging_dir".to_string(),
        ok: staging_exists,
        detail: format!(
            "{} ({})",
            cfg.staging_dir,
            if staging_exists { "exists" } else { "missing" }
        ),
    });

    let stores_desc = if cfg.enabled_backends.is_empty() {
        format!("default={}", cfg.default_backend)
    } else {
        let items: Vec<String> = cfg
            .enabled_backends
            .iter()
            .map(|(n, k)| format!("{n}:{k}"))
            .collect();
        format!("default={}, backends=[{}]", cfg.default_backend, items.join(", "))
    };
    checks.push(DoctorCheck {
        name: "stores".to_string(),
        ok: true,
        detail: stores_desc,
    });

    let (tls_ok, tls_detail) = match (&cfg.tls_cert_file, &cfg.tls_key_file) {
        (Some(cert), Some(key)) => {
            let ok = Path::new(cert).exists() && Path::new(key).exists();
            (ok, format!("cert={cert}, key={key}, exists={ok}"))
        }
        (None, None) => (true, "TLS not configured (plain HTTP)".to_string()),
        _ => (false, "TLS cert and key must both be configured".to_string()),
    };
    if !tls_ok {
        all_ok = false;
    }
    checks.push(DoctorCheck {
        name: "tls".to_string(),
        ok: tls_ok,
        detail: tls_detail,
    });

    (all_ok, checks)
}

#[tokio::main]
async fn main() -> ExitCode {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cli = Cli::parse();

    match cli.command {
        Commands::Version => {
            let out = VersionOutput {
                name: env!("CARGO_PKG_NAME"),
                version: env!("CARGO_PKG_VERSION"),
                edition: "2024",
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).expect("serialize version")
            );
            ExitCode::SUCCESS
        }
        Commands::Doctor => {
            let cfg = match load_config(cli.config.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("failed to load config: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let (all_ok, checks) = run_doctor(&cfg);
            let report = serde_json::json!({
                "ok": all_ok,
                "checks": checks,
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&report).expect("serialize doctor report")
            );
            if all_ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Commands::DbCheck => {
            let cfg = match load_config(cli.config.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("failed to load config: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if cfg.database_url.trim().is_empty() {
                eprintln!("database_url is not configured");
                return ExitCode::FAILURE;
            }
            let ca = cfg.database_ssl_ca.as_deref().map(Path::new);
            let store = match GlanceStore::connect(
                &cfg.database_url,
                ca,
                cfg.database_max_connections,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("database connection failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match store.ping().await {
                Ok(()) => {
                    println!("{}", serde_json::json!({ "ok": true, "ping": "ok" }));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("database ping failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::DbSync => {
            let cfg = match load_config(cli.config.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("failed to load config: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if cfg.database_url.trim().is_empty() {
                eprintln!("database_url is not configured");
                return ExitCode::FAILURE;
            }
            let ca = cfg.database_ssl_ca.as_deref().map(Path::new);
            let store = match GlanceStore::connect(
                &cfg.database_url,
                ca,
                cfg.database_max_connections,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("database connection failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match check_schema_tables(store.pool()).await {
                Ok((missing, version)) => {
                    let ok = missing.is_empty();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "ok": ok,
                            "alembic_version": version,
                            "missing_tables": missing,
                        }))
                        .unwrap_or_default()
                    );
                    if ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("schema check failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Commands::Scrubber {
            dry_run,
            scrub_time,
            limit,
            restore,
        } => {
            let cfg = match load_config(cli.config.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("failed to load config: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if cfg.database_url.trim().is_empty() {
                eprintln!("database_url is not configured");
                return ExitCode::FAILURE;
            }
            let ca = cfg.database_ssl_ca.as_deref().map(Path::new);
            let db = match GlanceStore::connect(
                &cfg.database_url,
                ca,
                cfg.database_max_connections,
            )
            .await
            {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("database connection failed: {e}");
                    return ExitCode::FAILURE;
                }
            };

            if let Some(image_id) = restore {
                match restore_pending_delete_image(db.pool(), &image_id).await {
                    Ok(()) => {
                        println!(
                            "{}",
                            serde_json::json!({ "ok": true, "restored": image_id })
                        );
                        return ExitCode::SUCCESS;
                    }
                    Err(e) => {
                        eprintln!("failed to restore image '{image_id}': {e}");
                        return ExitCode::FAILURE;
                    }
                }
            }

            let effective_scrub_time = scrub_time.unwrap_or(cfg.scrub_time);
            let pending = match list_pending_delete_images(db.pool(), effective_scrub_time, limit).await
            {
                Ok(rows) => rows,
                Err(e) => {
                    eprintln!("failed to list pending_delete images: {e}");
                    return ExitCode::FAILURE;
                }
            };

            let stores = build_store_registry(&cfg);
            let mut report = ScrubReport {
                dry_run,
                scanned_images: pending.len(),
                ..Default::default()
            };

            for (img, locs) in &pending {
                let img_report = scrub_image_locations(&stores, &img.id, locs, dry_run).await;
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

            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            );
            if report.failed_images == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
