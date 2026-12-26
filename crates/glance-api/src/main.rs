//! `glance-rs` HTTP/HTTPS server entrypoint with graceful SIGTERM/SIGINT shutdown.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use glance_api::{AppState, PropertyProtectionFormat, PropertyProtections, build_app};
use glance_auth::{KeystoneHttpValidator, StaticTokenValidator, TokenValidator};
use glance_config::GlanceConfig;
use glance_db::GlanceStore;
use glance_notify::{EventPublisher, LoggingPublisher, NoopPublisher, RabbitMqPublisher};
use glance_policy::PolicyEnforcer;
use glance_store::{
    CinderStore, FileStore, HttpStore, RbdCliStore, S3Store, StoreRegistry, SwiftStore,
};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(name = "glance-rs", version, about = "OpenStack Glance v2 API server in Rust")]
struct Cli {
    /// Path to an OpenStack glance-api.conf INI file.
    #[arg(long, short, env = "GLANCE_CONFIG")]
    config: Option<PathBuf>,
}

fn build_store_registry(cfg: &GlanceConfig) -> StoreRegistry {
    let mut registry = StoreRegistry::new();

    if cfg.enabled_backends.is_empty() {
        let fs = Arc::new(FileStore::new(
            &cfg.default_backend,
            &cfg.filesystem_store_datadir,
        ));
        registry.register(fs);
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
                let allow_private = opt_bool("http_allow_private_ips");
                match HttpStore::new_with_options(name, allow_private) {
                    Ok(http) => registry.register(Arc::new(http)),
                    Err(err) => {
                        tracing::warn!(backend = %name, error = %err, "failed to initialize http store");
                    }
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
            "cinder" => match CinderStore::new(
                name,
                opt("cinder_endpoint"),
                opt("cinder_volume_type"),
                opt_bool("cinder_use_multipath"),
                opt("cinder_catalog_info"),
                opt("cinder_ca_certificates_file").or_else(|| opt("ca_file")),
                opt("cinder_auth_token"),
            ) {
                Ok(store) => registry.register(Arc::new(store)),
                Err(err) => {
                    tracing::warn!(backend = %name, error = %err, "failed to initialize cinder store");
                }
            },
            "swift" => {
                let container = opt("swift_store_container").unwrap_or_else(|| "glance".to_string());
                match SwiftStore::new(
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
                    Ok(mut store) => {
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
                    Err(err) => {
                        tracing::warn!(backend = %name, error = %err, "failed to initialize swift store");
                    }
                }
            }
            "s3" => {
                let bucket = opt("s3_store_bucket").unwrap_or_else(|| "glance".to_string());
                match S3Store::new(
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
                    Ok(store) => registry.register(Arc::new(store)),
                    Err(err) => {
                        tracing::warn!(backend = %name, error = %err, "failed to initialize s3 store");
                    }
                }
            }
            other => {
                tracing::warn!(backend = %name, kind = %other, "skipping unsupported store backend");
            }
        }
    }

    let _ = registry.set_default(&cfg.default_backend);
    registry
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received, draining connections");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = match cli.config {
        Some(path) => GlanceConfig::from_file(path)?,
        None => GlanceConfig::default(),
    };
    cfg.apply_env_overrides()?;
    cfg.validate()?;

    let addr: SocketAddr = cfg.bind_addr.parse()?;

    let db = if !cfg.database_url.trim().is_empty() {
        let ca_path = cfg.database_ssl_ca.as_deref().map(Path::new);
        Some(GlanceStore::connect(&cfg.database_url, ca_path, cfg.database_max_connections).await?)
    } else {
        tracing::warn!("database_url is empty; starting without MariaDB connection pool");
        None
    };

    let validator: Arc<dyn TokenValidator> = match &cfg.keystone_auth_url {
        Some(auth_url) => Arc::new(KeystoneHttpValidator::new(
            auth_url,
            cfg.keystone_ssl_ca.as_deref(),
            cfg.token_cache_ttl_secs,
        )?),
        None => {
            tracing::warn!(
                "keystone_auth_url is unset; using empty fail-closed token validator"
            );
            Arc::new(StaticTokenValidator::new())
        }
    };

    let policy = Arc::new(PolicyEnforcer::from_file(
        cfg.policy_file.as_deref().map(Path::new),
    )?);

    let property_protections = if let Some(pp_path) = cfg.property_protection_file.as_deref() {
        let fmt = PropertyProtectionFormat::parse(&cfg.property_protection_rule_format)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let pp = PropertyProtections::from_file(Path::new(pp_path), fmt)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        Arc::new(pp)
    } else {
        Arc::new(PropertyProtections::allow_all())
    };

    let notifier: Arc<dyn EventPublisher> = match cfg.notification_driver.as_deref() {
        Some("noop") => Arc::new(NoopPublisher),
        Some("log") => Arc::new(LoggingPublisher),
        Some("messagingv2") | Some("messaging") => match cfg.transport_url.as_deref() {
            Some(url) => Arc::new(RabbitMqPublisher::from_transport_url(
                url,
                cfg.notification_exchange.clone(),
                cfg.notification_topics.clone(),
                format!("image.{}", cfg.worker_id),
            )),
            None => {
                tracing::warn!(
                    "notification driver is messagingv2 but transport_url is unset; falling back to LoggingPublisher"
                );
                Arc::new(LoggingPublisher)
            }
        },
        _ => match cfg.transport_url.as_deref() {
            Some(url) => Arc::new(RabbitMqPublisher::from_transport_url(
                url,
                cfg.notification_exchange.clone(),
                cfg.notification_topics.clone(),
                format!("image.{}", cfg.worker_id),
            )),
            None => Arc::new(LoggingPublisher),
        },
    };

    let stores = Arc::new(build_store_registry(&cfg));
    let state = AppState::new(
        Arc::new(cfg.clone()),
        db,
        stores,
        validator,
        policy,
        notifier,
    )
    .with_property_protections(property_protections);
    let app = build_app(state);

    if let (Some(cert), Some(key)) = (&cfg.tls_cert_file, &cfg.tls_key_file) {
        #[allow(deprecated)]
        #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
        let tls_config = RustlsConfig::from_pem_file(cert, key).await?;
        let handle = axum_server::Handle::new();
        let shutdown_handle = handle.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            shutdown_handle.graceful_shutdown(Some(Duration::from_secs(5)));
        });
        tracing::info!(%addr, "starting glance-rs HTTPS server");
        axum_server::bind_rustls(addr, tls_config)
            .handle(handle)
            .serve(app.into_make_service())
            .await?;
    } else {
        let listener = TcpListener::bind(addr).await?;
        tracing::info!(%addr, "starting glance-rs HTTP server");
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await?;
    }

    Ok(())
}
