//! `glance-rs` HTTP/HTTPS server entrypoint with graceful SIGTERM/SIGINT shutdown.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum_server::tls_rustls::RustlsConfig;
use clap::Parser;
use glance_api::{AppState, build_app};
use glance_auth::{KeystoneHttpValidator, StaticTokenValidator, TokenValidator};
use glance_config::GlanceConfig;
use glance_db::GlanceStore;
use glance_notify::LoggingPublisher;
use glance_policy::PolicyEnforcer;
use glance_store::{FileStore, HttpStore, RbdCliStore, StoreRegistry};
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
        match kind.as_str() {
            "file" => {
                registry.register(Arc::new(FileStore::new(
                    name,
                    &cfg.filesystem_store_datadir,
                )));
            }
            "http" => {
                if let Ok(http) = HttpStore::new(name) {
                    registry.register(Arc::new(http));
                }
            }
            "rbd" => {
                let conf_path = if cfg.rbd_store_ceph_conf.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(&cfg.rbd_store_ceph_conf))
                };
                registry.register(Arc::new(RbdCliStore::new(
                    name,
                    &cfg.rbd_store_pool,
                    cfg.rbd_store_user.clone(),
                    conf_path,
                )));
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

    let stores = Arc::new(build_store_registry(&cfg));
    let state = AppState::new(
        Arc::new(cfg.clone()),
        db,
        stores,
        validator,
        Arc::new(PolicyEnforcer::new()),
        Arc::new(LoggingPublisher),
    );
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
