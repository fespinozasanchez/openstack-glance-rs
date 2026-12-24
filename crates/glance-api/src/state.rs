//! Shared application state for the Glance v2 API server.

use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use glance_auth::TokenValidator;
use glance_config::GlanceConfig;
use glance_db::GlanceStore;
use glance_notify::EventPublisher;
use glance_policy::PolicyEnforcer;
use glance_store::StoreRegistry;

use crate::error::ApiError;

/// Shared state cloned across Axum request handlers.
#[derive(Clone)]
pub struct AppState {
    /// Loaded runtime configuration.
    pub config: Arc<GlanceConfig>,
    /// Optional MariaDB/Galera connection pool (`None` in unit/discovery tests).
    pub db: Option<GlanceStore>,
    /// Registered image storage backends.
    pub stores: Arc<StoreRegistry>,
    /// Keystone v3 (or static test) token validator.
    pub validator: Arc<dyn TokenValidator>,
    /// Stateless `oslo.policy` RBAC enforcer.
    pub policy: Arc<PolicyEnforcer>,
    /// Notification event publisher.
    pub notifier: Arc<dyn EventPublisher>,
    /// Monotonic counter of handled HTTP requests for `/metrics`.
    pub request_counter: Arc<AtomicU64>,
}

impl AppState {
    /// Construct a new [`AppState`] with a fresh request counter.
    pub fn new(
        config: Arc<GlanceConfig>,
        db: Option<GlanceStore>,
        stores: Arc<StoreRegistry>,
        validator: Arc<dyn TokenValidator>,
        policy: Arc<PolicyEnforcer>,
        notifier: Arc<dyn EventPublisher>,
    ) -> Self {
        Self {
            config,
            db,
            stores,
            validator,
            policy,
            notifier,
            request_counter: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Return a cloned [`GlanceStore`] handle or `503 Service Unavailable` when disconnected.
    pub fn require_db(&self) -> Result<GlanceStore, ApiError> {
        self.db
            .clone()
            .ok_or_else(|| ApiError::service_unavailable("Database backend is not configured"))
    }
}
