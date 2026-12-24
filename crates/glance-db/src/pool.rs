use std::path::Path;
use std::str::FromStr;

use sqlx::mysql::{MySqlConnectOptions, MySqlPoolOptions, MySqlSslMode};
use sqlx::MySqlPool;

use crate::error::DbError;

/// Async MariaDB/Galera connection pool wrapper for Glance.
#[derive(Clone)]
pub struct GlanceStore {
    pool: MySqlPool,
}

impl GlanceStore {
    /// Connects to MariaDB/Galera with optional TLS `VerifyCa` certificate.
    pub async fn connect(
        url: &str,
        ssl_ca: Option<&Path>,
        max_conns: u32,
    ) -> Result<Self, DbError> {
        let mut opts = MySqlConnectOptions::from_str(url)
            .map_err(|e| DbError::Invalid(format!("invalid database URL: {e}")))?;

        if let Some(ca_path) = ssl_ca {
            opts = opts.ssl_mode(MySqlSslMode::VerifyCa).ssl_ca(ca_path);
        }

        let max_conns = max_conns.max(1);
        let pool = MySqlPoolOptions::new()
            .max_connections(max_conns)
            .connect_with(opts)
            .await
            .map_err(|e| DbError::Internal(format!("failed to connect to MariaDB: {e}")))?;

        Ok(Self { pool })
    }

    /// Wraps an existing `MySqlPool`.
    pub fn from_pool(pool: MySqlPool) -> Self {
        Self { pool }
    }

    /// Returns a reference to the underlying `MySqlPool`.
    pub fn pool(&self) -> &MySqlPool {
        &self.pool
    }

    /// Verifies database connectivity with a lightweight `SELECT 1`.
    pub async fn ping(&self) -> Result<(), DbError> {
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&self.pool)
            .await?;
        Ok(())
    }
}
