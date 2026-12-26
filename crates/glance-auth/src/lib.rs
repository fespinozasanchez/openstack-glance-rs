//! Keystone v3 token validation and authentication identity types for `glance-rs`.

use std::collections::HashMap;
use std::fs;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::{Certificate, Client, StatusCode};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

/// Authenticated identity extracted from a validated token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthIdentity {
    /// Authenticated user ID.
    pub user_id: String,
    /// Scoped project ID (empty for unscoped or system-scoped tokens).
    pub project_id: String,
    /// Optional human-readable project name.
    pub project_name: Option<String>,
    /// Optional human-readable user name.
    pub user_name: Option<String>,
    /// Role names granted to the identity.
    pub roles: Vec<String>,
    /// Whether the identity carries administrative privileges.
    pub is_admin: bool,
    /// Optional system scope (e.g. `"all"`).
    pub system_scope: Option<String>,
}

/// Errors returned during token validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthError {
    /// The presented token is missing, malformed, expired, or rejected.
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    /// The authentication backend failed or could not be reached.
    #[error("authentication backend error: {0}")]
    Backend(String),
}

/// Endpoint entry within a Keystone v3 service catalog entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogEndpoint {
    /// Endpoint interface (`public`, `internal`, or `admin`).
    pub interface: String,
    /// Endpoint URL.
    pub url: String,
    /// Keystone v3 `region_id` field (preferred).
    #[serde(default)]
    pub region_id: Option<String>,
    /// Legacy Keystone `region` field fallback.
    #[serde(default)]
    pub region: Option<String>,
}

/// Service entry within a Keystone v3 service catalog.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogService {
    /// Service type (e.g. `"image"`, `"volumev3"`, `"object-store"`).
    #[serde(rename = "type")]
    pub service_type: String,
    /// Optional service name.
    #[serde(default)]
    pub name: Option<String>,
    /// Endpoints exposed by this service.
    #[serde(default)]
    pub endpoints: Vec<CatalogEndpoint>,
}

/// Extract a service endpoint URL from a Keystone v3 catalog.
///
/// Matches `service_type`, `region_id` (falling back to `region`), and
/// `interface` case-insensitively, stripping any trailing slash from the URL.
pub fn extract_catalog_endpoint(
    catalog: &[CatalogService],
    service_type: &str,
    region_id: &str,
    interface: &str,
) -> Option<String> {
    let want_type = service_type.trim();
    let want_region = region_id.trim();
    let want_iface = interface.trim();
    if want_type.is_empty() || want_region.is_empty() || want_iface.is_empty() {
        return None;
    }

    for svc in catalog {
        if !svc.service_type.eq_ignore_ascii_case(want_type) {
            continue;
        }
        for ep in &svc.endpoints {
            let ep_region = ep
                .region_id
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .or(ep.region.as_deref());
            let region_matches = ep_region
                .map(|r| r.trim().eq_ignore_ascii_case(want_region))
                .unwrap_or(false);
            if region_matches && ep.interface.trim().eq_ignore_ascii_case(want_iface) {
                let url = ep.url.trim().trim_end_matches('/');
                if !url.is_empty() {
                    return Some(url.to_string());
                }
            }
        }
    }
    None
}

/// Abstraction for validating bearer/subject tokens into an [`AuthIdentity`].
#[async_trait]
pub trait TokenValidator: Send + Sync {
    /// Validate `token` and return the associated [`AuthIdentity`].
    async fn validate(&self, token: &str) -> Result<AuthIdentity, AuthError>;

    /// Look up an endpoint URL in the Keystone service catalog for `token`.
    async fn lookup_catalog_endpoint(
        &self,
        _token: &str,
        _service_type: &str,
        _region_id: &str,
        _interface: &str,
    ) -> Result<Option<String>, AuthError> {
        Err(AuthError::Backend(
            "service catalog lookup is not supported by this token validator".to_string(),
        ))
    }
}

/// In-memory token validator backed by a static map, intended for tests.
#[derive(Debug, Default, Clone)]
pub struct StaticTokenValidator {
    tokens: HashMap<String, AuthIdentity>,
}

impl StaticTokenValidator {
    /// Create an empty [`StaticTokenValidator`].
    pub fn new() -> Self {
        Self {
            tokens: HashMap::new(),
        }
    }

    /// Create a [`StaticTokenValidator`] from an existing token map.
    pub fn from_map(tokens: HashMap<String, AuthIdentity>) -> Self {
        Self { tokens }
    }

    /// Register a token and its corresponding [`AuthIdentity`].
    pub fn insert(&mut self, token: impl Into<String>, identity: AuthIdentity) {
        self.tokens.insert(token.into(), identity);
    }
}

#[async_trait]
impl TokenValidator for StaticTokenValidator {
    async fn validate(&self, token: &str) -> Result<AuthIdentity, AuthError> {
        if token.trim().is_empty() {
            return Err(AuthError::Unauthorized("empty token".to_string()));
        }
        self.tokens
            .get(token)
            .cloned()
            .ok_or_else(|| AuthError::Unauthorized("invalid token".to_string()))
    }
}

/// Keystone v3 HTTP token validator with optional TLS CA bundle and TTL cache.
pub struct KeystoneHttpValidator {
    auth_url: String,
    client: Client,
    cache_ttl: Duration,
    cache: RwLock<HashMap<String, (Instant, AuthIdentity)>>,
}

impl KeystoneHttpValidator {
    /// Construct a new [`KeystoneHttpValidator`].
    ///
    /// `auth_url` should be the base Keystone endpoint (with or without trailing `/v3`).
    pub fn new(
        auth_url: impl Into<String>,
        ssl_ca_path: Option<&str>,
        cache_ttl_secs: u64,
    ) -> Result<Self, AuthError> {
        let mut builder = Client::builder().timeout(Duration::from_secs(15));

        if let Some(ca_path) = ssl_ca_path
            && !ca_path.trim().is_empty()
        {
            let pem = fs::read(ca_path)
                .map_err(|e| AuthError::Backend(format!("failed to read CA file: {e}")))?;
            let cert = Certificate::from_pem(&pem)
                .map_err(|e| AuthError::Backend(format!("invalid CA certificate PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        let client = builder
            .build()
            .map_err(|e| AuthError::Backend(format!("failed to build HTTP client: {e}")))?;

        Ok(Self {
            auth_url: auth_url.into().trim_end_matches('/').to_string(),
            client,
            cache_ttl: Duration::from_secs(cache_ttl_secs),
            cache: RwLock::new(HashMap::new()),
        })
    }

    fn tokens_endpoint(&self) -> String {
        if self.auth_url.ends_with("/v3") {
            format!("{}/auth/tokens", self.auth_url)
        } else {
            format!("{}/v3/auth/tokens", self.auth_url)
        }
    }
}

#[async_trait]
impl TokenValidator for KeystoneHttpValidator {
    async fn validate(&self, token: &str) -> Result<AuthIdentity, AuthError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(AuthError::Unauthorized("empty token".to_string()));
        }

        if !self.cache_ttl.is_zero() {
            let guard = self.cache.read().await;
            if let Some((expires_at, identity)) = guard.get(token)
                && Instant::now() < *expires_at
            {
                return Ok(identity.clone());
            }
        }

        let url = self.tokens_endpoint();
        let resp = self
            .client
            .get(&url)
            .header("X-Auth-Token", token)
            .header("X-Subject-Token", token)
            .send()
            .await
            .map_err(|e| AuthError::Backend(format!("Keystone request failed: {e}")))?;

        match resp.status() {
            status if status.is_success() => {
                let body: KeystoneTokenResponse = resp.json().await.map_err(|e| {
                    AuthError::Backend(format!("failed to decode Keystone response: {e}"))
                })?;
                let identity = body.into_identity()?;
                if !self.cache_ttl.is_zero() {
                    let mut guard = self.cache.write().await;
                    guard.insert(
                        token.to_string(),
                        (Instant::now() + self.cache_ttl, identity.clone()),
                    );
                }
                Ok(identity)
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => Err(
                AuthError::Unauthorized(format!("Keystone rejected token ({})", resp.status())),
            ),
            status => Err(AuthError::Backend(format!(
                "Keystone returned unexpected status {status}"
            ))),
        }
    }

    async fn lookup_catalog_endpoint(
        &self,
        token: &str,
        service_type: &str,
        region_id: &str,
        interface: &str,
    ) -> Result<Option<String>, AuthError> {
        let token = token.trim();
        if token.is_empty() {
            return Err(AuthError::Unauthorized("empty token".to_string()));
        }

        let url = self.tokens_endpoint();
        let resp = self
            .client
            .get(&url)
            .header("X-Auth-Token", token)
            .header("X-Subject-Token", token)
            .send()
            .await
            .map_err(|e| AuthError::Backend(format!("Keystone catalog request failed: {e}")))?;

        match resp.status() {
            status if status.is_success() => {
                let body: KeystoneTokenResponse = resp.json().await.map_err(|e| {
                    AuthError::Backend(format!("failed to decode Keystone catalog response: {e}"))
                })?;
                Ok(extract_catalog_endpoint(
                    &body.token.catalog,
                    service_type,
                    region_id,
                    interface,
                ))
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => Err(
                AuthError::Unauthorized(format!("Keystone rejected token ({})", resp.status())),
            ),
            status => Err(AuthError::Backend(format!(
                "Keystone returned unexpected status {status}"
            ))),
        }
    }
}

#[derive(Debug, Deserialize)]
struct KeystoneTokenResponse {
    token: KeystoneToken,
}

#[derive(Debug, Deserialize)]
struct KeystoneToken {
    user: KeystoneUser,
    project: Option<KeystoneProject>,
    #[serde(default)]
    roles: Vec<KeystoneRole>,
    system: Option<KeystoneSystem>,
    #[serde(default)]
    catalog: Vec<CatalogService>,
}

#[derive(Debug, Deserialize)]
struct KeystoneUser {
    id: String,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KeystoneProject {
    id: String,
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
struct KeystoneRole {
    name: String,
}

#[derive(Debug, Deserialize)]
struct KeystoneSystem {
    #[serde(default)]
    all: bool,
}

impl KeystoneTokenResponse {
    fn into_identity(self) -> Result<AuthIdentity, AuthError> {
        let token = self.token;
        let roles: Vec<String> = token.roles.into_iter().map(|r| r.name).collect();
        // Mirror glance/policies/base.py:114-123: role:service is NOT admin (use service_api rule).
        let is_admin = roles.iter().any(|r| r.eq_ignore_ascii_case("admin"));
        let system_scope = token
            .system
            .and_then(|s| if s.all { Some("all".to_string()) } else { None });
        let (project_id, project_name) = match token.project {
            Some(p) => (p.id, p.name),
            None => (String::new(), None),
        };

        Ok(AuthIdentity {
            user_id: token.user.id,
            project_id,
            project_name,
            user_name: token.user.name,
            roles,
            is_admin,
            system_scope,
        })
    }
}
