//! `glance-download` endpoint discovery and metadata pre-fetch helpers.
//!
//! Resolves the source region endpoint from `[glance_download] region_endpoints`
//! first, falling back to a dynamic Keystone v3 service catalog lookup
//! (`service_type = "image"`, `region_id = region`, requested `interface`).
//! Before streaming image bytes, pre-fetches `GET /v2/images/{id}` metadata to
//! validate existence, `status == "active"`, and `size <= image_size_cap`, while
//! enforcing the SSRF guard on initial URLs and redirects.

use std::collections::BTreeMap;

use axum::http::StatusCode;
use glance_auth::{AuthError, TokenValidator};
use glance_store::{validate_http_uri_ssrf, validate_image_id};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Maximum redirect hops followed during metadata pre-fetch.
const MAX_REDIRECTS: u8 = 5;

/// Subset of remote Glance `GET /v2/images/{id}` metadata checked before download.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlanceDownloadMeta {
    pub status: String,
    #[serde(default)]
    pub size: Option<u64>,
}

/// Normalize a `glance_service_interface` parameter to a Keystone v3 interface name.
pub fn normalize_service_interface(raw: Option<&str>) -> &'static str {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("internal") | Some("internalurl") => "internal",
        Some("admin") | Some("adminurl") => "admin",
        _ => "public",
    }
}

/// Build and SSRF-validate both metadata and file download URLs for `glance-download`.
pub fn build_glance_download_urls(
    endpoint: &str,
    image_id: &str,
    allow_private: bool,
) -> Result<(String, String), ApiError> {
    validate_image_id(image_id)?;
    let base = endpoint.trim().trim_end_matches('/');
    let meta_url = format!("{base}/v2/images/{image_id}");
    let file_url = format!("{base}/v2/images/{image_id}/file");
    let _ = validate_http_uri_ssrf(&meta_url, allow_private)?;
    let _ = validate_http_uri_ssrf(&file_url, allow_private)?;
    Ok((meta_url, file_url))
}

/// Resolve a remote Glance endpoint from static config or dynamic Keystone catalog lookup.
pub async fn resolve_glance_endpoint(
    region_endpoints: &BTreeMap<String, String>,
    region: &str,
    service_interface: Option<&str>,
    caller_token: &str,
    validator: &dyn TokenValidator,
) -> Result<String, ApiError> {
    let region_trimmed = region.trim();
    if region_trimmed.is_empty() {
        return Err(ApiError::bad_request(
            "glance-download import requires non-empty method.glance_region",
        ));
    }

    if let Some(configured) = region_endpoints.get(region_trimmed) {
        return Ok(configured.trim_end_matches('/').to_string());
    }

    let interface = normalize_service_interface(service_interface);
    match validator
        .lookup_catalog_endpoint(caller_token, "image", region_trimmed, interface)
        .await
    {
        Ok(Some(url)) => Ok(url.trim_end_matches('/').to_string()),
        Ok(None) => Err(ApiError::bad_request(format!(
            "No 'image' endpoint found for glance-download region '{region_trimmed}' (interface '{interface}')"
        ))),
        Err(AuthError::Unauthorized(msg)) => Err(ApiError::unauthorized(msg)),
        Err(err) => Err(ApiError::bad_request(format!(
            "Failed to resolve Glance endpoint for region '{region_trimmed}' from Keystone catalog: {err}"
        ))),
    }
}

/// Validate remote Glance image metadata before streaming `/file`.
pub fn validate_glance_download_meta(
    meta: &GlanceDownloadMeta,
    image_size_cap: u64,
) -> Result<(), ApiError> {
    if meta.status != "active" {
        return Err(ApiError::conflict(format!(
            "Source image status must be 'active' instead of '{}'",
            meta.status
        )));
    }
    if let Some(sz) = meta.size
        && image_size_cap > 0
        && sz > image_size_cap
    {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Source image size ({sz} bytes) exceeds configured image_size_cap ({image_size_cap} bytes)"
            ),
        ));
    }
    Ok(())
}

/// Build an SSRF-safe HTTP client that does not follow redirects automatically.
pub fn build_no_redirect_client() -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| ApiError::internal(format!("Failed to build HTTP client: {e}")))
}

/// Pre-fetch `GET /v2/images/{id}` metadata while enforcing SSRF checks on redirects.
pub async fn prefetch_glance_download_meta(
    client: &reqwest::Client,
    meta_url: &str,
    caller_token: &str,
    allow_private: bool,
    image_size_cap: u64,
) -> Result<GlanceDownloadMeta, ApiError> {
    let mut current = validate_http_uri_ssrf(meta_url, allow_private)?;
    let mut redirects = 0u8;

    let resp = loop {
        let mut req = client.get(current.clone());
        if !caller_token.is_empty() {
            req = req.header("X-Auth-Token", caller_token);
        }
        let resp = req.send().await.map_err(|e| {
            ApiError::new(
                StatusCode::BAD_GATEWAY,
                format!("Failed to fetch source image metadata from '{current}': {e}"),
            )
        })?;
        if resp.status().is_redirection() {
            redirects += 1;
            if redirects > MAX_REDIRECTS {
                return Err(ApiError::bad_request(format!(
                    "Too many redirects fetching metadata from '{meta_url}'"
                )));
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    ApiError::new(
                        StatusCode::BAD_GATEWAY,
                        format!("Redirect missing Location header for '{current}'"),
                    )
                })?;
            let next_url = current.join(loc).map_err(|e| {
                ApiError::bad_request(format!("Invalid redirect URL '{loc}': {e}"))
            })?;
            current = validate_http_uri_ssrf(next_url.as_str(), allow_private)?;
            continue;
        }
        break resp;
    };

    match resp.status() {
        s if s.is_success() => {
            let meta: GlanceDownloadMeta = resp.json().await.map_err(|e| {
                ApiError::new(
                    StatusCode::BAD_GATEWAY,
                    format!("Invalid JSON metadata returned from '{current}': {e}"),
                )
            })?;
            validate_glance_download_meta(&meta, image_size_cap)?;
            Ok(meta)
        }
        StatusCode::NOT_FOUND => Err(ApiError::not_found(format!(
            "Source image not found at '{meta_url}'"
        ))),
        StatusCode::UNAUTHORIZED => Err(ApiError::unauthorized(
            "Remote Glance rejected X-Auth-Token during glance-download metadata fetch",
        )),
        StatusCode::FORBIDDEN => Err(ApiError::forbidden(
            "Remote Glance denied access during glance-download metadata fetch",
        )),
        other => Err(ApiError::new(
            StatusCode::BAD_GATEWAY,
            format!("Remote Glance returned status {other} fetching '{meta_url}'"),
        )),
    }
}
