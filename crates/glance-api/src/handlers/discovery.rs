//! Public discovery, healthcheck, metrics, and Glance `/v2/info/*` endpoints.

use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use glance_db::images::get_usage_bytes;
use glance_policy::PolicyTarget;
use serde_json::{Value, json};

use crate::auth::{authenticate, authorize};
use crate::error::ApiError;
use crate::state::AppState;

const OPENSTACK_IMAGE_IMPORT_METHODS: HeaderName =
    HeaderName::from_static("openstack-image-import-methods");

/// Ordered Glance v2 API version list advertised on `/` and `/versions`.
const API_VERSIONS: &[(&str, &str)] = &[
    ("v2.18", "CURRENT"),
    ("v2.17", "SUPPORTED"),
    ("v2.16", "SUPPORTED"),
    ("v2.15", "SUPPORTED"),
    ("v2.14", "SUPPORTED"),
    ("v2.13", "SUPPORTED"),
    ("v2.12", "SUPPORTED"),
    ("v2.11", "SUPPORTED"),
    ("v2.10", "SUPPORTED"),
    ("v2.9", "SUPPORTED"),
    ("v2.8", "SUPPORTED"),
    ("v2.7", "SUPPORTED"),
    ("v2.6", "SUPPORTED"),
    ("v2.5", "SUPPORTED"),
    ("v2.4", "SUPPORTED"),
    ("v2.3", "SUPPORTED"),
    ("v2.2", "SUPPORTED"),
    ("v2.1", "SUPPORTED"),
    ("v2.0", "SUPPORTED"),
];

fn derive_public_base_url(state: &AppState, headers: &HeaderMap) -> String {
    if let Some(ep) = state
        .config
        .public_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ep.trim_end_matches('/').to_string();
    }

    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s == "http" || s == "https")
        .unwrap_or_else(|| "http".to_string());

    let host = headers
        .get("x-forwarded-host")
        .or_else(|| headers.get(header::HOST))
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && !s.contains('/')
                && !s.contains('\\')
                && !s.chars().any(|c| c.is_control() || c.is_whitespace())
        });

    match host {
        Some(h) => format!("{proto}://{h}"),
        None => String::new(),
    }
}

fn versions_payload(state: &AppState, headers: &HeaderMap) -> Value {
    let base = derive_public_base_url(state, headers);

    let versions: Vec<Value> = API_VERSIONS
        .iter()
        .map(|(id, status)| {
            let href = format!("{base}/v2/");
            json!({
                "id": id,
                "status": status,
                "links": [
                    {
                        "rel": "self",
                        "href": href,
                    }
                ]
            })
        })
        .collect();

    json!({ "versions": versions })
}

/// `GET /` — API version discovery (public).
pub async fn get_versions_root(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    (
        StatusCode::MULTIPLE_CHOICES,
        Json(versions_payload(&state, &headers)),
    )
}

/// `GET /versions` — API version discovery (public).
pub async fn get_versions(State(state): State<AppState>, headers: HeaderMap) -> impl IntoResponse {
    (StatusCode::OK, Json(versions_payload(&state, &headers)))
}

/// `GET /healthcheck` — liveness check (public).
pub async fn healthcheck() -> impl IntoResponse {
    (StatusCode::OK, Json(json!({ "status": "ok" })))
}

/// `GET /metrics` — Prometheus text exposition metrics (public).
pub async fn metrics(State(state): State<AppState>) -> impl IntoResponse {
    let requests = state.request_counter.load(Ordering::Relaxed);
    let stores = state.stores.list_stores().len();
    let db_configured = u8::from(state.db.is_some());
    let body = format!(
        "# HELP glance_rs_requests_total Total HTTP requests handled.\n\
         # TYPE glance_rs_requests_total counter\n\
         glance_rs_requests_total {requests}\n\
         # HELP glance_rs_stores_registered Number of registered image stores.\n\
         # TYPE glance_rs_stores_registered gauge\n\
         glance_rs_stores_registered {stores}\n\
         # HELP glance_rs_db_configured Whether a database pool is attached (1/0).\n\
         # TYPE glance_rs_db_configured gauge\n\
         glance_rs_db_configured {db_configured}\n"
    );
    (
        StatusCode::OK,
        [(header::CONTENT_TYPE, "text/plain; version=0.0.4")],
        body,
    )
}

fn import_methods_headers(methods: &[String]) -> HeaderMap {
    let mut resp_headers = HeaderMap::new();
    if !methods.is_empty()
        && let Ok(val) = HeaderValue::from_str(&methods.join(","))
    {
        resp_headers.insert(OPENSTACK_IMAGE_IMPORT_METHODS, val);
    }
    resp_headers
}

/// `GET /v2/info/import/detail` — admin/service import methods and plugin details.
pub async fn info_import_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "stores_info_detail",
        &PolicyTarget::default(),
    )?;
    let methods = if state.config.enable_image_import {
        state.config.enabled_import_methods.clone()
    } else {
        Vec::new()
    };
    let resp_headers = import_methods_headers(&methods);
    Ok((
        StatusCode::OK,
        resp_headers,
        Json(json!({
            "import-methods": {
                "description": "Import methods supported by glance-rs",
                "type": "array",
                "value": methods,
            },
            "plugins": []
        })),
    ))
}

/// `GET /v2/info/import` — supported interoperable image import methods.
pub async fn info_import(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _identity = authenticate(&state, &headers).await?;
    let methods = if state.config.enable_image_import {
        state.config.enabled_import_methods.clone()
    } else {
        Vec::new()
    };
    let resp_headers = import_methods_headers(&methods);
    Ok((
        StatusCode::OK,
        resp_headers,
        Json(json!({
            "import-methods": {
                "description": "Import methods supported by glance-rs",
                "type": "array",
                "value": methods,
            }
        })),
    ))
}

/// `GET /v2/info/stores` — list configured store backends.
pub async fn info_stores(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let _identity = authenticate(&state, &headers).await?;
    let default_name = state.stores.default_backend().unwrap_or("");
    let stores: Vec<Value> = state
        .stores
        .list_stores()
        .into_iter()
        .map(|(id, _kind)| {
            let mut obj = json!({
                "id": id,
                "description": format!("Glance store backend '{id}'"),
            });
            if id == default_name
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("default".to_string(), json!(true));
            }
            obj
        })
        .collect();
    Ok((StatusCode::OK, Json(json!({ "stores": stores }))))
}

/// `GET /v2/info/stores/detail` — admin-only detailed store backend view.
pub async fn info_stores_detail(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "stores_info_detail", &PolicyTarget::default())?;
    let default_name = state.stores.default_backend().unwrap_or("");
    let stores: Vec<Value> = state
        .stores
        .list_stores()
        .into_iter()
        .map(|(id, store_type)| {
            let mut obj = json!({
                "id": id,
                "type": store_type,
                "description": format!("Glance {store_type} store backend '{id}'"),
                "properties": {
                    "type": store_type,
                }
            });
            if id == default_name
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("default".to_string(), json!(true));
            }
            obj
        })
        .collect();
    Ok((StatusCode::OK, Json(json!({ "stores": stores }))))
}

/// `GET /v2/info/usage` — current project image storage usage.
pub async fn info_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let owner = if identity.is_admin {
        None
    } else {
        Some(identity.project_id.as_str())
    };
    let used_bytes = match state.db.as_ref() {
        Some(db) => get_usage_bytes(db.pool(), owner).await?,
        None => 0,
    };
    Ok((
        StatusCode::OK,
        Json(json!({
            "quota": {
                "usage": used_bytes,
                "project_id": identity.project_id,
            }
        })),
    ))
}
