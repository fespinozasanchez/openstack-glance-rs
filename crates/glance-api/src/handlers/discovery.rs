//! Public discovery, healthcheck, metrics, and Glance `/v2/info/*` endpoints.

use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use glance_db::images::get_usage_bytes;
use glance_policy::PolicyTarget;
use serde_json::{Value, json};

use crate::auth::{authenticate, authorize};
use crate::error::ApiError;
use crate::state::AppState;

/// Ordered Glance v2 API version list advertised on `/` and `/versions`.
const API_VERSIONS: &[(&str, &str)] = &[
    ("v2.17", "CURRENT"),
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

fn versions_payload(state: &AppState) -> Value {
    let base = state
        .config
        .public_endpoint
        .as_deref()
        .unwrap_or("")
        .trim_end_matches('/');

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
pub async fn get_versions_root(State(state): State<AppState>) -> impl IntoResponse {
    (StatusCode::MULTIPLE_CHOICES, Json(versions_payload(&state)))
}

/// `GET /versions` — API version discovery (public).
pub async fn get_versions(State(state): State<AppState>) -> impl IntoResponse {
    (StatusCode::OK, Json(versions_payload(&state)))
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
    Ok((
        StatusCode::OK,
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
    Ok((
        StatusCode::OK,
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
