//! Admin-only Glance v2 image cache management handlers (`/v2/cache`).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use glance_db::UpsertCachedImage;
use glance_db::cache::{
    clear_cache, delete_cached_image, get_cached_nodes, get_cached_nodes_for_image,
    list_cached_images, upsert_cached_image,
};
use glance_db::images::get_image as db_get_image;
use glance_policy::PolicyTarget;
use serde_json::{Value, json};

use crate::auth::{authenticate, authorize};
use crate::error::ApiError;
use crate::state::AppState;

fn fmt_dt(dt: chrono::NaiveDateTime) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// `GET /v2/cache` — list cached and queued images across nodes.
pub async fn list_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "cache_list", &PolicyTarget::default())?;
    let db = state.require_db()?;
    let rows = list_cached_images(db.pool()).await?;
    let mut cached = Vec::new();
    let mut queued = Vec::new();
    for c in rows {
        if c.size == 0 && c.checksum.is_none() {
            queued.push(Value::String(c.image_id));
        } else {
            cached.push(json!({
                "image_id": c.image_id,
                "last_accessed": fmt_dt(c.last_accessed),
                "last_modified": fmt_dt(c.last_modified),
                "size": c.size,
                "hits": c.hits,
                "checksum": c.checksum,
            }));
        }
    }
    Ok((
        StatusCode::OK,
        Json(json!({
            "cached_images": cached,
            "queued_images": queued,
        })),
    ))
}

/// `DELETE /v2/cache` — clear all cached image entries (`204 No Content`).
pub async fn delete_all_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "cache_delete", &PolicyTarget::default())?;
    let db = state.require_db()?;
    clear_cache(db.pool()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v2/cache/{image_id}` — queue an active image in the cache (`202 Accepted`).
pub async fn queue_cache_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "cache_image", &PolicyTarget::default())?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    if img.status != "active" {
        return Err(ApiError::bad_request(
            "Only images with status active can be targeted for queueing",
        ));
    }
    let nodes = get_cached_nodes(db.pool()).await?;
    let node = nodes
        .first()
        .ok_or_else(|| ApiError::internal("No cache node registered in node_reference"))?;
    upsert_cached_image(
        db.pool(),
        &UpsertCachedImage {
            image_id,
            size: 0,
            hits: 0,
            checksum: None,
            node_reference_id: node.node_reference_id,
        },
    )
    .await?;
    Ok(StatusCode::ACCEPTED)
}

/// `DELETE /v2/cache/{image_id}` — evict a single image from cache (`204 No Content`).
pub async fn delete_cache_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "cache_delete", &PolicyTarget::default())?;
    let db = state.require_db()?;
    delete_cached_image(db.pool(), &image_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v2/cache/nodes/{image_id}` — list cache nodes referencing an image.
pub async fn get_cache_nodes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "list_cached_nodes",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let _ = db_get_image(db.pool(), &image_id).await?;
    let nodes: Vec<Value> = get_cached_nodes_for_image(db.pool(), &image_id)
        .await?
        .into_iter()
        .map(|n| {
            json!({
                "node_reference_id": n.node_reference_id,
                "url": n.node_reference_url,
            })
        })
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({
            "image_id": image_id,
            "nodes": nodes,
        })),
    ))
}

/// `POST /v2/cache/clean` — clean stalled/incomplete cache entries (`204 No Content`).
pub async fn clean_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "cache_clean", &PolicyTarget::default())?;
    let db = state.require_db()?;
    let rows = list_cached_images(db.pool()).await?;
    for c in rows {
        if c.size == 0 && c.checksum.is_none() {
            delete_cached_image(db.pool(), &c.image_id).await?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v2/cache/prune` — prune old cache entries and return pruned counts JSON.
pub async fn prune_cache(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "cache_prune", &PolicyTarget::default())?;
    let db = state.require_db()?;
    let rows = list_cached_images(db.pool()).await?;
    let max_bytes = i64::try_from(state.config.image_cache_max_size).unwrap_or(i64::MAX);
    let mut total_size: i64 = rows.iter().map(|c| c.size).sum();
    let mut total_files_pruned: u64 = 0;
    let mut total_bytes_pruned: i64 = 0;
    if max_bytes > 0 {
        let mut by_lru = rows;
        by_lru.sort_by_key(|c| c.last_accessed);
        for c in by_lru {
            if total_size <= max_bytes {
                break;
            }
            delete_cached_image(db.pool(), &c.image_id).await?;
            total_size -= c.size;
            total_bytes_pruned += c.size;
            total_files_pruned += 1;
        }
    }
    Ok((
        StatusCode::OK,
        Json(json!({
            "total_files_pruned": total_files_pruned,
            "total_bytes_pruned": total_bytes_pruned,
        })),
    ))
}
