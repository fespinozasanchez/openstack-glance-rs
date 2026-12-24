//! Image binary data upload, download, and staging handlers.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use glance_db::NewLocation;
use glance_db::images::{get_image as db_get_image, set_image_data_meta, set_image_status};
use glance_db::locations::add_location;
use serde_json::json;

use crate::auth::{authenticate, authorize, image_to_policy_target};
use crate::error::ApiError;
use crate::state::AppState;

const X_IMAGE_META_STORE: &str = "x-image-meta-store";

/// `GET /v2/images/{id}/file` — stream image bytes or `204` if no data is stored.
pub async fn download_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<Response, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "download_image",
        &image_to_policy_target(&img, None),
    )?;

    if img.status == "deactivated" && !identity.is_admin {
        return Err(ApiError::forbidden(
            "Deactivated images cannot be downloaded by non-admin users",
        ));
    }

    let Some(loc) = img.locations.first() else {
        return Ok(StatusCode::NO_CONTENT.into_response());
    };

    let store = state.stores.by_uri(&loc.value)?;
    let data = store.get(&loc.value).await?;

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    if let Ok(len_val) = HeaderValue::from_str(&data.len().to_string()) {
        resp_headers.insert(header::CONTENT_LENGTH, len_val);
    }
    if let Some(checksum) = &img.checksum
        && let Ok(md5_val) = HeaderValue::from_str(checksum)
    {
        resp_headers.insert("content-md5", md5_val);
    }

    Ok((StatusCode::OK, resp_headers, data).into_response())
}

/// `PUT /v2/images/{id}/file` — upload image bytes to the selected or default store.
pub async fn upload_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "upload_image",
        &image_to_policy_target(&img, None),
    )?;

    if img.status != "queued" && img.status != "saving" {
        return Err(ApiError::conflict(format!(
            "Image '{image_id}' cannot receive data in status '{}'",
            img.status
        )));
    }

    if (body.len() as u64) > state.config.image_size_cap {
        return Err(ApiError::bad_request(
            "Uploaded image exceeds configured image_size_cap",
        ));
    }

    let store = if let Some(name) = headers
        .get(X_IMAGE_META_STORE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        state.stores.get(name)?
    } else {
        state.stores.default_store()?
    };

    let stored = store
        .put(&image_id, body, &state.config.hashing_algorithm)
        .await?;

    let meta = json!({ "store": store.name() }).to_string();
    add_location(
        db.pool(),
        &NewLocation {
            image_id: image_id.clone(),
            value: stored.uri,
            meta_data: Some(meta),
            status: "active".to_string(),
        },
    )
    .await?;

    set_image_data_meta(
        db.pool(),
        &image_id,
        stored.size as i64,
        &stored.checksum_md5,
        &stored.os_hash_algo,
        &stored.os_hash_value,
        "active",
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v2/images/{id}/stage` — stage image bytes for interoperable import.
pub async fn stage_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
    body: Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "upload_image",
        &image_to_policy_target(&img, None),
    )?;

    glance_store::validate_image_id(&image_id)?;

    if (body.len() as u64) > state.config.image_size_cap {
        return Err(ApiError::bad_request(
            "Staged image exceeds configured image_size_cap",
        ));
    }

    let staging_dir = std::path::PathBuf::from(&state.config.staging_dir);
    tokio::fs::create_dir_all(&staging_dir)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to create staging dir: {e}")))?;

    let dest = staging_dir.join(&image_id);
    tokio::fs::write(&dest, &body)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to write staged image: {e}")))?;

    set_image_status(db.pool(), &image_id, "uploading").await?;
    Ok(StatusCode::NO_CONTENT)
}
