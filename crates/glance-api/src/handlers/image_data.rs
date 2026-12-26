//! Image binary data streaming upload, download, and staging handlers.
//!
//! Uses bounded `mpsc` channels (`STREAM_CHANNEL_CAPACITY` × `STREAM_CHUNK_SIZE`)
//! so multi-GB images (e.g. 8 GiB+ templates) stream end-to-end with O(1) RAM.

use std::future::poll_fn;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::{Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use glance_db::NewLocation;
use glance_db::images::{
    get_image as db_get_image, set_image_data_meta, set_image_status, transition_image_status,
};
use glance_db::locations::add_location;
use glance_store::{STREAM_CHANNEL_CAPACITY, StoreError};
use http_body::{Body as HttpBody, Frame};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::sync::mpsc;

use crate::auth::{authenticate, authorize, image_to_policy_target};
use crate::error::ApiError;
use crate::state::AppState;

const X_IMAGE_META_STORE: &str = "x-image-meta-store";

/// Thin `http_body::Body` adapter around a bounded `mpsc::Receiver` of byte chunks.
struct MpscBody {
    rx: mpsc::Receiver<Result<Bytes, StoreError>>,
}

impl HttpBody for MpscBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(Ok(bytes))) => Poll::Ready(Some(Ok(Frame::data(bytes)))),
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(std::io::Error::other(e)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

fn parse_content_length(headers: &HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
}

fn spawn_request_body_pump(
    mut body: Body,
    tx: mpsc::Sender<Result<Bytes, StoreError>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let next = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
            match next {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                        && tx.send(Ok(data)).await.is_err()
                    {
                        break;
                    }
                }
                Some(Err(e)) => {
                    let _ = tx
                        .send(Err(StoreError::Io(format!(
                            "failed reading request body stream: {e}"
                        ))))
                        .await;
                    break;
                }
                None => break,
            }
        }
    })
}

/// Parsed single byte range from an HTTP `Range` header (`bytes=...`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteRangeError {
    /// Header is malformed or cannot be satisfied against `total_len`.
    NotSatisfiable,
}

/// Parse an HTTP `Range: bytes=...` header against a known total byte length.
///
/// Returns `Ok(None)` if no `Range` header is present or the range unit is not `bytes`
/// (RFC 9110 says unknown range units MUST be ignored).
pub fn parse_byte_range(
    headers: &HeaderMap,
    total_len: u64,
) -> Result<Option<(u64, u64)>, ByteRangeError> {
    let Some(raw_val) = headers.get(header::RANGE) else {
        return Ok(None);
    };
    let raw = raw_val
        .to_str()
        .map_err(|_| ByteRangeError::NotSatisfiable)?
        .trim();
    let Some(spec) = raw.strip_prefix("bytes=") else {
        return Ok(None);
    };
    // Only single byte range is supported; reject multi-range cleanly as 416.
    if spec.contains(',') {
        return Err(ByteRangeError::NotSatisfiable);
    }
    let (start_str, end_str) = spec
        .trim()
        .split_once('-')
        .ok_or(ByteRangeError::NotSatisfiable)?;
    if total_len == 0 {
        return Err(ByteRangeError::NotSatisfiable);
    }

    if start_str.is_empty() {
        // Suffix byte-range-spec: bytes=-N
        let suffix: u64 = end_str
            .trim()
            .parse()
            .map_err(|_| ByteRangeError::NotSatisfiable)?;
        if suffix == 0 {
            return Err(ByteRangeError::NotSatisfiable);
        }
        let start = total_len.saturating_sub(suffix);
        return Ok(Some((start, total_len - 1)));
    }

    let start: u64 = start_str
        .trim()
        .parse()
        .map_err(|_| ByteRangeError::NotSatisfiable)?;
    if start >= total_len {
        return Err(ByteRangeError::NotSatisfiable);
    }

    let end = if end_str.is_empty() {
        total_len - 1
    } else {
        let parsed_end: u64 = end_str
            .trim()
            .parse()
            .map_err(|_| ByteRangeError::NotSatisfiable)?;
        if parsed_end < start {
            return Err(ByteRangeError::NotSatisfiable);
        }
        parsed_end.min(total_len - 1)
    };
    Ok(Some((start, end)))
}

/// `GET /v2/images/{id}/file` — stream image bytes with O(1) memory, HTTP `Range` support, or `204` if empty.
pub async fn download_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<Response, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    let member_opt = if !identity.is_admin && img.owner.as_deref() != Some(identity.project_id.as_str()) {
        glance_db::members::get_member(db.pool(), &image_id, &identity.project_id)
            .await
            .ok()
            .map(|m| m.member)
    } else {
        None
    };
    authorize(
        &state,
        &identity,
        "download_image",
        &image_to_policy_target(&img, member_opt),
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
    let has_range = headers.contains_key(header::RANGE);

    let known_total = if has_range {
        match img.size.and_then(|s| u64::try_from(s).ok()) {
            Some(sz) => Some(sz),
            None => store.get_size(&loc.value).await.ok(),
        }
    } else {
        img.size.and_then(|s| u64::try_from(s).ok())
    };

    let range_spec = if has_range {
        if let Some(total) = known_total {
            match parse_byte_range(&headers, total) {
                Ok(r) => r.map(|(s, e)| (s, e, total)),
                Err(ByteRangeError::NotSatisfiable) => {
                    let mut err = ApiError::range_not_satisfiable(
                        "Requested range not satisfiable for image data",
                    );
                    if let Ok(cr) = HeaderValue::from_str(&format!("bytes */{total}")) {
                        err = err.with_header(header::CONTENT_RANGE, cr);
                    }
                    return Err(err);
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    let mut resp_headers = HeaderMap::new();
    resp_headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp_headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let etag = format!("\"{}\"", img.checksum.as_deref().unwrap_or(&img.id));
    if let Ok(etag_val) = HeaderValue::from_str(&etag) {
        resp_headers.insert(header::ETAG, etag_val);
    }
    if let Some(checksum) = &img.checksum
        && let Ok(md5_val) = HeaderValue::from_str(checksum)
    {
        resp_headers.insert("content-md5", md5_val);
    }

    if let Some((start, end, total)) = range_spec {
        let length = end - start + 1;
        let (rx, _) = store.get_range_stream(&loc.value, start, Some(length)).await?;
        if let Ok(len_val) = HeaderValue::from_str(&length.to_string()) {
            resp_headers.insert(header::CONTENT_LENGTH, len_val);
        }
        if let Ok(cr_val) = HeaderValue::from_str(&format!("bytes {start}-{end}/{total}")) {
            resp_headers.insert(header::CONTENT_RANGE, cr_val);
        }
        let body = Body::new(MpscBody { rx });
        return Ok((StatusCode::PARTIAL_CONTENT, resp_headers, body).into_response());
    }

    let (rx, size_hint) = store.get_stream(&loc.value).await?;
    let content_len = size_hint.or(known_total);
    if let Some(len) = content_len
        && let Ok(len_val) = HeaderValue::from_str(&len.to_string())
    {
        resp_headers.insert(header::CONTENT_LENGTH, len_val);
    }

    let body = Body::new(MpscBody { rx });
    Ok((StatusCode::OK, resp_headers, body).into_response())
}

/// `PUT /v2/images/{id}/file` — stream image bytes to the selected or default store.
pub async fn upload_image(
    State(state): State<AppState>,
    Path(image_id): Path<String>,
    req: Request,
) -> Result<impl IntoResponse, ApiError> {
    let (parts, body) = req.into_parts();
    let headers = parts.headers;

    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "upload_image",
        &image_to_policy_target(&img, None),
    )?;

    if img.status != "queued" {
        return Err(ApiError::conflict(format!(
            "Image '{image_id}' cannot receive data in status '{}'",
            img.status
        )));
    }

    let size_hint = parse_content_length(&headers);
    if let Some(len) = size_hint
        && len > state.config.image_size_cap
    {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Uploaded image ({len} bytes) exceeds configured image_size_cap ({} bytes)",
                state.config.image_size_cap
            ),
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

    // Atomically claim the image row (queued -> saving) to prevent concurrent uploads.
    if !transition_image_status(db.pool(), &image_id, "queued", "saving").await? {
        return Err(ApiError::conflict(format!(
            "Image '{image_id}' is no longer in 'queued' status"
        )));
    }

    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let pump = spawn_request_body_pump(body, tx);

    let stored = store
        .put_stream(
            &image_id,
            rx,
            size_hint,
            state.config.image_size_cap,
            &state.config.hashing_algorithm,
        )
        .await;
    let _ = pump.await;
    let stored = match stored {
        Ok(obj) => obj,
        Err(err) => {
            tracing::error!(image_id = %image_id, error = %err, "store upload failed; reverting status to queued");
            if let Err(revert_err) = set_image_status(db.pool(), &image_id, "queued").await {
                tracing::error!(
                    image_id = %image_id,
                    error = %revert_err,
                    "failed to revert image status to queued after store error"
                );
            }
            return Err(err.into());
        }
    };

    let meta = json!({ "store": store.name() }).to_string();
    if let Err(err) = add_location(
        db.pool(),
        &NewLocation {
            image_id: image_id.clone(),
            value: stored.uri.clone(),
            meta_data: Some(meta),
            status: "active".to_string(),
        },
    )
    .await
    {
        tracing::error!(image_id = %image_id, uri = %stored.uri, error = %err, "failed to record image location; cleaning up store object");
        if let Err(del_err) = store.delete(&stored.uri).await {
            tracing::warn!(image_id = %image_id, uri = %stored.uri, error = %del_err, "failed to clean up orphaned store object");
        }
        if let Err(revert_err) = set_image_status(db.pool(), &image_id, "queued").await {
            tracing::error!(image_id = %image_id, error = %revert_err, "failed to revert image status to queued");
        }
        return Err(err.into());
    }

    if let Err(err) = set_image_data_meta(
        db.pool(),
        &image_id,
        stored.size as i64,
        &stored.checksum_md5,
        &stored.os_hash_algo,
        &stored.os_hash_value,
        "active",
    )
    .await
    {
        tracing::error!(image_id = %image_id, uri = %stored.uri, error = %err, "failed to update image metadata; cleaning up store object");
        if let Err(del_err) = store.delete(&stored.uri).await {
            tracing::warn!(image_id = %image_id, uri = %stored.uri, error = %del_err, "failed to clean up orphaned store object");
        }
        if let Err(revert_err) = set_image_status(db.pool(), &image_id, "killed").await {
            tracing::error!(image_id = %image_id, error = %revert_err, "failed to mark image status as killed");
        }
        return Err(err.into());
    }

    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v2/images/{id}/stage` — stream image bytes to staging dir for interoperable import.
pub async fn stage_image(
    State(state): State<AppState>,
    Path(image_id): Path<String>,
    req: Request,
) -> Result<impl IntoResponse, ApiError> {
    let (parts, mut body) = req.into_parts();
    let headers = parts.headers;

    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "upload_image",
        &image_to_policy_target(&img, None),
    )?;

    if img.status != "queued" && img.status != "uploading" {
        return Err(ApiError::conflict(format!(
            "Image '{image_id}' cannot be staged in status '{}'",
            img.status
        )));
    }

    glance_store::validate_image_id(&image_id)?;

    if let Some(len) = parse_content_length(&headers)
        && len > state.config.image_size_cap
    {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Staged image ({len} bytes) exceeds configured image_size_cap ({} bytes)",
                state.config.image_size_cap
            ),
        ));
    }

    let staging_dir = std::path::PathBuf::from(&state.config.staging_dir);
    tokio::fs::create_dir_all(&staging_dir)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to create staging dir: {e}")))?;

    let dest = staging_dir.join(&image_id);
    let tmp = staging_dir.join(format!(".{image_id}.tmp"));
    let mut file = tokio::fs::File::create(&tmp)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to create staged image temp file: {e}")))?;

    let mut written: u64 = 0;
    loop {
        let next = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        match next {
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if written.saturating_add(data.len() as u64) > state.config.image_size_cap {
                        drop(file);
                        let _ = tokio::fs::remove_file(&tmp).await;
                        return Err(ApiError::new(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            format!(
                                "Staged image exceeds configured image_size_cap ({} bytes)",
                                state.config.image_size_cap
                            ),
                        ));
                    }
                    if let Err(e) = file.write_all(&data).await {
                        drop(file);
                        let _ = tokio::fs::remove_file(&tmp).await;
                        return Err(ApiError::internal(format!(
                            "Failed to write staged image: {e}"
                        )));
                    }
                    written = written.saturating_add(data.len() as u64);
                }
            }
            Some(Err(e)) => {
                drop(file);
                let _ = tokio::fs::remove_file(&tmp).await;
                return Err(ApiError::internal(format!(
                    "Failed reading staged image stream: {e}"
                )));
            }
            None => break,
        }
    }

    file.flush()
        .await
        .map_err(|e| ApiError::internal(format!("Failed to flush staged image: {e}")))?;
    drop(file);

    tokio::fs::rename(&tmp, &dest)
        .await
        .map_err(|e| ApiError::internal(format!("Failed to finalize staged image: {e}")))?;

    set_image_status(db.pool(), &image_id, "uploading").await?;
    Ok(StatusCode::NO_CONTENT)
}
