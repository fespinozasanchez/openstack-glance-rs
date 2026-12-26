//! Glance v2 image CRUD, JSON Patch, import, location, and action handlers.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::IntoResponse;
use glance_db::images::{
    create_image as db_create_image, delete_image as db_delete_image, get_image as db_get_image,
    list_images as db_list_images, mark_image_pending_delete, set_image_data_meta,
    set_image_status, transition_image_status, update_image as db_update_image,
};
use glance_db::locations::{
    add_location, delete_location_by_store, list_locations, location_matches_store,
};
use glance_db::tasks::list_tasks_by_image;
use glance_db::{ImageFilters, ImageView, NewImage, NewLocation, UpdateImage};
use glance_notify::GlanceEvent;
use glance_store::{
    HttpStore, ImageStore, STREAM_CHANNEL_CAPACITY, StoreError, validate_http_uri_ssrf,
    validate_image_id,
};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::auth::{
    X_AUTH_TOKEN, authenticate, authorize, identity_to_policy_ctx, image_to_policy_target,
    owner_target,
};
use crate::error::ApiError;
use crate::glance_download::{
    build_glance_download_urls, build_no_redirect_client, prefetch_glance_download_meta,
    resolve_glance_endpoint,
};
use crate::image_decompression::decompress_staged_file;
use crate::inject_metadata::{
    PLUGIN_IMAGE_DECOMPRESSION, PLUGIN_INJECT_IMAGE_METADATA, compute_injected_metadata,
    is_import_plugin_enabled,
};
use crate::property_protections::PropertyOperation;
use crate::state::AppState;

/// Enforce a Glance numeric quota (`limit < 0` means unlimited).
pub fn enforce_quota(attempted: usize, limit: i64, label: &str) -> Result<(), ApiError> {
    if limit < 0 {
        return Ok(());
    }
    if (attempted as i64) > limit {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("{label} limit exceeded: attempted {attempted}, maximum {limit}"),
        ));
    }
    Ok(())
}

/// Resolve and SSRF-validate a `glance-download` target URL from configured region endpoints.
pub fn resolve_glance_download_url(
    region_endpoints: &BTreeMap<String, String>,
    region: &str,
    image_id: &str,
    allow_private: bool,
) -> Result<String, ApiError> {
    let region_trimmed = region.trim();
    if region_trimmed.is_empty() {
        return Err(ApiError::bad_request(
            "glance-download import requires non-empty method.glance_region",
        ));
    }
    validate_image_id(image_id)?;
    let endpoint = region_endpoints.get(region_trimmed).ok_or_else(|| {
        ApiError::bad_request(format!(
            "No Glance endpoint configured for glance-download region '{region_trimmed}'"
        ))
    })?;
    let url = format!("{}/v2/images/{image_id}/file", endpoint.trim_end_matches('/'));
    let _ = validate_http_uri_ssrf(&url, allow_private)?;
    Ok(url)
}

fn filter_image_view_props(
    state: &AppState,
    identity: &glance_auth::AuthIdentity,
    img: &ImageView,
) -> ImageView {
    if !state.property_protections.is_enabled() {
        return img.clone();
    }
    let ctx = identity_to_policy_ctx(identity);
    let mut cloned = img.clone();
    cloned.properties = state
        .property_protections
        .filter_readable_properties(&img.properties, &ctx, &state.policy);
    cloned
}

fn count_non_reserved_props(props: &BTreeMap<String, String>) -> usize {
    props.keys().filter(|k| !k.starts_with("os_glance_")).count()
}

const OPENSTACK_IMAGE_IMPORT_METHODS: HeaderName =
    HeaderName::from_static("openstack-image-import-methods");
const OPENSTACK_IMAGE_STORE_IDS: HeaderName =
    HeaderName::from_static("openstack-image-store-ids");
const ACCEPT_PATCH_HEADER: HeaderName = HeaderName::from_static("accept-patch");
const PATCH_MEDIA_TYPES: &[&str] = &[
    "application/openstack-images-v2.0-json-patch",
    "application/openstack-images-v2.1-json-patch",
];

fn validate_patch_content_type(headers: &HeaderMap) -> Result<(), ApiError> {
    let media_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase());

    if let Some(mt) = media_type
        && PATCH_MEDIA_TYPES.contains(&mt.as_str())
    {
        return Ok(());
    }

    let allowed = PATCH_MEDIA_TYPES.join(", ");
    let mut err = ApiError::unsupported_media_type(format!(
        "Image PATCH expects Content-Type one of: {allowed}"
    ));
    if let Ok(val) = HeaderValue::from_str(&allowed) {
        err = err.with_header(ACCEPT_PATCH_HEADER, val);
    }
    Err(err)
}

/// Reserved top-level Glance image fields that are not custom properties.
const CORE_IMAGE_FIELDS: &[&str] = &[
    "id",
    "name",
    "status",
    "visibility",
    "protected",
    "checksum",
    "os_hash_algo",
    "os_hash_value",
    "os_hidden",
    "owner",
    "size",
    "virtual_size",
    "container_format",
    "disk_format",
    "min_ram",
    "min_disk",
    "created_at",
    "updated_at",
    "tags",
    "locations",
    "direct_url",
    "self",
    "file",
    "schema",
    "stores",
];

fn fmt_dt(dt: chrono::NaiveDateTime) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Serialize an [`ImageView`] into the flat Glance v2 JSON representation.
pub fn image_to_json(img: &ImageView, show_direct_url: bool, show_locations: bool) -> Value {
    let mut obj = Map::new();
    obj.insert("id".to_string(), json!(img.id));
    obj.insert("name".to_string(), json!(img.name));
    obj.insert("status".to_string(), json!(img.status));
    obj.insert("visibility".to_string(), json!(img.visibility));
    obj.insert("protected".to_string(), json!(img.protected));
    obj.insert("checksum".to_string(), json!(img.checksum));
    obj.insert("os_hash_algo".to_string(), json!(img.os_hash_algo));
    obj.insert("os_hash_value".to_string(), json!(img.os_hash_value));
    obj.insert("os_hidden".to_string(), json!(img.os_hidden));
    obj.insert("owner".to_string(), json!(img.owner));
    obj.insert("size".to_string(), json!(img.size));
    obj.insert("virtual_size".to_string(), json!(img.virtual_size));
    obj.insert("container_format".to_string(), json!(img.container_format));
    obj.insert("disk_format".to_string(), json!(img.disk_format));
    obj.insert("min_ram".to_string(), json!(img.min_ram));
    obj.insert("min_disk".to_string(), json!(img.min_disk));
    obj.insert("created_at".to_string(), json!(fmt_dt(img.created_at)));
    obj.insert(
        "updated_at".to_string(),
        json!(fmt_dt(img.updated_at.unwrap_or(img.created_at))),
    );
    obj.insert("tags".to_string(), json!(img.tags));
    obj.insert("self".to_string(), json!(format!("/v2/images/{}", img.id)));
    obj.insert(
        "file".to_string(),
        json!(format!("/v2/images/{}/file", img.id)),
    );
    obj.insert("schema".to_string(), json!("/v2/schemas/image"));

    if show_direct_url && let Some(first) = img.locations.first() {
        obj.insert("direct_url".to_string(), json!(first.value));
    }
    if show_locations {
        let locs: Vec<Value> = img
            .locations
            .iter()
            .map(|l| {
                let meta: Value = l
                    .meta_data
                    .as_deref()
                    .and_then(|s| serde_json::from_str(s).ok())
                    .unwrap_or_else(|| json!({}));
                json!({
                    "url": l.value,
                    "metadata": meta,
                })
            })
            .collect();
        obj.insert("locations".to_string(), Value::Array(locs));
    }

    // Populate comma-separated `stores` property when locations carry store metadata.
    let mut stores_list: Vec<String> = Vec::new();
    for loc in &img.locations {
        if let Some(meta_str) = loc.meta_data.as_deref()
            && let Ok(meta) = serde_json::from_str::<Value>(meta_str)
            && let Some(store_name) = meta.get("store").and_then(Value::as_str)
            && !store_name.is_empty()
            && !stores_list.iter().any(|s| s == store_name)
        {
            stores_list.push(store_name.to_string());
        }
    }
    if !stores_list.is_empty() {
        obj.insert("stores".to_string(), json!(stores_list.join(",")));
    }

    // Flatten custom properties directly into the top-level JSON object.
    for (k, v) in &img.properties {
        if !obj.contains_key(k) {
            obj.insert(k.clone(), json!(v));
        }
    }

    Value::Object(obj)
}

/// Apply RFC 6902 / Glance v2.1 JSON Patch operations to an [`UpdateImage`].
pub fn apply_json_patch(ops: &[Value]) -> Result<UpdateImage, ApiError> {
    let mut patch = UpdateImage::default();

    for op_val in ops {
        let op = op_val
            .get("op")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("JSON patch item missing 'op'"))?;
        let path = op_val
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::bad_request("JSON patch item missing 'path'"))?;
        let field = path
            .strip_prefix('/')
            .filter(|s| !s.is_empty() && !s.contains('/'))
            .ok_or_else(|| ApiError::bad_request(format!("Invalid patch path '{path}'")))?;

        match op {
            "add" | "replace" => {
                let value = op_val.get("value").ok_or_else(|| {
                    ApiError::bad_request(format!("JSON patch '{op}' missing 'value'"))
                })?;
                match field {
                    "name" => {
                        patch.name = if value.is_null() {
                            Some(None)
                        } else {
                            let s = value
                                .as_str()
                                .ok_or_else(|| ApiError::bad_request("name must be a string or null"))?;
                            Some(Some(s.to_string()))
                        };
                    }
                    "visibility" => {
                        let vis = value
                            .as_str()
                            .ok_or_else(|| ApiError::bad_request("visibility must be a string"))?;
                        patch.visibility = Some(vis.to_string());
                    }
                    "protected" => {
                        let b = value
                            .as_bool()
                            .ok_or_else(|| ApiError::bad_request("protected must be a boolean"))?;
                        patch.protected = Some(b);
                    }
                    "os_hidden" => {
                        let b = value
                            .as_bool()
                            .ok_or_else(|| ApiError::bad_request("os_hidden must be a boolean"))?;
                        patch.os_hidden = Some(b);
                    }
                    "min_disk" => {
                        let n = value
                            .as_i64()
                            .ok_or_else(|| ApiError::bad_request("min_disk must be an integer"))?;
                        patch.min_disk = Some(n as i32);
                    }
                    "min_ram" => {
                        let n = value
                            .as_i64()
                            .ok_or_else(|| ApiError::bad_request("min_ram must be an integer"))?;
                        patch.min_ram = Some(n as i32);
                    }
                    "disk_format" => {
                        patch.disk_format = if value.is_null() {
                            Some(None)
                        } else {
                            let s = value.as_str().ok_or_else(|| {
                                ApiError::bad_request("disk_format must be a string or null")
                            })?;
                            Some(Some(s.to_string()))
                        };
                    }
                    "container_format" => {
                        patch.container_format = if value.is_null() {
                            Some(None)
                        } else {
                            let s = value.as_str().ok_or_else(|| {
                                ApiError::bad_request("container_format must be a string or null")
                            })?;
                            Some(Some(s.to_string()))
                        };
                    }
                    "owner" => {
                        let s = value.as_str().ok_or_else(|| {
                            ApiError::bad_request("owner must be a string")
                        })?;
                        patch.owner = Some(s.to_string());
                    }
                    "virtual_size" => {
                        let n = value.as_i64().ok_or_else(|| {
                            ApiError::bad_request("virtual_size must be an integer")
                        })?;
                        patch.virtual_size = Some(n);
                    }
                    "tags" => {
                        // Handled separately by patch_image against image_tags table.
                    }
                    "id" | "created_at" | "updated_at" | "checksum" | "size" | "os_hash_algo"
                    | "os_hash_value" | "status" => {
                        return Err(ApiError::forbidden(format!(
                            "Field '{field}' is read-only and cannot be patched"
                        )));
                    }
                    custom => {
                        let str_val = match value {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        patch.set_properties.insert(custom.to_string(), str_val);
                    }
                }
            }
            "remove" => {
                if CORE_IMAGE_FIELDS.contains(&field) {
                    match field {
                        "name" => patch.name = Some(None),
                        "disk_format" => patch.disk_format = Some(None),
                        "container_format" => patch.container_format = Some(None),
                        _ => {
                            return Err(ApiError::bad_request(format!(
                                "Core field '{field}' cannot be removed"
                            )));
                        }
                    }
                } else {
                    patch.remove_properties.push(field.to_string());
                }
            }
            other => {
                return Err(ApiError::bad_request(format!(
                    "Unsupported JSON patch op '{other}'"
                )));
            }
        }
    }

    Ok(patch)
}

fn value_to_prop_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// `GET /v2/images` — list images with multi-value query filtering and pagination.
pub async fn list_images(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "get_images", &owner_target(None, None))?;
    let db = state.require_db()?;

    let mut filters = ImageFilters::default();
    let mut requested_limit: Option<i64> = None;

    for (k, v) in &params {
        match k.as_str() {
            "limit" => requested_limit = v.parse::<i64>().ok(),
            "marker" => filters.marker = Some(v.clone()),
            "sort_key" => filters.sort_key = Some(v.clone()),
            "sort_dir" => filters.sort_dir = Some(v.clone()),
            "sort" => {
                let first = v.split(',').next().unwrap_or("");
                if let Some((sk, sd)) = first.split_once(':') {
                    filters.sort_key = Some(sk.to_string());
                    filters.sort_dir = Some(sd.to_string());
                } else if !first.is_empty() {
                    filters.sort_key = Some(first.to_string());
                }
            }
            "visibility" => filters.visibility = Some(v.clone()),
            "status" => filters.status = Some(v.clone()),
            "owner" => filters.owner = Some(v.clone()),
            "name" => filters.name = Some(v.clone()),
            "disk_format" => filters.disk_format = Some(v.clone()),
            "container_format" => filters.container_format = Some(v.clone()),
            "tag" => filters.tags.push(v.clone()),
            "os_hidden" => filters.os_hidden = v.parse::<bool>().ok(),
            "size_min" => filters.size_min = v.parse::<i64>().ok(),
            "size_max" => filters.size_max = v.parse::<i64>().ok(),
            "checksum" => filters.checksum = Some(v.clone()),
            "member_status" => {
                if !matches!(v.as_str(), "pending" | "accepted" | "rejected" | "all") {
                    return Err(ApiError::bad_request(format!(
                        "Invalid member_status '{v}': expected pending|accepted|rejected|all"
                    )));
                }
                filters.member_status = Some(v.clone());
            }
            _ => {}
        }
    }

    if !identity.is_admin {
        filters.visible_to_project = Some(identity.project_id.clone());
    }

    if let Some(lim) = requested_limit {
        filters.limit = Some(lim.saturating_add(1));
    }

    let mut rows = db_list_images(db.pool(), &filters).await?;

    let mut next_link: Option<String> = None;
    if let Some(lim) = requested_limit
        && lim >= 0
        && (rows.len() as i64) > lim
    {
        rows.truncate(lim as usize);
        if let Some(last) = rows.last() {
            next_link = Some(format!("/v2/images?limit={lim}&marker={}", last.id));
        }
    }

    let images: Vec<Value> = rows
        .iter()
        .map(|img| {
            let filtered = filter_image_view_props(&state, &identity, img);
            image_to_json(
                &filtered,
                state.config.show_image_direct_url,
                state.config.show_multiple_locations,
            )
        })
        .collect();

    let mut resp = json!({
        "images": images,
        "schema": "/v2/schemas/images",
        "first": "/v2/images",
    });
    if let Some(next) = next_link
        && let Some(map) = resp.as_object_mut()
    {
        map.insert("next".to_string(), json!(next));
    }

    Ok((StatusCode::OK, Json(resp)))
}

/// `POST /v2/images` — create a new image record (`201 Created`).
pub async fn create_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let obj = body
        .as_object()
        .ok_or_else(|| ApiError::bad_request("Request body must be a JSON object"))?;

    let visibility = obj
        .get("visibility")
        .and_then(Value::as_str)
        .unwrap_or("shared")
        .to_ascii_lowercase();
    let owner = obj
        .get("owner")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .or_else(|| {
            if identity.project_id.is_empty() {
                None
            } else {
                Some(identity.project_id.clone())
            }
        });

    let target = owner_target(owner.clone(), Some(visibility.clone()));
    authorize(&state, &identity, "add_image", &target)?;
    if visibility == "public" {
        authorize(&state, &identity, "publicize_image", &target)?;
    } else if visibility == "community" {
        authorize(&state, &identity, "communitize_image", &target)?;
    }

    let db = state.require_db()?;

    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| Uuid::new_v4().to_string());

    let tags: Vec<String> = obj
        .get("tags")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut properties = BTreeMap::new();
    let policy_ctx = identity_to_policy_ctx(&identity);
    for (k, v) in obj {
        if !CORE_IMAGE_FIELDS.contains(&k.as_str()) {
            state.property_protections.enforce_property(
                k,
                PropertyOperation::Create,
                &policy_ctx,
                &state.policy,
            )?;
            properties.insert(k.clone(), value_to_prop_string(v));
        }
    }

    enforce_quota(
        count_non_reserved_props(&properties),
        state.config.image_property_quota,
        "image_property_quota",
    )?;
    enforce_quota(
        tags.len(),
        state.config.image_tag_quota,
        "image_tag_quota",
    )?;

    let new_img = NewImage {
        id: id.clone(),
        name: obj.get("name").and_then(Value::as_str).map(ToOwned::to_owned),
        size: None,
        status: "queued".to_string(),
        disk_format: obj
            .get("disk_format")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        container_format: obj
            .get("container_format")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        checksum: None,
        owner,
        min_disk: obj.get("min_disk").and_then(Value::as_i64).unwrap_or(0) as i32,
        min_ram: obj.get("min_ram").and_then(Value::as_i64).unwrap_or(0) as i32,
        protected: obj
            .get("protected")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        virtual_size: obj.get("virtual_size").and_then(Value::as_i64),
        visibility,
        os_hidden: obj
            .get("os_hidden")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        os_hash_algo: None,
        os_hash_value: None,
        properties,
        tags,
    };

    let created = db_create_image(db.pool(), &new_img).await?;
    let json_body = image_to_json(
        &created,
        state.config.show_image_direct_url,
        state.config.show_multiple_locations,
    );
    state
        .notifier
        .publish(GlanceEvent {
            event_type: "image.create".to_string(),
            payload: json_body.clone(),
        })
        .await;

    let location = format!("/v2/images/{}", created.id);
    let mut resp_headers = HeaderMap::new();
    if let Ok(loc_val) = HeaderValue::from_str(&location) {
        resp_headers.insert(header::LOCATION, loc_val);
    }
    if state.config.enable_image_import
        && !state.config.enabled_import_methods.is_empty()
        && let Ok(val) = HeaderValue::from_str(&state.config.enabled_import_methods.join(","))
    {
        resp_headers.insert(OPENSTACK_IMAGE_IMPORT_METHODS, val);
    }
    let store_ids: Vec<String> = state
        .stores
        .list_stores()
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    if !store_ids.is_empty()
        && let Ok(val) = HeaderValue::from_str(&store_ids.join(","))
    {
        resp_headers.insert(OPENSTACK_IMAGE_STORE_IDS, val);
    }
    Ok((StatusCode::CREATED, resp_headers, Json(json_body)))
}

/// `GET /v2/images/{id}` — retrieve a single image with flat properties and `ETag`.
pub async fn get_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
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
    let target = image_to_policy_target(&img, member_opt);
    authorize(&state, &identity, "get_image", &target)?;

    let etag = format!("\"{}\"", img.checksum.as_deref().unwrap_or(&img.id));
    let filtered = filter_image_view_props(&state, &identity, &img);
    let body = image_to_json(
        &filtered,
        state.config.show_image_direct_url,
        state.config.show_multiple_locations,
    );
    Ok((StatusCode::OK, [(header::ETAG, etag)], Json(body)))
}

/// `PATCH /v2/images/{id}` — update image fields/properties using JSON Patch.
pub async fn patch_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
    raw_body: axum::body::Bytes,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    validate_patch_content_type(&headers)?;
    let db = state.require_db()?;
    let existing = db_get_image(db.pool(), &image_id).await?;
    let target = image_to_policy_target(&existing, None);
    authorize(&state, &identity, "modify_image", &target)?;

    let body: Value = serde_json::from_slice(&raw_body)
        .map_err(|e| ApiError::bad_request(format!("Invalid JSON Patch body: {e}")))?;
    let ops = body
        .as_array()
        .ok_or_else(|| ApiError::bad_request("PATCH body must be a JSON array of operations"))?;
    let patch = apply_json_patch(ops)?;

    if let Some(new_owner) = &patch.owner
        && existing.owner.as_deref() != Some(new_owner.as_str())
        && !identity.is_admin
    {
        return Err(ApiError::forbidden("Only admin may change image owner"));
    }

    if let Some(vis) = &patch.visibility {
        if vis == "public" {
            authorize(&state, &identity, "publicize_image", &target)?;
        } else if vis == "community" {
            authorize(&state, &identity, "communitize_image", &target)?;
        }
    }

    let policy_ctx = identity_to_policy_ctx(&identity);
    for key in patch.set_properties.keys() {
        let op = if existing.properties.contains_key(key) {
            PropertyOperation::Update
        } else {
            PropertyOperation::Create
        };
        state
            .property_protections
            .enforce_property(key, op, &policy_ctx, &state.policy)?;
    }
    for key in &patch.remove_properties {
        state.property_protections.enforce_property(
            key,
            PropertyOperation::Delete,
            &policy_ctx,
            &state.policy,
        )?;
    }

    // Enforce image_property_quota on resulting property set
    if !patch.set_properties.is_empty() {
        let mut resulting = existing.properties.clone();
        for key in &patch.remove_properties {
            resulting.remove(key);
        }
        for (k, v) in &patch.set_properties {
            resulting.insert(k.clone(), v.clone());
        }
        enforce_quota(
            count_non_reserved_props(&resulting),
            state.config.image_property_quota,
            "image_property_quota",
        )?;
    }

    let updated = db_update_image(db.pool(), &image_id, &patch).await?;

    // Apply JSON Patch ops targeting /tags against the image_tags table (used by openstack CLI).
    let mut tags_changed = false;
    for op_val in ops {
        if op_val.get("path").and_then(Value::as_str) != Some("/tags") {
            continue;
        }
        let op = op_val.get("op").and_then(Value::as_str).unwrap_or("");
        match op {
            "add" | "replace" => {
                let raw_tags = op_val
                    .get("value")
                    .and_then(Value::as_array)
                    .ok_or_else(|| ApiError::bad_request("tags must be an array of strings"))?;
                let mut desired = Vec::with_capacity(raw_tags.len());
                for v in raw_tags {
                    let s = v.as_str().ok_or_else(|| {
                        ApiError::bad_request("tags items must all be strings")
                    })?;
                    desired.push(s.to_string());
                }
                enforce_quota(
                    desired.len(),
                    state.config.image_tag_quota,
                    "image_tag_quota",
                )?;
                for old_tag in &existing.tags {
                    if !desired.contains(old_tag) {
                        glance_db::repositories::tags::delete_tag(
                            db.pool(),
                            &image_id,
                            old_tag,
                        )
                        .await?;
                    }
                }
                for t in &desired {
                    glance_db::repositories::tags::add_tag(db.pool(), &image_id, t).await?;
                }
                tags_changed = true;
            }
            "remove" => {
                for old_tag in &existing.tags {
                    glance_db::repositories::tags::delete_tag(db.pool(), &image_id, old_tag)
                        .await?;
                }
                tags_changed = true;
            }
            _ => {}
        }
    }
    let final_img = if tags_changed {
        db_get_image(db.pool(), &image_id).await?
    } else {
        updated
    };
    let filtered_final = filter_image_view_props(&state, &identity, &final_img);
    let body = image_to_json(
        &filtered_final,
        state.config.show_image_direct_url,
        state.config.show_multiple_locations,
    );
    state
        .notifier
        .publish(GlanceEvent {
            event_type: "image.update".to_string(),
            payload: body.clone(),
        })
        .await;

    Ok((StatusCode::OK, Json(body)))
}

/// `DELETE /v2/images/{id}` — delete an image and its stored data (`204 No Content`).
pub async fn delete_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let existing = db_get_image(db.pool(), &image_id).await?;
    let target = image_to_policy_target(&existing, None);
    authorize(&state, &identity, "delete_image", &target)?;

    if existing.protected {
        return Err(ApiError::forbidden(format!(
            "Image '{image_id}' is protected and cannot be deleted"
        )));
    }

    if state.config.delayed_delete {
        mark_image_pending_delete(db.pool(), &image_id).await?;
        state
            .notifier
            .publish(GlanceEvent {
                event_type: "image.delete".to_string(),
                payload: json!({ "id": image_id, "status": "pending_delete" }),
            })
            .await;
        return Ok(StatusCode::NO_CONTENT);
    }

    for loc in &existing.locations {
        match state.stores.by_uri(&loc.value) {
            Ok(store) => {
                if let Err(err) = store.delete(&loc.value).await {
                    tracing::warn!(
                        image_id = %image_id,
                        uri = %loc.value,
                        error = %err,
                        "failed to delete image data from store"
                    );
                }
            }
            Err(err) => {
                tracing::warn!(
                    image_id = %image_id,
                    uri = %loc.value,
                    error = %err,
                    "no store available to delete image location"
                );
            }
        }
    }

    db_delete_image(db.pool(), &image_id).await?;
    state
        .notifier
        .publish(GlanceEvent {
            event_type: "image.delete".to_string(),
            payload: json!({ "id": image_id }),
        })
        .await;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v2/images/{id}/tasks` — list tasks associated with an image.
pub async fn get_image_tasks(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    let member = glance_db::members::get_member(db.pool(), &image_id, &identity.project_id)
        .await
        .ok()
        .map(|m| m.member);
    authorize(
        &state,
        &identity,
        "get_image",
        &image_to_policy_target(&img, member),
    )?;
    let rows = list_tasks_by_image(db.pool(), &image_id).await?;
    let tasks: Vec<Value> = rows
        .into_iter()
        .map(crate::handlers::tasks::task_to_json)
        .collect();
    Ok((StatusCode::OK, Json(json!({ "tasks": tasks }))))
}

#[derive(Debug, Deserialize)]
pub struct ImportRequest {
    method: ImportMethod,
    #[serde(default)]
    stores: Vec<String>,
    #[serde(default)]
    all_stores: bool,
}

#[derive(Debug, Deserialize)]
pub struct ImportMethod {
    name: String,
    uri: Option<String>,
    glance_region: Option<String>,
    glance_image_id: Option<String>,
    #[allow(dead_code)]
    glance_service_interface: Option<String>,
}

async fn stream_file_to_store(
    store: &dyn ImageStore,
    image_id: &str,
    path: &std::path::Path,
    max_size: u64,
    hash_algo: &str,
) -> Result<glance_store::StoredObject, ApiError> {
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to stat staged image data: {e}")))?;
    if max_size > 0 && meta.len() > max_size {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Imported image size {} exceeds configured limit {}",
                meta.len(),
                max_size
            ),
        ));
    }
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|e| ApiError::bad_request(format!("Failed to open staged image data: {e}")))?;
    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let path_owned = path.to_path_buf();
    let pump = tokio::spawn(async move {
        let mut buf = vec![0u8; glance_store::STREAM_CHUNK_SIZE];
        loop {
            match file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if tx.send(Ok(bytes::Bytes::copy_from_slice(&buf[..n]))).await.is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx
                        .send(Err(StoreError::Io(format!(
                            "failed reading staged file '{}': {e}",
                            path_owned.display()
                        ))))
                        .await;
                    break;
                }
            }
        }
    });
    let res = store
        .put_stream(image_id, rx, Some(meta.len()), max_size, hash_algo)
        .await;
    let _ = pump.await;
    res.map_err(ApiError::from)
}

/// `POST /v2/images/{id}/import` — interoperable image import (`202 Accepted`).
pub async fn import_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
    Json(req): Json<ImportRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;

    if !state.config.enable_image_import {
        return Err(ApiError::bad_request("Image import is disabled"));
    }

    if !state
        .config
        .enabled_import_methods
        .iter()
        .any(|m| m == &req.method.name)
    {
        return Err(ApiError::bad_request(format!(
            "Import method '{}' is not enabled",
            req.method.name
        )));
    }

    if req.method.name == "copy-image" {
        authorize(
            &state,
            &identity,
            "copy_image",
            &image_to_policy_target(&img, None),
        )?;
        if img.status != "active" {
            return Err(ApiError::conflict(format!(
                "Image '{image_id}' cannot be copied via 'copy-image' in status '{}'",
                img.status
            )));
        }
        let Some(src_loc) = img.locations.first() else {
            return Err(ApiError::conflict(format!(
                "Image '{image_id}' has no source location to copy"
            )));
        };
        let src_store = state.stores.by_uri(&src_loc.value)?;
        let requested_stores: Vec<String> = if req.all_stores {
            state
                .stores
                .list_stores()
                .into_iter()
                .map(|(id, _)| id)
                .collect()
        } else if !req.stores.is_empty() {
            req.stores.clone()
        } else {
            let Some(def) = state.stores.default_backend() else {
                return Err(ApiError::bad_request("No target store configured"));
            };
            vec![def.to_string()]
        };

        let mut target_names = Vec::new();
        for store_name in requested_stores {
            let already_present = img
                .locations
                .iter()
                .any(|l| location_matches_store(l.meta_data.as_deref(), &store_name));
            if already_present {
                if req.all_stores {
                    continue;
                }
                return Err(ApiError::conflict(format!(
                    "Image '{image_id}' is already present in store '{store_name}'"
                )));
            }
            // Validate store exists before mutating status
            let _ = state.stores.get(&store_name)?;
            target_names.push(store_name);
        }
        if target_names.is_empty() {
            return Err(ApiError::conflict(format!(
                "Image '{image_id}' is already available in all target stores"
            )));
        }

        if !transition_image_status(db.pool(), &image_id, "active", "importing").await? {
            return Err(ApiError::conflict(format!(
                "Image '{image_id}' is no longer in 'active' status"
            )));
        }

        for store_name in target_names {
            let dst_store = match state.stores.get(&store_name) {
                Ok(s) => s,
                Err(err) => {
                    let _ = set_image_status(db.pool(), &image_id, "active").await;
                    return Err(err.into());
                }
            };
            let (rx, size_hint) = match src_store.get_stream(&src_loc.value).await {
                Ok(stream) => stream,
                Err(err) => {
                    let _ = set_image_status(db.pool(), &image_id, "active").await;
                    return Err(err.into());
                }
            };
            let stored = match dst_store
                .put_stream(
                    &image_id,
                    rx,
                    size_hint,
                    state.config.image_size_cap,
                    &state.config.hashing_algorithm,
                )
                .await
            {
                Ok(obj) => obj,
                Err(err) => {
                    let _ = set_image_status(db.pool(), &image_id, "active").await;
                    return Err(err.into());
                }
            };
            let meta = json!({ "store": dst_store.name() }).to_string();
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
                let _ = dst_store.delete(&stored.uri).await;
                let _ = set_image_status(db.pool(), &image_id, "active").await;
                return Err(err.into());
            }
        }
        set_image_status(db.pool(), &image_id, "active").await?;
        return Ok(StatusCode::ACCEPTED);
    }

    authorize(
        &state,
        &identity,
        "upload_image",
        &image_to_policy_target(&img, None),
    )?;

    let expected_from = match req.method.name.as_str() {
        "glance-direct" => "uploading",
        "web-download" => {
            if req.method.uri.is_none() {
                return Err(ApiError::bad_request(
                    "web-download import requires method.uri",
                ));
            }
            "queued"
        }
        "glance-download" => {
            if req.method.glance_region.is_none() || req.method.glance_image_id.is_none() {
                return Err(ApiError::bad_request(
                    "glance-download import requires method.glance_region and method.glance_image_id",
                ));
            }
            "queued"
        }
        other => {
            return Err(ApiError::bad_request(format!(
                "Unsupported import method '{other}'"
            )));
        }
    };

    if img.status != expected_from {
        return Err(ApiError::conflict(format!(
            "Image '{image_id}' cannot be imported via '{}' in status '{}'",
            req.method.name, img.status
        )));
    }

    // Resolve one or more target stores (supporting `all_stores: true`).
    let requested_store_names: Vec<String> = if req.all_stores {
        state
            .stores
            .list_stores()
            .into_iter()
            .map(|(id, _)| id)
            .collect()
    } else if !req.stores.is_empty() {
        req.stores.clone()
    } else {
        vec![state.stores.default_store()?.name().to_string()]
    };
    let mut target_stores = Vec::with_capacity(requested_store_names.len());
    for store_name in requested_store_names {
        target_stores.push(state.stores.get(&store_name)?);
    }
    if target_stores.is_empty() {
        return Err(ApiError::bad_request("No target store configured"));
    }

    // Pre-validate glance-download endpoint (static config or Keystone catalog)
    // and pre-fetch remote metadata (existence, active status, size cap, SSRF guard)
    // before mutating local image status.
    let caller_token = headers
        .get(X_AUTH_TOKEN)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    let glance_download_target = if req.method.name == "glance-download" {
        let region = req.method.glance_region.as_deref().unwrap_or_default();
        let remote_id = req.method.glance_image_id.as_deref().unwrap_or_default();
        let endpoint = resolve_glance_endpoint(
            &state.config.glance_region_endpoints,
            region,
            req.method.glance_service_interface.as_deref(),
            caller_token,
            state.validator.as_ref(),
        )
        .await?;
        let (meta_url, file_url) = build_glance_download_urls(
            &endpoint,
            remote_id,
            state.config.glance_download_allow_private_ips,
        )?;
        let client = build_no_redirect_client()?;
        let meta = prefetch_glance_download_meta(
            &client,
            &meta_url,
            caller_token,
            state.config.glance_download_allow_private_ips,
            state.config.image_size_cap,
        )
        .await?;
        Some((file_url, meta.size))
    } else {
        None
    };

    if !transition_image_status(db.pool(), &image_id, expected_from, "saving").await? {
        return Err(ApiError::conflict(format!(
            "Image '{image_id}' is no longer in '{expected_from}' status"
        )));
    }

    let primary_store = target_stores[0].clone();
    let stored_res: Result<glance_store::StoredObject, ApiError> = match req.method.name.as_str() {
        "glance-direct" => {
            let staging_path = std::path::PathBuf::from(&state.config.staging_dir).join(&image_id);
            let mut upload_path = staging_path.clone();
            let mut converted_tmp: Option<std::path::PathBuf> = None;

            if is_import_plugin_enabled(
                &state.config.image_import_plugins,
                PLUGIN_IMAGE_DECOMPRESSION,
            ) && let Err(err) = decompress_staged_file(
                &staging_path,
                state.config.image_size_cap,
                img.container_format.as_deref(),
            )
            .await
            {
                let _ = set_image_status(db.pool(), &image_id, expected_from).await;
                return Err(err);
            }

            if let Some(target_fmt) = state.config.image_conversion_output_format.as_deref()
                && let Some(src_fmt) = img.disk_format.as_deref()
            {
                match state
                    .converter
                    .convert(
                        &staging_path,
                        src_fmt,
                        target_fmt,
                        state.config.image_size_cap,
                    )
                    .await
                {
                    Ok(conv) => {
                        if conv.output_path != staging_path {
                            converted_tmp = Some(conv.output_path.clone());
                            upload_path = conv.output_path;
                        }
                        let mut conv_patch = UpdateImage::default();
                        conv_patch.disk_format = Some(Some(conv.disk_format));
                        conv_patch.container_format = Some(Some(conv.container_format));
                        if conv.virtual_size > 0 {
                            conv_patch.virtual_size = Some(conv.virtual_size as i64);
                        }
                        db_update_image(db.pool(), &image_id, &conv_patch).await?;
                    }
                    Err(err) => {
                        let _ = set_image_status(db.pool(), &image_id, expected_from).await;
                        return Err(err);
                    }
                }
            }

            let res = stream_file_to_store(
                primary_store.as_ref(),
                &image_id,
                &upload_path,
                state.config.image_size_cap,
                &state.config.hashing_algorithm,
            )
            .await;

            if let Err(rm_err) = tokio::fs::remove_file(&staging_path).await {
                tracing::warn!(
                    image_id = %image_id,
                    path = %staging_path.display(),
                    error = %rm_err,
                    "failed to remove staged image file"
                );
            }
            if let Some(tmp_path) = converted_tmp {
                let _ = tokio::fs::remove_file(&tmp_path).await;
            }

            if res.is_ok()
                && is_import_plugin_enabled(
                    &state.config.image_import_plugins,
                    PLUGIN_INJECT_IMAGE_METADATA,
                )
            {
                let policy_ctx = identity_to_policy_ctx(&identity);
                let injected = compute_injected_metadata(
                    &img.properties,
                    &state.config.inject_metadata_properties,
                    &identity.roles,
                    &state.config.inject_metadata_ignore_roles,
                    &state.property_protections,
                    &policy_ctx,
                    &state.policy,
                );
                if !injected.skipped_reserved.is_empty() {
                    tracing::warn!(
                        image_id = %image_id,
                        keys = ?injected.skipped_reserved,
                        "inject_image_metadata skipped reserved os_glance keys"
                    );
                }
                if !injected.skipped_invalid.is_empty() {
                    tracing::warn!(
                        image_id = %image_id,
                        keys = ?injected.skipped_invalid,
                        "inject_image_metadata skipped invalid keys"
                    );
                }
                if !injected.skipped_protected.is_empty() {
                    tracing::warn!(
                        image_id = %image_id,
                        keys = ?injected.skipped_protected,
                        "inject_image_metadata skipped keys denied by property_protections"
                    );
                }
                if !injected.to_apply.is_empty() {
                    let mut inject_patch = UpdateImage::default();
                    inject_patch.set_properties = injected.to_apply;
                    db_update_image(db.pool(), &image_id, &inject_patch).await?;
                }
            }
            res
        }
        "web-download" => {
            let uri = req.method.uri.as_deref().unwrap_or_default();
            match HttpStore::new("web-download") {
                Ok(http) => match http.get_stream(uri).await {
                    Ok((rx, size_hint)) => primary_store
                        .put_stream(
                            &image_id,
                            rx,
                            size_hint,
                            state.config.image_size_cap,
                            &state.config.hashing_algorithm,
                        )
                        .await
                        .map_err(ApiError::from),
                    Err(e) => Err(e.into()),
                },
                Err(e) => Err(e.into()),
            }
        }
        "glance-download" => {
            let (url, expected_size) = match glance_download_target {
                Some((u, s)) => (u, s),
                None => (String::new(), None),
            };
            match HttpStore::new_with_options(
                "glance-download",
                state.config.glance_download_allow_private_ips,
            ) {
                Ok(http) => {
                    match http
                        .get_stream_with_headers(&url, &[("X-Auth-Token", caller_token)])
                        .await
                    {
                        Ok((rx, size_hint)) => match primary_store
                            .put_stream(
                                &image_id,
                                rx,
                                size_hint,
                                state.config.image_size_cap,
                                &state.config.hashing_algorithm,
                            )
                            .await
                        {
                            Ok(obj) => {
                                if let Some(exp) = expected_size
                                    && obj.size != exp
                                {
                                    let _ = primary_store.delete(&obj.uri).await;
                                    Err(ApiError::new(
                                        StatusCode::BAD_GATEWAY,
                                        format!(
                                            "Downloaded data size ({}) does not match expected source image size ({exp})",
                                            obj.size
                                        ),
                                    ))
                                } else {
                                    Ok(obj)
                                }
                            }
                            Err(e) => Err(e.into()),
                        },
                        Err(e) => Err(e.into()),
                    }
                }
                Err(e) => Err(e.into()),
            }
        }
        other => Err(ApiError::bad_request(format!(
            "Unsupported import method '{other}'"
        ))),
    };

    let stored = match stored_res {
        Ok(obj) => obj,
        Err(err) => {
            tracing::error!(image_id = %image_id, error = %err.explanation, "store upload failed during import; reverting status");
            if let Err(revert_err) = set_image_status(db.pool(), &image_id, expected_from).await {
                tracing::error!(
                    image_id = %image_id,
                    error = %revert_err,
                    "failed to revert image status after import store error"
                );
            }
            return Err(err);
        }
    };

    let mut uploaded_copies: Vec<(std::sync::Arc<dyn ImageStore>, String)> =
        vec![(primary_store.clone(), stored.uri.clone())];

    // Copy to any additional requested stores (multi-store / all_stores import).
    for extra_store in &target_stores[1..] {
        let (rx, size_hint) = match primary_store.get_stream(&stored.uri).await {
            Ok(s) => s,
            Err(err) => {
                for (st, uri) in &uploaded_copies {
                    let _ = st.delete(uri).await;
                }
                let _ = set_image_status(db.pool(), &image_id, expected_from).await;
                return Err(err.into());
            }
        };
        match extra_store
            .put_stream(
                &image_id,
                rx,
                size_hint,
                state.config.image_size_cap,
                &state.config.hashing_algorithm,
            )
            .await
        {
            Ok(copy_obj) => uploaded_copies.push((extra_store.clone(), copy_obj.uri)),
            Err(err) => {
                for (st, uri) in &uploaded_copies {
                    let _ = st.delete(uri).await;
                }
                let _ = set_image_status(db.pool(), &image_id, expected_from).await;
                return Err(err.into());
            }
        }
    }

    for (store_ref, uri) in &uploaded_copies {
        let meta = json!({ "store": store_ref.name() }).to_string();
        if let Err(err) = add_location(
            db.pool(),
            &NewLocation {
                image_id: image_id.clone(),
                value: uri.clone(),
                meta_data: Some(meta),
                status: "active".to_string(),
            },
        )
        .await
        {
            tracing::error!(image_id = %image_id, uri = %uri, error = %err, "failed to record imported image location; cleaning up store objects");
            for (st, u) in &uploaded_copies {
                let _ = st.delete(u).await;
            }
            let _ = set_image_status(db.pool(), &image_id, expected_from).await;
            return Err(err.into());
        }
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
        tracing::error!(image_id = %image_id, error = %err, "failed to update imported image metadata; cleaning up store objects");
        for (st, u) in &uploaded_copies {
            let _ = st.delete(u).await;
        }
        let _ = set_image_status(db.pool(), &image_id, "killed").await;
        return Err(err.into());
    }

    Ok(StatusCode::ACCEPTED)
}

/// `DELETE /v2/stores/{store_id}/{image_id}` — remove image copy from a specific store.
pub async fn delete_image_from_store(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((store_id, image_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "get_image_location",
        &image_to_policy_target(&img, None),
    )?;
    authorize(
        &state,
        &identity,
        "delete_image_location",
        &image_to_policy_target(&img, None),
    )?;

    if img.status != "active" {
        return Err(ApiError::conflict(
            "It's not allowed to remove image data from store if image status is not 'active'",
        ));
    }
    if img.locations.len() <= 1 {
        return Err(ApiError::forbidden(
            "Cannot delete image data from the only store containing it. Consider deleting the image instead.",
        ));
    }
    let has_store_loc = img
        .locations
        .iter()
        .any(|loc| location_matches_store(loc.meta_data.as_deref(), &store_id));
    if !has_store_loc {
        return Err(ApiError::not_found(format!(
            "Image {image_id} is not stored in store {store_id}."
        )));
    }

    let store = state.stores.get(&store_id)?;
    for loc in &img.locations {
        if location_matches_store(loc.meta_data.as_deref(), &store_id) {
            match store.delete(&loc.value).await {
                Ok(()) => {}
                Err(StoreError::NotFound(_)) => {
                    tracing::warn!(
                        image_id = %image_id,
                        store_id = %store_id,
                        uri = %loc.value,
                        "image object already missing from store during delete"
                    );
                }
                Err(err) => {
                    return Err(err.into());
                }
            }
        }
    }
    delete_location_by_store(db.pool(), &image_id, &store_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v2/images/{id}/locations` — list locations registered for an image.
pub async fn get_locations(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "fetch_image_location",
        &image_to_policy_target(&img, None),
    )?;

    let locs: Vec<Value> = list_locations(db.pool(), &image_id)
        .await?
        .into_iter()
        .map(|l| {
            let meta: Value = l
                .meta_data
                .as_deref()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_else(|| json!({}));
            json!({
                "url": l.value,
                "metadata": meta,
            })
        })
        .collect();
    Ok((StatusCode::OK, Json(Value::Array(locs))))
}

#[derive(Debug, Deserialize)]
pub struct AddLocationRequest {
    url: String,
    #[serde(default)]
    metadata: Value,
    #[serde(default)]
    validation_data: Option<Value>,
}

/// `POST /v2/images/{id}/locations` — register a new external location for an image (`202 Accepted`).
pub async fn post_location(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
    Json(req): Json<AddLocationRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    if img.status != "queued" {
        return Err(ApiError::conflict(format!(
            "It's not allowed to add locations if image status is {}.",
            img.status
        )));
    }
    authorize(
        &state,
        &identity,
        "add_image_location",
        &image_to_policy_target(&img, None),
    )?;
    let is_service = identity
        .roles
        .iter()
        .any(|r| r.eq_ignore_ascii_case("service"));
    let lower_url = req.url.to_ascii_lowercase();
    let is_http = lower_url.starts_with("http://") || lower_url.starts_with("https://");
    if !is_service && !is_http {
        return Err(ApiError::forbidden(
            "http store must be enabled to use location API by normal user.",
        ));
    }
    if is_http {
        let http = HttpStore::new("add-location")?;
        http.validate_http_uri(&req.url)?;
    }
    if let Some(vd) = &req.validation_data
        && !vd.is_null()
        && !vd.is_object()
    {
        return Err(ApiError::bad_request("validation_data must be an object"));
    }
    enforce_quota(
        img.locations.len() + 1,
        state.config.image_location_quota,
        "image_location_quota",
    )?;

    let loc = add_location(
        db.pool(),
        &NewLocation {
            image_id,
            value: req.url,
            meta_data: Some(req.metadata.to_string()),
            status: "active".to_string(),
        },
    )
    .await?;

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "url": loc.value,
            "metadata": req.metadata,
        })),
    ))
}

/// `POST /v2/images/{id}/actions/deactivate` — deactivate image (`400` on invalid transition).
pub async fn deactivate_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "deactivate",
        &image_to_policy_target(&img, None),
    )?;
    if img.status != "active" && img.status != "deactivated" {
        return Err(ApiError::bad_request(format!(
            "Not allowed to deactivate image in status '{}'",
            img.status
        )));
    }
    set_image_status(db.pool(), &image_id, "deactivated").await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v2/images/{id}/actions/reactivate` — reactivate image (`400` on invalid transition).
pub async fn reactivate_image(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "reactivate",
        &image_to_policy_target(&img, None),
    )?;
    if img.status != "deactivated" && img.status != "active" {
        return Err(ApiError::bad_request(format!(
            "Not allowed to reactivate image in status '{}'",
            img.status
        )));
    }
    set_image_status(db.pool(), &image_id, "active").await?;
    Ok(StatusCode::NO_CONTENT)
}
