//! Image tag and sharing member management handlers.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::IntoResponse;
use glance_db::images::get_image as db_get_image;
use glance_db::members::{
    create_member as db_create_member, delete_member as db_delete_member,
    get_member as db_get_member, list_members as db_list_members,
    update_member as db_update_member,
};
use glance_db::tags::{add_tag as db_add_tag, delete_tag as db_delete_tag};
use glance_db::{MemberView, NewMember, UpdateMember};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::auth::{authenticate, authorize, image_to_policy_target};
use crate::error::ApiError;
use crate::state::AppState;

fn fmt_dt(dt: chrono::NaiveDateTime) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn member_to_json(m: &MemberView) -> Value {
    json!({
        "image_id": m.image_id,
        "member_id": m.member,
        "status": m.status,
        "created_at": fmt_dt(m.created_at),
        "updated_at": fmt_dt(m.updated_at.unwrap_or(m.created_at)),
        "schema": "/v2/schemas/member",
    })
}

/// `PUT /v2/images/{id}/tags/{tag}` — add a tag to an image (`204 No Content`).
pub async fn add_tag(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((image_id, tag)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "modify_image",
        &image_to_policy_target(&img, None),
    )?;
    if !img.tags.contains(&tag) {
        crate::handlers::images::enforce_quota(
            img.tags.len() + 1,
            state.config.image_tag_quota,
            "image_tag_quota",
        )?;
    }
    db_add_tag(db.pool(), &image_id, &tag).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v2/images/{id}/tags/{tag}` — remove a tag from an image (`204 No Content`).
pub async fn delete_tag(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((image_id, tag)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "modify_image",
        &image_to_policy_target(&img, None),
    )?;
    db_delete_tag(db.pool(), &image_id, &tag).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v2/images/{id}/members` — list image sharing members.
pub async fn list_members(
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
        "get_members",
        &image_to_policy_target(&img, None),
    )?;
    let members: Vec<Value> = db_list_members(db.pool(), &image_id)
        .await?
        .iter()
        .map(member_to_json)
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({
            "members": members,
            "schema": "/v2/schemas/members",
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateMemberRequest {
    member: String,
}

/// `POST /v2/images/{id}/members` — add a project member to a shared image.
pub async fn create_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(image_id): Path<String>,
    Json(req): Json<CreateMemberRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "add_member",
        &image_to_policy_target(&img, Some(req.member.clone())),
    )?;
    let existing_members = db_list_members(db.pool(), &image_id).await?;
    crate::handlers::images::enforce_quota(
        existing_members.len() + 1,
        state.config.image_member_quota,
        "image_member_quota",
    )?;

    let created = db_create_member(
        db.pool(),
        &NewMember {
            image_id,
            member: req.member,
            can_share: false,
            status: "pending".to_string(),
        },
    )
    .await?;
    let location = format!("/v2/images/{}/members/{}", created.image_id, created.member);
    Ok((
        StatusCode::OK,
        [(header::LOCATION, location)],
        Json(member_to_json(&created)),
    ))
}

/// `GET /v2/images/{id}/members/{member_id}` — inspect a single sharing member.
pub async fn get_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((image_id, member_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "get_member",
        &image_to_policy_target(&img, Some(member_id.clone())),
    )?;
    let member = db_get_member(db.pool(), &image_id, &member_id).await?;
    Ok((StatusCode::OK, Json(member_to_json(&member))))
}

#[derive(Debug, Deserialize)]
pub struct UpdateMemberRequest {
    status: String,
    can_share: Option<bool>,
}

/// `PUT /v2/images/{id}/members/{member_id}` — update member acceptance status.
pub async fn update_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((image_id, member_id)): Path<(String, String)>,
    Json(req): Json<UpdateMemberRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "modify_member",
        &image_to_policy_target(&img, Some(member_id.clone())),
    )?;
    if !matches!(req.status.as_str(), "pending" | "accepted" | "rejected") {
        return Err(ApiError::bad_request(format!(
            "Invalid member status '{}': expected pending|accepted|rejected",
            req.status
        )));
    }
    let updated = db_update_member(
        db.pool(),
        &image_id,
        &member_id,
        &UpdateMember {
            status: req.status,
            can_share: req.can_share,
        },
    )
    .await?;
    Ok((StatusCode::OK, Json(member_to_json(&updated))))
}

/// `DELETE /v2/images/{id}/members/{member_id}` — remove a sharing member (`204`).
pub async fn delete_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((image_id, member_id)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    let db = state.require_db()?;
    let img = db_get_image(db.pool(), &image_id).await?;
    authorize(
        &state,
        &identity,
        "delete_member",
        &image_to_policy_target(&img, Some(member_id.clone())),
    )?;
    db_delete_member(db.pool(), &image_id, &member_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
