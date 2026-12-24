//! Glance v2 async tasks API handlers (`/v2/tasks`).

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use glance_db::tasks::{
    create_task as db_create_task, delete_task as db_delete_task, get_task as db_get_task,
    list_tasks as db_list_tasks,
};
use glance_db::{NewTask, TaskView};
use glance_policy::PolicyTarget;
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::auth::{authenticate, authorize};
use crate::error::ApiError;
use crate::state::AppState;

fn fmt_dt(dt: chrono::NaiveDateTime) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Convert a [`TaskView`] to Glance v2 JSON representation.
pub fn task_to_json(t: TaskView) -> Value {
    let input_val: Value = t
        .input
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!({}));
    let result_val: Value = t
        .result
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or(Value::Null);

    json!({
        "id": t.id,
        "type": t.task_type,
        "status": t.status,
        "owner": t.owner,
        "input": input_val,
        "result": result_val,
        "message": t.message.unwrap_or_default(),
        "image_id": t.image_id,
        "request_id": t.request_id,
        "user_id": t.user_id,
        "created_at": fmt_dt(t.created_at),
        "updated_at": fmt_dt(t.updated_at.unwrap_or(t.created_at)),
        "expires_at": t.expires_at.map(fmt_dt),
        "self": format!("/v2/tasks/{}", t.id),
        "schema": "/v2/schemas/task",
    })
}

/// `GET /v2/tasks` — list tasks (admin-only per `oslo.policy`).
pub async fn list_tasks(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "get_tasks", &PolicyTarget::default())?;
    let db = state.require_db()?;
    let owner = if identity.is_admin {
        None
    } else {
        Some(identity.project_id.as_str())
    };
    let tasks: Vec<Value> = db_list_tasks(db.pool(), owner)
        .await?
        .into_iter()
        .map(task_to_json)
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({
            "tasks": tasks,
            "first": "/v2/tasks",
            "schema": "/v2/schemas/tasks",
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateTaskRequest {
    #[serde(rename = "type")]
    task_type: String,
    #[serde(default)]
    input: Value,
    image_id: Option<String>,
}

/// `POST /v2/tasks` — create a new task (`201 Created`).
pub async fn create_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateTaskRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "add_task", &PolicyTarget::default())?;
    let db = state.require_db()?;
    let id = Uuid::new_v4().to_string();
    let created = db_create_task(
        db.pool(),
        &NewTask {
            id,
            task_type: req.task_type,
            status: "pending".to_string(),
            owner: identity.project_id.clone(),
            expires_at: None,
            image_id: req.image_id,
            request_id: None,
            user_id: Some(identity.user_id),
            input: Some(req.input.to_string()),
            result: None,
            message: None,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(task_to_json(created))))
}

/// `GET /v2/tasks/{id}` — retrieve a single task.
pub async fn get_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "get_task", &PolicyTarget::default())?;
    let db = state.require_db()?;
    let task = db_get_task(db.pool(), &task_id).await?;
    Ok((StatusCode::OK, Json(task_to_json(task))))
}

/// `DELETE /v2/tasks/{id}` — soft-delete a task (`204 No Content`).
pub async fn delete_task(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(task_id): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(&state, &identity, "tasks_api_access", &PolicyTarget::default())?;
    let db = state.require_db()?;
    db_delete_task(db.pool(), &task_id).await?;
    Ok(StatusCode::NO_CONTENT)
}
