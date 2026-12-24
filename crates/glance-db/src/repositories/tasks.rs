use chrono::Utc;
use sqlx::MySqlPool;

use crate::error::DbError;
use crate::models::{NewTask, TaskView};

pub async fn list_tasks(pool: &MySqlPool, owner: Option<&str>) -> Result<Vec<TaskView>, DbError> {
    let rows = match owner {
        Some(owner_id) => {
            sqlx::query_as::<_, TaskView>(
                "SELECT t.id, t.type, t.status, t.owner, t.expires_at, t.created_at, t.updated_at, \
                 t.deleted_at, t.deleted, t.image_id, t.request_id, t.user_id, \
                 ti.input, ti.result, ti.message \
                 FROM tasks t LEFT JOIN task_info ti ON t.id = ti.task_id \
                 WHERE t.deleted = 0 AND t.owner = ? ORDER BY t.created_at DESC",
            )
            .bind(owner_id)
            .fetch_all(pool)
            .await?
        }
        None => {
            sqlx::query_as::<_, TaskView>(
                "SELECT t.id, t.type, t.status, t.owner, t.expires_at, t.created_at, t.updated_at, \
                 t.deleted_at, t.deleted, t.image_id, t.request_id, t.user_id, \
                 ti.input, ti.result, ti.message \
                 FROM tasks t LEFT JOIN task_info ti ON t.id = ti.task_id \
                 WHERE t.deleted = 0 ORDER BY t.created_at DESC",
            )
            .fetch_all(pool)
            .await?
        }
    };
    Ok(rows)
}

pub async fn get_task(pool: &MySqlPool, task_id: &str) -> Result<TaskView, DbError> {
    let row = sqlx::query_as::<_, TaskView>(
        "SELECT t.id, t.type, t.status, t.owner, t.expires_at, t.created_at, t.updated_at, \
         t.deleted_at, t.deleted, t.image_id, t.request_id, t.user_id, \
         ti.input, ti.result, ti.message \
         FROM tasks t LEFT JOIN task_info ti ON t.id = ti.task_id \
         WHERE t.id = ? AND t.deleted = 0",
    )
    .bind(task_id)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| DbError::NotFound(format!("task '{task_id}'")))
}

pub async fn create_task(pool: &MySqlPool, new_task: &NewTask) -> Result<TaskView, DbError> {
    let now = Utc::now().naive_utc();
    sqlx::query(
        "INSERT INTO tasks (id, type, status, owner, expires_at, created_at, updated_at, \
         deleted, image_id, request_id, user_id) \
         VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)",
    )
    .bind(&new_task.id)
    .bind(&new_task.task_type)
    .bind(&new_task.status)
    .bind(&new_task.owner)
    .bind(new_task.expires_at)
    .bind(now)
    .bind(now)
    .bind(&new_task.image_id)
    .bind(&new_task.request_id)
    .bind(&new_task.user_id)
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT INTO task_info (task_id, input, result, message) VALUES (?, ?, ?, ?)",
    )
    .bind(&new_task.id)
    .bind(&new_task.input)
    .bind(&new_task.result)
    .bind(&new_task.message)
    .execute(pool)
    .await?;

    get_task(pool, &new_task.id).await
}

pub async fn delete_task(pool: &MySqlPool, task_id: &str) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE tasks SET deleted = 1, deleted_at = ?, updated_at = ? WHERE id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(task_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("task '{task_id}'")));
    }
    Ok(())
}

pub async fn list_tasks_by_image(
    pool: &MySqlPool,
    image_id: &str,
) -> Result<Vec<TaskView>, DbError> {
    let rows = sqlx::query_as::<_, TaskView>(
        "SELECT t.id, t.type, t.status, t.owner, t.expires_at, t.created_at, t.updated_at, \
         t.deleted_at, t.deleted, t.image_id, t.request_id, t.user_id, \
         ti.input, ti.result, ti.message \
         FROM tasks t LEFT JOIN task_info ti ON t.id = ti.task_id \
         WHERE t.image_id = ? AND t.deleted = 0 ORDER BY t.created_at DESC",
    )
    .bind(image_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
