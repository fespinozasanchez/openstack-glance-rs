use chrono::Utc;
use sqlx::MySqlPool;

use crate::error::DbError;

pub async fn list_tags(pool: &MySqlPool, image_id: &str) -> Result<Vec<String>, DbError> {
    let tags = sqlx::query_scalar::<_, String>(
        "SELECT value FROM image_tags WHERE image_id = ? AND deleted = 0 ORDER BY value ASC",
    )
    .bind(image_id)
    .fetch_all(pool)
    .await?;
    Ok(tags)
}

pub async fn add_tag(pool: &MySqlPool, image_id: &str, value: &str) -> Result<(), DbError> {
    let exists: Option<i32> = sqlx::query_scalar(
        "SELECT id FROM image_tags WHERE image_id = ? AND value = ? AND deleted = 0",
    )
    .bind(image_id)
    .bind(value)
    .fetch_optional(pool)
    .await?;
    if exists.is_some() {
        return Ok(());
    }
    let now = Utc::now().naive_utc();
    sqlx::query(
        "INSERT INTO image_tags (image_id, value, created_at, updated_at, deleted) \
         VALUES (?, ?, ?, ?, 0)",
    )
    .bind(image_id)
    .bind(value)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    Ok(())
}

pub async fn delete_tag(pool: &MySqlPool, image_id: &str, value: &str) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE image_tags SET deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE image_id = ? AND value = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .bind(value)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "tag '{value}' on image '{image_id}'"
        )));
    }
    Ok(())
}
