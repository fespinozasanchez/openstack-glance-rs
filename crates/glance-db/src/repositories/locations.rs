use chrono::Utc;
use sqlx::MySqlPool;

use crate::error::DbError;
use crate::models::{LocationView, NewLocation};

pub async fn list_locations(pool: &MySqlPool, image_id: &str) -> Result<Vec<LocationView>, DbError> {
    let rows = sqlx::query_as::<_, LocationView>(
        "SELECT id, image_id, value, created_at, updated_at, deleted_at, deleted, meta_data, status \
         FROM image_locations WHERE image_id = ? AND deleted = 0 ORDER BY id ASC",
    )
    .bind(image_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn add_location(
    pool: &MySqlPool,
    new_loc: &NewLocation,
) -> Result<LocationView, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "INSERT INTO image_locations (image_id, value, created_at, updated_at, deleted, meta_data, status) \
         VALUES (?, ?, ?, ?, 0, ?, ?)",
    )
    .bind(&new_loc.image_id)
    .bind(&new_loc.value)
    .bind(now)
    .bind(now)
    .bind(&new_loc.meta_data)
    .bind(&new_loc.status)
    .execute(pool)
    .await?;

    let id = res.last_insert_id() as i32;
    let row = sqlx::query_as::<_, LocationView>(
        "SELECT id, image_id, value, created_at, updated_at, deleted_at, deleted, meta_data, status \
         FROM image_locations WHERE id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_location_by_store(
    pool: &MySqlPool,
    image_id: &str,
    store_name: &str,
) -> Result<u64, DbError> {
    let now = Utc::now().naive_utc();
    let pattern = format!("%\"store\": \"{store_name}\"%");
    let res = sqlx::query(
        "UPDATE image_locations SET status = 'deleted', deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE image_id = ? AND deleted = 0 AND meta_data LIKE ?",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .bind(pattern)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}
