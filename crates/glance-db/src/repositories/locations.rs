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

/// Checks whether a location's JSON `meta_data` matches `store_name`.
///
/// Handles both compact (`{"store":"foo"}`) and spaced (`{"store": "foo"}`) JSON.
pub fn location_matches_store(meta_data: Option<&str>, store_name: &str) -> bool {
    let Some(raw) = meta_data else {
        return false;
    };
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) else {
        return false;
    };
    val.get("store").and_then(serde_json::Value::as_str) == Some(store_name)
}

pub async fn delete_location_by_store(
    pool: &MySqlPool,
    image_id: &str,
    store_name: &str,
) -> Result<u64, DbError> {
    let locations = list_locations(pool, image_id).await?;
    let matching_ids: Vec<i32> = locations
        .into_iter()
        .filter(|loc| location_matches_store(loc.meta_data.as_deref(), store_name))
        .map(|loc| loc.id)
        .collect();

    if matching_ids.is_empty() {
        return Ok(0);
    }

    let now = Utc::now().naive_utc();
    let mut affected: u64 = 0;
    for id in matching_ids {
        let res = sqlx::query(
            "UPDATE image_locations SET status = 'deleted', deleted = 1, deleted_at = ?, updated_at = ? \
             WHERE id = ? AND image_id = ? AND deleted = 0",
        )
        .bind(now)
        .bind(now)
        .bind(id)
        .bind(image_id)
        .execute(pool)
        .await?;
        affected += res.rows_affected();
    }
    Ok(affected)
}
