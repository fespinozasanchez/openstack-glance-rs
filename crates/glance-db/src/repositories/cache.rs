use chrono::Utc;
use sqlx::MySqlPool;

use crate::error::DbError;
use crate::models::{CachedImageView, NodeReferenceView, UpsertCachedImage};

pub async fn list_cached_images(pool: &MySqlPool) -> Result<Vec<CachedImageView>, DbError> {
    let rows = sqlx::query_as::<_, CachedImageView>(
        "SELECT id, image_id, last_accessed, last_modified, size, hits, checksum, node_reference_id \
         FROM cached_images ORDER BY last_accessed DESC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn upsert_cached_image(
    pool: &MySqlPool,
    entry: &UpsertCachedImage,
) -> Result<CachedImageView, DbError> {
    let now = Utc::now().naive_utc();
    let existing: Option<i64> = sqlx::query_scalar(
        "SELECT id FROM cached_images WHERE image_id = ? AND node_reference_id = ?",
    )
    .bind(&entry.image_id)
    .bind(entry.node_reference_id)
    .fetch_optional(pool)
    .await?;

    let id = match existing {
        Some(existing_id) => {
            sqlx::query(
                "UPDATE cached_images SET last_accessed = ?, last_modified = ?, size = ?, \
                 hits = ?, checksum = ? WHERE id = ?",
            )
            .bind(now)
            .bind(now)
            .bind(entry.size)
            .bind(entry.hits)
            .bind(&entry.checksum)
            .bind(existing_id)
            .execute(pool)
            .await?;
            existing_id
        }
        None => {
            let res = sqlx::query(
                "INSERT INTO cached_images (image_id, last_accessed, last_modified, size, hits, checksum, node_reference_id) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&entry.image_id)
            .bind(now)
            .bind(now)
            .bind(entry.size)
            .bind(entry.hits)
            .bind(&entry.checksum)
            .bind(entry.node_reference_id)
            .execute(pool)
            .await?;
            res.last_insert_id() as i64
        }
    };

    let row = sqlx::query_as::<_, CachedImageView>(
        "SELECT id, image_id, last_accessed, last_modified, size, hits, checksum, node_reference_id \
         FROM cached_images WHERE id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_cached_image(pool: &MySqlPool, image_id: &str) -> Result<u64, DbError> {
    let res = sqlx::query("DELETE FROM cached_images WHERE image_id = ?")
        .bind(image_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

pub async fn clear_cache(pool: &MySqlPool) -> Result<u64, DbError> {
    let res = sqlx::query("DELETE FROM cached_images").execute(pool).await?;
    Ok(res.rows_affected())
}

pub async fn get_cached_nodes(pool: &MySqlPool) -> Result<Vec<NodeReferenceView>, DbError> {
    let rows = sqlx::query_as::<_, NodeReferenceView>(
        "SELECT node_reference_id, node_reference_url FROM node_reference ORDER BY node_reference_id ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_cached_nodes_for_image(
    pool: &MySqlPool,
    image_id: &str,
) -> Result<Vec<NodeReferenceView>, DbError> {
    let rows = sqlx::query_as::<_, NodeReferenceView>(
        "SELECT DISTINCT n.node_reference_id, n.node_reference_url \
         FROM node_reference n \
         INNER JOIN cached_images c ON c.node_reference_id = n.node_reference_id \
         WHERE c.image_id = ? \
         ORDER BY n.node_reference_id ASC",
    )
    .bind(image_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
