use chrono::Utc;
use sqlx::MySqlPool;

use crate::error::DbError;
use crate::models::{MemberView, NewMember, UpdateMember};

pub async fn list_members(pool: &MySqlPool, image_id: &str) -> Result<Vec<MemberView>, DbError> {
    let rows = sqlx::query_as::<_, MemberView>(
        "SELECT id, image_id, member, can_share, created_at, updated_at, deleted_at, deleted, status \
         FROM image_members WHERE image_id = ? AND deleted = 0 ORDER BY member ASC",
    )
    .bind(image_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_member(
    pool: &MySqlPool,
    image_id: &str,
    member_id: &str,
) -> Result<MemberView, DbError> {
    let row = sqlx::query_as::<_, MemberView>(
        "SELECT id, image_id, member, can_share, created_at, updated_at, deleted_at, deleted, status \
         FROM image_members WHERE image_id = ? AND member = ? AND deleted = 0",
    )
    .bind(image_id)
    .bind(member_id)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| DbError::NotFound(format!("member '{member_id}' on image '{image_id}'")))
}

pub async fn create_member(
    pool: &MySqlPool,
    new_member: &NewMember,
) -> Result<MemberView, DbError> {
    let now = Utc::now().naive_utc();
    sqlx::query(
        "INSERT INTO image_members (image_id, member, can_share, created_at, updated_at, deleted, status) \
         VALUES (?, ?, ?, ?, ?, 0, ?)",
    )
    .bind(&new_member.image_id)
    .bind(&new_member.member)
    .bind(new_member.can_share)
    .bind(now)
    .bind(now)
    .bind(&new_member.status)
    .execute(pool)
    .await?;
    get_member(pool, &new_member.image_id, &new_member.member).await
}

pub async fn update_member(
    pool: &MySqlPool,
    image_id: &str,
    member_id: &str,
    patch: &UpdateMember,
) -> Result<MemberView, DbError> {
    let existing = get_member(pool, image_id, member_id).await?;
    let now = Utc::now().naive_utc();
    sqlx::query(
        "UPDATE image_members SET status = ?, can_share = ?, updated_at = ? \
         WHERE image_id = ? AND member = ? AND deleted = 0",
    )
    .bind(&patch.status)
    .bind(patch.can_share.unwrap_or(existing.can_share))
    .bind(now)
    .bind(image_id)
    .bind(member_id)
    .execute(pool)
    .await?;
    get_member(pool, image_id, member_id).await
}

pub async fn delete_member(
    pool: &MySqlPool,
    image_id: &str,
    member_id: &str,
) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE image_members SET deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE image_id = ? AND member = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .bind(member_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "member '{member_id}' on image '{image_id}'"
        )));
    }
    Ok(())
}
