use std::collections::BTreeMap;

use chrono::Utc;
use sqlx::{MySql, MySqlPool, QueryBuilder};

use crate::error::DbError;
use crate::models::{
    ImageFilters, ImagePropertyRow, ImageRow, ImageView, LocationView, NewImage, UpdateImage,
};

async fn hydrate_image(pool: &MySqlPool, row: ImageRow) -> Result<ImageView, DbError> {
    let props: Vec<ImagePropertyRow> = sqlx::query_as(
        "SELECT id, image_id, name, value, created_at, updated_at, deleted_at, deleted \
         FROM image_properties WHERE image_id = ? AND deleted = 0 ORDER BY name ASC",
    )
    .bind(&row.id)
    .fetch_all(pool)
    .await?;

    let mut properties = BTreeMap::new();
    for p in props {
        if let Some(v) = p.value {
            properties.insert(p.name, v);
        }
    }

    let tags: Vec<String> = sqlx::query_scalar(
        "SELECT value FROM image_tags WHERE image_id = ? AND deleted = 0 ORDER BY value ASC",
    )
    .bind(&row.id)
    .fetch_all(pool)
    .await?;

    let locations: Vec<LocationView> = sqlx::query_as(
        "SELECT id, image_id, value, created_at, updated_at, deleted_at, deleted, meta_data, status \
         FROM image_locations WHERE image_id = ? AND deleted = 0 ORDER BY id ASC",
    )
    .bind(&row.id)
    .fetch_all(pool)
    .await?;

    Ok(ImageView::from_row(row, properties, tags, locations))
}

/// Resolve an API `sort_key` and `sort_dir` to validated SQL column & direction.
pub fn resolve_sort(sort_key: Option<&str>, sort_dir: Option<&str>) -> (&'static str, &'static str) {
    let col = match sort_key {
        Some("name") => "i.name",
        Some("status") => "i.status",
        Some("size") => "i.size",
        Some("updated_at") => "i.updated_at",
        Some("disk_format") => "i.disk_format",
        Some("container_format") => "i.container_format",
        Some("id") => "i.id",
        _ => "i.created_at",
    };
    let dir = match sort_dir {
        Some(d) if d.eq_ignore_ascii_case("asc") => "ASC",
        _ => "DESC",
    };
    (col, dir)
}

fn push_marker_clause<'a, T>(
    qb: &mut QueryBuilder<'a, MySql>,
    sort_col: &'static str,
    sort_dir: &'static str,
    marker_id: &str,
    marker_val: Option<T>,
) where
    T: sqlx::Encode<'a, MySql> + sqlx::Type<MySql> + Clone + Send + 'a,
{
    let op = if sort_dir == "ASC" { ">" } else { "<" };
    let id = marker_id.to_string();
    qb.push(" AND (");
    match marker_val {
        Some(val) => {
            qb.push("(")
                .push(sort_col)
                .push(" ")
                .push(op)
                .push(" ")
                .push_bind(val.clone())
                .push(")");
            if sort_dir == "DESC" {
                qb.push(" OR (").push(sort_col).push(" IS NULL)");
            }
            qb.push(" OR (")
                .push(sort_col)
                .push(" = ")
                .push_bind(val)
                .push(" AND i.id ")
                .push(op)
                .push(" ")
                .push_bind(id)
                .push(")");
        }
        None => {
            if sort_dir == "ASC" {
                qb.push("(")
                    .push(sort_col)
                    .push(" IS NOT NULL) OR (")
                    .push(sort_col)
                    .push(" IS NULL AND i.id > ")
                    .push_bind(id)
                    .push(")");
            } else {
                qb.push(sort_col)
                    .push(" IS NULL AND i.id < ")
                    .push_bind(id);
            }
        }
    }
    qb.push(")");
}

pub async fn list_images(
    pool: &MySqlPool,
    filters: &ImageFilters,
) -> Result<Vec<ImageView>, DbError> {
    let (sort_col, sort_dir) = resolve_sort(
        filters.sort_key.as_deref(),
        filters.sort_dir.as_deref(),
    );

    let marker_row: Option<ImageRow> = if let Some(marker) = &filters.marker {
        let row: Option<ImageRow> = sqlx::query_as(
            "SELECT id, name, size, status, created_at, updated_at, deleted_at, deleted, \
             disk_format, container_format, checksum, owner, min_disk, min_ram, protected, \
             virtual_size, visibility, os_hidden, os_hash_algo, os_hash_value \
             FROM images WHERE id = ? AND deleted = 0",
        )
        .bind(marker)
        .fetch_optional(pool)
        .await?;
        Some(row.ok_or_else(|| DbError::Invalid(format!("cannot find marker image '{marker}'")))?)
    } else {
        None
    };

    let mut qb: QueryBuilder<MySql> = QueryBuilder::new(
        "SELECT i.id, i.name, i.size, i.status, i.created_at, i.updated_at, i.deleted_at, \
         i.deleted, i.disk_format, i.container_format, i.checksum, i.owner, i.min_disk, \
         i.min_ram, i.protected, i.virtual_size, i.visibility, i.os_hidden, \
         i.os_hash_algo, i.os_hash_value FROM images i WHERE 1=1",
    );

    if !filters.show_deleted {
        qb.push(" AND i.deleted = 0");
    }
    if let Some(name) = &filters.name {
        qb.push(" AND i.name = ").push_bind(name);
    }
    if let Some(status) = &filters.status {
        qb.push(" AND i.status = ").push_bind(status);
    }
    if let Some(owner) = &filters.owner {
        qb.push(" AND i.owner = ").push_bind(owner);
    }
    if let Some(vis) = &filters.visibility {
        qb.push(" AND i.visibility = ").push_bind(vis);
    }
    if let Some(df) = &filters.disk_format {
        qb.push(" AND i.disk_format = ").push_bind(df);
    }
    if let Some(cf) = &filters.container_format {
        qb.push(" AND i.container_format = ").push_bind(cf);
    }
    if let Some(hidden) = filters.os_hidden {
        qb.push(" AND i.os_hidden = ").push_bind(hidden);
    }
    if let Some(tag) = &filters.tag {
        qb.push(
            " AND EXISTS (SELECT 1 FROM image_tags t WHERE t.image_id = i.id AND t.deleted = 0 AND t.value = ",
        )
        .push_bind(tag)
        .push(")");
    }
    for tag in &filters.tags {
        qb.push(
            " AND EXISTS (SELECT 1 FROM image_tags t WHERE t.image_id = i.id AND t.deleted = 0 AND t.value = ",
        )
        .push_bind(tag)
        .push(")");
    }
    if let Some(min) = filters.size_min {
        qb.push(" AND i.size >= ").push_bind(min);
    }
    if let Some(max) = filters.size_max {
        qb.push(" AND i.size <= ").push_bind(max);
    }
    if let Some(cs) = &filters.checksum {
        qb.push(" AND i.checksum = ").push_bind(cs);
    }
    if let Some(proj) = &filters.visible_to_project {
        qb.push(" AND (i.owner = ")
            .push_bind(proj)
            .push(" OR i.visibility IN ('public', 'community') OR (i.visibility = 'shared' AND EXISTS (SELECT 1 FROM image_members m WHERE m.image_id = i.id AND m.deleted = 0 AND m.member = ")
            .push_bind(proj);
        match filters.member_status.as_deref() {
            Some("all") => {}
            Some(ms) => {
                qb.push(" AND m.status = ").push_bind(ms.to_string());
            }
            None => {
                qb.push(" AND m.status = 'accepted'");
            }
        }
        qb.push(")))");
    } else if let Some(member_id) = &filters.member_id {
        qb.push(
            " AND EXISTS (SELECT 1 FROM image_members m WHERE m.image_id = i.id AND m.deleted = 0 AND m.member = ",
        )
        .push_bind(member_id);
        if let Some(ms) = &filters.member_status
            && ms != "all"
        {
            qb.push(" AND m.status = ").push_bind(ms);
        }
        qb.push(")");
    }
    if let Some(m) = &marker_row {
        match sort_col {
            "i.id" => {
                let op = if sort_dir == "ASC" { ">" } else { "<" };
                qb.push(" AND i.id ")
                    .push(op)
                    .push(" ")
                    .push_bind(m.id.clone());
            }
            "i.name" => push_marker_clause(&mut qb, sort_col, sort_dir, &m.id, m.name.clone()),
            "i.status" => {
                push_marker_clause(&mut qb, sort_col, sort_dir, &m.id, Some(m.status.clone()))
            }
            "i.size" => push_marker_clause(&mut qb, sort_col, sort_dir, &m.id, m.size),
            "i.updated_at" => push_marker_clause(&mut qb, sort_col, sort_dir, &m.id, m.updated_at),
            "i.disk_format" => {
                push_marker_clause(&mut qb, sort_col, sort_dir, &m.id, m.disk_format.clone())
            }
            "i.container_format" => push_marker_clause(
                &mut qb,
                sort_col,
                sort_dir,
                &m.id,
                m.container_format.clone(),
            ),
            _ => push_marker_clause(&mut qb, sort_col, sort_dir, &m.id, Some(m.created_at)),
        }
    }

    qb.push(" ORDER BY ")
        .push(sort_col)
        .push(" ")
        .push(sort_dir)
        .push(", i.id ")
        .push(sort_dir);

    if let Some(limit) = filters.limit {
        qb.push(" LIMIT ").push_bind(limit.max(0));
    }

    let rows: Vec<ImageRow> = qb.build_query_as().fetch_all(pool).await?;
    let mut views = Vec::with_capacity(rows.len());
    for row in rows {
        views.push(hydrate_image(pool, row).await?);
    }
    Ok(views)
}

pub async fn get_image(pool: &MySqlPool, image_id: &str) -> Result<ImageView, DbError> {
    let row: Option<ImageRow> = sqlx::query_as(
        "SELECT id, name, size, status, created_at, updated_at, deleted_at, deleted, \
         disk_format, container_format, checksum, owner, min_disk, min_ram, protected, \
         virtual_size, visibility, os_hidden, os_hash_algo, os_hash_value \
         FROM images WHERE id = ? AND deleted = 0",
    )
    .bind(image_id)
    .fetch_optional(pool)
    .await?;

    let row = row.ok_or_else(|| DbError::NotFound(format!("image '{image_id}'")))?;
    hydrate_image(pool, row).await
}

pub async fn create_image(pool: &MySqlPool, new_img: &NewImage) -> Result<ImageView, DbError> {
    let now = Utc::now().naive_utc();
    sqlx::query(
        "INSERT INTO images (id, name, size, status, created_at, updated_at, deleted, \
         disk_format, container_format, checksum, owner, min_disk, min_ram, protected, \
         virtual_size, visibility, os_hidden, os_hash_algo, os_hash_value) \
         VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&new_img.id)
    .bind(&new_img.name)
    .bind(new_img.size)
    .bind(&new_img.status)
    .bind(now)
    .bind(now)
    .bind(&new_img.disk_format)
    .bind(&new_img.container_format)
    .bind(&new_img.checksum)
    .bind(&new_img.owner)
    .bind(new_img.min_disk)
    .bind(new_img.min_ram)
    .bind(new_img.protected)
    .bind(new_img.virtual_size)
    .bind(&new_img.visibility)
    .bind(new_img.os_hidden)
    .bind(&new_img.os_hash_algo)
    .bind(&new_img.os_hash_value)
    .execute(pool)
    .await?;

    for (name, value) in &new_img.properties {
        sqlx::query(
            "INSERT INTO image_properties (image_id, name, value, created_at, updated_at, deleted) \
             VALUES (?, ?, ?, ?, ?, 0)",
        )
        .bind(&new_img.id)
        .bind(name)
        .bind(value)
        .bind(now)
        .bind(now)
        .execute(pool)
        .await?;
    }

    for tag in &new_img.tags {
        sqlx::query(
            "INSERT INTO image_tags (image_id, value, created_at, updated_at, deleted) \
             VALUES (?, ?, ?, ?, 0)",
        )
        .bind(&new_img.id)
        .bind(tag)
        .bind(now)
        .bind(now)
        .execute(pool)
        .await?;
    }

    get_image(pool, &new_img.id).await
}

pub async fn update_image(
    pool: &MySqlPool,
    image_id: &str,
    patch: &UpdateImage,
) -> Result<ImageView, DbError> {
    let existing = get_image(pool, image_id).await?;
    let now = Utc::now().naive_utc();

    let name = match &patch.name {
        Some(v) => v.as_deref(),
        None => existing.name.as_deref(),
    };
    let disk_format = match &patch.disk_format {
        Some(v) => v.as_deref(),
        None => existing.disk_format.as_deref(),
    };
    let container_format = match &patch.container_format {
        Some(v) => v.as_deref(),
        None => existing.container_format.as_deref(),
    };

    sqlx::query(
        "UPDATE images SET name = ?, status = ?, disk_format = ?, container_format = ?, \
         owner = ?, min_disk = ?, min_ram = ?, protected = ?, virtual_size = ?, \
         visibility = ?, os_hidden = ?, updated_at = ? WHERE id = ? AND deleted = 0",
    )
    .bind(name)
    .bind(patch.status.as_deref().unwrap_or(&existing.status))
    .bind(disk_format)
    .bind(container_format)
    .bind(patch.owner.as_ref().or(existing.owner.as_ref()))
    .bind(patch.min_disk.unwrap_or(existing.min_disk))
    .bind(patch.min_ram.unwrap_or(existing.min_ram))
    .bind(patch.protected.unwrap_or(existing.protected))
    .bind(patch.virtual_size.or(existing.virtual_size))
    .bind(
        patch
            .visibility
            .as_deref()
            .unwrap_or(&existing.visibility),
    )
    .bind(patch.os_hidden.unwrap_or(existing.os_hidden))
    .bind(now)
    .bind(image_id)
    .execute(pool)
    .await?;

    for key in &patch.remove_properties {
        sqlx::query(
            "UPDATE image_properties SET deleted = 1, deleted_at = ?, updated_at = ? \
             WHERE image_id = ? AND name = ? AND deleted = 0",
        )
        .bind(now)
        .bind(now)
        .bind(image_id)
        .bind(key)
        .execute(pool)
        .await?;
    }

    for (key, value) in &patch.set_properties {
        let updated = sqlx::query(
            "UPDATE image_properties SET value = ?, updated_at = ? \
             WHERE image_id = ? AND name = ? AND deleted = 0",
        )
        .bind(value)
        .bind(now)
        .bind(image_id)
        .bind(key)
        .execute(pool)
        .await?;

        if updated.rows_affected() == 0 {
            sqlx::query(
                "INSERT INTO image_properties (image_id, name, value, created_at, updated_at, deleted) \
                 VALUES (?, ?, ?, ?, ?, 0)",
            )
            .bind(image_id)
            .bind(key)
            .bind(value)
            .bind(now)
            .bind(now)
            .execute(pool)
            .await?;
        }
    }

    get_image(pool, image_id).await
}

pub async fn delete_image(pool: &MySqlPool, image_id: &str) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let mut tx = pool.begin().await?;

    let res = sqlx::query(
        "UPDATE images SET status = 'deleted', deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("image '{image_id}'")));
    }

    sqlx::query(
        "UPDATE image_locations SET status = 'deleted', deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE image_id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE image_properties SET deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE image_id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE image_tags SET deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE image_id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE image_members SET deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE image_id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

/// Atomically transitions an image's status from `from_status` to `to_status`.
///
/// Returns `Ok(true)` if the row was updated, or `Ok(false)` if the image did not
/// match `from_status` (or does not exist / is deleted).
pub async fn transition_image_status(
    pool: &MySqlPool,
    image_id: &str,
    from_status: &str,
    to_status: &str,
) -> Result<bool, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE images SET status = ?, updated_at = ? \
         WHERE id = ? AND status = ? AND deleted = 0",
    )
    .bind(to_status)
    .bind(now)
    .bind(image_id)
    .bind(from_status)
    .execute(pool)
    .await?;

    Ok(res.rows_affected() > 0)
}

pub async fn set_image_status(
    pool: &MySqlPool,
    image_id: &str,
    status: &str,
) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE images SET status = ?, updated_at = ? WHERE id = ? AND deleted = 0",
    )
    .bind(status)
    .bind(now)
    .bind(image_id)
    .execute(pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("image '{image_id}'")));
    }
    Ok(())
}

pub async fn set_image_data_meta(
    pool: &MySqlPool,
    image_id: &str,
    size: i64,
    checksum_md5: &str,
    os_hash_algo: &str,
    os_hash_value: &str,
    status: &str,
) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE images SET size = ?, checksum = ?, os_hash_algo = ?, os_hash_value = ?, \
         status = ?, updated_at = ? WHERE id = ? AND deleted = 0",
    )
    .bind(size)
    .bind(checksum_md5)
    .bind(os_hash_algo)
    .bind(os_hash_value)
    .bind(status)
    .bind(now)
    .bind(image_id)
    .execute(pool)
    .await?;

    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("image '{image_id}'")));
    }
    Ok(())
}

/// Returns total bytes used by non-deleted images, optionally scoped to an owner.
/// Uses `CAST(COALESCE(SUM(size), 0) AS SIGNED)` so `sqlx` decodes `i64` cleanly.
pub async fn get_usage_bytes(pool: &MySqlPool, owner: Option<&str>) -> Result<i64, DbError> {
    let total = match owner {
        Some(owner_id) => {
            sqlx::query_scalar::<_, i64>(
                "SELECT CAST(COALESCE(SUM(size), 0) AS SIGNED) FROM images \
                 WHERE deleted = 0 AND owner = ?",
            )
            .bind(owner_id)
            .fetch_one(pool)
            .await?
        }
        None => {
            sqlx::query_scalar::<_, i64>(
                "SELECT CAST(COALESCE(SUM(size), 0) AS SIGNED) FROM images WHERE deleted = 0",
            )
            .fetch_one(pool)
            .await?
        }
    };
    Ok(total)
}

/// Mark an image and its active locations as `pending_delete` for delayed scrubbing.
pub async fn mark_image_pending_delete(pool: &MySqlPool, image_id: &str) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let mut tx = pool.begin().await?;

    let res = sqlx::query(
        "UPDATE images SET status = 'pending_delete', deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!("image '{image_id}'")));
    }

    sqlx::query(
        "UPDATE image_locations SET status = 'pending_delete', updated_at = ? \
         WHERE image_id = ? AND deleted = 0",
    )
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

/// Fetch `pending_delete` images eligible for scrubbing (older than `scrub_time_secs`),
/// hydrated with their `pending_delete` locations.
pub async fn list_pending_delete_images(
    pool: &MySqlPool,
    scrub_time_secs: u64,
    limit: i64,
) -> Result<Vec<(ImageRow, Vec<LocationView>)>, DbError> {
    let cutoff = Utc::now().naive_utc() - chrono::Duration::seconds(scrub_time_secs as i64);
    let rows: Vec<ImageRow> = sqlx::query_as(
        "SELECT id, name, size, status, created_at, updated_at, deleted_at, deleted, \
         disk_format, container_format, checksum, owner, min_disk, min_ram, protected, \
         virtual_size, visibility, os_hidden, os_hash_algo, os_hash_value \
         FROM images WHERE status = 'pending_delete' AND deleted_at IS NOT NULL AND deleted_at <= ? \
         ORDER BY deleted_at ASC LIMIT ?",
    )
    .bind(cutoff)
    .bind(limit.max(1))
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let locs: Vec<LocationView> = sqlx::query_as(
            "SELECT id, image_id, value, created_at, updated_at, deleted_at, deleted, meta_data, status \
             FROM image_locations WHERE image_id = ? AND status = 'pending_delete' ORDER BY id ASC",
        )
        .bind(&row.id)
        .fetch_all(pool)
        .await?;
        out.push((row, locs));
    }
    Ok(out)
}

/// Mark a single scrubbed location row as `deleted`.
pub async fn mark_location_scrubbed(
    pool: &MySqlPool,
    image_id: &str,
    loc_id: i32,
) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    sqlx::query(
        "UPDATE image_locations SET status = 'deleted', deleted = 1, deleted_at = ?, updated_at = ? \
         WHERE id = ? AND image_id = ?",
    )
    .bind(now)
    .bind(now)
    .bind(loc_id)
    .bind(image_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Finalize a scrubbed image by transitioning `pending_delete` -> `deleted`.
pub async fn mark_image_scrubbed(pool: &MySqlPool, image_id: &str) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    sqlx::query(
        "UPDATE images SET status = 'deleted', deleted = 1, updated_at = ? \
         WHERE id = ? AND status = 'pending_delete'",
    )
    .bind(now)
    .bind(image_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Restore a `pending_delete` image and its `pending_delete` locations back to `active`.
pub async fn restore_pending_delete_image(pool: &MySqlPool, image_id: &str) -> Result<(), DbError> {
    let now = Utc::now().naive_utc();
    let mut tx = pool.begin().await?;

    let res = sqlx::query(
        "UPDATE images SET status = 'active', deleted = 0, deleted_at = NULL, updated_at = ? \
         WHERE id = ? AND status = 'pending_delete'",
    )
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "pending_delete image '{image_id}'"
        )));
    }

    sqlx::query(
        "UPDATE image_locations SET status = 'active', deleted = 0, deleted_at = NULL, updated_at = ? \
         WHERE image_id = ? AND status = 'pending_delete'",
    )
    .bind(now)
    .bind(image_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

/// Check which expected Glance tables exist in the active MariaDB database schema.
///
/// Returns `(missing_tables, alembic_version)`.
pub async fn check_schema_tables(pool: &MySqlPool) -> Result<(Vec<String>, Option<String>), DbError> {
    let existing: Vec<String> = sqlx::query_scalar(
        "SELECT table_name FROM information_schema.TABLES WHERE table_schema = DATABASE()",
    )
    .fetch_all(pool)
    .await?;

    let missing: Vec<String> = crate::models::GLANCE_TABLES
        .iter()
        .filter(|expected| !existing.iter().any(|e| e.eq_ignore_ascii_case(expected)))
        .map(|s| (*s).to_string())
        .collect();

    let version: Option<String> = if existing.iter().any(|e| e.eq_ignore_ascii_case("alembic_version")) {
        sqlx::query_scalar("SELECT version_num FROM alembic_version LIMIT 1")
            .fetch_optional(pool)
            .await?
    } else {
        None
    };

    Ok((missing, version))
}
