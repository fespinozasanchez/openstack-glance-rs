use chrono::Utc;
use sqlx::MySqlPool;

use crate::error::DbError;
use crate::models::{
    MetadefNamespaceResourceTypeView, MetadefNamespaceView, MetadefObjectView,
    MetadefPropertyView, MetadefResourceTypeView, MetadefTagView,
    NewMetadefNamespace, NewMetadefNamespaceResourceType, NewMetadefObject,
    NewMetadefProperty, NewMetadefResourceType, NewMetadefTag, UpdateMetadefNamespace,
};

// --- Namespaces ---

pub async fn list_namespaces(pool: &MySqlPool) -> Result<Vec<MetadefNamespaceView>, DbError> {
    let rows = sqlx::query_as::<_, MetadefNamespaceView>(
        "SELECT id, namespace, display_name, description, visibility, protected, owner, created_at, updated_at \
         FROM metadef_namespaces ORDER BY namespace ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn get_namespace(
    pool: &MySqlPool,
    namespace: &str,
) -> Result<MetadefNamespaceView, DbError> {
    let row = sqlx::query_as::<_, MetadefNamespaceView>(
        "SELECT id, namespace, display_name, description, visibility, protected, owner, created_at, updated_at \
         FROM metadef_namespaces WHERE namespace = ?",
    )
    .bind(namespace)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| DbError::NotFound(format!("metadef namespace '{namespace}'")))
}

pub async fn create_namespace(
    pool: &MySqlPool,
    ns: &NewMetadefNamespace,
) -> Result<MetadefNamespaceView, DbError> {
    let now = Utc::now().naive_utc();
    sqlx::query(
        "INSERT INTO metadef_namespaces (namespace, display_name, description, visibility, protected, owner, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&ns.namespace)
    .bind(&ns.display_name)
    .bind(&ns.description)
    .bind(&ns.visibility)
    .bind(ns.protected)
    .bind(&ns.owner)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;
    get_namespace(pool, &ns.namespace).await
}

pub async fn update_namespace(
    pool: &MySqlPool,
    namespace: &str,
    patch: &UpdateMetadefNamespace,
) -> Result<MetadefNamespaceView, DbError> {
    let existing = get_namespace(pool, namespace).await?;
    let now = Utc::now().naive_utc();
    let new_name = patch.namespace.as_deref().unwrap_or(&existing.namespace);

    sqlx::query(
        "UPDATE metadef_namespaces SET namespace = ?, display_name = ?, description = ?, \
         visibility = ?, protected = ?, owner = ?, updated_at = ? WHERE id = ?",
    )
    .bind(new_name)
    .bind(
        patch
            .display_name
            .as_ref()
            .or(existing.display_name.as_ref()),
    )
    .bind(
        patch
            .description
            .as_ref()
            .or(existing.description.as_ref()),
    )
    .bind(patch.visibility.as_ref().or(existing.visibility.as_ref()))
    .bind(patch.protected.or(existing.protected))
    .bind(patch.owner.as_deref().unwrap_or(&existing.owner))
    .bind(now)
    .bind(existing.id)
    .execute(pool)
    .await?;

    get_namespace(pool, new_name).await
}

pub async fn delete_namespace(pool: &MySqlPool, namespace: &str) -> Result<(), DbError> {
    let mut tx = pool.begin().await?;

    let ns_id: Option<i32> =
        sqlx::query_scalar("SELECT id FROM metadef_namespaces WHERE namespace = ?")
            .bind(namespace)
            .fetch_optional(&mut *tx)
            .await?;

    let Some(ns_id) = ns_id else {
        return Err(DbError::NotFound(format!("metadef namespace '{namespace}'")));
    };

    sqlx::query("DELETE FROM metadef_namespace_resource_types WHERE namespace_id = ?")
        .bind(ns_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM metadef_properties WHERE namespace_id = ?")
        .bind(ns_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM metadef_objects WHERE namespace_id = ?")
        .bind(ns_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM metadef_tags WHERE namespace_id = ?")
        .bind(ns_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM metadef_namespaces WHERE id = ?")
        .bind(ns_id)
        .execute(&mut *tx)
        .await?;

    tx.commit().await?;
    Ok(())
}

// --- Resource Types ---

pub async fn list_resource_types(
    pool: &MySqlPool,
) -> Result<Vec<MetadefResourceTypeView>, DbError> {
    let rows = sqlx::query_as::<_, MetadefResourceTypeView>(
        "SELECT id, name, protected, created_at, updated_at \
         FROM metadef_resource_types ORDER BY name ASC",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn create_resource_type(
    pool: &MySqlPool,
    rt: &NewMetadefResourceType,
) -> Result<MetadefResourceTypeView, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "INSERT INTO metadef_resource_types (name, protected, created_at, updated_at) \
         VALUES (?, ?, ?, ?)",
    )
    .bind(&rt.name)
    .bind(rt.protected)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    let id = res.last_insert_id() as i32;
    let row = sqlx::query_as::<_, MetadefResourceTypeView>(
        "SELECT id, name, protected, created_at, updated_at FROM metadef_resource_types WHERE id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn get_resource_type(
    pool: &MySqlPool,
    name: &str,
) -> Result<MetadefResourceTypeView, DbError> {
    let row = sqlx::query_as::<_, MetadefResourceTypeView>(
        "SELECT id, name, protected, created_at, updated_at \
         FROM metadef_resource_types WHERE name = ?",
    )
    .bind(name)
    .fetch_optional(pool)
    .await?;
    row.ok_or_else(|| DbError::NotFound(format!("metadef resource type '{name}'")))
}

pub async fn count_resource_type_associations(
    pool: &MySqlPool,
    resource_type_id: i32,
) -> Result<i64, DbError> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM metadef_namespace_resource_types WHERE resource_type_id = ?",
    )
    .bind(resource_type_id)
    .fetch_one(pool)
    .await?;
    Ok(count)
}

pub async fn delete_resource_type(pool: &MySqlPool, name: &str) -> Result<(), DbError> {
    let mut tx = pool.begin().await?;
    let rt = sqlx::query_as::<_, MetadefResourceTypeView>(
        "SELECT id, name, protected, created_at, updated_at \
         FROM metadef_resource_types WHERE name = ?",
    )
    .bind(name)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| DbError::NotFound(format!("metadef resource type '{name}'")))?;

    let assoc_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM metadef_namespace_resource_types WHERE resource_type_id = ?",
    )
    .bind(rt.id)
    .fetch_one(&mut *tx)
    .await?;

    if assoc_count > 0 {
        return Err(DbError::Conflict(format!(
            "metadef resource type '{name}' is still associated with {assoc_count} namespace(s)"
        )));
    }

    sqlx::query("DELETE FROM metadef_resource_types WHERE id = ?")
        .bind(rt.id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

// --- Namespace Resource Types ---

pub async fn list_namespace_resource_types(
    pool: &MySqlPool,
    namespace_id: i32,
) -> Result<Vec<MetadefNamespaceResourceTypeView>, DbError> {
    let rows = sqlx::query_as::<_, MetadefNamespaceResourceTypeView>(
        "SELECT resource_type_id, namespace_id, properties_target, prefix, created_at, updated_at \
         FROM metadef_namespace_resource_types WHERE namespace_id = ?",
    )
    .bind(namespace_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn list_all_namespace_resource_types(
    pool: &MySqlPool,
) -> Result<Vec<MetadefNamespaceResourceTypeView>, DbError> {
    let rows = sqlx::query_as::<_, MetadefNamespaceResourceTypeView>(
        "SELECT resource_type_id, namespace_id, properties_target, prefix, created_at, updated_at \
         FROM metadef_namespace_resource_types",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn create_namespace_resource_type(
    pool: &MySqlPool,
    assoc: &NewMetadefNamespaceResourceType,
) -> Result<MetadefNamespaceResourceTypeView, DbError> {
    let now = Utc::now().naive_utc();
    sqlx::query(
        "INSERT INTO metadef_namespace_resource_types (resource_type_id, namespace_id, properties_target, prefix, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(assoc.resource_type_id)
    .bind(assoc.namespace_id)
    .bind(&assoc.properties_target)
    .bind(&assoc.prefix)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    let row = sqlx::query_as::<_, MetadefNamespaceResourceTypeView>(
        "SELECT resource_type_id, namespace_id, properties_target, prefix, created_at, updated_at \
         FROM metadef_namespace_resource_types WHERE resource_type_id = ? AND namespace_id = ?",
    )
    .bind(assoc.resource_type_id)
    .bind(assoc.namespace_id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_namespace_resource_type(
    pool: &MySqlPool,
    namespace_id: i32,
    resource_type_id: i32,
) -> Result<(), DbError> {
    let res = sqlx::query(
        "DELETE FROM metadef_namespace_resource_types WHERE namespace_id = ? AND resource_type_id = ?",
    )
    .bind(namespace_id)
    .bind(resource_type_id)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "namespace resource type ({namespace_id}, {resource_type_id})"
        )));
    }
    Ok(())
}

// --- Properties ---

pub async fn list_properties(
    pool: &MySqlPool,
    namespace_id: i32,
) -> Result<Vec<MetadefPropertyView>, DbError> {
    let rows = sqlx::query_as::<_, MetadefPropertyView>(
        "SELECT id, namespace_id, name, json_schema, created_at, updated_at \
         FROM metadef_properties WHERE namespace_id = ? ORDER BY name ASC",
    )
    .bind(namespace_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn create_property(
    pool: &MySqlPool,
    prop: &NewMetadefProperty,
) -> Result<MetadefPropertyView, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "INSERT INTO metadef_properties (namespace_id, name, json_schema, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(prop.namespace_id)
    .bind(&prop.name)
    .bind(&prop.json_schema)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    let id = res.last_insert_id() as i32;
    let row = sqlx::query_as::<_, MetadefPropertyView>(
        "SELECT id, namespace_id, name, json_schema, created_at, updated_at \
         FROM metadef_properties WHERE id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn update_property(
    pool: &MySqlPool,
    namespace_id: i32,
    name: &str,
    json_schema: &str,
) -> Result<MetadefPropertyView, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE metadef_properties SET json_schema = ?, updated_at = ? \
         WHERE namespace_id = ? AND name = ?",
    )
    .bind(json_schema)
    .bind(now)
    .bind(namespace_id)
    .bind(name)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "metadef property '{name}' in namespace {namespace_id}"
        )));
    }
    let row = sqlx::query_as::<_, MetadefPropertyView>(
        "SELECT id, namespace_id, name, json_schema, created_at, updated_at \
         FROM metadef_properties WHERE namespace_id = ? AND name = ?",
    )
    .bind(namespace_id)
    .bind(name)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_property(
    pool: &MySqlPool,
    namespace_id: i32,
    name: &str,
) -> Result<(), DbError> {
    let res = sqlx::query("DELETE FROM metadef_properties WHERE namespace_id = ? AND name = ?")
        .bind(namespace_id)
        .bind(name)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "metadef property '{name}' in namespace {namespace_id}"
        )));
    }
    Ok(())
}

pub async fn delete_all_properties(pool: &MySqlPool, namespace_id: i32) -> Result<u64, DbError> {
    let res = sqlx::query("DELETE FROM metadef_properties WHERE namespace_id = ?")
        .bind(namespace_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

// --- Objects ---

pub async fn list_objects(
    pool: &MySqlPool,
    namespace_id: i32,
) -> Result<Vec<MetadefObjectView>, DbError> {
    let rows = sqlx::query_as::<_, MetadefObjectView>(
        "SELECT id, namespace_id, name, description, required, json_schema, created_at, updated_at \
         FROM metadef_objects WHERE namespace_id = ? ORDER BY name ASC",
    )
    .bind(namespace_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn create_object(
    pool: &MySqlPool,
    obj: &NewMetadefObject,
) -> Result<MetadefObjectView, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "INSERT INTO metadef_objects (namespace_id, name, description, required, json_schema, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(obj.namespace_id)
    .bind(&obj.name)
    .bind(&obj.description)
    .bind(&obj.required)
    .bind(&obj.json_schema)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    let id = res.last_insert_id() as i32;
    let row = sqlx::query_as::<_, MetadefObjectView>(
        "SELECT id, namespace_id, name, description, required, json_schema, created_at, updated_at \
         FROM metadef_objects WHERE id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn update_object(
    pool: &MySqlPool,
    namespace_id: i32,
    name: &str,
    description: Option<&str>,
    required: Option<&str>,
    json_schema: &str,
) -> Result<MetadefObjectView, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "UPDATE metadef_objects SET description = ?, required = ?, json_schema = ?, updated_at = ? \
         WHERE namespace_id = ? AND name = ?",
    )
    .bind(description)
    .bind(required)
    .bind(json_schema)
    .bind(now)
    .bind(namespace_id)
    .bind(name)
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "metadef object '{name}' in namespace {namespace_id}"
        )));
    }
    let row = sqlx::query_as::<_, MetadefObjectView>(
        "SELECT id, namespace_id, name, description, required, json_schema, created_at, updated_at \
         FROM metadef_objects WHERE namespace_id = ? AND name = ?",
    )
    .bind(namespace_id)
    .bind(name)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_object(
    pool: &MySqlPool,
    namespace_id: i32,
    name: &str,
) -> Result<(), DbError> {
    let res = sqlx::query("DELETE FROM metadef_objects WHERE namespace_id = ? AND name = ?")
        .bind(namespace_id)
        .bind(name)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "metadef object '{name}' in namespace {namespace_id}"
        )));
    }
    Ok(())
}

pub async fn delete_all_objects(pool: &MySqlPool, namespace_id: i32) -> Result<u64, DbError> {
    let res = sqlx::query("DELETE FROM metadef_objects WHERE namespace_id = ?")
        .bind(namespace_id)
        .execute(pool)
        .await?;
    Ok(res.rows_affected())
}

// --- Tags ---

pub async fn list_metadef_tags(
    pool: &MySqlPool,
    namespace_id: i32,
) -> Result<Vec<MetadefTagView>, DbError> {
    let rows = sqlx::query_as::<_, MetadefTagView>(
        "SELECT id, namespace_id, name, created_at, updated_at \
         FROM metadef_tags WHERE namespace_id = ? ORDER BY name ASC",
    )
    .bind(namespace_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

pub async fn create_metadef_tag(
    pool: &MySqlPool,
    tag: &NewMetadefTag,
) -> Result<MetadefTagView, DbError> {
    let now = Utc::now().naive_utc();
    let res = sqlx::query(
        "INSERT INTO metadef_tags (namespace_id, name, created_at, updated_at) VALUES (?, ?, ?, ?)",
    )
    .bind(tag.namespace_id)
    .bind(&tag.name)
    .bind(now)
    .bind(now)
    .execute(pool)
    .await?;

    let id = res.last_insert_id() as i32;
    let row = sqlx::query_as::<_, MetadefTagView>(
        "SELECT id, namespace_id, name, created_at, updated_at FROM metadef_tags WHERE id = ?",
    )
    .bind(id)
    .fetch_one(pool)
    .await?;
    Ok(row)
}

pub async fn delete_metadef_tag(
    pool: &MySqlPool,
    namespace_id: i32,
    name: &str,
) -> Result<(), DbError> {
    let res = sqlx::query("DELETE FROM metadef_tags WHERE namespace_id = ? AND name = ?")
        .bind(namespace_id)
        .bind(name)
        .execute(pool)
        .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::NotFound(format!(
            "metadef tag '{name}' in namespace {namespace_id}"
        )));
    }
    Ok(())
}
