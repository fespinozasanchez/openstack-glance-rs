use std::collections::BTreeMap;
use std::str::FromStr;

use chrono::NaiveDateTime;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::error::DbError;

/// Exact 15-table schema list matching live Glance `stable/2026.2`.
pub const GLANCE_TABLES: &[&str] = &[
    "images",
    "image_properties",
    "image_tags",
    "image_locations",
    "image_members",
    "tasks",
    "task_info",
    "node_reference",
    "cached_images",
    "metadef_namespaces",
    "metadef_namespace_resource_types",
    "metadef_objects",
    "metadef_properties",
    "metadef_resource_types",
    "metadef_tags",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ImageVisibility {
    Private,
    Public,
    Shared,
    Community,
}

impl ImageVisibility {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
            Self::Shared => "shared",
            Self::Community => "community",
        }
    }
}

impl FromStr for ImageVisibility {
    type Err = DbError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "private" => Ok(Self::Private),
            "public" => Ok(Self::Public),
            "shared" => Ok(Self::Shared),
            "community" => Ok(Self::Community),
            other => Err(DbError::Invalid(format!(
                "invalid image visibility '{other}': expected private|public|shared|community"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImageFilters {
    pub name: Option<String>,
    pub status: Option<String>,
    pub owner: Option<String>,
    pub visibility: Option<String>,
    pub disk_format: Option<String>,
    pub container_format: Option<String>,
    pub os_hidden: Option<bool>,
    pub tag: Option<String>,
    pub tags: Vec<String>,
    pub size_min: Option<i64>,
    pub size_max: Option<i64>,
    pub checksum: Option<String>,
    pub member_id: Option<String>,
    pub member_status: Option<String>,
    /// When set for non-admin callers, enforces Glance visibility rules:
    /// owned images, `public`/`community` images, or `shared` images where
    /// the project has a matching member status (default: `accepted`).
    pub visible_to_project: Option<String>,
    pub limit: Option<i64>,
    pub marker: Option<String>,
    pub sort_key: Option<String>,
    pub sort_dir: Option<String>,
    pub show_deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ImageRow {
    pub id: String,
    pub name: Option<String>,
    pub size: Option<i64>,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
    pub deleted: bool,
    pub disk_format: Option<String>,
    pub container_format: Option<String>,
    pub checksum: Option<String>,
    pub owner: Option<String>,
    pub min_disk: i32,
    pub min_ram: i32,
    pub protected: bool,
    pub virtual_size: Option<i64>,
    pub visibility: String,
    pub os_hidden: bool,
    pub os_hash_algo: Option<String>,
    pub os_hash_value: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct LocationView {
    pub id: i32,
    pub image_id: String,
    pub value: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
    pub deleted: bool,
    pub meta_data: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewLocation {
    pub image_id: String,
    pub value: String,
    pub meta_data: Option<String>,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ImagePropertyRow {
    pub id: i32,
    pub image_id: String,
    pub name: String,
    pub value: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TagView {
    pub id: i32,
    pub image_id: String,
    pub value: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImageView {
    pub id: String,
    pub name: Option<String>,
    pub size: Option<i64>,
    pub status: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
    pub deleted: bool,
    pub disk_format: Option<String>,
    pub container_format: Option<String>,
    pub checksum: Option<String>,
    pub owner: Option<String>,
    pub min_disk: i32,
    pub min_ram: i32,
    pub protected: bool,
    pub virtual_size: Option<i64>,
    pub visibility: String,
    pub os_hidden: bool,
    pub os_hash_algo: Option<String>,
    pub os_hash_value: Option<String>,
    pub properties: BTreeMap<String, String>,
    pub tags: Vec<String>,
    pub locations: Vec<LocationView>,
}

impl ImageView {
    pub fn from_row(
        row: ImageRow,
        properties: BTreeMap<String, String>,
        tags: Vec<String>,
        locations: Vec<LocationView>,
    ) -> Self {
        Self {
            id: row.id,
            name: row.name,
            size: row.size,
            status: row.status,
            created_at: row.created_at,
            updated_at: row.updated_at,
            deleted_at: row.deleted_at,
            deleted: row.deleted,
            disk_format: row.disk_format,
            container_format: row.container_format,
            checksum: row.checksum,
            owner: row.owner,
            min_disk: row.min_disk,
            min_ram: row.min_ram,
            protected: row.protected,
            virtual_size: row.virtual_size,
            visibility: row.visibility,
            os_hidden: row.os_hidden,
            os_hash_algo: row.os_hash_algo,
            os_hash_value: row.os_hash_value,
            properties,
            tags,
            locations,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewImage {
    pub id: String,
    pub name: Option<String>,
    pub size: Option<i64>,
    pub status: String,
    pub disk_format: Option<String>,
    pub container_format: Option<String>,
    pub checksum: Option<String>,
    pub owner: Option<String>,
    pub min_disk: i32,
    pub min_ram: i32,
    pub protected: bool,
    pub virtual_size: Option<i64>,
    pub visibility: String,
    pub os_hidden: bool,
    pub os_hash_algo: Option<String>,
    pub os_hash_value: Option<String>,
    pub properties: BTreeMap<String, String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateImage {
    /// `None` = unchanged, `Some(None)` = clear to SQL `NULL`, `Some(Some(v))` = set value.
    pub name: Option<Option<String>>,
    pub status: Option<String>,
    /// `None` = unchanged, `Some(None)` = clear to SQL `NULL`, `Some(Some(v))` = set value.
    pub disk_format: Option<Option<String>>,
    /// `None` = unchanged, `Some(None)` = clear to SQL `NULL`, `Some(Some(v))` = set value.
    pub container_format: Option<Option<String>>,
    pub owner: Option<String>,
    pub min_disk: Option<i32>,
    pub min_ram: Option<i32>,
    pub protected: Option<bool>,
    pub virtual_size: Option<i64>,
    pub visibility: Option<String>,
    pub os_hidden: Option<bool>,
    pub set_properties: BTreeMap<String, String>,
    pub remove_properties: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MemberView {
    pub id: i32,
    pub image_id: String,
    pub member: String,
    pub can_share: bool,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
    pub deleted: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewMember {
    pub image_id: String,
    pub member: String,
    pub can_share: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateMember {
    pub status: String,
    pub can_share: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TaskView {
    pub id: String,
    #[sqlx(rename = "type")]
    pub task_type: String,
    pub status: String,
    pub owner: String,
    pub expires_at: Option<NaiveDateTime>,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
    pub deleted_at: Option<NaiveDateTime>,
    pub deleted: bool,
    pub image_id: Option<String>,
    pub request_id: Option<String>,
    pub user_id: Option<String>,
    pub input: Option<String>,
    pub result: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewTask {
    pub id: String,
    pub task_type: String,
    pub status: String,
    pub owner: String,
    pub expires_at: Option<NaiveDateTime>,
    pub image_id: Option<String>,
    pub request_id: Option<String>,
    pub user_id: Option<String>,
    pub input: Option<String>,
    pub result: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TaskInfoView {
    pub task_id: String,
    pub input: Option<String>,
    pub result: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct NodeReferenceView {
    pub node_reference_id: i64,
    pub node_reference_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CachedImageView {
    pub id: i64,
    pub image_id: String,
    pub last_accessed: NaiveDateTime,
    pub last_modified: NaiveDateTime,
    pub size: i64,
    pub hits: i32,
    pub checksum: Option<String>,
    pub node_reference_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertCachedImage {
    pub image_id: String,
    pub size: i64,
    pub hits: i32,
    pub checksum: Option<String>,
    pub node_reference_id: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MetadefNamespaceView {
    pub id: i32,
    pub namespace: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub visibility: Option<String>,
    pub protected: Option<bool>,
    pub owner: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewMetadefNamespace {
    pub namespace: String,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub visibility: Option<String>,
    pub protected: Option<bool>,
    pub owner: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UpdateMetadefNamespace {
    pub namespace: Option<String>,
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub visibility: Option<String>,
    pub protected: Option<bool>,
    pub owner: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MetadefResourceTypeView {
    pub id: i32,
    pub name: String,
    pub protected: bool,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewMetadefResourceType {
    pub name: String,
    pub protected: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MetadefNamespaceResourceTypeView {
    pub resource_type_id: i32,
    pub namespace_id: i32,
    pub properties_target: Option<String>,
    pub prefix: Option<String>,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewMetadefNamespaceResourceType {
    pub resource_type_id: i32,
    pub namespace_id: i32,
    pub properties_target: Option<String>,
    pub prefix: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MetadefPropertyView {
    pub id: i32,
    pub namespace_id: i32,
    pub name: String,
    pub json_schema: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewMetadefProperty {
    pub namespace_id: i32,
    pub name: String,
    pub json_schema: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MetadefObjectView {
    pub id: i32,
    pub namespace_id: i32,
    pub name: String,
    pub description: Option<String>,
    pub required: Option<String>,
    pub json_schema: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewMetadefObject {
    pub namespace_id: i32,
    pub name: String,
    pub description: Option<String>,
    pub required: Option<String>,
    pub json_schema: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct MetadefTagView {
    pub id: i32,
    pub namespace_id: i32,
    pub name: String,
    pub created_at: NaiveDateTime,
    pub updated_at: Option<NaiveDateTime>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewMetadefTag {
    pub namespace_id: i32,
    pub name: String,
}
