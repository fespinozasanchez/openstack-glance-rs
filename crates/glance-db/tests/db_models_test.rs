use std::collections::BTreeMap;
use std::str::FromStr;

use chrono::NaiveDateTime;
use glance_db::{
    DbError, GLANCE_TABLES, GlanceStore, ImageFilters, ImageView, ImageVisibility, LocationView,
    MemberView, MetadefNamespaceView, MetadefObjectView, MetadefPropertyView,
    MetadefResourceTypeView, MetadefTagView, NewImage, TaskView,
};

fn sample_dt() -> NaiveDateTime {
    NaiveDateTime::parse_from_str("2026-12-24 00:00:00", "%Y-%m-%d %H:%M:%S").unwrap()
}

#[test]
fn schema_lists_all_15_glance_tables() {
    assert_eq!(GLANCE_TABLES.len(), 15);
    for expected in [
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
    ] {
        assert!(
            GLANCE_TABLES.contains(&expected),
            "missing table {expected} in GLANCE_TABLES"
        );
    }
}

#[test]
fn image_visibility_parsing_and_validation() {
    assert_eq!(
        ImageVisibility::from_str("private").unwrap(),
        ImageVisibility::Private
    );
    assert_eq!(ImageVisibility::Private.as_str(), "private");
    assert_eq!(
        ImageVisibility::from_str("PUBLIC").unwrap(),
        ImageVisibility::Public
    );
    assert_eq!(ImageVisibility::Public.as_str(), "public");
    assert_eq!(
        ImageVisibility::from_str("shared").unwrap(),
        ImageVisibility::Shared
    );
    assert_eq!(ImageVisibility::Shared.as_str(), "shared");
    assert_eq!(
        ImageVisibility::from_str("community").unwrap(),
        ImageVisibility::Community
    );
    assert_eq!(ImageVisibility::Community.as_str(), "community");
    assert!(matches!(
        ImageVisibility::from_str("invalid"),
        Err(DbError::Invalid(_))
    ));
}

#[test]
fn classify_mysql_error_maps_all_driver_codes_and_sqlstate() {
    use glance_db::error::classify_mysql_error;

    assert!(matches!(
        classify_mysql_error(1062, "23000", "dup".to_string()),
        DbError::Conflict(_)
    ));
    assert!(matches!(
        classify_mysql_error(1451, "23000", "fk parent".to_string()),
        DbError::Conflict(_)
    ));
    assert!(matches!(
        classify_mysql_error(1452, "23000", "fk child".to_string()),
        DbError::Invalid(_)
    ));
    assert!(matches!(
        classify_mysql_error(1452, "HY000", "fk child".to_string()),
        DbError::Invalid(_)
    ));
    assert!(matches!(
        classify_mysql_error(1048, "23000", "null col".to_string()),
        DbError::Invalid(_)
    ));
    assert!(matches!(
        classify_mysql_error(1048, "HY000", "null col".to_string()),
        DbError::Invalid(_)
    ));
    assert!(matches!(
        classify_mysql_error(3819, "23000", "constraint".to_string()),
        DbError::Invalid(_)
    ));
    assert!(matches!(
        classify_mysql_error(1205, "HY000", "timeout".to_string()),
        DbError::Internal(_)
    ));
}

#[derive(Debug)]
struct FakeDbError {
    code: Option<String>,
    message: String,
}

impl std::fmt::Display for FakeDbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FakeDbError {}

impl sqlx::error::DatabaseError for FakeDbError {
    fn message(&self) -> &str {
        &self.message
    }

    fn code(&self) -> Option<std::borrow::Cow<'_, str>> {
        self.code.as_deref().map(std::borrow::Cow::Borrowed)
    }

    fn kind(&self) -> sqlx::error::ErrorKind {
        sqlx::error::ErrorKind::Other
    }

    fn as_error(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        self
    }

    fn as_error_mut(&mut self) -> &mut (dyn std::error::Error + Send + Sync + 'static) {
        self
    }

    fn into_error(self: Box<Self>) -> Box<dyn std::error::Error + Send + Sync + 'static> {
        self
    }
}

#[test]
fn from_sqlx_error_handles_database_fallback_codes() {
    let dup_code = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
        code: Some("1062".to_string()),
        message: "generic error".to_string(),
    })));
    assert!(matches!(dup_code, DbError::Conflict(_)));

    let dup_msg = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
        code: Some("HY000".to_string()),
        message: "Duplicate entry 'img-1'".to_string(),
    })));
    assert!(matches!(dup_msg, DbError::Conflict(_)));

    let sqlstate_23000 = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
        code: Some("23000".to_string()),
        message: "check failed".to_string(),
    })));
    assert!(matches!(sqlstate_23000, DbError::Invalid(_)));

    let other = DbError::from(sqlx::Error::Database(Box::new(FakeDbError {
        code: Some("HY000".to_string()),
        message: "boom".to_string(),
    })));
    assert!(matches!(other, DbError::Internal(_)));

    assert!(matches!(
        DbError::from(sqlx::Error::RowNotFound),
        DbError::NotFound(_)
    ));
}

#[test]
fn image_view_and_models_serialize_roundtrip() {
    let dt = sample_dt();
    let mut props = BTreeMap::new();
    props.insert("os_distro".to_string(), "debian".to_string());

    let loc = LocationView {
        id: 1,
        image_id: "img-1".to_string(),
        value: "file:///var/lib/glance/images/img-1".to_string(),
        created_at: dt,
        updated_at: Some(dt),
        deleted_at: None,
        deleted: false,
        meta_data: Some("{\"store\": \"file\"}".to_string()),
        status: "active".to_string(),
    };

    let view = ImageView {
        id: "img-1".to_string(),
        name: Some("debian-13".to_string()),
        size: Some(1024),
        status: "active".to_string(),
        created_at: dt,
        updated_at: Some(dt),
        deleted_at: None,
        deleted: false,
        disk_format: Some("qcow2".to_string()),
        container_format: Some("bare".to_string()),
        checksum: Some("d41d8cd98f00b204e9800998ecf8427e".to_string()),
        owner: Some("proj-1".to_string()),
        min_disk: 0,
        min_ram: 0,
        protected: false,
        virtual_size: Some(2048),
        visibility: "private".to_string(),
        os_hidden: false,
        os_hash_algo: Some("sha512".to_string()),
        os_hash_value: Some("abc".to_string()),
        properties: props,
        tags: vec!["linux".to_string()],
        locations: vec![loc],
    };

    let json = serde_json::to_string(&view).unwrap();
    let decoded: ImageView = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.id, "img-1");
    assert_eq!(decoded.properties.get("os_distro").unwrap(), "debian");
    assert_eq!(decoded.tags, vec!["linux"]);
    assert_eq!(decoded.locations.len(), 1);

    let new_img = NewImage {
        id: "img-2".to_string(),
        name: Some("ubuntu".to_string()),
        size: None,
        status: "queued".to_string(),
        disk_format: Some("qcow2".to_string()),
        container_format: Some("bare".to_string()),
        checksum: None,
        owner: Some("proj-1".to_string()),
        min_disk: 1,
        min_ram: 256,
        protected: false,
        virtual_size: None,
        visibility: "private".to_string(),
        os_hidden: false,
        os_hash_algo: None,
        os_hash_value: None,
        properties: BTreeMap::new(),
        tags: vec![],
    };
    assert_eq!(serde_json::from_str::<NewImage>(&serde_json::to_string(&new_img).unwrap()).unwrap().id, "img-2");

    let filters = ImageFilters {
        owner: Some("proj-1".to_string()),
        limit: Some(25),
        ..Default::default()
    };
    assert_eq!(filters.limit, Some(25));
    assert!(!filters.show_deleted);
}

#[test]
fn member_task_and_metadef_views_serialize() {
    let dt = sample_dt();
    let member = MemberView {
        id: 10,
        image_id: "img-1".to_string(),
        member: "proj-2".to_string(),
        can_share: false,
        created_at: dt,
        updated_at: Some(dt),
        deleted_at: None,
        deleted: false,
        status: "pending".to_string(),
    };
    assert_eq!(serde_json::from_str::<MemberView>(&serde_json::to_string(&member).unwrap()).unwrap().member, "proj-2");

    let task = TaskView {
        id: "task-1".to_string(),
        task_type: "import".to_string(),
        status: "pending".to_string(),
        owner: "proj-1".to_string(),
        expires_at: None,
        created_at: dt,
        updated_at: None,
        deleted_at: None,
        deleted: false,
        image_id: Some("img-1".to_string()),
        request_id: Some("req-1".to_string()),
        user_id: Some("user-1".to_string()),
        input: Some("{}".to_string()),
        result: None,
        message: None,
    };
    assert_eq!(serde_json::from_str::<TaskView>(&serde_json::to_string(&task).unwrap()).unwrap().task_type, "import");

    let ns = MetadefNamespaceView {
        id: 1,
        namespace: "OS::Compute::Quota".to_string(),
        display_name: Some("Quota".to_string()),
        description: None,
        visibility: Some("public".to_string()),
        protected: Some(true),
        owner: "admin".to_string(),
        created_at: dt,
        updated_at: None,
    };
    assert_eq!(ns.namespace, "OS::Compute::Quota");

    let rt = MetadefResourceTypeView {
        id: 2,
        name: "OS::Glance::Image".to_string(),
        protected: true,
        created_at: dt,
        updated_at: None,
    };
    assert!(rt.protected);

    let prop = MetadefPropertyView {
        id: 3,
        namespace_id: 1,
        name: "cpu_quota".to_string(),
        json_schema: "{}".to_string(),
        created_at: dt,
        updated_at: None,
    };
    assert_eq!(prop.name, "cpu_quota");

    let obj = MetadefObjectView {
        id: 4,
        namespace_id: 1,
        name: "quota_obj".to_string(),
        description: None,
        required: None,
        json_schema: "{}".to_string(),
        created_at: dt,
        updated_at: None,
    };
    assert_eq!(obj.name, "quota_obj");

    let tag = MetadefTagView {
        id: 5,
        namespace_id: 1,
        name: "compute".to_string(),
        created_at: dt,
        updated_at: None,
    };
    assert_eq!(tag.name, "compute");
}

#[tokio::test]
async fn connect_rejects_invalid_database_url() {
    let err = GlanceStore::connect("not-a-valid-mysql-url", None, 4).await;
    assert!(matches!(err, Err(DbError::Invalid(_))));
}

#[test]
fn location_matches_store_handles_compact_and_spaced_json() {
    use glance_db::locations::location_matches_store;

    assert!(location_matches_store(Some(r#"{"store":"rbd"}"#), "rbd"));
    assert!(location_matches_store(Some(r#"{"store": "rbd"}"#), "rbd"));
    assert!(location_matches_store(
        Some("{\n  \"store\" :\t\"rbd\",\n  \"nested\": {\"store\": \"file\"}\n}"),
        "rbd"
    ));
    assert!(!location_matches_store(
        Some(r#"{"nested":{"store":"rbd"}}"#),
        "rbd"
    ));
    assert!(location_matches_store(
        Some(r#"{"extra":1,"store":"file"}"#),
        "file"
    ));
    assert!(location_matches_store(Some(r#"{"store":""}"#), ""));
    assert!(!location_matches_store(Some(r#"{"store":"file-backup"}"#), "file"));
    assert!(!location_matches_store(Some(r#"{"store":"rbd*"}"#), "rbd"));
    assert!(!location_matches_store(Some(r#"{"store":"*"}"#), "rbd"));
    assert!(!location_matches_store(Some(r#"{"store":"file"}"#), "rbd"));
    assert!(!location_matches_store(Some(r#"{"store":123}"#), "123"));
    assert!(!location_matches_store(Some(r#"{"store":null}"#), "null"));
    assert!(!location_matches_store(Some(r#"{"store":true}"#), "true"));
    assert!(!location_matches_store(Some(r#"{"store":["rbd"]}"#), "rbd"));
    assert!(!location_matches_store(Some(r#"{}"#), "file"));
    assert!(!location_matches_store(Some(r#"["rbd"]"#), "rbd"));
    assert!(!location_matches_store(Some("not-json"), "file"));
    assert!(!location_matches_store(Some(r#"{"store":"rbd"#), "rbd"));
    assert!(!location_matches_store(None, "file"));
}

#[test]
fn resolve_sort_and_update_image_nullable_fields() {
    use glance_db::UpdateImage;
    use glance_db::images::resolve_sort;

    assert_eq!(resolve_sort(None, None), ("i.created_at", "DESC"));
    assert_eq!(resolve_sort(Some("name"), Some("asc")), ("i.name", "ASC"));
    assert_eq!(resolve_sort(Some("status"), Some("ASC")), ("i.status", "ASC"));
    assert_eq!(resolve_sort(Some("size"), Some("ASC")), ("i.size", "ASC"));
    assert_eq!(
        resolve_sort(Some("updated_at"), Some("Asc")),
        ("i.updated_at", "ASC")
    );
    assert_eq!(
        resolve_sort(Some("disk_format"), Some("desc")),
        ("i.disk_format", "DESC")
    );
    assert_eq!(
        resolve_sort(Some("container_format"), Some("DESC")),
        ("i.container_format", "DESC")
    );
    assert_eq!(resolve_sort(Some("id"), Some("desc")), ("i.id", "DESC"));
    assert_eq!(
        resolve_sort(Some("created_at"), Some("asc")),
        ("i.created_at", "ASC")
    );
    assert_eq!(
        resolve_sort(Some("unknown_col"), Some("asc")),
        ("i.created_at", "ASC")
    );
    assert_eq!(
        resolve_sort(Some("name"), Some("invalid_dir")),
        ("i.name", "DESC")
    );

    let u = UpdateImage {
        name: Some(None),
        disk_format: Some(Some("qcow2".to_string())),
        container_format: None,
        ..Default::default()
    };
    assert_eq!(u.name, Some(None));
    assert_eq!(u.disk_format, Some(Some("qcow2".to_string())));
    assert_eq!(u.container_format, None);

    let default_u = UpdateImage::default();
    assert_eq!(default_u.name, None);
    assert_eq!(default_u.disk_format, None);
    assert_eq!(default_u.container_format, None);
}
