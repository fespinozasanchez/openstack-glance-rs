//! OpenStack Glance v2 JSON Schema endpoints (`/v2/schemas/*`).

use axum::Json;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use serde_json::{Value, json};

fn ok_schema(val: Value) -> (StatusCode, Json<Value>) {
    (StatusCode::OK, Json(val))
}

/// `GET /v2/schemas/image`
pub async fn image_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "image",
        "properties": {
            "id": { "type": "string", "description": "An identifier for the image" },
            "name": { "type": ["null", "string"], "description": "Descriptive name for the image" },
            "status": { "type": "string", "enum": ["queued", "saving", "active", "killed", "deleted", "pending_delete", "deactivated", "uploading", "importing"] },
            "visibility": { "type": "string", "enum": ["community", "public", "private", "shared"] },
            "protected": { "type": "boolean" },
            "checksum": { "type": ["null", "string"] },
            "os_hash_algo": { "type": ["null", "string"] },
            "os_hash_value": { "type": ["null", "string"] },
            "os_hidden": { "type": "boolean" },
            "owner": { "type": ["null", "string"] },
            "size": { "type": ["null", "integer"] },
            "virtual_size": { "type": ["null", "integer"] },
            "container_format": {
                "type": ["null", "string"],
                "description": "Format of the container",
                "enum": [null, "ami", "ari", "aki", "bare", "ovf", "ova", "docker", "compressed"]
            },
            "disk_format": {
                "type": ["null", "string"],
                "description": "Format of the disk",
                "enum": [null, "ami", "ari", "aki", "vhd", "vhdx", "vmdk", "raw", "qcow2", "vdi", "ploop", "iso"]
            },
            "min_ram": { "type": "integer" },
            "min_disk": { "type": "integer" },
            "created_at": { "type": "string" },
            "updated_at": { "type": "string" },
            "tags": { "type": "array", "items": { "type": "string" } },
            "locations": { "type": "array", "items": { "type": "object" } },
            "file": { "type": "string" },
            "self": { "type": "string" },
            "schema": { "type": "string" }
        },
        "additionalProperties": { "type": "string" }
    }))
}

/// `GET /v2/schemas/images`
pub async fn images_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "images",
        "properties": {
            "images": { "type": "array", "items": { "$ref": "/v2/schemas/image" } },
            "first": { "type": "string" },
            "next": { "type": "string" },
            "schema": { "type": "string" }
        },
        "links": [
            { "href": "{first}", "rel": "first" },
            { "href": "{next}", "rel": "next" },
            { "href": "{schema}", "rel": "describedby" }
        ]
    }))
}

/// `GET /v2/schemas/member`
pub async fn member_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "member",
        "properties": {
            "status": { "type": "string", "enum": ["pending", "accepted", "rejected"] },
            "created_at": { "type": "string" },
            "updated_at": { "type": "string" },
            "image_id": { "type": "string" },
            "member_id": { "type": "string" },
            "schema": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/members`
pub async fn members_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "members",
        "properties": {
            "members": { "type": "array", "items": { "$ref": "/v2/schemas/member" } },
            "schema": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/task`
pub async fn task_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "task",
        "properties": {
            "id": { "type": "string" },
            "type": { "type": "string" },
            "status": { "type": "string", "enum": ["pending", "processing", "success", "failure"] },
            "owner": { "type": "string" },
            "input": { "type": "object" },
            "result": { "type": ["null", "object"] },
            "message": { "type": "string" },
            "image_id": { "type": ["null", "string"] },
            "request_id": { "type": ["null", "string"] },
            "user_id": { "type": ["null", "string"] },
            "created_at": { "type": "string" },
            "updated_at": { "type": "string" },
            "expires_at": { "type": ["null", "string"] },
            "self": { "type": "string" },
            "schema": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/tasks`
pub async fn tasks_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "tasks",
        "properties": {
            "tasks": { "type": "array", "items": { "$ref": "/v2/schemas/task" } },
            "first": { "type": "string" },
            "next": { "type": "string" },
            "schema": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/namespace`
pub async fn metadef_namespace_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "namespace",
        "properties": {
            "namespace": { "type": "string" },
            "display_name": { "type": "string" },
            "description": { "type": "string" },
            "visibility": { "type": "string", "enum": ["public", "private"] },
            "protected": { "type": "boolean" },
            "owner": { "type": "string" },
            "created_at": { "type": "string" },
            "updated_at": { "type": "string" },
            "self": { "type": "string" },
            "schema": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/namespaces`
pub async fn metadef_namespaces_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "namespaces",
        "properties": {
            "namespaces": { "type": "array", "items": { "$ref": "/v2/schemas/metadefs/namespace" } },
            "first": { "type": "string" },
            "next": { "type": "string" },
            "schema": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/resource_type`
pub async fn metadef_resource_type_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "resource_type",
        "properties": {
            "name": { "type": "string" },
            "protected": { "type": "boolean" },
            "prefix": { "type": "string" },
            "properties_target": { "type": "string" },
            "created_at": { "type": "string" },
            "updated_at": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/resource_types`
pub async fn metadef_resource_types_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "resource_types",
        "properties": {
            "resource_types": { "type": "array", "items": { "$ref": "/v2/schemas/metadefs/resource_type" } }
        }
    }))
}

/// `GET /v2/schemas/metadefs/property`
pub async fn metadef_property_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "property",
        "properties": {
            "name": { "type": "string" },
            "title": { "type": "string" },
            "description": { "type": "string" },
            "type": { "type": "string" },
            "enum": { "type": "array" },
            "default": {}
        }
    }))
}

/// `GET /v2/schemas/metadefs/properties`
pub async fn metadef_properties_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "properties",
        "properties": {
            "properties": { "type": "object" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/object`
pub async fn metadef_object_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "object",
        "properties": {
            "name": { "type": "string" },
            "description": { "type": "string" },
            "required": { "type": "array", "items": { "type": "string" } },
            "properties": { "type": "object" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/objects`
pub async fn metadef_objects_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "objects",
        "properties": {
            "objects": { "type": "array", "items": { "$ref": "/v2/schemas/metadefs/object" } },
            "schema": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/tag`
pub async fn metadef_tag_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "tag",
        "properties": {
            "name": { "type": "string" },
            "created_at": { "type": "string" },
            "updated_at": { "type": "string" }
        }
    }))
}

/// `GET /v2/schemas/metadefs/tags`
pub async fn metadef_tags_schema() -> impl IntoResponse {
    ok_schema(json!({
        "name": "tags",
        "properties": {
            "tags": { "type": "array", "items": { "$ref": "/v2/schemas/metadefs/tag" } },
            "schema": { "type": "string" }
        }
    }))
}
