//! Glance v2 Metadata Definitions (metadefs) CRUD handlers.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use glance_db::metadefs::{
    create_metadef_tag, create_namespace, create_namespace_resource_type, create_object,
    create_property, create_resource_type, delete_metadef_tag, delete_namespace,
    delete_namespace_resource_type, delete_object, delete_property, delete_resource_type,
    get_namespace, list_metadef_tags, list_namespace_resource_types, list_namespaces,
    list_objects, list_properties, list_resource_types, update_namespace, update_object,
    update_property,
};
use glance_db::{
    MetadefNamespaceView, MetadefObjectView, MetadefPropertyView, MetadefResourceTypeView,
    MetadefTagView, NewMetadefNamespace, NewMetadefNamespaceResourceType, NewMetadefObject,
    NewMetadefProperty, NewMetadefResourceType, NewMetadefTag, UpdateMetadefNamespace,
};
use glance_policy::PolicyTarget;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::auth::{authenticate, authorize};
use crate::error::ApiError;
use crate::state::AppState;

fn fmt_dt(dt: chrono::NaiveDateTime) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn ns_to_json(ns: &MetadefNamespaceView) -> Value {
    json!({
        "namespace": ns.namespace,
        "display_name": ns.display_name,
        "description": ns.description,
        "visibility": ns.visibility.as_deref().unwrap_or("private"),
        "protected": ns.protected.unwrap_or(false),
        "owner": ns.owner,
        "created_at": fmt_dt(ns.created_at),
        "updated_at": fmt_dt(ns.updated_at.unwrap_or(ns.created_at)),
        "self": format!("/v2/metadefs/namespaces/{}", ns.namespace),
        "schema": "/v2/schemas/metadefs/namespace",
    })
}

fn rt_to_json(rt: &MetadefResourceTypeView) -> Value {
    json!({
        "name": rt.name,
        "protected": rt.protected,
        "created_at": fmt_dt(rt.created_at),
        "updated_at": fmt_dt(rt.updated_at.unwrap_or(rt.created_at)),
    })
}

fn prop_to_json(p: &MetadefPropertyView) -> Value {
    let mut obj: Map<String, Value> = serde_json::from_str(&p.json_schema).unwrap_or_default();
    obj.insert("name".to_string(), json!(p.name));
    Value::Object(obj)
}

fn obj_to_json(o: &MetadefObjectView) -> Value {
    let properties: Value = serde_json::from_str(&o.json_schema).unwrap_or_else(|_| json!({}));
    let required: Value = o
        .required
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_else(|| json!([]));
    json!({
        "name": o.name,
        "description": o.description,
        "required": required,
        "properties": properties,
        "created_at": fmt_dt(o.created_at),
        "updated_at": fmt_dt(o.updated_at.unwrap_or(o.created_at)),
    })
}

fn tag_to_json(t: &MetadefTagView) -> Value {
    json!({
        "name": t.name,
        "created_at": fmt_dt(t.created_at),
        "updated_at": fmt_dt(t.updated_at.unwrap_or(t.created_at)),
    })
}

// --- Resource Types ---

/// `GET /v2/metadefs/resource_types`
pub async fn list_resource_types_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "list_metadef_resource_types",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let items: Vec<Value> = list_resource_types(db.pool())
        .await?
        .iter()
        .map(rt_to_json)
        .collect();
    Ok((StatusCode::OK, Json(json!({ "resource_types": items }))))
}

#[derive(Debug, Deserialize)]
pub struct CreateResourceTypeRequest {
    name: String,
    #[serde(default)]
    protected: bool,
}

/// `POST /v2/metadefs/resource_types`
pub async fn create_resource_type_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateResourceTypeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "add_metadef_resource_type",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let rt = create_resource_type(
        db.pool(),
        &NewMetadefResourceType {
            name: req.name,
            protected: req.protected,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(rt_to_json(&rt))))
}

/// `DELETE /v2/metadefs/resource_types/{name}`
pub async fn delete_resource_type_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "remove_metadef_resource_type",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    delete_resource_type(db.pool(), &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Namespaces ---

/// `GET /v2/metadefs/namespaces`
pub async fn list_namespaces_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_namespaces",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let items: Vec<Value> = list_namespaces(db.pool())
        .await?
        .iter()
        .map(ns_to_json)
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({
            "namespaces": items,
            "first": "/v2/metadefs/namespaces",
            "schema": "/v2/schemas/metadefs/namespaces",
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateNamespaceRequest {
    namespace: String,
    display_name: Option<String>,
    description: Option<String>,
    visibility: Option<String>,
    protected: Option<bool>,
}

/// `POST /v2/metadefs/namespaces`
pub async fn create_namespace_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateNamespaceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "add_metadef_namespace",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = create_namespace(
        db.pool(),
        &NewMetadefNamespace {
            namespace: req.namespace,
            display_name: req.display_name,
            description: req.description,
            visibility: req.visibility.or_else(|| Some("private".to_string())),
            protected: req.protected.or(Some(false)),
            owner: identity.project_id,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(ns_to_json(&ns))))
}

/// `GET /v2/metadefs/namespaces/{namespace}`
pub async fn get_namespace_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_namespace",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    Ok((StatusCode::OK, Json(ns_to_json(&ns))))
}

#[derive(Debug, Deserialize)]
pub struct UpdateNamespaceRequest {
    namespace: Option<String>,
    display_name: Option<String>,
    description: Option<String>,
    visibility: Option<String>,
    protected: Option<bool>,
}

/// `PUT /v2/metadefs/namespaces/{namespace}`
pub async fn update_namespace_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
    Json(req): Json<UpdateNamespaceRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "modify_metadef_namespace",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = update_namespace(
        db.pool(),
        &namespace,
        &UpdateMetadefNamespace {
            namespace: req.namespace,
            display_name: req.display_name,
            description: req.description,
            visibility: req.visibility,
            protected: req.protected,
            owner: None,
        },
    )
    .await?;
    Ok((StatusCode::OK, Json(ns_to_json(&ns))))
}

/// `DELETE /v2/metadefs/namespaces/{namespace}`
pub async fn delete_namespace_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "remove_metadef_namespace",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    delete_namespace(db.pool(), &namespace).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Namespace Resource Types ---

/// `GET /v2/metadefs/namespaces/{namespace}/resource_types`
pub async fn list_ns_resource_types_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_resource_type",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let all_rts = list_resource_types(db.pool()).await?;
    let assocs = list_namespace_resource_types(db.pool(), ns.id).await?;
    let items: Vec<Value> = assocs
        .into_iter()
        .map(|a| {
            let name = all_rts
                .iter()
                .find(|r| r.id == a.resource_type_id)
                .map(|r| r.name.as_str())
                .unwrap_or("");
            json!({
                "name": name,
                "prefix": a.prefix,
                "properties_target": a.properties_target,
                "created_at": fmt_dt(a.created_at),
                "updated_at": fmt_dt(a.updated_at.unwrap_or(a.created_at)),
            })
        })
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({ "resource_type_associations": items })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateNsResourceTypeRequest {
    name: String,
    prefix: Option<String>,
    properties_target: Option<String>,
}

/// `POST /v2/metadefs/namespaces/{namespace}/resource_types`
pub async fn create_ns_resource_type_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
    Json(req): Json<CreateNsResourceTypeRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "add_metadef_resource_type",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let all_rts = list_resource_types(db.pool()).await?;
    let rt = all_rts
        .into_iter()
        .find(|r| r.name == req.name)
        .ok_or_else(|| ApiError::not_found(format!("resource type '{}'", req.name)))?;
    let assoc = create_namespace_resource_type(
        db.pool(),
        &NewMetadefNamespaceResourceType {
            resource_type_id: rt.id,
            namespace_id: ns.id,
            properties_target: req.properties_target,
            prefix: req.prefix,
        },
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "name": rt.name,
            "prefix": assoc.prefix,
            "properties_target": assoc.properties_target,
            "created_at": fmt_dt(assoc.created_at),
            "updated_at": fmt_dt(assoc.updated_at.unwrap_or(assoc.created_at)),
        })),
    ))
}

/// `DELETE /v2/metadefs/namespaces/{namespace}/resource_types/{resource_type}`
pub async fn delete_ns_resource_type_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, resource_type)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "remove_metadef_resource_type",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let all_rts = list_resource_types(db.pool()).await?;
    let rt = all_rts
        .into_iter()
        .find(|r| r.name == resource_type)
        .ok_or_else(|| ApiError::not_found(format!("resource type '{resource_type}'")))?;
    delete_namespace_resource_type(db.pool(), ns.id, rt.id).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Properties ---

/// `GET /v2/metadefs/namespaces/{namespace}/properties`
pub async fn list_properties_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_properties",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let mut map = Map::new();
    for p in list_properties(db.pool(), ns.id).await? {
        map.insert(p.name.clone(), prop_to_json(&p));
    }
    Ok((
        StatusCode::OK,
        Json(json!({ "properties": Value::Object(map) })),
    ))
}

/// `POST /v2/metadefs/namespaces/{namespace}/properties`
pub async fn create_property_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "add_metadef_property",
        &PolicyTarget::default(),
    )?;
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bad_request("Property missing 'name'"))?
        .to_string();
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let prop = create_property(
        db.pool(),
        &NewMetadefProperty {
            namespace_id: ns.id,
            name,
            json_schema: body.to_string(),
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(prop_to_json(&prop))))
}

/// `GET /v2/metadefs/namespaces/{namespace}/properties/{property_name}`
pub async fn get_property_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, property_name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_property",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let prop = list_properties(db.pool(), ns.id)
        .await?
        .into_iter()
        .find(|p| p.name == property_name)
        .ok_or_else(|| ApiError::not_found(format!("property '{property_name}'")))?;
    Ok((StatusCode::OK, Json(prop_to_json(&prop))))
}

/// `PUT /v2/metadefs/namespaces/{namespace}/properties/{property_name}`
pub async fn update_property_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, property_name)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "modify_metadef_property",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let prop = update_property(db.pool(), ns.id, &property_name, &body.to_string()).await?;
    Ok((StatusCode::OK, Json(prop_to_json(&prop))))
}

/// `DELETE /v2/metadefs/namespaces/{namespace}/properties/{property_name}`
pub async fn delete_property_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, property_name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "remove_metadef_property",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    delete_property(db.pool(), ns.id, &property_name).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Objects ---

/// `GET /v2/metadefs/namespaces/{namespace}/objects`
pub async fn list_objects_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_objects",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let items: Vec<Value> = list_objects(db.pool(), ns.id)
        .await?
        .iter()
        .map(obj_to_json)
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({
            "objects": items,
            "schema": "/v2/schemas/metadefs/objects",
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct ObjectPayload {
    name: Option<String>,
    description: Option<String>,
    required: Option<Value>,
    #[serde(default)]
    properties: Value,
}

/// `POST /v2/metadefs/namespaces/{namespace}/objects`
pub async fn create_object_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
    Json(req): Json<ObjectPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "add_metadef_object",
        &PolicyTarget::default(),
    )?;
    let name = req
        .name
        .ok_or_else(|| ApiError::bad_request("Object missing 'name'"))?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let obj = create_object(
        db.pool(),
        &NewMetadefObject {
            namespace_id: ns.id,
            name,
            description: req.description,
            required: req.required.map(|v| v.to_string()),
            json_schema: req.properties.to_string(),
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(obj_to_json(&obj))))
}

/// `GET /v2/metadefs/namespaces/{namespace}/objects/{object_name}`
pub async fn get_object_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, object_name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_object",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let obj = list_objects(db.pool(), ns.id)
        .await?
        .into_iter()
        .find(|o| o.name == object_name)
        .ok_or_else(|| ApiError::not_found(format!("object '{object_name}'")))?;
    Ok((StatusCode::OK, Json(obj_to_json(&obj))))
}

/// `PUT /v2/metadefs/namespaces/{namespace}/objects/{object_name}`
pub async fn update_object_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, object_name)): Path<(String, String)>,
    Json(req): Json<ObjectPayload>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "modify_metadef_object",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let required_str = req.required.map(|v| v.to_string());
    let obj = update_object(
        db.pool(),
        ns.id,
        &object_name,
        req.description.as_deref(),
        required_str.as_deref(),
        &req.properties.to_string(),
    )
    .await?;
    Ok((StatusCode::OK, Json(obj_to_json(&obj))))
}

/// `DELETE /v2/metadefs/namespaces/{namespace}/objects/{object_name}`
pub async fn delete_object_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, object_name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "remove_metadef_object",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    delete_object(db.pool(), ns.id, &object_name).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Tags ---

/// `GET /v2/metadefs/namespaces/{namespace}/tags`
pub async fn list_tags_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_tags",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let items: Vec<Value> = list_metadef_tags(db.pool(), ns.id)
        .await?
        .iter()
        .map(tag_to_json)
        .collect();
    Ok((
        StatusCode::OK,
        Json(json!({
            "tags": items,
            "schema": "/v2/schemas/metadefs/tags",
        })),
    ))
}

#[derive(Debug, Deserialize)]
pub struct CreateTagsRequest {
    #[serde(default)]
    tags: Vec<TagItem>,
}

#[derive(Debug, Deserialize)]
pub struct TagItem {
    name: String,
}

/// `POST /v2/metadefs/namespaces/{namespace}/tags`
pub async fn create_tags_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
    Json(req): Json<CreateTagsRequest>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "add_metadef_tags",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let mut created = Vec::new();
    for item in req.tags {
        let t = create_metadef_tag(
            db.pool(),
            &NewMetadefTag {
                namespace_id: ns.id,
                name: item.name,
            },
        )
        .await?;
        created.push(tag_to_json(&t));
    }
    Ok((StatusCode::CREATED, Json(json!({ "tags": created }))))
}

/// `DELETE /v2/metadefs/namespaces/{namespace}/tags`
pub async fn delete_all_tags_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "delete_metadef_tags",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    for tag in list_metadef_tags(db.pool(), ns.id).await? {
        delete_metadef_tag(db.pool(), ns.id, &tag.name).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v2/metadefs/namespaces/{namespace}/tags/{tag_name}`
pub async fn create_tag_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, tag_name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "add_metadef_tag",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let t = create_metadef_tag(
        db.pool(),
        &NewMetadefTag {
            namespace_id: ns.id,
            name: tag_name,
        },
    )
    .await?;
    Ok((StatusCode::CREATED, Json(tag_to_json(&t))))
}

/// `GET /v2/metadefs/namespaces/{namespace}/tags/{tag_name}`
pub async fn get_tag_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, tag_name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_tag",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    let t = list_metadef_tags(db.pool(), ns.id)
        .await?
        .into_iter()
        .find(|t| t.name == tag_name)
        .ok_or_else(|| ApiError::not_found(format!("tag '{tag_name}'")))?;
    Ok((StatusCode::OK, Json(tag_to_json(&t))))
}

/// `PUT /v2/metadefs/namespaces/{namespace}/tags/{tag_name}`
pub async fn update_tag_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, tag_name)): Path<(String, String)>,
    Json(body): Json<TagItem>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "modify_metadef_tag",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    delete_metadef_tag(db.pool(), ns.id, &tag_name).await?;
    let t = create_metadef_tag(
        db.pool(),
        &NewMetadefTag {
            namespace_id: ns.id,
            name: body.name,
        },
    )
    .await?;
    Ok((StatusCode::OK, Json(tag_to_json(&t))))
}

/// `DELETE /v2/metadefs/namespaces/{namespace}/tags/{tag_name}`
pub async fn delete_tag_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((namespace, tag_name)): Path<(String, String)>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "remove_metadef_tag",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let ns = get_namespace(db.pool(), &namespace).await?;
    delete_metadef_tag(db.pool(), ns.id, &tag_name).await?;
    Ok(StatusCode::NO_CONTENT)
}
