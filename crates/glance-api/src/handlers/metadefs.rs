//! Glance v2 Metadata Definitions (metadefs) CRUD handlers.

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use glance_db::metadefs::{
    count_resource_type_associations, create_metadef_tag, create_namespace,
    create_namespace_resource_type, create_object, create_property, create_resource_type,
    delete_all_objects, delete_all_properties, delete_metadef_tag, delete_namespace,
    delete_namespace_resource_type, delete_object, delete_property, delete_resource_type,
    get_namespace, get_resource_type, list_all_namespace_resource_types, list_metadef_tags,
    list_namespace_resource_types, list_namespaces, list_objects, list_properties,
    list_resource_types, update_namespace, update_object, update_property,
};
use glance_db::{
    MetadefNamespaceResourceTypeView, MetadefNamespaceView, MetadefObjectView,
    MetadefPropertyView, MetadefResourceTypeView, MetadefTagView, NewMetadefNamespace,
    NewMetadefNamespaceResourceType, NewMetadefObject, NewMetadefProperty, NewMetadefResourceType,
    NewMetadefTag, UpdateMetadefNamespace,
};
use glance_policy::PolicyTarget;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::auth::{authenticate, authorize};
use crate::error::ApiError;
use crate::state::AppState;

fn can_view_namespace(identity: &glance_auth::AuthIdentity, ns: &MetadefNamespaceView) -> bool {
    identity.is_admin
        || ns.visibility.as_deref().unwrap_or("private") == "public"
        || ns.owner == identity.project_id
}

fn fmt_dt(dt: chrono::NaiveDateTime) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

fn assoc_to_json(a: &MetadefNamespaceResourceTypeView, rt_name: &str) -> Value {
    let mut obj = Map::new();
    obj.insert("name".to_string(), json!(rt_name));
    if let Some(prefix) = &a.prefix {
        obj.insert("prefix".to_string(), json!(prefix));
    }
    if let Some(target) = &a.properties_target {
        obj.insert("properties_target".to_string(), json!(target));
    }
    obj.insert("created_at".to_string(), json!(fmt_dt(a.created_at)));
    obj.insert(
        "updated_at".to_string(),
        json!(fmt_dt(a.updated_at.unwrap_or(a.created_at))),
    );
    Value::Object(obj)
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

fn ns_to_json_with_assocs(ns: &MetadefNamespaceView, assocs: Vec<Value>) -> Value {
    let mut val = ns_to_json(ns);
    if let Some(obj) = val.as_object_mut() {
        obj.insert("resource_type_associations".to_string(), json!(assocs));
    }
    val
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
    let rt = get_resource_type(db.pool(), &name).await?;
    if rt.protected {
        return Err(ApiError::forbidden(format!(
            "Metadef resource type '{name}' is protected and cannot be deleted"
        )));
    }
    let assoc_count = count_resource_type_associations(db.pool(), rt.id).await?;
    if assoc_count > 0 {
        return Err(ApiError::conflict(format!(
            "Metadef resource type '{name}' is still associated with {assoc_count} namespace(s)"
        )));
    }
    delete_resource_type(db.pool(), &name).await?;
    Ok(StatusCode::NO_CONTENT)
}

// --- Namespaces ---

#[derive(Debug, Default, Deserialize)]
pub struct ListNamespacesQuery {
    resource_types: Option<String>,
    visibility: Option<String>,
    sort_key: Option<String>,
    sort_dir: Option<String>,
    limit: Option<usize>,
    marker: Option<String>,
}

/// `GET /v2/metadefs/namespaces`
pub async fn list_namespaces_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<ListNamespacesQuery>,
) -> Result<impl IntoResponse, ApiError> {
    let identity = authenticate(&state, &headers).await?;
    authorize(
        &state,
        &identity,
        "get_metadef_namespaces",
        &PolicyTarget::default(),
    )?;
    let db = state.require_db()?;
    let mut namespaces = list_namespaces(db.pool()).await?;
    namespaces.retain(|ns| can_view_namespace(&identity, ns));
    let all_rts = list_resource_types(db.pool()).await?;
    let rt_names: HashMap<i32, String> = all_rts.into_iter().map(|r| (r.id, r.name)).collect();
    let all_assocs = list_all_namespace_resource_types(db.pool()).await?;

    let mut assocs_by_ns: HashMap<i32, Vec<(String, Value)>> = HashMap::new();
    for a in all_assocs {
        if let Some(name) = rt_names.get(&a.resource_type_id) {
            let val = assoc_to_json(&a, name);
            assocs_by_ns
                .entry(a.namespace_id)
                .or_default()
                .push((name.clone(), val));
        }
    }

    // Filter by visibility
    if let Some(vis) = query
        .visibility
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        namespaces.retain(|ns| ns.visibility.as_deref().unwrap_or("private") == vis);
    }

    // Filter by comma-separated resource_types (matches any requested type)
    let filter_rts: Vec<String> = query
        .resource_types
        .as_deref()
        .map(|s| {
            s.split(',')
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .collect()
        })
        .unwrap_or_default();
    if !filter_rts.is_empty() {
        namespaces.retain(|ns| {
            assocs_by_ns
                .get(&ns.id)
                .is_some_and(|list| list.iter().any(|(name, _)| filter_rts.contains(name)))
        });
    }

    // Sort
    let sort_key = query.sort_key.as_deref().unwrap_or("created_at");
    let desc = query
        .sort_dir
        .as_deref()
        .is_some_and(|s| s.eq_ignore_ascii_case("desc"));
    namespaces.sort_by(|a, b| {
        let ord = match sort_key {
            "namespace" => a.namespace.cmp(&b.namespace),
            "name" => a.display_name.cmp(&b.display_name),
            "updated_at" => a.updated_at.cmp(&b.updated_at),
            _ => a.created_at.cmp(&b.created_at).then(a.namespace.cmp(&b.namespace)),
        };
        if desc { ord.reverse() } else { ord }
    });

    // Apply marker pagination
    if let Some(marker) = query
        .marker
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(pos) = namespaces.iter().position(|ns| ns.namespace == marker) {
            namespaces = namespaces.split_off(pos + 1);
        } else {
            namespaces.clear();
        }
    }

    let next_marker = if let Some(limit) = query.limit.filter(|&l| l > 0) {
        if namespaces.len() > limit {
            namespaces.truncate(limit);
            namespaces.last().map(|ns| ns.namespace.clone())
        } else {
            None
        }
    } else {
        None
    };

    let items: Vec<Value> = namespaces
        .iter()
        .map(|ns| {
            let assocs = assocs_by_ns
                .remove(&ns.id)
                .unwrap_or_default()
                .into_iter()
                .map(|(_, v)| v)
                .collect();
            ns_to_json_with_assocs(ns, assocs)
        })
        .collect();

    let mut resp = json!({
        "namespaces": items,
        "first": "/v2/metadefs/namespaces",
        "schema": "/v2/schemas/metadefs/namespaces",
    });
    if let Some(m) = next_marker
        && let Some(obj) = resp.as_object_mut()
    {
        obj.insert(
            "next".to_string(),
            json!(format!("/v2/metadefs/namespaces?marker={m}")),
        );
    }
    Ok((StatusCode::OK, Json(resp)))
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
    if !can_view_namespace(&identity, &ns) {
        return Err(ApiError::forbidden(format!(
            "Not allowed to access metadef namespace '{namespace}'"
        )));
    }
    let all_rts = list_resource_types(db.pool()).await?;
    let assocs = list_namespace_resource_types(db.pool(), ns.id).await?;
    let assoc_json: Vec<Value> = assocs
        .iter()
        .filter_map(|a| {
            all_rts
                .iter()
                .find(|r| r.id == a.resource_type_id)
                .map(|r| assoc_to_json(a, &r.name))
        })
        .collect();

    let props = list_properties(db.pool(), ns.id).await?;
    let mut props_map = Map::new();
    for p in &props {
        let mut obj: Map<String, Value> = serde_json::from_str(&p.json_schema).unwrap_or_default();
        obj.remove("name");
        props_map.insert(p.name.clone(), Value::Object(obj));
    }

    let objects: Vec<Value> = list_objects(db.pool(), ns.id)
        .await?
        .iter()
        .map(obj_to_json)
        .collect();

    let tags: Vec<Value> = list_metadef_tags(db.pool(), ns.id)
        .await?
        .iter()
        .map(tag_to_json)
        .collect();

    let mut body = ns_to_json_with_assocs(&ns, assoc_json);
    if let Some(obj) = body.as_object_mut() {
        obj.insert("properties".to_string(), Value::Object(props_map));
        obj.insert("objects".to_string(), json!(objects));
        obj.insert("tags".to_string(), json!(tags));
    }
    Ok((StatusCode::OK, Json(body)))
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
    let ns = get_namespace(db.pool(), &namespace).await?;
    if ns.protected.unwrap_or(false) {
        return Err(ApiError::forbidden(format!(
            "Metadef namespace '{namespace}' is protected and cannot be deleted"
        )));
    }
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
    if !can_view_namespace(&identity, &ns) {
        return Err(ApiError::forbidden(format!(
            "Not allowed to access metadef namespace '{namespace}'"
        )));
    }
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
    if !can_view_namespace(&identity, &ns) {
        return Err(ApiError::forbidden(format!(
            "Not allowed to access metadef namespace '{namespace}'"
        )));
    }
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
    if !can_view_namespace(&identity, &ns) {
        return Err(ApiError::forbidden(format!(
            "Not allowed to access metadef namespace '{namespace}'"
        )));
    }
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

/// `DELETE /v2/metadefs/namespaces/{namespace}/properties`
pub async fn delete_all_properties_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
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
    delete_all_properties(db.pool(), ns.id).await?;
    Ok(StatusCode::NO_CONTENT)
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

/// `DELETE /v2/metadefs/namespaces/{namespace}/objects`
pub async fn delete_all_objects_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(namespace): Path<String>,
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
    delete_all_objects(db.pool(), ns.id).await?;
    Ok(StatusCode::NO_CONTENT)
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
