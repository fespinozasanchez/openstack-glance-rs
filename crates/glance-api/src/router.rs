//! Axum router assembly, request counting middleware, and explicit CORS configuration.

use std::sync::atomic::Ordering;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{HeaderName, HeaderValue, Method};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{delete, get, post, put};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;
use uuid::Uuid;

use crate::handlers::{cache, discovery, image_data, images, metadefs, schemas, tags_members, tasks};
use crate::state::AppState;

const X_OPENSTACK_REQUEST_ID: HeaderName = HeaderName::from_static("x-openstack-request-id");

async fn attach_request_id(req: Request, next: Next) -> Response {
    let req_id = format!("req-{}", Uuid::new_v4());
    let mut resp = next.run(req).await;
    if let Ok(val) = HeaderValue::from_str(&req_id) {
        resp.headers_mut().insert(X_OPENSTACK_REQUEST_ID, val);
    }
    resp
}

async fn count_requests(State(state): State<AppState>, req: Request, next: Next) -> Response {
    state.request_counter.fetch_add(1, Ordering::Relaxed);
    next.run(req).await
}

fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    let origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.trim()).ok())
        .collect();

    // Closed by default when no explicit origins are configured.
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::HEAD,
            Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::header::RANGE,
            axum::http::HeaderName::from_static("x-auth-token"),
            axum::http::HeaderName::from_static("x-image-meta-store"),
            X_OPENSTACK_REQUEST_ID,
        ])
        .expose_headers([
            X_OPENSTACK_REQUEST_ID,
            axum::http::header::ETAG,
            axum::http::header::LOCATION,
            axum::http::header::CONTENT_RANGE,
            axum::http::header::ACCEPT_RANGES,
            axum::http::HeaderName::from_static("openstack-image-import-methods"),
            axum::http::HeaderName::from_static("openstack-image-store-ids"),
        ])
}

/// Build the complete Glance v2 Axum [`Router`] with tracing, metrics, and CORS layers.
pub fn build_app(state: AppState) -> Router {
    let cors = build_cors_layer(&state.config.cors_allowed_origins);

    Router::new()
        // Discovery, health, metrics
        .route("/", get(discovery::get_versions_root))
        .route("/versions", get(discovery::get_versions))
        .route("/healthcheck", get(discovery::healthcheck))
        .route("/metrics", get(discovery::metrics))
        // Info endpoints
        .route("/v2/info/import", get(discovery::info_import))
        .route("/v2/info/import/detail", get(discovery::info_import_detail))
        .route("/v2/info/stores", get(discovery::info_stores))
        .route("/v2/info/stores/detail", get(discovery::info_stores_detail))
        .route("/v2/info/usage", get(discovery::info_usage))
        // All 16 JSON schema endpoints
        .route("/v2/schemas/image", get(schemas::image_schema))
        .route("/v2/schemas/images", get(schemas::images_schema))
        .route("/v2/schemas/member", get(schemas::member_schema))
        .route("/v2/schemas/members", get(schemas::members_schema))
        .route("/v2/schemas/task", get(schemas::task_schema))
        .route("/v2/schemas/tasks", get(schemas::tasks_schema))
        .route(
            "/v2/schemas/metadefs/namespace",
            get(schemas::metadef_namespace_schema),
        )
        .route(
            "/v2/schemas/metadefs/namespaces",
            get(schemas::metadef_namespaces_schema),
        )
        .route(
            "/v2/schemas/metadefs/resource_type",
            get(schemas::metadef_resource_type_schema),
        )
        .route(
            "/v2/schemas/metadefs/resource_types",
            get(schemas::metadef_resource_types_schema),
        )
        .route(
            "/v2/schemas/metadefs/property",
            get(schemas::metadef_property_schema),
        )
        .route(
            "/v2/schemas/metadefs/properties",
            get(schemas::metadef_properties_schema),
        )
        .route(
            "/v2/schemas/metadefs/object",
            get(schemas::metadef_object_schema),
        )
        .route(
            "/v2/schemas/metadefs/objects",
            get(schemas::metadef_objects_schema),
        )
        .route(
            "/v2/schemas/metadefs/tag",
            get(schemas::metadef_tag_schema),
        )
        .route(
            "/v2/schemas/metadefs/tags",
            get(schemas::metadef_tags_schema),
        )
        // Images
        .route("/v2/images", get(images::list_images).post(images::create_image))
        .route(
            "/v2/images/{id}",
            get(images::get_image)
                .patch(images::patch_image)
                .delete(images::delete_image),
        )
        .route("/v2/images/{id}/tasks", get(images::get_image_tasks))
        .route("/v2/images/{id}/import", post(images::import_image))
        .route(
            "/v2/stores/{store_id}/{image_id}",
            delete(images::delete_image_from_store),
        )
        .route(
            "/v2/images/{id}/locations",
            get(images::get_locations).post(images::post_location),
        )
        .route(
            "/v2/images/{id}/actions/deactivate",
            post(images::deactivate_image),
        )
        .route(
            "/v2/images/{id}/actions/reactivate",
            post(images::reactivate_image),
        )
        // Image binary data (Axum default 2 MiB limit disabled; enforced by config.image_size_cap)
        .merge(
            Router::new()
                .route(
                    "/v2/images/{id}/file",
                    get(image_data::download_image).put(image_data::upload_image),
                )
                .route("/v2/images/{id}/stage", put(image_data::stage_image))
                .layer(DefaultBodyLimit::disable()),
        )
        // Tags & members
        .route(
            "/v2/images/{id}/tags/{tag}",
            put(tags_members::add_tag).delete(tags_members::delete_tag),
        )
        .route(
            "/v2/images/{id}/members",
            get(tags_members::list_members).post(tags_members::create_member),
        )
        .route(
            "/v2/images/{id}/members/{member_id}",
            get(tags_members::get_member)
                .put(tags_members::update_member)
                .delete(tags_members::delete_member),
        )
        // Tasks
        .route("/v2/tasks", get(tasks::list_tasks).post(tasks::create_task))
        .route(
            "/v2/tasks/{id}",
            get(tasks::get_task).delete(tasks::delete_task),
        )
        // Cache
        .route(
            "/v2/cache",
            get(cache::list_cache).delete(cache::delete_all_cache),
        )
        .route(
            "/v2/cache/{image_id}",
            put(cache::queue_cache_image).delete(cache::delete_cache_image),
        )
        .route("/v2/cache/nodes/{image_id}", get(cache::get_cache_nodes))
        .route("/v2/cache/clean", post(cache::clean_cache))
        .route("/v2/cache/prune", post(cache::prune_cache))
        // Metadefs: resource types
        .route(
            "/v2/metadefs/resource_types",
            get(metadefs::list_resource_types_handler)
                .post(metadefs::create_resource_type_handler),
        )
        .route(
            "/v2/metadefs/resource_types/{name}",
            delete(metadefs::delete_resource_type_handler),
        )
        // Metadefs: namespaces
        .route(
            "/v2/metadefs/namespaces",
            get(metadefs::list_namespaces_handler).post(metadefs::create_namespace_handler),
        )
        .route(
            "/v2/metadefs/namespaces/{namespace}",
            get(metadefs::get_namespace_handler)
                .put(metadefs::update_namespace_handler)
                .delete(metadefs::delete_namespace_handler),
        )
        // Metadefs: namespace resource types
        .route(
            "/v2/metadefs/namespaces/{namespace}/resource_types",
            get(metadefs::list_ns_resource_types_handler)
                .post(metadefs::create_ns_resource_type_handler),
        )
        .route(
            "/v2/metadefs/namespaces/{namespace}/resource_types/{resource_type}",
            delete(metadefs::delete_ns_resource_type_handler),
        )
        // Metadefs: properties
        .route(
            "/v2/metadefs/namespaces/{namespace}/properties",
            get(metadefs::list_properties_handler)
                .post(metadefs::create_property_handler)
                .delete(metadefs::delete_all_properties_handler),
        )
        .route(
            "/v2/metadefs/namespaces/{namespace}/properties/{property_name}",
            get(metadefs::get_property_handler)
                .put(metadefs::update_property_handler)
                .delete(metadefs::delete_property_handler),
        )
        // Metadefs: objects
        .route(
            "/v2/metadefs/namespaces/{namespace}/objects",
            get(metadefs::list_objects_handler)
                .post(metadefs::create_object_handler)
                .delete(metadefs::delete_all_objects_handler),
        )
        .route(
            "/v2/metadefs/namespaces/{namespace}/objects/{object_name}",
            get(metadefs::get_object_handler)
                .put(metadefs::update_object_handler)
                .delete(metadefs::delete_object_handler),
        )
        // Metadefs: tags
        .route(
            "/v2/metadefs/namespaces/{namespace}/tags",
            get(metadefs::list_tags_handler)
                .post(metadefs::create_tags_handler)
                .delete(metadefs::delete_all_tags_handler),
        )
        .route(
            "/v2/metadefs/namespaces/{namespace}/tags/{tag_name}",
            post(metadefs::create_tag_handler)
                .get(metadefs::get_tag_handler)
                .put(metadefs::update_tag_handler)
                .delete(metadefs::delete_tag_handler),
        )
        .layer(middleware::from_fn_with_state(state.clone(), count_requests))
        .layer(middleware::from_fn(attach_request_id))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
