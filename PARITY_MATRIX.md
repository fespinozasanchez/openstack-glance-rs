# Glance 2026.2 (`stable/2026.2`, `3c9228f93`) → Rust (`glance-rs`) — Matriz de Paridad 1:1

**Rama upstream:** `stable/2026.2` (`3c9228f93`)  
**API:** Glance v2 (`GET /`, `GET /versions`, `/v2/*`, `/healthcheck`, `/metrics`)  
**Mensajería:** Solo notificaciones (`oslo_messaging.Notifier`) — cero RPCs / cero colas de comando.  
**Backends en clúster:** `enabled_backends = http:http, cinder:cinder, rbd:rbd` (`default_backend = rbd`).

## 1. Arquitectura limpia (workspace Rust `edition = "2024"`)
- `glance-config`: parser INI multi-valor case-insensitive (`glance-api.conf`) + overrides env (`GLANCE_*`).
- `glance-policy`: reglas RBAC `oslo.policy` 2026.2.
- `glance-auth`: validación de tokens Keystone HTTP + caché TTL + modo estático para tests.
- `glance-notify`: trait `EventPublisher` + `NoopPublisher` para tests.
- `glance-store`: trait `ImageStore` (Strategy Pattern) con `FileStore` (staging/tasks/file), `HttpStore`, `MemoryStore` (tests) y registro multi-backend (`rbd`, `cinder`, `http`, `file`).
- `glance-db`: pool `sqlx` MariaDB/Galera con TLS `VerifyCa`, modelos de las 15 tablas y **Repository Pattern** (`images`, `members`, `tags`, `locations`, `tasks`, `cache`, `metadefs`).
- `glance-api`: handlers Axum delgados (v2 completo + JSON Patch `application/openstack-images-v2.1-json-patch` + streaming `file`/`stage` + headers `Content-MD5`/`ETag`/`X-Openstack-Request-Id`/`OpenStack-Image-Import-Methods` + `SIGTERM`/`SIGINT` graceful shutdown).
- `glance-cli`: binario `glance-rs-manage` (`doctor`, `db-check`, `version`).

## 2. Tablas MariaDB (`glance` — 15 tablas)
1. `images`
2. `image_properties`
3. `image_tags`
4. `image_locations`
5. `image_members`
6. `tasks`
7. `task_info`
8. `node_reference`
9. `cached_images`
10. `metadef_namespaces`
11. `metadef_objects`
12. `metadef_properties`
13. `metadef_namespace_resource_types`
14. `metadef_resource_types`
15. `metadef_tags`

## 3. Endpoints HTTP (100% de `glance/api/v2/router.py` + `versions.py`)
### Discovery & Health
- `GET /`, `GET /versions`
- `GET /healthcheck`, `GET /metrics`
- `GET /v2/info/import`, `GET /v2/info/stores`, `GET /v2/info/stores/detail`, `GET /v2/info/usage`

### Schemas (16 endpoints `GET`)
- `/v2/schemas/image`, `/v2/schemas/images`
- `/v2/schemas/member`, `/v2/schemas/members`
- `/v2/schemas/task`, `/v2/schemas/tasks`
- `/v2/schemas/metadefs/{namespace,namespaces,resource_type,resource_types,property,properties,object,objects,tag,tags}`

### Images, Data, Actions, Tags, Members, Locations
- `GET /v2/images`, `POST /v2/images`
- `GET /v2/images/{id}`, `PATCH /v2/images/{id}` (`json-patch`), `DELETE /v2/images/{id}`
- `GET /v2/images/{id}/tasks`
- `POST /v2/images/{id}/import`
- `DELETE /v2/stores/{store_id}/{image_id}`
- `POST /v2/images/{id}/actions/deactivate`, `POST /v2/images/{id}/actions/reactivate`
- `GET /v2/images/{id}/file`, `PUT /v2/images/{id}/file`, `PUT /v2/images/{id}/stage`
- `GET /v2/images/{id}/locations`, `POST /v2/images/{id}/locations`
- `PUT /v2/images/{id}/tags/{tag}`, `DELETE /v2/images/{id}/tags/{tag}`
- `GET /v2/images/{id}/members`, `POST /v2/images/{id}/members`
- `GET /v2/images/{id}/members/{member_id}`, `PUT /v2/images/{id}/members/{member_id}`, `DELETE /v2/images/{id}/members/{member_id}`

### Tasks & Cache
- `GET /v2/tasks`, `POST /v2/tasks`, `GET /v2/tasks/{id}`, `DELETE /v2/tasks/{id}`
- `GET /v2/cache`, `DELETE /v2/cache`
- `PUT /v2/cache/{image_id}`, `DELETE /v2/cache/{image_id}`
- `GET /v2/cache/nodes/{image_id}`
- `POST /v2/cache/clean`, `POST /v2/cache/prune`

### Metadefs (100%)
- `GET /v2/metadefs/resource_types`
- `GET /v2/metadefs/namespaces/{ns}/resource_types`, `POST ...`, `DELETE .../{rt}`
- `GET /v2/metadefs/namespaces`, `POST ...`, `GET/PUT/DELETE .../{ns}`
- `GET/POST/DELETE /v2/metadefs/namespaces/{ns}/properties`, `GET/PUT/DELETE .../{prop}`
- `GET/POST/DELETE /v2/metadefs/namespaces/{ns}/objects`, `GET/PUT/DELETE .../{obj}`
- `GET/POST/DELETE /v2/metadefs/namespaces/{ns}/tags`, `GET/POST/PUT/DELETE .../{tag}`
