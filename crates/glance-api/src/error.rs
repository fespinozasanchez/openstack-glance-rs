//! OpenStack Glance-style JSON error responses and error conversions.

use axum::Json;
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use glance_auth::AuthError;
use glance_db::DbError;
use glance_policy::PolicyError;
use glance_store::StoreError;
use serde::Serialize;

/// Error type returned by Glance v2 HTTP handlers.
#[derive(Debug)]
pub struct ApiError {
    /// HTTP status code.
    pub status: StatusCode,
    /// Human-readable explanation.
    pub explanation: String,
    /// Canonical HTTP status title.
    pub title: &'static str,
    /// Optional extra HTTP headers (e.g. `Accept-Patch`, `Content-Range`).
    pub headers: Vec<(HeaderName, HeaderValue)>,
}

#[derive(Serialize)]
struct GlanceErrorBody<'a> {
    explanation: &'a str,
    code: u16,
    title: &'a str,
}

impl ApiError {
    /// Create an [`ApiError`] with the given status and explanation.
    pub fn new(status: StatusCode, explanation: impl Into<String>) -> Self {
        let title = status.canonical_reason().unwrap_or("Error");
        Self {
            status,
            explanation: explanation.into(),
            title,
            headers: Vec::new(),
        }
    }

    /// Attach an extra response header to this error response.
    pub fn with_header(mut self, name: HeaderName, value: HeaderValue) -> Self {
        self.headers.push((name, value));
        self
    }

    /// Return `400 Bad Request`.
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    /// Return `415 Unsupported Media Type`.
    pub fn unsupported_media_type(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNSUPPORTED_MEDIA_TYPE, msg)
    }

    /// Return `416 Range Not Satisfiable`.
    pub fn range_not_satisfiable(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::RANGE_NOT_SATISFIABLE, msg)
    }

    /// Return `401 Unauthorized`.
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, msg)
    }

    /// Return `403 Forbidden`.
    pub fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
    }

    /// Return `404 Not Found`.
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    /// Return `409 Conflict`.
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }

    /// Return `503 Service Unavailable`.
    pub fn service_unavailable(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, msg)
    }

    /// Return `500 Internal Server Error`.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = GlanceErrorBody {
            explanation: &self.explanation,
            code: self.status.as_u16(),
            title: self.title,
        };
        let mut resp = (self.status, Json(body)).into_response();
        for (name, value) in self.headers {
            resp.headers_mut().insert(name, value);
        }
        resp
    }
}

impl From<DbError> for ApiError {
    fn from(err: DbError) -> Self {
        match err {
            DbError::NotFound(msg) => Self::not_found(msg),
            DbError::Conflict(msg) => Self::conflict(msg),
            DbError::Invalid(msg) => Self::bad_request(msg),
            DbError::Internal(msg) => {
                tracing::error!(error = %msg, "database internal error");
                Self::internal("Internal database error")
            }
        }
    }
}

impl From<AuthError> for ApiError {
    fn from(err: AuthError) -> Self {
        match err {
            AuthError::Unauthorized(msg) => Self::unauthorized(msg),
            AuthError::Backend(msg) => {
                tracing::error!(error = %msg, "authentication backend error");
                Self::service_unavailable("Authentication service unavailable")
            }
        }
    }
}

impl From<PolicyError> for ApiError {
    fn from(err: PolicyError) -> Self {
        Self::forbidden(err.to_string())
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound(msg) => Self::not_found(msg),
            StoreError::Unsupported(msg) => Self::bad_request(msg),
            StoreError::Invalid(msg) => Self::bad_request(msg),
            StoreError::Io(msg) => {
                tracing::error!(error = %msg, "image store I/O error");
                Self::internal("Image store operation failed")
            }
        }
    }
}
