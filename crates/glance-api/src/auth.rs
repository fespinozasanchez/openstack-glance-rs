//! Request authentication and RBAC policy enforcement helpers.

use axum::http::HeaderMap;
use glance_auth::AuthIdentity;
use glance_db::ImageView;
use glance_policy::{PolicyContext, PolicyTarget};

use crate::error::ApiError;
use crate::state::AppState;

/// Header carrying the OpenStack Keystone authentication token.
pub const X_AUTH_TOKEN: &str = "x-auth-token";

/// Extract and validate `X-Auth-Token` from request headers.
pub async fn authenticate(state: &AppState, headers: &HeaderMap) -> Result<AuthIdentity, ApiError> {
    let token = headers
        .get(X_AUTH_TOKEN)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::unauthorized("Missing or empty X-Auth-Token header"))?;

    let identity = state.validator.validate(token).await?;
    Ok(identity)
}

/// Enforce a named `oslo.policy` rule for an authenticated identity and target.
pub fn authorize(
    state: &AppState,
    identity: &AuthIdentity,
    rule: &str,
    target: &PolicyTarget,
) -> Result<(), ApiError> {
    let ctx = identity_to_policy_ctx(identity);
    state.policy.enforce(rule, &ctx, target)?;
    Ok(())
}

/// Convert an [`AuthIdentity`] into a [`PolicyContext`].
pub fn identity_to_policy_ctx(identity: &AuthIdentity) -> PolicyContext {
    PolicyContext {
        user_id: identity.user_id.clone(),
        project_id: identity.project_id.clone(),
        roles: identity.roles.clone(),
        is_admin: identity.is_admin,
        system_scope: identity.system_scope.clone(),
    }
}

/// Build a [`PolicyTarget`] from an [`ImageView`].
pub fn image_to_policy_target(image: &ImageView, member: Option<String>) -> PolicyTarget {
    let is_public = image.visibility == "public";
    PolicyTarget {
        owner: image.owner.clone(),
        visibility: Some(image.visibility.clone()),
        member,
        is_public,
    }
}

/// Build a [`PolicyTarget`] scoped to the caller's project (or an explicit owner).
pub fn owner_target(owner: Option<String>, visibility: Option<String>) -> PolicyTarget {
    let is_public = visibility.as_deref() == Some("public");
    PolicyTarget {
        owner,
        visibility,
        member: None,
        is_public,
    }
}
