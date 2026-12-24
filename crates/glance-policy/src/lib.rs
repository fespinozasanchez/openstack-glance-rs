//! `oslo.policy` 2026.2 RBAC enforcer for Glance rules.
//!
//! Enforces fail-closed authorization: any unknown rule is rejected with
//! [`PolicyError::UnknownRule`].

use thiserror::Error;

/// Authenticated caller context evaluated against policy rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyContext {
    /// Authenticated user identifier.
    pub user_id: String,
    /// Active project identifier (empty for unscoped/system-only tokens).
    pub project_id: String,
    /// Role names granted to the caller.
    pub roles: Vec<String>,
    /// Whether the caller has administrative privileges.
    pub is_admin: bool,
    /// Optional system scope (e.g. `"all"`).
    pub system_scope: Option<String>,
}

/// Target resource attributes evaluated against policy rules.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyTarget {
    /// Project ID owning the target resource.
    pub owner: Option<String>,
    /// Image visibility (`"public"`, `"private"`, `"community"`, `"shared"`).
    pub visibility: Option<String>,
    /// Project ID of a sharing member target.
    pub member: Option<String>,
    /// Convenience flag indicating whether the resource is public.
    pub is_public: bool,
}

/// Errors produced by [`PolicyEnforcer::enforce`].
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    /// The caller is not authorized to perform the requested rule.
    #[error("policy '{rule}' denied: {reason}")]
    Forbidden {
        /// Rule name that failed enforcement.
        rule: String,
        /// Human-readable reason for denial.
        reason: String,
    },
    /// The requested rule is unknown (fail-closed behavior).
    #[error("unknown policy rule '{0}' (fail-closed)")]
    UnknownRule(String),
}

/// Stateless `oslo.policy` RBAC enforcer for Glance 2026.2.
#[derive(Debug, Default, Clone)]
pub struct PolicyEnforcer;

impl PolicyEnforcer {
    /// Create a new [`PolicyEnforcer`].
    pub fn new() -> Self {
        Self
    }

    /// Enforce a named policy rule against `ctx` and `target`.
    ///
    /// Unknown rules always fail closed with [`PolicyError::UnknownRule`].
    pub fn enforce(
        &self,
        rule: &str,
        ctx: &PolicyContext,
        target: &PolicyTarget,
    ) -> Result<(), PolicyError> {
        let allowed = match rule {
            // Admin-only image lifecycle and service operations
            "publicize_image"
            | "communitize_image"
            | "deactivate"
            | "reactivate"
            | "copy_image"
            | "tasks_api_access"
            | "get_task"
            | "get_tasks"
            | "add_task"
            | "manage_image_cache"
            | "stores_info_detail"
            // Admin-only metadef write operations
            | "modify_metadef_namespace"
            | "add_metadef_namespace"
            | "remove_metadef_namespace"
            | "modify_metadef_object"
            | "add_metadef_object"
            | "remove_metadef_object"
            | "add_metadef_resource_type"
            | "remove_metadef_resource_type"
            | "modify_metadef_property"
            | "add_metadef_property"
            | "remove_metadef_property"
            | "modify_metadef_tag"
            | "add_metadef_tag"
            | "remove_metadef_tag"
            | "add_metadef_tags"
            | "delete_metadef_tags" => is_admin(ctx),

            // Image creation: admin or project member (owner must match when specified)
            "add_image" => {
                is_admin(ctx)
                    || (is_member(ctx)
                        && (target.owner.is_none() || is_owner(ctx, target)))
            }

            // Image listing: admin or project reader
            "get_images" => is_admin(ctx) || is_reader(ctx),

            // Image read/download/location read: admin, or reader who owns it,
            // or public/community visibility, or target member
            "get_image" | "download_image" | "get_image_location" => {
                is_admin(ctx)
                    || (is_reader(ctx)
                        && (is_owner(ctx, target)
                            || is_public_or_community(target)
                            || is_target_member(ctx, target)))
            }

            // Image mutating rules: admin or owner with member role
            "delete_image"
            | "modify_image"
            | "upload_image"
            | "delete_image_location"
            | "set_image_location" => is_admin(ctx) || (is_member(ctx) && is_owner(ctx, target)),

            // Image member rules
            "add_member" | "delete_member" => {
                is_admin(ctx) || (is_member(ctx) && is_owner(ctx, target))
            }
            "get_members" => is_admin(ctx) || (is_reader(ctx) && is_owner(ctx, target)),
            "get_member" => {
                is_admin(ctx)
                    || (is_reader(ctx) && (is_owner(ctx, target) || is_target_member(ctx, target)))
            }
            "modify_member" => is_admin(ctx) || (is_member(ctx) && is_target_member(ctx, target)),

            // Metadef read rules: admin or reader
            "get_metadef_namespace"
            | "get_metadef_namespaces"
            | "get_metadef_objects"
            | "get_metadef_object"
            | "list_metadef_resource_types"
            | "get_metadef_resource_type"
            | "get_metadef_properties"
            | "get_metadef_property"
            | "get_metadef_tags"
            | "get_metadef_tag" => is_admin(ctx) || is_reader(ctx),

            // Fail-closed for any unknown rule
            _ => return Err(PolicyError::UnknownRule(rule.to_string())),
        };

        if allowed {
            Ok(())
        } else {
            Err(PolicyError::Forbidden {
                rule: rule.to_string(),
                reason: "caller lacks required role or project scope".to_string(),
            })
        }
    }

    /// Return `true` if [`PolicyEnforcer::enforce`] succeeds for the rule.
    pub fn is_allowed(&self, rule: &str, ctx: &PolicyContext, target: &PolicyTarget) -> bool {
        self.enforce(rule, ctx, target).is_ok()
    }
}

fn has_role(ctx: &PolicyContext, role: &str) -> bool {
    ctx.roles.iter().any(|r| r.eq_ignore_ascii_case(role))
}

fn is_admin(ctx: &PolicyContext) -> bool {
    ctx.is_admin || has_role(ctx, "admin") || has_role(ctx, "service")
}

fn is_member(ctx: &PolicyContext) -> bool {
    has_role(ctx, "member") || has_role(ctx, "admin")
}

fn is_reader(ctx: &PolicyContext) -> bool {
    has_role(ctx, "reader") || has_role(ctx, "member") || has_role(ctx, "admin")
}

fn is_owner(ctx: &PolicyContext, target: &PolicyTarget) -> bool {
    !ctx.project_id.is_empty() && target.owner.as_deref() == Some(ctx.project_id.as_str())
}

fn is_target_member(ctx: &PolicyContext, target: &PolicyTarget) -> bool {
    !ctx.project_id.is_empty() && target.member.as_deref() == Some(ctx.project_id.as_str())
}

fn is_public_or_community(target: &PolicyTarget) -> bool {
    target.is_public
        || matches!(
            target.visibility.as_deref(),
            Some("public") | Some("community")
        )
}
