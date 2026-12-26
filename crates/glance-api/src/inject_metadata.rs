//! `inject_image_metadata` import plugin for `glance-direct`.
//!
//! Mirrors upstream `glance/async_/flows/plugins/inject_image_metadata.py` while
//! enforcing `property_protections` and rejecting reserved `os_glance` keys or
//! keys longer than 255 characters.

use std::collections::BTreeMap;

use glance_policy::{PolicyContext, PolicyEnforcer};

use crate::property_protections::{PropertyOperation, PropertyProtections};

/// Config plugin name enabling `image_decompression`.
pub const PLUGIN_IMAGE_DECOMPRESSION: &str = "image_decompression";
/// Config plugin name enabling `inject_image_metadata`.
pub const PLUGIN_INJECT_IMAGE_METADATA: &str = "inject_image_metadata";
/// Maximum allowed custom property key length (matches upstream Glance).
pub const MAX_PROPERTY_KEY_LEN: usize = 255;

/// Result of evaluating configured metadata injections against roles and protections.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InjectedMetadataResult {
    /// Allowed metadata properties to persist on the imported image.
    pub to_apply: BTreeMap<String, String>,
    /// Keys skipped because the user held an ignored role.
    pub skipped_by_role: bool,
    /// Keys skipped because they use a reserved `os_glance` prefix.
    pub skipped_reserved: Vec<String>,
    /// Keys skipped because they are empty or exceed `MAX_PROPERTY_KEY_LEN`.
    pub skipped_invalid: Vec<String>,
    /// Keys skipped because `property_protections` denied create/update.
    pub skipped_protected: Vec<String>,
}

/// Check whether `plugin_name` is present in `[image_import_opts] image_import_plugins`.
pub fn is_import_plugin_enabled(enabled_plugins: &[String], plugin_name: &str) -> bool {
    let target = plugin_name.trim();
    enabled_plugins
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case(target))
}

/// Return `true` if any user role matches `[inject_metadata_properties] ignore_user_roles`.
pub fn should_ignore_injection_for_roles(user_roles: &[String], ignore_roles: &[String]) -> bool {
    user_roles.iter().any(|ur| {
        let ur_trim = ur.trim();
        ignore_roles
            .iter()
            .any(|ir| ir.trim().eq_ignore_ascii_case(ur_trim))
    })
}

/// Compute allowed metadata properties to inject onto an image during import.
pub fn compute_injected_metadata(
    existing_props: &BTreeMap<String, String>,
    configured_inject: &BTreeMap<String, String>,
    user_roles: &[String],
    ignore_roles: &[String],
    property_protections: &PropertyProtections,
    policy_ctx: &PolicyContext,
    policy: &PolicyEnforcer,
) -> InjectedMetadataResult {
    let mut result = InjectedMetadataResult::default();
    if configured_inject.is_empty() {
        return result;
    }
    if should_ignore_injection_for_roles(user_roles, ignore_roles) {
        result.skipped_by_role = true;
        return result;
    }

    for (raw_key, value) in configured_inject {
        let key = raw_key.trim();
        if key.is_empty() || key.len() > MAX_PROPERTY_KEY_LEN {
            result.skipped_invalid.push(raw_key.clone());
            continue;
        }
        if key.starts_with("os_glance_") || key.starts_with("os_glance.") {
            result.skipped_reserved.push(key.to_string());
            continue;
        }
        let op = if existing_props.contains_key(key) {
            PropertyOperation::Update
        } else {
            PropertyOperation::Create
        };
        if !property_protections.check_property(key, op, policy_ctx, policy) {
            result.skipped_protected.push(key.to_string());
            continue;
        }
        result.to_apply.insert(key.to_string(), value.clone());
    }

    result
}
