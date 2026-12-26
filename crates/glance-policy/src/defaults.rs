//! Default Glance `2026.2` `oslo.policy` rule definitions.

use std::collections::HashMap;

/// Return the default Glance `2026.2` rule table.
pub fn default_rules() -> HashMap<String, String> {
    let mut rules = HashMap::new();

    let entries: &[(&str, &str)] = &[
        // Reusable base rules
        (
            "context_is_admin",
            "is_admin:True or role:admin or role:service",
        ),
        ("project_member", "rule:context_is_admin or role:member"),
        (
            "project_reader",
            "rule:context_is_admin or role:reader or role:member",
        ),
        (
            "is_public_or_community",
            "'public':%(visibility)s or 'community':%(visibility)s or 'True':%(is_public)s",
        ),
        // Admin-only image lifecycle and service operations
        ("publicize_image", "rule:context_is_admin"),
        ("communitize_image", "rule:context_is_admin"),
        ("deactivate", "rule:context_is_admin"),
        ("reactivate", "rule:context_is_admin"),
        ("copy_image", "rule:context_is_admin"),
        ("tasks_api_access", "rule:context_is_admin"),
        ("get_task", "rule:context_is_admin"),
        ("get_tasks", "rule:context_is_admin"),
        ("add_task", "rule:context_is_admin"),
        ("manage_image_cache", "rule:context_is_admin"),
        ("stores_info_detail", "rule:context_is_admin"),
        // Admin-only metadef write operations
        ("modify_metadef_namespace", "rule:context_is_admin"),
        ("add_metadef_namespace", "rule:context_is_admin"),
        ("remove_metadef_namespace", "rule:context_is_admin"),
        ("modify_metadef_object", "rule:context_is_admin"),
        ("add_metadef_object", "rule:context_is_admin"),
        ("remove_metadef_object", "rule:context_is_admin"),
        ("add_metadef_resource_type", "rule:context_is_admin"),
        ("remove_metadef_resource_type", "rule:context_is_admin"),
        ("modify_metadef_property", "rule:context_is_admin"),
        ("add_metadef_property", "rule:context_is_admin"),
        ("remove_metadef_property", "rule:context_is_admin"),
        ("modify_metadef_tag", "rule:context_is_admin"),
        ("add_metadef_tag", "rule:context_is_admin"),
        ("remove_metadef_tag", "rule:context_is_admin"),
        ("add_metadef_tags", "rule:context_is_admin"),
        ("delete_metadef_tags", "rule:context_is_admin"),
        // Image creation
        (
            "add_image",
            "rule:context_is_admin or (rule:project_member and (None:%(owner)s or project_id:%(owner)s))",
        ),
        // Image listing
        ("get_images", "rule:context_is_admin or rule:project_reader"),
        // Image read/download/location read
        (
            "get_image",
            "rule:context_is_admin or (rule:project_reader and (project_id:%(owner)s or rule:is_public_or_community or project_id:%(member)s))",
        ),
        (
            "download_image",
            "rule:context_is_admin or (rule:project_reader and (project_id:%(owner)s or rule:is_public_or_community or project_id:%(member)s))",
        ),
        (
            "get_image_location",
            "rule:context_is_admin or (rule:project_reader and (project_id:%(owner)s or rule:is_public_or_community or project_id:%(member)s))",
        ),
        // Image mutating rules
        (
            "delete_image",
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        (
            "modify_image",
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        (
            "upload_image",
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        (
            "delete_image_location",
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        (
            "set_image_location",
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        // Image member rules
        (
            "add_member",
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        (
            "delete_member",
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        (
            "get_members",
            "rule:context_is_admin or (rule:project_reader and project_id:%(owner)s)",
        ),
        (
            "get_member",
            "rule:context_is_admin or (rule:project_reader and (project_id:%(owner)s or project_id:%(member)s))",
        ),
        (
            "modify_member",
            "rule:context_is_admin or (rule:project_member and project_id:%(member)s)",
        ),
        // Metadef read rules
        (
            "get_metadef_namespace",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_namespaces",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_objects",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_object",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "list_metadef_resource_types",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_resource_type",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_properties",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_property",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_tags",
            "rule:context_is_admin or rule:project_reader",
        ),
        (
            "get_metadef_tag",
            "rule:context_is_admin or rule:project_reader",
        ),
    ];

    for (k, v) in entries {
        rules.insert((*k).to_string(), (*v).to_string());
    }
    rules
}
