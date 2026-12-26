//! Default Glance `2026.2` `oslo.policy` rule definitions (1:1 with `glance/policies/*.py`).

use std::collections::HashMap;

/// Return the default Glance `2026.2` rule table.
pub fn default_rules() -> HashMap<String, String> {
    let mut rules = HashMap::new();

    let entries: &[(&str, &str)] = &[
        // Reusable base rules (glance/policies/base.py)
        ("default", ""),
        ("context_is_admin", "is_admin:True or role:admin"),
        ("service_api", "role:service or role:admin"),
        ("project_member", "role:member and project_id:%(project_id)s"),
        ("project_reader", "role:reader and project_id:%(project_id)s"),
        (
            "is_public_or_community",
            "'public':%(visibility)s or 'community':%(visibility)s or 'True':%(is_public)s",
        ),
        // Image lifecycle and service operations (glance/policies/image.py)
        ("publicize_image", "rule:context_is_admin"),
        (
            "communitize_image",
            "rule:context_is_admin or (role:member and project_id:%(project_id)s)",
        ),
        (
            "deactivate",
            "rule:context_is_admin or (role:member and project_id:%(project_id)s)",
        ),
        (
            "reactivate",
            "rule:context_is_admin or (role:member and project_id:%(project_id)s)",
        ),
        ("copy_image", "rule:context_is_admin"),
        ("tasks_api_access", "rule:context_is_admin"),
        ("get_task", "rule:context_is_admin"),
        ("get_tasks", "rule:context_is_admin"),
        ("add_task", "rule:context_is_admin"),
        ("stores_info_detail", "rule:context_is_admin"),
        // Cache rules (glance/policies/cache.py + image.py)
        ("manage_image_cache", "rule:context_is_admin"),
        ("cache_list", "rule:context_is_admin"),
        ("cache_image", "rule:context_is_admin"),
        ("cache_delete", "rule:context_is_admin"),
        ("cache_clean", "rule:context_is_admin"),
        ("cache_prune", "rule:context_is_admin"),
        ("list_cached_nodes", "rule:context_is_admin"),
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
            "rule:context_is_admin or (rule:project_member and project_id:%(owner)s)",
        ),
        // Image listing
        ("get_images", "rule:context_is_admin or rule:project_reader"),
        // Image read/download/location read
        (
            "get_image",
            "rule:context_is_admin or ((role:reader or role:member) and (project_id:%(project_id)s or project_id:%(member_id)s or 'community':%(visibility)s or 'public':%(visibility)s or 'shared':%(visibility)s or 'True':%(is_public)s))",
        ),
        (
            "download_image",
            "rule:context_is_admin or (role:member and (project_id:%(project_id)s or project_id:%(member_id)s or 'community':%(visibility)s or 'public':%(visibility)s or 'shared':%(visibility)s or 'True':%(is_public)s))",
        ),
        (
            "get_image_location",
            "rule:context_is_admin or rule:project_reader",
        ),
        ("fetch_image_location", "rule:service_api"),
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
        ("delete_image_location", "rule:context_is_admin"),
        (
            "set_image_location",
            "rule:context_is_admin or rule:project_member",
        ),
        (
            "add_image_location",
            "rule:service_api or (rule:project_member and project_id:%(owner)s)",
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
            "rule:context_is_admin or (role:reader and (project_id:%(project_id)s or project_id:%(member_id)s))",
        ),
        (
            "get_member",
            "rule:context_is_admin or (role:reader and (project_id:%(project_id)s or project_id:%(member_id)s))",
        ),
        (
            "modify_member",
            "rule:context_is_admin or (role:member and project_id:%(member_id)s)",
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
