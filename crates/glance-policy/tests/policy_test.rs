use glance_policy::{PolicyContext, PolicyEnforcer, PolicyError, PolicyTarget};

fn admin_ctx() -> PolicyContext {
    PolicyContext {
        user_id: "u-admin".to_string(),
        project_id: "p-admin".to_string(),
        roles: vec!["admin".to_string()],
        is_admin: true,
        system_scope: Some("all".to_string()),
    }
}

fn member_ctx(project_id: &str) -> PolicyContext {
    PolicyContext {
        user_id: "u-member".to_string(),
        project_id: project_id.to_string(),
        roles: vec!["member".to_string()],
        is_admin: false,
        system_scope: None,
    }
}

fn reader_ctx(project_id: &str) -> PolicyContext {
    PolicyContext {
        user_id: "u-reader".to_string(),
        project_id: project_id.to_string(),
        roles: vec!["reader".to_string()],
        is_admin: false,
        system_scope: None,
    }
}

#[test]
fn unknown_rule_fails_closed() {
    let enforcer = PolicyEnforcer::new();
    let err = enforcer
        .enforce("nonexistent_rule", &admin_ctx(), &PolicyTarget::default())
        .expect_err("unknown rules must fail closed");
    assert_eq!(err, PolicyError::UnknownRule("nonexistent_rule".to_string()));
    assert!(!enforcer.is_allowed("nonexistent_rule", &admin_ctx(), &PolicyTarget::default()));
}

#[test]
fn admin_is_allowed_all_declared_rules() {
    let enforcer = PolicyEnforcer::new();
    let admin = admin_ctx();
    let target = PolicyTarget::default();
    let all_rules = [
        "add_image",
        "delete_image",
        "get_image",
        "get_images",
        "modify_image",
        "publicize_image",
        "communitize_image",
        "download_image",
        "upload_image",
        "delete_image_location",
        "get_image_location",
        "set_image_location",
        "add_member",
        "delete_member",
        "get_member",
        "get_members",
        "modify_member",
        "deactivate",
        "reactivate",
        "copy_image",
        "tasks_api_access",
        "get_task",
        "get_tasks",
        "add_task",
        "manage_image_cache",
        "stores_info_detail",
        "get_metadef_namespace",
        "get_metadef_namespaces",
        "modify_metadef_namespace",
        "add_metadef_namespace",
        "remove_metadef_namespace",
        "get_metadef_objects",
        "get_metadef_object",
        "modify_metadef_object",
        "add_metadef_object",
        "remove_metadef_object",
        "list_metadef_resource_types",
        "get_metadef_resource_type",
        "add_metadef_resource_type",
        "remove_metadef_resource_type",
        "get_metadef_properties",
        "get_metadef_property",
        "modify_metadef_property",
        "add_metadef_property",
        "remove_metadef_property",
        "get_metadef_tags",
        "get_metadef_tag",
        "modify_metadef_tag",
        "add_metadef_tag",
        "remove_metadef_tag",
        "add_metadef_tags",
        "delete_metadef_tags",
    ];

    for rule in all_rules {
        assert!(
            enforcer.is_allowed(rule, &admin, &target),
            "admin should be allowed for rule '{rule}'"
        );
    }
}

#[test]
fn member_and_reader_boundaries_are_enforced() {
    let enforcer = PolicyEnforcer::new();
    let owner_member = member_ctx("p-1");
    let other_member = member_ctx("p-2");
    let reader = reader_ctx("p-1");

    let owned_private = PolicyTarget {
        owner: Some("p-1".to_string()),
        visibility: Some("private".to_string()),
        member: Some("p-2".to_string()),
        is_public: false,
    };
    let public_other = PolicyTarget {
        owner: Some("p-9".to_string()),
        visibility: Some("public".to_string()),
        member: None,
        is_public: true,
    };

    // Owner member can mutate own image and manage members
    assert!(enforcer.is_allowed("add_image", &owner_member, &owned_private));
    assert!(enforcer.is_allowed("modify_image", &owner_member, &owned_private));
    assert!(enforcer.is_allowed("delete_image", &owner_member, &owned_private));
    assert!(enforcer.is_allowed("add_member", &owner_member, &owned_private));

    // Other member cannot delete/modify someone else's image,
    // but can modify their own membership status and read shared image
    assert!(!enforcer.is_allowed("delete_image", &other_member, &owned_private));
    assert!(enforcer.is_allowed("modify_member", &other_member, &owned_private));
    assert!(enforcer.is_allowed("get_image", &other_member, &owned_private));

    // Reader can read owned private image, public image, and metadefs
    assert!(enforcer.is_allowed("get_image", &reader, &owned_private));
    assert!(enforcer.is_allowed("download_image", &reader, &public_other));
    assert!(enforcer.is_allowed("get_metadef_namespaces", &reader, &PolicyTarget::default()));

    // Reader cannot mutate images or perform admin-only actions
    assert!(!enforcer.is_allowed("add_image", &reader, &owned_private));
    assert!(!enforcer.is_allowed("publicize_image", &owner_member, &owned_private));
    assert!(!enforcer.is_allowed("deactivate", &owner_member, &owned_private));
    assert!(!enforcer.is_allowed("manage_image_cache", &owner_member, &owned_private));
    assert!(!enforcer.is_allowed("stores_info_detail", &reader, &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("add_metadef_namespace", &owner_member, &PolicyTarget::default()));
}
