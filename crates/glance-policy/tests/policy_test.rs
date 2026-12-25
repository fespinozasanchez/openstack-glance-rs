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

#[test]
fn rbac_role_and_scope_edge_cases_are_strictly_enforced() {
    let enforcer = PolicyEnforcer::new();

    let no_role_owner = PolicyContext {
        user_id: "u-norole".to_string(),
        project_id: "p-1".to_string(),
        roles: vec![],
        is_admin: false,
        system_scope: None,
    };
    let flag_only_admin = PolicyContext {
        user_id: "u-flag".to_string(),
        project_id: "p-x".to_string(),
        roles: vec![],
        is_admin: true,
        system_scope: None,
    };
    let role_only_admin = PolicyContext {
        user_id: "u-role-admin".to_string(),
        project_id: "p-x".to_string(),
        roles: vec!["ADMIN".to_string()],
        is_admin: false,
        system_scope: None,
    };
    let service_ctx = PolicyContext {
        user_id: "u-svc".to_string(),
        project_id: "p-svc".to_string(),
        roles: vec!["service".to_string()],
        is_admin: false,
        system_scope: None,
    };
    let empty_proj_member = PolicyContext {
        user_id: "u-empty".to_string(),
        project_id: String::new(),
        roles: vec!["member".to_string()],
        is_admin: false,
        system_scope: None,
    };

    let reader_owner = reader_ctx("p-1");
    let reader_target = reader_ctx("p-2");
    let reader_other = reader_ctx("p-3");
    let member_target = member_ctx("p-2");
    let member_other = member_ctx("p-3");

    let private_shared = PolicyTarget {
        owner: Some("p-1".to_string()),
        visibility: Some("private".to_string()),
        member: Some("p-2".to_string()),
        is_public: false,
    };
    let community_target = PolicyTarget {
        owner: Some("p-9".to_string()),
        visibility: Some("community".to_string()),
        member: None,
        is_public: false,
    };
    let public_flag_only = PolicyTarget {
        owner: Some("p-9".to_string()),
        visibility: None,
        member: None,
        is_public: true,
    };
    let private_no_member = PolicyTarget {
        owner: Some("p-1".to_string()),
        visibility: Some("private".to_string()),
        member: None,
        is_public: false,
    };

    // is_admin: flag-only, role-only, and service role all pass admin-only rules
    assert!(enforcer.is_allowed("deactivate", &flag_only_admin, &private_shared));
    assert!(enforcer.is_allowed("deactivate", &role_only_admin, &private_shared));
    assert!(enforcer.is_allowed("deactivate", &service_ctx, &private_shared));
    assert!(!enforcer.is_allowed("deactivate", &reader_owner, &private_shared));

    // get_images & metadef reads require admin or reader role
    assert!(enforcer.is_allowed("get_images", &reader_owner, &PolicyTarget::default()));
    assert!(enforcer.is_allowed("get_images", &service_ctx, &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("get_images", &no_role_owner, &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("get_metadef_namespaces", &no_role_owner, &PolicyTarget::default()));

    // get_image / download_image require reader role even for owner, public, community, or member
    assert!(!enforcer.is_allowed("get_image", &no_role_owner, &private_shared));
    assert!(!enforcer.is_allowed("get_image", &no_role_owner, &public_flag_only));
    assert!(!enforcer.is_allowed("get_image", &no_role_owner, &community_target));
    assert!(enforcer.is_allowed("get_image", &reader_other, &community_target));
    assert!(enforcer.is_allowed("get_image", &reader_other, &public_flag_only));
    assert!(!enforcer.is_allowed("get_image", &reader_other, &private_no_member));
    assert!(!enforcer.is_allowed("get_image", &reader_other, &private_shared));
    assert!(enforcer.is_allowed("get_image", &reader_target, &private_shared));

    // add_member / delete_member require member role AND owner
    assert!(!enforcer.is_allowed("add_member", &reader_owner, &private_shared));
    assert!(!enforcer.is_allowed("delete_member", &reader_owner, &private_shared));
    assert!(!enforcer.is_allowed("add_member", &member_other, &private_shared));

    // get_members requires reader role AND owner
    assert!(enforcer.is_allowed("get_members", &reader_owner, &private_shared));
    assert!(!enforcer.is_allowed("get_members", &reader_target, &private_shared));
    assert!(!enforcer.is_allowed("get_members", &reader_other, &private_shared));
    assert!(!enforcer.is_allowed("get_members", &no_role_owner, &private_shared));

    // get_member requires reader role AND (owner OR target_member)
    assert!(enforcer.is_allowed("get_member", &reader_owner, &private_shared));
    assert!(enforcer.is_allowed("get_member", &reader_target, &private_shared));
    assert!(!enforcer.is_allowed("get_member", &reader_other, &private_shared));
    assert!(!enforcer.is_allowed("get_member", &no_role_owner, &private_shared));

    // modify_member requires member role AND target_member (with non-empty project_id)
    assert!(enforcer.is_allowed("modify_member", &member_target, &private_shared));
    assert!(!enforcer.is_allowed("modify_member", &reader_target, &private_shared));
    assert!(!enforcer.is_allowed("modify_member", &member_other, &private_shared));
    assert!(!enforcer.is_allowed("modify_member", &empty_proj_member, &private_shared));
    assert!(!enforcer.is_allowed("modify_member", &empty_proj_member, &private_no_member));
}
