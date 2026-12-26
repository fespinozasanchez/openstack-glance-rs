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

    // Reader can read owned private image and metadefs; download_image requires member per glance/policies/image.py:121
    assert!(enforcer.is_allowed("get_image", &reader, &owned_private));
    assert!(!enforcer.is_allowed("download_image", &reader, &public_other));
    assert!(enforcer.is_allowed("download_image", &owner_member, &public_other));
    assert!(enforcer.is_allowed("get_metadef_namespaces", &reader, &PolicyTarget::default()));

    // Reader cannot mutate images or perform admin-only actions
    assert!(!enforcer.is_allowed("add_image", &reader, &owned_private));
    assert!(!enforcer.is_allowed("publicize_image", &owner_member, &owned_private));
    // Upstream glance/policies/image.py: deactivate allows ADMIN_OR_PROJECT_MEMBER
    assert!(enforcer.is_allowed("deactivate", &owner_member, &owned_private));
    assert!(!enforcer.is_allowed("deactivate", &reader, &owned_private));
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

    // is_admin: flag-only and role-only admin pass admin-only rules; role:service is NOT admin (service_api only)
    assert!(enforcer.is_allowed("deactivate", &flag_only_admin, &private_shared));
    assert!(enforcer.is_allowed("deactivate", &role_only_admin, &private_shared));
    assert!(!enforcer.is_allowed("deactivate", &service_ctx, &private_shared));
    assert!(enforcer.is_allowed("fetch_image_location", &service_ctx, &private_shared));
    assert!(!enforcer.is_allowed("fetch_image_location", &reader_owner, &private_shared));
    assert!(!enforcer.is_allowed("deactivate", &reader_owner, &private_shared));

    // get_images & metadef reads require admin or reader role (not bare service role)
    assert!(enforcer.is_allowed("get_images", &reader_owner, &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("get_images", &service_ctx, &PolicyTarget::default()));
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

    // get_members allows reader role AND (owner OR shared target_member) per glance/policies/image.py
    assert!(enforcer.is_allowed("get_members", &reader_owner, &private_shared));
    assert!(enforcer.is_allowed("get_members", &reader_target, &private_shared));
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

#[test]
fn policy_yaml_loader_overrides_and_errors() {
    use std::path::Path;

    let tmp = std::env::temp_dir().join(format!("glance_policy_test_{}.yaml", std::process::id()));
    std::fs::write(
        &tmp,
        r#"
custom_admin: "role:superadmin or (role:member and system_scope:all)"
deactivate: "rule:custom_admin"
get_image: "role:admin or 'public':%(visibility)s or project_id:%(owner)s"
"#,
    )
    .expect("write policy yaml");

    let enforcer = PolicyEnforcer::from_file(Some(&tmp)).expect("load policy yaml");
    let _ = std::fs::remove_file(&tmp);

    let superadmin = PolicyContext {
        user_id: "u1".to_string(),
        project_id: "p1".to_string(),
        roles: vec!["superadmin".to_string()],
        is_admin: false,
        system_scope: None,
    };
    let sys_member = PolicyContext {
        user_id: "u2".to_string(),
        project_id: "p2".to_string(),
        roles: vec!["member".to_string()],
        is_admin: false,
        system_scope: Some("all".to_string()),
    };
    let plain_admin = admin_ctx();
    let plain_member = member_ctx("p2");

    assert!(enforcer.is_allowed("deactivate", &superadmin, &PolicyTarget::default()));
    assert!(enforcer.is_allowed("deactivate", &sys_member, &PolicyTarget::default()));
    // Overridden deactivate no longer grants plain_admin
    assert!(!enforcer.is_allowed("deactivate", &plain_admin, &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("deactivate", &plain_member, &PolicyTarget::default()));

    // Overridden get_image accepts literal 'public':%(visibility)s even without reader role
    let no_role = PolicyContext {
        user_id: "u3".to_string(),
        project_id: "p3".to_string(),
        roles: vec![],
        is_admin: false,
        system_scope: None,
    };
    let pub_target = PolicyTarget {
        owner: Some("p9".to_string()),
        visibility: Some("public".to_string()),
        member: None,
        is_public: true,
    };
    assert!(enforcer.is_allowed("get_image", &no_role, &pub_target));

    // Missing file returns LoadError
    let err = PolicyEnforcer::from_file(Some(Path::new("/nonexistent/policy_xyz_123.yaml")))
        .expect_err("missing file must error");
    assert!(matches!(err, PolicyError::LoadError(_)));

    // Malformed YAML returns LoadError
    let bad = PolicyEnforcer::from_yaml("not: [valid: yaml").expect_err("bad yaml must error");
    assert!(matches!(bad, PolicyError::LoadError(_)));

    // None path loads defaults
    let def = PolicyEnforcer::from_file(None).expect("default enforcer");
    assert!(def.is_allowed("deactivate", &plain_admin, &PolicyTarget::default()));

    // Empty YAML keeps defaults
    let empty = PolicyEnforcer::from_yaml("   \n").expect("empty yaml");
    assert!(empty.is_allowed("deactivate", &plain_admin, &PolicyTarget::default()));
}

#[test]
fn kleene_negation_cycles_and_unknown_subrules_fail_closed() {
    use glance_policy::{kleene_and, kleene_not, kleene_or};

    // Kleene 3-valued truth table checks
    assert_eq!(kleene_not(Some(true)), Some(false));
    assert_eq!(kleene_not(Some(false)), Some(true));
    assert_eq!(kleene_not(None), None);

    assert_eq!(kleene_and(Some(false), None), Some(false));
    assert_eq!(kleene_and(None, Some(false)), Some(false));
    assert_eq!(kleene_and(Some(true), None), None);
    assert_eq!(kleene_and(None, Some(true)), None);
    assert_eq!(kleene_and(None, None), None);
    assert_eq!(kleene_and(Some(true), Some(true)), Some(true));

    assert_eq!(kleene_or(Some(true), None), Some(true));
    assert_eq!(kleene_or(None, Some(true)), Some(true));
    assert_eq!(kleene_or(Some(false), None), None);
    assert_eq!(kleene_or(None, Some(false)), None);
    assert_eq!(kleene_or(None, None), None);
    assert_eq!(kleene_or(Some(false), Some(false)), Some(false));

    let enforcer = PolicyEnforcer::from_yaml(
        r#"
self_neg: "not rule:self_neg"
double_neg: "not (not rule:double_neg)"
cyc_a: "not rule:cyc_b"
cyc_b: "not rule:cyc_a"
neg_unknown: "not rule:does_not_exist"
member_and_cycle: "role:member and not rule:self_neg"
admin_or_cycle: "role:admin or not rule:self_neg"
syntax_bad: "not (role:admin"
unknown_check: "not foo:bar"
"#,
    )
    .expect("load cycle rules");

    let admin = admin_ctx();
    let member = member_ctx("p1");
    let target = PolicyTarget::default();

    // Every negation cycle, double negation cycle, and negated unknown rule MUST fail closed!
    for rule in [
        "self_neg",
        "double_neg",
        "cyc_a",
        "cyc_b",
        "neg_unknown",
        "member_and_cycle",
        "syntax_bad",
        "unknown_check",
    ] {
        assert!(
            !enforcer.is_allowed(rule, &admin, &target),
            "rule '{rule}' must fail closed for admin"
        );
        assert!(
            !enforcer.is_allowed(rule, &member, &target),
            "rule '{rule}' must fail closed for member"
        );
    }

    // In Kleene logic, `true OR indeterminate = true`, while `false OR indeterminate = indeterminate (false)`
    assert!(enforcer.is_allowed("admin_or_cycle", &admin, &target));
    assert!(!enforcer.is_allowed("admin_or_cycle", &member, &target));
}

#[test]
fn ast_precedence_literals_and_edge_cases() {
    let enforcer = PolicyEnforcer::from_yaml(
        r#"
prec_test: "role:a or role:b and role:c"
neg_prec: "not role:a and role:b"
paren_test: "(role:a or role:b) and role:c"
allow_at: "@"
deny_bang: "!"
not_at: "not @"
not_bang: "not !"
user_match: "user_id:u-42"
admin_flag_false: "is_admin:false"
public_check: "is_public:true"
quoted_colon: "'a:b':%(owner)s"
"#,
    )
    .expect("load precedence rules");

    let mk = |roles: &[&str], is_admin: bool| PolicyContext {
        user_id: "u-42".to_string(),
        project_id: "p1".to_string(),
        roles: roles.iter().map(|s| (*s).to_string()).collect(),
        is_admin,
        system_scope: None,
    };

    // `and` binds tighter than `or`: role:a alone passes prec_test, role:b alone fails
    assert!(enforcer.is_allowed("prec_test", &mk(&["a"], false), &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("prec_test", &mk(&["b"], false), &PolicyTarget::default()));
    assert!(enforcer.is_allowed("prec_test", &mk(&["b", "c"], false), &PolicyTarget::default()));

    // Parentheses override precedence
    assert!(!enforcer.is_allowed("paren_test", &mk(&["a"], false), &PolicyTarget::default()));
    assert!(enforcer.is_allowed("paren_test", &mk(&["a", "c"], false), &PolicyTarget::default()));

    // `not` binds tighter than `and`
    assert!(enforcer.is_allowed("neg_prec", &mk(&["b"], false), &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("neg_prec", &mk(&["a", "b"], false), &PolicyTarget::default()));

    assert!(enforcer.is_allowed("allow_at", &mk(&[], false), &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("deny_bang", &mk(&[], true), &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("not_at", &mk(&[], true), &PolicyTarget::default()));
    assert!(enforcer.is_allowed("not_bang", &mk(&[], false), &PolicyTarget::default()));

    assert!(enforcer.is_allowed("user_match", &mk(&[], false), &PolicyTarget::default()));
    assert!(enforcer.is_allowed("admin_flag_false", &mk(&[], false), &PolicyTarget::default()));
    assert!(!enforcer.is_allowed("admin_flag_false", &mk(&[], true), &PolicyTarget::default()));

    let t = PolicyTarget {
        owner: Some("a:b".to_string()),
        visibility: Some("private".to_string()),
        member: None,
        is_public: true,
    };
    assert!(enforcer.is_allowed("public_check", &mk(&[], false), &t));
    assert!(enforcer.is_allowed("quoted_colon", &mk(&[], false), &t));
    assert!(!enforcer.is_allowed("quoted_colon", &mk(&[], false), &PolicyTarget::default()));

    // Unterminated quote/placeholder and trailing tokens fail to parse
    assert!(glance_policy::parse_expression("'unterminated").is_err());
    assert!(glance_policy::parse_expression("%(owner").is_err());
    assert!(glance_policy::parse_expression("role:a role:b").is_err());
    assert!(glance_policy::parse_expression(")").is_err());
    assert!(glance_policy::parse_expression("bare_token").is_err());

    // Direct AST checks for tokenizer, empty/@/!, is_none/None, double quotes, and all lookup fields
    assert_eq!(
        glance_policy::tokenize("'hello world':%(owner)s").unwrap(),
        vec!["'hello world':%(owner)s"]
    );
    assert_eq!(
        glance_policy::parse_expression("").unwrap(),
        glance_policy::PolicyAst::AllowAll
    );
    assert_eq!(
        glance_policy::parse_expression("@").unwrap(),
        glance_policy::PolicyAst::AllowAll
    );
    assert_eq!(
        glance_policy::parse_expression("!").unwrap(),
        glance_policy::PolicyAst::DenyAll
    );

    let full = PolicyEnforcer::from_yaml(
        r#"
is_none_owner: "is_none:%(owner)s"
is_none_bare: "is_none:literal"
none_owner: "None:%(owner)s"
none_bare: "None:literal"
dbl_quote_match: '"hello world":%(owner)s'
lhs_user_id: "%(user_id)s:'u-42'"
lhs_project_id: "%(project_id)s:'p1'"
lhs_empty_project: "%(project_id)s:'p1'"
lhs_sys_scope: "%(system_scope)s:'all'"
lhs_is_admin: "%(is_admin)s:'True'"
"#,
    )
    .expect("load full field rules");

    let sys_admin = PolicyContext {
        user_id: "u-42".to_string(),
        project_id: "p1".to_string(),
        roles: vec![],
        is_admin: true,
        system_scope: Some("all".to_string()),
    };
    let no_proj = PolicyContext {
        user_id: "u-other".to_string(),
        project_id: String::new(),
        roles: vec![],
        is_admin: false,
        system_scope: None,
    };
    let t_none = PolicyTarget::default();
    let t_hello = PolicyTarget {
        owner: Some("hello world".to_string()),
        ..Default::default()
    };

    assert!(full.is_allowed("is_none_owner", &sys_admin, &t_none));
    assert!(!full.is_allowed("is_none_owner", &sys_admin, &t_hello));
    assert!(!full.is_allowed("is_none_bare", &sys_admin, &t_none));
    assert!(full.is_allowed("none_owner", &sys_admin, &t_none));
    assert!(!full.is_allowed("none_owner", &sys_admin, &t_hello));
    assert!(!full.is_allowed("none_bare", &sys_admin, &t_none));
    assert!(full.is_allowed("dbl_quote_match", &sys_admin, &t_hello));
    assert!(!full.is_allowed("dbl_quote_match", &sys_admin, &t_none));
    assert!(full.is_allowed("lhs_user_id", &sys_admin, &t_none));
    assert!(!full.is_allowed("lhs_user_id", &no_proj, &t_none));
    assert!(full.is_allowed("lhs_project_id", &sys_admin, &t_none));
    assert!(!full.is_allowed("lhs_empty_project", &no_proj, &t_none));
    assert!(full.is_allowed("lhs_sys_scope", &sys_admin, &t_none));
    assert!(!full.is_allowed("lhs_sys_scope", &no_proj, &t_none));
    assert!(full.is_allowed("lhs_is_admin", &sys_admin, &t_none));
    assert!(!full.is_allowed("lhs_is_admin", &no_proj, &t_none));
    // Single quote mismatch must not be treated as quoted literal
    assert!(!full.is_allowed("quoted_colon", &sys_admin, &t_none));
    assert_eq!(
        glance_policy::parse_expression("user_id:u-42 and not 'bad':%(x)s").is_ok(),
        true
    );
    assert!(glance_policy::eval_expression_kleene("'x':'x'", &Default::default(), &sys_admin, &t_none) == Some(true));
    assert!(glance_policy::eval_expression_kleene("'x':'y'", &Default::default(), &sys_admin, &t_none) == Some(false));
    assert!(glance_policy::eval_expression_kleene("\"x\":'x'", &Default::default(), &sys_admin, &t_none) == Some(true));
    assert!(glance_policy::eval_expression_kleene("not is_none:bare", &Default::default(), &sys_admin, &t_none).is_none());
    assert!(glance_policy::eval_expression_kleene("not None:bare", &Default::default(), &sys_admin, &t_none) == Some(true));
    assert!(glance_policy::parse_expression("role:a and").is_err());
    assert!(glance_policy::parse_expression("not").is_err());
    assert!(glance_policy::parse_expression("'%x':%(owner)s").is_ok());

    // split_check edge cases: colon inside placeholder on LHS, literal with colon, mismatched quotes
    assert!(glance_policy::parse_expression("%(a:b)s:'x'").is_ok());
    assert!(glance_policy::parse_expression("'a:b':'a:b'").is_ok());
    assert!(glance_policy::parse_expression("foo%bar:baz").is_ok());
    assert!(glance_policy::eval_expression_kleene("'x\":'x'", &Default::default(), &sys_admin, &t_none).is_none());
    assert!(glance_policy::eval_expression_kleene("\"x':'x'", &Default::default(), &sys_admin, &t_none).is_none());
    assert!(glance_policy::eval_expression_kleene("'a:b':'a:b'", &Default::default(), &sys_admin, &t_none) == Some(true));
    assert!(glance_policy::eval_expression_kleene("%(a:b)s:'x'", &Default::default(), &sys_admin, &t_none) == Some(false));

    // Exact MAX_RULE_DEPTH (32) boundary vs 33-deep non-cyclic chain (fails closed)
    let mut chain_ok = std::collections::HashMap::new();
    chain_ok.insert("r0".to_string(), "@".to_string());
    for i in 1..=32 {
        chain_ok.insert(format!("r{i}"), format!("rule:r{}", i - 1));
    }
    let mut visiting = std::collections::HashSet::new();
    assert_eq!(
        glance_policy::eval_rule_kleene("r32", &chain_ok, &sys_admin, &t_none, &mut visiting, 0),
        Some(true)
    );
    chain_ok.insert("r33".to_string(), "rule:r32".to_string());
    visiting.clear();
    assert_eq!(
        glance_policy::eval_rule_kleene("r33", &chain_ok, &sys_admin, &t_none, &mut visiting, 0),
        None
    );
}
