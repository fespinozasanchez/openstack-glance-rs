use std::collections::BTreeMap;

use axum::http::StatusCode;
use glance_api::handlers::images::{enforce_quota, resolve_glance_download_url};
use glance_api::image_conversion::{DEFAULT_ALLOWED_VMDK_TYPES, parse_and_validate_qemu_info};
use glance_api::{PropertyOperation, PropertyProtectionFormat, PropertyProtections};
use glance_policy::{PolicyContext, PolicyEnforcer};

fn ctx_with_roles(roles: &[&str]) -> PolicyContext {
    PolicyContext {
        user_id: "u1".to_string(),
        project_id: "p1".to_string(),
        roles: roles.iter().map(|s| (*s).to_string()).collect(),
        is_admin: roles.contains(&"admin"),
        system_scope: None,
    }
}

#[test]
fn property_protections_roles_mode_and_os_glance_injection() {
    let ini = r#"
# User tries to block os_glance.* — MUST be ignored and replaced at top!
[os_glance.*]
create = !
read = !
update = !
delete = !

[^x_owner_.*]
create = admin, member
read = @
update = admin
delete = !

[^secret_.*]
create = admin
read = admin
update =
delete = !

[.*]
create = member
read = member
update = member
delete = member
"#;
    let pp = PropertyProtections::from_ini(ini, PropertyProtectionFormat::Roles)
        .expect("valid property protections");
    let policy = PolicyEnforcer::new();

    let admin = ctx_with_roles(&["admin"]);
    let member = ctx_with_roles(&["member"]);
    let reader = ctx_with_roles(&["reader"]);

    // Auto-injected [os_glance.*] overrides both user [os_glance.*] and [.*]
    for op in [
        PropertyOperation::Create,
        PropertyOperation::Read,
        PropertyOperation::Update,
        PropertyOperation::Delete,
    ] {
        assert!(pp.check_property("os_glance.import_stage", op, &reader, &policy));
    }

    // ^x_owner_.* rules
    assert!(pp.check_property("x_owner_team", PropertyOperation::Create, &member, &policy));
    assert!(!pp.check_property("x_owner_team", PropertyOperation::Create, &reader, &policy));
    assert!(pp.check_property("x_owner_team", PropertyOperation::Read, &reader, &policy));
    assert!(!pp.check_property("x_owner_team", PropertyOperation::Update, &member, &policy));
    assert!(pp.check_property("x_owner_team", PropertyOperation::Update, &admin, &policy));
    assert!(!pp.check_property("x_owner_team", PropertyOperation::Delete, &admin, &policy));

    // Empty permission denies everyone (even admin)
    assert!(!pp.check_property("secret_key", PropertyOperation::Update, &admin, &policy));
    assert!(!pp.check_property("secret_key", PropertyOperation::Read, &member, &policy));
    assert!(pp.check_property("secret_key", PropertyOperation::Read, &admin, &policy));

    // Filter readable properties hides forbidden keys
    let mut props = BTreeMap::new();
    props.insert("x_owner_team".to_string(), "infra".to_string());
    props.insert("secret_key".to_string(), "top-secret".to_string());
    props.insert("os_glance.foo".to_string(), "bar".to_string());
    let filtered = pp.filter_readable_properties(&props, &member, &policy);
    assert!(filtered.contains_key("x_owner_team"));
    assert!(filtered.contains_key("os_glance.foo"));
    assert!(!filtered.contains_key("secret_key"));
    assert!(
        pp.enforce_property("secret_key", PropertyOperation::Read, &member, &policy)
            .is_err()
    );
}

#[test]
fn property_protections_unmatched_fails_closed_and_policies_mode() {
    let policy = PolicyEnforcer::from_yaml(
        r#"
prop_admin_only: "role:admin"
prop_anyone: "role:member or role:admin"
"#,
    )
    .expect("load policy");

    let ini = r#"
[^hw_.*]
create = prop_admin_only
read = prop_anyone
update = prop_admin_only
delete = !
"#;
    let pp = PropertyProtections::from_ini(ini, PropertyProtectionFormat::Policies)
        .expect("valid policies pp");
    let admin = ctx_with_roles(&["admin"]);
    let member = ctx_with_roles(&["member"]);

    assert!(pp.check_property("hw_cpu_arch", PropertyOperation::Create, &admin, &policy));
    assert!(!pp.check_property("hw_cpu_arch", PropertyOperation::Create, &member, &policy));
    assert!(pp.check_property("hw_cpu_arch", PropertyOperation::Read, &member, &policy));
    assert!(!pp.check_property("hw_cpu_arch", PropertyOperation::Delete, &admin, &policy));

    // Unmatched property MUST fail closed even for admin!
    assert!(!pp.check_property("custom_unmatched", PropertyOperation::Read, &admin, &policy));
    assert!(!pp.check_property("custom_unmatched", PropertyOperation::Create, &admin, &policy));

    // Disabled allow_all permits everything
    let open = PropertyProtections::allow_all();
    assert!(!open.is_enabled());
    assert!(open.check_property("anything", PropertyOperation::Delete, &member, &policy));
}

#[test]
fn property_protections_validation_errors() {
    assert!(PropertyProtectionFormat::parse("roles").is_ok());
    assert!(PropertyProtectionFormat::parse("POLICIES").is_ok());
    assert!(PropertyProtectionFormat::parse("json").is_err());

    // '@' and '!' are mutually exclusive in roles format
    let both = "[.*]\ncreate = @, !\nread = @\nupdate = @\ndelete = @\n";
    assert!(PropertyProtections::from_ini(both, PropertyProtectionFormat::Roles).is_err());

    // Multiple policies forbidden in policies format
    let multi = "[.*]\ncreate = p1, p2\nread = p1\nupdate = p1\ndelete = p1\n";
    assert!(PropertyProtections::from_ini(multi, PropertyProtectionFormat::Policies).is_err());

    // Missing required operation
    let missing_op = "[.*]\ncreate = @\nread = @\nupdate = @\n";
    assert!(PropertyProtections::from_ini(missing_op, PropertyProtectionFormat::Roles).is_err());

    // Malformed regex
    let bad_re = "[[invalid]\ncreate = @\nread = @\nupdate = @\ndelete = @\n";
    assert!(PropertyProtections::from_ini(bad_re, PropertyProtectionFormat::Roles).is_err());

    // Option outside section
    let orphan = "create = @\n";
    assert!(PropertyProtections::from_ini(orphan, PropertyProtectionFormat::Roles).is_err());
}

#[test]
fn quotas_enforce_boundaries_and_unlimited_negative() {
    assert!(enforce_quota(0, 10, "image_tag_quota").is_ok());
    assert!(enforce_quota(10, 10, "image_tag_quota").is_ok());
    let err = enforce_quota(11, 10, "image_tag_quota").expect_err("over quota must fail");
    assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);
    // Negative quota means unlimited
    assert!(enforce_quota(999_999, -1, "image_property_quota").is_ok());
    // Zero quota denies any positive count
    assert!(enforce_quota(0, 0, "image_location_quota").is_ok());
    assert!(enforce_quota(1, 0, "image_location_quota").is_err());
}

#[test]
fn qemu_img_info_validation_enforces_security_guards() {
    let valid_qcow2 = r#"{
        "format": "qcow2",
        "virtual-size": 1073741824,
        "format-specific": { "type": "qcow2", "data": {} }
    }"#;
    let info = parse_and_validate_qemu_info(
        valid_qcow2,
        "qcow2",
        2 * 1073741824,
        DEFAULT_ALLOWED_VMDK_TYPES,
    )
    .expect("valid qcow2");
    assert_eq!(info.format, "qcow2");
    assert_eq!(info.virtual_size, 1073741824);

    // Format mismatch rejected
    assert!(
        parse_and_validate_qemu_info(valid_qcow2, "raw", 0, DEFAULT_ALLOWED_VMDK_TYPES).is_err()
    );

    // Backing file rejected
    let backing = r#"{
        "format": "qcow2",
        "virtual-size": 1024,
        "backing-filename": "/etc/passwd"
    }"#;
    assert!(parse_and_validate_qemu_info(backing, "qcow2", 0, DEFAULT_ALLOWED_VMDK_TYPES).is_err());

    // data-file rejected
    let data_file = r#"{
        "format": "qcow2",
        "virtual-size": 1024,
        "format-specific": { "type": "qcow2", "data": { "data-file": "/etc/shadow" } }
    }"#;
    assert!(
        parse_and_validate_qemu_info(data_file, "qcow2", 0, DEFAULT_ALLOWED_VMDK_TYPES).is_err()
    );

    // virtual-size cap returns 413
    let err = parse_and_validate_qemu_info(valid_qcow2, "qcow2", 1024, DEFAULT_ALLOWED_VMDK_TYPES)
        .expect_err("virtual-size cap");
    assert_eq!(err.status, StatusCode::PAYLOAD_TOO_LARGE);

    // VMDK create-type checks
    let vmdk_ok = r#"{
        "format": "vmdk",
        "virtual-size": 1024,
        "format-specific": { "type": "vmdk", "data": { "create-type": "streamOptimized" } }
    }"#;
    assert!(parse_and_validate_qemu_info(vmdk_ok, "vmdk", 0, DEFAULT_ALLOWED_VMDK_TYPES).is_ok());

    let vmdk_bad = r#"{
        "format": "vmdk",
        "virtual-size": 1024,
        "format-specific": { "type": "vmdk", "data": { "create-type": "twoGbMaxExtentFlat" } }
    }"#;
    assert!(parse_and_validate_qemu_info(vmdk_bad, "vmdk", 0, DEFAULT_ALLOWED_VMDK_TYPES).is_err());
}

#[test]
fn glance_download_url_enforces_region_id_and_ssrf() {
    let mut endpoints = BTreeMap::new();
    endpoints.insert(
        "RegionTwo".to_string(),
        "https://glance2.example.invalid:9292/".to_string(),
    );
    endpoints.insert(
        "Meta".to_string(),
        "http://metadata.google.internal.".to_string(),
    );
    endpoints.insert("Loop".to_string(), "http://127.0.0.1:9292".to_string());

    assert_eq!(
        resolve_glance_download_url(&endpoints, "RegionTwo", "img-123", false).unwrap(),
        "https://glance2.example.invalid:9292/v2/images/img-123/file"
    );
    assert!(resolve_glance_download_url(&endpoints, "", "img-123", false).is_err());
    assert!(resolve_glance_download_url(&endpoints, "Unknown", "img-123", false).is_err());
    assert!(resolve_glance_download_url(&endpoints, "RegionTwo", "../etc/passwd", false).is_err());
    // Trailing-dot metadata host MUST fail even when allow_private = true
    assert!(resolve_glance_download_url(&endpoints, "Meta", "img-123", true).is_err());
    // Loopback denied when allow_private = false, permitted when true
    assert!(resolve_glance_download_url(&endpoints, "Loop", "img-123", false).is_err());
    assert!(resolve_glance_download_url(&endpoints, "Loop", "img-123", true).is_ok());
}

#[tokio::test]
async fn qemu_img_converter_handles_iso_passthrough_same_format_convert_and_errors() {
    use glance_api::{ImageConverter, QemuImgConverter};
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir =
        std::env::temp_dir().join(format!("glance_qemu_mock_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).unwrap();

    let src = tmp_dir.join("disk.qcow2");
    std::fs::write(&src, b"fake-qcow2").unwrap();

    let mock_bin = tmp_dir.join("fake-qemu-img");
    std::fs::write(
        &mock_bin,
        r#"#!/bin/sh
set -e
if [ "$1" = "info" ]; then
  fmt="$3"
  if [ "$fmt" = "bad" ]; then
    echo "boom info" >&2
    exit 1
  fi
  echo "{\"format\":\"$fmt\",\"virtual-size\":4096}"
  exit 0
fi
if [ "$1" = "convert" ]; then
  src="$6"
  dst="$7"
  cp "$src" "$dst"
  exit 0
fi
exit 2
"#,
    )
    .unwrap();
    let mut perms = std::fs::metadata(&mock_bin).unwrap().permissions();
    perms.set_mode(0o755);
    std::fs::set_permissions(&mock_bin, perms).unwrap();

    let conv = QemuImgConverter::new(mock_bin.to_string_lossy().into_owned());

    // Unsupported target format
    assert!(conv.convert(&src, "qcow2", "iso", 1024 * 1024).await.is_err());

    // ISO passthrough skips invoking qemu-img
    let iso = conv.convert(&src, "iso", "raw", 1024 * 1024).await.unwrap();
    assert_eq!(iso.disk_format, "iso");
    assert_eq!(iso.output_path, src);

    // Same format skips convert step
    let same = conv.convert(&src, "qcow2", "qcow2", 1024 * 1024).await.unwrap();
    assert_eq!(same.disk_format, "qcow2");
    assert_eq!(same.virtual_size, 4096);
    assert_eq!(same.output_path, src);

    // Different format converts and verifies output
    let converted = conv.convert(&src, "qcow2", "raw", 1024 * 1024).await.unwrap();
    assert_eq!(converted.disk_format, "raw");
    assert_eq!(converted.container_format, "bare");
    assert_ne!(converted.output_path, src);
    assert!(converted.output_path.exists());

    // Failing qemu-img info propagates error
    assert!(conv.convert(&src, "bad", "raw", 1024 * 1024).await.is_err());

    let _ = std::fs::remove_dir_all(&tmp_dir);
}
