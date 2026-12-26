use std::collections::HashMap;
use std::fs;

use glance_config::{BackendOptions, ConfigError, GlanceConfig};

#[test]
fn defaults_match_expected_values() {
    let cfg = GlanceConfig::default();
    assert_eq!(cfg.bind_addr, "0.0.0.0:9292");
    assert_eq!(cfg.public_endpoint, None);
    assert_eq!(cfg.database_max_connections, 16);
    assert_eq!(cfg.token_cache_ttl_secs, 300);
    assert!(cfg.cors_allowed_origins.is_empty());
    assert!(cfg.enabled_backends.is_empty());
    assert_eq!(cfg.default_backend, "file");
    assert_eq!(cfg.filesystem_store_datadir, "/var/lib/glance/images");
    assert_eq!(cfg.staging_dir, "/var/lib/glance/staging");
    assert_eq!(cfg.tasks_work_dir, "/var/lib/glance/tasks_work_dir");
    assert_eq!(cfg.rbd_store_pool, "images");
    assert_eq!(cfg.rbd_store_user, None);
    assert_eq!(cfg.rbd_store_ceph_conf, "/etc/ceph/ceph.conf");
    assert!(!cfg.show_image_direct_url);
    assert!(!cfg.show_multiple_locations);
    assert!(cfg.enable_image_import);
    assert_eq!(
        cfg.enabled_import_methods,
        vec!["glance-direct", "web-download", "copy-image"]
    );
    assert_eq!(cfg.hashing_algorithm, "sha512");
    assert_eq!(cfg.image_size_cap, 1_099_511_627_776);
    assert_eq!(cfg.image_cache_max_size, 10_737_418_240);
    assert_eq!(cfg.worker_id, "glance-rs");
    assert!(cfg.validate().is_ok());
}

#[test]
fn parses_case_insensitive_multivalue_ini_and_normalizes_db_url() {
    let ini = r#"
        # Sample glance-api.conf
        [DEFAULT]
        BIND_HOST = ::1
        bind_port = 9393
        public_endpoint = https://images.example.invalid
        enabled_backends = http:http, cinder:cinder, rbd:rbd
        show_image_direct_url = true
        show_multiple_locations = yes
        enable_image_import = false
        enabled_import_methods = glance-direct
        enabled_import_methods = web-download, copy-image
        hashing_algorithm = SHA256
        image_size_cap = 2048
        image_cache_max_size = 4096
        worker_id = worker-01

        [Database]
        connection = mysql+pymysql://db.example.invalid:3306/glance?charset=utf8mb4&ssl_ca=%2Fetc%2Fssl%2Fca.pem&read_timeout=10&custom=1
        max_pool_size = 32

        [KEYSTONE_AUTHTOKEN]
        www_authenticate_uri = https://identity.example.invalid:5000
        cafile = /etc/ssl/keystone-ca.pem
        token_cache_time = 120

        [CORS]
        allowed_origin = https://dashboard.example.invalid
        allowed_origin = https://console.example.invalid, https://api.example.invalid

        [glance_store]
        default_backend = rbd
        filesystem_store_datadir = /srv/glance/images
        rbd_store_pool = custom_images
        rbd_store_user = glance
        rbd_store_ceph_conf = /etc/ceph/custom.conf

        [os_glance_staging_store]
        filesystem_store_datadir = /srv/glance/staging

        [os_glance_tasks_store]
        filesystem_store_datadir = /srv/glance/tasks

        [ssl]
        cert_file = /etc/ssl/glance.crt
        key_file = /etc/ssl/glance.key
    "#;

    let cfg = GlanceConfig::from_str_ini(ini).expect("valid ini");
    assert_eq!(cfg.bind_addr, "[::1]:9393");
    assert_eq!(
        cfg.public_endpoint.as_deref(),
        Some("https://images.example.invalid")
    );
    assert_eq!(
        cfg.database_url,
        "mysql://db.example.invalid:3306/glance?custom=1"
    );
    assert_eq!(cfg.database_ssl_ca.as_deref(), Some("/etc/ssl/ca.pem"));
    assert_eq!(cfg.database_max_connections, 32);
    assert_eq!(
        cfg.keystone_auth_url.as_deref(),
        Some("https://identity.example.invalid:5000")
    );
    assert_eq!(
        cfg.keystone_ssl_ca.as_deref(),
        Some("/etc/ssl/keystone-ca.pem")
    );
    assert_eq!(cfg.token_cache_ttl_secs, 120);
    assert_eq!(cfg.tls_cert_file.as_deref(), Some("/etc/ssl/glance.crt"));
    assert_eq!(cfg.tls_key_file.as_deref(), Some("/etc/ssl/glance.key"));
    assert_eq!(
        cfg.cors_allowed_origins,
        vec![
            "https://dashboard.example.invalid",
            "https://console.example.invalid",
            "https://api.example.invalid",
        ]
    );
    assert_eq!(
        cfg.enabled_backends,
        vec![
            ("http".to_string(), "http".to_string()),
            ("cinder".to_string(), "cinder".to_string()),
            ("rbd".to_string(), "rbd".to_string()),
        ]
    );
    assert_eq!(cfg.default_backend, "rbd");
    assert_eq!(cfg.filesystem_store_datadir, "/srv/glance/images");
    assert_eq!(cfg.staging_dir, "/srv/glance/staging");
    assert_eq!(cfg.tasks_work_dir, "/srv/glance/tasks");
    assert_eq!(cfg.rbd_store_pool, "custom_images");
    assert_eq!(cfg.rbd_store_user.as_deref(), Some("glance"));
    assert_eq!(cfg.rbd_store_ceph_conf, "/etc/ceph/custom.conf");
    assert!(cfg.show_image_direct_url);
    assert!(cfg.show_multiple_locations);
    assert!(!cfg.enable_image_import);
    assert_eq!(
        cfg.enabled_import_methods,
        vec!["glance-direct", "web-download", "copy-image"]
    );
    assert_eq!(cfg.hashing_algorithm, "sha256");
    assert_eq!(cfg.image_size_cap, 2048);
    assert_eq!(cfg.image_cache_max_size, 4096);
    assert_eq!(cfg.worker_id, "worker-01");
    assert!(cfg.validate().is_ok());
}

#[test]
fn applies_env_overrides_via_lookup() {
    let mut env = HashMap::new();
    env.insert("GLANCE_BIND_ADDR", "127.0.0.1:9999");
    env.insert(
        "GLANCE_DATABASE_URL",
        "mysql+pymysql://db.test:3306/glance?charset=utf8&ssl_ca=/tmp/ca.pem",
    );
    env.insert("GLANCE_DATABASE_MAX_CONNECTIONS", "64");
    env.insert("GLANCE_CORS_ALLOWED_ORIGINS", "https://a.test, https://b.test");
    env.insert("GLANCE_ENABLED_BACKENDS", "fast-rbd.1:rbd, archive:file, web:http, obj:s3");
    env.insert("GLANCE_BACKEND_FAST_RBD_1_RBD_STORE_POOL", "nvme_images");
    env.insert("GLANCE_BACKEND_FAST_RBD_1_RBD_STORE_USER", "glance");
    env.insert("GLANCE_BACKEND_ARCHIVE_FILESYSTEM_STORE_DATADIR", "/srv/archive");
    env.insert("GLANCE_BACKEND_WEB_HTTP_ALLOW_PRIVATE_IPS", "true");
    env.insert("GLANCE_BACKEND_OBJ_S3_STORE_BUCKET", "my-images");
    env.insert("GLANCE_DEFAULT_BACKEND", "fast-rbd.1");
    env.insert("GLANCE_SHOW_IMAGE_DIRECT_URL", "true");
    env.insert("GLANCE_WORKER_ID", "env-worker");

    let mut cfg = GlanceConfig::default();
    cfg.apply_env_with(|k| env.get(k).map(|v| (*v).to_string()))
        .expect("env overrides should parse");

    assert_eq!(cfg.bind_addr, "127.0.0.1:9999");
    assert_eq!(cfg.database_url, "mysql://db.test:3306/glance");
    assert_eq!(cfg.database_ssl_ca.as_deref(), Some("/tmp/ca.pem"));
    assert_eq!(cfg.database_max_connections, 64);
    assert_eq!(
        cfg.cors_allowed_origins,
        vec!["https://a.test", "https://b.test"]
    );
    assert_eq!(
        cfg.enabled_backends,
        vec![
            ("fast-rbd.1".to_string(), "rbd".to_string()),
            ("archive".to_string(), "file".to_string()),
            ("web".to_string(), "http".to_string()),
            ("obj".to_string(), "s3".to_string()),
        ]
    );
    assert_eq!(
        cfg.backend_configs["fast-rbd.1"]
            .get("rbd_store_pool")
            .map(String::as_str),
        Some("nvme_images")
    );
    assert_eq!(
        cfg.backend_configs["fast-rbd.1"]
            .get("rbd_store_user")
            .map(String::as_str),
        Some("glance")
    );
    assert_eq!(
        cfg.backend_configs["archive"]
            .get("filesystem_store_datadir")
            .map(String::as_str),
        Some("/srv/archive")
    );
    assert_eq!(
        cfg.backend_configs["web"]
            .get("http_allow_private_ips")
            .map(String::as_str),
        Some("true")
    );
    assert_eq!(
        cfg.backend_configs["obj"]
            .get("s3_store_bucket")
            .map(String::as_str),
        Some("my-images")
    );
    assert_eq!(cfg.default_backend, "fast-rbd.1");
    assert!(cfg.show_image_direct_url);
    assert_eq!(cfg.worker_id, "env-worker");
}

#[test]
fn loads_from_file_and_validates_errors() {
    let tmp_path = std::env::temp_dir().join("glance_config_test_sample.conf");
    fs::write(
        &tmp_path,
        "[keystone_authtoken]\nauth_url = https://keystone.test\n",
    )
    .expect("write temp config");
    let cfg = GlanceConfig::from_file(&tmp_path).expect("load from file");
    let _ = fs::remove_file(&tmp_path);
    assert_eq!(
        cfg.keystone_auth_url.as_deref(),
        Some("https://keystone.test")
    );

    let mut bad_tls = GlanceConfig::default();
    bad_tls.tls_cert_file = Some("/tmp/cert.pem".to_string());
    assert!(matches!(bad_tls.validate(), Err(ConfigError::Validation(_))));

    let mut bad_algo = GlanceConfig::default();
    bad_algo.hashing_algorithm = "rot13".to_string();
    assert!(matches!(
        bad_algo.validate(),
        Err(ConfigError::Validation(_))
    ));

    let mut zero_pool = GlanceConfig::default();
    zero_pool.database_max_connections = 0;
    assert!(matches!(
        zero_pool.validate(),
        Err(ConfigError::Validation(_))
    ));
}

#[test]
fn parses_per_backend_sections_for_enabled_backends() {
    let ini = r#"
        [DEFAULT]
        enabled_backends = fast_rbd:rbd, blk:cinder, obj_swift:swift, obj_s3:s3, local:file

        [fast_rbd]
        RBD_STORE_POOL = nvme_images
        rbd_store_user = glance

        [blk]
        cinder_endpoint = https://volume.example.invalid/v3/project-1
        CINDER_VOLUME_TYPE = ssd
        cinder_use_multipath = true

        [obj_swift]
        swift_store_container = glance_images
        swift_store_endpoint = https://object.example.invalid/v1/AUTH_proj

        [obj_s3]
        s3_store_host = https://s3.example.invalid
        s3_store_bucket = glance-bucket
        s3_store_region = eu-west-1

        [unrelated_section]
        should_not_appear = yes
    "#;

    let cfg = GlanceConfig::from_str_ini(ini).expect("valid ini");
    assert_eq!(cfg.backend_configs.len(), 4);
    assert!(!cfg.backend_configs.contains_key("unrelated_section"));

    let rbd_opts = BackendOptions::new(cfg.backend_configs["fast_rbd"].clone());
    assert_eq!(rbd_opts.get("rbd_store_pool"), Some("nvme_images"));
    assert_eq!(rbd_opts.get("RBD_STORE_USER"), Some("glance"));

    let cinder_opts = BackendOptions::new(cfg.backend_configs["blk"].clone());
    assert_eq!(
        cinder_opts.get("cinder_endpoint"),
        Some("https://volume.example.invalid/v3/project-1")
    );
    assert_eq!(cinder_opts.get("cinder_volume_type"), Some("ssd"));
    assert_eq!(cinder_opts.get("cinder_use_multipath"), Some("true"));

    let swift_opts = BackendOptions::new(cfg.backend_configs["obj_swift"].clone());
    assert_eq!(swift_opts.get("swift_store_container"), Some("glance_images"));

    let s3_opts = BackendOptions::new(cfg.backend_configs["obj_s3"].clone());
    assert_eq!(s3_opts.get("s3_store_bucket"), Some("glance-bucket"));
    assert_eq!(s3_opts.get("s3_store_region"), Some("eu-west-1"));
}

#[test]
fn parses_host_port_quotes_backends_and_percent_decode_edge_cases() {
    // Only bind_host (default port 9292), bracketed IPv6, and quote stripping cases
    let cfg_host_only = GlanceConfig::from_str_ini(
        r#"
        [DEFAULT]
        bind_host = 127.0.0.1
        worker_id = "double-quoted"
        hashing_algorithm = 'sha256'
        "#,
    )
    .expect("host-only ini");
    assert_eq!(cfg_host_only.bind_addr, "127.0.0.1:9292");
    assert_eq!(cfg_host_only.worker_id, "double-quoted");
    assert_eq!(cfg_host_only.hashing_algorithm, "sha256");

    let cfg_port_only = GlanceConfig::from_str_ini(
        r#"
        [DEFAULT]
        bind_port = 9595
        worker_id = "mismatched'
        "#,
    )
    .expect("port-only ini");
    assert_eq!(cfg_port_only.bind_addr, "0.0.0.0:9595");
    assert_eq!(cfg_port_only.worker_id, "\"mismatched'");

    let cfg_bracketed = GlanceConfig::from_str_ini(
        r#"
        [DEFAULT]
        bind_host = [::1]
        bind_port = 9494
        worker_id = "
        "#,
    )
    .expect("bracketed ipv6 ini");
    assert_eq!(cfg_bracketed.bind_addr, "[::1]:9494");
    assert_eq!(cfg_bracketed.worker_id, "\"");

    // Empty backend name or kind must fail
    assert!(matches!(
        GlanceConfig::from_str_ini("[DEFAULT]\nenabled_backends = :rbd\n"),
        Err(ConfigError::Parse(_))
    ));
    assert!(matches!(
        GlanceConfig::from_str_ini("[DEFAULT]\nenabled_backends = fast:\n"),
        Err(ConfigError::Parse(_))
    ));

    // Percent decoding: lowercase hex, digits in low nibble, trailing truncated escape
    let cfg_pct = GlanceConfig::from_str_ini(
        "[database]\nconnection = mysql+pymysql://db.example.invalid/glance?ssl_ca=%2fetc%2fssl%2fca%30.pem%2\n",
    )
    .expect("percent decode ini");
    assert_eq!(cfg_pct.database_ssl_ca.as_deref(), Some("/etc/ssl/ca0.pem%2"));
    assert_eq!(cfg_pct.database_url, "mysql://db.example.invalid/glance");
}

#[test]
fn parses_and_validates_p1_options_from_ini_and_env() {
    let ini = r#"
    [DEFAULT]
    transport_url = rabbit://user:pass@mq.example.invalid:5672/
    property_protection_file = /etc/glance/property-protections.conf
    property_protection_rule_format = POLICIES
    delayed_delete = true
    scrub_time = 600
    scrub_pool_size = 4
    image_property_quota = 64
    image_tag_quota = -1
    image_location_quota = 5
    image_member_quota = 32

    [oslo_policy]
    policy_file = /etc/glance/policy.yaml

    [oslo_messaging_notifications]
    driver = messagingv2
    exchange = glance_custom
    topics = notifications, audit

    [image_conversion]
    output_format = raw

    [glance_download]
    allow_private_ips = true
    region_endpoints = RegionTwo=https://glance2.example.invalid:9292/
    "#;

    let cfg = GlanceConfig::from_str_ini(ini).expect("valid p1 ini");
    cfg.validate().expect("valid p1 config");
    assert_eq!(cfg.policy_file.as_deref(), Some("/etc/glance/policy.yaml"));
    assert_eq!(
        cfg.transport_url.as_deref(),
        Some("rabbit://user:pass@mq.example.invalid:5672/")
    );
    assert_eq!(cfg.notification_driver.as_deref(), Some("messagingv2"));
    assert_eq!(cfg.notification_exchange, "glance_custom");
    assert_eq!(cfg.notification_topics, vec!["notifications", "audit"]);
    assert_eq!(
        cfg.property_protection_file.as_deref(),
        Some("/etc/glance/property-protections.conf")
    );
    assert_eq!(cfg.property_protection_rule_format, "policies");
    assert!(cfg.delayed_delete);
    assert_eq!(cfg.scrub_time, 600);
    assert_eq!(cfg.scrub_pool_size, 4);
    assert_eq!(cfg.image_property_quota, 64);
    assert_eq!(cfg.image_tag_quota, -1);
    assert_eq!(cfg.image_location_quota, 5);
    assert_eq!(cfg.image_member_quota, 32);
    assert_eq!(cfg.image_conversion_output_format.as_deref(), Some("raw"));
    assert!(cfg.glance_download_allow_private_ips);
    assert_eq!(
        cfg.glance_region_endpoints.get("RegionTwo").map(String::as_str),
        Some("https://glance2.example.invalid:9292")
    );

    let mut env_cfg = GlanceConfig::default();
    env_cfg
        .apply_env_with(|k| match k {
            "GLANCE_POLICY_FILE" => Some("/tmp/policy.yaml".to_string()),
            "GLANCE_TRANSPORT_URL" => Some("amqp://mq2.example.invalid/".to_string()),
            "GLANCE_NOTIFICATION_DRIVER" => Some("LOG".to_string()),
            "GLANCE_NOTIFICATION_EXCHANGE" => Some("ex2".to_string()),
            "GLANCE_NOTIFICATION_TOPICS" => Some("t1,t2".to_string()),
            "GLANCE_PROPERTY_PROTECTION_FILE" => Some("/tmp/pp.ini".to_string()),
            "GLANCE_PROPERTY_PROTECTION_RULE_FORMAT" => Some("roles".to_string()),
            "GLANCE_DELAYED_DELETE" => Some("yes".to_string()),
            "GLANCE_SCRUB_TIME" => Some("120".to_string()),
            "GLANCE_SCRUB_POOL_SIZE" => Some("2".to_string()),
            "GLANCE_IMAGE_PROPERTY_QUOTA" => Some("10".to_string()),
            "GLANCE_IMAGE_TAG_QUOTA" => Some("20".to_string()),
            "GLANCE_IMAGE_LOCATION_QUOTA" => Some("3".to_string()),
            "GLANCE_IMAGE_MEMBER_QUOTA" => Some("4".to_string()),
            "GLANCE_IMAGE_CONVERSION_OUTPUT_FORMAT" => Some("QCOW2".to_string()),
            "GLANCE_DOWNLOAD_ALLOW_PRIVATE_IPS" => Some("1".to_string()),
            _ => None,
        })
        .expect("env overrides");
    env_cfg.validate().expect("valid env config");
    assert_eq!(env_cfg.policy_file.as_deref(), Some("/tmp/policy.yaml"));
    assert_eq!(env_cfg.notification_driver.as_deref(), Some("log"));
    assert_eq!(env_cfg.notification_exchange, "ex2");
    assert_eq!(env_cfg.notification_topics, vec!["t1", "t2"]);
    assert!(env_cfg.delayed_delete);
    assert_eq!(env_cfg.scrub_time, 120);
    assert_eq!(env_cfg.scrub_pool_size, 2);
    assert_eq!(env_cfg.image_conversion_output_format.as_deref(), Some("qcow2"));
    assert!(env_cfg.glance_download_allow_private_ips);

    // Invalid property_protection_rule_format
    let mut bad_pp = GlanceConfig::default();
    bad_pp.property_protection_rule_format = "yaml".to_string();
    assert!(matches!(bad_pp.validate(), Err(ConfigError::Validation(_))));

    // Zero scrub_pool_size
    let mut bad_scrub = GlanceConfig::default();
    bad_scrub.scrub_pool_size = 0;
    assert!(matches!(bad_scrub.validate(), Err(ConfigError::Validation(_))));

    // Invalid image_conversion.output_format
    let mut bad_conv = GlanceConfig::default();
    bad_conv.image_conversion_output_format = Some("iso".to_string());
    assert!(matches!(bad_conv.validate(), Err(ConfigError::Validation(_))));
}

#[test]
fn parses_wakeup_time_and_import_plugin_options() {
    let ini = r#"
        [DEFAULT]
        wakeup_time = 45

        [image_import_opts]
        image_import_plugins = ['image_decompression', "inject_image_metadata"]

        [inject_metadata_properties]
        ignore_user_roles = [admin, service]
        inject = hw_disk_bus:scsi, os_type = linux, "team":"infra"
    "#;

    let cfg = GlanceConfig::from_str_ini(ini).expect("valid plugin ini");
    assert_eq!(cfg.wakeup_time, 45);
    assert_eq!(
        cfg.image_import_plugins,
        vec!["image_decompression", "inject_image_metadata"]
    );
    assert_eq!(cfg.inject_metadata_ignore_roles, vec!["admin", "service"]);
    assert_eq!(
        cfg.inject_metadata_properties
            .get("hw_disk_bus")
            .map(String::as_str),
        Some("scsi")
    );
    assert_eq!(
        cfg.inject_metadata_properties
            .get("os_type")
            .map(String::as_str),
        Some("linux")
    );
    assert_eq!(
        cfg.inject_metadata_properties
            .get("team")
            .map(String::as_str),
        Some("infra")
    );

    // Default values match upstream
    let def = GlanceConfig::default();
    assert_eq!(def.wakeup_time, 300);
    assert!(def.image_import_plugins.is_empty());
    assert_eq!(def.inject_metadata_ignore_roles, vec!["admin"]);
    assert!(def.inject_metadata_properties.is_empty());

    // Env overrides
    let mut env = std::collections::HashMap::new();
    env.insert("GLANCE_WAKEUP_TIME", "12");
    env.insert("GLANCE_IMAGE_IMPORT_PLUGINS", "[image_decompression]");
    env.insert("GLANCE_INJECT_METADATA_IGNORE_ROLES", "admin,ops");
    env.insert("GLANCE_INJECT_METADATA_PROPERTIES", "k1:v1,k2:v2");

    let mut env_cfg = GlanceConfig::default();
    env_cfg
        .apply_env_with(|k| env.get(k).map(|v| (*v).to_string()))
        .expect("env overrides should parse");
    assert_eq!(env_cfg.wakeup_time, 12);
    assert_eq!(env_cfg.image_import_plugins, vec!["image_decompression"]);
    assert_eq!(env_cfg.inject_metadata_ignore_roles, vec!["admin", "ops"]);
    assert_eq!(
        env_cfg.inject_metadata_properties.get("k1").map(String::as_str),
        Some("v1")
    );
    assert_eq!(
        env_cfg.inject_metadata_properties.get("k2").map(String::as_str),
        Some("v2")
    );

    // Invalid dict entry fails loudly
    let bad = "[inject_metadata_properties]\ninject = missing_separator\n";
    assert!(matches!(
        GlanceConfig::from_str_ini(bad),
        Err(ConfigError::Parse(_))
    ));
    let empty_key = "[inject_metadata_properties]\ninject = :value\n";
    assert!(matches!(
        GlanceConfig::from_str_ini(empty_key),
        Err(ConfigError::Parse(_))
    ));
}
