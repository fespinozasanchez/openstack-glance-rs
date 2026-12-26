//! Configuration parser and environment override loader for `glance-rs`.
//!
//! Provides a pure-Rust, case-insensitive, multi-value INI parser compatible
//! with OpenStack `glance-api.conf` files, along with `GLANCE_*` environment
//! variable overrides and validation.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

use thiserror::Error;

/// Default network bind address for the Glance API server.
pub const DEFAULT_BIND_ADDR: &str = "0.0.0.0:9292";
/// Default database connection pool size.
pub const DEFAULT_DATABASE_MAX_CONNECTIONS: u32 = 16;
/// Default Keystone token cache TTL in seconds.
pub const DEFAULT_TOKEN_CACHE_TTL_SECS: u64 = 300;
/// Default Glance store backend name.
pub const DEFAULT_BACKEND: &str = "file";
/// Default filesystem store data directory.
pub const DEFAULT_FILESYSTEM_STORE_DATADIR: &str = "/var/lib/glance/images";
/// Default staging directory for interoperable image import.
pub const DEFAULT_STAGING_DIR: &str = "/var/lib/glance/staging";
/// Default tasks working directory.
pub const DEFAULT_TASKS_WORK_DIR: &str = "/var/lib/glance/tasks_work_dir";
/// Default Ceph RBD pool name.
pub const DEFAULT_RBD_STORE_POOL: &str = "images";
/// Default Ceph configuration file path.
pub const DEFAULT_RBD_STORE_CEPH_CONF: &str = "/etc/ceph/ceph.conf";
/// Default image hashing algorithm.
pub const DEFAULT_HASHING_ALGORITHM: &str = "sha512";
/// Default maximum image size (1 TiB).
pub const DEFAULT_IMAGE_SIZE_CAP: u64 = 1_099_511_627_776;
/// Default maximum image cache size (10 GiB).
pub const DEFAULT_IMAGE_CACHE_MAX_SIZE: u64 = 10_737_418_240;
/// Default worker identifier.
pub const DEFAULT_WORKER_ID: &str = "glance-rs";
/// Default notification exchange name.
pub const DEFAULT_NOTIFICATION_EXCHANGE: &str = "glance";
/// Default notification topic name.
pub const DEFAULT_NOTIFICATION_TOPIC: &str = "notifications";
/// Default property protection rule format.
pub const DEFAULT_PROPERTY_PROTECTION_RULE_FORMAT: &str = "roles";
/// Default scrubber pool size.
pub const DEFAULT_SCRUB_POOL_SIZE: usize = 1;
/// Default scrubber daemon wake-up interval in seconds.
pub const DEFAULT_WAKEUP_TIME: u64 = 300;
/// Default image property quota.
pub const DEFAULT_IMAGE_PROPERTY_QUOTA: i64 = 128;
/// Default image tag quota.
pub const DEFAULT_IMAGE_TAG_QUOTA: i64 = 128;
/// Default image location quota.
pub const DEFAULT_IMAGE_LOCATION_QUOTA: i64 = 10;
/// Default image member quota.
pub const DEFAULT_IMAGE_MEMBER_QUOTA: i64 = 128;

/// PyMySQL-specific URL query parameters stripped when normalizing database URLs.
const PYMYSQL_STRIPPED_PARAMS: &[&str] = &[
    "charset",
    "read_timeout",
    "write_timeout",
    "connect_timeout",
    "ssl_verify_cert",
    "ssl_verify_identity",
    "ssl_disabled",
    "binary_prefix",
    "use_unicode",
    "sql_traditional_mode",
    "autocommit",
    "unix_socket",
    "ssl_ca",
    "ssl-ca",
    "ssl_cert",
    "ssl_key",
];

/// Supported image hashing algorithms.
const VALID_HASHING_ALGORITHMS: &[&str] = &["sha512", "sha384", "sha256", "sha1", "md5"];

/// Errors returned while loading, parsing, or validating [`GlanceConfig`].
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Reading a configuration file failed.
    #[error("failed to read configuration file: {0}")]
    Io(#[from] std::io::Error),
    /// Parsing a configuration value or INI line failed.
    #[error("configuration parse error: {0}")]
    Parse(String),
    /// Configuration validation failed.
    #[error("configuration validation error: {0}")]
    Validation(String),
}

/// Key-value options parsed from a per-backend INI section.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendOptions {
    /// Lowercase option keys mapped to their last configured value.
    pub values: BTreeMap<String, String>,
}

impl BackendOptions {
    /// Construct a `BackendOptions` wrapper from a map of key-value pairs.
    pub fn new(values: BTreeMap<String, String>) -> Self {
        Self { values }
    }

    /// Look up an option value case-insensitively.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.values
            .get(&key.to_ascii_lowercase())
            .map(String::as_str)
    }
}

/// Complete runtime configuration for `glance-rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlanceConfig {
    /// Socket address the API server binds to.
    pub bind_addr: String,
    /// Optional public endpoint URL advertised in API version documents.
    pub public_endpoint: Option<String>,
    /// Normalized SQL database connection URL.
    pub database_url: String,
    /// Optional TLS CA bundle path for database connections.
    pub database_ssl_ca: Option<String>,
    /// Maximum number of pooled database connections.
    pub database_max_connections: u32,
    /// Keystone v3 authentication URL.
    pub keystone_auth_url: Option<String>,
    /// Optional TLS CA bundle path for Keystone connections.
    pub keystone_ssl_ca: Option<String>,
    /// TTL in seconds for cached Keystone token validations.
    pub token_cache_ttl_secs: u64,
    /// Optional TLS server certificate file path (PEM).
    pub tls_cert_file: Option<String>,
    /// Optional TLS server private key file path (PEM).
    pub tls_key_file: Option<String>,
    /// Allowed CORS origins (empty by default).
    pub cors_allowed_origins: Vec<String>,
    /// Enabled storage backends as `(name, backend_type)` pairs.
    pub enabled_backends: Vec<(String, String)>,
    /// Per-backend INI configuration sections keyed by lowercase backend name.
    pub backend_configs: BTreeMap<String, BTreeMap<String, String>>,
    /// Default storage backend name.
    pub default_backend: String,
    /// Directory backing the filesystem image store.
    pub filesystem_store_datadir: String,
    /// Directory backing the interoperable image import staging store.
    pub staging_dir: String,
    /// Directory backing the tasks store working area.
    pub tasks_work_dir: String,
    /// Ceph RBD pool name for images.
    pub rbd_store_pool: String,
    /// Optional Ceph RBD user name.
    pub rbd_store_user: Option<String>,
    /// Path to the Ceph configuration file.
    pub rbd_store_ceph_conf: String,
    /// Whether to expose `direct_url` on image responses.
    pub show_image_direct_url: bool,
    /// Whether to expose multiple `locations` on image responses.
    pub show_multiple_locations: bool,
    /// Whether the interoperable image import API is enabled.
    pub enable_image_import: bool,
    /// Enabled image import methods.
    pub enabled_import_methods: Vec<String>,
    /// Digest algorithm used for `os_hash_algo` / `os_hash_value`.
    pub hashing_algorithm: String,
    /// Maximum allowed image size in bytes.
    pub image_size_cap: u64,
    /// Maximum allowed local image cache size in bytes.
    pub image_cache_max_size: u64,
    /// Identifier for this Glance worker instance.
    pub worker_id: String,
    /// Optional path to `policy.yaml` (`[oslo_policy] policy_file`).
    pub policy_file: Option<String>,
    /// Optional OpenStack `oslo.messaging` transport URL (`rabbit://...` / `amqp://...`).
    pub transport_url: Option<String>,
    /// Notification driver (`noop`, `log`, `messagingv2`, `messaging`).
    pub notification_driver: Option<String>,
    /// Notification AMQP exchange name.
    pub notification_exchange: String,
    /// Notification AMQP topics (routing key prefix).
    pub notification_topics: Vec<String>,
    /// Optional path to the property protection INI file.
    pub property_protection_file: Option<String>,
    /// Property protection rule format (`"roles"` or `"policies"`).
    pub property_protection_rule_format: String,
    /// Whether deletes mark images `pending_delete` for later scrubbing.
    pub delayed_delete: bool,
    /// Minimum age in seconds before `pending_delete` images are scrubbed.
    pub scrub_time: u64,
    /// Maximum concurrent scrub operations.
    pub scrub_pool_size: usize,
    /// Interval in seconds between scrubber daemon passes.
    pub wakeup_time: u64,
    /// Maximum custom properties per image (negative = unlimited).
    pub image_property_quota: i64,
    /// Maximum tags per image (negative = unlimited).
    pub image_tag_quota: i64,
    /// Maximum locations per image (negative = unlimited).
    pub image_location_quota: i64,
    /// Maximum sharing members per image (negative = unlimited).
    pub image_member_quota: i64,
    /// Optional target disk format for `image_conversion` plugin (`raw`, `qcow2`, `vmdk`).
    pub image_conversion_output_format: Option<String>,
    /// Enabled interoperable import plugins (`[image_import_opts] image_import_plugins`).
    pub image_import_plugins: Vec<String>,
    /// Roles ignored by the `inject_image_metadata` plugin (`[inject_metadata_properties] ignore_user_roles`).
    pub inject_metadata_ignore_roles: Vec<String>,
    /// Properties injected by `inject_image_metadata` (`[inject_metadata_properties] inject`).
    pub inject_metadata_properties: BTreeMap<String, String>,
    /// Optional explicit per-region Glance endpoint map for `glance-download` import.
    pub glance_region_endpoints: BTreeMap<String, String>,
    /// Whether `glance-download` permits private/loopback HTTP targets.
    pub glance_download_allow_private_ips: bool,
}

impl Default for GlanceConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            public_endpoint: None,
            database_url: String::new(),
            database_ssl_ca: None,
            database_max_connections: DEFAULT_DATABASE_MAX_CONNECTIONS,
            keystone_auth_url: None,
            keystone_ssl_ca: None,
            token_cache_ttl_secs: DEFAULT_TOKEN_CACHE_TTL_SECS,
            tls_cert_file: None,
            tls_key_file: None,
            cors_allowed_origins: Vec::new(),
            enabled_backends: Vec::new(),
            backend_configs: BTreeMap::new(),
            default_backend: DEFAULT_BACKEND.to_string(),
            filesystem_store_datadir: DEFAULT_FILESYSTEM_STORE_DATADIR.to_string(),
            staging_dir: DEFAULT_STAGING_DIR.to_string(),
            tasks_work_dir: DEFAULT_TASKS_WORK_DIR.to_string(),
            rbd_store_pool: DEFAULT_RBD_STORE_POOL.to_string(),
            rbd_store_user: None,
            rbd_store_ceph_conf: DEFAULT_RBD_STORE_CEPH_CONF.to_string(),
            show_image_direct_url: false,
            show_multiple_locations: false,
            enable_image_import: true,
            enabled_import_methods: vec![
                "glance-direct".to_string(),
                "web-download".to_string(),
                "copy-image".to_string(),
            ],
            hashing_algorithm: DEFAULT_HASHING_ALGORITHM.to_string(),
            image_size_cap: DEFAULT_IMAGE_SIZE_CAP,
            image_cache_max_size: DEFAULT_IMAGE_CACHE_MAX_SIZE,
            worker_id: DEFAULT_WORKER_ID.to_string(),
            policy_file: None,
            transport_url: None,
            notification_driver: None,
            notification_exchange: DEFAULT_NOTIFICATION_EXCHANGE.to_string(),
            notification_topics: vec![DEFAULT_NOTIFICATION_TOPIC.to_string()],
            property_protection_file: None,
            property_protection_rule_format: DEFAULT_PROPERTY_PROTECTION_RULE_FORMAT.to_string(),
            delayed_delete: false,
            scrub_time: 0,
            scrub_pool_size: DEFAULT_SCRUB_POOL_SIZE,
            wakeup_time: DEFAULT_WAKEUP_TIME,
            image_property_quota: DEFAULT_IMAGE_PROPERTY_QUOTA,
            image_tag_quota: DEFAULT_IMAGE_TAG_QUOTA,
            image_location_quota: DEFAULT_IMAGE_LOCATION_QUOTA,
            image_member_quota: DEFAULT_IMAGE_MEMBER_QUOTA,
            image_conversion_output_format: None,
            image_import_plugins: Vec::new(),
            inject_metadata_ignore_roles: vec!["admin".to_string()],
            inject_metadata_properties: BTreeMap::new(),
            glance_region_endpoints: BTreeMap::new(),
            glance_download_allow_private_ips: false,
        }
    }
}

impl GlanceConfig {
    /// Load configuration from an INI file on disk.
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        Self::from_str_ini(&content)
    }

    /// Parse configuration from an INI string compatible with `glance-api.conf`.
    pub fn from_str_ini(content: &str) -> Result<Self, ConfigError> {
        let sections = parse_ini(content)?;
        let mut cfg = Self::default();

        // [DEFAULT]
        let bind_host = get_last(&sections, "default", "bind_host");
        let bind_port = get_last(&sections, "default", "bind_port");
        if bind_host.is_some() || bind_port.is_some() {
            let host = bind_host.as_deref().unwrap_or("0.0.0.0");
            let port = bind_port.as_deref().unwrap_or("9292");
            cfg.bind_addr = format_host_port(host, port);
        }
        if let Some(addr) = get_last(&sections, "default", "bind_addr") {
            cfg.bind_addr = addr;
        }
        if let Some(v) = get_last(&sections, "default", "public_endpoint") {
            cfg.public_endpoint = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "default", "enabled_backends") {
            cfg.enabled_backends = parse_enabled_backends(&v)?;
        }
        if let Some(v) = get_last(&sections, "default", "show_image_direct_url") {
            cfg.show_image_direct_url = parse_bool(&v, "DEFAULT.show_image_direct_url")?;
        }
        if let Some(v) = get_last(&sections, "default", "show_multiple_locations") {
            cfg.show_multiple_locations = parse_bool(&v, "DEFAULT.show_multiple_locations")?;
        }
        if let Some(v) = get_last(&sections, "default", "enable_image_import") {
            cfg.enable_image_import = parse_bool(&v, "DEFAULT.enable_image_import")?;
        }
        if let Some(values) = get_all(&sections, "default", "enabled_import_methods") {
            cfg.enabled_import_methods = split_multi_values(values);
        }
        if let Some(v) = get_last(&sections, "default", "hashing_algorithm") {
            cfg.hashing_algorithm = v.to_ascii_lowercase();
        }
        if let Some(v) = get_last(&sections, "default", "image_size_cap") {
            cfg.image_size_cap = parse_u64(&v, "DEFAULT.image_size_cap")?;
        }
        if let Some(v) = get_last(&sections, "default", "image_cache_max_size") {
            cfg.image_cache_max_size = parse_u64(&v, "DEFAULT.image_cache_max_size")?;
        }
        if let Some(v) = get_last(&sections, "default", "worker_id") {
            cfg.worker_id = v;
        }
        if let Some(v) = get_last(&sections, "default", "transport_url") {
            cfg.transport_url = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "default", "property_protection_file") {
            cfg.property_protection_file = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "default", "property_protection_rule_format") {
            cfg.property_protection_rule_format = v.trim().to_ascii_lowercase();
        }
        if let Some(v) = get_last(&sections, "default", "delayed_delete") {
            cfg.delayed_delete = parse_bool(&v, "DEFAULT.delayed_delete")?;
        }
        if let Some(v) = get_last(&sections, "default", "scrub_time") {
            cfg.scrub_time = parse_u64(&v, "DEFAULT.scrub_time")?;
        }
        if let Some(v) = get_last(&sections, "default", "scrub_pool_size") {
            cfg.scrub_pool_size = parse_u64(&v, "DEFAULT.scrub_pool_size")? as usize;
        }
        if let Some(v) = get_last(&sections, "default", "wakeup_time") {
            cfg.wakeup_time = parse_u64(&v, "DEFAULT.wakeup_time")?;
        }
        if let Some(v) = get_last(&sections, "default", "image_property_quota") {
            cfg.image_property_quota = parse_i64(&v, "DEFAULT.image_property_quota")?;
        }
        if let Some(v) = get_last(&sections, "default", "image_tag_quota") {
            cfg.image_tag_quota = parse_i64(&v, "DEFAULT.image_tag_quota")?;
        }
        if let Some(v) = get_last(&sections, "default", "image_location_quota") {
            cfg.image_location_quota = parse_i64(&v, "DEFAULT.image_location_quota")?;
        }
        if let Some(v) = get_last(&sections, "default", "image_member_quota") {
            cfg.image_member_quota = parse_i64(&v, "DEFAULT.image_member_quota")?;
        }
        if let Some(v) = get_last(&sections, "default", "cert_file") {
            cfg.tls_cert_file = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "default", "key_file") {
            cfg.tls_key_file = non_empty_opt(v);
        }

        // [oslo_policy]
        if let Some(v) = get_last(&sections, "oslo_policy", "policy_file") {
            cfg.policy_file = non_empty_opt(v);
        }

        // [oslo_messaging_notifications]
        if let Some(v) = get_last(&sections, "oslo_messaging_notifications", "driver") {
            cfg.notification_driver = non_empty_opt(v).map(|s| s.to_ascii_lowercase());
        }
        if let Some(v) = get_last(&sections, "oslo_messaging_notifications", "transport_url") {
            cfg.transport_url = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "oslo_messaging_notifications", "exchange") {
            if let Some(ex) = non_empty_opt(v) {
                cfg.notification_exchange = ex;
            }
        }
        if let Some(values) = get_all(&sections, "oslo_messaging_notifications", "topics") {
            let topics = split_multi_values(values);
            if !topics.is_empty() {
                cfg.notification_topics = topics;
            }
        }

        // [image_conversion]
        if let Some(v) = get_last(&sections, "image_conversion", "output_format") {
            cfg.image_conversion_output_format =
                non_empty_opt(v).map(|s| s.to_ascii_lowercase());
        }

        // [image_import_opts]
        if let Some(values) = get_all(&sections, "image_import_opts", "image_import_plugins") {
            cfg.image_import_plugins = parse_plugin_list(values);
        }

        // [inject_metadata_properties]
        if let Some(values) =
            get_all(&sections, "inject_metadata_properties", "ignore_user_roles")
        {
            cfg.inject_metadata_ignore_roles = parse_plugin_list(values);
        }
        if let Some(values) = get_all(&sections, "inject_metadata_properties", "inject") {
            cfg.inject_metadata_properties = parse_dict_opt(values)?;
        }

        // [glance_download]
        if let Some(v) = get_last(&sections, "glance_download", "allow_private_ips") {
            cfg.glance_download_allow_private_ips =
                parse_bool(&v, "glance_download.allow_private_ips")?;
        }
        if let Some(values) = get_all(&sections, "glance_download", "region_endpoints") {
            for entry in split_multi_values(values) {
                if let Some((region, url)) = entry.split_once('=') {
                    let r = region.trim();
                    let u = url.trim();
                    if !r.is_empty() && !u.is_empty() {
                        cfg.glance_region_endpoints
                            .insert(r.to_string(), u.trim_end_matches('/').to_string());
                    }
                }
            }
        }

        // [ssl]
        if let Some(v) = get_last(&sections, "ssl", "cert_file") {
            cfg.tls_cert_file = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "ssl", "key_file") {
            cfg.tls_key_file = non_empty_opt(v);
        }

        // [database]
        if let Some(v) = get_last(&sections, "database", "connection") {
            let (normalized, extracted_ca) = normalize_database_url(&v);
            cfg.database_url = normalized;
            if extracted_ca.is_some() {
                cfg.database_ssl_ca = extracted_ca;
            }
        }
        if let Some(v) = get_last(&sections, "database", "ssl_ca") {
            cfg.database_ssl_ca = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "database", "max_pool_size")
            .or_else(|| get_last(&sections, "database", "max_connections"))
        {
            cfg.database_max_connections = parse_u32(&v, "database.max_pool_size")?;
        }

        // [keystone_authtoken]
        if let Some(v) = get_last(&sections, "keystone_authtoken", "www_authenticate_uri")
            .or_else(|| get_last(&sections, "keystone_authtoken", "auth_url"))
        {
            cfg.keystone_auth_url = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "keystone_authtoken", "cafile") {
            cfg.keystone_ssl_ca = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "keystone_authtoken", "token_cache_time") {
            cfg.token_cache_ttl_secs = parse_u64(&v, "keystone_authtoken.token_cache_time")?;
        }

        // [cors]
        if let Some(values) = get_all(&sections, "cors", "allowed_origin") {
            cfg.cors_allowed_origins = split_multi_values(values);
        }

        // [glance_store]
        if let Some(v) = get_last(&sections, "glance_store", "default_backend") {
            cfg.default_backend = v;
        }
        if let Some(v) = get_last(&sections, "glance_store", "filesystem_store_datadir") {
            cfg.filesystem_store_datadir = v;
        }
        if let Some(v) = get_last(&sections, "glance_store", "rbd_store_pool") {
            cfg.rbd_store_pool = v;
        }
        if let Some(v) = get_last(&sections, "glance_store", "rbd_store_user") {
            cfg.rbd_store_user = non_empty_opt(v);
        }
        if let Some(v) = get_last(&sections, "glance_store", "rbd_store_ceph_conf") {
            cfg.rbd_store_ceph_conf = v;
        }

        // [os_glance_staging_store]
        if let Some(v) = get_last(&sections, "os_glance_staging_store", "filesystem_store_datadir")
        {
            cfg.staging_dir = v;
        }

        // [os_glance_tasks_store]
        if let Some(v) = get_last(&sections, "os_glance_tasks_store", "filesystem_store_datadir") {
            cfg.tasks_work_dir = v;
        }

        // Per-backend [<backend>] sections referenced by enabled_backends
        for (backend_name, _kind) in &cfg.enabled_backends {
            let section_key = backend_name.to_ascii_lowercase();
            if let Some(entries) = sections.get(&section_key) {
                let mut map = BTreeMap::new();
                for (k, vals) in entries {
                    if let Some(last) = vals.last() {
                        map.insert(k.clone(), last.clone());
                    }
                }
                cfg.backend_configs.insert(section_key, map);
            }
        }

        Ok(cfg)
    }

    /// Apply `GLANCE_*` overrides from the current process environment.
    pub fn apply_env_overrides(&mut self) -> Result<(), ConfigError> {
        self.apply_env_with(|key| std::env::var(key).ok())
    }

    /// Apply `GLANCE_*` overrides using a custom lookup function.
    ///
    /// This avoids mutating global process environment state in tests.
    pub fn apply_env_with<F>(&mut self, lookup: F) -> Result<(), ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if let Some(v) = lookup("GLANCE_BIND_ADDR") {
            self.bind_addr = v;
        }
        if let Some(v) = lookup("GLANCE_PUBLIC_ENDPOINT") {
            self.public_endpoint = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_DATABASE_URL") {
            let (normalized, extracted_ca) = normalize_database_url(&v);
            self.database_url = normalized;
            if extracted_ca.is_some() {
                self.database_ssl_ca = extracted_ca;
            }
        }
        if let Some(v) = lookup("GLANCE_DATABASE_SSL_CA") {
            self.database_ssl_ca = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_DATABASE_MAX_CONNECTIONS") {
            self.database_max_connections = parse_u32(&v, "GLANCE_DATABASE_MAX_CONNECTIONS")?;
        }
        if let Some(v) = lookup("GLANCE_KEYSTONE_AUTH_URL") {
            self.keystone_auth_url = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_KEYSTONE_SSL_CA") {
            self.keystone_ssl_ca = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_TOKEN_CACHE_TTL_SECS") {
            self.token_cache_ttl_secs = parse_u64(&v, "GLANCE_TOKEN_CACHE_TTL_SECS")?;
        }
        if let Some(v) = lookup("GLANCE_TLS_CERT_FILE") {
            self.tls_cert_file = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_TLS_KEY_FILE") {
            self.tls_key_file = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_CORS_ALLOWED_ORIGINS") {
            self.cors_allowed_origins = split_csv(&v);
        }
        if let Some(v) = lookup("GLANCE_ENABLED_BACKENDS") {
            self.enabled_backends = parse_enabled_backends(&v)?;
            self.populate_backend_configs_from_env(&lookup);
        }
        if let Some(v) = lookup("GLANCE_DEFAULT_BACKEND") {
            self.default_backend = v;
        }
        if let Some(v) = lookup("GLANCE_FILESYSTEM_STORE_DATADIR") {
            self.filesystem_store_datadir = v;
        }
        if let Some(v) = lookup("GLANCE_STAGING_DIR") {
            self.staging_dir = v;
        }
        if let Some(v) = lookup("GLANCE_TASKS_WORK_DIR") {
            self.tasks_work_dir = v;
        }
        if let Some(v) = lookup("GLANCE_RBD_STORE_POOL") {
            self.rbd_store_pool = v;
        }
        if let Some(v) = lookup("GLANCE_RBD_STORE_USER") {
            self.rbd_store_user = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_RBD_STORE_CEPH_CONF") {
            self.rbd_store_ceph_conf = v;
        }
        if let Some(v) = lookup("GLANCE_SHOW_IMAGE_DIRECT_URL") {
            self.show_image_direct_url = parse_bool(&v, "GLANCE_SHOW_IMAGE_DIRECT_URL")?;
        }
        if let Some(v) = lookup("GLANCE_SHOW_MULTIPLE_LOCATIONS") {
            self.show_multiple_locations = parse_bool(&v, "GLANCE_SHOW_MULTIPLE_LOCATIONS")?;
        }
        if let Some(v) = lookup("GLANCE_ENABLE_IMAGE_IMPORT") {
            self.enable_image_import = parse_bool(&v, "GLANCE_ENABLE_IMAGE_IMPORT")?;
        }
        if let Some(v) = lookup("GLANCE_ENABLED_IMPORT_METHODS") {
            self.enabled_import_methods = split_csv(&v);
        }
        if let Some(v) = lookup("GLANCE_HASHING_ALGORITHM") {
            self.hashing_algorithm = v.to_ascii_lowercase();
        }
        if let Some(v) = lookup("GLANCE_IMAGE_SIZE_CAP") {
            self.image_size_cap = parse_u64(&v, "GLANCE_IMAGE_SIZE_CAP")?;
        }
        if let Some(v) = lookup("GLANCE_IMAGE_CACHE_MAX_SIZE") {
            self.image_cache_max_size = parse_u64(&v, "GLANCE_IMAGE_CACHE_MAX_SIZE")?;
        }
        if let Some(v) = lookup("GLANCE_WORKER_ID") {
            self.worker_id = v;
        }
        if let Some(v) = lookup("GLANCE_POLICY_FILE") {
            self.policy_file = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_TRANSPORT_URL") {
            self.transport_url = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_NOTIFICATION_DRIVER") {
            self.notification_driver = non_empty_opt(v).map(|s| s.to_ascii_lowercase());
        }
        if let Some(v) = lookup("GLANCE_NOTIFICATION_EXCHANGE") {
            if let Some(ex) = non_empty_opt(v) {
                self.notification_exchange = ex;
            }
        }
        if let Some(v) = lookup("GLANCE_NOTIFICATION_TOPICS") {
            let topics = split_csv(&v);
            if !topics.is_empty() {
                self.notification_topics = topics;
            }
        }
        if let Some(v) = lookup("GLANCE_PROPERTY_PROTECTION_FILE") {
            self.property_protection_file = non_empty_opt(v);
        }
        if let Some(v) = lookup("GLANCE_PROPERTY_PROTECTION_RULE_FORMAT") {
            self.property_protection_rule_format = v.trim().to_ascii_lowercase();
        }
        if let Some(v) = lookup("GLANCE_DELAYED_DELETE") {
            self.delayed_delete = parse_bool(&v, "GLANCE_DELAYED_DELETE")?;
        }
        if let Some(v) = lookup("GLANCE_SCRUB_TIME") {
            self.scrub_time = parse_u64(&v, "GLANCE_SCRUB_TIME")?;
        }
        if let Some(v) = lookup("GLANCE_SCRUB_POOL_SIZE") {
            self.scrub_pool_size = parse_u64(&v, "GLANCE_SCRUB_POOL_SIZE")? as usize;
        }
        if let Some(v) = lookup("GLANCE_WAKEUP_TIME") {
            self.wakeup_time = parse_u64(&v, "GLANCE_WAKEUP_TIME")?;
        }
        if let Some(v) = lookup("GLANCE_IMAGE_IMPORT_PLUGINS") {
            self.image_import_plugins = parse_plugin_list(&[v]);
        }
        if let Some(v) = lookup("GLANCE_INJECT_METADATA_IGNORE_ROLES") {
            self.inject_metadata_ignore_roles = parse_plugin_list(&[v]);
        }
        if let Some(v) = lookup("GLANCE_INJECT_METADATA_PROPERTIES") {
            self.inject_metadata_properties = parse_dict_opt(&[v])?;
        }
        if let Some(v) = lookup("GLANCE_IMAGE_PROPERTY_QUOTA") {
            self.image_property_quota = parse_i64(&v, "GLANCE_IMAGE_PROPERTY_QUOTA")?;
        }
        if let Some(v) = lookup("GLANCE_IMAGE_TAG_QUOTA") {
            self.image_tag_quota = parse_i64(&v, "GLANCE_IMAGE_TAG_QUOTA")?;
        }
        if let Some(v) = lookup("GLANCE_IMAGE_LOCATION_QUOTA") {
            self.image_location_quota = parse_i64(&v, "GLANCE_IMAGE_LOCATION_QUOTA")?;
        }
        if let Some(v) = lookup("GLANCE_IMAGE_MEMBER_QUOTA") {
            self.image_member_quota = parse_i64(&v, "GLANCE_IMAGE_MEMBER_QUOTA")?;
        }
        if let Some(v) = lookup("GLANCE_IMAGE_CONVERSION_OUTPUT_FORMAT") {
            self.image_conversion_output_format =
                non_empty_opt(v).map(|s| s.to_ascii_lowercase());
        }
        if let Some(v) = lookup("GLANCE_DOWNLOAD_ALLOW_PRIVATE_IPS") {
            self.glance_download_allow_private_ips =
                parse_bool(&v, "GLANCE_DOWNLOAD_ALLOW_PRIVATE_IPS")?;
        }

        Ok(())
    }

    fn populate_backend_configs_from_env<F>(&mut self, lookup: &F)
    where
        F: Fn(&str) -> Option<String>,
    {
        const KNOWN_BACKEND_KEYS: &[&str] = &[
            "filesystem_store_datadir",
            "rbd_store_pool",
            "rbd_store_user",
            "rbd_store_ceph_conf",
            "cinder_endpoint",
            "cinder_volume_type",
            "cinder_use_multipath",
            "cinder_catalog_info",
            "cinder_ca_certificates_file",
            "cinder_auth_token",
            "swift_store_container",
            "swift_store_endpoint",
            "swift_store_auth_address",
            "swift_store_auth_version",
            "swift_store_user",
            "swift_store_key",
            "swift_store_project_name",
            "swift_store_project_domain_name",
            "swift_store_user_domain_name",
            "swift_store_large_object_size",
            "swift_store_large_object_chunk_size",
            "swift_store_multi_tenant",
            "swift_store_cacert",
            "swift_store_auth_token",
            "s3_store_host",
            "s3_store_bucket",
            "s3_store_access_key",
            "s3_store_secret_key",
            "s3_store_region",
            "s3_store_region_name",
            "s3_store_large_object_size",
            "s3_store_large_object_chunk_size",
            "s3_store_cacert",
            "http_allow_private_ips",
            "endpoint",
            "ca_file",
            "store_description",
        ];

        for (backend_name, _kind) in &self.enabled_backends {
            let section_key = backend_name.to_ascii_lowercase();
            let env_prefix = format!(
                "GLANCE_BACKEND_{}_",
                backend_name
                    .to_ascii_uppercase()
                    .replace(['-', '.'], "_")
            );
            let entry = self.backend_configs.entry(section_key).or_default();
            for key in KNOWN_BACKEND_KEYS {
                let env_key = format!("{env_prefix}{}", key.to_ascii_uppercase());
                if let Some(val) = lookup(&env_key) {
                    entry.insert((*key).to_string(), val);
                }
            }
        }
    }

    /// Validate that configuration values are consistent and usable.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.bind_addr.trim().is_empty() {
            return Err(ConfigError::Validation(
                "bind_addr must not be empty".to_string(),
            ));
        }
        if self.database_max_connections == 0 {
            return Err(ConfigError::Validation(
                "database_max_connections must be greater than 0".to_string(),
            ));
        }
        if self.tls_cert_file.is_some() != self.tls_key_file.is_some() {
            return Err(ConfigError::Validation(
                "tls_cert_file and tls_key_file must both be configured together".to_string(),
            ));
        }
        if self.default_backend.trim().is_empty() {
            return Err(ConfigError::Validation(
                "default_backend must not be empty".to_string(),
            ));
        }
        if !VALID_HASHING_ALGORITHMS.contains(&self.hashing_algorithm.as_str()) {
            return Err(ConfigError::Validation(format!(
                "unsupported hashing_algorithm '{}'",
                self.hashing_algorithm
            )));
        }
        if self.image_size_cap == 0 {
            return Err(ConfigError::Validation(
                "image_size_cap must be greater than 0".to_string(),
            ));
        }
        if !matches!(
            self.property_protection_rule_format.as_str(),
            "roles" | "policies"
        ) {
            return Err(ConfigError::Validation(format!(
                "unsupported property_protection_rule_format '{}': expected 'roles' or 'policies'",
                self.property_protection_rule_format
            )));
        }
        if self.scrub_pool_size == 0 {
            return Err(ConfigError::Validation(
                "scrub_pool_size must be greater than 0".to_string(),
            ));
        }
        if let Some(fmt) = &self.image_conversion_output_format
            && !matches!(fmt.as_str(), "raw" | "qcow2" | "vmdk")
        {
            return Err(ConfigError::Validation(format!(
                "unsupported image_conversion.output_format '{fmt}': expected 'raw', 'qcow2', or 'vmdk'"
            )));
        }
        Ok(())
    }
}

type IniSections = HashMap<String, HashMap<String, Vec<String>>>;

fn parse_ini(content: &str) -> Result<IniSections, ConfigError> {
    let mut sections: IniSections = HashMap::new();
    let mut current_section = "default".to_string();

    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            let Some(end) = rest.find(']') else {
                return Err(ConfigError::Parse(format!(
                    "line {}: unterminated section header",
                    idx + 1
                )));
            };
            let name = rest[..end].trim().to_ascii_lowercase();
            if name.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "line {}: empty section header",
                    idx + 1
                )));
            }
            current_section = name;
            sections.entry(current_section.clone()).or_default();
            continue;
        }

        let sep_pos = line.find('=').or_else(|| line.find(':'));
        let Some(pos) = sep_pos else {
            return Err(ConfigError::Parse(format!(
                "line {}: expected key=value pair",
                idx + 1
            )));
        };

        let key = line[..pos].trim().to_ascii_lowercase();
        let value = strip_quotes(line[pos + 1..].trim()).to_string();
        if key.is_empty() {
            return Err(ConfigError::Parse(format!(
                "line {}: empty key name",
                idx + 1
            )));
        }

        sections
            .entry(current_section.clone())
            .or_default()
            .entry(key)
            .or_default()
            .push(value);
    }

    Ok(sections)
}

fn strip_quotes(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn get_all<'a>(sections: &'a IniSections, section: &str, key: &str) -> Option<&'a [String]> {
    sections
        .get(section)
        .and_then(|s| s.get(key))
        .map(Vec::as_slice)
}

fn get_last(sections: &IniSections, section: &str, key: &str) -> Option<String> {
    get_all(sections, section, key).and_then(|vals| vals.last().cloned())
}

fn non_empty_opt(value: String) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn format_host_port(host: &str, port: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn split_csv(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn split_multi_values(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for entry in values {
        for item in entry.split(',') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

/// Parse an oslo.config `ListOpt` with optional outer `[...]` brackets and per-item quotes.
fn parse_plugin_list(values: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for entry in values {
        let mut inner = entry.trim();
        if let Some(stripped) = inner.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            inner = stripped;
        }
        for item in inner.split(',') {
            let cleaned = strip_quotes(item.trim()).trim();
            if !cleaned.is_empty() {
                out.push(cleaned.to_string());
            }
        }
    }
    out
}

/// Parse an oslo.config `DictOpt` (`k1:v1, k2:v2` or `k1=v1, k2=v2`).
fn parse_dict_opt(values: &[String]) -> Result<BTreeMap<String, String>, ConfigError> {
    let mut out = BTreeMap::new();
    for entry in values {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        for item in trimmed.split(',') {
            let pair = item.trim();
            if pair.is_empty() {
                continue;
            }
            let sep = pair.find(':').or_else(|| pair.find('=')).ok_or_else(|| {
                ConfigError::Parse(format!(
                    "invalid inject_metadata_properties.inject entry '{pair}', expected 'key:value'"
                ))
            })?;
            let key = strip_quotes(pair[..sep].trim()).trim();
            let val = strip_quotes(pair[sep + 1..].trim()).trim();
            if key.is_empty() {
                return Err(ConfigError::Parse(format!(
                    "empty key in inject_metadata_properties.inject entry '{pair}'"
                )));
            }
            out.insert(key.to_string(), val.to_string());
        }
    }
    Ok(out)
}

fn parse_enabled_backends(value: &str) -> Result<Vec<(String, String)>, ConfigError> {
    let mut out = Vec::new();
    for item in value.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((name, kind)) = trimmed.split_once(':') else {
            return Err(ConfigError::Parse(format!(
                "invalid enabled_backends entry '{trimmed}', expected 'name:type'"
            )));
        };
        let name = name.trim();
        let kind = kind.trim();
        if name.is_empty() || kind.is_empty() {
            return Err(ConfigError::Parse(format!(
                "invalid enabled_backends entry '{trimmed}', expected non-empty 'name:type'"
            )));
        }
        out.push((name.to_string(), kind.to_string()));
    }
    Ok(out)
}

fn parse_bool(value: &str, key: &str) -> Result<bool, ConfigError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(ConfigError::Parse(format!(
            "invalid boolean '{other}' for {key}"
        ))),
    }
}

fn parse_u32(value: &str, key: &str) -> Result<u32, ConfigError> {
    value
        .trim()
        .parse::<u32>()
        .map_err(|e| ConfigError::Parse(format!("invalid integer '{value}' for {key}: {e}")))
}

fn parse_u64(value: &str, key: &str) -> Result<u64, ConfigError> {
    value
        .trim()
        .parse::<u64>()
        .map_err(|e| ConfigError::Parse(format!("invalid integer '{value}' for {key}: {e}")))
}

fn parse_i64(value: &str, key: &str) -> Result<i64, ConfigError> {
    value
        .trim()
        .parse::<i64>()
        .map_err(|e| ConfigError::Parse(format!("invalid integer '{value}' for {key}: {e}")))
}

/// Normalize a SQLAlchemy database URL for use with `sqlx`.
///
/// Converts `mysql+pymysql://` to `mysql://`, extracts `ssl_ca` (if present),
/// and strips PyMySQL-specific query parameters.
fn normalize_database_url(raw: &str) -> (String, Option<String>) {
    let url = if let Some(rest) = raw.strip_prefix("mysql+pymysql://") {
        format!("mysql://{rest}")
    } else {
        raw.to_string()
    };

    let Some((base, query)) = url.split_once('?') else {
        return (url, None);
    };

    let mut ssl_ca = None;
    let mut kept_params = Vec::new();

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        let key_lower = k.to_ascii_lowercase();
        if key_lower == "ssl_ca" || key_lower == "ssl-ca" {
            let decoded = percent_decode(v);
            if !decoded.is_empty() {
                ssl_ca = Some(decoded);
            }
            continue;
        }
        if PYMYSQL_STRIPPED_PARAMS.contains(&key_lower.as_str()) {
            continue;
        }
        kept_params.push(pair);
    }

    let normalized = if kept_params.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", kept_params.join("&"))
    };

    (normalized, ssl_ca)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}
