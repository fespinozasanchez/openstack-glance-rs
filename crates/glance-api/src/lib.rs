//! OpenStack Glance v2 REST API library for `glance-rs`.

pub mod auth;
pub mod error;
pub mod glance_download;
pub mod handlers;
pub mod image_conversion;
pub mod image_decompression;
pub mod inject_metadata;
pub mod property_protections;
pub mod router;
pub mod state;

pub use error::ApiError;
pub use glance_download::{
    GlanceDownloadMeta, build_glance_download_urls, normalize_service_interface,
    prefetch_glance_download_meta, resolve_glance_endpoint, validate_glance_download_meta,
};
pub use image_conversion::{ConvertedImage, ImageConverter, QemuImgConverter, QemuImgInfo};
pub use image_decompression::{
    CompressionFormat, DecompressionResult, decompress_staged_file,
    decompress_staged_file_with_bins, detect_compression_magic, exceeds_size_cap,
};
pub use inject_metadata::{
    InjectedMetadataResult, PLUGIN_IMAGE_DECOMPRESSION, PLUGIN_INJECT_IMAGE_METADATA,
    compute_injected_metadata, is_import_plugin_enabled, should_ignore_injection_for_roles,
};
pub use property_protections::{PropertyOperation, PropertyProtectionFormat, PropertyProtections};
pub use router::build_app;
pub use state::AppState;
